//! Invite capabilities and join links.
//!
//! RFC 0001 section 9.3. An invite is signed in advance by a member holding CREATE_INVITE, so
//! admission works while every admin is offline. The secret travels only in the link's fragment; the
//! log stores its hash. Counting admissions against `max_uses` is done by `guild-state`.

use cryptiom_core::{AccountRef, DeviceId, GuildId, InstallationId, UtcMicros};
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_crypto_suite::{CryptoError, hash, kdf, random};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, account_from_value, account_to_value, cbor};
use data_encoding::BASE32_NOPAD;
use thiserror::Error;

use cryptiom_constants::shared::invites::MAX_INVITE_LEN;
pub use cryptiom_constants::shared::invites::SCHEME;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum InviteError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("malformed invite link")]
    BadLink,
    #[error("invite secret does not match")]
    BadSecret,
}

/// 128-bit random identifier of an invite.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct InviteId(pub [u8; 16]);

/// The 256-bit bearer secret. Whoever holds the link can present it.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteSecret(pub [u8; 32]);

impl std::fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InviteSecret(..)")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub guild_id: GuildId,
    pub invite_id: InviteId,
    pub issuer: AccountRef,
    pub issuer_device: DeviceId,
    /// Role ids granted on admission (each must rank below the issuer's highest role).
    pub roles: Vec<[u8; 16]>,
    /// 0 means unlimited.
    pub max_uses: u64,
    pub expires_at: UtcMicros,
    pub requires_approval: bool,
    pub secret_hash: [u8; 32],
    pub server_installation: InstallationId,
    /// `host:port`
    pub address: String,
    pub sig: [u8; 64],
    ext: Vec<(Value, Value)>,
}

pub struct NewInvite {
    pub guild_id: GuildId,
    pub issuer: AccountRef,
    pub roles: Vec<[u8; 16]>,
    pub max_uses: u64,
    pub expires_at: UtcMicros,
    pub requires_approval: bool,
    pub server_installation: InstallationId,
    pub address: String,
}

impl Invite {
    const KEYS: &'static [u64] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

    /// Creates and signs an invite with the issuing device's key; returns it with its secret.
    pub fn create(device: &SigningKey, new: NewInvite) -> Result<(Self, InviteSecret), InviteError> {
        let secret = InviteSecret(random::array()?);
        let mut invite = Self {
            guild_id: new.guild_id,
            invite_id: InviteId(random::array()?),
            issuer: new.issuer,
            issuer_device: device.verifying_key().device_id(),
            roles: new.roles,
            max_uses: new.max_uses,
            expires_at: new.expires_at,
            requires_approval: new.requires_approval,
            secret_hash: hash::sha256(&secret.0),
            server_installation: new.server_installation,
            address: new.address,
            sig: [0; 64],
            ext: vec![],
        };
        invite.sig = device.sign(V, Label::Invite, &invite.signing_body()).to_bytes();
        Ok((invite, secret))
    }

    fn unsigned(&self) -> Obj {
        Obj::new()
            .put(0, self.guild_id.as_bytes())
            .put(1, self.invite_id.0)
            .put(2, account_to_value(&self.issuer))
            .put(3, self.issuer_device.as_bytes())
            .put(4, Value::Array(self.roles.iter().map(|r| Value::Bytes(r.to_vec())).collect()))
            .put(5, self.max_uses)
            .put_int(6, self.expires_at.as_unix_micros())
            .put(7, self.requires_approval)
            .put(8, self.secret_hash)
            .put(9, self.server_installation.as_bytes())
            .put(10, self.address.as_str())
            .ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn to_value(&self) -> Value {
        self.unsigned().put(11, self.sig).build()
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InviteError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_INVITE_LEN)).map_err(WireError::from)?;
        Self::from_value(&v)
    }

    pub fn from_value(v: &Value) -> Result<Self, InviteError> {
        let r = Reader::new(v, Self::KEYS)?;
        let roles = r
            .array(4)?
            .iter()
            .map(|v| v.as_bytes().and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or(WireError::Field { key: 4, expected: "16-byte role ids" }))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            guild_id: GuildId::from_bytes(r.bytes_n(0)?),
            invite_id: InviteId(r.bytes_n(1)?),
            issuer: account_from_value(r.req(2)?, 2)?,
            issuer_device: DeviceId::from_bytes(r.bytes_n(3)?),
            roles,
            max_uses: r.u64(5)?,
            expires_at: UtcMicros::from_unix_micros(r.i64(6)?),
            requires_approval: r.bool(7)?,
            secret_hash: r.bytes_n(8)?,
            server_installation: InstallationId::from_bytes(r.bytes_n(9)?),
            address: r.text(10)?.to_owned(),
            sig: r.bytes_n(11)?,
            ext: r.ext(Self::KEYS),
        })
    }

    pub fn verify_signature(&self, issuer_device_key: &VerifyingKey) -> Result<(), InviteError> {
        issuer_device_key.verify(V, Label::Invite, &self.signing_body(), &Signature::from_bytes(self.sig))?;
        Ok(())
    }

    /// Constant-time check of a presented secret against the recorded hash.
    pub fn check_secret(&self, secret: &InviteSecret) -> Result<(), InviteError> {
        if kdf::ct_eq(&hash::sha256(&secret.0), &self.secret_hash) { Ok(()) } else { Err(InviteError::BadSecret) }
    }

    pub fn is_expired(&self, now: UtcMicros) -> bool {
        now >= self.expires_at
    }

    pub fn link(&self, secret: &InviteSecret) -> String {
        let b32 = |b: &[u8]| BASE32_NOPAD.encode(b).to_lowercase();
        format!(
            "{SCHEME}://join/{}/{}/{}/{}#{}",
            self.address,
            b32(self.server_installation.as_bytes()),
            b32(self.guild_id.as_bytes()),
            b32(&self.invite_id.0),
            b32(&secret.0)
        )
    }
}

/// What a client learns from a link before it has contacted the server. The installation id is
/// the trust anchor for a server it has never seen (RFC 0001 section 6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLink {
    pub address: String,
    pub installation: InstallationId,
    /// The guild the invite is for; the joiner needs it to address its admission.
    pub guild: GuildId,
    pub invite_id: InviteId,
    pub secret: InviteSecret,
}

pub fn parse_link(link: &str) -> Result<ParsedLink, InviteError> {
    let rest = link.strip_prefix(SCHEME).and_then(|r| r.strip_prefix("://join/")).ok_or(InviteError::BadLink)?;
    let (path, secret) = rest.split_once('#').ok_or(InviteError::BadLink)?;
    let parts: Vec<&str> = path.split('/').collect();
    let [address, installation, guild, invite_id] = parts.as_slice() else { return Err(InviteError::BadLink) };
    fn dec<const N: usize>(s: &str) -> Result<[u8; N], InviteError> {
        let b = BASE32_NOPAD.decode(s.to_uppercase().as_bytes()).map_err(|_| InviteError::BadLink)?;
        b.as_slice().try_into().map_err(|_| InviteError::BadLink)
    }
    if address.is_empty() {
        return Err(InviteError::BadLink);
    }
    Ok(ParsedLink {
        address: (*address).to_owned(),
        installation: InstallationId::from_bytes(dec(installation)?),
        guild: GuildId::from_bytes(dec(guild)?),
        invite_id: InviteId(dec(invite_id)?),
        secret: InviteSecret(dec(secret)?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{IssuerId, SubjectId};

    fn make() -> (SigningKey, Invite, InviteSecret) {
        let device = SigningKey::generate().unwrap();
        let (invite, secret) = Invite::create(
            &device,
            NewInvite {
                guild_id: GuildId::new_v7(),
                issuer: AccountRef::new(IssuerId::random(), SubjectId::random()),
                roles: vec![[7; 16]],
                max_uses: 3,
                expires_at: UtcMicros::from_unix_micros(1_000),
                requires_approval: false,
                server_installation: InstallationId::from_installation_key(b"srv"),
                address: "chat.example.org:7443".into(),
            },
        )
        .unwrap();
        (device, invite, secret)
    }

    #[test]
    fn sign_encode_verify() {
        let (device, invite, _) = make();
        let back = Invite::decode(&invite.encode()).unwrap();
        assert_eq!(back, invite);
        assert!(back.verify_signature(&device.verifying_key()).is_ok());
        assert!(back.verify_signature(&SigningKey::generate().unwrap().verifying_key()).is_err());
        let mut forged = back;
        forged.max_uses = 0;
        assert!(forged.verify_signature(&device.verifying_key()).is_err(), "cannot lift max_uses");
    }

    #[test]
    fn secret_is_checked_against_the_hash_only() {
        let (_, invite, secret) = make();
        assert!(invite.check_secret(&secret).is_ok());
        assert_eq!(invite.check_secret(&InviteSecret([0; 32])), Err(InviteError::BadSecret));
        assert!(!invite.encode().windows(32).any(|w| w == secret.0), "the secret is never in the invite");
    }

    #[test]
    fn expiry() {
        let (_, invite, _) = make();
        assert!(!invite.is_expired(UtcMicros::from_unix_micros(999)));
        assert!(invite.is_expired(UtcMicros::from_unix_micros(1_000)));
    }

    #[test]
    fn link_round_trip_and_rejection() {
        let (_, invite, secret) = make();
        let link = invite.link(&secret);
        assert!(link.starts_with("cryptiom://join/chat.example.org:7443/"));
        let p = parse_link(&link).unwrap();
        assert_eq!((p.invite_id, p.installation, p.secret.clone(), p.guild), (invite.invite_id, invite.server_installation, secret, invite.guild_id));
        assert_eq!(p.address, "chat.example.org:7443");
        for bad in ["", "http://join/a/b/c#d", "cryptiom://join/host/AAAA/BBBB/CCCC", "cryptiom://join//aa/bb#cc", "cryptiom://join/h/zz/yy#xx", &link.replace('#', "/")] {
            assert_eq!(parse_link(bad), Err(InviteError::BadLink), "{bad}");
        }
    }
}
