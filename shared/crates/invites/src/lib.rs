//! Invite capabilities and join links.
//!
//! RFC 0001 section 9.3. An invite is signed in advance by a member holding CREATE_INVITE, so
//! admission works while every admin is offline. The secret travels only in the link's fragment; the
//! log stores its hash. Counting admissions against `max_uses` is done by `guild-state`.

use shared_core::{AccountRef, DeviceId, GuildId, InstallationId, UtcMicros};
use crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use crypto_suite::{CryptoError, hash, kdf, random};
use wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, account_from_value, account_to_value, cbor};
use data_encoding::BASE32_NOPAD;
use thiserror::Error;

use constants::shared::invites::{DEFAULT_PORT, MAX_INVITE_LEN};
use crypto_suite::aead::{self, AeadKey};
pub use constants::shared::invites::SCHEME;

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
    #[error("that is not an invite code: {0}")]
    BadCode(&'static str),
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
    /// For a coded invite (see [`InviteCode`]): the commitment that makes the code vouch for everything in this invite, so a link needs no more than the code.
    pub pin: Option<[u8; 32]>,
    /// What the guild looks like to someone holding the link, sealed under a key only the code gives (see [`InviteCode::preview_key`]).
    pub preview: Option<Vec<u8>>,
    /// Where a newcomer with no account makes one: the inviter's home realm (its address and installation id).
    pub home: Option<(String, InstallationId)>,
    ext: Vec<(Value, Value)>,
}

/// What a coded invite can carry beyond the basics.
#[derive(Clone, Debug, Default)]
pub struct InviteExtras {
    /// Plain bytes the code's holders can read and the server cannot (the guild's name, for the invite page).
    pub preview: Option<Vec<u8>>,
    pub home: Option<(String, InstallationId)>,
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
    const KEYS: &'static [u64] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    /// Creates and signs an invite with the issuing device's key; returns it with its secret. The invite is made from a fresh code (see
    /// [`Invite::create_coded`]) that is not kept, so no short link can be made for it.
    pub fn create(device: &SigningKey, new: NewInvite) -> Result<(Self, InviteSecret), InviteError> {
        let (invite, code) = Self::create_coded(device, new, InviteExtras::default())?;
        Ok((invite, code.secret()))
    }

    /// Creates and signs an invite whose id, secret and pin all come from one short code, which is what a person types. Returns it with the code.
    pub fn create_coded(device: &SigningKey, new: NewInvite, extras: InviteExtras) -> Result<(Self, InviteCode), InviteError> {
        let code = InviteCode::random()?;
        let id = code.id();
        let mut invite = Self {
            guild_id: new.guild_id,
            invite_id: id,
            issuer: new.issuer,
            issuer_device: device.verifying_key().device_id(),
            roles: new.roles,
            max_uses: new.max_uses,
            expires_at: new.expires_at,
            requires_approval: new.requires_approval,
            secret_hash: hash::sha256(&code.secret().0),
            server_installation: new.server_installation,
            address: new.address,
            sig: [0; 64],
            pin: None,
            preview: None,
            home: extras.home,
            ext: vec![],
        };
        invite.pin = Some(invite.expected_pin(&code));
        invite.preview = extras.preview.map(|p| code.seal_preview(&invite.guild_id, &p)).transpose()?;
        invite.sig = device.sign(V, Label::Invite, &invite.signing_body()).to_bytes();
        Ok((invite, code))
    }

    fn expected_pin(&self, code: &InviteCode) -> [u8; 32] {
        let home_addr = self.home.as_ref().map(|(a, _)| a.as_bytes()).unwrap_or_default();
        let home_id = self.home.as_ref().map(|(_, i)| i.as_bytes().as_slice()).unwrap_or_default();
        hash::sha256_parts(&[b"cryptiom invite pin v1", &code.pin_key(), self.guild_id.as_bytes(), self.server_installation.as_bytes(), &(home_addr.len() as u32).to_be_bytes(), home_addr, home_id])
    }

    /// Whether `code` is the one this invite was made from, and the invite says what the code vouches for: its id, the proof it will accept, and the guild, server and
    /// realm it names. This is what lets a link be nothing but a code and a host name: a server that was never trusted cannot make an invite this passes without the code.
    pub fn check_code(&self, code: &InviteCode) -> Result<(), InviteError> {
        let pin = self.pin.ok_or(InviteError::BadSecret)?;
        if self.invite_id == code.id() && kdf::ct_eq(&pin, &self.expected_pin(code)) && kdf::ct_eq(&hash::sha256(&code.secret().0), &self.secret_hash) {
            Ok(())
        } else {
            Err(InviteError::BadSecret)
        }
    }

    /// What the guild shows to someone holding the code: the preview, opened. `None` if there is none or the code does not open it.
    pub fn open_preview(&self, code: &InviteCode) -> Option<Vec<u8>> {
        let sealed = self.preview.as_ref()?;
        let key = AeadKey::from_bytes(code.preview_key());
        aead::open(&key, &[0; aead::NONCE_LEN], &preview_aad(&self.guild_id), sealed).ok()
    }

    /// The text to give someone: the server's address (every address it has, if it has several, each without the usual port) and the code.
    pub fn short_link(&self, code: &InviteCode) -> String {
        let default = format!(":{DEFAULT_PORT}");
        let hosts: Vec<&str> = self.address.split(',').map(str::trim).filter(|a| !a.is_empty()).map(|a| a.strip_suffix(default.as_str()).unwrap_or(a)).collect();
        format!("{}/{}", hosts.join(","), code.text())
    }

    /// The fields in key order (a map that went through the wire comes back sorted, and must compare equal), with the signature at key 11 when it is wanted.
    fn fields(&self, sig: Option<[u8; 64]>) -> Obj {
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
            .put_opt(11, sig)
            .put_opt(12, self.pin)
            .put_opt(13, self.preview.clone())
            .put_opt(14, self.home.as_ref().map(|(a, _)| a.as_str()))
            .put_opt(15, self.home.as_ref().map(|(_, i)| i.as_bytes()))
            .ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.fields(None).build())
    }

    pub fn to_value(&self) -> Value {
        self.fields(Some(self.sig)).build()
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
            pin: r.opt_bytes_n(12)?,
            preview: r.opt_bytes(13)?.map(<[u8]>::to_vec),
            home: match (r.opt_text(14)?, r.opt_bytes_n(15)?) {
                (Some(a), Some(i)) => Some((a.to_owned(), InstallationId::from_bytes(i))),
                (None, None) => None,
                _ => return Err(WireError::Field { key: 14, expected: "a home realm address with its installation id" }.into()),
            },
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

const CODE_BYTES: usize = 13;
const CODE_CHARS: usize = 20;
/// Crockford's base32: no I, L, O or U, so nothing is mistaken for a digit or another letter.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_SALT: &[u8] = b"cryptiom invite code v1";

fn preview_aad(guild: &GuildId) -> Vec<u8> {
    [b"cryptiom invite preview v1".as_slice(), guild.as_bytes()].concat()
}

/// The 100 random bits a person types to join: everything else about an invite (its id, the proof the guild checks, the pin that vouches for the server, the key to
/// its preview) is derived from it. Written as seven characters, a dash, seven, a dash and seven (twenty of the code and one that catches a typo), in a
/// case-insensitive alphabet where `O` reads as `0` and `I` or `L` as `1`.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteCode([u8; CODE_BYTES]);

impl std::fmt::Debug for InviteCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InviteCode(..)")
    }
}

impl InviteCode {
    pub fn random() -> Result<Self, CryptoError> {
        let mut b: [u8; CODE_BYTES] = random::array()?;
        if let Some(first) = b.first_mut() {
            *first &= 0x0F;
        }
        Ok(Self(b))
    }

    fn value(&self) -> u128 {
        let mut full = [0u8; 16];
        if let Some(tail) = full.get_mut(16 - CODE_BYTES..) {
            tail.copy_from_slice(&self.0);
        }
        u128::from_be_bytes(full)
    }

    fn derive(&self, info: &[u8]) -> [u8; 32] {
        kdf::derive32(CODE_SALT, &self.0, info)
    }

    /// The invite's id in the guild log (the server looks the invite up by it).
    pub fn id(&self) -> InviteId {
        let d = self.derive(b"id");
        let mut id = [0u8; 16];
        id.copy_from_slice(d.get(..16).unwrap_or_default());
        InviteId(id)
    }

    /// What goes in the admission event; the invite holds only its hash.
    pub fn secret(&self) -> InviteSecret {
        InviteSecret(self.derive(b"proof"))
    }

    fn pin_key(&self) -> [u8; 32] {
        self.derive(b"pin")
    }

    fn preview_key(&self) -> [u8; 32] {
        self.derive(b"preview")
    }

    fn seal_preview(&self, guild: &GuildId, plain: &[u8]) -> Result<Vec<u8>, CryptoError> {
        aead::seal(&AeadKey::from_bytes(self.preview_key()), &[0; aead::NONCE_LEN], &preview_aad(guild), plain)
    }

    fn check_char(chars: &[u8]) -> u8 {
        let sum: usize = chars.iter().enumerate().map(|(i, c)| usize::from(*c) * (i + 1)).sum();
        (sum % 31) as u8
    }

    /// `XXXXXXX-XXXXXXX-XXXXXXX`.
    pub fn text(&self) -> String {
        let v = self.value();
        let mut vals: Vec<u8> = (0..CODE_CHARS).map(|i| ((v >> (5 * (CODE_CHARS - 1 - i))) & 31) as u8).collect();
        vals.push(Self::check_char(&vals));
        let chars: Vec<char> = vals.iter().map(|n| char::from(*ALPHABET.get(usize::from(*n)).unwrap_or(&b'0'))).collect();
        chars.chunks(7).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-")
    }

    /// Reads what a person typed: any case, dashes and spaces anywhere, `O` for `0`, `I` or `L` for `1`.
    pub fn parse(text: &str) -> Result<Self, InviteError> {
        let mut vals = Vec::with_capacity(CODE_CHARS + 1);
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            let n = ALPHABET.iter().position(|a| char::from(*a) == c).ok_or(InviteError::BadCode("it has a character that cannot be in a code"))?;
            vals.push(n as u8);
        }
        if vals.len() != CODE_CHARS + 1 {
            return Err(InviteError::BadCode("it is not 21 characters long"));
        }
        let (code, check) = vals.split_at(CODE_CHARS);
        if check.first() != Some(&Self::check_char(code)) {
            return Err(InviteError::BadCode("a character was mistyped"));
        }
        let v = code.iter().fold(0u128, |acc, n| (acc << 5) | u128::from(*n));
        let mut bytes = [0u8; CODE_BYTES];
        bytes.copy_from_slice(v.to_be_bytes().get(16 - CODE_BYTES..).unwrap_or_default());
        Ok(Self(bytes))
    }
}

/// A short link: a host and a code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortLink {
    /// `host:port`, the port filled in when the link left it out.
    pub address: String,
    pub code: InviteCode,
}

/// Reads `host/CODE`, `host:port/CODE` or either behind `cryptiom://`. `Err` for anything else, including the long forms (`cryptiom://join/..`, `cryptiom://share/..`).
pub fn parse_short_link(link: &str) -> Result<ShortLink, InviteError> {
    let t = link.trim();
    let t = t.strip_prefix(SCHEME).and_then(|r| r.strip_prefix("://")).unwrap_or(t);
    if t.starts_with("join/") || t.starts_with("share/") {
        return Err(InviteError::BadLink);
    }
    let (host, code) = t.rsplit_once('/').ok_or(InviteError::BadLink)?;
    let host = host.trim().trim_end_matches('/');
    if host.is_empty() || host.contains(char::is_whitespace) || host.contains('/') {
        return Err(InviteError::BadLink);
    }
    // Several addresses are separated by commas; each may leave out the usual port.
    let with_port = |h: &str| {
        let has_port = h.rsplit_once(':').is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        if has_port { h.to_owned() } else { format!("{h}:{DEFAULT_PORT}") }
    };
    let hosts: Vec<String> = host.split(',').map(str::trim).filter(|h| !h.is_empty()).map(with_port).collect();
    if hosts.is_empty() {
        return Err(InviteError::BadLink);
    }
    let address = hosts.join(",");
    Ok(ShortLink { address, code: InviteCode::parse(code)? })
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
mod tests;
