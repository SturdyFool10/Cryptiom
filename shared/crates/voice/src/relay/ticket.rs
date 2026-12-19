//! The ticket that lets a participant onto the relay, and the datagram that ends a session.

use super::*;

/// A call is identified by guild and channel.
pub type Room = ([u8; 16], [u8; 16]);

/// How long a revoke datagram is good for (microseconds either side of the relay's clock).
pub(super) const REVOKE_VALID_MICROS: u64 = 30_000_000;

/// The datagram a guild server sends a relay to end one participant's session at once (see `Relay::revoke`).
pub fn revoke_datagram(guild_key: &SigningKey, room: Room, participant: u32, now: UtcMicros) -> Vec<u8> {
    let signer = guild_key.verifying_key().to_bytes();
    let body = [signer.as_slice(), &now.as_unix_micros().to_be_bytes(), &room.0, &room.1, &participant.to_be_bytes()].concat();
    let sig = guild_key.sign(V, Label::MediaRevoke, &body);
    [[WIRE_VERSION, Kind::Revoke as u8].as_slice(), &body, &sig.to_bytes()].concat()
}

/// What the guild server grants one participant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaTicket {
    pub room: Room,
    /// Small number naming this participant in the room; other participants see it on each packet.
    pub participant: u32,
    /// HELLO must arrive before this.
    pub join_by: UtcMicros,
    pub session_key: [u8; 32],
    /// One-use: the relay remembers it until it expires.
    pub ticket_id: [u8; 16],
    /// May transmit. Listeners (and stage audience) get a ticket that only receives.
    pub send: bool,
    /// May receive. A participant a moderator deafened gets a ticket that never has anything forwarded to it.
    pub recv: bool,
    /// The session ends here; the client renews with a fresh ticket (which re-checks it still belongs in the call).
    pub session_until: UtcMicros,
}

impl MediaTicket {
    pub fn new(room: Room, participant: u32, join_by: UtcMicros, send: bool, session_until: UtcMicros) -> Result<Self, cryptiom_crypto_suite::CryptoError> {
        Ok(Self { room, participant, join_by, session_key: random::array()?, ticket_id: random::array()?, send, recv: true, session_until })
    }

    /// The same ticket, for someone who may not receive.
    pub fn without_receiving(mut self) -> Self {
        self.recv = false;
        self
    }

    pub(super) fn body(&self, signer: &VerifyingKey) -> Obj {
        let o = Obj::new().put(0, 1u64).put(1, self.room.0).put(2, self.room.1).put(3, self.participant).put_int(4, self.join_by.as_unix_micros()).put(5, self.session_key).put(6, self.ticket_id).put(7, signer.to_bytes()).put(8, self.send).put_int(9, self.session_until.as_unix_micros());
        // Left out when the ticket may receive, so an ordinary ticket is as it always was.
        if self.recv { o } else { o.put(11, false) }
    }

    /// Signs with the guild server's installation key and seals to the relay's public key.
    pub fn seal(&self, guild_key: &SigningKey, relay: &HpkePublicKey) -> Result<Vec<u8>, cryptiom_crypto_suite::CryptoError> {
        let signer = guild_key.verifying_key();
        let body = cbor::to_bytes(&self.body(&signer).build());
        let sig = guild_key.sign(V, Label::MediaTicket, &body);
        let plain = cbor::to_bytes(&self.body(&signer).put(10, sig.to_bytes()).build());
        let sealed = hpke::seal(relay, HPKE_INFO, b"", &plain)?;
        Ok([sealed.enc.to_vec(), sealed.ciphertext].concat())
    }

    /// Opens a ticket and checks its signature (by the key it names; the caller checks that key is trusted).
    pub fn open(relay: &HpkeSecretKey, bytes: &[u8]) -> Result<(Self, VerifyingKey), RelayError> {
        if bytes.len() < hpke::ENC_LEN + 16 || bytes.len() > MAX_TICKET {
            return Err(RelayError::BadTicket);
        }
        let (enc, ciphertext) = bytes.split_first_chunk::<{ hpke::ENC_LEN }>().ok_or(RelayError::BadTicket)?;
        let sealed = Sealed { enc: *enc, ciphertext: ciphertext.to_vec() };
        let plain = hpke::open(relay, HPKE_INFO, b"", &sealed).map_err(|_| RelayError::BadTicket)?;
        let v = cbor::decode(&plain, cbor::Limits::new(1024)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])?;
        if r.u64(0)? != 1 {
            return Err(RelayError::BadTicket);
        }
        let signer = VerifyingKey::from_bytes(&r.bytes_n(7)?).map_err(|_| RelayError::BadTicket)?;
        let t = Self {
            room: (r.bytes_n(1)?, r.bytes_n(2)?),
            participant: u32::try_from(r.u64(3)?).map_err(|_| RelayError::BadTicket)?,
            join_by: UtcMicros::from_unix_micros(r.i64(4)?),
            session_key: r.bytes_n(5)?,
            ticket_id: r.bytes_n(6)?,
            send: r.bool(8)?,
            recv: r.get(11).is_none_or(|v| !matches!(v, cbor::Value::Bool(false))),
            session_until: UtcMicros::from_unix_micros(r.i64(9)?),
        };
        let body = cbor::encode(&t.body(&signer).build()).map_err(WireError::from)?;
        signer.verify(V, Label::MediaTicket, &body, &Signature::from_bytes(r.bytes_n(10)?)).map_err(|_| RelayError::BadTicket)?;
        Ok((t, signer))
    }
}
