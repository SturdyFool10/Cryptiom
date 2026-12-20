//! Profile cards: what a person chooses to show others in a server (display name, status line, about text, color,
//! avatar).
//!
//! A card is signed by the device that publishes it, with the same device keys that sign messages, so the server can store and
//! pass it along but cannot write one in someone's name: a receiver checks the signature against the author's key log and
//! drops a card that fails. Cards are not encrypted (the server can read them, as it can read names and the channel list).

use std::collections::{HashMap, HashSet};

use cryptiom_core::{AccountRef, DeviceId};
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_crypto_suite::sign::{Signature, SigningKey};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION, Reader, cbor};
use serde::{Deserialize, Serialize};

use crate::peers::PeerKeys;
use crate::{ClientError, Result};

pub use cryptiom_constants::frontend::client::card::MAX_NAME;
pub use cryptiom_constants::frontend::client::card::MAX_STATUS;
pub use cryptiom_constants::frontend::client::card::MAX_ABOUT;
pub use cryptiom_constants::frontend::client::card::MAX_CLAN_TAG;
pub use cryptiom_constants::frontend::client::card::MAX_AVATAR;

/// What you chose to show: kept in your encrypted profile and published to every server you are in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    pub display_name: String,
    pub status_text: String,
    pub about: String,
    /// 0xRRGGBB, or 0 to let the app pick one from the account.
    pub accent: u32,
    /// A short calling card (up to [`MAX_CLAN_TAG`] letters or digits) shown beside the name; empty for none.
    #[serde(default)]
    pub clan_tag: String,
}

/// Your card with its picture.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCard {
    #[serde(default)]
    pub card: Card,
    /// The picture file as chosen (PNG, JPEG, GIF or WebP), base64 in the saved profile.
    #[serde(default, with = "opt_b64")]
    pub avatar: Option<Vec<u8>>,
}

mod opt_b64 {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;

    pub fn serialize<S: serde::Serializer>(b: &Option<Vec<u8>>, s: S) -> std::result::Result<S::Ok, S::Error> {
        match b {
            Some(b) => s.serialize_some(&B64.encode(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Vec<u8>>, D::Error> {
        let s: Option<String> = serde::Deserialize::deserialize(d)?;
        s.map(|s| B64.decode(s).map_err(serde::de::Error::custom)).transpose()
    }
}

/// Someone else's card, as verified, for display.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CardView {
    pub card: Card,
    /// Hex of the avatar's hash; the picture is fetched separately.
    pub avatar: Option<String>,
}

/// The id of an avatar: the first 16 bytes of its SHA-256.
pub fn avatar_hash(bytes: &[u8]) -> [u8; 16] {
    cryptiom_core::prefix(&sha256(bytes))
}

fn check_len(what: &str, text: &str, max: usize) -> Result<()> {
    let n = text.chars().count();
    if n > max {
        return Err(ClientError::Local(format!("{what} may be at most {max} characters; yours is {n}")));
    }
    Ok(())
}

impl Card {
    /// Refuses a card with a field that is too long, saying which.
    pub fn check(&self) -> Result<()> {
        check_len("a display name", &self.display_name, MAX_NAME)?;
        check_len("a status line", &self.status_text, MAX_STATUS)?;
        check_len("the about text", &self.about, MAX_ABOUT)?;
        if self.clan_tag.chars().count() > MAX_CLAN_TAG || !self.clan_tag.chars().all(char::is_alphanumeric) {
            return Err(ClientError::Local(format!("a clan tag is at most {MAX_CLAN_TAG} letters or digits")));
        }
        if self.accent > 0xFF_FFFF {
            return Err(ClientError::Local("a color is six hex digits (RRGGBB)".into()));
        }
        Ok(())
    }

    fn fields(&self, avatar: Option<[u8; 16]>, sent_at: i64) -> Vec<u8> {
        cbor::to_bytes(
            &Obj::new()
                .put(0, self.display_name.as_str())
                .put(1, self.status_text.as_str())
                .put(2, self.about.as_str())
                .put(4, u64::from(self.accent))
                .put_opt(5, avatar.map(|h| h.to_vec()))
                .put_int(6, sent_at)
                // Left out when empty, so a card without one is the same bytes as before there were tags.
                .put_opt(7, (!self.clan_tag.is_empty()).then(|| self.clan_tag.as_str()))
                .build(),
        )
    }

    /// Canonical CBOR fields for a guild persona. The containing guild event supplies the author signature.
    pub fn encode_persona(&self, avatar: Option<[u8; 16]>) -> Vec<u8> {
        cbor::to_bytes(&Obj::new().put(0, self.display_name.as_str()).put(1, self.status_text.as_str()).put(2, self.about.as_str()).put(4, u64::from(self.accent)).put_opt(5, avatar.map(|h| h.to_vec())).put_opt(7, (!self.clan_tag.is_empty()).then(|| self.clan_tag.as_str())).build())
    }

    /// Decodes and validates canonical guild persona fields.
    pub fn decode_persona(bytes: &[u8]) -> Option<(Self, Option<[u8; 16]>)> {
        let value = cbor::decode(bytes, cbor::Limits::new(4096)).ok()?;
        let fields = Reader::new(&value, &[0, 1, 2, 4, 5, 7]).ok()?;
        let card = Self {
            display_name: fields.text(0).ok()?.to_owned(),
            status_text: fields.text(1).ok()?.to_owned(),
            about: fields.text(2).ok()?.to_owned(),
            accent: u32::try_from(fields.u64(4).ok()?).ok()?,
            clan_tag: fields.opt_text(7).ok()?.map(str::to_owned).unwrap_or_default(),
        };
        card.check().ok()?;
        Some((card, fields.opt_bytes_n::<16>(5).ok()?))
    }

    /// The card as published: its fields and the device signature over them.
    pub fn sign(&self, avatar: Option<[u8; 16]>, sent_at: i64, device: &SigningKey, device_id: &DeviceId) -> Vec<u8> {
        let fields = self.fields(avatar, sent_at);
        let sig = device.sign(PROTOCOL_VERSION, Label::ProfileCard, &fields);
        cbor::to_bytes(&Obj::new().put(0, fields.as_slice()).put(1, device_id.as_bytes()).put(2, sig.to_bytes().as_slice()).build())
    }

    /// Reads a published card and checks it: the signing device must be one the author's key log lists, and the signature must
    /// cover the fields. Returns the card, its avatar id and when it was sent, or `None` for anything that does not check out.
    pub fn open(bytes: &[u8], author: &AccountRef, peers: &PeerKeys) -> Option<(Card, Option<[u8; 16]>, i64)> {
        let outer = cbor::decode(bytes, cbor::Limits::new(8 * 1024)).ok()?;
        let r = Reader::new(&outer, &[0, 1, 2]).ok()?;
        let (fields, device, sig) = (r.bytes(0).ok()?, DeviceId::from_bytes(r.bytes_n(1).ok()?), Signature::from_bytes(r.bytes_n(2).ok()?));
        let key = peers.device_key_for(author, &device)?;
        key.verify(PROTOCOL_VERSION, Label::ProfileCard, fields, &sig).ok()?;
        let v = cbor::decode(fields, cbor::Limits::new(8 * 1024)).ok()?;
        let f = Reader::new(&v, &[0, 1, 2, 4, 5, 6, 7]).ok()?;
        let card = Card { display_name: f.text(0).ok()?.to_owned(), status_text: f.text(1).ok()?.to_owned(), about: f.text(2).ok()?.to_owned(), accent: u32::try_from(f.u64(4).ok()?).ok()?, clan_tag: f.opt_text(7).ok()?.map(str::to_owned).unwrap_or_default() };
        // A signed card can still be absurd; the same limits apply on the way in.
        card.check().ok()?;
        Some((card, f.opt_bytes_n::<16>(5).ok()?, f.i64(6).ok()?))
    }
}

/// What the client keeps about other people's cards between polls.
#[derive(Default)]
pub struct Cards {
    /// Verified cards by account hex, newest wins.
    pub(crate) seen: HashMap<String, (CardView, i64)>,
    /// Avatar pictures by hash hex.
    pub(crate) avatars: HashMap<String, Vec<u8>>,
    /// Avatars fetched but not yet handed to the interface.
    pub(crate) fresh_avatars: Vec<String>,
    /// Our card changed (or a server is new to us) and must be published at the next beat.
    pub(crate) dirty: bool,
    pub(crate) published_to: HashSet<[u8; 16]>,
    /// The guilds our card went to sealed (one published before the guild had a key is sent again once it has).
    pub(crate) published_sealed: HashSet<[u8; 16]>,
    /// When each guild's cards were last looked for between beats.
    pub(crate) last_look: HashMap<[u8; 16], std::time::Instant>,
}

/// Whether these bytes look like a picture the interface can draw.
pub fn looks_like_image(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x89, b'P', b'N', b'G']) || bytes.starts_with(&[0xFF, 0xD8, 0xFF]) || bytes.starts_with(b"GIF8") || (bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP".as_slice()))
}

#[cfg(test)]
mod persona_tests {
    use super::*;

    #[test]
    fn persona_fields_round_trip_and_apply_card_limits() {
        let card = Card { display_name: "Local fox".into(), status_text: "on this server".into(), about: "persona".into(), accent: 0x12_3456, clan_tag: "FOX".into() };
        assert_eq!(Card::decode_persona(&card.encode_persona(Some([7; 16]))), Some((card, Some([7; 16]))));
        let too_long = Card { display_name: "x".repeat(MAX_NAME + 1), ..Card::default() };
        assert!(Card::decode_persona(&too_long.encode_persona(None)).is_none());
        // A tag is up to six letters or digits, nothing else.
        for bad in ["SEVENTY", "A B", "X!", "<b>"] {
            assert!(Card { clan_tag: bad.into(), ..Card::default() }.check().is_err(), "{bad}");
        }
        assert!(Card { clan_tag: "ABC123".into(), ..Card::default() }.check().is_ok());
        assert!(Card::decode_persona(&Card { clan_tag: "SEVENTY".into(), ..Card::default() }.encode_persona(None)).is_none());
    }
}
