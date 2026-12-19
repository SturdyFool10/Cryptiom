//! What goes in a guild, channel or role `meta`: its name (sealed or plain), colour, bitrate and the server profile fields, and back.

use super::*;

pub(super) fn name_meta(name: &str) -> Vec<u8> {
    cbor::to_bytes(&Obj::new().put(0, name).build())
}

/// A voice channel's name and, when they have been set, the bitrate everyone in its call sends at (key 1, kilobits per second) and whether lossless voice is
/// allowed in it (key 2); what is not set is left out.
pub(super) fn voice_meta(name: &str, kbps: u32, lossless: bool) -> Vec<u8> {
    let obj = Obj::new().put(0, name);
    let obj = if kbps == 0 { obj } else { obj.put(1, u64::from(kbps)) };
    cbor::to_bytes(&if lossless { obj.put(2, 1u64) } else { obj }.build())
}

pub(super) fn meta_lossless(meta: &[u8]) -> bool {
    cbor::decode(meta, cbor::Limits::new(1024)).ok().and_then(|v| v.get(2).and_then(Value::as_u64)).is_some_and(|n| n != 0)
}

pub(super) fn meta_bitrate(meta: &[u8]) -> u32 {
    cbor::decode(meta, cbor::Limits::new(1024)).ok().and_then(|v| v.get(1).and_then(Value::as_u64)).map_or(0, |k| u32::try_from(k).unwrap_or(0).min(cryptiom_client_model::audio::MAX_KBPS))
}

/// A role's name and, when it has one, the color its holders' names are drawn in (`0xRRGGBB`; none is left out).
pub(super) fn role_meta(name: &str, color: u32) -> Vec<u8> {
    let obj = Obj::new().put(0, name);
    cbor::to_bytes(&if color == 0 { obj } else { obj.put(1, u64::from(color)) }.build())
}

pub(super) fn meta_color(meta: &[u8]) -> u32 {
    cbor::decode(meta, cbor::Limits::new(1024)).ok().and_then(|v| v.get(1).and_then(Value::as_u64)).map_or(0, |c| (c & 0xFF_FFFF) as u32)
}

pub(super) fn profile_meta(p: &ServerProfile) -> Vec<u8> {
    let mut o = Obj::new().put(0, p.name.as_str());
    if !p.description.is_empty() {
        o = o.put(1, p.description.as_str());
    }
    if !p.traits.is_empty() {
        o = o.put(2, Value::Array(p.traits.iter().map(|t| Value::Text(t.clone())).collect()));
    }
    if let Some(n) = p.default_notify {
        o = o.put(3, u64::from(n));
    }
    cbor::to_bytes(&o.build())
}

pub(super) fn meta_profile(meta: &[u8]) -> ServerProfile {
    let Ok(v) = cbor::decode(meta, cbor::Limits::new(4096)) else { return ServerProfile::default() };
    ServerProfile {
        name: v.get(0).and_then(Value::as_text).map(str::to_owned).unwrap_or_default(),
        description: v.get(1).and_then(Value::as_text).map(|d| d.chars().take(MAX_SERVER_DESCRIPTION).collect()).unwrap_or_default(),
        traits: match v.get(2) {
            Some(Value::Array(a)) => a.iter().filter_map(|t| t.as_text().map(|t| t.chars().take(MAX_SERVER_TRAIT).collect::<String>())).take(MAX_SERVER_TRAITS).collect(),
            _ => Vec::new(),
        },
        default_notify: v.get(3).and_then(Value::as_u64).and_then(|n| u8::try_from(n).ok()).filter(|n| *n <= 2),
    }
}

pub(super) fn meta_name(meta: &[u8]) -> String {
    cbor::decode(meta, cbor::Limits::new(1024))
        .ok()
        .and_then(|v| v.get(0).and_then(Value::as_text).map(str::to_owned))
        .unwrap_or_default()
}

/// A channel's overwrites as the window shows them (hex ids).
pub(super) fn overwrite_snaps(list: &[cryptiom_guild_state::Overwrite]) -> Vec<cryptiom_client_model::app::OverwriteSnap> {
    use cryptiom_client_model::app::{OverwriteSnap, OverwriteWho};
    use cryptiom_guild_state::OverwriteTarget;
    list.iter()
        .map(|o| OverwriteSnap {
            who: match o.target {
                OverwriteTarget::Everyone => OverwriteWho::Everyone,
                OverwriteTarget::Role(id) => OverwriteWho::Role(hex(&id)),
                OverwriteTarget::Member(a) => OverwriteWho::Member(Client::peer_hex(&a)),
            },
            allow: o.allow.bits(),
            deny: o.deny.bits(),
        })
        .collect()
}

/// What the window says a channel allows and denies, as overwrites; unknown permission bits or ids are refused. Parties with nothing set are left out.
pub(super) fn overwrites_from(list: &[cryptiom_client_model::app::OverwriteSnap]) -> Result<Vec<cryptiom_guild_state::Overwrite>> {
    use cryptiom_client_model::app::OverwriteWho;
    use cryptiom_guild_state::OverwriteTarget;
    let mut out = Vec::new();
    for o in list.iter().filter(|o| o.allow != 0 || o.deny != 0) {
        let target = match &o.who {
            OverwriteWho::Everyone => OverwriteTarget::Everyone,
            OverwriteWho::Role(id) => OverwriteTarget::Role(unhex(id)?),
            OverwriteWho::Member(a) => OverwriteTarget::Member(Client::peer_from_hex(a)?),
        };
        let allow = Permissions::from_wire(o.allow).ok_or_else(|| local("unknown permission"))?;
        // What is both allowed and denied is denied: the two columns cannot contradict each other.
        let deny = Permissions::from_wire(o.deny).ok_or_else(|| local("unknown permission"))?;
        out.push(cryptiom_guild_state::Overwrite { target, allow: allow - deny, deny });
    }
    Ok(out)
}
