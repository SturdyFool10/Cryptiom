//! What goes in a guild, channel or role `meta`: its name (sealed or plain), colour, bitrate and the server profile fields, and back.

use super::*;
use cryptiom_client_model::app::{MAX_SCALE, BLOOM_MAX, BLOOM_USUAL, MAX_SPEED, Motion, NameGradient, clean_bloom};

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

/// What a role gives the names of the people who hold it, besides its name: a color (`0xRRGGBB`; none is left out), or a gradient that moves along the name (key 2 the
/// colors, 5 where they sit, 6 the angle, 8 how it moves, 9 how fast; the first color is the color too), a glow around the name and whether its members are listed apart
/// (the flags, key 3: bit 0 glow, bit 1 listed apart), and an icon after the name (key 4: the hash of one of the server's custom emoji, which can be animated and
/// see-through). What is not set is left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoleLook {
    pub color: u32,
    pub gradient: NameGradient,
    /// How strongly the name glows, in percent of the usual glow; 0 is no glow (key 10 when it is not the usual).
    pub bloom: u8,
    pub hoist: bool,
    pub icon: String,
}

impl RoleLook {
    /// The look with what cannot be kept taken out: a gradient is kept to what can be drawn (see [`NameGradient::clean`]) and its first color is the color, colors are six
    /// hex digits, an icon is a hash.
    pub fn clean(&self) -> Self {
        let gradient = self.gradient.clean();
        let color = if let Some(first) = gradient.colors.first() { *first } else { self.color & 0xFF_FFFF };
        let icon = if self.icon.len() == 64 && self.icon.bytes().all(|b| b.is_ascii_hexdigit()) { self.icon.to_lowercase() } else { String::new() };
        Self { color, gradient, bloom: if color != 0 { clean_bloom(self.bloom) } else { 0 }, hoist: self.hoist, icon }
    }
}

pub(super) fn role_meta(name: &str, look: &RoleLook) -> Vec<u8> {
    let look = look.clean();
    let mut obj = Obj::new().put(0, name);
    if look.color != 0 {
        obj = obj.put(1, u64::from(look.color));
    }
    let g = &look.gradient;
    if g.is_set() {
        obj = obj.put(2, Value::Array(g.colors.iter().map(|c| Value::from(u64::from(*c))).collect()));
        if !g.positions.is_empty() {
            obj = obj.put(5, Value::Array(g.positions.iter().map(|p| Value::from(u64::from(*p))).collect()));
        }
        // What is the usual is left out, so a role that never set it has the same bytes as one that set the usual.
        let usual = NameGradient::default();
        if g.angle != usual.angle {
            obj = obj.put(6, u64::from(g.angle));
        }
        if g.motion != usual.motion {
            obj = obj.put(8, u64::from(g.motion.to_u8()));
        }
        if g.speed != usual.speed {
            obj = obj.put(9, u64::from(g.speed));
        }
        if g.scale != usual.scale {
            obj = obj.put(11, u64::from(g.scale));
        }
        if g.offset != usual.offset {
            obj = obj.put(12, u64::from(g.offset));
        }
        if let Some(flow) = g.flow {
            obj = obj.put(13, u64::from(flow));
        }
    }
    let flags = u64::from(look.bloom != 0) | (u64::from(look.hoist) << 1);
    if flags != 0 {
        obj = obj.put(3, flags);
    }
    if !look.icon.is_empty() {
        obj = obj.put(4, look.icon.as_str());
    }
    if look.bloom != 0 && look.bloom != BLOOM_USUAL {
        obj = obj.put(10, u64::from(look.bloom));
    }
    cbor::to_bytes(&obj.build())
}

pub(super) fn meta_color(meta: &[u8]) -> u32 {
    cbor::decode(meta, cbor::Limits::new(1024)).ok().and_then(|v| v.get(1).and_then(Value::as_u64)).map_or(0, |c| (c & 0xFF_FFFF) as u32)
}

/// A role's color, gradient, glow, icon and whether its members are listed apart, as they were written (and cleaned again, so a role made by something that did not mind
/// the limits cannot get past them).
pub(super) fn meta_look(meta: &[u8]) -> RoleLook {
    let Ok(v) = cbor::decode(meta, cbor::Limits::new(2048)) else { return RoleLook::default() };
    let numbers = |key: u64| -> Vec<u64> {
        match v.get(key) {
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_u64).collect(),
            _ => Vec::new(),
        }
    };
    let usual = NameGradient::default();
    let flags = v.get(3).and_then(Value::as_u64).unwrap_or(0);
    RoleLook {
        color: meta_color(meta),
        gradient: NameGradient {
            colors: numbers(2).into_iter().map(|c| (c & 0xFF_FFFF) as u32).collect(),
            positions: numbers(5).into_iter().map(|p| u8::try_from(p).unwrap_or(100)).collect(),
            angle: v.get(6).and_then(Value::as_u64).map_or(usual.angle, |a| (a % 360) as u16),
            motion: v.get(8).and_then(Value::as_u64).map_or(usual.motion, |m| Motion::from_u8(u8::try_from(m).unwrap_or(0))),
            speed: v.get(9).and_then(Value::as_u64).map_or(usual.speed, |s| u8::try_from(s).unwrap_or(MAX_SPEED)),
            scale: v.get(11).and_then(Value::as_u64).map_or(usual.scale, |s| u16::try_from(s).unwrap_or(MAX_SCALE)),
            offset: v.get(12).and_then(Value::as_u64).map_or(usual.offset, |s| u8::try_from(s).unwrap_or(99)),
            flow: v.get(13).and_then(Value::as_u64).map(|f| (f % 360) as u16),
        },
        bloom: if flags & 1 == 0 { 0 } else { v.get(10).and_then(Value::as_u64).map_or(BLOOM_USUAL, |s| u8::try_from(s).unwrap_or(BLOOM_MAX)) },
        hoist: flags & 2 != 0,
        icon: v.get(4).and_then(Value::as_text).map(str::to_owned).unwrap_or_default(),
    }
    .clean()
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

#[cfg(test)]
mod look_tests {
    use super::*;

    #[test]
    fn a_roles_look_is_kept_to_what_can_be_drawn_and_reads_back() {
        let gradient = NameGradient { colors: vec![0xFF0000, 0x00FF00, 0x0000FF], positions: vec![0, 30, 100], angle: 45, motion: Motion::Backward, speed: 60, scale: 250, offset: 40, flow: Some(300) };
        let look = RoleLook { color: 0, gradient: gradient.clone(), bloom: 100, hoist: true, icon: "AB".repeat(32) };
        let back = meta_look(&role_meta("Glow", &look));
        assert_eq!((back.color, back.gradient.clone(), back.bloom, back.hoist, back.icon.clone()), (0xFF0000, gradient, 100, true, "ab".repeat(32)), "the first color is the color, and hex is lower case");
        assert_eq!(meta_name(&role_meta("Glow", &look)), "Glow");
        // One color is not a gradient; no color means nothing glows; nine colors are eight.
        assert!(!RoleLook { gradient: NameGradient { colors: vec![0xFF0000], ..Default::default() }, ..Default::default() }.clean().gradient.is_set());
        assert_eq!(RoleLook { bloom: 100, ..Default::default() }.clean().bloom, 0);
        // A glow is kept between the least and the most: not a light over the screen. It is the usual when nothing was written.
        let glow = |strength: u8| meta_look(&role_meta("G", &RoleLook { color: 0xFF0000, bloom: strength, ..Default::default() })).bloom;
        assert_eq!((glow(0), glow(1), glow(100), glow(255)), (0, cryptiom_client_model::app::BLOOM_MIN, 100, BLOOM_MAX));
        assert_eq!(role_meta("G", &RoleLook { color: 0xFF0000, bloom: 100, ..Default::default() }), cbor::to_bytes(&Obj::new().put(0, "G").put(1, 0xFF0000u64).put(3, 1u64).build()));
        assert_eq!(RoleLook { gradient: NameGradient { colors: vec![1; 12], ..Default::default() }, ..Default::default() }.clean().gradient.colors.len(), 8);
        // Listing apart needs no color.
        assert!(meta_look(&role_meta("Mods", &RoleLook { hoist: true, ..Default::default() })).hoist);
        // A role that has none of it is the same bytes as it always was, and a gradient that moves the usual way adds nothing for it.
        assert_eq!(role_meta("Plain", &RoleLook::default()), cbor::to_bytes(&Obj::new().put(0, "Plain").build()));
        assert_eq!(role_meta("Red", &RoleLook { color: 0xFF0000, ..Default::default() }), cbor::to_bytes(&Obj::new().put(0, "Red").put(1, 0xFF0000u64).build()));
        let plain = RoleLook { gradient: NameGradient { colors: vec![0xFF0000, 0x0000FF], ..Default::default() }, ..Default::default() };
        assert_eq!(role_meta("G", &plain), cbor::to_bytes(&Obj::new().put(0, "G").put(1, 0xFF0000u64).put(2, Value::Array(vec![Value::from(0xFF0000u64), Value::from(0x0000FFu64)])).build()));
    }
}
