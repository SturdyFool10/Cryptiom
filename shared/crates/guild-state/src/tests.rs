use cryptiom_account_keys::AccountKeyLog;

use cryptiom_core::{AccountRef, ChannelId, GuildId, InstallationId, IssuerId, SubjectId, UtcMicros};

use cryptiom_crypto_suite::SuiteId;

use cryptiom_crypto_suite::sign::SigningKey;

use cryptiom_invites::{Invite, InviteSecret, NewInvite};

use super::*;

const HOUR: i64 = 3_600_000_000;

fn t(h: i64) -> UtcMicros {
    UtcMicros::from_unix_micros(h * HOUR)
}

struct User {
    acct: AccountRef,
    key: SigningKey,
}

struct World {
    keys: MapKeys,
    state: GuildState,
    log: Vec<GuildEvent>,
    clock: i64,
}

fn user(keys: &mut MapKeys) -> User {
    let u = User { acct: AccountRef::new(IssuerId::random(), SubjectId::random()), key: SigningKey::generate().unwrap() };
    keys.insert(u.acct, u.key.verifying_key());
    u
}

fn role(pos: u32, perms: Permissions) -> Role {
    Role { id: rand::random(), meta: vec![], permissions: perms, position: pos, flags: 0 }
}

impl World {
    fn new() -> (Self, User) {
        let mut keys = MapKeys::default();
        let owner = user(&mut keys);
        let gid = GuildId::new_v7();
        let ev = GuildEvent::new(
            &owner.key,
            owner.acct,
            None,
            t(0),
            EventBody::GuildCreate { guild_id: gid, meta: b"guild".to_vec(), min_suite: SuiteId::V1, everyone_permissions: Permissions::DEFAULT_EVERYONE.bits() },
        );
        let state = GuildState::genesis(&ev, &keys).unwrap();
        (Self { keys, state, log: vec![ev], clock: 0 }, owner)
    }

    fn event(&mut self, who: &User, body: EventBody) -> GuildEvent {
        self.clock += 1;
        GuildEvent::new(&who.key, who.acct, Some(self.state.head()), t(self.clock), body)
    }

    fn submit(&mut self, who: &User, body: EventBody) -> Result<(), GuildError> {
        let ev = self.event(who, body);
        self.state.apply(&ev, &self.keys)?;
        self.log.push(ev);
        Ok(())
    }

    fn ok(&mut self, who: &User, body: EventBody) {
        self.submit(who, body).expect("event should be valid");
    }

    fn new_invite(&mut self, issuer: &User, max_uses: u64, approval: bool, roles: Vec<[u8; 16]>, ttl_h: i64) -> (Invite, InviteSecret) {
        let (inv, secret) = Invite::create(
            &issuer.key,
            NewInvite {
                guild_id: self.state.guild_id(),
                issuer: issuer.acct,
                roles,
                max_uses,
                expires_at: t(self.clock + ttl_h),
                requires_approval: approval,
                server_installation: InstallationId::from_installation_key(b"srv"),
                address: "h:1".into(),
            },
        )
        .unwrap();
        self.ok(issuer, EventBody::InviteCreate { invite: Box::new(inv.clone()) });
        (inv, secret)
    }

    fn join(&mut self, who: &User, inv: &Invite, secret: &InviteSecret) -> Result<(), GuildError> {
        self.submit(who, EventBody::Admission { invite_id: inv.invite_id, secret: secret.0 })
    }
}

// ---- Discord-shaped channels: kinds, categories, and voice with an attached text channel -----

fn chan(kind: ChannelKind) -> Channel {
    Channel { id: ChannelId::new_v7(), meta: vec![], kind, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 }
}

// ---- Incoming webhooks (RFC 0001 18.2, as amended) -------------------------------------------

fn hook(channel: ChannelId, name: &str) -> Webhook {
    Webhook { id: rand::random(), channel_id: channel, name: name.into(), token_hash: [9; 32] }
}

// ---- categories as permission groups, and drag-and-drop re-ordering ------------------------------

fn make(w: &mut World, who: &User, kind: ChannelKind, parent: Option<ChannelId>, position: u32) -> Channel {
    let ch = Channel { parent, position, ..chan(kind) };
    w.ok(who, EventBody::ChannelUpsert { channel: ch.clone() });
    ch
}

/// An account log that begins at `genesis` and says it moved to `to`, as the encoded events a move carries.
fn moved_log(ark: &SigningKey, to: AccountRef) -> (AccountKeyLog, Vec<Vec<u8>>) {
    let mut log = AccountKeyLog::create(ark, t(0));
    log.move_to(ark, to, t(5)).unwrap();
    let wire = log.events().iter().map(|e| e.encode()).collect();
    (log, wire)
}

fn wrap_for(u: &User, tag: u8) -> crate::event::NameWrap {
    crate::event::NameWrap { account: u.acct, device: u.key.verifying_key().device_id(), enc: [tag; 32], sealed: vec![tag; 40] }
}

mod channels_tests;
mod extras_tests;
mod invites_tests;
mod removal_tests;
mod roles_tests;
mod sealed_tests;
mod moved_tests;
