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

#[test]
fn public_personas_are_member_authored_guild_state_and_disappear_when_members_leave() {
    let (mut w, owner) = World::new();
    let persona = b"public persona bytes".to_vec();
    let event = w.event(&owner, EventBody::PersonaUpdate { meta: persona.clone() });
    let encoded = event.encode();
    let decoded = GuildEvent::decode(&encoded).unwrap();
    assert_eq!(decoded.body, EventBody::PersonaUpdate { meta: persona.clone() });
    w.state.apply(&decoded, &w.keys).unwrap();
    w.log.push(decoded);
    assert_eq!(w.state.persona(&owner.acct), Some(persona.as_slice()));

    w.ok(&owner, EventBody::PersonaUpdate { meta: vec![] });
    assert_eq!(w.state.persona(&owner.acct), None);
}

#[test]
fn guild_with_roles_channels_and_a_full_log_replay() {
    let (mut w, owner) = World::new();
    let admin_role = role(100, Permissions::ADMINISTRATOR);
    let mod_role = role(50, Permissions::KICK | Permissions::BAN | Permissions::CREATE_INVITE | Permissions::MANAGE_MESSAGES);
    w.ok(&owner, EventBody::RoleUpsert { role: admin_role.clone() });
    w.ok(&owner, EventBody::RoleUpsert { role: mod_role.clone() });
    let ch = Channel {
        id: ChannelId::new_v7(),
        meta: b"general".to_vec(),
        kind: ChannelKind::Text,
        overwrites: vec![],
        history: HistoryPolicy::Shareable,
        slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None,
    };
    w.ok(&owner, EventBody::ChannelUpsert { channel: ch.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![mod_role.id], 1000);
    let alice = user(&mut w.keys);
    w.join(&alice, &inv, &secret).unwrap();
    assert!(w.state.member_roles(&alice.acct).unwrap().contains(&mod_role.id), "invite granted its role");
    w.ok(&owner, EventBody::SettingsUpdate { meta: b"renamed".to_vec() });
    w.ok(&alice, EventBody::Leave);
    w.ok(&owner, EventBody::ShardCommit { channel_id: ch.id, shard_id: 0, shard_epoch: 1, tree_hash: [5; 32], ces_commit: Some([6; 32]), root_key: Some([7; 32]) });
    w.ok(&owner, EventBody::InviteRevoke { invite_id: inv.invite_id });
    w.ok(&owner, EventBody::RoleDelete { role_id: mod_role.id });
    w.ok(&owner, EventBody::ChannelDelete { channel_id: ch.id });

    // Every event survives the wire, and a fresh verifier reaches the identical state.
    let decoded: Vec<GuildEvent> = w.log.iter().map(|e| GuildEvent::decode(&e.encode()).unwrap()).collect();
    assert_eq!(decoded, w.log);
    let replay = GuildState::from_log(&decoded, &w.keys).unwrap();
    assert_eq!(replay.head(), w.state.head());
    assert_eq!(replay.meta(), b"renamed");
    assert_eq!(replay.admissions().len(), 1, "only alice was admitted; the owner created the guild");
}

#[test]
fn invites_admit_with_no_admin_online_and_count_uses() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 2, false, vec![], 100);
    // From here on the owner submits nothing. Joiners act on their own.
    let (a, b, c) = (user(&mut w.keys), user(&mut w.keys), user(&mut w.keys));
    w.join(&a, &inv, &secret).unwrap();
    w.join(&b, &inv, &secret).unwrap();
    assert_eq!(w.state.invite(&inv.invite_id).unwrap().uses, 2);
    assert_eq!(w.join(&c, &inv, &secret), Err(GuildError::InvalidInvite("no uses left")));
    assert!(!w.state.is_member(&c.acct));
}

#[test]
fn a_server_cannot_admit_anyone_without_the_secret() {
    let (mut w, owner) = World::new();
    let (inv, _secret) = w.new_invite(&owner, 0, false, vec![], 100);
    let stranger = user(&mut w.keys);
    assert_eq!(w.join(&stranger, &inv, &InviteSecret([0; 32])), Err(GuildError::InvalidInvite("wrong secret")));
    // The server has no member keys, so it cannot sign an admission, join_request, or approval for anyone.
    let server = user(&mut w.keys);
    assert_eq!(w.submit(&server, EventBody::AdmissionApprove { target: stranger.acct, invite_id: None }), Err(GuildError::NotMember));
    assert!(!w.state.is_member(&stranger.acct));
}

#[test]
fn invite_expiry_revocation_and_issuer_demotion() {
    let (mut w, owner) = World::new();
    let creator = role(10, Permissions::CREATE_INVITE);
    w.ok(&owner, EventBody::RoleUpsert { role: creator.clone() });
    let (inv_owner, s_owner) = w.new_invite(&owner, 0, false, vec![], 2);
    let (inv_rev, s_rev) = w.new_invite(&owner, 0, false, vec![], 1000);
    w.ok(&owner, EventBody::InviteRevoke { invite_id: inv_rev.invite_id });
    let x = user(&mut w.keys);
    assert_eq!(w.join(&x, &inv_rev, &s_rev), Err(GuildError::InvalidInvite("revoked")));

    // An invite issued by a member who is later demoted stops working.
    let helper = user(&mut w.keys);
    let (inv_h, s_h) = w.new_invite(&owner, 0, false, vec![], 1000);
    w.join(&helper, &inv_h, &s_h).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: helper.acct, role_id: creator.id });
    let (inv_helper, s_helper) = w.new_invite(&helper, 0, false, vec![], 1000);
    w.ok(&owner, EventBody::RoleUnassign { target: helper.acct, role_id: creator.id });
    let y = user(&mut w.keys);
    assert_eq!(w.join(&y, &inv_helper, &s_helper), Err(GuildError::InvalidInvite("issuer can no longer create invites")));

    // Expiry is judged at the event's own time.
    w.clock += 5;
    let z = user(&mut w.keys);
    assert_eq!(w.join(&z, &inv_owner, &s_owner), Err(GuildError::InvalidInvite("expired")));
}

#[test]
fn approval_required_invites_need_a_signed_approval() {
    let (mut w, owner) = World::new();
    let gatekeeper = role(20, Permissions::ADMIT_MEMBERS);
    w.ok(&owner, EventBody::RoleUpsert { role: gatekeeper.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, true, vec![], 100);
    let joiner = user(&mut w.keys);
    assert_eq!(w.join(&joiner, &inv, &secret), Err(GuildError::InvalidInvite("this invite needs an admission_approve")));
    w.ok(&joiner, EventBody::JoinRequest { invite_id: inv.invite_id, account_log_head: cryptiom_core::Head::new(3, [1; 32]), certs: vec![vec![1, 2, 3]], answers: vec![] });

    let nobody = user(&mut w.keys);
    let (open_inv, open_secret) = w.new_invite(&owner, 0, false, vec![], 100);
    w.join(&nobody, &open_inv, &open_secret).unwrap();
    assert_eq!(w.submit(&nobody, EventBody::AdmissionApprove { target: joiner.acct, invite_id: Some(inv.invite_id) }), Err(GuildError::MissingPermission(Permissions::ADMIT_MEMBERS)));
    assert!(!w.state.is_member(&joiner.acct));

    // Someone with ADMIT_MEMBERS approves; the request must exist.
    let gate = user(&mut w.keys);
    w.join(&gate, &open_inv, &open_secret).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: gate.acct, role_id: gatekeeper.id });
    let other = user(&mut w.keys);
    assert_eq!(w.submit(&gate, EventBody::AdmissionApprove { target: other.acct, invite_id: Some(inv.invite_id) }), Err(GuildError::NotFound("join request")));
    w.ok(&gate, EventBody::AdmissionApprove { target: joiner.acct, invite_id: Some(inv.invite_id) });
    assert!(w.state.is_member(&joiner.acct));
    let rec = w.state.admissions().last().unwrap();
    assert_eq!((rec.account, rec.admitted_by, rec.invite), (joiner.acct, gate.acct, Some(inv.invite_id)));
}

#[test]
fn role_hierarchy_blocks_escalation() {
    let (mut w, owner) = World::new();
    let admin_r = role(100, Permissions::ADMINISTRATOR);
    let mod_r = role(50, Permissions::KICK | Permissions::BAN | Permissions::MANAGE_ROLES | Permissions::CREATE_INVITE | Permissions::MANAGE_MESSAGES);
    let low_r = role(10, Permissions::MANAGE_MESSAGES);
    for r in [&admin_r, &mod_r, &low_r] {
        w.ok(&owner, EventBody::RoleUpsert { role: r.clone() });
    }
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (admin, moder, alice) = (user(&mut w.keys), user(&mut w.keys), user(&mut w.keys));
    for u in [&admin, &moder, &alice] {
        w.join(u, &inv, &secret).unwrap();
    }
    w.ok(&owner, EventBody::RoleAssign { target: admin.acct, role_id: admin_r.id });
    w.ok(&owner, EventBody::RoleAssign { target: moder.acct, role_id: mod_r.id });
    w.ok(&moder, EventBody::RoleAssign { target: alice.acct, role_id: low_r.id });

    // A moderator cannot hand out the admin role, nor their own rank, nor a role with permissions they lack.
    assert!(matches!(w.submit(&moder, EventBody::RoleAssign { target: alice.acct, role_id: admin_r.id }), Err(GuildError::Hierarchy(_))));
    assert!(matches!(w.submit(&moder, EventBody::RoleAssign { target: alice.acct, role_id: mod_r.id }), Err(GuildError::Hierarchy(_))));
    assert!(matches!(w.submit(&moder, EventBody::RoleUpsert { role: role(50, Permissions::empty()) }), Err(GuildError::Hierarchy(_))));
    assert!(matches!(w.submit(&moder, EventBody::RoleUpsert { role: role(49, Permissions::MANAGE_CHANNELS) }), Err(GuildError::CannotGrant)));
    assert_eq!(w.submit(&moder, EventBody::RoleUpsert { role: admin_r.clone() }), Err(GuildError::CannotGrant), "cannot hand out ADMINISTRATOR");
    // Hierarchy on its own: a higher role whose permissions the moderator does hold.
    let senior = role(60, Permissions::KICK);
    w.ok(&owner, EventBody::RoleUpsert { role: senior.clone() });
    assert!(matches!(w.submit(&moder, EventBody::RoleUpsert { role: senior.clone() }), Err(GuildError::Hierarchy(_))), "cannot edit a higher role");
    assert!(matches!(w.submit(&moder, EventBody::RoleDelete { role_id: senior.id }), Err(GuildError::Hierarchy(_))));
    assert!(matches!(w.submit(&moder, EventBody::RoleUnassign { target: admin.acct, role_id: admin_r.id }), Err(GuildError::Hierarchy(_))), "cannot strip a higher role");
    assert!(matches!(w.submit(&moder, EventBody::RoleDelete { role_id: admin_r.id }), Err(GuildError::Hierarchy(_))));
    w.ok(&moder, EventBody::RoleUpsert { role: role(49, Permissions::KICK) });

    // Kick/ban follow rank: down is fine, up and sideways are not, the owner is untouchable.
    assert!(matches!(w.submit(&moder, EventBody::Remove { target: admin.acct }), Err(GuildError::Hierarchy(_))));
    assert_eq!(w.submit(&moder, EventBody::Ban { target: owner.acct }), Err(GuildError::OwnerRestricted));
    assert_eq!(w.submit(&admin, EventBody::Remove { target: owner.acct }), Err(GuildError::OwnerRestricted));
    w.ok(&admin, EventBody::Remove { target: moder.acct });
    assert!(!w.state.is_member(&moder.acct));
    // A plain member can do nothing administrative.
    assert!(matches!(w.submit(&alice, EventBody::Ban { target: admin.acct }), Err(GuildError::MissingPermission(_))));
    assert!(matches!(w.submit(&alice, EventBody::ChannelDelete { channel_id: ChannelId::new_v7() }), Err(GuildError::MissingPermission(_))));
}

#[test]
fn bans_stick_and_leaving_works() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (a, b) = (user(&mut w.keys), user(&mut w.keys));
    w.join(&a, &inv, &secret).unwrap();
    w.join(&b, &inv, &secret).unwrap();
    w.ok(&owner, EventBody::Ban { target: a.acct });
    assert!(w.state.is_banned(&a.acct) && !w.state.is_member(&a.acct));
    assert_eq!(w.join(&a, &inv, &secret), Err(GuildError::Banned), "cannot rejoin");
    assert_eq!(w.submit(&a, EventBody::Leave), Err(GuildError::NotMember), "removed members have no voice");
    w.ok(&b, EventBody::Leave);
    assert!(!w.state.is_member(&b.acct));
    w.ok(&owner, EventBody::Unban { target: a.acct });
    w.join(&a, &inv, &secret).unwrap();
    assert_eq!(w.submit(&owner, EventBody::Leave), Err(GuildError::OwnerRestricted));
}

#[test]
fn ownership_transfer() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let heir = user(&mut w.keys);
    w.join(&heir, &inv, &secret).unwrap();
    assert_eq!(w.submit(&heir, EventBody::OwnershipTransfer { new_owner: heir.acct }), Err(GuildError::OwnerRestricted));
    let stranger = user(&mut w.keys);
    assert_eq!(w.submit(&owner, EventBody::OwnershipTransfer { new_owner: stranger.acct }), Err(GuildError::TargetNotMember));
    w.ok(&owner, EventBody::OwnershipTransfer { new_owner: heir.acct });
    assert_eq!(w.state.owner(), &heir.acct);
    assert_eq!(w.state.rank(&heir.acct), u64::MAX);
    assert!(w.state.base_permissions(&owner.acct).contains(Permissions::DEFAULT_EVERYONE));
    assert!(!w.state.base_permissions(&owner.acct).contains(Permissions::BAN), "the old owner is an ordinary member now");
}

#[test]
fn forged_and_stale_events_are_rejected_and_leave_state_untouched() {
    let (mut w, owner) = World::new();
    let before = w.state.head();
    let mallory = user(&mut w.keys);

    // Not a member.
    assert_eq!(w.submit(&mallory, EventBody::SettingsUpdate { meta: vec![] }), Err(GuildError::NotMember));
    // Right author, wrong key (signature does not match the claimed device).
    let mut forged = w.event(&owner, EventBody::SettingsUpdate { meta: b"x".to_vec() });
    forged.sig[3] ^= 1;
    assert_eq!(w.state.apply(&forged, &w.keys), Err(GuildError::InvalidSignature));
    // Mallory signs as the owner with her own key: the key lookup is by (account, device).
    let impostor = GuildEvent::new(&mallory.key, owner.acct, Some(w.state.head()), t(5), EventBody::SettingsUpdate { meta: b"x".to_vec() });
    assert_eq!(w.state.apply(&impostor, &w.keys), Err(GuildError::UnknownDevice));
    // Stale position and wrong prev_hash.
    let ok = w.event(&owner, EventBody::SettingsUpdate { meta: b"a".to_vec() });
    let mut wrong_prev = ok.clone();
    wrong_prev.prev_hash = [9; 32];
    assert_eq!(w.state.apply(&wrong_prev, &w.keys), Err(GuildError::BadPrevHash));
    w.state.apply(&ok, &w.keys).unwrap();
    assert_eq!(w.state.apply(&ok, &w.keys), Err(GuildError::BadSeq { expected: 2 }), "replay");
    assert_eq!(GuildError::BadSeq { expected: 2 }.code(), cryptiom_core::ErrorCode::StateConflict);
    // guild_create in the middle of a log, and as a second genesis.
    let gc = EventBody::GuildCreate { guild_id: GuildId::new_v7(), meta: vec![], min_suite: SuiteId::V1, everyone_permissions: 0 };
    assert!(matches!(w.submit(&owner, gc), Err(GuildError::Conflict(_))));
    assert_ne!(w.state.head(), before);

    // A tampered event in a replayed log is detected by any verifier.
    let mut log = w.log.clone();
    log.push(w.event(&owner, EventBody::SettingsUpdate { meta: b"z".to_vec() }));
    log[1].client_sent_at = t(99);
    assert!(GuildState::from_log(&log, &w.keys).is_err());
}

#[test]
fn rejected_events_do_not_change_state() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 1, false, vec![], 1000);
    let a = user(&mut w.keys);
    w.join(&a, &inv, &secret).unwrap();
    let (head, members) = (w.state.head(), w.state.members().count());
    let b = user(&mut w.keys);
    assert!(w.join(&b, &inv, &secret).is_err());
    assert_eq!((w.state.head(), w.state.members().count()), (head, members));
}

#[test]
fn permission_overwrites_apply_in_the_documented_order() {
    let (mut w, owner) = World::new();
    let vip = role(10, Permissions::empty());
    w.ok(&owner, EventBody::RoleUpsert { role: vip.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (member, vip_member) = (user(&mut w.keys), user(&mut w.keys));
    w.join(&member, &inv, &secret).unwrap();
    w.join(&vip_member, &inv, &secret).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: vip_member.acct, role_id: vip.id });
    let ch = Channel {
        id: ChannelId::new_v7(),
        meta: vec![],
        kind: ChannelKind::Text,
        overwrites: vec![
            Overwrite { target: OverwriteTarget::Everyone, allow: Permissions::empty(), deny: Permissions::VIEW_CHANNEL | Permissions::SEND_ENCRYPTED },
            Overwrite { target: OverwriteTarget::Role(vip.id), allow: Permissions::VIEW_CHANNEL, deny: Permissions::empty() },
            Overwrite { target: OverwriteTarget::Member(vip_member.acct), allow: Permissions::empty(), deny: Permissions::ADD_REACTIONS },
        ],
        history: HistoryPolicy::FromJoin,
        slow_mode_secs: 30, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None,
    };
    w.ok(&owner, EventBody::ChannelUpsert { channel: ch.clone() });
    let s = &w.state;
    let (pm, pv) = (s.permissions_in(&member.acct, &ch.id), s.permissions_in(&vip_member.acct, &ch.id));
    assert!(!pm.contains(Permissions::VIEW_CHANNEL), "@everyone deny applies");
    assert!(pv.contains(Permissions::VIEW_CHANNEL), "role allow beats @everyone deny");
    assert!(!pv.contains(Permissions::SEND_ENCRYPTED), "still denied by @everyone");
    assert!(!pv.contains(Permissions::ADD_REACTIONS), "member deny applies last");
    assert!(pm.contains(Permissions::ADD_REACTIONS));
    assert_eq!(s.permissions_in(&owner.acct, &ch.id), Permissions::all(), "owner ignores overwrites");
    // Without a VIEW grant, a member cannot commit a shard for the channel.
    assert!(matches!(w.submit(&member, EventBody::ShardCommit { channel_id: ch.id, shard_id: 0, shard_epoch: 1, tree_hash: [0; 32], ces_commit: None, root_key: None }), Err(GuildError::MissingPermission(_))));
    w.ok(&vip_member, EventBody::ShardCommit { channel_id: ch.id, shard_id: 0, shard_epoch: 2, tree_hash: [1; 32], ces_commit: None, root_key: None });
    assert!(matches!(w.submit(&vip_member, EventBody::ShardCommit { channel_id: ch.id, shard_id: 0, shard_epoch: 1, tree_hash: [2; 32], ces_commit: None, root_key: None }), Err(GuildError::Conflict(_))));
}

#[test]
fn overwrites_cannot_grant_what_the_author_lacks() {
    let (mut w, owner) = World::new();
    let chm = role(10, Permissions::MANAGE_CHANNELS);
    w.ok(&owner, EventBody::RoleUpsert { role: chm.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let m = user(&mut w.keys);
    w.join(&m, &inv, &secret).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: m.acct, role_id: chm.id });
    let ch = |allow| Channel {
        id: ChannelId::new_v7(),
        meta: vec![],
        kind: ChannelKind::Text,
        overwrites: vec![Overwrite { target: OverwriteTarget::Everyone, allow, deny: Permissions::empty() }],
        history: HistoryPolicy::FromJoin,
        slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None,
    };
    assert_eq!(w.submit(&m, EventBody::ChannelUpsert { channel: ch(Permissions::BAN) }), Err(GuildError::CannotGrant));
    w.ok(&m, EventBody::ChannelUpsert { channel: ch(Permissions::VIEW_CHANNEL) });
}

#[test]
fn min_suite_cannot_be_lowered_or_repeated_and_unknown_bits_are_refused() {
    let (mut w, owner) = World::new();
    assert!(matches!(w.submit(&owner, EventBody::MinSuiteRaise { suite: SuiteId::V1 }), Err(GuildError::Conflict(_))));
    // Unknown permission bits in a role are rejected at decode time, not guessed at.
    assert!(Permissions::from_wire(1 << 60).is_none());
    let bad_role = role(1, Permissions::empty()).to_value();
    let cryptiom_wire::Value::Map(mut e) = bad_role else { panic!("a role is a map") };
    for (k, v) in e.iter_mut() {
        if *k == cryptiom_wire::Value::Uint(2) {
            *v = cryptiom_wire::Value::Uint(1 << 60);
        }
    }
    assert!(Role::from_value(&cryptiom_wire::Value::Map(e)).is_err());
}

// ---- Discord-shaped channels: kinds, categories, and voice with an attached text channel -----

fn chan(kind: ChannelKind) -> Channel {
    Channel { id: ChannelId::new_v7(), meta: vec![], kind, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None }
}

#[test]
fn every_voice_and_stage_channel_gets_an_attached_text_channel_that_follows_it() {
    let (mut w, owner) = World::new();
    let mut voice = chan(ChannelKind::Voice);
    voice.user_limit = 8;
    voice.slow_mode_secs = 5;
    w.ok(&owner, EventBody::ChannelUpsert { channel: voice.clone() });

    // The companion exists, is a text channel, and has a derived id every client agrees on.
    let companion = w.state.channel(&companion_id(&voice.id)).expect("created automatically").clone();
    assert_eq!((companion.kind, companion.attached_to, companion.user_limit, companion.slow_mode_secs), (ChannelKind::Text, Some(voice.id), 0, 5));
    assert_eq!(companion_id(&voice.id), companion_id(&voice.id));
    assert_ne!(companion_id(&voice.id), voice.id);
    assert!(ChannelKind::Text.carries_messages() && !ChannelKind::Voice.carries_messages());

    // Stage channels get one too.
    let stage = chan(ChannelKind::Stage);
    w.ok(&owner, EventBody::ChannelUpsert { channel: stage.clone() });
    assert_eq!(w.state.channel(&companion_id(&stage.id)).unwrap().attached_to, Some(stage.id));

    // Editing the voice channel edits the chat: same audience, history, slow mode.
    let mut edited = voice.clone();
    edited.overwrites = vec![Overwrite { target: OverwriteTarget::Everyone, allow: Permissions::empty(), deny: Permissions::VIEW_CHANNEL }];
    edited.history = HistoryPolicy::FromJoin;
    edited.slow_mode_secs = 30;
    w.ok(&owner, EventBody::ChannelUpsert { channel: edited.clone() });
    let companion = w.state.channel(&companion_id(&voice.id)).unwrap().clone();
    assert_eq!((companion.overwrites.clone(), companion.history, companion.slow_mode_secs), (edited.overwrites, HistoryPolicy::FromJoin, 30));

    // Clients cannot forge, edit, or delete a companion directly; deleting the voice channel removes both.
    let forged = Channel { attached_to: Some(voice.id), ..chan(ChannelKind::Text) };
    assert!(matches!(w.submit(&owner, EventBody::ChannelUpsert { channel: forged }), Err(GuildError::Conflict(_))));
    let mut hijack = companion.clone();
    hijack.meta = b"mine".to_vec();
    assert!(matches!(w.submit(&owner, EventBody::ChannelUpsert { channel: hijack }), Err(GuildError::Conflict(_))));
    assert!(matches!(w.submit(&owner, EventBody::ChannelDelete { channel_id: companion_id(&voice.id) }), Err(GuildError::Conflict(_))));
    w.ok(&owner, EventBody::ChannelDelete { channel_id: voice.id });
    assert!(w.state.channel(&voice.id).is_none() && w.state.channel(&companion_id(&voice.id)).is_none());
    assert!(w.state.channel(&stage.id).is_some() && w.state.channel(&companion_id(&stage.id)).is_some(), "other channels are untouched");
}

#[test]
fn the_companion_is_visible_to_exactly_the_people_who_can_see_the_voice_channel() {
    let (mut w, owner) = World::new();
    let vip = role(10, Permissions::empty());
    w.ok(&owner, EventBody::RoleUpsert { role: vip.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (member, vip_member) = (user(&mut w.keys), user(&mut w.keys));
    w.join(&member, &inv, &secret).unwrap();
    w.join(&vip_member, &inv, &secret).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: vip_member.acct, role_id: vip.id });
    let mut voice = chan(ChannelKind::Voice);
    voice.overwrites = vec![
        Overwrite { target: OverwriteTarget::Everyone, allow: Permissions::empty(), deny: Permissions::VIEW_CHANNEL | Permissions::CONNECT_VOICE },
        Overwrite { target: OverwriteTarget::Role(vip.id), allow: Permissions::VIEW_CHANNEL | Permissions::CONNECT_VOICE, deny: Permissions::empty() },
    ];
    w.ok(&owner, EventBody::ChannelUpsert { channel: voice.clone() });
    let text = companion_id(&voice.id);
    for who in [&member, &vip_member, &owner] {
        let a = w.state.permissions_in(&who.acct, &voice.id).contains(Permissions::VIEW_CHANNEL);
        let b = w.state.permissions_in(&who.acct, &text).contains(Permissions::VIEW_CHANNEL);
        assert_eq!(a, b, "the chat's audience equals the call's");
    }
    assert!(!w.state.permissions_in(&member.acct, &text).contains(Permissions::VIEW_CHANNEL));
    assert!(w.state.permissions_in(&vip_member.acct, &text).contains(Permissions::SEND_ENCRYPTED));
}

#[test]
fn categories_group_channels_and_pass_their_permissions_down() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let m = user(&mut w.keys);
    w.join(&m, &inv, &secret).unwrap();
    let mut cat = chan(ChannelKind::Category);
    cat.overwrites = vec![Overwrite { target: OverwriteTarget::Everyone, allow: Permissions::empty(), deny: Permissions::VIEW_CHANNEL }];
    w.ok(&owner, EventBody::ChannelUpsert { channel: cat.clone() });
    let (mut text, mut voice, mut forum, mut news) = (chan(ChannelKind::Text), chan(ChannelKind::Voice), chan(ChannelKind::Forum), chan(ChannelKind::Announcement));
    for c in [&mut text, &mut voice, &mut forum, &mut news] {
        c.parent = Some(cat.id);
        w.ok(&owner, EventBody::ChannelUpsert { channel: c.clone() });
    }
    // The category's deny reaches every kind of child, and the voice companion.
    for id in [text.id, voice.id, forum.id, news.id, companion_id(&voice.id)] {
        assert!(!w.state.permissions_in(&m.acct, &id).contains(Permissions::VIEW_CHANNEL), "hidden by the category");
        assert_eq!(w.state.channel(&id).unwrap().parent, Some(cat.id));
    }
    // Seeing is the category's to decide: a channel cannot re-allow it.
    let mut open = text.clone();
    open.overwrites = vec![Overwrite { target: OverwriteTarget::Everyone, allow: Permissions::VIEW_CHANNEL, deny: Permissions::empty() }];
    w.ok(&owner, EventBody::ChannelUpsert { channel: open });
    assert!(!w.state.permissions_in(&m.acct, &text.id).contains(Permissions::VIEW_CHANNEL), "the category's deny holds");
    // Everything else is the channel's own: a category's deny of another permission does not reach it, and its own allow does.
    let mut quiet = voice.clone();
    quiet.overwrites = vec![Overwrite { target: OverwriteTarget::Everyone, allow: Permissions::empty(), deny: Permissions::SPEAK }];
    w.ok(&owner, EventBody::ChannelUpsert { channel: quiet });
    assert!(!w.state.permissions_in(&m.acct, &voice.id).contains(Permissions::SPEAK));
    assert!(w.state.permissions_in(&m.acct, &forum.id).contains(Permissions::SPEAK), "a sibling's own overwrites are its own");

    // Deleting the category un-categorises its children instead of deleting them.
    w.ok(&owner, EventBody::ChannelDelete { channel_id: cat.id });
    for id in [text.id, voice.id, companion_id(&voice.id), forum.id, news.id] {
        assert_eq!(w.state.channel(&id).unwrap().parent, None);
    }
    assert!(w.state.permissions_in(&m.acct, &forum.id).contains(Permissions::VIEW_CHANNEL), "the inherited deny is gone with its category");
}

#[test]
fn channel_structure_rules() {
    let (mut w, owner) = World::new();
    let (cat, text) = (chan(ChannelKind::Category), chan(ChannelKind::Text));
    w.ok(&owner, EventBody::ChannelUpsert { channel: cat.clone() });
    w.ok(&owner, EventBody::ChannelUpsert { channel: text.clone() });
    let up = |c: Channel| EventBody::ChannelUpsert { channel: c };
    // Parents must exist and be categories; categories do not nest.
    assert!(matches!(w.submit(&owner, up(Channel { parent: Some(ChannelId::new_v7()), ..chan(ChannelKind::Text) })), Err(GuildError::NotFound(_))));
    assert!(matches!(w.submit(&owner, up(Channel { parent: Some(text.id), ..chan(ChannelKind::Text) })), Err(GuildError::Conflict(_))), "a text channel is not a category");
    assert!(matches!(w.submit(&owner, up(Channel { parent: Some(cat.id), ..chan(ChannelKind::Category) })), Err(GuildError::Conflict(_))));
    // A channel's kind is fixed, and only voice/stage channels have a user limit.
    assert!(matches!(w.submit(&owner, up(Channel { id: text.id, ..chan(ChannelKind::Voice) })), Err(GuildError::Conflict(_))));
    assert!(matches!(w.submit(&owner, up(Channel { user_limit: 5, ..chan(ChannelKind::Text) })), Err(GuildError::Conflict(_))));
    assert!(matches!(w.submit(&owner, up(Channel { nsfw: true, ..chan(ChannelKind::Category) })), Err(GuildError::Conflict(_))));
    w.ok(&owner, up(Channel { user_limit: 99, position: 3, nsfw: true, ..chan(ChannelKind::Stage) }));
    w.ok(&owner, up(Channel { nsfw: true, position: 7, parent: Some(cat.id), ..chan(ChannelKind::Forum) }));

    // Everything, including the new fields and a companion, survives the wire and a full replay.
    let decoded: Vec<GuildEvent> = w.log.iter().map(|e| GuildEvent::decode(&e.encode()).unwrap()).collect();
    assert_eq!(decoded, w.log);
    let replay = GuildState::from_log(&decoded, &w.keys).unwrap();
    assert_eq!(replay.head(), w.state.head());
    assert_eq!(replay.channels().count(), w.state.channels().count());
    assert!(replay.channels().any(|c| c.attached_to.is_some()));
}

#[test]
fn a_removal_that_claims_a_rotation_is_refused_unless_the_remover_really_rotated() {
    let (mut w, owner) = World::new();
    let mod_role = role(50, Permissions::KICK | Permissions::BAN | Permissions::CREATE_INVITE);
    w.ok(&owner, EventBody::RoleUpsert { role: mod_role.clone() });
    let mk = |id: ChannelId, name: &[u8]| Channel { id, meta: name.to_vec(), kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::FromJoin, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None };
    let (a, b) = (ChannelId::new_v7(), ChannelId::new_v7());
    w.ok(&owner, EventBody::ChannelUpsert { channel: mk(a, b"a") });
    w.ok(&owner, EventBody::ChannelUpsert { channel: mk(b, b"b") });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![mod_role.id], 1000);
    let moderator = user(&mut w.keys);
    w.join(&moderator, &inv, &secret).unwrap();
    let (inv2, secret2) = w.new_invite(&owner, 0, false, vec![], 1000);
    let victim = user(&mut w.keys);
    w.join(&victim, &inv2, &secret2).unwrap();
    let commit = |channel_id: ChannelId, epoch: u64| EventBody::ShardCommit { channel_id, shard_id: 0, shard_epoch: epoch, tree_hash: [epoch as u8; 32], ces_commit: None, root_key: None };

    // No channel has a key schedule yet: nothing to rotate, an empty proof is fine.
    let mut plain = w.state.clone();
    let ev = w.event(&moderator, EventBody::RemoveRotated { target: victim.acct, rotations: vec![] });
    plain.apply(&ev, &w.keys).expect("no key schedules, nothing to prove");

    // Two channels with keys at epoch 1, committed by the moderator.
    w.ok(&moderator, commit(a, 1));
    w.ok(&moderator, commit(b, 1));
    let bad = |w: &mut World, rotations: Vec<(ChannelId, u64)>, who: &User| {
        let mut s = w.state.clone();
        let ev = w.event(who, EventBody::RemoveRotated { target: victim.acct, rotations });
        s.apply(&ev, &w.keys)
    };
    assert!(bad(&mut w, vec![], &moderator).is_err(), "omitting every channel");
    assert!(bad(&mut w, vec![(a, 1)], &moderator).is_err(), "omitting one channel the target can view");
    assert!(bad(&mut w, vec![(a, 1), (b, 0)], &moderator).is_err(), "a stale epoch");
    assert!(bad(&mut w, vec![(a, 1), (b, 2)], &moderator).is_err(), "an epoch that was never committed");
    assert!(bad(&mut w, vec![(a, 1), (b, 1), (ChannelId::new_v7(), 1)], &moderator).is_err(), "an invented channel");
    // The owner did not commit those epochs: only the remover's own rotation counts.
    assert!(bad(&mut w, vec![(a, 1), (b, 1)], &owner).is_err(), "rotation committed by someone else");

    // A rotation after the commit by someone else invalidates the proof (the keys moved without the remover).
    w.ok(&owner, commit(a, 2));
    assert!(bad(&mut w, vec![(a, 1), (b, 1)], &moderator).is_err());
    w.ok(&moderator, commit(a, 3));
    let ok = |w: &mut World, rotations: Vec<(ChannelId, u64)>| {
        let ev = w.event(&moderator, EventBody::RemoveRotated { target: victim.acct, rotations });
        w.state.apply(&ev, &w.keys)
    };
    ok(&mut w, vec![(a, 3), (b, 1)]).expect("a complete, current, own rotation is accepted");
    assert!(!w.state.is_member(&victim.acct));

    // Rotated bans follow the same rule, and the event survives the wire.
    let (inv3, secret3) = w.new_invite(&owner, 0, false, vec![], 1000);
    let other = user(&mut w.keys);
    w.join(&other, &inv3, &secret3).unwrap();
    let ev = w.event(&moderator, EventBody::BanRotated { target: other.acct, rotations: vec![(a, 3)] });
    assert!(w.state.clone().apply(&ev, &w.keys).is_err(), "b is missing");
    let ev = w.event(&moderator, EventBody::BanRotated { target: other.acct, rotations: vec![(a, 3), (b, 1)] });
    assert_eq!(GuildEvent::decode(&ev.encode()).unwrap(), ev);
    w.state.apply(&ev, &w.keys).unwrap();
    assert!(w.state.is_banned(&other.acct));

    // Rank and permission rules still apply on top.
    let (inv4, secret4) = w.new_invite(&owner, 0, false, vec![], 1000);
    let plain_user = user(&mut w.keys);
    w.join(&plain_user, &inv4, &secret4).unwrap();
    let ev = w.event(&plain_user, EventBody::RemoveRotated { target: moderator.acct, rotations: vec![(a, 3), (b, 1)] });
    assert!(w.state.clone().apply(&ev, &w.keys).is_err(), "no KICK permission");
}

#[test]
fn a_bare_removal_or_ban_cannot_bypass_the_rotation_proof_once_keys_exist() {
    let (mut w, owner) = World::new();
    let ch = Channel { id: ChannelId::new_v7(), meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::FromJoin, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None };
    w.ok(&owner, EventBody::ChannelUpsert { channel: ch.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (a, b) = (user(&mut w.keys), user(&mut w.keys));
    w.join(&a, &inv, &secret).unwrap();
    w.join(&b, &inv, &secret).unwrap();
    // No keys yet: the bare forms still work (nothing to rotate).
    w.ok(&owner, EventBody::Remove { target: a.acct });
    assert!(!w.state.is_member(&a.acct));
    // Once the channel has a key schedule, they are refused for anyone who can view it.
    w.ok(&owner, EventBody::ShardCommit { channel_id: ch.id, shard_id: 0, shard_epoch: 1, tree_hash: [1; 32], ces_commit: None, root_key: None });
    assert!(matches!(w.submit(&owner, EventBody::Remove { target: b.acct }), Err(GuildError::Conflict(m)) if m.contains("rotated")));
    assert!(matches!(w.submit(&owner, EventBody::Ban { target: b.acct }), Err(GuildError::Conflict(_))));
    // Banning someone who already left is not access being cut, so it is still allowed.
    w.ok(&owner, EventBody::Ban { target: a.acct });
    // The rotated form is the way.
    w.ok(&owner, EventBody::RemoveRotated { target: b.acct, rotations: vec![(ch.id, 1)] });
    assert!(!w.state.is_member(&b.acct));
}

// ---- Incoming webhooks (RFC 0001 18.2, as amended) -------------------------------------------

fn hook(channel: ChannelId, name: &str) -> Webhook {
    Webhook { id: rand::random(), channel_id: channel, name: name.into(), token_hash: [9; 32] }
}

#[test]
fn webhooks_need_the_permission_a_text_channel_and_can_be_revoked() {
    let (mut w, owner) = World::new();
    let text = chan(ChannelKind::Text);
    let voice = chan(ChannelKind::Voice);
    w.ok(&owner, EventBody::ChannelUpsert { channel: text.clone() });
    w.ok(&owner, EventBody::ChannelUpsert { channel: voice.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 100);
    let alice = user(&mut w.keys);
    w.join(&alice, &inv, &secret).unwrap();

    let h = hook(text.id, "builds");
    assert!(w.submit(&alice, EventBody::WebhookCreate { webhook: h.clone() }).is_err(), "an ordinary member cannot make one");
    w.ok(&owner, EventBody::WebhookCreate { webhook: h.clone() });
    assert!(w.submit(&owner, EventBody::WebhookCreate { webhook: h.clone() }).is_err(), "ids are unique");
    assert!(w.submit(&owner, EventBody::WebhookCreate { webhook: hook(voice.id, "x") }).is_err(), "not into a voice channel");
    assert!(w.submit(&owner, EventBody::WebhookCreate { webhook: hook(ChannelId::new_v7(), "x") }).is_err(), "not into a channel that is not there");
    assert!(w.submit(&owner, EventBody::WebhookRevoke { webhook_id: [1; 16] }).is_err());

    assert!(w.submit(&alice, EventBody::WebhookRevoke { webhook_id: h.id }).is_err(), "a member cannot revoke someone else's");
    assert!(!w.state.webhook(&h.id).unwrap().revoked);
    w.ok(&owner, EventBody::WebhookRevoke { webhook_id: h.id });
    assert!(w.state.webhook(&h.id).unwrap().revoked);

    // Deleting a channel revokes its webhooks, and the whole thing survives the wire and a replay.
    let h2 = hook(text.id, "alerts");
    w.ok(&owner, EventBody::WebhookCreate { webhook: h2.clone() });
    w.ok(&owner, EventBody::ChannelDelete { channel_id: text.id });
    assert!(w.state.webhook(&h2.id).unwrap().revoked);
    let decoded: Vec<GuildEvent> = w.log.iter().map(|e| GuildEvent::decode(&e.encode()).unwrap()).collect();
    assert_eq!(GuildState::from_log(&decoded, &w.keys).unwrap().head(), w.state.head());
}

#[test]
fn a_webhook_name_must_be_present_and_short() {
    let (mut w, owner) = World::new();
    let text = chan(ChannelKind::Text);
    w.ok(&owner, EventBody::ChannelUpsert { channel: text.clone() });
    for bad in ["".to_string(), "x".repeat(81)] {
        let ev = w.event(&owner, EventBody::WebhookCreate { webhook: hook(text.id, &bad) });
        assert!(GuildEvent::decode(&ev.encode()).is_err(), "a bad name does not decode");
    }
}

// ---- categories as permission groups, and drag-and-drop re-ordering ------------------------------

fn make(w: &mut World, who: &User, kind: ChannelKind, parent: Option<ChannelId>, position: u32) -> Channel {
    let ch = Channel { parent, position, ..chan(kind) };
    w.ok(who, EventBody::ChannelUpsert { channel: ch.clone() });
    ch
}

#[test]
fn a_category_can_grant_channel_management_inside_itself_and_nowhere_else() {
    let (mut w, owner) = World::new();
    let helper = role(10, Permissions::empty());
    w.ok(&owner, EventBody::RoleUpsert { role: helper.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let m = user(&mut w.keys);
    w.join(&m, &inv, &secret).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: m.acct, role_id: helper.id });
    let mut cat = chan(ChannelKind::Category);
    cat.overwrites = vec![Overwrite { target: OverwriteTarget::Role(helper.id), allow: Permissions::MANAGE_CHANNELS, deny: Permissions::empty() }];
    let other = chan(ChannelKind::Category);
    w.ok(&owner, EventBody::ChannelUpsert { channel: cat.clone() });
    w.ok(&owner, EventBody::ChannelUpsert { channel: other.clone() });
    assert!(w.state.permissions_in(&m.acct, &cat.id).contains(Permissions::MANAGE_CHANNELS));
    assert!(!w.state.permissions_in(&m.acct, &other.id).contains(Permissions::MANAGE_CHANNELS));

    // Inside the category they may make channels, but not outside it, and not another category's, and not categories.
    let inside = make(&mut w, &m, ChannelKind::Text, Some(cat.id), 0);
    let voice = make(&mut w, &m, ChannelKind::Voice, Some(cat.id), 1);
    for forbidden in [Channel { parent: None, ..chan(ChannelKind::Text) }, Channel { parent: Some(other.id), ..chan(ChannelKind::Text) }, chan(ChannelKind::Category)] {
        assert!(matches!(w.submit(&m, EventBody::ChannelUpsert { channel: forbidden }), Err(GuildError::MissingPermission(_))));
    }
    // They may delete what is inside it, but not the category's neighbours.
    w.ok(&m, EventBody::ChannelDelete { channel_id: voice.id });
    assert!(matches!(w.submit(&m, EventBody::ChannelDelete { channel_id: other.id }), Err(GuildError::MissingPermission(_))));
    // And they cannot pull a channel out of the category, or push one in from outside it.
    let outside = make(&mut w, &owner, ChannelKind::Text, None, 5);
    assert!(matches!(w.submit(&m, EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: inside.id, parent: None, position: 0 }] }), Err(GuildError::MissingPermission(_))));
    assert!(matches!(w.submit(&m, EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: outside.id, parent: Some(cat.id), position: 0 }] }), Err(GuildError::MissingPermission(_))));
    w.ok(&m, EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: inside.id, parent: Some(cat.id), position: 7 }] });
}

#[test]
fn moving_channels_is_all_or_nothing_and_keeps_voice_companions_with_their_channel() {
    let (mut w, owner) = World::new();
    let (a, b) = (make(&mut w, &owner, ChannelKind::Category, None, 0), make(&mut w, &owner, ChannelKind::Category, None, 1));
    let text = make(&mut w, &owner, ChannelKind::Text, Some(a.id), 0);
    let voice = make(&mut w, &owner, ChannelKind::Voice, Some(a.id), 1);
    // One bad entry (a category inside a category) and nothing at all moves.
    let bad = EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: text.id, parent: Some(b.id), position: 0 }, ChannelMove { channel_id: a.id, parent: Some(b.id), position: 0 }] };
    assert!(matches!(w.submit(&owner, bad), Err(GuildError::Conflict(_))));
    assert_eq!(w.state.channel(&text.id).unwrap().parent, Some(a.id));
    // A real move: the voice channel goes under the other category, taking its text companion; the categories swap places.
    w.ok(&owner, EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: voice.id, parent: Some(b.id), position: 0 }, ChannelMove { channel_id: a.id, parent: None, position: 1 }, ChannelMove { channel_id: b.id, parent: None, position: 0 }] });
    let comp = w.state.channel(&companion_id(&voice.id)).unwrap();
    assert_eq!((comp.parent, comp.position), (Some(b.id), 0), "the companion followed");
    assert_eq!(w.state.channel(&voice.id).unwrap().parent, Some(b.id));
    assert_eq!((w.state.channel(&a.id).unwrap().position, w.state.channel(&b.id).unwrap().position), (1, 0));
    // Not allowed: the companion on its own, an unknown channel, the same channel twice, nothing at all, or without the permission.
    for moves in [
        vec![ChannelMove { channel_id: companion_id(&voice.id), parent: None, position: 0 }],
        vec![ChannelMove { channel_id: ChannelId::new_v7(), parent: None, position: 0 }],
        vec![ChannelMove { channel_id: text.id, parent: None, position: 0 }, ChannelMove { channel_id: text.id, parent: None, position: 1 }],
        vec![],
    ] {
        assert!(w.submit(&owner, EventBody::ChannelsMove { moves }).is_err());
    }
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let nobody = user(&mut w.keys);
    w.join(&nobody, &inv, &secret).unwrap();
    assert!(matches!(w.submit(&nobody, EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: text.id, parent: None, position: 0 }] }), Err(GuildError::MissingPermission(_))));
    // The event survives the wire.
    let round = EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: text.id, parent: Some(a.id), position: 3 }, ChannelMove { channel_id: b.id, parent: None, position: 0 }] };
    let ev = w.event(&owner, round.clone());
    assert_eq!(GuildEvent::decode(&ev.encode()).unwrap().body, round);
}

#[test]
fn a_default_role_is_given_to_everyone_who_is_admitted_and_flags_survive_the_wire() {
    let (mut w, owner) = World::new();
    let mut member = role(1, Permissions::VIEW_CHANNEL);
    member.flags = Role::DEFAULT;
    w.ok(&owner, EventBody::RoleUpsert { role: member.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 100);
    let joiner = user(&mut w.keys);
    w.join(&joiner, &inv, &secret).unwrap();
    assert!(w.state.member_roles(&joiner.acct).unwrap().contains(&member.id), "the newcomer holds the default role at once");

    // It travels with the role, and a role without flags encodes as it always did.
    let ev = w.event(&owner, EventBody::RoleUpsert { role: member.clone() });
    assert_eq!(GuildEvent::decode(&ev.encode()).unwrap().body, EventBody::RoleUpsert { role: member.clone() });
    assert!(role(1, Permissions::empty()).to_value().get(4).is_none(), "no flags, no field");

    // @everyone cannot be the default role, and unknown flags are refused.
    let mut every = w.state.everyone_role().unwrap().clone();
    every.flags = Role::DEFAULT;
    assert!(w.submit(&owner, EventBody::RoleUpsert { role: every }).is_err());
    let mut odd = role(2, Permissions::empty());
    odd.flags = 0x80;
    assert!(w.submit(&owner, EventBody::RoleUpsert { role: odd }).is_err());
}

#[test]
fn a_timeout_takes_rights_away_until_it_runs_out_and_cannot_be_used_on_the_powerful() {
    let (mut w, owner) = World::new();
    let channel = ChannelId::from_bytes([7; 16]);
    w.ok(&owner, EventBody::ChannelUpsert { channel: Channel { id: channel, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::FromJoin, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None } });
    let mods = role(10, Permissions::MODERATE_MEMBERS | Permissions::VIEW_CHANNEL);
    w.ok(&owner, EventBody::RoleUpsert { role: mods.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 10_000);
    let (moderator, victim, boss) = (user(&mut w.keys), user(&mut w.keys), user(&mut w.keys));
    for u in [&moderator, &victim, &boss] {
        w.join(u, &inv, &secret).unwrap();
    }
    w.ok(&owner, EventBody::RoleAssign { target: moderator.acct, role_id: mods.id });
    let admin = role(20, Permissions::ADMINISTRATOR);
    w.ok(&owner, EventBody::RoleUpsert { role: admin.clone() });
    w.ok(&owner, EventBody::RoleAssign { target: boss.acct, role_id: admin.id });

    let quiet = Permissions::SEND_ENCRYPTED | Permissions::ADD_REACTIONS | Permissions::SPEAK;
    assert!(w.state.permissions_in(&victim.acct, &channel).contains(Permissions::SEND_ENCRYPTED));
    let until = t(w.clock + 5);
    let timeout = |target: &User| EventBody::TimedGrant { target: target.acct, until, allow: Permissions::empty(), deny: quiet, add_roles: vec![], remove_roles: vec![] };

    // Someone without the right cannot, a moderator cannot reach an administrator or the owner, and cannot reach upward.
    assert!(w.submit(&victim, timeout(&moderator)).is_err(), "no MODERATE_MEMBERS");
    assert!(w.submit(&moderator, timeout(&boss)).is_err());
    assert!(w.submit(&moderator, timeout(&owner)).is_err());

    w.ok(&moderator, timeout(&victim));
    // (These tests live in 1970, so the state is looked at as of their own moment, not the wall clock's.)
    let seen = w.state.as_of(t(w.clock)).permissions_in(&victim.acct, &channel);
    assert!(!seen.intersects(quiet), "sending, reacting and speaking are held back");
    assert!(seen.contains(Permissions::VIEW_CHANNEL), "reading is not");
    assert!(w.state.as_of(t(w.clock)).timed_out_until(&victim.acct).is_some());

    // It ends by itself: judged by the clock, not by another event.
    let later = w.state.as_of(t(w.clock + 6));
    assert!(later.permissions_in(&victim.acct, &channel).contains(Permissions::SEND_ENCRYPTED));
    assert!(later.timed_out_until(&victim.acct).is_none());

    // Clearing it by hand, and the rule that it must end soon but not never.
    w.ok(&moderator, EventBody::TimedClear { target: victim.acct });
    assert!(w.state.as_of(t(w.clock)).permissions_in(&victim.acct, &channel).contains(Permissions::SEND_ENCRYPTED));
    let too_far = EventBody::TimedGrant { target: victim.acct, until: t(w.clock + 24 * 29), allow: Permissions::empty(), deny: quiet, add_roles: vec![], remove_roles: vec![] };
    assert!(w.submit(&moderator, too_far).is_err());
    let past = EventBody::TimedGrant { target: victim.acct, until: t(w.clock), allow: Permissions::empty(), deny: quiet, add_roles: vec![], remove_roles: vec![] };
    assert!(w.submit(&moderator, past).is_err());
}

#[test]
fn a_temporary_role_is_held_only_for_its_time_and_only_by_someone_who_may_give_it() {
    let (mut w, owner) = World::new();
    let vip = role(5, Permissions::MENTION_EVERYONE);
    let helper_role = role(10, Permissions::MANAGE_ROLES | Permissions::MENTION_EVERYONE);
    w.ok(&owner, EventBody::RoleUpsert { role: vip.clone() });
    w.ok(&owner, EventBody::RoleUpsert { role: helper_role.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 10_000);
    let (helper, guest) = (user(&mut w.keys), user(&mut w.keys));
    w.join(&helper, &inv, &secret).unwrap();
    w.join(&guest, &inv, &secret).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: helper.acct, role_id: helper_role.id });

    let until = t(w.clock + 3);
    w.ok(&helper, EventBody::TimedGrant { target: guest.acct, until, allow: Permissions::empty(), deny: Permissions::empty(), add_roles: vec![vip.id], remove_roles: vec![] });
    assert!(w.state.as_of(t(w.clock)).base_permissions(&guest.acct).contains(Permissions::MENTION_EVERYONE));
    assert!(!w.state.member_roles(&guest.acct).unwrap().contains(&vip.id), "the role is not really theirs");
    assert!(w.state.as_of(t(w.clock)).effective_roles(&guest.acct).unwrap().contains(&vip.id));
    let later = w.state.as_of(t(w.clock + 4));
    assert!(!later.base_permissions(&guest.acct).contains(Permissions::MENTION_EVERYONE));

    // A role above the helper's own cannot be handed out, nor can a right the helper does not hold.
    let big = role(50, Permissions::empty());
    w.ok(&owner, EventBody::RoleUpsert { role: big.clone() });
    let grant = |add: Vec<[u8; 16]>, allow| EventBody::TimedGrant { target: guest.acct, until, allow, deny: Permissions::empty(), add_roles: add, remove_roles: vec![] };
    assert!(w.submit(&helper, grant(vec![big.id], Permissions::empty())).is_err());
    assert!(w.submit(&helper, grant(vec![], Permissions::BAN)).is_err());
}

#[test]
fn an_application_answers_the_questions_waits_in_a_queue_and_is_accepted_or_turned_down() {
    let (mut w, owner) = World::new();
    let gatekeeper = role(20, Permissions::ADMIT_MEMBERS);
    w.ok(&owner, EventBody::RoleUpsert { role: gatekeeper.clone() });
    let questions = vec!["Why do you want to join?".to_owned(), "Who invited you?".to_owned()];
    let (inv, _secret) = w.new_invite(&owner, 0, true, vec![], 1000);
    let (gate, applicant, other) = (user(&mut w.keys), user(&mut w.keys), user(&mut w.keys));
    let (open, open_secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    w.join(&gate, &open, &open_secret).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: gate.acct, role_id: gatekeeper.id });

    // Only someone who manages the server sets the questions, and they are bounded.
    assert!(w.submit(&gate, EventBody::ApplicationForm { questions: questions.clone() }).is_err());
    assert!(w.submit(&owner, EventBody::ApplicationForm { questions: vec![String::new()] }).is_err());
    assert!(w.submit(&owner, EventBody::ApplicationForm { questions: vec!["q".into(); 11] }).is_err());
    w.ok(&owner, EventBody::ApplicationForm { questions: questions.clone() });
    assert_eq!(w.state.application_questions(), &questions[..]);

    // An application must answer every question.
    let request = |answers: Vec<String>| EventBody::JoinRequest { invite_id: inv.invite_id, account_log_head: cryptiom_core::Head::new(3, [1; 32]), certs: vec![vec![1]], answers };
    assert!(w.submit(&applicant, request(vec!["only one".into()])).is_err());
    let answers = vec!["I like it".to_owned(), "a friend".to_owned()];
    w.ok(&applicant, request(answers.clone()));
    w.ok(&other, request(answers.clone()));
    let waiting: Vec<_> = w.state.applications().map(|(a, _, ans)| (*a, ans.to_vec())).collect();
    assert_eq!(waiting.len(), 2);
    assert!(waiting.contains(&(applicant.acct, answers.clone())));
    assert!(!w.state.is_member(&applicant.acct), "waiting is not being in");

    // The applicant cannot let themselves in, and the invite's secret alone is not enough.
    assert!(w.submit(&applicant, EventBody::AdmissionApprove { target: applicant.acct, invite_id: Some(inv.invite_id) }).is_err());

    // The gatekeeper accepts one and turns the other down; the queue empties and the answers are forgotten.
    w.ok(&gate, EventBody::AdmissionApprove { target: applicant.acct, invite_id: Some(inv.invite_id) });
    assert!(w.state.is_member(&applicant.acct));
    w.ok(&gate, EventBody::JoinReject { target: other.acct });
    assert_eq!(w.state.applications().count(), 0);
    assert!(!w.state.is_member(&other.acct));
    assert!(w.submit(&gate, EventBody::JoinReject { target: other.acct }).is_err(), "nothing left to turn down");
    // Whoever was turned down may apply again.
    w.ok(&other, request(answers));
    assert_eq!(w.state.applications().count(), 1);
}

#[test]
fn nicknames_follow_the_rules_of_who_may_change_whose() {
    let (mut w, owner) = World::new();
    let naming = role(10, Permissions::MANAGE_NICKNAMES);
    w.ok(&owner, EventBody::RoleUpsert { role: naming.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (clerk, a, b) = (user(&mut w.keys), user(&mut w.keys), user(&mut w.keys));
    for u in [&clerk, &a, &b] {
        w.join(u, &inv, &secret).unwrap();
    }
    w.ok(&owner, EventBody::RoleAssign { target: clerk.acct, role_id: naming.id });
    let set = |target: &User, name: &str| EventBody::NicknameSet { target: target.acct, nickname: name.to_owned() };

    // Anyone may rename themselves (a default right); nobody else's without MANAGE_NICKNAMES.
    w.ok(&a, set(&a, "Ace"));
    assert_eq!(w.state.nickname(&a.acct), Some("Ace"));
    assert!(w.submit(&a, set(&b, "Nope")).is_err());
    w.ok(&clerk, set(&b, "Bee"));
    assert_eq!(w.state.nickname(&b.acct), Some("Bee"));

    // The clerk cannot reach the owner, or someone who ranks the same or higher.
    assert!(w.submit(&clerk, set(&owner, "Boss")).is_err());
    w.ok(&owner, set(&clerk, "Clerk"));
    assert!(w.submit(&b, set(&clerk, "x")).is_err());

    // Shape: short, no control characters, no spaces at the ends; empty clears.
    assert!(w.submit(&a, set(&a, &"x".repeat(33))).is_err());
    assert!(w.submit(&a, set(&a, "tab\there")).is_err());
    assert!(w.submit(&a, set(&a, " padded")).is_err());
    w.ok(&a, set(&a, ""));
    assert_eq!(w.state.nickname(&a.acct), None);

    // Without the right to change their own, someone is stuck with what they have (a timeout-style deny).
    let mute = role(5, Permissions::empty());
    w.ok(&owner, EventBody::RoleUpsert { role: mute.clone() });
    let mut everyone = w.state.everyone_role().unwrap().clone();
    everyone.permissions -= Permissions::CHANGE_NICKNAME;
    w.ok(&owner, EventBody::RoleUpsert { role: everyone });
    assert!(w.submit(&a, set(&a, "Again")).is_err());

    // Leaving takes the nickname with it.
    w.ok(&b, EventBody::Leave);
    assert_eq!(w.state.nickname(&b.acct), None);
}

#[test]
fn events_are_planned_changed_and_answered_by_the_right_people() {
    let (mut w, owner) = World::new();
    let planner = role(10, Permissions::CREATE_EVENTS);
    w.ok(&owner, EventBody::RoleUpsert { role: planner.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (maker, guest) = (user(&mut w.keys), user(&mut w.keys));
    for u in [&maker, &guest] {
        w.join(u, &inv, &secret).unwrap();
    }
    w.ok(&owner, EventBody::RoleAssign { target: maker.acct, role_id: planner.id });
    let game = ScheduledEvent { id: [7; 16], title: "Game night".into(), description: "Bring snacks".into(), starts_at: t(100), ends_at: t(103), channel: None };

    // Only someone allowed to create events can plan one; the shape is checked.
    assert!(w.submit(&guest, EventBody::EventUpsert { event: game.clone() }).is_err());
    let mut untitled = game.clone();
    untitled.title = "  ".into();
    assert!(w.submit(&maker, EventBody::EventUpsert { event: untitled }).is_err());
    let mut backwards = game.clone();
    backwards.ends_at = t(99);
    assert!(w.submit(&maker, EventBody::EventUpsert { event: backwards }).is_err());
    w.ok(&maker, EventBody::EventUpsert { event: game.clone() });
    assert_eq!(w.state.events().len(), 1);

    // Anyone may say they are interested, and change their mind; leaving takes it back.
    w.ok(&guest, EventBody::EventInterest { event_id: game.id, interested: true });
    assert_eq!(w.state.event_interest(&game.id).count(), 1);
    assert!(w.submit(&guest, EventBody::EventInterest { event_id: [9; 16], interested: true }).is_err());

    // The maker changes it; the guest cannot, and cannot delete it; the owner (who manages events) can.
    let mut moved = game.clone();
    moved.starts_at = t(120);
    moved.ends_at = t(0);
    w.ok(&maker, EventBody::EventUpsert { event: moved.clone() });
    assert_eq!(w.state.events()[0].0.starts_at, t(120));
    assert!(w.submit(&guest, EventBody::EventUpsert { event: game.clone() }).is_err());
    assert!(w.submit(&guest, EventBody::EventDelete { event_id: game.id }).is_err());
    w.ok(&guest, EventBody::EventInterest { event_id: game.id, interested: false });
    w.ok(&owner, EventBody::EventDelete { event_id: game.id });
    assert!(w.state.events().is_empty());
}

#[test]
fn custom_emoji_and_sounds_have_no_count_limit_and_follow_who_may_add_and_remove() {
    let (mut w, owner) = World::new();
    let artist = role(10, Permissions::CREATE_EXPRESSIONS);
    w.ok(&owner, EventBody::RoleUpsert { role: artist.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (maker, guest) = (user(&mut w.keys), user(&mut w.keys));
    for u in [&maker, &guest] {
        w.join(u, &inv, &secret).unwrap();
    }
    w.ok(&owner, EventBody::RoleAssign { target: maker.acct, role_id: artist.id });
    let emoji = |n: u8, name: &str| Expression { id: [n; 16], kind: ExpressionKind::Emoji, name: name.into(), media_type: "image/gif".into(), hash: [n; 32], size: 10 };

    assert!(w.submit(&guest, EventBody::ExpressionUpsert { expression: emoji(1, "party") }).is_err(), "guests may not add");
    // Names and file types are checked.
    for bad in ["x", "has space", "dash-ed", &"a".repeat(33)] {
        assert!(w.submit(&maker, EventBody::ExpressionUpsert { expression: emoji(2, bad) }).is_err(), "{bad}");
    }
    let mut wrong = emoji(2, "fine");
    wrong.media_type = "audio/mpeg".into();
    assert!(w.submit(&maker, EventBody::ExpressionUpsert { expression: wrong }).is_err(), "a sound is not an emoji");
    w.ok(&maker, EventBody::ExpressionUpsert { expression: emoji(1, "party") });
    // Names are unique within a kind, ignoring case; an emoji and a sound may share one.
    assert!(w.submit(&maker, EventBody::ExpressionUpsert { expression: emoji(2, "PARTY") }).is_err());
    let sound = Expression { id: [3; 16], kind: ExpressionKind::Sound, name: "party".into(), media_type: "audio/ogg".into(), hash: [3; 32], size: 99 };
    w.ok(&maker, EventBody::ExpressionUpsert { expression: sound });

    // As many as anyone likes.
    for n in 10..=200u8 {
        w.ok(&maker, EventBody::ExpressionUpsert { expression: emoji(n, &format!("emoji_{n}")) });
    }
    assert_eq!(w.state.expressions().len(), 193);
    assert!(w.state.expression_by_hash(&[7; 32]).is_some() || w.state.expression_by_hash(&[10; 32]).is_some());

    // The maker may change or remove their own; the guest may not touch it; someone who manages expressions may.
    let mut renamed = emoji(1, "party_time");
    renamed.size = 11;
    w.ok(&maker, EventBody::ExpressionUpsert { expression: renamed });
    assert!(w.submit(&guest, EventBody::ExpressionDelete { expression_id: [1; 16] }).is_err());
    w.ok(&maker, EventBody::ExpressionDelete { expression_id: [1; 16] });
    w.ok(&owner, EventBody::ExpressionDelete { expression_id: [3; 16] });
    assert_eq!(w.state.expressions().len(), 191);
    assert!(w.submit(&owner, EventBody::ExpressionDelete { expression_id: [3; 16] }).is_err());
}

/// An account log that begins at `genesis` and says it moved to `to`, as the encoded events a move carries.
fn moved_log(ark: &SigningKey, to: AccountRef) -> (AccountKeyLog, Vec<Vec<u8>>) {
    let mut log = AccountKeyLog::create(ark, t(0));
    log.move_to(ark, to, t(5)).unwrap();
    let wire = log.events().iter().map(|e| e.encode()).collect();
    (log, wire)
}

#[test]
fn a_member_who_moves_keeps_everything_and_nobody_can_fake_it() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (old, thief) = (user(&mut w.keys), user(&mut w.keys));
    for u in [&old, &thief] {
        w.join(u, &inv, &secret).unwrap();
    }
    let badge = role(3, Permissions::empty());
    w.ok(&owner, EventBody::RoleUpsert { role: badge.clone() });
    w.ok(&owner, EventBody::RoleAssign { target: old.acct, role_id: badge.id });
    w.ok(&old, EventBody::NicknameSet { target: old.acct, nickname: "Olly".into() });

    let ark = SigningKey::generate().unwrap();
    let genesis = AccountKeyLog::create(&ark, t(0)).genesis_hash();
    w.ok(&old, EventBody::ArkPin { genesis });
    assert!(w.submit(&old, EventBody::ArkPin { genesis: [9; 32] }).is_err(), "pinned once");

    let fresh = user(&mut w.keys);
    let (_, proof) = moved_log(&ark, fresh.acct);

    // Someone else cannot use that proof, a stranger's log is not the pinned one, and an unpinned member cannot be moved.
    let other = user(&mut w.keys);
    assert!(w.submit(&other, EventBody::AccountMove { from: old.acct, log: proof.clone() }).is_err());
    let (_, wrong) = moved_log(&SigningKey::generate().unwrap(), fresh.acct);
    assert!(w.submit(&fresh, EventBody::AccountMove { from: old.acct, log: wrong }).is_err());
    assert!(w.submit(&fresh, EventBody::AccountMove { from: thief.acct, log: proof.clone() }).is_err());

    w.ok(&fresh, EventBody::AccountMove { from: old.acct, log: proof });
    assert!(!w.state.is_member(&old.acct));
    assert!(w.state.is_member(&fresh.acct));
    assert_eq!(w.state.nickname(&fresh.acct), Some("Olly"));
    assert!(w.state.member_roles(&fresh.acct).unwrap().contains(&badge.id));
    assert_eq!(w.state.resolve(&old.acct), fresh.acct, "old mentions still point at the person");
    assert!(w.state.pin(&fresh.acct).is_some());
    // The new account acts as the member from now on.
    w.ok(&fresh, EventBody::NicknameSet { target: fresh.acct, nickname: "Ollie".into() });
}

#[test]
fn the_owner_can_move_and_stays_the_owner() {
    let (mut w, owner) = World::new();
    let ark = SigningKey::generate().unwrap();
    w.ok(&owner, EventBody::ArkPin { genesis: AccountKeyLog::create(&ark, t(0)).genesis_hash() });
    let fresh = user(&mut w.keys);
    let (_, proof) = moved_log(&ark, fresh.acct);
    w.ok(&fresh, EventBody::AccountMove { from: owner.acct, log: proof });
    assert_eq!(*w.state.owner(), fresh.acct);
}
