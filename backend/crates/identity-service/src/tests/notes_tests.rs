//! Notes about guilds that moved, left for members who are away.

use super::*;

#[test]
fn a_note_waits_for_the_member_for_more_than_a_year_and_only_the_member_can_read_or_clear_it() {
    let f = invite_only();
    f.svc.create_realm_invite(b"y", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
    let admin = register(&f, "admin", Some(b"y"), None).unwrap();
    let member = register(&f, "member", Some(b"y"), None).unwrap();
    let stranger = register(&f, "stranger", Some(b"y"), None).unwrap();
    let a = admin.login(&f).unwrap().1.access;
    let guild = [7u8; 16];
    let link = "cryptiom://server/ABC";
    f.svc.note_guild(&a, &member.account, &guild, link).unwrap();

    // The member is away for a year: the note is still there when they come back. What was left for someone else is not theirs to see.
    f.tick(366 * 86_400);
    let m = member.login(&f).unwrap().1.access;
    let notes = f.svc.my_guild_notes(&m).unwrap();
    assert_eq!(notes.iter().map(|n| (n.guild, n.link.as_str())).collect::<Vec<_>>(), [(guild, link)]);
    let s = stranger.login(&f).unwrap().1.access;
    assert!(f.svc.my_guild_notes(&s).unwrap().is_empty());
    // Clearing one's own notes about a guild leaves other people's alone.
    f.svc.forget_guild_notes(&s, &guild).unwrap();
    assert_eq!(f.svc.my_guild_notes(&m).unwrap().len(), 1);
    f.svc.forget_guild_notes(&m, &guild).unwrap();
    assert!(f.svc.my_guild_notes(&m).unwrap().is_empty());

    // After a year and a bit without being read, a note is gone (and not left for ever).
    let a = admin.login(&f).unwrap().1.access;
    f.svc.note_guild(&a, &member.account, &guild, link).unwrap();
    f.tick(401 * 86_400);
    assert!(f.svc.my_guild_notes(&member.login(&f).unwrap().1.access).unwrap().is_empty());
}

#[test]
fn a_note_is_only_left_for_an_active_account_here_and_only_as_a_link_and_not_in_floods() {
    let f = invite_only();
    f.svc.create_realm_invite(b"y", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
    let admin = register(&f, "admin", Some(b"y"), None).unwrap();
    let member = register(&f, "member", Some(b"y"), None).unwrap();
    let a = admin.login(&f).unwrap().1.access;
    let guild = [1u8; 16];
    // Not a link, too long, an account that is not on this server, one that does not exist or is suspended.
    for bad in ["", "http://elsewhere", "cryptiom://has space", &format!("cryptiom://{}", "x".repeat(5000)), "cryptiom://\u{7f}"] {
        assert_eq!(code(f.svc.note_guild(&a, &member.account, &guild, bad)), ErrorCode::Forbidden, "{bad:?}");
    }
    let elsewhere = AccountRef::new(IssuerId::random(), SubjectId::random());
    assert_eq!(code(f.svc.note_guild(&a, &elsewhere, &guild, "cryptiom://server/A")), ErrorCode::Forbidden);
    let nobody = AccountRef::new(f.svc.issuer(), SubjectId::random());
    assert_eq!(code(f.svc.note_guild(&a, &nobody, &guild, "cryptiom://server/A")), ErrorCode::NotFound);
    f.svc.suspend(&member.account).unwrap();
    assert_eq!(code(f.svc.note_guild(&a, &member.account, &guild, "cryptiom://server/A")), ErrorCode::NotFound);
    f.svc.unsuspend(&member.account).unwrap();
    // Nobody signed in, no note.
    assert_eq!(code(f.svc.note_guild(&Token([0; 32]), &member.account, &guild, "cryptiom://server/A")), ErrorCode::InvalidSession);
    // A flood of notes from one account is slowed down.
    let mut refused = 0;
    for i in 0..400u32 {
        let mut g = [0u8; 16];
        g[..4].copy_from_slice(&i.to_be_bytes());
        if f.svc.note_guild(&a, &member.account, &g, "cryptiom://server/A").is_err() {
            refused += 1;
        }
    }
    assert!(refused > 200, "{refused} refused");
    // However many were left, the list is bounded.
    let m = member.login(&f).unwrap().1.access;
    assert!(f.svc.my_guild_notes(&m).unwrap().len() <= crate::notes::NOTES_PER_ACCOUNT);
}
