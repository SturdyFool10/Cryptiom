//! The list of users, ending an account, and handing the server on.

use super::*;

fn crowd() -> (Fixture, [Client; 4]) {
    let f = fixture(RegistrationPolicy::InviteOnly);
    f.svc.create_realm_invite(b"welcome", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 50).unwrap();
    let people = ["owner", "alice", "bob", "carol"].map(|h| register(&f, h, Some(b"welcome"), None).unwrap());
    (f, people)
}

#[test]
fn a_person_ends_their_own_account_with_their_password_and_nothing_of_it_is_left_but_its_public_log() {
    let (f, [_owner, alice, bob, _carol]) = crowd();
    let tok = alice.login(&f).unwrap().1.access;
    // A stolen session without the password cannot do it.
    assert_eq!(code(f.svc.delete_own_account(&tok, &verifier_for("alice", "not the password"))), ErrorCode::Unauthenticated);
    assert_eq!(f.svc.team_me(&tok).unwrap().permissions, 0, "still there");

    f.svc.delete_own_account(&tok, &alice.password).unwrap();
    // Signed out everywhere, unable to sign in, inactive to every guild server, and what the server held is gone.
    assert!(f.svc.authenticate(&tok).is_err());
    assert!(alice.login(&f).is_err());
    let (_, log, active) = f.svc.account_log(&alice.account).unwrap();
    assert!(!active && !log.is_empty(), "the log stays for those who check what the account signed, but guilds see it as inactive");
    assert!(f.svc.store.credentials(&alice.account).unwrap().is_empty());
    assert!(f.svc.store.vault_entries(&alice.account).unwrap().is_empty());
    assert_eq!(f.svc.store.account(&alice.account.issuer, &alice.account.subject).unwrap().unwrap().status, AccountStatus::Deleted);
    // The name is free for someone else, who is a different account.
    f.svc.create_realm_invite(b"again", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
    let newcomer = register(&f, "alice", Some(b"again"), None).unwrap();
    assert_ne!(newcomer.account, alice.account);
    // Other people are not touched.
    assert!(bob.login(&f).is_ok());
}

#[test]
fn the_owner_of_the_server_hands_it_over_before_they_can_end_their_own_account() {
    let (f, [owner, alice, bob, carol]) = crowd();
    let (o, a, b) = (owner.login(&f).unwrap().1.access, alice.login(&f).unwrap().1.access, bob.login(&f).unwrap().1.access);
    // They cannot end it while they own the server.
    assert_eq!(code(f.svc.delete_own_account(&o, &owner.password)), ErrorCode::Forbidden);
    assert!(f.svc.team_me(&o).unwrap().owner);
    // Only the owner can hand it over, and not to themselves, a suspended account, or someone who is not there.
    assert_eq!(code(f.svc.team_transfer_owner(&a, &bob.account)), ErrorCode::Forbidden);
    assert_eq!(code(f.svc.team_transfer_owner(&o, &owner.account)), ErrorCode::Forbidden);
    f.svc.team_suspend(&o, &carol.account).unwrap();
    assert_eq!(code(f.svc.team_transfer_owner(&o, &carol.account)), ErrorCode::Forbidden);
    let nobody = AccountRef::new(f.svc.issuer(), SubjectId::random());
    assert_eq!(code(f.svc.team_transfer_owner(&o, &nobody)), ErrorCode::Forbidden);
    assert!(f.svc.team_me(&o).unwrap().owner, "none of that changed anything");

    // Handed over: bob owns it, the old owner is an ordinary account who can now end theirs, and bob now cannot.
    f.svc.team_transfer_owner(&o, &bob.account).unwrap();
    assert!(f.svc.team_me(&b).unwrap().owner && !f.svc.team_me(&o).unwrap().owner);
    assert_eq!(code(f.svc.team_suspend(&o, &alice.account)), ErrorCode::Forbidden, "no longer anything on the team");
    assert_eq!(code(f.svc.delete_own_account(&b, &bob.password)), ErrorCode::Forbidden);
    f.svc.delete_own_account(&o, &owner.password).unwrap();
    assert!(owner.login(&f).is_err());
    // And the team cannot remove the owner either.
    assert_eq!(code(f.svc.team_delete(&b, &bob.account)), ErrorCode::Forbidden);
}

#[test]
fn the_team_sees_who_is_registered_can_search_and_page_and_can_end_an_account_but_not_the_owners() {
    use crate::team::perm;
    let (f, [owner, alice, bob, carol]) = crowd();
    let (o, a) = (owner.login(&f).unwrap().1.access, alice.login(&f).unwrap().1.access);
    // Someone with no right to manage accounts sees nothing of the list.
    assert_eq!(code(f.svc.team_users(&a, "", None, 0, 10)), ErrorCode::Forbidden);
    let (rows, total) = f.svc.team_users(&o, "", None, 0, 10).unwrap();
    assert_eq!(total, 4);
    assert_eq!(rows.iter().map(|r| r.handle.as_str()).collect::<Vec<_>>().len(), 4);
    assert_eq!(rows.iter().filter(|r| r.owner).map(|r| r.handle.as_str()).collect::<Vec<_>>(), ["owner"]);
    // Paged, and searched by a part of a name in any case; what is typed is text, never a pattern.
    assert_eq!(f.svc.team_users(&o, "", None, 0, 3).unwrap().0.len(), 3);
    assert_eq!(f.svc.team_users(&o, "", None, 3, 3).unwrap().0.len(), 1);
    assert_eq!(f.svc.team_users(&o, "ALI", None, 0, 10).unwrap().0.iter().map(|r| r.handle.clone()).collect::<Vec<_>>(), ["alice"]);
    assert_eq!(f.svc.team_users(&o, "%", None, 0, 10).unwrap().1, 0);
    assert_eq!(f.svc.team_users(&o, "x' OR 1=1 --", None, 0, 10).unwrap().1, 0);
    assert_eq!(code(f.svc.team_users(&o, &"x".repeat(200), None, 0, 10)), ErrorCode::Forbidden);

    // A moderator may look and act on those below them; a state narrows the list.
    let moderator = f.svc.team_role_save(&o, None, "Moderator", perm::MANAGE_ACCOUNTS, 10).unwrap();
    f.svc.team_assign(&o, &alice.account, &moderator, true).unwrap();
    f.svc.team_suspend(&a, &bob.account).unwrap();
    assert_eq!(f.svc.team_users(&a, "", Some(AccountStatus::Suspended), 0, 10).unwrap().0.iter().map(|r| r.handle.clone()).collect::<Vec<_>>(), ["bob"]);
    f.svc.team_delete(&a, &carol.account).unwrap();
    assert!(carol.login(&f).is_err());
    assert_eq!(f.svc.team_users(&a, "", Some(AccountStatus::Deleted), 0, 10).unwrap().1, 1);
    assert_eq!(code(f.svc.team_delete(&a, &owner.account)), ErrorCode::Forbidden, "never the owner");
    assert_eq!(code(f.svc.team_delete(&a, &alice.account)), ErrorCode::Forbidden, "not oneself this way either");
}

#[test]
fn nobody_not_even_the_operator_can_delete_the_owner_but_the_operator_can_hand_the_server_on() {
    let (f, [owner, alice, ..]) = crowd();
    assert_eq!(code(f.svc.delete(&owner.account)), ErrorCode::Forbidden);
    assert!(f.svc.store.account(&owner.account.issuer, &owner.account.subject).unwrap().unwrap().status == AccountStatus::Active, "nothing was done");
    // An owner who cannot be reached: the operator hands the server to someone active, and then the old owner is an ordinary account that can be ended.
    f.svc.suspend(&alice.account).unwrap();
    assert_eq!(code(f.svc.operator_transfer_owner(&alice.account)), ErrorCode::Forbidden, "not to a suspended account");
    f.svc.unsuspend(&alice.account).unwrap();
    f.svc.operator_transfer_owner(&alice.account).unwrap();
    let a = alice.login(&f).unwrap().1.access;
    assert!(f.svc.team_me(&a).unwrap().owner);
    f.svc.delete(&owner.account).unwrap();
}
