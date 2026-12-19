//! The team that runs the server, and its codes and rules.

use super::*;

#[test]
fn the_first_account_owns_the_server_and_a_team_of_roles_runs_it_by_rank() {
    use crate::team::perm;
    let f = fixture(RegistrationPolicy::InviteOnly);
    f.svc.create_realm_invite(b"welcome", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 10).unwrap();
    let [owner, mod_a, mod_b, member] = ["owner", "mod-a", "mod-b", "member"].map(|h| register(&f, h, Some(b"welcome"), None).unwrap());
    let tok = |c: &Client| c.login(&f).unwrap().1.access;
    let (o, a, b, m) = (tok(&owner), tok(&mod_a), tok(&mod_b), tok(&member));

    // The first to register is the owner; nobody else is anything.
    assert!(f.svc.team_me(&o).unwrap().owner);
    assert_eq!(f.svc.team_me(&m).unwrap().permissions, 0);
    assert_eq!(code(f.svc.team_suspend(&m, &mod_a.account)), ErrorCode::Forbidden);
    assert_eq!(code(f.svc.team_invite(&m, 1, 1)), ErrorCode::Forbidden);

    // The owner makes two ranks: moderators who can suspend and invite, and a head who can also run the team.
    let moderator = f.svc.team_role_save(&o, None, "Moderator", perm::MANAGE_ACCOUNTS | perm::MANAGE_INVITES, 10).unwrap();
    let head = f.svc.team_role_save(&o, None, "Head", perm::MANAGE_ACCOUNTS | perm::MANAGE_TEAM, 20).unwrap();
    f.svc.team_assign(&o, &mod_a.account, &moderator, true).unwrap();
    f.svc.team_assign(&o, &mod_b.account, &head, true).unwrap();
    assert!(f.svc.team_me(&a).unwrap().can(perm::MANAGE_INVITES));
    assert!(!f.svc.team_me(&a).unwrap().can(perm::MANAGE_TEAM));

    // A moderator can act on members, not on the owner, a peer or someone above, and not on themselves.
    f.svc.team_suspend(&a, &member.account).unwrap();
    f.svc.team_unsuspend(&a, &member.account).unwrap();
    for target in [&owner.account, &mod_b.account, &mod_a.account] {
        assert_eq!(code(f.svc.team_suspend(&a, target)), ErrorCode::Forbidden);
    }
    let invite = f.svc.team_invite(&a, 7, 1).unwrap();
    assert!(register(&f, "newcomer", Some(invite.as_bytes()), None).is_ok(), "a code the team made lets someone in");
    assert_eq!(code(register(&f, "again", Some(invite.as_bytes()), None)), ErrorCode::Forbidden, "once");

    // The head may manage roles below them, but cannot lift anyone to or above themselves, or give what they lack.
    assert_eq!(code(f.svc.team_role_save(&b, None, "Boss", perm::MANAGE_TEAM, 20)), ErrorCode::Forbidden, "not at their own rank");
    assert_eq!(code(f.svc.team_role_save(&b, None, "Inviter", perm::MANAGE_INVITES, 5)), ErrorCode::Forbidden, "head holds no invite right");
    assert_eq!(code(f.svc.team_role_save(&b, Some(head), "Head", perm::ALL, 5)), ErrorCode::Forbidden, "their own role is not theirs to edit");
    assert_eq!(code(f.svc.team_assign(&b, &member.account, &head, true)), ErrorCode::Forbidden);
    let helper = f.svc.team_role_save(&b, None, "Helper", perm::MANAGE_ACCOUNTS, 5).unwrap();
    f.svc.team_assign(&b, &member.account, &helper, true).unwrap();
    assert_eq!(code(f.svc.team_assign(&b, &owner.account, &helper, true)), ErrorCode::Forbidden, "the owner is out of reach");
    assert!(f.svc.team_list(&b).unwrap().1.len() == 3);
    assert_eq!(code(f.svc.team_list(&a)), ErrorCode::Forbidden);

    // Taking a role away takes the right away; removing a role takes it from everyone.
    f.svc.team_assign(&b, &member.account, &helper, false).unwrap();
    let m = tok(&member); // suspending ended the earlier sessions
    assert_eq!(f.svc.team_me(&m).unwrap().permissions, 0);
    f.svc.team_role_remove(&o, &moderator).unwrap();
    assert_eq!(f.svc.team_me(&a).unwrap().permissions, 0);
}

#[test]
fn the_owner_of_an_approval_server_is_not_stuck_in_its_own_queue() {
    use crate::team::perm;
    let f = fixture(RegistrationPolicy::Approval { pow_bits: 0, pow_params: FAST_HASH, per_prefix_per_day: 10, max_pending: 10 });
    let first = register(&f, "first", None, Some((0, FAST_HASH))).unwrap();
    let (_, tokens) = first.login(&f).expect("the first account can sign in at once");
    assert!(f.svc.team_me(&tokens.access).unwrap().owner);
    let second = register(&f, "second", None, Some((0, FAST_HASH))).unwrap();
    assert!(second.login(&f).is_err(), "everyone after waits for approval");
    let pending = f.svc.team_pending(&tokens.access).unwrap();
    assert_eq!(pending.len(), 1);
    f.svc.team_approve(&tokens.access, &second.account).unwrap();
    assert!(second.login(&f).is_ok());
    // Someone without the right cannot approve.
    let third = register(&f, "third", None, Some((0, FAST_HASH))).unwrap();
    f.svc.team_approve(&tokens.access, &third.account).unwrap();
    let t = third.login(&f).unwrap().1.access;
    assert_eq!(code(f.svc.team_pending(&t)), ErrorCode::Forbidden);
    let _ = perm::ALL;
}

#[test]
fn a_new_server_needs_its_setup_code_for_the_first_account_and_then_the_admin_makes_the_codes() {
    // Whatever the policy, the first account is the setup code's. Here the policy is open: nobody else needs a code after that.
    for policy in [RegistrationPolicy::InviteOnly, RegistrationPolicy::Open { pow_bits: 0, pow_params: FAST_HASH, per_prefix_per_day: 50 }] {
        let open = matches!(policy, RegistrationPolicy::Open { .. });
        let f = fixture(policy);
        f.svc.create_realm_invite(b"early-bird", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
        let setup = f.svc.arm_setup_code().unwrap().expect("a server with no accounts makes a setup code");
        assert!(f.svc.awaiting_first_account());
        assert_eq!(setup.len(), 24 + 3, "four groups of six");

        // No code, a wrong one, and an ordinary invite code do not open a new server; a rejected try does not spend the real one.
        assert_eq!(code(register(&f, "nobody", None, None)), ErrorCode::Forbidden);
        assert_eq!(code(register(&f, "nobody", Some(b"wrong"), None)), ErrorCode::Forbidden);
        assert_eq!(code(register(&f, "nobody", Some(b"early-bird"), None)), ErrorCode::Forbidden, "not even a code the operator made");
        assert_eq!(code(register(&f, "x", Some(setup.as_bytes()), None)), ErrorCode::Forbidden, "a name that is too short is refused...");
        assert!(f.svc.awaiting_first_account(), "...and the setup code is still good");

        // Asking again before the first account (a restart) makes a new code and the old one dies.
        let setup2 = f.svc.arm_setup_code().unwrap().unwrap();
        assert_ne!(setup, setup2);
        assert_eq!(code(register(&f, "founder", Some(setup.as_bytes()), None)), ErrorCode::Forbidden);

        // The first account takes it, with no proof of work or other code, and is the admin.
        let founder = register(&f, "founder", Some(setup2.as_bytes()), None).unwrap();
        assert!(!f.svc.awaiting_first_account());
        // The code the operator made earlier died with it: from here only codes the admin makes work.
        assert_eq!(code(register(&f, "latecomer", Some(b"early-bird"), None)), ErrorCode::Forbidden);
        let token = founder.login(&f).unwrap().1.access;
        assert!(f.svc.team_me(&token).unwrap().owner);

        // The code is spent: it opens nothing more, and a restart does not make another.
        if !open {
            assert_eq!(code(register(&f, "second", Some(setup2.as_bytes()), None)), ErrorCode::Forbidden);
        }
        assert_eq!(f.svc.arm_setup_code().unwrap(), None);
        if !open {
            // Invite-only: until the admin makes a code nobody else can join (the operator's earlier code is theirs to retire).
            let fresh = f.svc.team_invite(&token, 1, 1).unwrap();
            assert!(register(&f, "second", Some(fresh.as_bytes()), None).is_ok());
        }
    }
}

#[test]
fn the_team_can_open_the_server_to_everyone_without_a_code_or_approval() {
    let (f, _admin, token) = with_admin();
    f.svc.team_set_registration(&token, registration::Mode::InviteOnly, &[]).unwrap();
    assert_eq!(code(register(&f, "walkin", None, None)), ErrorCode::Forbidden, "invite-only to start with");
    f.svc.team_set_registration(&token, registration::Mode::Public, &[]).unwrap();
    assert_eq!(f.svc.team_registration(&token).unwrap().0, registration::Mode::Public);
    assert!(matches!(f.svc.registration_policy().unwrap(), RegistrationPolicy::Open { .. }));
    let pow = pow_of(&f);
    let walkin = register(&f, "walkin", None, Some(pow)).expect("anyone can register, with no code");
    assert!(walkin.login(&f).is_ok(), "and is not held up for approval");
    // Back to codes.
    f.svc.team_set_registration(&token, registration::Mode::InviteOnly, &[]).unwrap();
    assert_eq!(code(register(&f, "latecomer", None, None)), ErrorCode::Forbidden);
}

#[test]
fn only_the_team_can_change_how_people_register() {
    let (f, _admin, token) = with_admin();
    f.svc.team_set_registration(&token, registration::Mode::InviteOnly, &[]).unwrap();
    let invite = f.svc.team_invite(&token, 1, 1).unwrap();
    let other = register(&f, "other", Some(invite.as_bytes()), None).unwrap();
    let t = other.login(&f).unwrap().1.access;
    assert_eq!(code(f.svc.team_set_registration(&t, registration::Mode::Public, &[])), ErrorCode::Forbidden);
    assert_eq!(code(f.svc.team_registration(&t)), ErrorCode::Forbidden);
}

#[test]
fn codes_can_have_no_end_date_and_no_limit_on_people() {
    let (f, _admin, token) = with_admin();
    f.svc.team_set_registration(&token, registration::Mode::InviteOnly, &[]).unwrap();
    let forever = f.svc.team_invite(&token, 0, 0).unwrap();
    let once = f.svc.team_invite(&token, 365, 1).unwrap();
    let day = f.svc.team_invite(&token, 1, 0).unwrap();
    // More than a year later: the code with no end date still works, and for any number of people.
    f.tick(400 * 86_400);
    for name in ["one", "two", "three", "four"] {
        assert!(register(&f, name, Some(forever.as_bytes()), None).is_ok(), "{name} gets in on a code that never ends and never runs out");
    }
    // The limits still hold when they are asked for.
    assert_eq!(code(register(&f, "seven", Some(day.as_bytes()), None)), ErrorCode::Forbidden, "a code with an end date still ends");
    assert_eq!(code(register(&f, "five", Some(once.as_bytes()), None)), ErrorCode::Forbidden, "and so does one that lasted a year");
}
