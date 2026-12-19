//! Invites and applications.

use super::*;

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
    w.ok(&joiner, EventBody::JoinRequest { invite_id: inv.invite_id, account_log_head: cryptiom_core::Head::new(3, [1; 32]), certs: vec![vec![1, 2, 3]], answers: vec![], wraps: vec![] });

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
    let request = |answers: Vec<String>| EventBody::JoinRequest { invite_id: inv.invite_id, account_log_head: cryptiom_core::Head::new(3, [1; 32]), certs: vec![vec![1]], answers, wraps: vec![] };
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
