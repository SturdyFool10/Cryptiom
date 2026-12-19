//! Invite links, applications and the short form.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_application_is_answered_reviewed_and_the_applicant_finishes_joining_once_accepted() {
    use cryptiom_client::{Client, InviteSettings};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let svc = s.guild_svc.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-apply-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob, mut carol) = (mk("alice"), mk("bob"), mk("carol"));
        let gid = alice.create_guild(&guild_link, "Club").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        alice.set_application_questions(&gid, vec!["Why do you want to join?".into(), "  ".into()]).unwrap();
        alice.set_server_profile(&gid, &cryptiom_client::ServerProfile { name: "Club".into(), description: "A friendly club.".into(), traits: vec!["Chill".into()], default_notify: None }).unwrap();
        let invite = alice.create_invite(&gid, &InviteSettings { requires_approval: true, ..InviteSettings::default() }).unwrap();

        // The invite does not let anyone straight in; the applicant sees the questions first.
        assert!(bob.join(&invite).is_err(), "an invite that needs approval is not a way in by itself");
        let form = bob.application_form(&invite).unwrap().expect("this invite needs an application");
        assert_eq!((form.guild_name.as_str(), form.questions.as_slice()), ("Club", &["Why do you want to join?".to_string()][..]));
        assert_eq!((form.description.as_str(), form.traits.as_slice()), ("A friendly club.", &["Chill".to_string()][..]), "the applicant reads what the server says about itself");
        assert!(bob.apply(&invite, vec![]).is_err(), "every question needs an answer");
        bob.apply(&invite, vec!["I heard it is friendly".into()]).unwrap();
        carol.apply(&invite, vec!["just curious".into()]).unwrap();
        assert_eq!(bob.waiting_applications(), vec!["Club".to_string()]);

        // The owner sees both, with their answers.
        alice.poll().unwrap();
        let waiting = alice.admin(&gid).unwrap().applications.clone();
        assert_eq!(waiting.len(), 2);
        let bobs = waiting.iter().find(|a| a.name == "bob").unwrap().clone();
        assert_eq!(bobs.answers, vec!["I heard it is friendly".to_string()]);
        // The guild's server holds the answers sealed: nothing it stores has them in it.
        let stored = svc.log_bytes_for_test(&gid).unwrap().concat();
        assert!(!stored.windows(10).any(|w| w == b"I heard it") && !stored.windows(7).any(|w| w == b"curious"), "the answers are sealed in the log");

        // Nothing happens for bob until someone answers.
        assert!(bob.recheck_applications().unwrap().is_empty());
        assert!(bob.guilds().is_empty());

        // Accepting one and turning down the other.
        alice.accept_application(&gid, &bobs.account).unwrap();
        let carols = waiting.iter().find(|a| a.name == "carol").unwrap().account.clone();
        alice.reject_application(&gid, &carols).unwrap();
        assert_eq!(bob.recheck_applications().unwrap(), vec![gid], "bob is in and has his channels");
        assert!(bob.waiting_applications().is_empty());
        assert!(carol.recheck_applications().unwrap().is_empty());
        assert!(carol.waiting_applications().is_empty());
        assert!(carol.take_notices().iter().any(|n| n.contains("did not accept")), "carol is told");
        assert!(carol.guilds().is_empty());

        // Bob is a real member: he can talk, and the rest hear him.
        let general_b = bob.guilds()[0].channels[0].id;
        bob.send(&gid, &general_b, "thanks for having me").unwrap();
        alice.poll().unwrap();
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "thanks for having me"));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_invite_is_a_host_and_a_code_that_shows_the_name_and_fails_clearly() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-short-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bob"));
        let gid = alice.create_guild(&guild_link, "Short Doors").unwrap();
        let invite = alice.invite(&gid).unwrap();
        assert!(invite.len() < 40, "typeable: {invite} is {} characters", invite.len());
        assert!(!invite.contains("cryptiom://"), "{invite}");

        // Anyone holding the code sees where it leads, without signing in to anything.
        assert_eq!(Client::invite_name(&invite).unwrap().as_deref(), Some("Short Doors"));
        // Typed by hand: any case, spaces for dashes, look-alike letters.
        let (host, code) = invite.rsplit_once('/').unwrap();
        let typed = format!("{host}/{}", code.to_lowercase().replace('-', " ").replace('0', "o"));
        assert_eq!(Client::invite_name(&typed).unwrap().as_deref(), Some("Short Doors"));

        // A mistyped character is caught before anything is sent; a code nobody made is "not found"; a bad host is a network error.
        let mut bytes: Vec<u8> = code.bytes().collect();
        if let Some(b) = bytes.first_mut() {
            *b = if *b == b'7' { b'8' } else { b'7' };
        }
        let mistyped = format!("{host}/{}", String::from_utf8(bytes).unwrap());
        assert!(Client::invite_name(&mistyped).unwrap_err().to_string().contains("mistyped"));
        let made_up = format!("{host}/{}", cryptiom_invites::InviteCode::random().unwrap().text());
        assert!(Client::invite_name(&made_up).unwrap_err().to_string().contains("does not exist"));
        assert!(Client::invite_name(&format!("127.0.0.1:1/{code}")).is_err());

        // Bob joins with it; once it is revoked nobody can use it.
        bob.join(&invite).unwrap();
        assert_eq!(bob.guilds().len(), 1);
        let id = alice.admin(&gid).unwrap().invites[0].id.clone();
        alice.revoke_invite(&gid, &id).unwrap();
        assert!(Client::invite_name(&invite).unwrap_err().to_string().contains("does not exist"));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_invite_is_refused_through_a_person_in_the_middle_even_with_the_right_code() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let middle = relay_as_attacker(s.guild_addr, guild_link.clone()).await;
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-mitm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, mut bob) = (Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap().0, Client::create_account(&dir.join("b"), "pw", &id_link, "bobby", "test-password", Some("welcome-code")).unwrap().0);
        let gid = alice.create_guild(&guild_link, "Honest").unwrap();
        let invite = alice.invite(&gid).unwrap();
        let (_, code) = invite.rsplit_once('/').unwrap();
        // Straight to the server, the invite works.
        assert_eq!(Client::invite_name(&invite).unwrap().as_deref(), Some("Honest"));
        // Through a person in the middle, with the very same code, it does not: they can pass the server's answers along, but the server's proof is about their connection, not this one.
        let through = format!("127.0.0.1:{}/{code}", middle.port());
        let refused = Client::invite_name(&through).unwrap_err().to_string();
        assert!(refused.contains("binding proof does not verify"), "{refused}");
        assert!(bob.join(&through).is_err(), "nor can bob join through them");
        assert!(bob.guilds().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_pasted_invite_link_makes_an_account_and_joins_the_community() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-onelink-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut founder, _) = Client::create_account(&dir.join("f"), "pw", &id_link, "founder", "test-password", Some("welcome-code")).unwrap();
        let gid = founder.create_guild(&guild_link, "Open House").unwrap();
        let invite = founder.invite(&gid).unwrap();

        // A newcomer with nothing but the link (and, on this invite-only realm, the realm's code).
        let (mut newbie, codes) = Client::create_account(&dir.join("n"), "pw", &invite, "newbie", "test-password", Some("welcome-code")).unwrap();
        assert!(!codes.is_empty());
        assert_eq!(newbie.guilds().len(), 1, "joined the community in the same step");
        assert_eq!(newbie.guilds()[0].name, "Open House");
        let general = newbie.guilds()[0].channels[0].id;
        newbie.send(&gid, &general, "hello from a brand new account").unwrap();
        founder.poll().unwrap();
        assert!(founder.history(&gid, &general).iter().any(|m| m.text == "hello from a brand new account"));
        // A link without a home server cannot create an account on its own.
        assert!(Client::create_account(&dir.join("x"), "pw", "cryptiom://share/AAAA", "x", "test-password", None).is_err());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invites_have_options_and_statuses_are_declared_by_the_client() {
    use cryptiom_client::{Client, InviteSettings, Presence};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-invopt-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Options").unwrap();

        // A permanent link with no use limit, and a one-use link.
        let forever = alice.create_invite(&gid, &InviteSettings { expires_in: None, max_uses: 0, requires_approval: false, role: None }).unwrap();
        let once = alice.create_invite(&gid, &InviteSettings { expires_in: Some(std::time::Duration::from_secs(3600)), max_uses: 1, requires_approval: false, role: None }).unwrap();
        let list = alice.admin(&gid).unwrap().invites.clone();
        assert_eq!(list.len(), 2);
        assert!(list.iter().any(|i| i.expires_at.is_none() && i.max_uses == 0 && i.link.as_deref() == Some(forever.as_str())), "the permanent link is listed with its link");
        assert!(list.iter().any(|i| i.max_uses == 1 && i.expires_at.is_some() && i.can_revoke));

        // The one-use link is spent by the first person; the list drops it.
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&once).unwrap();
        let (mut carol, _) = Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap();
        assert!(carol.join(&once).is_err(), "a used-up invite is refused");
        alice.poll().unwrap();
        assert_eq!(alice.admin(&gid).unwrap().invites.len(), 1);

        // A link can hand out a role: whoever joins through it holds the role.
        alice.create_role(&gid, "Guests", 0, cryptiom_guild_state::Permissions::VIEW_CHANNEL.bits()).unwrap();
        let role = alice.admin(&gid).unwrap().roles.iter().find(|r| r.name == "Guests").map(|r| r.id.clone()).unwrap();
        let role: [u8; 16] = std::array::from_fn(|i| u8::from_str_radix(role.get(i * 2..i * 2 + 2).unwrap(), 16).unwrap());
        let with_role = alice.create_invite(&gid, &InviteSettings { expires_in: None, max_uses: 0, requires_approval: false, role: Some(role) }).unwrap();
        let (mut dave, _) = Client::create_account(&dir.join("d"), "pw", &id_link, "dave", "test-password", Some("welcome-code")).unwrap();
        dave.join(&with_role).unwrap();
        alice.poll().unwrap();
        let held = alice.admin(&gid).unwrap().members.iter().find(|m| m.name == "dave").map(|m| m.roles.clone()).unwrap_or_default();
        assert_eq!(held, vec!["Guests".to_owned()], "the invite's role is given on joining");
        let role_link_id = alice.admin(&gid).unwrap().invites.iter().find(|i| i.link.as_deref() == Some(with_role.as_str())).map(|i| i.id.clone()).unwrap();
        alice.revoke_invite(&gid, &role_link_id).unwrap();

        // Presence: a client declares its status; others see it. Invisible looks offline.
        alice.set_status(Presence::DoNotDisturb);
        bob.poll().unwrap();
        bob.set_status(Presence::Idle);
        alice.poll().unwrap();
        let seen = |c: &Client, who: &str| c.admin(&gid).unwrap().members.iter().find(|m| m.name == who).and_then(|m| m.status);
        // Statuses refresh on the client's own beat, so force one by changing status again.
        alice.set_status(Presence::DoNotDisturb);
        assert_eq!(seen(&alice, "bob"), Some(Presence::Idle), "alice sees bob's declared status");
        bob.set_status(Presence::Online);
        assert_eq!(seen(&bob, "alice"), Some(Presence::DoNotDisturb));
        alice.set_status(Presence::Invisible);
        bob.set_status(Presence::Online);
        assert_eq!(seen(&bob, "alice"), None, "invisible shows as offline");
        alice.go_offline();

        // Revoking stops the permanent link; people already in stay.
        let id = alice.admin(&gid).unwrap().invites[0].id.clone();
        alice.revoke_invite(&gid, &id).unwrap();
        assert!(alice.admin(&gid).unwrap().invites.is_empty());
        assert!(carol.join(&forever).is_err(), "a revoked invite is refused");
        assert_eq!(alice.admin(&gid).unwrap().members.len(), 3);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_with_several_addresses_uses_the_one_that_answers() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    // The way a home server is advertised: a local address first, then the public one. Here the first is dead (as the
    // local address is from outside the home network) and only the second answers.
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:1,127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-multi-addr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        alice.send(&gid, &general, "works through the second address").unwrap();
        // The share link carries both addresses, so whoever joins gets the same fallback.
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();
        assert_eq!(bob.guilds().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}
