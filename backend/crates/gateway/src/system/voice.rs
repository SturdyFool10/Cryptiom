//! Voice calls through the relay.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_people_join_a_voice_channel_and_hear_each_other_through_the_relay() {
    use cryptiom_client::Client;
    use cryptiom_client::audio::SyntheticAudio;
    use cryptiom_pinned_tls::enroll::Enrollment;
    use cryptiom_voice::relay::{Relay, RelayConfig};
    let s = start().await;
    // A relay that trusts this guild server, and the guild server told where it is.
    let (rsk, rpk) = hpke::generate_keypair();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(30))).unwrap();
    let relay_addr = sock.local_addr().unwrap();
    let mut relay = Relay::new(RelayConfig::default(), rsk, vec![s.guild_svc.installation_public_key()]);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2000];
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                for o in relay.handle(UtcMicros::now(), from, &buf[..n]) {
                    let _ = sock.send_to(&o.bytes, o.to);
                }
            }
        }
    });
    s.guild_svc.enable_media_relay(cryptiom_guild_service::MediaRelayInfo { address: relay_addr.to_string(), public_key: rpk });

    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-voice-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Voice").unwrap();
        let lounge = alice.add_voice_channel(&gid, "lounge").unwrap();
        assert!(alice.guilds()[0].channels.iter().any(|c| c.voice && c.name == "lounge"));
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();
        assert!(bob.guilds()[0].channels.iter().any(|c| c.voice && c.name == "lounge"), "bob joined the voice channel's key group too");
        // The call's text chat exists next to it, as a normal channel.
        assert!(bob.guilds()[0].channels.iter().filter(|c| !c.voice).count() >= 2);

        let (alice_mic, _) = SyntheticAudio::new(Some(440.0));
        let (bob_ears, heard) = SyntheticAudio::new(None);
        alice.join_call_with(&gid, &lounge, move |_| Ok(Box::new(alice_mic))).unwrap();
        bob.join_call_with(&gid, &lounge, move |_| Ok(Box::new(bob_ears))).unwrap();
        assert_eq!(alice.call().unwrap().channel, lounge);

        // Keys travel at poll time: alice sees bob arrive and rekeys for both of them, bob picks it up.
        let (g_alice_alone, _) = alice.call_key_info().unwrap();
        alice.poll().unwrap();
        bob.poll().unwrap();
        alice.poll().unwrap();
        let (g_alice_pair, held_a) = alice.call_key_info().unwrap();
        let (_, held_b) = bob.call_key_info().unwrap();
        assert!(g_alice_pair > g_alice_alone, "a join rekeys the call");
        assert_eq!((held_a, held_b), (1, 1), "each holds the other's key");

        std::thread::sleep(std::time::Duration::from_millis(900));
        let loud = heard.lock_or_recover().iter().filter(|(_, pcm)| cryptiom_client::media::level(pcm) > 0.1).count();
        assert!(loud >= 15, "bob heard alice speak through the relay ({loud} frames)");

        // The roster shows both, and bob sees alice speaking.
        alice.poll().unwrap();
        bob.poll().unwrap();
        let names: Vec<String> = bob.guilds()[0].channels.iter().find(|c| c.voice).unwrap().participants.iter().map(|p| p.name.clone()).collect();
        assert_eq!(names.len(), 2, "{names:?}");

        // Mute and deafen flow to the server and to others.
        alice.set_call_state(true, false, false, false).unwrap();
        bob.poll().unwrap();
        let alice_row = bob.guilds()[0].channels.iter().find(|c| c.voice).unwrap().participants.iter().find(|p| p.muted).cloned();
        assert!(alice_row.is_some(), "others see that alice is muted");

        // Leaving removes you from the roster.
        bob.leave_call().unwrap();
        alice.poll().unwrap();
        assert_eq!(alice.guilds()[0].channels.iter().find(|c| c.voice).unwrap().participants.len(), 1);
        let (g_after_leave, held_after) = alice.call_key_info().unwrap();
        assert!(g_after_leave > g_alice_pair, "a leave rekeys the call, and the new key goes to nobody who left");
        assert_eq!(held_after, 0, "alice no longer holds a key for someone who left");
        alice.leave_call().unwrap();
        assert!(alice.call().is_none());
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn someone_the_server_removes_from_a_call_is_cut_off_at_the_relay_at_once() {
    use cryptiom_client::Client;
    use cryptiom_client::audio::SyntheticAudio;
    use cryptiom_pinned_tls::enroll::Enrollment;
    use cryptiom_voice::relay::{Relay, RelayConfig};
    let s = start().await;
    let (rsk, rpk) = hpke::generate_keypair();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(20))).unwrap();
    let relay_addr = sock.local_addr().unwrap();
    let mut relay = Relay::new(RelayConfig::default(), rsk, vec![s.guild_svc.installation_public_key()]);
    let (stop, sessions) = (Arc::new(std::sync::atomic::AtomicBool::new(false)), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
    let (stop2, sessions2) = (stop.clone(), sessions.clone());
    std::thread::spawn(move || {
        let mut buf = [0u8; 2000];
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                for o in relay.handle(UtcMicros::now(), from, &buf[..n]) {
                    let _ = sock.send_to(&o.bytes, o.to);
                }
            }
            sessions2.store(relay.stats().sessions, std::sync::atomic::Ordering::Relaxed);
        }
    });
    s.guild_svc.enable_media_relay(cryptiom_guild_service::MediaRelayInfo { address: relay_addr.to_string(), public_key: rpk });
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-revoke-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |n: &str| Client::create_account(&dir.join(n), "pw", &id_link, n, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bobby"));
        let gid = alice.create_guild(&guild_link, "Cut").unwrap();
        let lounge = alice.add_voice_channel(&gid, "lounge").unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        let (alice_mic, _) = SyntheticAudio::new(Some(440.0));
        let (bob_mic, _) = SyntheticAudio::new(Some(220.0));
        alice.join_call_with(&gid, &lounge, move |_| Ok(Box::new(alice_mic))).unwrap();
        bob.join_call_with(&gid, &lounge, move |_| Ok(Box::new(bob_mic))).unwrap();
        let wait_for = |n: usize| {
            for _ in 0..100 {
                if sessions.load(std::sync::atomic::Ordering::Relaxed) == n {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            false
        };
        assert!(wait_for(2), "both are on the relay");
        // The guild removes bob while his app still runs and keeps sending: the relay stops him at once, without waiting for his ticket to end.
        alice.poll().unwrap();
        let bob_id = alice.admin(&gid).unwrap().members.iter().find(|m| m.name == "bobby").unwrap().account.clone();
        alice.kick(&gid, &bob_id).unwrap();
        assert!(wait_for(1), "bob's session ended at the relay (still {})", sessions.load(std::sync::atomic::Ordering::Relaxed));
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert_eq!(sessions.load(std::sync::atomic::Ordering::Relaxed), 1, "and his ticket cannot bring it back");
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_stays_alive_on_its_own_heartbeat_and_a_dead_client_is_swept() {
    use cryptiom_client::Client;
    use cryptiom_client::audio::SyntheticAudio;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let (rsk, rpk) = hpke::generate_keypair();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(30))).unwrap();
    let relay_addr = sock.local_addr().unwrap();
    let mut relay = cryptiom_voice::relay::Relay::new(cryptiom_voice::relay::RelayConfig::default(), rsk, vec![s.guild_svc.installation_public_key()]);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2000];
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                for o in relay.handle(UtcMicros::now(), from, &buf[..n]) {
                    let _ = sock.send_to(&o.bytes, o.to);
                }
            }
        }
    });
    s.guild_svc.enable_media_relay(cryptiom_guild_service::MediaRelayInfo { address: relay_addr.to_string(), public_key: rpk });
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let svc = s.guild_svc.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-beat-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |n: &str| Client::create_account(&dir.join(n), "pw", &id_link, n, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bobby"));
        let gid = alice.create_guild(&guild_link, "Beat").unwrap();
        let lounge = alice.add_voice_channel(&gid, "lounge").unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        let (a_mic, _) = SyntheticAudio::new(None);
        let (b_mic, _) = SyntheticAudio::new(None);
        alice.join_call_with(&gid, &lounge, move |_| Ok(Box::new(a_mic))).unwrap();
        bob.join_call_with(&gid, &lounge, move |_| Ok(Box::new(b_mic))).unwrap();
        // Neither client polls, ticks or speaks for longer than the server waits; the heartbeats alone keep both in the call.
        let ttl = std::time::Duration::from_micros(cryptiom_constants::backend::guild_service::voice::IDLE_TTL_MICROS as u64);
        std::thread::sleep(ttl + std::time::Duration::from_secs(2));
        assert_eq!(svc.sweep_voice(), 0, "two live calls are not swept");
        // One vanishes (the app was killed, so nothing says goodbye): its heartbeat stops with it and it is swept; the other stays.
        drop(bob);
        std::thread::sleep(ttl + std::time::Duration::from_secs(2));
        assert_eq!(svc.sweep_voice(), 1, "the one that went away is dropped");
        alice.poll().unwrap();
        assert_eq!(alice.guilds()[0].channels.iter().find(|c| c.voice).unwrap().participants.len(), 1);
        assert!(alice.call().is_some());
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_in_a_call_reaches_the_others_at_once_without_waiting_for_a_poll() {
    use cryptiom_client::Client;
    use cryptiom_client::audio::SyntheticAudio;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let (rsk, rpk) = hpke::generate_keypair();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(30))).unwrap();
    let relay_addr = sock.local_addr().unwrap();
    let mut relay = cryptiom_voice::relay::Relay::new(cryptiom_voice::relay::RelayConfig::default(), rsk, vec![s.guild_svc.installation_public_key()]);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2000];
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                for o in relay.handle(UtcMicros::now(), from, &buf[..n]) {
                    let _ = sock.send_to(&o.bytes, o.to);
                }
            }
        }
    });
    s.guild_svc.enable_media_relay(cryptiom_guild_service::MediaRelayInfo { address: relay_addr.to_string(), public_key: rpk });
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-push-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |n: &str| Client::create_account(&dir.join(n), "pw", &id_link, n, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bobby"));
        let gid = alice.create_guild(&guild_link, "Push").unwrap();
        let lounge = alice.add_voice_channel(&gid, "lounge").unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        // Bob is told, by a waker, that something changed.
        let woken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let w = woken.clone();
        bob.set_push_waker(Arc::new(move || {
            w.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }));
        bob.poll().unwrap();
        assert_eq!(bob.push_connections(), 1, "one connection to the one server with a voice channel");
        let wait = |f: &dyn Fn() -> bool| {
            for _ in 0..250 {
                if f() {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            false
        };
        // Once the connection is up it looks at everything once; after that, only what the server says.
        assert!(wait(&|| woken.load(std::sync::atomic::Ordering::Relaxed) > 0), "the connection came up");
        bob.apply_pushed().unwrap();
        let before = woken.load(std::sync::atomic::Ordering::Relaxed);
        let (a_mic, _) = SyntheticAudio::new(None);
        alice.join_call_with(&gid, &lounge, move |_| Ok(Box::new(a_mic))).unwrap();
        let people = |c: &Client| c.guilds()[0].channels.iter().find(|ch| ch.voice).unwrap().participants.clone();
        assert!(wait(&|| woken.load(std::sync::atomic::Ordering::Relaxed) > before), "bob was told someone joined, without polling");
        assert!(bob.apply_pushed().unwrap());
        assert_eq!(people(&bob).len(), 1, "and sees them");
        // A mute shows up for bob the same way.
        let before = woken.load(std::sync::atomic::Ordering::Relaxed);
        alice.set_call_state(true, false, false, false).unwrap();
        assert!(wait(&|| woken.load(std::sync::atomic::Ordering::Relaxed) > before), "bob was told alice muted");
        assert!(bob.apply_pushed().unwrap());
        assert!(people(&bob).iter().any(|p| p.muted), "bob sees alice muted");
        // And leaving.
        let before = woken.load(std::sync::atomic::Ordering::Relaxed);
        alice.leave_call().unwrap();
        assert!(wait(&|| woken.load(std::sync::atomic::Ordering::Relaxed) > before));
        assert!(bob.apply_pushed().unwrap());
        assert!(people(&bob).is_empty());
        // Not only calls: a change to the guild itself (a channel made) reaches bob the same way, and he looks at the guild at once.
        let before = woken.load(std::sync::atomic::Ordering::Relaxed);
        alice.add_channel(&gid, "made-while-bob-waited").unwrap();
        assert!(wait(&|| woken.load(std::sync::atomic::Ordering::Relaxed) > before), "bob was told the guild changed");
        assert!(bob.apply_pushed().unwrap());
        assert!(bob.guilds()[0].channels.iter().any(|c| c.name == "made-while-bob-waited"), "and has the new channel without polling");
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_emoji_and_the_soundboard_work_without_a_count_limit_and_a_sound_is_heard_through_the_relay() {
    use cryptiom_client::Client;
    use cryptiom_client::audio::SyntheticAudio;
    use cryptiom_pinned_tls::enroll::Enrollment;
    use cryptiom_voice::relay::{Relay, RelayConfig};
    let s = start().await;
    let (rsk, rpk) = hpke::generate_keypair();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(30))).unwrap();
    let relay_addr = sock.local_addr().unwrap();
    let mut relay = Relay::new(RelayConfig::default(), rsk, vec![s.guild_svc.installation_public_key()]);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2000];
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                for o in relay.handle(UtcMicros::now(), from, &buf[..n]) {
                    let _ = sock.send_to(&o.bytes, o.to);
                }
            }
        }
    });
    s.guild_svc.enable_media_relay(cryptiom_guild_service::MediaRelayInfo { address: relay_addr.to_string(), public_key: rpk });
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-expr-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bob"));
        let gid = alice.create_guild(&guild_link, "Fun").unwrap();
        let lounge = alice.add_voice_channel(&gid, "lounge").unwrap();
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();

        // A little WAV: half a second of a 440 Hz tone.
        let tone: Vec<u8> = {
            let data: Vec<u8> = (0..24_000).flat_map(|i| (((i as f32 * 440.0 * std::f32::consts::TAU / 48_000.0).sin() * 20_000.0) as i16).to_le_bytes()).collect();
            let mut w = b"RIFF".to_vec();
            w.extend(((36 + data.len()) as u32).to_le_bytes());
            w.extend(b"WAVEfmt ");
            w.extend(16u32.to_le_bytes());
            w.extend(1u16.to_le_bytes());
            w.extend(1u16.to_le_bytes());
            w.extend(48_000u32.to_le_bytes());
            w.extend(96_000u32.to_le_bytes());
            w.extend(2u16.to_le_bytes());
            w.extend(16u16.to_le_bytes());
            w.extend(b"data");
            w.extend((data.len() as u32).to_le_bytes());
            w.extend(data);
            w
        };
        let gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;".to_vec();

        // Bob has no right to add; the owner does. Files that are not what they say are refused before anything is sent.
        assert!(bob.add_expression(&gid, false, "party", "party.gif", gif.clone()).is_err(), "no CREATE_EXPRESSIONS");
        assert!(alice.add_expression(&gid, false, "x", "x.gif", gif.clone()).is_err(), "name too short");
        assert!(alice.add_expression(&gid, false, "fake", "fake.png", b"just words".to_vec()).is_err(), "not a picture");
        assert!(alice.add_expression(&gid, true, "noise", "noise.mp3", b"not music".to_vec()).is_err(), "not a playable sound");
        alice.add_expression(&gid, false, "party", "party.gif", gif.clone()).unwrap();
        alice.add_expression(&gid, true, "beep", "beep.wav", tone.clone()).unwrap();
        // No limit on how many: a hundred more.
        for n in 0..100 {
            alice.add_expression(&gid, false, &format!("pic_{n}"), "p.gif", gif.iter().copied().chain(std::iter::repeat_n(0, n + 1)).collect()).unwrap();
        }
        bob.poll().unwrap();
        let listed = bob.admin(&gid).unwrap().expressions.clone();
        assert_eq!(listed.len(), 102);
        let beep = listed.iter().find(|e| e.name == "beep").unwrap().clone();
        assert!(beep.sound && beep.media_type == "audio/wav" && !beep.can_edit);
        let party = listed.iter().find(|e| e.name == "party").unwrap().clone();
        assert_eq!(*bob.expression_file(&gid, &party.hash).unwrap(), gif, "a member gets the file, checked against its hash");
        assert!(bob.rename_expression(&gid, &party.id, "mine").is_err());
        alice.rename_expression(&gid, &party.id, "party_time").unwrap();
        alice.delete_expression(&gid, &listed.iter().find(|e| e.name == "pic_0").unwrap().id).unwrap();
        bob.poll().unwrap();
        assert_eq!(bob.admin(&gid).unwrap().expressions.len(), 101);
        assert!(bob.admin(&gid).unwrap().expressions.iter().any(|e| e.name == "party_time"));

        // The soundboard: both in the call; bob's microphone is silent, and he plays the sound; alice hears it through the relay.
        let (bob_mic, _) = SyntheticAudio::new(None);
        let (alice_ears, heard) = SyntheticAudio::new(None);
        assert!(bob.play_sound(&gid, &beep.hash).is_err(), "not in a call yet");
        alice.join_call_with(&gid, &lounge, move |_| Ok(Box::new(alice_ears))).unwrap();
        bob.join_call_with(&gid, &lounge, move |_| Ok(Box::new(bob_mic))).unwrap();
        alice.poll().unwrap();
        bob.poll().unwrap();
        alice.poll().unwrap();
        bob.play_sound(&gid, &beep.hash).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1200));
        let loud = heard.lock_or_recover().iter().filter(|(_, pcm)| cryptiom_client::media::level(pcm) > 0.1).count();
        assert!(loud >= 15, "alice heard the sound bob played ({loud} loud frames)");
        // Muted, bob may not play one.
        bob.set_call_state(true, false, false, false).unwrap();
        assert!(bob.play_sound(&gid, &beep.hash).is_err());
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_camera_in_a_guild_call_is_declared_to_the_server_shown_to_the_others_and_let_go_of_when_it_goes_off() {
    use cryptiom_client::Client;
    use cryptiom_client::audio::SyntheticAudio;
    use cryptiom_client_model::video::{EncoderPreference, Video, VideoFormat};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let (rsk, rpk) = hpke::generate_keypair();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(20))).unwrap();
    let relay_addr = sock.local_addr().unwrap();
    let mut relay = cryptiom_voice::relay::Relay::new(cryptiom_voice::relay::RelayConfig::default(), rsk, vec![s.guild_svc.installation_public_key()]);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2000];
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                for o in relay.handle(UtcMicros::now(), from, &buf[..n]) {
                    let _ = sock.send_to(&o.bytes, o.to);
                }
            }
        }
    });
    s.guild_svc.enable_media_relay(cryptiom_guild_service::MediaRelayInfo { address: relay_addr.to_string(), public_key: rpk });
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-camera-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |n: &str| Client::create_account(&dir.join(n), "pw", &id_link, n, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bobby"));
        let gid = alice.create_guild(&guild_link, "Faces").unwrap();
        let lounge = alice.add_voice_channel(&gid, "lounge").unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        let (a_mic, _) = SyntheticAudio::new(None);
        let (b_mic, _) = SyntheticAudio::new(None);
        alice.join_call_with(&gid, &lounge, move |_| Ok(Box::new(a_mic))).unwrap();
        bob.join_call_with(&gid, &lounge, move |_| Ok(Box::new(b_mic))).unwrap();
        // No camera in a call that has none: refused, not silently ignored.
        assert!(Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap().0.start_camera().is_err(), "a camera is only for a call");

        alice.set_video(Video { fps: 15, encoder: EncoderPreference::Software, formats: vec![VideoFormat::Mjpeg], ..Video::default() });
        alice.start_camera_from(|| Ok(Box::new(cryptiom_webcam::capture::TestPattern::new(320, 240, 15)))).unwrap();
        assert!(alice.camera_on());
        // Everyone is told by the server, not by the sender's say-so alone; bob looks and then sees.
        let mut seen = None;
        for _ in 0..120 {
            alice.poll().unwrap();
            bob.poll().unwrap();
            if let Some(pictures) = bob.call_pictures()
                && let Some(slot) = pictures.slots().first().copied()
                && let Some(p) = bob.call_picture(slot)
            {
                seen = Some((slot, p));
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if seen.is_none() {
            let roster = bob.guilds()[0].channels.iter().find(|c| c.voice).map(|c| c.participants.clone());
            panic!("no picture; roster {roster:?}; alice camera {:?}; bob pictures {:?}", alice.camera_info(), bob.call_pictures().map(|p| p.slots()));
        }
        let (slot, shown) = seen.expect("bob saw alice's camera");
        assert_eq!((shown.picture.width, shown.picture.height), (320, 240));
        let roster = bob.guilds()[0].channels.iter().find(|c| c.voice).unwrap().participants.clone();
        assert!(roster.iter().any(|p| p.camera), "the server shows alice as live: {roster:?}");
        let info = alice.camera_info().unwrap();
        assert!(info.error.is_none() && info.encoder.is_some_and(|e| e.contains("Motion JPEG")));

        alice.stop_camera().unwrap();
        assert!(!alice.camera_on());
        for _ in 0..80 {
            bob.poll().unwrap();
            if bob.call_picture(slot).is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(bob.call_picture(slot).is_none(), "bob let go of the picture");
        let roster = bob.guilds()[0].channels.iter().find(|c| c.voice).unwrap().participants.clone();
        assert!(roster.iter().all(|p| !p.camera));
        // Leaving the call lets go of everything.
        alice.start_camera_from(|| Ok(Box::new(cryptiom_webcam::capture::TestPattern::new(320, 240, 15)))).unwrap();
        alice.leave_call().unwrap();
        assert!(alice.call_pictures().is_none() && !alice.camera_on());
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}
