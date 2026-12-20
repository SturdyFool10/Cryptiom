//! Tests of the relay.

use super::*;

fn t(s: i64) -> UtcMicros {
    UtcMicros::from_unix_micros(s * 1_000_000)
}

fn addr(n: u16) -> SocketAddr {
    format!("203.0.113.{}:{}", n % 250 + 1, 40000 + n).parse().unwrap()
}

struct World {
    relay: Relay,
    guild: SigningKey,
    room: Room,
}

fn world() -> World {
    let guild = SigningKey::generate().unwrap();
    let (sk, _) = hpke::generate_keypair();
    World { relay: Relay::new(RelayConfig::default(), sk, vec![guild.verifying_key()]), guild, room: ([1; 16], [2; 16]) }
}

impl World {
    fn ticket(&self, participant: u32, join_by: i64) -> (MediaTicket, Vec<u8>) {
        let tk = MediaTicket::new(self.room, participant, t(join_by), true, t(join_by + 3600)).unwrap();
        let sealed = tk.seal(&self.guild, &self.relay.public_key()).unwrap();
        (tk, sealed)
    }

    fn join(&mut self, participant: u32, from: SocketAddr, now: i64) -> MediaClient {
        let (tk, sealed) = self.ticket(participant, now + 60);
        let mut c = MediaClient::new(participant, &tk.session_key, sealed);
        let out = self.relay.handle(t(now), from, &c.hello());
        assert_eq!(out.len(), 1, "HELLO_OK");
        assert_eq!(c.open(&out[0].bytes).unwrap(), Inbound::HelloOk);
        c
    }
}

#[test]
fn media_reaches_everyone_else_and_only_them() {
    let mut w = world();
    let (a, b, c) = (addr(1), addr(2), addr(3));
    let mut ca = w.join(1, a, 100);
    let mut cb = w.join(2, b, 100);
    let mut cc = w.join(3, c, 100);
    let pkt = ca.media(b"opaque sframe bytes").unwrap();
    let out = w.relay.handle(t(101), a, &pkt);
    assert_eq!(out.len(), 2);
    assert!(out.iter().all(|o| o.to != a), "never echoed back");
    for (o, cl) in [(b, &mut cb), (c, &mut cc)] {
        let d = out.iter().find(|x| x.to == o).unwrap();
        assert_eq!(cl.open(&d.bytes).unwrap(), Inbound::Media { from: 1, payload: b"opaque sframe bytes".to_vec() });
    }
    // The relay re-encrypts per receiver: the two forwarded datagrams differ.
    assert_ne!(out[0].bytes, out[1].bytes);
}

#[test]
fn reports_say_who_loses_packets_on_the_way_up_and_clients_count_what_went_missing_on_the_way_down() {
    let mut w = world();
    let (a, b) = (addr(1), addr(2));
    let mut ca = w.join(1, a, 100);
    let mut cb = w.join(2, b, 100);
    // Alice sends four datagrams and the relay hears the first and the last: two went missing on the way up.
    let sent: Vec<Vec<u8>> = (0..4).map(|_| ca.media(b"x").unwrap()).collect();
    w.relay.handle(t(101), a, &sent[0]);
    w.relay.handle(t(101), a, &sent[3]);
    let reports = w.relay.reports(120, true);
    assert_eq!(reports.len(), 2, "every session in the room gets one");
    let to_bob = reports.iter().find(|o| o.to == b).unwrap();
    assert_eq!(cb.open(&to_bob.bytes).unwrap(), Inbound::Report(Report { overloaded: true, load_permille: 120, losses: vec![(1, 500)] }));
    // Bob was sent the hello reply, two forwarded frames he did not open here, and the report: two went missing on the way down.
    assert_eq!(cb.take_down_loss(), (2, 2));
    assert_eq!(cb.take_down_loss(), (0, 0), "counting starts afresh");
    // The next report has nothing to name.
    let again = w.relay.reports(0, false);
    let to_bob = again.iter().find(|o| o.to == b).unwrap();
    assert_eq!(cb.open(&to_bob.bytes).unwrap(), Inbound::Report(Report::default()));
}

#[test]
fn reports_round_trip() {
    let r = Report { overloaded: true, load_permille: 910, losses: vec![(3, 250), (9, 1000)] };
    assert_eq!(Report::decode(&r.encode()), Some(r));
    assert_eq!(Report::decode(&[0, 0, 0, 2, 0, 0, 0, 1, 0, 5]), None, "fewer entries than it says");
    assert_eq!(Report::decode(&[]), None);
}

#[test]
fn rooms_are_separate() {
    let mut w = world();
    let mut ca = w.join(1, addr(1), 100);
    // Someone in another room.
    let other = ([9; 16], [9; 16]);
    let tk = MediaTicket::new(other, 7, t(160), true, t(4000)).unwrap();
    let mut cx = MediaClient::new(7, &tk.session_key, tk.seal(&w.guild, &w.relay.public_key()).unwrap());
    w.relay.handle(t(100), addr(9), &cx.hello());
    let out = w.relay.handle(t(101), addr(1), &ca.media(b"x").unwrap());
    assert!(out.is_empty(), "nobody else in this room");
    let _ = cx.keep_alive();
}

#[test]
fn tickets_must_come_from_a_trusted_guild_for_this_relay_in_time() {
    let mut w = world();
    // Signed by a stranger.
    let evil = SigningKey::generate().unwrap();
    let tk = MediaTicket::new(w.room, 1, t(160), true, t(4000)).unwrap();
    let c = MediaClient::new(1, &tk.session_key, tk.seal(&evil, &w.relay.public_key()).unwrap());
    assert!(w.relay.handle(t(100), addr(1), &c.hello()).is_empty(), "untrusted signer");
    // Sealed to a different relay.
    let (_, other_pk) = hpke::generate_keypair();
    let c = MediaClient::new(1, &tk.session_key, tk.seal(&w.guild, &other_pk).unwrap());
    assert!(w.relay.handle(t(100), addr(1), &c.hello()).is_empty(), "another relay's ticket");
    // Expired.
    let c = MediaClient::new(1, &tk.session_key, tk.seal(&w.guild, &w.relay.public_key()).unwrap());
    assert!(w.relay.handle(t(161), addr(1), &c.hello()).is_empty(), "expired");
    assert!(!w.relay.handle(t(159), addr(1), &c.hello()).is_empty(), "in time");
    assert_eq!(w.relay.stats().sessions, 1);
    // Garbage.
    for junk in [vec![], vec![1], vec![1, 0], vec![1, 0, 9, 9, 9], vec![0; 2000], vec![2, 1, 0, 0]] {
        assert!(w.relay.handle(t(100), addr(5), &junk).is_empty());
    }
}

#[test]
fn a_captured_hello_cannot_be_replayed_from_elsewhere() {
    let mut w = world();
    let (tk, sealed) = w.ticket(1, 160);
    let c = MediaClient::new(1, &tk.session_key, sealed);
    assert_eq!(w.relay.handle(t(100), addr(1), &c.hello()).len(), 1);
    assert!(w.relay.handle(t(101), addr(66), &c.hello()).is_empty(), "attacker replays it from another address");
    assert_eq!(w.relay.handle(t(102), addr(1), &c.hello()).len(), 1, "the client's own retry still works");
    // The attacker did not take over the session.
    let mut cb = w.join(2, addr(2), 103);
    let mut ca = MediaClient::new(1, &tk.session_key, vec![]);
    let out = w.relay.handle(t(104), addr(2), &cb.media(b"hi").unwrap());
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].to, addr(1));
    assert_eq!(ca.open(&out[0].bytes).unwrap(), Inbound::Media { from: 2, payload: b"hi".to_vec() });
}

#[test]
fn forged_replayed_and_tampered_packets_are_dropped() {
    let mut w = world();
    let mut ca = w.join(1, addr(1), 100);
    let _cb = w.join(2, addr(2), 100);
    let pkt = ca.media(b"voice").unwrap();
    assert_eq!(w.relay.handle(t(101), addr(1), &pkt).len(), 1);
    assert!(w.relay.handle(t(101), addr(1), &pkt).is_empty(), "replay");
    let mut bad = ca.media(b"voice2").unwrap();
    *bad.last_mut().unwrap() ^= 1;
    assert!(w.relay.handle(t(102), addr(1), &bad).is_empty(), "tampered");
    // Someone who does not hold the key claiming to be participant 1.
    let mut forger = MediaClient::new(1, &[0xAB; 32], vec![]);
    assert!(w.relay.handle(t(102), addr(77), &forger.media(b"x").unwrap()).is_empty(), "forged");
    assert!(w.relay.stats().dropped_auth >= 3);
    // The genuine session is unaffected.
    assert_eq!(w.relay.handle(t(103), addr(1), &ca.media(b"still me").unwrap()).len(), 1);
}

#[test]
fn a_client_survives_nat_rebinding() {
    let mut w = world();
    let mut ca = w.join(1, addr(1), 100);
    let mut cb = w.join(2, addr(2), 100);
    // Participant 1's address changes; its next authentic packet moves the binding.
    let out = w.relay.handle(t(101), addr(11), &ca.media(b"from a new port").unwrap());
    assert_eq!(out.len(), 1);
    let back = w.relay.handle(t(102), addr(2), &cb.media(b"reply").unwrap());
    assert_eq!(back[0].to, addr(11), "now sent to the new address");
}

#[test]
fn the_downlink_rejects_replays_and_tampering_too() {
    let mut w = world();
    let mut ca = w.join(1, addr(1), 100);
    let mut cb = w.join(2, addr(2), 100);
    let out = w.relay.handle(t(101), addr(1), &ca.media(b"x").unwrap());
    assert!(cb.open(&out[0].bytes).is_ok());
    assert_eq!(cb.open(&out[0].bytes), Err(RelayError::Replay));
    let mut t2 = out[0].bytes.clone();
    t2[HEADER] ^= 0x80;
    assert!(cb.open(&t2).is_err());
    assert_eq!(ca.media(&vec![0; MAX_PAYLOAD + 1]), Err(RelayError::TooLarge));
    assert!(ca.media(&vec![0; MAX_PAYLOAD]).is_ok());
}

#[test]
fn replay_window_handles_reordering_and_gaps() {
    let mut r = ReplayWindow::default();
    for c in [5, 3, 4, 200] {
        assert!(r.check(c), "{c}");
        r.record(c);
    }
    assert!(!r.check(3), "seen");
    assert!(!r.check(5), "seen");
    assert!(!r.check(0), "zero is reserved");
    assert!(!r.check(10), "fell out of the 128 window");
    assert!(r.check(150), "within the window and unseen");
}

#[test]
fn rate_limit_idle_expiry_and_bye() {
    let mut w = world();
    w.relay = Relay::new(RelayConfig { burst: 5, rate_per_sec: 1, ..RelayConfig::default() }, w.relay.secret_for_test(), vec![w.guild.verifying_key()]);
    let mut ca = w.join(1, addr(1), 100);
    let mut cb = w.join(2, addr(2), 100);
    let mut delivered = 0;
    for _ in 0..20 {
        delivered += w.relay.handle(t(101), addr(1), &ca.media(b"x").unwrap()).len();
    }
    assert_eq!(delivered, 5, "burst of 5, then dropped");
    assert_eq!(w.relay.stats().dropped_rate, 15);
    // Idle expiry.
    w.relay.tick(t(101 + 31));
    assert_eq!(w.relay.stats().sessions, 0);
    // Bye removes a session at once.
    let mut w = world();
    let mut ca = w.join(1, addr(1), 100);
    let _cb = w.join(2, addr(2), 100);
    w.relay.handle(t(101), addr(1), &ca.bye());
    assert_eq!(w.relay.stats().sessions, 1);
    let _ = cb.keep_alive();
}

#[test]
fn capacity_limits_and_moderator_removal() {
    let mut w = world();
    let secret = w.relay.secret_for_test();
    w.relay = Relay::new(RelayConfig { max_participants_per_room: 2, ..RelayConfig::default() }, secret, vec![w.guild.verifying_key()]);
    let _a = w.join(1, addr(1), 100);
    let _b = w.join(2, addr(2), 100);
    let (tk, sealed) = w.ticket(3, 160);
    let c = MediaClient::new(3, &tk.session_key, sealed);
    assert!(w.relay.handle(t(100), addr(3), &c.hello()).is_empty(), "room is full");
    w.relay.drop_participant(w.room, 2);
    assert_eq!(w.relay.stats().sessions, 1);
    assert_eq!(w.relay.handle(t(101), addr(3), &c.hello()).len(), 1, "room for one more");
}

#[test]
fn listeners_cannot_transmit_and_sessions_end_on_schedule() {
    let mut w = world();
    let mut speaker = w.join(1, addr(1), 100);
    // A listen-only ticket.
    let tk = MediaTicket::new(w.room, 2, t(160), false, t(300)).unwrap();
    let mut listener = MediaClient::new(2, &tk.session_key, tk.seal(&w.guild, &w.relay.public_key()).unwrap());
    assert_eq!(w.relay.handle(t(100), addr(2), &listener.hello()).len(), 1);
    assert!(w.relay.handle(t(101), addr(2), &listener.media(b"sneaky").unwrap()).is_empty(), "no transmit right");
    let heard = w.relay.handle(t(102), addr(1), &speaker.media(b"speech").unwrap());
    assert_eq!(heard.len(), 1, "but it hears the speaker");
    // The listener's session ends at session_until; the speaker's (an hour) does not.
    w.relay.handle(t(299), addr(1), &speaker.keep_alive());
    w.relay.tick(t(301));
    assert_eq!(w.relay.stats().sessions, 1, "the listener's scheduled end came; the live speaker stays");
}

#[test]
fn someone_who_may_not_receive_is_sent_nothing_and_the_flag_survives_the_ticket() {
    let mut w = world();
    let (a, b, c) = (addr(1), addr(2), addr(3));
    let mut ca = w.join(1, a, 100);
    let mut cb = w.join(2, b, 100);
    // Participant 3 holds a ticket that never receives (a moderator deafened them).
    let tk = MediaTicket::new(w.room, 3, t(160), true, t(3700)).unwrap().without_receiving();
    let sealed = tk.seal(&w.guild, &w.relay.public_key()).unwrap();
    let mut cc = MediaClient::new(3, &tk.session_key, sealed.clone());
    assert_eq!(w.relay.handle(t(100), c, &cc.hello()).len(), 1, "they are in the room");
    let (back, _) = MediaTicket::open(&w.relay.secret_for_test(), &sealed).unwrap();
    assert!(!back.recv && back.send);
    let out = w.relay.handle(t(101), a, &ca.media(b"hello").unwrap());
    assert_eq!(out.len(), 1, "only the one who may hear gets it");
    assert_eq!(out[0].to, b);
    assert!(matches!(cb.open(&out[0].bytes), Ok(Inbound::Media { from: 1, .. })));
    // They can still be heard.
    assert_eq!(w.relay.handle(t(102), c, &cc.media(b"mine").unwrap()).len(), 2);
}

#[test]
fn ticket_roundtrip_and_tamper() {
    let guild = SigningKey::generate().unwrap();
    let (sk, pk) = hpke::generate_keypair();
    let tk = MediaTicket::new(([1; 16], [2; 16]), 42, t(10), false, t(900)).unwrap();
    let sealed = tk.seal(&guild, &pk).unwrap();
    let (back, signer) = MediaTicket::open(&sk, &sealed).unwrap();
    assert_eq!(back, tk);
    assert_eq!(signer.to_bytes(), guild.verifying_key().to_bytes());
    for i in [0, 40, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        assert!(MediaTicket::open(&sk, &bad).is_err(), "flip at {i}");
    }
    assert!(MediaTicket::open(&sk, &[]).is_err());
}

#[test]
fn a_trusted_guild_server_ends_a_session_at_once_and_nobody_else_can() {
    let mut w = world();
    let _a = w.join(1, addr(1), 100);
    let _b = w.join(2, addr(2), 100);
    assert_eq!(w.relay.stats().sessions, 2);
    // Not signed by a trusted guild, stale, damaged or for another room: nothing ends.
    let stranger = SigningKey::generate().unwrap();
    assert!(w.relay.handle(t(101), addr(9), &revoke_datagram(&stranger, w.room, 1, t(101))).is_empty());
    w.relay.handle(t(101), addr(9), &revoke_datagram(&w.guild, w.room, 1, t(10)));
    let mut damaged = revoke_datagram(&w.guild, w.room, 1, t(101));
    if let Some(b) = damaged.get_mut(20) {
        *b ^= 1;
    }
    w.relay.handle(t(101), addr(9), &damaged);
    w.relay.handle(t(101), addr(9), &revoke_datagram(&w.guild, ([9; 16], [9; 16]), 1, t(101)));
    w.relay.handle(t(101), addr(9), &revoke_datagram(&w.guild, w.room, 1, t(101))[..100]);
    assert_eq!(w.relay.stats().sessions, 2, "none of those did anything");
    // A trusted one, from anywhere, ends just that participant.
    w.relay.handle(t(102), addr(9), &revoke_datagram(&w.guild, w.room, 1, t(102)));
    assert_eq!(w.relay.stats().sessions, 1);
    w.relay.handle(t(103), addr(9), &revoke_datagram(&w.guild, w.room, 1, t(103)));
    assert_eq!(w.relay.stats().sessions, 1, "ending someone twice ends no one else");
}

#[test]
fn the_default_allowance_carries_the_largest_camera_the_client_sends() {
    // 12 000 kbit/s in 1 000 byte pieces, and the sound beside it, with room to spare.
    let video_pieces_per_second = 12_000 * 1000 / 8 / 1000;
    let sound_packets_per_second = 100;
    let config = RelayConfig::default();
    assert!(config.rate_per_sec >= video_pieces_per_second + sound_packets_per_second, "{} a second", config.rate_per_sec);
    assert!(config.burst >= config.rate_per_sec, "a burst of at least a second's worth, for the key frames a picture starts with");
}
