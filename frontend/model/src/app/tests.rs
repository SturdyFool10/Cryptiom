//! Tests of the plain data the window and the worker pass each other.

use super::*;

#[test]
fn times_are_shown_and_read_in_the_chosen_zone() {
    let noon_utc = 951_782_400_000_000 + 12 * 3_600_000_000; // 2000-02-29 12:00 UTC
    assert_eq!(date_time(noon_utc), "2000-02-29 12:00 UTC");
    set_zone(Zone::Fixed(150));
    assert_eq!(date_time(noon_utc), "2000-02-29 14:30 UTC+2:30");
    assert_eq!(clock(noon_utc), "14:30");
    assert_eq!(parse_date_time("2000-02-29 14:30"), Some(noon_utc), "what is typed is in the zone that is shown");
    assert_eq!(parse_date_time("2000-02-29 14:30 UTC+2:30"), Some(noon_utc));
    set_zone(Zone::Fixed(-480));
    assert_eq!(date_time(noon_utc), "2000-02-29 04:00 UTC-8");
    assert_eq!(parse_date_time("2000-02-29 04:00"), Some(noon_utc));
    // The system's zone moves with the date (daylight saving): the offset is asked for at each moment.
    set_system_offset(|at| if at < 1_000_000_000_000_000 { 3600 } else { 7200 });
    set_zone(Zone::System);
    assert_eq!(clock(noon_utc), "13:00");
    assert_eq!(clock(1_100_000_000_000_000), "13:33", "later, two hours ahead (11:33 UTC)");
    assert_eq!(parse_date_time("2000-02-29 13:00"), Some(noon_utc));
    set_zone(Zone::Utc);
    assert_eq!(clock(noon_utc), "12:00");
}

#[test]
fn messages_older_than_a_day_show_their_date() {
    use crate::displayed_time::{ClockStyle, DateFormat, DisplayedTime};
    let at = 951_782_400_000_000 + 12 * 3_600_000_000; // 2000-02-29 12:00 UTC
    let day = 86_400 * 1_000_000;
    set_zone(Zone::Utc);
    set_now_micros(at + day);
    assert_eq!(clock(at), "12:00", "exactly a day old is still time only");
    set_now_micros(at + day + 1);
    assert_eq!(clock(at), "2000-02-29 12:00");
    set_now_micros(at - day * 2);
    assert_eq!(clock(at), "12:00", "a time in the future (clock skew) is time only");
    set_now_micros(at + 2 * day);
    set_displayed_time(DisplayedTime { date_format: DateFormat::Europe, clock: ClockStyle::Hour12, ..Default::default() });
    assert_eq!(clock(at), "29/02/2000 12:00 PM");
    set_zone(Zone::Fixed(720));
    assert_eq!(clock(at), "01/03/2000 12:00 AM", "the zone can carry the date over midnight");
    set_zone(Zone::Utc);
    set_displayed_time(DisplayedTime::default());
    NOW_MICROS.with(|n| n.set(None));
}

#[test]
fn dates_typed_in_parse_back_to_what_is_shown() {
    for words in ["2026-11-22 14:05", "1970-01-01 00:00", "2024-02-29 23:59", "2000-03-01 12:30 UTC"] {
        let at = parse_date_time(words).unwrap();
        assert_eq!(date_time(at), format!("{} UTC", words.trim_end_matches(" UTC")), "{words}");
    }
    for bad in ["2026-02-30 10:00", "2026-13-01 10:00", "2026-11-22 24:00", "2026-11-22", "tomorrow", "2026-11-22 10:61"] {
        assert_eq!(parse_date_time(bad), None, "{bad}");
    }
}

#[test]
fn the_message_index_finds_every_word_anywhere_newest_first_and_skips_what_cannot_be_read() {
    let m = |id: &str, text: &str, at: i64| MessageSnap { id: id.into(), text: text.into(), name: "alice".into(), readable: true, at_micros: at, ..Default::default() };
    let mut hidden = m("h", "borrow secret", 9);
    hidden.readable = false;
    let mut gone = m("g", "borrow deleted", 8);
    gone.deleted = true;
    let s = Snapshot {
        guilds: vec![std::sync::Arc::new(GuildSnap { id: "s1".into(), name: "Rustaceans".into(), channels: vec![ChannelSnap { id: "c1".into(), name: "general".into(), messages: vec![m("a", "The BORROW checker is strict", 1), m("b", "borrow me a pen", 3), hidden, gone, m("e", "nothing here", 5)], ..Default::default() }], ..Default::default() })],
        dms: vec![DmSnap { peer: "p1".into(), name: "bob".into(), accepted: true, messages: vec![m("d", "did you borrow my pen?", 2)], ..Default::default() }],
        ..Default::default()
    };
    let hits = MessageIndex::search(&s, "borrow", 10);
    assert_eq!(hits.iter().map(|h| h.id.as_str()).collect::<Vec<_>>(), ["b", "d", "a"], "newest first, across servers and direct messages");
    assert_eq!(hits[1].server_id, None);
    assert_eq!((hits[1].channel_id.as_str(), hits[1].location.as_str()), ("p1", "a direct message with bob"));
    assert_eq!(MessageIndex::search(&s, "pen borrow", 10).len(), 2, "every word must be there, in any order");
    assert!(MessageIndex::search(&s, "  ", 10).is_empty());
    assert_eq!(MessageIndex::search(&s, "borrow", 1).len(), 1);
    let long = format!("{} needle {}", "x".repeat(80), "y".repeat(120));
    let one = Snapshot { guilds: vec![std::sync::Arc::new(GuildSnap { id: "s".into(), name: "S".into(), channels: vec![ChannelSnap { id: "c".into(), name: "c".into(), messages: vec![m("l", &long, 1)], ..Default::default() }], ..Default::default() })], ..Default::default() };
    let snip = &MessageIndex::search(&one, "needle", 1)[0].snippet;
    assert!(snip.starts_with('…') && snip.ends_with('…') && snip.contains("needle") && snip.chars().count() < 130, "{snip}");
}

#[test]
fn dates_are_written_in_full() {
    assert_eq!(date_time(0), "1970-01-01 00:00 UTC");
    assert_eq!(date_time(1_700_000_000_000_000), "2023-11-14 22:13 UTC");
    assert_eq!(date_time(951_782_400_000_000 + 3_600_000_000 * 5), "2000-02-29 05:00 UTC");
}

fn msg(sender: &str, name: &str) -> MessageSnap {
    MessageSnap { seq: 1, sender: sender.into(), name: name.into(), mine: false, text: "hi".into(), readable: true, at_micros: 0, ..Default::default() }
}

#[test]
fn the_directory_comes_from_what_the_client_has() {
    let s = Snapshot { team: None, inbox: vec![], ignored: vec![], blocked: vec![], ignored_people: vec![], blocked_people: vec![], reports: vec![], sent_reports: vec![], my_card: Default::default(), devices: vec![],
        handle: "me".into(),
        status: Status::Online,
        dms: vec![DmSnap { peer: "dd".into(), name: "dan".into(), accepted: true, messages: vec![], safety: Default::default() }, DmSnap { peer: "ee".into(), name: "eve".into(), accepted: false, messages: vec![], safety: Default::default() }],
        guilds: vec![std::sync::Arc::new(GuildSnap { standing: Default::default(), fallbacks: vec![], is_owner: false, pings: 0, notify: NotifyLevel::Mentions, id: "g1".into(), name: "Rust".into(), members: vec![], roles: vec![], banned: vec![], my_permissions: 0, moved: vec![], invites: vec![], webhooks: vec![], questions: vec![], applications: vec![], events: vec![], expressions: vec![], description: String::new(), traits: vec![], default_notify: None, warning: None, layout: vec![], channels: vec![ChannelSnap { older: false, thread_messages: vec![], threads: vec![], pings: 0, keyed: None, id: "c1".into(), name: "general".into(), voice: false, participants: vec![], messages: vec![msg("aaaaaaaa11", "alice"), msg("bbbbbbbb22", ""), msg("aaaaaaaa11", "alice")] }] })],
    };
    let d = s.directory();
    assert_eq!(d.servers[0].members, ["aaaaaaaa11", "bbbbbbbb22"]);
    assert_eq!(d.channels[0].name, "general");
    assert_eq!(d.people.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["alice", "bbbbbbbb", "dan", "eve"], "nameless people show a short id");
    assert!(s.guild("g1").is_some() && s.guild("nope").is_none());
    assert_eq!(d.conversations.iter().map(|c| c.title.as_str()).collect::<Vec<_>>(), ["dan"], "requests are not conversations until accepted");
    assert!(d.people.iter().any(|p| p.name == "eve") && s.dm("ee").is_some());
}

#[test]
fn unread_counts_only_other_peoples_new_messages() {
    let mk = |mine, deleted| MessageSnap { mine, deleted, ..Default::default() };
    let ms = [mk(false, false), mk(true, false), mk(false, false), mk(false, true)];
    assert_eq!(unread(&ms, 0), 2);
    assert_eq!(unread(&ms, 2), 1);
    assert_eq!(unread(&ms, 3), 0, "deleted messages do not count");
    assert_eq!(unread(&ms, 99), 0);
}

#[test]
fn permission_helpers() {
    let g = GuildSnap { my_permissions: perm::KICK, ..Default::default() };
    assert!(g.can(perm::KICK) && !g.can(perm::BAN));
    let admin = GuildSnap { my_permissions: perm::ADMINISTRATOR, ..Default::default() };
    assert!(admin.can(perm::BAN), "administrators can do everything");
    let bits: Vec<u64> = perm::GROUPS.iter().flat_map(|(_, items)| items.iter().map(|(bit, ..)| *bit)).collect();
    assert!(bits.iter().all(|bit| bit.count_ones() == 1));
    let mut seen = bits.clone();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), bits.len(), "no permission is listed twice");
}

#[test]
fn file_helpers() {
    assert_eq!(human_size(10), "10 B");
    assert_eq!(human_size(1536), "1.5 KB");
    assert_eq!(human_size(3 * 1_048_576), "3.0 MB");
    assert_eq!(safe_file_name("../../etc/passwd"), "passwd");
    assert_eq!(safe_file_name("C:\\x\\evil.exe"), "evil.exe");
    assert_eq!(safe_file_name(".bashrc"), "bashrc");
    assert_eq!(safe_file_name("a:b*c.txt"), "a_b_c.txt");
    assert_eq!(safe_file_name(""), "file");
    let img = FileSnap { media_type: "image/png".into(), size: 100, ..Default::default() };
    assert!(img.is_inline_image());
    assert!(!img.asks_before_preview(), "a small picture is fetched and shown by itself");
    assert!(!FileSnap { size: 100_000_000, ..img.clone() }.asks_before_preview(), "up to 100 MB is still automatic");
    let big = FileSnap { size: 100_000_001, ..img.clone() };
    assert!(big.is_inline_image() && big.asks_before_preview(), "a picture over 100 MB can be previewed, once the person asks");
    assert!(!FileSnap { media_type: "application/pdf".into(), ..img }.is_inline_image());
}

#[test]
fn the_recovery_file_is_one_code_per_line() {
    let codes = vec!["AAAAA-BBBBB".to_owned(), "CCCCC-DDDDD".to_owned()];
    assert_eq!(recovery_file_text(&codes), "AAAAA-BBBBB\nCCCCC-DDDDD\n");
    assert_eq!(recovery_file_text(&[]), "\n");
}

#[test]
fn clock_is_hh_mm_utc() {
    assert_eq!(clock(0), "00:00");
    assert_eq!(clock((13 * 3600 + 5 * 60) * 1_000_000), "13:05");
    assert_eq!(clock(-60 * 1_000_000), "23:59");
}

#[test]
fn an_invite_says_when_it_ends_and_how_much_is_left() {
    let i = InviteSnap { id: "a".into(), created_by: "x".into(), link: None, expires_at: Some(1_000 + 2 * 86_400 + 5), max_uses: 25, uses: 3, can_revoke: true };
    assert_eq!(i.describe(1_000), "Expires in 2 days, used 3 of 25");
    let forever = InviteSnap { expires_at: None, max_uses: 0, uses: 1, ..i.clone() };
    assert_eq!(forever.describe(0), "Never expires, used 1 times");
    let soon = InviteSnap { expires_at: Some(1_030), ..i };
    assert_eq!(soon.describe(1_000), "Expires in under a minute, used 3 of 25");
}

#[test]
fn the_keyed_line_counts_people_and_devices_and_warns_about_extras() {
    let ok = KeyedSnap { keyed: vec![("alice".into(), 1), ("bob".into(), 2)], ..Default::default() };
    assert_eq!(ok.summary(), "End-to-end encrypted for 2 people on 3 devices");
    assert!(!ok.alarming());
    let solo = KeyedSnap { keyed: vec![("alice".into(), 1)], ..Default::default() };
    assert_eq!(solo.summary(), "End-to-end encrypted for 1 person on 1 device");
    let waiting = KeyedSnap { waiting: vec!["carol".into()], ..ok.clone() };
    assert!(waiting.summary().ends_with("; carol not keyed in yet") && !waiting.alarming());
    let spy = KeyedSnap { unexpected: vec![("mallory".into(), 1)], ..ok.clone() };
    assert!(spy.alarming());
    assert!(spy.summary().starts_with("WARNING: 3 people hold the keys on 4 devices") && spy.summary().contains("mallory should not"), "{}", spy.summary());
    let ghost = KeyedSnap { unverified_devices: 1, ..ok };
    assert!(ghost.alarming() && ghost.summary().contains("1 device could not be matched"));
}

#[test]
fn warnings_say_why_for_each_person() {
    let q = CallQuality { relay_overloaded: false, computer_behind: false, down_loss: 20, up_loss: vec![("ann".into(), 120), ("me".into(), 49)], bitrate_kbps: 96, ..CallQuality::default() };
    assert!(q.reasons("ann", false).iter().any(|r| r.starts_with("Their connection is losing 12%") && r.contains("96 kbit/s")));
    assert!(q.reasons("bob", false).is_empty(), "20 in a thousand down and nothing from bob: all well");
    assert!(q.reasons("me", true).is_empty(), "49 in a thousand is under the line");
    let bad = CallQuality { relay_overloaded: true, computer_behind: true, down_loss: 80, up_loss: vec![("me".into(), 500)], bitrate_kbps: 0, ..CallQuality::default() };
    let all = bad.reasons("me", true);
    assert_eq!(all.len(), 4);
    assert!(all[0].contains("voice server") && all[1].contains("Your computer") && all[2].contains("8%") && all[3].starts_with("Your connection is losing 50% of what you send"));
    assert!(!all[2].contains("kbit/s"), "no bitrate known, none said");
}

#[test]
fn computers_are_described_by_age_and_state() {
    let d = DeviceSnap { id: "a".into(), this_computer: false, added_at: 1_000, revoked: false };
    assert_eq!(d.describe(1_000 + 3 * 86_400), "Another computer, added 3 days ago");
    assert_eq!(DeviceSnap { revoked: true, ..d.clone() }.describe(1_000 + 7200), "Another computer, added 2 hours ago (revoked)");
    assert_eq!(DeviceSnap { this_computer: true, ..d }.describe(0), "This computer");
}

#[test]
fn a_guild_that_does_not_answer_is_described_with_how_long_and_one_that_moved_or_is_gone_says_so() {
    use super::{StandingSnap, guild_snap::duration_words};
    const DAY: i64 = 86_400_000_000;
    let now = 1_000 * DAY;
    assert_eq!(StandingSnap::Fine.message(now, "Home"), None);
    let quiet = StandingSnap::Unreachable { since: now - 2 * DAY, last_ok: now - 40 * DAY }.message(now, "Home").unwrap();
    assert!(quiet.contains("Home's server is not answering for") && quiet.contains(&duration_words(40 * 86_400)), "{quiet}");
    assert!(quiet.contains("paste its new address"));
    // With no last answer on record, it is counted from when it first failed.
    assert!(StandingSnap::Unreachable { since: now - 3 * DAY, last_ok: 0 }.message(now, "Home").unwrap().contains(&duration_words(3 * 86_400)));
    let gone = StandingSnap::Gone { last_ok: now - 90 * DAY }.message(now, "Home").unwrap();
    assert!(gone.contains("no longer on its server") && gone.contains("last answered"), "{gone}");
    assert!(StandingSnap::Moving.message(now, "").unwrap().contains("moved to a new server"));
    // A button to paste an address helps only where the guild is not where it was.
    assert!(!StandingSnap::Fine.can_reconnect() && !StandingSnap::Moving.can_reconnect());
    assert!(StandingSnap::Gone { last_ok: 0 }.can_reconnect() && StandingSnap::Unreachable { since: 1, last_ok: 0 }.can_reconnect());
}

/// A channel holds thousands of messages and a guild thousands of members, so what is kept for each stays small: what most of them do not have is behind a pointer.
#[test]
fn what_is_kept_for_each_message_and_member_stays_small() {
    use std::mem::size_of;
    assert!(size_of::<MessageSnap>() <= 256, "a message is {} bytes", size_of::<MessageSnap>());
    assert!(size_of::<MemberSnap>() <= 256, "a member is {} bytes", size_of::<MemberSnap>());
}
