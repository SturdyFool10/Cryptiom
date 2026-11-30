//! Typing indicators, the client's side: when to tell the server the person is typing, and how to say who else is.
//!
//! The server takes typing as stopped 30 seconds after the last start, so while the person goes on typing a start is repeated
//! every [`HEARTBEAT`]. Typing begins with a keystroke or with an input method composing (accents, CJK), whichever comes first.
//! It is done when the box is emptied or sent, the box loses focus, the person goes to another channel (or turns typing off
//! for the server), or nothing has been typed for [`IDLE`].

use std::time::{Duration, Instant};

/// How often a start is repeated while the person is still typing (the server's limit is 30 seconds).
pub const HEARTBEAT: Duration = Duration::from_secs(25);
/// Typing is over this long after the last keystroke or composition change, even with text still in the box.
pub const IDLE: Duration = Duration::from_secs(8);

/// What to tell the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signal {
    Start { guild: String, channel: String },
    Stop { guild: String, channel: String },
}

#[derive(Debug)]
struct Sent {
    guild: String,
    channel: String,
    at: Instant,
}

#[derive(Debug, Default)]
pub struct Tracker {
    sent: Option<Sent>,
    last_text: String,
    last_activity: Option<Instant>,
}

impl Tracker {
    /// Called every frame the message box is on screen. `target` is the channel the box sends to, or `None` when typing is not to be
    /// shared (turned off for this server). Returns what to tell the server, usually nothing.
    pub fn step(&mut self, now: Instant, target: Option<(&str, &str)>, text: &str, focused: bool, composing: bool) -> Vec<Signal> {
        if text != self.last_text {
            if !text.is_empty() {
                self.last_activity = Some(now);
            }
            self.last_text = text.to_owned();
        }
        if composing {
            self.last_activity = Some(now);
        }
        let active = focused && (!text.is_empty() || composing) && self.last_activity.is_some_and(|at| now.saturating_duration_since(at) < IDLE);
        let mut out = Vec::new();
        // Typing in another channel than the one now shown ends there.
        if let Some(s) = &self.sent
            && Some((s.guild.as_str(), s.channel.as_str())) != target
        {
            out.extend(self.release());
        }
        let Some((guild, channel)) = target else { return out };
        match (&mut self.sent, active) {
            (None, true) => {
                self.sent = Some(Sent { guild: guild.to_owned(), channel: channel.to_owned(), at: now });
                out.push(Signal::Start { guild: guild.to_owned(), channel: channel.to_owned() });
            }
            (Some(s), true) if now.saturating_duration_since(s.at) >= HEARTBEAT => {
                s.at = now;
                out.push(Signal::Start { guild: guild.to_owned(), channel: channel.to_owned() });
            }
            (Some(_), false) => out.extend(self.release()),
            _ => {}
        }
        out
    }

    /// The box is gone (another screen, another account, closing): ends typing if it was going.
    pub fn release(&mut self) -> Vec<Signal> {
        self.last_activity = None;
        self.sent.take().map(|s| Signal::Stop { guild: s.guild, channel: s.channel }).into_iter().collect()
    }
}

/// "Alice is typing…", "Alice and Bob are typing…", and so on; empty when nobody is.
pub fn typing_text(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [a] => format!("{a} is typing…"),
        [a, b] => format!("{a} and {b} are typing…"),
        [a, b, c] => format!("{a}, {b} and {c} are typing…"),
        _ => "Several people are typing…".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Option<(&str, &str)> = Some(("g", "c"));

    fn start() -> Signal {
        Signal::Start { guild: "g".into(), channel: "c".into() }
    }

    fn stop() -> Signal {
        Signal::Stop { guild: "g".into(), channel: "c".into() }
    }

    #[test]
    fn a_keystroke_starts_and_a_heartbeat_repeats_every_25_seconds_until_done() {
        let (mut t, t0) = (Tracker::default(), Instant::now());
        assert!(t.step(t0, T, "", true, false).is_empty(), "nothing typed, nothing sent");
        assert_eq!(t.step(t0, T, "h", true, false), vec![start()]);
        assert!(t.step(t0 + Duration::from_secs(2), T, "hi", true, false).is_empty(), "no repeat before 25 seconds");
        // Keep typing on and off for a minute.
        let mut starts = 0;
        for s in 3..60 {
            let text = format!("hi{s}");
            starts += t.step(t0 + Duration::from_secs(s), T, &text, true, false).iter().filter(|x| **x == start()).count();
        }
        assert_eq!(starts, 2, "repeats at about 25 and 50 seconds");
        assert_eq!(t.step(t0 + Duration::from_secs(60), T, "", true, false), vec![stop()], "emptying the box ends it");
    }

    #[test]
    fn composing_with_an_input_method_counts_before_any_text_exists() {
        let (mut t, t0) = (Tracker::default(), Instant::now());
        assert_eq!(t.step(t0, T, "", true, true), vec![start()]);
        assert!(t.step(t0 + Duration::from_secs(1), T, "", true, true).is_empty());
    }

    #[test]
    fn losing_focus_going_idle_or_switching_channel_ends_it() {
        let (mut t, t0) = (Tracker::default(), Instant::now());
        t.step(t0, T, "a", true, false);
        assert_eq!(t.step(t0 + Duration::from_secs(1), T, "a", false, false), vec![stop()], "focus lost");
        assert_eq!(t.step(t0 + Duration::from_secs(2), T, "ab", true, false), vec![start()], "typing again starts again");
        assert_eq!(t.step(t0 + Duration::from_secs(11), T, "ab", true, false), vec![stop()], "8 seconds without a keystroke");
        t.step(t0 + Duration::from_secs(12), T, "abc", true, false);
        let other = Some(("g", "other"));
        assert_eq!(t.step(t0 + Duration::from_secs(13), other, "abc", true, false), vec![stop(), Signal::Start { guild: "g".into(), channel: "other".into() }]);
    }

    #[test]
    fn nothing_is_sent_when_typing_is_off_for_the_server() {
        let (mut t, t0) = (Tracker::default(), Instant::now());
        assert!(t.step(t0, None, "hello", true, true).is_empty());
        t.step(t0, T, "hello", true, false);
        assert_eq!(t.step(t0 + Duration::from_secs(1), None, "hello", true, false), vec![stop()], "turning it off ends what was going");
        assert!(t.release().is_empty());
    }

    #[test]
    fn who_is_typing_reads_naturally() {
        let n = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(typing_text(&[]), "");
        assert_eq!(typing_text(&n(&["Ann"])), "Ann is typing…");
        assert_eq!(typing_text(&n(&["Ann", "Bo"])), "Ann and Bo are typing…");
        assert_eq!(typing_text(&n(&["Ann", "Bo", "Cy"])), "Ann, Bo and Cy are typing…");
        assert_eq!(typing_text(&n(&["a", "b", "c", "d"])), "Several people are typing…");
    }
}
