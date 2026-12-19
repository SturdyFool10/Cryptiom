//! Time as shown: the zone the person chose and how a moment is written.

use super::*;

/// Which time zone times are shown in. Per thread: the window draws on one thread, and tests on others are left alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Zone {
    /// UTC, with no offset (the default until the window says otherwise).
    #[default]
    Utc,
    /// What this computer's clock is set to, daylight saving included.
    System,
    /// A fixed offset from UTC, in minutes (east is positive).
    Fixed(i32),
}

/// Asks the computer for its offset from UTC at a moment.
pub(super) type OffsetFn = fn(i64) -> i32;

thread_local! {
    pub(super) static ZONE: std::cell::Cell<Zone> = const { std::cell::Cell::new(Zone::Utc) };
    pub(super) static SYSTEM_OFFSET: std::cell::Cell<Option<OffsetFn>> = const { std::cell::Cell::new(None) };
    pub(super) static DISPLAY: std::cell::RefCell<crate::displayed_time::DisplayedTime> = std::cell::RefCell::new(crate::displayed_time::DisplayedTime::default());
    pub(super) static NOW_MICROS: std::cell::Cell<Option<i64>> = const { std::cell::Cell::new(None) };
}

/// Chooses how dates and times are written (on this thread).
pub fn set_displayed_time(display: crate::displayed_time::DisplayedTime) {
    DISPLAY.with(|d| *d.borrow_mut() = display);
}

pub fn displayed_time() -> crate::displayed_time::DisplayedTime {
    DISPLAY.with(|d| d.borrow().clone())
}

/// Says what the time is now (Unix microseconds), so old messages can be told from new ones. The model does not touch the platform. Until it is set, every message shows the time only.
pub fn set_now_micros(now: i64) {
    NOW_MICROS.with(|n| n.set(Some(now)));
}

/// Chooses the zone times are shown in (on this thread).
pub fn set_zone(zone: Zone) {
    ZONE.with(|z| z.set(zone));
}

pub fn zone() -> Zone {
    ZONE.with(std::cell::Cell::get)
}

/// Says how to ask the computer for its offset from UTC, in seconds, at a moment (Unix microseconds). The model does not touch the platform.
pub fn set_system_offset(f: fn(i64) -> i32) {
    SYSTEM_OFFSET.with(|s| s.set(Some(f)));
}

/// How far the shown zone is from UTC at `at_micros`, in seconds.
pub fn offset_secs(at_micros: i64) -> i32 {
    match zone() {
        Zone::Utc => 0,
        Zone::Fixed(minutes) => minutes.saturating_mul(60),
        Zone::System => SYSTEM_OFFSET.with(std::cell::Cell::get).map_or(0, |f| f(at_micros)),
    }
}

/// The zone's name at a moment: `UTC`, `UTC+2` or `UTC-3:30`.
pub fn zone_label(at_micros: i64) -> String {
    let off = offset_secs(at_micros) / 60;
    if off == 0 {
        return "UTC".to_owned();
    }
    let (sign, off) = (if off < 0 { '-' } else { '+' }, off.abs());
    if off % 60 == 0 { format!("UTC{sign}{}", off / 60) } else { format!("UTC{sign}{}:{:02}", off / 60, off % 60) }
}

/// Local seconds (Unix seconds plus the shown zone's offset) for Unix microseconds.
pub fn local_secs(at_micros: i64) -> i64 {
    at_micros.div_euclid(1_000_000) + i64::from(offset_secs(at_micros))
}

/// When a message was sent, from Unix microseconds, in the chosen zone and format: the time alone (`14:05` by default) for the last day, and the date and time (`2026-11-22 14:05`) after that.
pub fn clock(at_micros: i64) -> String {
    let local = local_secs(at_micros);
    DISPLAY.with(|d| {
        let d = d.borrow();
        match NOW_MICROS.with(std::cell::Cell::get) {
            Some(now) if now.saturating_sub(at_micros) > DATED_AFTER_MICROS => d.format_both(local),
            _ => d.format_time(local),
        }
    })
}

/// The other way round: `2026-11-22 14:05` (in the chosen zone; a trailing zone name is allowed) as Unix microseconds.
pub fn parse_date_time(words: &str) -> Option<i64> {
    let words = words.trim();
    let words = words.rsplit_once(' ').filter(|(_, last)| last.starts_with("UTC")).map_or(words, |(rest, _)| rest).trim();
    let (date, time) = words.split_once([' ', 'T'])?;
    let mut d = date.split('-');
    let (y, mo, da): (i64, i64, i64) = (d.next()?.parse().ok()?, d.next()?.parse().ok()?, d.next()?.parse().ok()?);
    let mut tm = time.trim().split(':');
    let (h, mi): (i64, i64) = (tm.next()?.parse().ok()?, tm.next()?.parse().ok()?);
    if d.next().is_some() || tm.next().is_some_and(|s| s.parse::<i64>().is_err()) || !(1..=12).contains(&mo) || !(1..=31).contains(&da) || !(0..24).contains(&h) || !(0..60).contains(&mi) || !(1970..=9999).contains(&y) {
        return None;
    }
    // Days since 1970-01-01 from the civil date (Howard Hinnant's algorithm).
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + da - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    // Reject dates like February 30th, which would roll over into the next month.
    let back = civil(days);
    if back != (y + i64::from(mo <= 2), mo, da) {
        return None;
    }
    let local = (days * 86_400 + h * 3600 + mi * 60) * 1_000_000;
    // The offset depends on the moment, which is what is being found: take it at the local reading as a first guess, then at the result.
    let guess = local - i64::from(offset_secs(local)) * 1_000_000;
    Some(local - i64::from(offset_secs(guess)) * 1_000_000)
}

/// (year, month, day) and the second of the day, from days since 1970-01-01.
pub(super) fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Date and time from Unix microseconds, as `2026-11-22 14:05 UTC` (or the chosen zone's name).
pub fn date_time(at_micros: i64) -> String {
    let secs = at_micros.div_euclid(1_000_000) + i64::from(offset_secs(at_micros));
    let (days, day) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil(days);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} {}", day / 3600, day % 3600 / 60, zone_label(at_micros))
}
