//! How a message's date and time are written once it is more than a day old. Ported from the Vertex launcher's
//! "Displayed Time" settings, minus the screenshot card and the "how long ago" text. Everything works on local seconds
//! (Unix seconds with the shown zone's offset already added), so the zone stays the job of `app::Zone`.

use serde::{Deserialize, Serialize};

macro_rules! choice {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $label:expr),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub const fn label(self) -> &'static str {
                match self { $($name::$variant => $label),+ }
            }
        }
    };
}

choice! {
    /// A ready-made date layout from somewhere in the world, or `Custom` to build one from the settings below it. The examples are for 10 November 2026.
    DateFormat {
        Custom => "Custom (set it below)",
        UnitedStates => "United States (11/10/2026)",
        UnitedStatesLong => "United States, long (November 10, 2026)",
        Europe => "UK, France, Spain, Italy, Brazil, Australia (10/11/2026)",
        EuropeLong => "UK and Europe, long (10 November 2026)",
        Germany => "Germany, Russia, Poland, Turkey (10.11.2026)",
        Netherlands => "Netherlands, Belgium (10-11-2026)",
        India => "India, Bangladesh (10-11-2026, day first)",
        Iso => "ISO 8601, Sweden, Canada, South Africa (2026-11-10)",
        Japan => "Japan, China (2026年11月10日)",
        Korea => "South Korea (2026. 11. 10.)",
        Thailand => "Thailand, Buddhist Era (10/11/2569)",
        Taiwan => "Taiwan, Minguo calendar (115/11/10)",
    }
}

choice! {
    /// The order the parts of a date come in.
    DateOrder {
        MonthDayYear => "Month, day, year",
        DayMonthYear => "Day, month, year",
        YearMonthDay => "Year, month, day (ISO 8601 order)",
    }
}

choice! {
    /// What goes between the numbers of a numeric date.
    DateSeparator {
        Dash => "Dash (-)",
        Slash => "Slash (/)",
        Dot => "Dot (.)",
        Space => "Space",
    }
}

choice! {
    /// How the month is written.
    MonthStyle {
        Numeric => "Number (11)",
        Short => "Short name (Nov)",
        Long => "Full name (November)",
    }
}

choice! {
    /// 12-hour or 24-hour clock.
    ClockStyle {
        Hour12 => "12-hour",
        Hour24 => "24-hour",
    }
}

choice! {
    /// How AM and PM are written on a 12-hour clock.
    MeridiemStyle {
        Upper => "AM / PM",
        Lower => "am / pm",
        UpperDotted => "A.M. / P.M.",
        LowerDotted => "a.m. / p.m.",
    }
}

choice! {
    /// What goes between hours, minutes and seconds.
    TimeSeparator {
        Colon => "Colon (:)",
        Dot => "Dot (.)",
    }
}

const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// Every setting for how dates and times are written.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DisplayedTime {
    pub date_format: DateFormat,
    /// Count years in the Human Era (Holocene) calendar, the usual year plus 10,000, and mark them `HE`. Only for layouts where
    /// `DateFormat::keeps_gregorian_year`.
    pub human_era: bool,
    pub date_order: DateOrder,
    pub date_separator: DateSeparator,
    pub month_style: MonthStyle,
    pub four_digit_year: bool,
    pub pad_date: bool,
    pub show_weekday: bool,
    pub clock: ClockStyle,
    pub pad_hour: bool,
    pub show_seconds: bool,
    pub meridiem: MeridiemStyle,
    pub time_separator: TimeSeparator,
}

impl Default for DisplayedTime {
    fn default() -> Self {
        Self {
            date_format: DateFormat::Iso,
            human_era: false,
            date_order: DateOrder::YearMonthDay,
            date_separator: DateSeparator::Dash,
            month_style: MonthStyle::Numeric,
            four_digit_year: true,
            pad_date: true,
            show_weekday: false,
            clock: ClockStyle::Hour24,
            pad_hour: true,
            show_seconds: false,
            meridiem: MeridiemStyle::Upper,
            time_separator: TimeSeparator::Colon,
        }
    }
}

/// (year, month, day) from days since 1970-01-01 (Howard Hinnant's algorithm).
fn civil(days: i64) -> (i64, usize, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m as usize, d)
}

impl DateFormat {
    /// Whether the layout counts years the usual (Gregorian) way, so the Human Era option can apply to it. Thailand and Taiwan already
    /// count from a different year.
    pub const fn keeps_gregorian_year(self) -> bool {
        !matches!(self, DateFormat::Thailand | DateFormat::Taiwan)
    }
}

/// A regional date layout (anything but `Custom`).
fn preset_date(format: DateFormat, year: i64, month: usize, day: i64) -> String {
    let long = MONTHS[month - 1];
    match format {
        DateFormat::Custom | DateFormat::UnitedStates => format!("{month:02}/{day:02}/{year}"),
        DateFormat::UnitedStatesLong => format!("{long} {day}, {year}"),
        DateFormat::Europe => format!("{day:02}/{month:02}/{year}"),
        DateFormat::EuropeLong => format!("{day} {long} {year}"),
        DateFormat::Germany => format!("{day:02}.{month:02}.{year}"),
        DateFormat::Netherlands | DateFormat::India => format!("{day:02}-{month:02}-{year}"),
        DateFormat::Iso => format!("{year:04}-{month:02}-{day:02}"),
        DateFormat::Japan => format!("{year}年{month:02}月{day:02}日"),
        DateFormat::Korea => format!("{year}. {month:02}. {day:02}."),
        DateFormat::Thailand => format!("{day:02}/{month:02}/{}", year + 543),
        DateFormat::Taiwan => format!("{}/{month:02}/{day:02}", year - 1911),
    }
}

impl DisplayedTime {
    /// `2026-11-10`, `Nov 10, 2026`, ... per the date settings, from local seconds.
    pub fn format_date(&self, local_secs: i64) -> String {
        let days = local_secs.div_euclid(86_400);
        let (year, month, day) = civil(days);
        let human_era = self.human_era && self.date_format.keeps_gregorian_year();
        let year = if human_era { year + 10_000 } else { year };
        let mut date = match self.date_format {
            DateFormat::Custom => self.custom_date(year, month, day),
            preset => preset_date(preset, year, month, day),
        };
        if human_era {
            date.push_str(" HE");
        }
        if self.show_weekday {
            // 1970-01-01 was a Thursday; the table starts on Monday.
            format!("{}, {date}", WEEKDAYS[(days + 3).rem_euclid(7) as usize])
        } else {
            date
        }
    }

    /// The date from the order, separator, month style and padding settings.
    fn custom_date(&self, year: i64, month: usize, day: i64) -> String {
        let year = if self.four_digit_year { year.to_string() } else { format!("{:02}", year.rem_euclid(100)) };
        let day = if self.pad_date { format!("{day:02}") } else { day.to_string() };
        let separator = match self.date_separator {
            DateSeparator::Dash => "-",
            DateSeparator::Slash => "/",
            DateSeparator::Dot => ".",
            DateSeparator::Space => " ",
        };
        let month_text = match self.month_style {
            MonthStyle::Numeric if self.pad_date => format!("{month:02}"),
            MonthStyle::Numeric => month.to_string(),
            MonthStyle::Short => MONTHS[month - 1][..3].to_owned(),
            MonthStyle::Long => MONTHS[month - 1].to_owned(),
        };
        let named = self.month_style != MonthStyle::Numeric;
        match (self.date_order, named) {
            (DateOrder::MonthDayYear, _) => format!("{month_text}{}{day}, {year}", if named { " " } else { separator }),
            (DateOrder::DayMonthYear, true) => format!("{day} {month_text} {year}"),
            (DateOrder::DayMonthYear, false) => format!("{day}{separator}{month_text}{separator}{year}"),
            (DateOrder::YearMonthDay, true) => format!("{year} {month_text} {day}"),
            (DateOrder::YearMonthDay, false) => format!("{year}{separator}{month_text}{separator}{day}"),
        }
    }

    /// `14:15`, `02:15:30 PM`, ... per the time settings, from local seconds.
    pub fn format_time(&self, local_secs: i64) -> String {
        let day = local_secs.rem_euclid(86_400);
        let (hour, minute, second) = (day / 3600, day % 3600 / 60, day % 60);
        let separator = match self.time_separator {
            TimeSeparator::Colon => ":",
            TimeSeparator::Dot => ".",
        };
        let shown = match self.clock {
            ClockStyle::Hour24 => hour,
            ClockStyle::Hour12 => if hour % 12 == 0 { 12 } else { hour % 12 },
        };
        let hour_text = if self.pad_hour { format!("{shown:02}") } else { shown.to_string() };
        let mut text = format!("{hour_text}{separator}{minute:02}");
        if self.show_seconds {
            text.push_str(&format!("{separator}{second:02}"));
        }
        if self.clock == ClockStyle::Hour12 {
            let pm = hour >= 12;
            text.push(' ');
            text.push_str(match (self.meridiem, pm) {
                (MeridiemStyle::Upper, false) => "AM",
                (MeridiemStyle::Upper, true) => "PM",
                (MeridiemStyle::Lower, false) => "am",
                (MeridiemStyle::Lower, true) => "pm",
                (MeridiemStyle::UpperDotted, false) => "A.M.",
                (MeridiemStyle::UpperDotted, true) => "P.M.",
                (MeridiemStyle::LowerDotted, false) => "a.m.",
                (MeridiemStyle::LowerDotted, true) => "p.m.",
            });
        }
        text
    }

    /// Date and time together, as shown on an old message.
    pub fn format_both(&self, local_secs: i64) -> String {
        format!("{} {}", self.format_date(local_secs), self.format_time(local_secs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-11-10 21:15:30 UTC, a Tuesday.
    const SECS: i64 = 1_794_345_330;

    #[test]
    fn default_is_iso_and_twenty_four_hour() {
        let d = DisplayedTime::default();
        assert_eq!(d.format_both(SECS), "2026-11-10 21:15");
    }

    #[test]
    fn presets_custom_and_twelve_hour() {
        let mut d = DisplayedTime { date_format: DateFormat::UnitedStatesLong, clock: ClockStyle::Hour12, show_seconds: true, show_weekday: true, ..Default::default() };
        assert_eq!(d.format_both(SECS), "Tue, November 10, 2026 09:15:30 PM");
        d.date_format = DateFormat::Custom;
        d.date_order = DateOrder::DayMonthYear;
        d.month_style = MonthStyle::Short;
        d.show_weekday = false;
        assert_eq!(d.format_date(SECS), "10 Nov 2026");
        assert_eq!(d.format_time(0), "12:00:00 AM");
    }

    #[test]
    fn human_era_adds_ten_thousand_years_where_the_year_is_the_usual_one() {
        let era = |date_format| DisplayedTime { date_format, human_era: true, ..Default::default() }.format_date(SECS);
        assert_eq!(era(DateFormat::Iso), "12026-11-10 HE");
        assert_eq!(era(DateFormat::EuropeLong), "10 November 12026 HE");
        // These count years their own way, so the option leaves them alone.
        assert_eq!(era(DateFormat::Thailand), "10/11/2569");
        assert_eq!(era(DateFormat::Taiwan), "115/11/10");
    }
}
