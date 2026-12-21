//! Settings: a list of pages on the left and the chosen page on the right. Pages with a lot in them are made of groups that open and
//! close, and groups can hold groups.

use client_model::SettingsPage;
use sturdy::widgets::{SliderConfig, SliderInput, SliderStyle};

use super::typography::OptionKind;
use super::*;

/// The pages in the list, under their headings. Pages with nothing to set yet are not listed.
const NAV: [(&str, &[(SettingsPage, &str)]); 4] = [
    ("ACCOUNT", &[(SettingsPage::MyAccount, "My account"), (SettingsPage::Profile, "Profile"), (SettingsPage::Devices, "Computers and sign-in"), (SettingsPage::Privacy, "Privacy"), (SettingsPage::Security, "Security")]),
    ("DISPLAY", &[(SettingsPage::Appearance, "Appearance"), (SettingsPage::Text, "Text and fonts"), (SettingsPage::Graphics, "Graphics"), (SettingsPage::DateTime, "Date and time")]),
    ("SOUND AND VIDEO", &[(SettingsPage::Voice, "Sound"), (SettingsPage::Video, "Camera and video")]),
    ("ADVANCED", &[(SettingsPage::Advanced, "Advanced"), (SettingsPage::Console, "Console")]),
];

use constants::frontend::ui::view::settings::NAV_WIDTH;

impl ClientView {
    /// A group of settings under a heading you click to open or close. `head` is its id and its title. Call it again inside `body` to nest groups; `depth` (1 and up
    /// for groups inside a page) indents the heading and the body. `open_by_default` is only the first answer: after that it is
    /// whatever was chosen.
    pub(super) fn group(&mut self, ui: &mut Ui<'_>, t: &Theme, head: (&str, &str), depth: u16, open_by_default: bool, body: impl FnOnce(&mut Self, &mut Ui<'_>)) {
        let (id, title) = head;
        let key = format!("group.{id}");
        let open = self.pages.open.get(id).copied().unwrap_or(open_by_default);
        let hot = ui.hovered(&key);
        {
            let indent = depth.saturating_sub(1) * 14 + 6;
            let _head = ui.element(&ElementDesc::new().id(key.clone()).width(Sizing::Grow).height(Sizing::Fixed(32.0)).direction(Direction::LeftToRight).padding(Padding { left: indent, right: 8, top: 0, bottom: 0 }).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).cursor(HAND));
            self.icons.draw(ui, &format!("{key}.chevron"), if open { Icon::ChevronDown } else { Icon::ChevronRight }, t.text_muted, 16.0);
            ui.text(title, &text(t, if depth <= 1 { 16 } else { 14 }, false));
        }
        if ui.clicked(&key) {
            self.pages.open.insert(id.to_owned(), !open);
        }
        if open {
            let _body = ui.element(&ElementDesc::new().id(format!("{key}.body")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding { left: 14 + depth.saturating_sub(1) * 14, right: 0, top: 2, bottom: 6 }).child_gap(8).border(Border { color: c(t.divider), left: 2, ..Border::default() }));
            body(self, ui);
        }
    }

    /// One entry in the list of pages.
    pub(super) fn settings_nav_item(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, label: &str, selected: bool) -> bool {
        let hot = ui.hovered(id);
        {
            let background = if selected { [t.accent[0], t.accent[1], t.accent[2], 0.25] } else if hot { t.hover } else { Rgba::default() };
            let _item = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(34.0)).padding(Padding::symmetric(10, 0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).background(c(background)).corner_radius(CornerRadius::all(6.0)).cursor(HAND));
            ui.text(label, &text(t, 14, !selected && !hot));
        }
        ui.clicked(id)
    }

    /// The page being shown: the one in the destination, or the first when that has nothing in it.
    fn settings_page_now(&self) -> SettingsPage {
        let page = match &self.shell.here {
            Destination::Settings(page) => *page,
            Destination::Profile => SettingsPage::Profile,
            _ => SettingsPage::MyAccount,
        };
        if (page == SettingsPage::Team && self.has_team_page()) || NAV.iter().any(|(_, pages)| pages.iter().any(|(p, _)| *p == page)) { page } else { SettingsPage::MyAccount }
    }

    /// Settings: the list of pages, and the page chosen in it.
    pub(super) fn settings_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let page = self.settings_page_now();
        let _root = ui.element(&ElementDesc::new().id("settings".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::LeftToRight));
        {
            let _nav = ui.element(&ElementDesc::new().id("settings.nav".into()).width(Sizing::Fixed(NAV_WIDTH)).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::all(12)).child_gap(2).background(c(t.sidebar)).clip(Clip::vertical()));
            self.field(ui, t, "settings.search", "Search settings", false);
            ui.text("", &text(t, 8, true));
            for (heading, pages) in NAV {
                ui.text(heading, &text(t, 11, true));
                for (target, label) in pages.iter().copied() {
                    if self.settings_nav_item(ui, t, &format!("settings.nav.{target:?}"), label, target == page) {
                        self.act(Action::Go(Destination::Settings(target)));
                    }
                }
                ui.text("", &text(t, 8, true));
            }
            if self.has_team_page() {
                ui.text("THIS SERVER", &text(t, 11, true));
                if self.settings_nav_item(ui, t, "settings.nav.Team", "Identity Server", page == SettingsPage::Team) {
                    self.open_team_page();
                }
            }
        }
        let _content = ui.element(&ElementDesc::new().id("settings.content".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::all(24)).child_gap(10).clip(Clip::vertical()));
        // Something typed in the search box shows what matches, from every page, in place of the page.
        let query = self.value("settings.search").trim().to_owned();
        if !query.is_empty() {
            self.settings_search_results(ui, t, &query);
            return;
        }
        match page {
            SettingsPage::Profile => {
                ui.text("Profile", &text(t, 26, false));
                self.profile_editor(ui, t);
            }
            SettingsPage::Devices => self.devices_page(ui, t),
            SettingsPage::Team => self.team_page(ui, t),
            SettingsPage::Privacy => self.privacy_page(ui, t),
            SettingsPage::Security => self.security_page(ui, t),
            SettingsPage::Appearance => {
                ui.text("Appearance", &text(t, 26, false));
                self.group(ui, t, ("appearance.theme", "Theme"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.theme_settings(ui, t));
                self.group(ui, t, ("appearance.members", "Member list"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.crown_settings(ui, t));
                self.group(ui, t, ("appearance.window", "Window"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.window_settings(ui, t));
                self.group(ui, t, ("appearance.blur", Self::blur_group_title()), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.blur_settings(ui, t));
            }
            SettingsPage::Text => {
                ui.text("Text and fonts", &text(t, 26, false));
                self.text_settings_section(ui, t);
            }
            SettingsPage::Graphics => self.graphics_page(ui, t),
            SettingsPage::Voice => self.sound_page(ui, t),
            SettingsPage::Video => self.video_page(ui, t),
            SettingsPage::Advanced => self.advanced_page(ui, t),
            SettingsPage::Console => self.console_page(ui, t),
            SettingsPage::DateTime => {
                ui.text("Date and time", &text(t, 26, false));
                self.group(ui, t, ("datetime.zone", "Time zone"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.zone_settings(ui, t));
                self.group(ui, t, ("datetime.format", "Date and time format"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.displayed_time_settings(ui, t));
            }
            _ => self.account_page(ui, t),
        }
    }

    /// A setting with a few values, shown as a row with its name and a dropdown (no search box: the list is short). `id` names the dropdown;
    /// only one is open at a time. Returns the value to use now: the chosen one, or `now` when nothing was chosen.
    #[allow(clippy::too_many_arguments)] // where it is, what it is called, its values, and how each is written
    pub(super) fn choice<T: Copy + PartialEq>(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, label: &str, all: &[T], now: T, words: fn(T) -> &'static str) -> T {
        let labels: Vec<String> = all.iter().map(|v| words(*v).to_owned()).collect();
        let selected = all.iter().position(|v| *v == now).unwrap_or(0);
        self.choice_by(ui, t, id, label, &labels, selected).and_then(|i| all.get(i).copied()).unwrap_or(now)
    }

    /// [`ClientView::choice`] for values whose names are only known while running (the graphics cards found): the row, the dropdown sized to the longest
    /// name, and the index of the one clicked, if any.
    pub(super) fn choice_by(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, label: &str, labels: &[String], selected: usize) -> Option<usize> {
        let hint = self.pages.info_next.take();
        let button_id = format!("choice.{id}");
        // As wide as the longest value (and its padding, the gap and the arrow), for the button and the list alike.
        let label_style = TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 14, false) };
        let widest = labels.iter().map(|v| ui.measure_text(&label_style, v).x).fold(0.0, f32::max);
        let width = (widest + 58.0).ceil().clamp(160.0, 560.0);
        let open = self.pages.choice_menu.as_deref() == Some(id);
        let mut picked = None;
        let _row = ui.element(&ElementDesc::new().id(format!("choice.{id}.row")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        {
            let _l = ui.element(&ElementDesc::new().id(format!("choice.{id}.label")).width(Sizing::Fixed(200.0)).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text(label, &text(t, 14, false));
            // What the setting does is in a (i) beside its name (see `describe`).
            if let Some(words) = hint {
                self.info_icon(ui, t, &format!("choice.{id}"), &words);
            }
        }
        let hot = ui.hovered(&button_id);
        {
            let _button = ui.element(&ElementDesc::new().id(button_id.clone()).width(Sizing::Fixed(width)).height(Sizing::Fixed(34.0)).direction(Direction::LeftToRight).child_gap(8).padding(Padding::symmetric(12, 0)).background(c(if hot { t.hover } else { t.raised })).border(Border::all(c(if open { t.accent } else { t.divider }), 1)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
            {
                let _name = ui.element(&ElementDesc::new().id(format!("{button_id}.name")).width(Sizing::Grow).height(Sizing::Fit));
                ui.text(labels.get(selected).map_or("", String::as_str), &label_style);
            }
            self.icons.draw(ui, &format!("{button_id}.chevron"), if open { Icon::ChevronDown } else { Icon::ChevronRight }, t.text_muted, 16.0);
        }
        if ui.clicked(&button_id) {
            self.pages.choice_menu = if open { None } else { Some(id.to_owned()) };
        }
        if open {
            let pop = format!("{button_id}.pop");
            if ui.clicked_outside(&pop) && !ui.hovered(&button_id) {
                self.pages.choice_menu = None;
                return None;
            }
            // The card: its rows, the gaps between them, its padding and border. Under the button, over it, or as tall as the room on the better side, then scrolling.
            let wanted = labels.len() as f32 * 32.0 + labels.len().saturating_sub(1) as f32 * 2.0 + 14.0;
            let (floating, room) = super::layout::dropdown_float(ui, &button_id, wanted, UiLayer::Dropdown.z(10));
            {
                let _card = ui.element(&ElementDesc { height_max: room, ..ElementDesc::new().id(pop.clone()).width(Sizing::Fixed(width)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(6)).child_gap(2).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).border(Border::all(c(t.divider), 1)).clip(Clip::vertical()).floating(Some(floating)) });
                for (i, name) in labels.iter().enumerate() {
                    let item = format!("{button_id}.opt.{i}");
                    let (on, over) = (i == selected, ui.hovered(&item));
                    {
                        let _item = ui.element(&ElementDesc::new().id(item.clone()).width(Sizing::Grow).height(Sizing::Fixed(32.0)).padding(Padding::symmetric(10, 0)).background(c(if on { t.selected } else if over { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
                        ui.text(name, &label_style);
                    }
                    if ui.clicked(&item) {
                        picked = Some(i);
                        self.pages.choice_menu = None;
                    }
                }
            }
        }
        picked
    }

    /// A labelled slider with its value shown beside it and an explanation under it. `show` writes the value; returns the value to keep.
    #[allow(clippy::too_many_arguments)] // where it is, its name and words, its range and step, the value, and how the value is written
    pub(super) fn slider_setting(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, label: &str, hint: Option<&str>, range: (f64, f64), step: f64, value: f64, show: &dyn Fn(f64) -> String) -> f64 {
        let _column = ui.element(&ElementDesc::new().id(format!("{id}.column")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2));
        let result = {
            let _row = ui.element(&ElementDesc::new().id(format!("{id}.row")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _l = ui.element(&ElementDesc::new().id(format!("{id}.label")).width(Sizing::Fixed(200.0)).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                ui.text(label, &text(t, 14, false));
                if let Some(hint) = hint {
                    self.info_icon(ui, t, id, hint);
                }
            }
            let style = SliderStyle { track: c(t.divider), fill: c(t.accent), thumb: c(t.text), thumb_hovered: c(t.text), thumb_dragging: c(t.accent), ..SliderStyle::default() };
            let config = SliderConfig { min: range.0, max: range.1, step: Some(step), ..SliderConfig::default() };
            let state = self.sliders.entry(id.to_owned()).or_default();
            let result = ui.slider(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(260.0)).height(Sizing::Fixed(24.0)), &config, &style, state, value, &SliderInput::default(), true);
            ui.text(&show(result.value), &text(t, 13, true));
            result.value
        };
        result
    }

    /// Which time zone times are shown in, and typed in (an event's start, for one).
    fn zone_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        use client_model::app::Zone;
        ui.text("Times in messages and events are shown in this zone, and what you type for an event's start is read in it.", &text(t, 13, true));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX));
        let fixed = matches!(self.time.zone, Zone::Fixed(_));
        let mut chosen = None;
        if self.option_row(ui, t, "zone.system", ("This computer's time zone", Some("Follows the computer, daylight saving included")), self.time.zone == Zone::System, super::typography::OptionKind::Radio) {
            chosen = Some(Zone::System);
        }
        if self.option_row(ui, t, "zone.utc", ("UTC", None), self.time.zone == Zone::Utc, super::typography::OptionKind::Radio) {
            chosen = Some(Zone::Utc);
        }
        if self.option_row(ui, t, "zone.fixed", ("A fixed offset from UTC", None), fixed, super::typography::OptionKind::Radio) && !fixed {
            chosen = Some(Zone::Fixed(0));
        }
        if let Zone::Fixed(minutes) = self.time.zone {
            let _row = ui.element(&ElementDesc::new().id("zone.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            if button(ui, t, "zone.minus", "-", false) {
                chosen = Some(Zone::Fixed((minutes - 30).max(-14 * 60)));
            }
            ui.text(&client_model::app::zone_label(now), &text(t, 14, false));
            if button(ui, t, "zone.plus", "+", false) {
                chosen = Some(Zone::Fixed((minutes + 30).min(14 * 60)));
            }
        }
        if let Some(z) = chosen {
            self.time.zone = z;
            self.save_settings();
        }
        ui.text(&format!("It is now {}", client_model::app::date_time(now)), &text(t, 12, true));
    }

    /// Which way the crowns beside the owner and the people with admin or elevated rights face in the member list: one drawing, turned.
    fn crown_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        use client_model::app::CrownFacing;
        ui.text("The crown beside the owner, and those with admin or elevated rights, in a server's member list.", &text(t, 13, true));
        let mut chosen = None;
        for facing in CrownFacing::ALL {
            let hint = (facing == CrownFacing::default()).then_some("The default");
            if self.option_row(ui, t, &format!("crown.{}", facing.key()), (facing.label(), hint), self.appearance.crown_facing == facing, super::typography::OptionKind::Radio) && self.appearance.crown_facing != facing {
                chosen = Some(facing);
            }
        }
        // What it looks like now, in the three colors.
        {
            let _row = ui.element(&ElementDesc::new().id("crown.preview".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            for (k, (color, words)) in [(t.gold, "Owner"), (t.silver, "Admin rights"), (t.copper, "Elevated rights")].into_iter().enumerate() {
                self.icons.draw_turned(ui, &format!("crown.preview.{k}"), Icon::Crown, color, 20.0, chosen.unwrap_or(self.appearance.crown_facing).degrees());
                ui.text(words, &text(t, 12, true));
            }
        }
        if let Some(f) = chosen {
            self.appearance.crown_facing = f;
            self.save_settings();
        }
    }

    /// How dates and times are written: the time alone on a message from the last day, the date and time on an older one.
    fn displayed_time_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        use client_model::displayed_time::{ClockStyle, DateFormat, DateOrder, DateSeparator, MeridiemStyle, MonthStyle, TimeSeparator};
        use super::typography::OptionKind::Checkbox;
        ui.text("Messages from the last day show the time. Older ones show the date and the time, written the way you choose here.", &text(t, 13, true));
        let mut d = self.time.displayed_time.clone();
        self.describe("A ready-made layout for a country or region, with an example of how it writes 10 November 2026; Custom builds one from the settings below it.");
        d.date_format = self.choice(ui, t, "format", "Date layout", DateFormat::ALL, d.date_format, DateFormat::label);
        if d.date_format == DateFormat::Custom {
            self.describe("Which comes first: the month, the day or the year.");
            d.date_order = self.choice(ui, t, "order", "Order", DateOrder::ALL, d.date_order, DateOrder::label);
            self.describe("Whether the month is a number (11), a short name (Nov) or its full name (November).");
            d.month_style = self.choice(ui, t, "month", "Month", MonthStyle::ALL, d.month_style, MonthStyle::label);
            if d.month_style == MonthStyle::Numeric {
                self.describe("What goes between the numbers of a date.");
                d.date_separator = self.choice(ui, t, "separator", "Separator", DateSeparator::ALL, d.date_separator, DateSeparator::label);
            }
            let on = d.four_digit_year;
            if self.option_row(ui, t, "datetime.year4", ("Four-digit year", None), on, Checkbox) {
                d.four_digit_year = !on;
            }
            let on = d.pad_date;
            if self.option_row(ui, t, "datetime.padday", ("Pad day and month with a zero", None), on, Checkbox) {
                d.pad_date = !on;
            }
        }
        if d.date_format.keeps_gregorian_year() {
            let on = d.human_era;
            if self.option_row(ui, t, "datetime.humanera", ("Human Era years", Some("Counts years from the start of human civilization: the usual year plus 10,000, marked HE")), on, Checkbox) {
                d.human_era = !on;
            }
        }
        let on = d.show_weekday;
        if self.option_row(ui, t, "datetime.weekday", ("Show the day of the week", None), on, Checkbox) {
            d.show_weekday = !on;
        }
        self.describe("A 12-hour clock with AM and PM, or a 24-hour clock.");
        d.clock = self.choice(ui, t, "clock", "Clock", ClockStyle::ALL, d.clock, ClockStyle::label);
        if d.clock == ClockStyle::Hour12 {
            self.describe("How AM and PM are written on a 12-hour clock.");
            d.meridiem = self.choice(ui, t, "meridiem", "AM and PM", MeridiemStyle::ALL, d.meridiem, MeridiemStyle::label);
        }
        self.describe("What goes between the hours, minutes and seconds.");
        d.time_separator = self.choice(ui, t, "timesep", "Time separator", TimeSeparator::ALL, d.time_separator, TimeSeparator::label);
        let on = d.pad_hour;
        if self.option_row(ui, t, "datetime.padhour", ("Pad the hour with a zero", None), on, Checkbox) {
            d.pad_hour = !on;
        }
        let on = d.show_seconds;
        if self.option_row(ui, t, "datetime.seconds", ("Show seconds", None), on, Checkbox) {
            d.show_seconds = !on;
        }
        if d != self.time.displayed_time {
            self.time.displayed_time = d;
            self.save_settings();
        }
        // The example is two days ago, so it shows the full form.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |x| i64::try_from(x.as_micros()).unwrap_or(i64::MAX));
        let example = now - 2 * 86_400 * 1_000_000;
        ui.text(&format!("Example: {}", self.time.displayed_time.format_both(client_model::app::local_secs(example))), &text(t, 12, true));
    }

    /// My account: who you are signed in as, your status, and your password.
    fn account_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("My account", &text(t, 26, false));
        ui.text(&format!("Signed in as {}", self.snapshot.handle), &text(t, 20, false));
        ui.text("Your keys and messages are encrypted on this device.", &text(t, 14, true));
        self.group(ui, t, ("account.status", "Status"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.status_picker(ui, t));
        self.group(ui, t, ("account.password", "Change password"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| {
            ui.text("Password: signs you in to your server. Changing it signs your other devices out.", &text(t, 13, true));
            this.field(ui, t, "settings.pw.old", "Current password", true);
            this.field(ui, t, "settings.pw.new", "New password (8 or more characters)", true);
            if button(ui, t, "settings.pw.go", "Change password", false) && this.busy.is_none() {
                let (current, new) = (this.value("settings.pw.old"), this.value("settings.pw.new"));
                if new.chars().count() < 8 {
                    this.error = Some("Choose a new password of at least 8 characters.".into());
                } else {
                    this.error = None;
                    this.cmd(Command::ChangePassword { current, new });
                }
            }
        });
        self.status(ui, t);
    }

    /// Computers and sign-in: the other computers on the account, and passkeys.
    fn devices_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Computers and sign-in", &text(t, 26, false));
        self.group(ui, t, ("devices.computers", "Other computers"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| {
            ui.text("Other computers: use this account on another computer too. It gets its own keys and joins your servers; it cannot read what was said before it joined.", &text(t, 13, true));
            if button(ui, t, "pairing.add", "Add another computer", false) && this.busy.is_none() {
                this.security.pairing = Some(PairingDialog::default());
                this.cmd(Command::AddComputer);
            }
            if this.snapshot.devices.iter().filter(|d| !d.revoked).count() > 1 || this.snapshot.devices.iter().any(|d| d.revoked) {
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
                ui.text("Computers on this account:", &text(t, 13, false));
                for d in this.snapshot.devices.clone() {
                    let _row = ui.element(&ElementDesc::new().id(format!("device.row.{}", d.id)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                    ui.text(&d.describe(now), &text(t, 13, d.revoked));
                    if !d.this_computer && !d.revoked && button(ui, t, &format!("device.revoke.{}", d.id), "Revoke", false) {
                        this.cmd(Command::RevokeDevice { device: d.id.clone() });
                    }
                }
                ui.text("Revoking a lost computer stops it signing in and removes it from your communities' keys, so it reads nothing new.", &text(t, 12, true));
            }
        });
        self.group(ui, t, ("devices.move", "Move to another server"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| {
            ui.text("Your account lives on one identity server. You can move it to another: you keep your keys, your servers and your conversations, and the people you talk to are told. Old mentions of you find you at the new place.", &text(t, 13, true));
            if button(ui, t, "account.move", "Move my account...", false) && this.busy.is_none() {
                for id in ["form.moveacct.link", "form.moveacct.invite", "form.moveacct.password"] {
                    this.set_field(id, "");
                }
                this.form = Some(Form::MoveAccount);
            }
        });
        self.group(ui, t, ("devices.passkeys", "Passkeys"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| {
            ui.text("Passkey: a security key or your phone, asked for after your password. Once added, signing in needs it.", &text(t, 13, true));
            {
                let _row = ui.element(&ElementDesc::new().id("passkey.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
                if button(ui, t, "passkey.add.key", "Add a security key", false) && this.busy.is_none() {
                    this.security.passkey = Some(PasskeyDialog { message: "Starting...".into(), ..PasskeyDialog::default() });
                    this.cmd(Command::AddPasskey { phone: false });
                }
                if button(ui, t, "passkey.add.phone", "Add a passkey on my phone (QR code)", false) && this.busy.is_none() {
                    this.security.passkey = Some(PasskeyDialog { message: "Starting...".into(), ..PasskeyDialog::default() });
                    this.cmd(Command::AddPasskey { phone: true });
                }
            }
            ui.text("If adding one says passkeys are not enabled, the people who run this identity server have to turn them on first (Settings, Identity Server, Signing in).", &text(t, 12, true));
        });
        self.status(ui, t);
    }

    /// A line of warning: a small yellow warning sign and what the person should know.
    fn caveat(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, words: &str) {
        let _row = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).padding(Padding::symmetric(6, 2)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        self.icons.draw(ui, &format!("{id}.icon"), Icon::AlertTriangle, [0.98, 0.80, 0.18, 1.0], 16.0);
        ui.text(words, &text(t, 13, false));
    }

    /// Tells the app what this device is to hide on its own.
    pub(super) fn send_censor(&self) {
        self.cmd(Command::SetCensor { level: self.censor.level, gore: self.censor.gore });
    }

    /// Privacy: what is shared with the servers you are in.
    /// The auto-lock and the duress password: two optional protections for this computer.
    fn security_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Security", &text(t, 26, false));
        self.group(ui, t, ("security.autolock", "Auto-lock"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| {
            ui.text("Goes back to the sign-in screen, asking for your passphrase again, when you have not clicked, typed or scrolled for a while. A mouse resting over the window does not count as being there. It never locks during a voice call. Nothing is deleted: you sign in again and everything is as it was.", &text(t, 13, true));
            let mut chosen = None;
            for (minutes, label) in [(0u32, "Never"), (1, "After 1 minute"), (5, "After 5 minutes"), (15, "After 15 minutes"), (30, "After 30 minutes"), (60, "After an hour")] {
                if this.option_row(ui, t, &format!("autolock.{minutes}"), (label, None), this.security.autolock_minutes == minutes, OptionKind::Radio) {
                    chosen = Some(minutes);
                }
            }
            // Any way of writing a length of time: 45 minutes, 1h30, 2 hours, 90min, 1:30:00. A number alone is minutes. It is kept in whole minutes (a part of a minute
            // counts as the minute), up to a day.
            use client_model::humantime::{DurationUnit, format_duration, parse_duration};
            if this.security.autolock_minutes > 0 {
                ui.text(&format!("Now: after {}.", format_duration(std::time::Duration::from_secs(u64::from(this.security.autolock_minutes) * 60))), &text(t, 13, false));
            }
            this.field(ui, t, "autolock.custom", "Or your own time: 45 minutes, 1h30, 2 hours, 90min (1 minute to a day)", false);
            let typed = this.value("autolock.custom");
            let parsed = if typed.trim().is_empty() { None } else { Some(parse_duration(&typed, DurationUnit::Minutes)) };
            match &parsed {
                Some(Ok(d)) if (1..=1440).contains(&d.as_secs().div_ceil(60)) => ui.text(&format!("{} (kept as {} minute{}).", format_duration(*d), d.as_secs().div_ceil(60), if d.as_secs().div_ceil(60) == 1 { "" } else { "s" }), &text(t, 12, true)),
                Some(Ok(_)) => ui.text("That is outside what can be used: from 1 minute to a day.", &TextStyle { color: c(t.danger), font_size: 12, ..TextStyle::default() }),
                Some(Err(why)) => ui.text(&why.to_string(), &TextStyle { color: c(t.danger), font_size: 12, ..TextStyle::default() }),
                None => {}
            }
            if button(ui, t, "autolock.custom.set", "Use this time", false) {
                match parsed {
                    Some(Ok(d)) if (1..=1440).contains(&d.as_secs().div_ceil(60)) => chosen = u32::try_from(d.as_secs().div_ceil(60)).ok(),
                    _ => this.error = Some("Type a length of time from 1 minute to a day, like 45 minutes or 1h30.".into()),
                }
            }
            if let Some(m) = chosen {
                this.security.autolock_minutes = m;
                this.error = None;
                this.save_settings();
            }
        });
        self.group(ui, t, ("security.duress", "Duress password"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| {
            ui.text("An optional second passphrase. Typed on the sign-in screen in place of your passphrase, it instantly deletes EVERY account from this computer, with no question and no message, and the app starts as if it had never been used. It needs no internet or server. Accounts are not deleted from their servers: you can get back in on another computer with your recovery codes, so keep those somewhere safe. Deleted files are overwritten first, but a drive may still hold traces, so full-disk encryption remains a good idea.", &text(t, 13, true));
            ui.text(if this.security.duress_set { "A duress password is set on this computer." } else { "No duress password is set." }, &text(t, 14, false));
            this.field(ui, t, "duress.passphrase", "Your passphrase for this account (to confirm it is you)", true);
            this.field(ui, t, "duress.word", "The duress password (at least 4 characters, and not your passphrase)", true);
            if button(ui, t, "duress.set", if this.security.duress_set { "Change the duress password" } else { "Set the duress password" }, true) {
                this.error = None;
                // A duress password wins over the real one at every sign-in, so ask whether it could be someone's passphrase.
                this.security.confirm_duress = true;
                this.overlays.confirm = Some(super::menu::ask("Duress Passwords are always prioritized when authenticating, are you sure this does not match an account password?".into(), Command::SetDuress { passphrase: this.value("duress.passphrase"), duress: Some(this.value("duress.word")) }));
                this.clear("duress.word");
            }
            if this.security.duress_set && button(ui, t, "duress.remove", "Remove it", false) {
                this.error = None;
                this.cmd(Command::SetDuress { passphrase: this.value("duress.passphrase"), duress: None });
            }
            this.clear("duress.passphrase");
            this.status(ui, t);
        });
        self.group(ui, t, ("security.delete", "Delete my account"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| {
            ui.text("Ends this account for good. Its identity server deletes everything it holds for it (your password, your keys' backup, your picture, your waiting messages) and frees your username; you leave every server you are in, and your keys and messages are removed from this computer. It cannot be undone. If you own a server, or the identity server your account is on, hand it to someone else first.", &text(t, 13, true));
            if button(ui, t, "account.delete", "Delete my account...", false) && this.busy.is_none() {
                this.set_field("form.delete.password", "");
                this.set_field("form.delete.confirm", "");
                this.form = Some(Form::DeleteAccount);
            }
        });
    }

    fn privacy_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Privacy", &text(t, 26, false));
        self.group(ui, t, ("privacy.images", "Sensitive images"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| {
            ui.text("Your device can look at each picture before it is shown and hide it behind a spoiler. It looks on this computer; the picture is not sent anywhere. The first time, it downloads two small models and keeps them: NudeNet (12 MB, from GitHub), which finds body parts, and a general picture classifier (13 MB, from Hugging Face), which gives a second opinion on pictures the first does not recognise, drawings especially.", &text(t, 13, true));
            let mut changed = false;
            this.group(ui, t, ("privacy.images.level", "Automatic hiding"), 2, true, |this: &mut Self, ui: &mut Ui<'_>| {
                this.caveat(ui, t, "censor.caveat.nudity", client_model::censor::NUDITY_CAVEAT);
                this.caveat(ui, t, "censor.caveat.video", client_model::censor::VIDEO_CAVEAT);
                for level in client_model::censor::Level::ALL {
                    if this.option_row(ui, t, &format!("censor.level.{}", level.key()), (level.label(), Some(level.hint())), this.censor.level == level, OptionKind::Radio) && this.censor.level != level {
                        this.censor.level = level;
                        changed = true;
                    }
                }
            });
            this.group(ui, t, ("privacy.images.gore", "Gore"), 2, true, |this: &mut Self, ui: &mut Ui<'_>| {
                this.caveat(ui, t, "censor.caveat.gore", client_model::censor::GORE_CAVEAT);
                let on = this.censor.gore;
                if this.option_row(ui, t, "censor.gore", ("Hide pictures that show gore", Some("They are hidden behind a spoiler that says so, without describing it.")), on, OptionKind::Checkbox) {
                    this.censor.gore = !on;
                    changed = true;
                }
            });
            if changed {
                // Pictures already shown are looked at again for what is now asked.
                this.censor.scan_asked.clear();
                this.send_censor();
                this.save_settings();
            }
        });
        self.group(ui, t, ("privacy.typing", "Typing indicators"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| {
            ui.text("Whether people see you typing in a server, and whether you see them. Off means nothing is sent and nobody's typing is shown there. The server can see who is typing where; it needs to in order to stop it after 30 seconds.", &text(t, 13, true));
            let guilds: Vec<(String, String)> = this.snapshot.guilds.iter().map(|g| (g.id.clone(), g.name.clone())).collect();
            if guilds.is_empty() {
                ui.text("You are not in any servers yet.", &text(t, 13, true));
            }
            for (id, name) in guilds {
                let shown = !this.composer.typing_hidden.contains(&id);
                if this.option_row(ui, t, &format!("privacy.typing.{id}"), (&name, None), shown, OptionKind::Checkbox) {
                    if shown {
                        this.composer.typing_hidden.push(id);
                    } else {
                        this.composer.typing_hidden.retain(|g| *g != id);
                    }
                    this.save_settings();
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_page_is_listed_once() {
        let mut seen = Vec::new();
        for (_, pages) in NAV {
            for (page, label) in pages.iter().copied() {
                assert!(!seen.contains(&page), "{label} is listed twice");
                seen.push(page);
            }
        }
        assert!(seen.contains(&SettingsPage::MyAccount), "the fallback page must be listed");
    }
}
