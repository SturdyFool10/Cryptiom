//! The page that sets how every kind of text looks, and the font dialog.

use super::*;


pub(in crate::view) fn color_group(slot: ColorSlot) -> &'static str {
    match slot {
        ColorSlot::Text | ColorSlot::Quiet | ColorSlot::Link | ColorSlot::LinkHover | ColorSlot::LinkVisited | ColorSlot::LinkPressed => "text",
        ColorSlot::AlertNote | ColorSlot::AlertTip | ColorSlot::AlertImportant | ColorSlot::AlertWarning | ColorSlot::AlertCaution => "alerts",
        ColorSlot::CodeKeyword | ColorSlot::CodeString | ColorSlot::CodeComment | ColorSlot::CodeNumber | ColorSlot::CodeType | ColorSlot::CodeFunction | ColorSlot::CodePunctuation => "code",
        _ => "blocks",
    }
}

/// A setting that is a number with a `-` and a `+` beside it: -1, 0 or 1 for what was clicked.
fn step_row(ui: &mut Ui<'_>, t: &Theme, id: &str, label: &str, shown: &str) -> i32 {
    let _row = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
    {
        let _l = ui.element(&ElementDesc::new().id(format!("{id}.label")).width(Sizing::Fixed(250.0)).height(Sizing::Fit));
        ui.text(label, &text(t, 14, false));
    }
    let down = button(ui, t, &format!("{id}.minus"), "-", false);
    {
        let _v = ui.element(&ElementDesc::new().id(format!("{id}.value")).width(Sizing::Fixed(110.0)).height(Sizing::Fixed(34.0)).align(ChildAlignment::center()));
        ui.text(shown, &text(t, 14, false));
    }
    let up = button(ui, t, &format!("{id}.plus"), "+", false);
    i32::from(up) - i32::from(down)
}

/// A setting that is one button which goes to its next value when clicked: true when it was.
fn choice_row(ui: &mut Ui<'_>, t: &Theme, id: &str, label: &str, shown: &str) -> bool {
    let _row = ui.element(&ElementDesc::new().id(format!("text.choice.{id}.row")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
    {
        let _l = ui.element(&ElementDesc::new().id(format!("text.choice.{id}.label")).width(Sizing::Fixed(250.0)).height(Sizing::Fit));
        ui.text(label, &text(t, 14, false));
    }
    button(ui, t, &format!("text.choice.{id}"), shown, false)
}

/// The color the Markdown style gives to a color setting now.
fn swatch_of(style: &MarkdownStyle, slot: ColorSlot) -> Vec4 {
    match slot {
        ColorSlot::Text => style.text,
        ColorSlot::Quiet => style.muted,
        ColorSlot::Link => style.link,
        ColorSlot::LinkHover => style.link_hover.unwrap_or(style.link),
        ColorSlot::LinkVisited => style.link_visited.unwrap_or(style.link),
        ColorSlot::LinkPressed => style.link_pressed.unwrap_or(style.link_hover.unwrap_or(style.link)),
        ColorSlot::CodeBackground => style.code_background,
        ColorSlot::QuoteBar => style.quote_bar,
        ColorSlot::Rule => style.rule,
        ColorSlot::TableHeader => style.table_header_background.unwrap_or(style.code_background),
        ColorSlot::TableZebra => style.table_zebra,
        ColorSlot::TableBorder => style.table_border.unwrap_or(style.rule),
        ColorSlot::Math => style.math_color.unwrap_or(style.text),
        ColorSlot::TaskBox => style.task_accent,
        ColorSlot::AlertNote => style.alert_colors.note,
        ColorSlot::AlertTip => style.alert_colors.tip,
        ColorSlot::AlertImportant => style.alert_colors.important,
        ColorSlot::AlertWarning => style.alert_colors.warning,
        ColorSlot::AlertCaution => style.alert_colors.caution,
        ColorSlot::CodeKeyword => style.code_colors.keyword,
        ColorSlot::CodeString => style.code_colors.string,
        ColorSlot::CodeComment => style.code_colors.comment,
        ColorSlot::CodeNumber => style.code_colors.number,
        ColorSlot::CodeType => style.code_colors.ty,
        ColorSlot::CodeFunction => style.code_colors.function,
        ColorSlot::CodePunctuation => style.code_colors.punctuation,
    }
}

impl ClientView {
    /// One setting with a checkbox or a radio button (`kind`) in front of its label. The row is what is clicked, so
    /// the box only shows `on` and never changes by itself. True when the row or the box was clicked this frame.
    pub(in crate::view) fn option_row(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, words: (&str, Option<&str>), on: bool, kind: OptionKind) -> bool {
        let (label, hint) = words;
        let hot = ui.hovered(id);
        let style = ToggleStyle {
            // Each theme says what these are and checks that the dot can be seen on the fill (see `Palette::selector_*`).
            idle: c(t.selector_idle),
            hovered: c(t.selector_hover),
            checked: c(t.selector_checked),
            // A round choice draws its dot on the page, a checkbox its tick on the fill: two different jobs, two colors.
            mark_color: c(if kind == OptionKind::Radio { t.selector_dot } else { t.selector_tick }),
            ..ToggleStyle::default()
        };
        let on_box;
        {
            let _row = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).padding(Padding::symmetric(6, 4)).corner_radius(CornerRadius::all(6.0)).background(c(if hot { t.hover } else { Rgba::default() })).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
            let state = self.pages.toggle_states.entry(format!("{id}.box")).or_default();
            let desc = ElementDesc::new().id(format!("{id}.box")).width(Sizing::Fixed(20.0)).height(Sizing::Fixed(20.0));
            // Drawn enabled so it shows the pointer like anything else you can click (a disabled box gets the "not allowed" cursor). It never
            // changes by itself: it shows `on`, and a click on it or on the row is what the caller acts on.
            on_box = if kind == OptionKind::Radio { ui.radio_button(&desc, state, &style, on, true).clicked } else { ui.checkbox(&desc, state, &style, on, 0, true).clicked };
            let _label = ui.element(&ElementDesc::new().id(format!("{id}.label")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom));
            let _line = ui.element(&ElementDesc::new().id(format!("{id}.line")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text(label, &text(t, 14, false));
            // What the setting does is in a (i) beside its name.
            if let Some(hint) = hint {
                self.info_icon(ui, t, id, hint);
            }
        }
        // A click on the (i) is not a click on the setting.
        (ui.clicked(id) && !ui.hovered(&format!("{id}.info"))) || on_box
    }

    /// Settings: how every kind of text looks, in groups that open and close.
    pub(in crate::view) fn text_settings_section(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Messages are formatted with Markdown. Choose how each kind of text looks and which parts of Markdown are used. Changes apply at once and are kept on this computer.", &text(t, 13, true));
        self.pages.dirty = false;
        self.group(ui, t, ("text.markdown.group", "Markdown in messages"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.markdown_group(ui, t));
        self.group(ui, t, ("text.fonts.group", "Fonts"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.fonts_group(ui, t));
        self.group(ui, t, ("text.fallback.group", "Fallback fonts and OpenType"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.fallback_font_settings(ui, t));
        self.group(ui, t, ("text.sizes.group", "Sizes and spacing"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.sizes_group(ui, t));
        self.group(ui, t, ("text.what.group", "What Markdown does"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.markdown_rules_group(ui, t));
        self.group(ui, t, ("text.colors.group", "Colors"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.colors_group(ui, t));
        if button(ui, t, "text.reset", "Reset all text settings", false) {
            self.settings = TextSettings::default();
            self.pages.dirty = true;
            self.text.fonts_dirty = true;
        }
        if self.pages.dirty {
            self.save_settings();
        }
    }

    /// Whether messages are formatted with Markdown, and a sample of how they look.
    fn markdown_group(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        // The checkbox only shows the setting: it is not interactive, and the whole row is what is clicked.
        let on = self.settings.markdown;
        if self.option_row(ui, t, "text.markdown", ("Format messages with Markdown", None), on, OptionKind::Checkbox) {
            self.settings.markdown = !on;
            self.pages.dirty = true;
        }
        self.group(ui, t, ("text.preview.group", "Preview"), 2, true, |this: &mut Self, ui: &mut Ui<'_>| this.text_preview(ui, t));
    }

    /// The sample text, drawn as a message is (and as plain text when Markdown is off).
    fn text_preview(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        {
            let _box = ui.element(&ElementDesc::new().id("text.preview".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(14)).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)));
            if self.settings.markdown {
                let style = self.markdown_style(t);
                let resources = MarkdownResources::default();
                // Spoilers in the sample open and close like they do in messages: the text is rewritten with the open ones shown.
                let opened: HashSet<usize> = self.text.spoilers_open.iter().filter(|(k, _)| k == "text.preview").map(|(_, n)| *n).collect();
                let source = if self.settings.spoilers { spoiler::rewrite(SAMPLE, &opened).text } else { SAMPLE.to_owned() };
                if self.text.md_sample.source() != source {
                    self.text.md_sample.set_source(&source);
                }
                for event in self.text.md_sample.show_with(ui, "text.preview.md", &style, &resources) {
                    match event {
                        MarkdownEvent::LinkClicked(url) => {
                            if let Some(n) = spoiler::spoiler_number(&url)
                                && !self.text.spoilers_open.remove(&("text.preview".to_owned(), n))
                            {
                                self.text.spoilers_open.insert(("text.preview".to_owned(), n));
                            }
                        }
                        // The boxes in the sample only show a state: a click on one is undone.
                        MarkdownEvent::TaskToggled { .. } => self.text.md_sample.set_source(&source),
                        MarkdownEvent::CopyCode(text) | MarkdownEvent::CopySelection(text) => copy_text(ui, &text),
                        _ => {}
                    }
                }
            } else {
                ui.text(SAMPLE, &TextStyle { font_id: FontSlot::Body.font_id(), font_size: self.settings.size, color: c(t.text), ..TextStyle::default() });
            }
        }
    }

    /// A line for each kind of text: its font, and how heavy its letters are.
    fn fonts_group(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        for slot in FontSlot::ALL {
            let family = self.settings.font(slot).family.clone();
            let _row = ui.element(&ElementDesc::new().id(format!("text.font.{slot:?}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _label = ui.element(&ElementDesc::new().id(format!("text.font.{slot:?}.label")).width(Sizing::Fixed(210.0)).height(Sizing::Fit).direction(Direction::TopToBottom));
                {
                    let _line = ui.element(&ElementDesc::new().id(format!("text.font.{slot:?}.line")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                    ui.text(slot.label(), &text(t, 14, false));
                    self.info_icon(ui, t, &format!("text.font.{slot:?}"), slot.hint());
                }
            }
            let shown = if !family.is_empty() { family.clone() } else if slot.inherits() { "Same as the text around it".to_owned() } else { "Built-in (Maple Mono)".to_owned() };
            if button(ui, t, &format!("text.font.{slot:?}.pick"), &shown, false) && self.text.font_picker.is_none() {
                self.text.font_picker = Some(FontPicker { target: FontTarget::Slot(slot) });
            }
            if !family.is_empty() && button(ui, t, &format!("text.font.{slot:?}.reset"), "Reset", false) {
                self.settings.font_mut(slot).family.clear();
                self.pages.dirty = true;
                self.text.fonts_dirty = true;
            }
            // How heavy the letters are, from the thin 100 to the black 900; a font that lacks the weight may look different.
            let weight = self.settings.font(slot).weight;
            let shown = if weight == 0 { "Weight: font's own".to_owned() } else { format!("Weight: {weight}") };
            let less = button(ui, t, &format!("text.font.{slot:?}.lighter"), "-", false);
            ui.text(&shown, &text(t, 13, true));
            let more = button(ui, t, &format!("text.font.{slot:?}.heavier"), "+", false);
            if less || more {
                let from = if weight == 0 { 400 } else { weight };
                let next = if less { from.saturating_sub(100).max(100) } else { (from + 100).min(900) };
                self.settings.font_mut(slot).weight = next;
                self.pages.dirty = true;
                self.text.fonts_dirty = true;
            }
            if weight != 0 && button(ui, t, &format!("text.font.{slot:?}.weightreset"), "Own weight", false) {
                self.settings.font_mut(slot).weight = 0;
                self.pages.dirty = true;
                self.text.fonts_dirty = true;
            }
        }
    }

    /// The sizes and spacing of text.
    fn sizes_group(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        for st in steppers() {
            let d = step_row(ui, t, &format!("text.step.{}", st.id), st.label, &(st.show)(&self.settings));
            if d != 0 {
                (st.step)(&mut self.settings, d);
                self.pages.dirty = true;
            }
        }
        self.group(ui, t, ("text.headings.group", "Heading sizes"), 2, false, |this: &mut Self, ui: &mut Ui<'_>| this.heading_sizes(ui, t));
        // `SIZE_RANGE` is the range of the message text size, shown here so the limits are in one place.
        ui.text(&format!("Message text can be {} to {} pixels.", SIZE_RANGE.0, SIZE_RANGE.1), &text(t, 11, true));
    }

    /// The size of each of the six heading levels.
    fn heading_sizes(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        for level in 0..6 {
            let Some(scale) = self.settings.heading_scale.get_mut(level) else { continue };
            let value = *scale;
            let d = step_row(ui, t, &format!("text.h{}", level + 1), &format!("Heading {} size", level + 1), &format!("x{value:.2}"));
            if d != 0 {
                *scale = (value + 0.05 * d as f32).clamp(HEADING_SCALE_RANGE.0, HEADING_SCALE_RANGE.1);
                self.pages.dirty = true;
            }
        }
    }

    /// What Markdown does: which switches are on, how links, math and lists look, and which parts are used.
    fn markdown_rules_group(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        self.group(ui, t, ("text.toggles.group", "Switches"), 2, true, |this: &mut Self, ui: &mut Ui<'_>| this.markdown_switches(ui, t));
        self.group(ui, t, ("text.looks.group", "Links, math and lists"), 2, false, |this: &mut Self, ui: &mut Ui<'_>| this.link_and_list_looks(ui, t));
        self.group(ui, t, ("text.parts.group", "Parts of Markdown"), 2, false, |this: &mut Self, ui: &mut Ui<'_>| this.markdown_parts(ui, t));
    }

    /// One switch for each thing the parser can be told to do.
    fn markdown_switches(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        for tg in toggles() {
            let on = (tg.get)(&self.settings);
            // A radio button per option: selected when that part of Markdown is used.
            if self.option_row(ui, t, &format!("text.toggle.{}", tg.id), (tg.label, Some(tg.hint)), on, OptionKind::Radio) {
                (tg.flip)(&mut self.settings);
                self.pages.dirty = true;
                // The parser switches re-parse every message by themselves; fonts are unaffected.
            }
        }
    }

    /// The choices that are a button going to its next value.
    fn link_and_list_looks(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        if choice_row(ui, t, "underline", "Underline links", self.settings.link_underline.label()) {
            self.settings.link_underline = self.settings.link_underline.next();
            self.pages.dirty = true;
        }
        if choice_row(ui, t, "underline_style", "Underline style", self.settings.link_underline_style.label()) {
            self.settings.link_underline_style = self.settings.link_underline_style.next();
            self.pages.dirty = true;
        }
        if choice_row(ui, t, "math", "Math", self.settings.math.label()) {
            self.settings.math = self.settings.math.next();
            self.pages.dirty = true;
        }
        if choice_row(ui, t, "numbers", "Numbered lists", self.settings.number_style.label()) {
            self.settings.number_style = self.settings.number_style.next();
            self.pages.dirty = true;
        }
        if choice_row(ui, t, "bullets", "Bullets", &self.settings.bullets.chars().map(|c| format!("{c} ")).collect::<String>()) {
            let at = BULLET_SETS.iter().position(|b| *b == self.settings.bullets).map_or(0, |i| i + 1);
            self.settings.bullets = BULLET_SETS.get(at % BULLET_SETS.len()).copied().unwrap_or(BULLET_SETS[0]).to_owned();
            self.pages.dirty = true;
        }
    }

    /// A switch for each part of Markdown; one that is off is shown as written.
    fn markdown_parts(&mut self, ui: &mut Ui<'_>, t: &Theme) {
            ui.text("A part that is off is shown as written (a # stays a #).", &text(t, 12, true));
        for (name, label, syntax) in FEATURES {
            let on = self.settings.feature_on(name);
            if self.option_row(ui, t, &format!("text.feature.{name}"), (&format!("{label}   {syntax}"), None), on, OptionKind::Radio) {
                self.settings.set_feature(name, !on);
                self.pages.dirty = true;
            }
        }
    }

    /// The colors, in groups of what they are for.
    fn colors_group(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let style = self.markdown_style(t);
        for (group, title) in COLOR_GROUPS {
            self.group(ui, t, (&format!("text.colors.{group}"), title), 2, false, |this: &mut Self, ui: &mut Ui<'_>| {
                for slot in ColorSlot::ALL.into_iter().filter(|s| color_group(*s) == group) {
                    this.color_row(ui, t, &style, slot);
                }
            });
        }
    }

    /// One color: what it is, how it looks now, and the buttons to change it or go back to the theme's.
    fn color_row(&mut self, ui: &mut Ui<'_>, t: &Theme, style: &MarkdownStyle, slot: ColorSlot) {
        let current = self.settings.color(slot);
        let swatch = swatch_of(style, slot);
        let _row = ui.element(&ElementDesc::new().id(format!("text.color.{slot:?}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        {
            let _l = ui.element(&ElementDesc::new().id(format!("text.color.{slot:?}.label")).width(Sizing::Fixed(250.0)).height(Sizing::Fit));
            ui.text(slot.label(), &text(t, 14, false));
        }
        {
            let _s = ui.element(&ElementDesc::new().id(format!("text.color.{slot:?}.swatch")).width(Sizing::Fixed(34.0)).height(Sizing::Fixed(34.0)).background(swatch).corner_radius(CornerRadius::all(8.0)).border(Border::all(c(t.divider), 1)));
        }
        if button(ui, t, &format!("text.color.{slot:?}.change"), "Change", false) && self.profile.color_dialog.is_none() {
            self.profile.color_dialog = Some(super::ColorDialog { state: sturdy::widgets::ColorPickerState::new(), color: Vec4::new(swatch.x, swatch.y, swatch.z, swatch.w), target: ColorTarget::Text(slot) });
        }
        if current.is_some() && button(ui, t, &format!("text.color.{slot:?}.reset"), "Theme default", false) {
            self.settings.set_color(slot, None);
            self.pages.dirty = true;
        }
    }


    /// Writes the theme and text settings to this computer's settings file.
    pub(in crate::view) fn save_settings(&self) {
        let saved = self.current_saved();
        text_settings::save(&saved);
        // They are the open account's: kept in its own file as well as in this computer's last-used file.
        text_settings::save_for(&self.current_account, &saved);
    }

    /// The emoji and CJK fonts, and the OpenType features text is shaped with.
    pub(in crate::view) fn fallback_font_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Every kind of text above draws its own font first. Emoji and the scripts it lacks fall back to these.", &text(t, 13, true));
        for (id, label, family, target, none) in [("emoji", "Emoji font", self.settings.emoji_family.clone(), FontTarget::Emoji, "Built-in (Noto Color Emoji)"), ("cjk", "CJK font", self.settings.cjk_family.clone(), FontTarget::Cjk, "The first one installed")] {
            let _row = ui.element(&ElementDesc::new().id(format!("text.fallback.{id}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _label = ui.element(&ElementDesc::new().id(format!("text.fallback.{id}.label")).width(Sizing::Fixed(210.0)).height(Sizing::Fit));
                ui.text(label, &text(t, 14, false));
            }
            if button(ui, t, &format!("text.fallback.{id}.pick"), if family.is_empty() { none } else { &family }, false) && self.text.font_picker.is_none() {
                self.text.font_picker = Some(FontPicker { target });
            }
            if !family.is_empty() && button(ui, t, &format!("text.fallback.{id}.reset"), "Reset", false) {
                match target {
                    FontTarget::Emoji => self.settings.emoji_family.clear(),
                    _ => self.settings.cjk_family.clear(),
                }
                self.text.fonts_dirty = true;
                self.save_settings();
            }
        }
        self.extra_font_settings(ui, t);
        let on = self.settings.open_type;
        if self.option_row(ui, t, "text.opentype", ("OpenType features", Some("Kerning, ligatures, alternates and number styles in the fonts that have them")), on, OptionKind::Checkbox) {
            self.settings.open_type = !on;
            self.text.fonts_dirty = true;
            self.save_settings();
        }
        if self.settings.open_type {
            ui.text("Features to turn on, by their four-letter tags, separated by commas or spaces; a minus turns one off (like -calt). Empty uses kern, liga, calt, onum and pnum.", &text(t, 12, true));
            if !self.inputs.fields.contains_key("text.opentype.tags") {
                self.inputs.fields.entry("text.opentype.tags".to_owned()).or_default().set_text(&self.settings.open_type_features);
            }
            self.field(ui, t, "text.opentype.tags", "kern, liga, calt, onum, pnum", false);
            let typed: String = self.value("text.opentype.tags").chars().take(400).collect();
            if typed != self.settings.open_type_features {
                self.settings.open_type_features = typed;
                self.text.fonts_dirty = true;
                self.save_settings();
            }
        }
    }

    /// The extra fallback fonts: a list, tried in order after the CJK font, with a way to add, change, reorder and remove them.
    pub(in crate::view) fn extra_font_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Extra fonts, tried in this order after the CJK font, for anything the fonts before them lack.", &text(t, 12, true));
        let count = self.settings.extra_families.len();
        let mut remove = None;
        let mut swap = None;
        for i in 0..count {
            let family = self.settings.extra_families.get(i).cloned().unwrap_or_default();
            let _row = ui.element(&ElementDesc::new().id(format!("text.extra.{i}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _label = ui.element(&ElementDesc::new().id(format!("text.extra.{i}.label")).width(Sizing::Fixed(210.0)).height(Sizing::Fit));
                ui.text(&format!("Extra font {}", i + 1), &text(t, 14, false));
            }
            if button(ui, t, &format!("text.extra.{i}.pick"), &family, false) && self.text.font_picker.is_none() {
                self.text.font_picker = Some(FontPicker { target: FontTarget::Extra(i) });
            }
            if i > 0 && button(ui, t, &format!("text.extra.{i}.up"), "Up", false) {
                swap = Some((i - 1, i));
            }
            if i + 1 < count && button(ui, t, &format!("text.extra.{i}.down"), "Down", false) {
                swap = Some((i, i + 1));
            }
            if button(ui, t, &format!("text.extra.{i}.remove"), "Remove", false) {
                remove = Some(i);
            }
        }
        let mut changed = false;
        if let Some((a, b)) = swap {
            self.settings.extra_families.swap(a, b);
            changed = true;
        }
        if let Some(i) = remove {
            self.settings.extra_families.remove(i);
            changed = true;
        }
        if button(ui, t, "text.extra.add", "Add a font", false) && self.text.font_picker.is_none() {
            self.text.font_picker = Some(FontPicker { target: FontTarget::Extra(count) });
        }
        if changed {
            self.text.fonts_dirty = true;
            self.save_settings();
        }
    }

    /// The body of the font picker: every installed family, searchable, and the built-in face.
    pub(in crate::view) fn font_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(picker) = &self.text.font_picker else { return };
        let target = picker.target;
        let (title, hint, none) = match target {
            FontTarget::Slot(slot) => (format!("Font for {}", slot.label().to_lowercase()), slot.hint(), if slot.inherits() { "Same as the text around it" } else { "Built-in (Maple Mono)" }),
            FontTarget::Emoji => ("Emoji font".to_owned(), "The font color emoji are drawn with. The built-in one is Noto Color Emoji.", "Built-in (Noto Color Emoji)"),
            FontTarget::Cjk => ("CJK font".to_owned(), "The font Chinese, Japanese and Korean text is drawn with, before the other fonts that are tried.", "The first one installed"),
            FontTarget::Extra(_) => ("Extra font".to_owned(), "Tried for anything the fonts before it lack. Choosing the empty entry removes it.", "Remove this font"),
        };
        ui.text(&title, &text(t, 20, false));
        ui.text(hint, &text(t, 12, true));
        self.field(ui, t, "font.search", "Search installed fonts", false);
        let query = self.value("font.search").trim().to_lowercase();
        let current = match target {
            FontTarget::Slot(slot) => self.settings.font(slot).family.clone(),
            FontTarget::Emoji => self.settings.emoji_family.clone(),
            FontTarget::Cjk => self.settings.cjk_family.clone(),
            FontTarget::Extra(i) => self.settings.extra_families.get(i).cloned().unwrap_or_default(),
        };
        let mut options: Vec<String> = vec![String::new()];
        options.extend(crate::fonts::families().iter().filter(|f| query.is_empty() || f.to_lowercase().contains(&query)).cloned());
        const ROW: f32 = 30.0;
        const HEIGHT: f32 = 320.0;
        let mut chosen: Option<String> = None;
        {
            let _list = ui.element(&ElementDesc::new().id("font.list".into()).width(Sizing::Grow).height(Sizing::Fixed(HEIGHT)).direction(Direction::TopToBottom).clip(Clip::vertical()));
            // Only the rows in view are drawn: a computer can have hundreds of families.
            let offset = ui.scroll_metrics("font.list").map_or(0.0, |m| -m.offset.y);
            let first = ((offset / ROW).floor().max(0.0) as usize).saturating_sub(2).min(options.len());
            let last = (first + (HEIGHT / ROW).ceil() as usize + 5).min(options.len());
            if first > 0 {
                let _top = ui.element(&ElementDesc::new().id("font.top".into()).width(Sizing::Grow).height(Sizing::Fixed(first as f32 * ROW)));
            }
            for (i, family) in options.iter().enumerate().take(last).skip(first) {
                let id = format!("font.row.{i}");
                let (on, hot) = (*family == current, ui.hovered(&id));
                {
                    let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(ROW)).padding(Padding::symmetric(10, 0)).background(c(if on { t.selected } else if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
                    ui.text(if family.is_empty() { none } else { family }, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 14, false) });
                }
                if ui.clicked(&id) {
                    chosen = Some(family.clone());
                }
            }
            if last < options.len() {
                let _bottom = ui.element(&ElementDesc::new().id("font.bottom".into()).width(Sizing::Grow).height(Sizing::Fixed((options.len() - last) as f32 * ROW)));
            }
        }
        if options.len() == 1 && !query.is_empty() {
            ui.text("No installed font has that name.", &text(t, 13, true));
        }
        let mut cancel = false;
        {
            let _buttons = ui.element(&ElementDesc::new().id("font.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "font.cancel", "Cancel", false) {
                cancel = true;
            }
        }
        if let Some(family) = chosen {
            match target {
                FontTarget::Slot(slot) => self.settings.font_mut(slot).family = family,
                FontTarget::Emoji => self.settings.emoji_family = family,
                FontTarget::Cjk => self.settings.cjk_family = family,
                FontTarget::Extra(i) => match (self.settings.extra_families.get_mut(i), family.is_empty()) {
                    (Some(_), true) => {
                        self.settings.extra_families.remove(i);
                    }
                    (Some(slot), false) => *slot = family,
                    (None, false) => self.settings.extra_families.push(family),
                    (None, true) => {}
                },
            }
            self.text.fonts_dirty = true;
            self.save_settings();
            self.clear("font.search");
            self.text.font_picker = None;
        } else if cancel {
            self.clear("font.search");
            self.text.font_picker = None;
        }
    }
}
