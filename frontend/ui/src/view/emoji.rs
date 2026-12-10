//! The emoji picker: every emoji of the latest Unicode emoji data in its categories, searchable by name (`thumbsup`, `:fire:`, `heart
//! eyes`) and by the words people use for them, with a skin tone choice and a row of the ones you used last. It opens from a message's
//! control bar (to react) and from the message box (to insert).

use cryptiom_client_model::emoji;

use sturdy::interaction::{PopoverAlign, PopoverOptions, PopoverSide};
use super::*;

/// The message a reaction is being chosen for, and where the picker opened.
pub(super) struct ReactTarget {
    pub(super) guild: String,
    pub(super) channel: String,
    pub(super) message: String,
    /// The element the picker opens beside: the message box's emoji button, or the message being reacted to.
    pub(super) anchor: String,
}

use cryptiom_constants::frontend::ui::view::emoji::COLUMNS;
use cryptiom_constants::frontend::ui::view::emoji::CELL;
use cryptiom_constants::frontend::ui::view::emoji::GRID_H;
use cryptiom_constants::frontend::ui::view::emoji::RECENT_MAX;
use cryptiom_constants::frontend::ui::view::emoji::RECENT_TAB;

/// How an emoji is written in a message: `:thumbsup:` for a stock one (the first of its names), the name as it is for a custom one (`:party:`).
/// `None` when the emoji has no name.
pub(super) fn code_of(emoji: &str) -> Option<String> {
    if emoji.len() > 2 && emoji.starts_with(':') && emoji.ends_with(':') {
        return Some(emoji.to_owned());
    }
    emoji::names_of(emoji).first().map(|n| format!(":{n}:"))
}

fn swatch(v: u32) -> Rgba {
    [((v >> 16) & 0xFF) as f32 / 255.0, ((v >> 8) & 0xFF) as f32 / 255.0, (v & 0xFF) as f32 / 255.0, 1.0]
}

impl ClientView {
    pub(super) fn emoji_picker(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(target) = &self.react_target else { return };
        let (guild, channel, message, anchor) = (target.guild.clone(), target.channel.clone(), target.message.clone(), target.anchor.clone());
        // The click that opened it is outside it too: the picker is new on that frame, so a click only closes it once it has been drawn.
        if ui.clicked_outside("emojipicker") && !ui.hovered("emojipicker") && !ui.is_new("emojipicker") {
            self.react_target = None;
            return;
        }
        // From the message box (no message): the picker opens above the button, and a pick goes into the text.
        let composing = message.is_empty();
        // The engine puts it beside its anchor, on the other side when it would not fit, and slides it to stay in the window.
        let width = 2.0 * 10.0 + COLUMNS as f32 * CELL + 8.0;
        let size = Vec2::new(width, ui.element_bounds("emojipicker").map_or(380.0, |(_, size)| size.y));
        let options = PopoverOptions { side: if composing { PopoverSide::Top } else { PopoverSide::Bottom }, align: PopoverAlign::End, ..PopoverOptions::default() };
        let floating = ui.place_popover(&anchor, size, options).floating(UiLayer::Popover.z(400));
        let _card = ui.element(&ElementDesc::new().id("emojipicker".into()).width(Sizing::Fixed(width)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(10)).child_gap(8).background(c(t.raised)).corner_radius(CornerRadius::all(10.0)).border(Border::all(c(t.divider), 1)).floating(Some(floating)));
        self.field(ui, t, "emoji.search", "Search all emoji: thumbsup, heart eyes, flag germany", false);
        let query = self.value("emoji.search").trim().to_owned();
        let searching = !query.is_empty();

        // This server's own emoji come first.
        let own = self.custom_emoji_strip(ui, t, &guild);

        // Categories.
        let mut tab = self.emoji_tab;
        if !searching {
            let _tabs = ui.element(&ElementDesc::new().id("emoji.tabs".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(2));
            let icons = std::iter::once(("\u{1F550}", "Recently used")).chain(emoji::GROUP_ICONS.iter().copied().zip(emoji::GROUPS.iter().copied()));
            for (i, (icon, _)) in icons.enumerate() {
                let id = format!("emoji.tab.{i}");
                let (on, hot) = (tab == i, ui.hovered(&id));
                {
                    let _b = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fixed(32.0)).height(Sizing::Fixed(30.0)).background(c(if on { t.selected } else if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).border(Border { color: c(if on { t.accent } else { Rgba::default() }), bottom: 2, ..Border::default() }).align(ChildAlignment::center()).cursor(HAND));
                    ui.text(icon, &TextStyle { color: c(t.text), font_size: 17, ..TextStyle::default() });
                }
                if ui.clicked(&id) {
                    tab = i;
                }
            }
        }
        // Skin tone for the emoji that have one.
        let mut tone = self.emoji_tone;
        {
            let _row = ui.element(&ElementDesc::new().id("emoji.tones".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text("Skin tone", &text(t, 12, true));
            for i in 0..=emoji::TONE_SWATCHES.len() {
                let id = format!("emoji.tone.{i}");
                let (color, label) = if i == 0 { (0xFFCC33, "Default") } else { emoji::TONE_SWATCHES.get(i - 1).map_or((0xFFCC33, "Default"), |(l, c)| (*c, *l)) };
                let on = tone == i;
                {
                    let _s = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fixed(22.0)).height(Sizing::Fixed(22.0)).background(c(swatch(color))).corner_radius(CornerRadius::all(11.0)).border(Border::all(c(if on { t.accent } else { t.divider }), if on { 2 } else { 1 })).cursor(HAND));
                }
                if ui.hovered(&id) {
                    layout::tooltip_at(ui, t, &id, label, "", true);
                }
                if ui.clicked(&id) {
                    tone = i;
                }
            }
        }
        if tab != self.emoji_tab || tone != self.emoji_tone {
            ui.set_scroll_offset("emoji.grid", Vec2::ZERO);
        }
        self.emoji_tab = tab;
        self.emoji_tone = tone;

        // What to show: search results, the recent picks, or one category, each as (what to insert, what to call it).
        let items: Vec<(String, String)> = if searching {
            emoji::search(&query, 300).into_iter().map(|e| (emoji::with_tone(e, tone).to_owned(), format!("{}  :{}:", e.label, e.name))).collect()
        } else if tab == RECENT_TAB {
            self.recent_emoji.iter().map(|g| (g.clone(), emoji::names_of(g).first().map_or_else(String::new, |n| format!(":{n}:")))).collect()
        } else {
            emoji::in_group(tab - 1).map(|e| (emoji::with_tone(e, tone).to_owned(), format!("{}  :{}:", e.label, e.name))).collect()
        };
        let mut chosen = None;
        let mut hovered_label = None;
        {
            let _grid = ui.element(&ElementDesc::new().id("emoji.grid".into()).width(Sizing::Grow).height(Sizing::Fixed(GRID_H)).direction(Direction::TopToBottom).clip(Clip::vertical()));
            if items.is_empty() {
                ui.text(if searching { "No emoji match that." } else { "Nothing used yet. Emoji you pick show up here." }, &text(t, 13, true));
            }
            // Only the rows in view are drawn (a category can hold hundreds of emoji); spacers stand in for the rest.
            let rows = items.len().div_ceil(COLUMNS);
            let offset = ui.scroll_metrics("emoji.grid").map_or(0.0, |m| -m.offset.y);
            let first = ((offset / CELL).floor().max(0.0) as usize).saturating_sub(2).min(rows);
            let last = (first + (GRID_H / CELL).ceil() as usize + 5).min(rows);
            if first > 0 {
                let _top = ui.element(&ElementDesc::new().id("emoji.top".into()).width(Sizing::Grow).height(Sizing::Fixed(first as f32 * CELL)));
            }
            for r in first..last {
                let _row = ui.element(&ElementDesc::new().id(format!("emoji.row.{r}")).width(Sizing::Grow).height(Sizing::Fixed(CELL)).direction(Direction::LeftToRight));
                for k in 0..COLUMNS {
                    let Some((glyph, label)) = items.get(r * COLUMNS + k) else { break };
                    let id = format!("emoji.{r}.{k}");
                    let hot = ui.hovered(&id);
                    {
                        let _cell = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fixed(CELL)).height(Sizing::Fixed(CELL)).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
                        ui.text(glyph, &TextStyle { color: c(t.text), font_size: 22, ..TextStyle::default() });
                    }
                    if hot {
                        hovered_label = Some(label.clone());
                        // The way to type it, whatever the skin tone showing.
                        let base = items.get(r * COLUMNS + k).and_then(|(g, _)| code_of(g).or_else(|| emoji::search(&query, 1).first().map(|e| format!(":{}:", e.name))));
                        if let Some(code) = base {
                            layout::tooltip_at(ui, t, &id, &code, "", false);
                        }
                    }
                    if ui.clicked(&id) {
                        chosen = Some(glyph.clone());
                    }
                }
            }
            if last < rows {
                let _bottom = ui.element(&ElementDesc::new().id("emoji.bottom".into()).width(Sizing::Grow).height(Sizing::Fixed((rows - last) as f32 * CELL)));
            }
        }
        // The name of the one under the pointer, or what the list is.
        let caption = hovered_label.unwrap_or_else(|| {
            if searching {
                format!("{} found", items.len())
            } else if tab == RECENT_TAB {
                "Recently used".to_owned()
            } else {
                emoji::GROUPS.get(tab - 1).map_or_else(String::new, |g| (*g).to_owned())
            }
        });
        ui.text(&caption, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 12, true) });

        if let Some(name) = own {
            if composing {
                let mut typed = self.value("composer.text");
                typed.push_str(&name);
                self.fields.entry("composer.text".to_owned()).or_default().set_text(&typed);
            } else {
                self.cmd(Command::React { guild: guild.clone(), channel: channel.clone(), message: message.clone(), emoji: name, add: true });
            }
            self.react_target = None;
            self.clear("emoji.search");
            return;
        }
        if let Some(e) = chosen {
            self.recent_emoji.retain(|r| *r != e);
            self.recent_emoji.insert(0, e.clone());
            self.recent_emoji.truncate(RECENT_MAX);
            if composing {
                let mut typed = self.value("composer.text");
                typed.push_str(&e);
                self.fields.entry("composer.text".to_owned()).or_default().set_text(&typed);
            } else {
                self.cmd(Command::React { guild, channel, message, emoji: e, add: true });
            }
            self.react_target = None;
            self.clear("emoji.search");
        }
    }
}
