//! Message text as Markdown, and the settings for how every kind of text looks: the fonts, sizes, colors and which parts of Markdown are
//! used (see [`TextSettings`]), a live preview, the dialog for choosing a font, and the question before a link is opened.
//!
//! Only messages that have been decoded and are being shown are formatted: one that cannot be read keeps its notice, and the message
//! being edited is shown exactly as typed. The drawing engine fetches nothing, and neither do we: an image in a message stays its
//! description until clicked (which asks before opening it), so reading a message never tells a stranger's server that you did.

use sturdy::markdown::{
    AlertColors, CodeColors, LineStyle, LinkUnderline, MarkdownEvent, MarkdownFeatures, MarkdownImage, MarkdownResources, MarkdownStyle, MathMode, NumberFormat, SoftBreak,
};

use cryptiom_client_model::spoiler;

use super::*;
use crate::text_settings::{self, ColorSlot, FEATURES, FontSlot, MathChoice, NumberStyle, TextSettings, UnderlineMode, UnderlineStyle, steppers, toggles};
use text_settings::{HEADING_SCALE_RANGE, SIZE_RANGE};

/// What the preview shows: one of everything Markdown can say.
pub(super) const SAMPLE: &str = "# Heading 1 {#top}\n## Heading 2\n### Heading 3\n#### Heading 4\n##### Heading 5\n###### Heading 6\n\n\
Message text with **bold**, *italic*, ***bold italic***, __underline__, ~~strikethrough~~, `inline code`, E = mc ^2^ and H ~2~ O. A [link](https://example.com \"A title\"), \
a bare address https://example.org and a [[Wiki page]]. A footnote[^1]. Emoji 😀 and 日本語 العربية too.\n\
A second line of the same message.\n\n\
A spoiler: ||the answer is hidden until you click it||, and click it again to hide it.\n\n\
> A quoted line, set apart by its bar.\n> > And one quoted inside it.\n\n\
> [!NOTE]\n> An alert: a note.\n\n\
> [!WARNING]\n> An alert: a warning.\n\n\
- A bulleted list\n  - nested one level\n    - and another\n- Another item\n\n\
1. A numbered list\n2. Second\n\n\
- [x] A task done\n- [ ] A task to do\n\n\
Term\n: Its definition, indented under it.\n\n\
```rust\nfn main() {\n    // a code block\n    println!(\"hello {}\", 42);\n}\n```\n\n\
| Name | Role | Count |\n|:-----|:----:|------:|\n| alice | owner | 3 |\n| bob | member | 12 |\n\n\
Inline math $e^{i\\pi} + 1 = 0$ and display math:\n\n$$\\frac{-b \\pm \\sqrt{b^2 - 4ac}}{2a}$$\n\n\
---\n\n\
![An image, shown as its description](https://example.com/picture.png)\n\n\
[^1]: The footnote, listed at the end.";

/// The addresses of the pictures a text names in Markdown, `![description](address)` (with or without a title after the address).
fn image_addresses(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("![") {
        rest = &rest[at + 2..];
        let Some(close) = rest.find("](") else { break };
        let after = &rest[close + 2..];
        let Some(end) = after.find(')') else { break };
        let address = after[..end].split_whitespace().next().unwrap_or_default().trim_matches(['<', '>']);
        if !address.is_empty() {
            found.push(address);
        }
        rest = &after[end..];
    }
    found
}

/// The font being chosen.
pub(super) struct FontPicker {
    pub(super) target: FontTarget,
}

/// What a font is being chosen for: a kind of text, or the font emoji or Chinese, Japanese and Korean text falls back to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FontTarget {
    Slot(FontSlot),
    Emoji,
    Cjk,
    /// An extra fallback font: the place in the list (one past the end adds a new one).
    Extra(usize),
}

/// Which setting a color is being chosen for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ColorTarget {
    /// Your profile color.
    Profile,
    Text(ColorSlot),
    /// One of the colors of the theme being made.
    Theme(ThemeColor),
}

/// Which color of the theme being made: one of the colors its panels are worked out from, or one color of its palette.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ThemeColor {
    Seed(usize),
    Slot(cryptiom_client_model::theme::PaletteSlot),
}

fn unpack(rgba: u32) -> Vec4 {
    Vec4::new(((rgba >> 24) & 0xFF) as f32 / 255.0, ((rgba >> 16) & 0xFF) as f32 / 255.0, ((rgba >> 8) & 0xFF) as f32 / 255.0, (rgba & 0xFF) as f32 / 255.0)
}

pub(super) fn pack(v: Vec4) -> u32 {
    let channel = |x: f32| (x.clamp(0.0, 1.0) * 255.0).round() as u32;
    (channel(v.x) << 24) | (channel(v.y) << 16) | (channel(v.z) << 8) | channel(v.w)
}

/// Opens a folder in the computer's file manager (Explorer, Finder, or whatever handles folders on Linux). The path is passed as an argument, never through a shell.
pub(super) fn open_folder(dir: &std::path::Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    let mut cmd = std::process::Command::new("explorer");
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new("open");
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let mut cmd = std::process::Command::new("xdg-open");
    cmd.arg(dir).spawn().map(|_| ()).map_err(|e| format!("could not open the folder: {e}"))
}

/// Opens a web address in the browser. Only ordinary links are opened, and nothing is run through a shell.
fn open_in_browser(url: &str) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:")) {
        return Err("only web and email links can be opened".into());
    }
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler").arg(url);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    cmd.spawn().map(|_| ()).map_err(|e| format!("could not open the browser: {e}"))
}

/// Puts text on the clipboard.
pub(super) fn copy_text(ui: &mut Ui<'_>, text: &str) {
    let mut engine = ui.engine();
    if let Some(mut window) = engine.primary_window_control()
        && let Err(e) = window.set_clipboard_text(text)
    {
        tracing::warn!(error = %e, "could not copy");
    }
}

use cryptiom_constants::frontend::ui::view::typography::BULLET_SETS;

use cryptiom_constants::frontend::ui::view::typography::COLOR_GROUPS;

fn color_group(slot: ColorSlot) -> &'static str {
    match slot {
        ColorSlot::Text | ColorSlot::Quiet | ColorSlot::Link | ColorSlot::LinkHover | ColorSlot::LinkVisited | ColorSlot::LinkPressed => "text",
        ColorSlot::AlertNote | ColorSlot::AlertTip | ColorSlot::AlertImportant | ColorSlot::AlertWarning | ColorSlot::AlertCaution => "alerts",
        ColorSlot::CodeKeyword | ColorSlot::CodeString | ColorSlot::CodeComment | ColorSlot::CodeNumber | ColorSlot::CodeType | ColorSlot::CodeFunction | ColorSlot::CodePunctuation => "code",
        _ => "blocks",
    }
}

/// What stands in front of a setting's label.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OptionKind {
    Checkbox,
    Radio,
}

impl ClientView {
    /// The Markdown look: the theme's colors, then the person's choices.
    pub(super) fn markdown_style(&self, t: &Theme) -> MarkdownStyle {
        let s = &self.settings;
        let color = |slot: ColorSlot, theme: Vec4| s.color(slot).map_or(theme, unpack);
        let font = |slot: FontSlot| (!s.font(slot).family.is_empty()).then_some(slot.font_id());
        let defaults = MarkdownStyle::chat();
        let mut features = MarkdownFeatures::all();
        for (name, ..) in FEATURES {
            let on = s.feature_on(name);
            match name {
                "headings" => features.headings = on,
                "heading_attributes" => features.heading_attributes = on,
                "emphasis" => features.emphasis = on,
                "strong" => features.strong = on,
                "strikethrough" => features.strikethrough = on,
                "inline_code" => features.inline_code = on,
                "links" => features.links = on,
                "wikilinks" => features.wikilinks = on,
                "images" => features.images = on,
                "footnotes" => features.footnotes = on,
                "math" => features.math = on,
                "superscript" => features.superscript = on,
                "subscript" => features.subscript = on,
                "tables" => features.tables = on,
                "task_lists" => features.task_lists = on,
                "lists" => features.lists = on,
                "block_quotes" => features.block_quotes = on,
                "alerts" => features.alerts = on,
                "code_blocks" => features.code_blocks = on,
                "rules" => features.rules = on,
                "definition_lists" => features.definition_lists = on,
                _ => {}
            }
        }
        let md = t.markdown_colors();
        let link = color(ColorSlot::Link, c(md.link));
        let bullets: Vec<String> = s.bullets.chars().map(String::from).collect();
        MarkdownStyle {
            code_colorizer: None,
            text: color(ColorSlot::Text, c(md.text)),
            muted: color(ColorSlot::Quiet, c(md.muted)),
            link,
            code_background: color(ColorSlot::CodeBackground, c(md.code_background)),
            quote_bar: color(ColorSlot::QuoteBar, c(md.quote_bar)),
            rule: color(ColorSlot::Rule, c(md.rule)),
            font_size: s.size,
            line_height: s.line_height,
            letter_spacing: s.letter_spacing,
            regular_font: FontSlot::Body.font_id(),
            bold_font: FontSlot::Bold.font_id(),
            italic_font: FontSlot::Italic.font_id(),
            bold_italic_font: FontSlot::BoldItalic.font_id(),
            mono_font: FontSlot::Code.font_id(),
            heading_scale: s.heading_scale,
            block_gap: s.block_gap,
            list_indent: s.list_indent,
            smart_punctuation: s.smart_punctuation,
            underline_syntax: s.underline_syntax,
            soft_break: if s.keep_line_breaks { SoftBreak::Newline } else { SoftBreak::Space },
            autolink: s.autolink,
            unicode_scripts: s.unicode_scripts,
            task_glyphs: false,
            math_hook: None,
            math_mode: match s.math {
                MathChoice::Layout => MathMode::Layout,
                MathChoice::Unicode => MathMode::Unicode,
                MathChoice::Source => MathMode::Source,
            },
            features,
            heading_font: font(FontSlot::Heading),
            quote_font: font(FontSlot::Quote),
            table_font: font(FontSlot::Table),
            table_header_font: font(FontSlot::TableHeader),
            link_font: font(FontSlot::Link),
            list_marker_font: font(FontSlot::ListMarker),
            link_visited: Some(color(ColorSlot::LinkVisited, c(md.link_visited))),
            link_underline: match s.link_underline {
                UnderlineMode::Always => LinkUnderline::Always,
                UnderlineMode::Never => LinkUnderline::Never,
                UnderlineMode::OnHover => LinkUnderline::OnHover,
            },
            link_hover: Some(color(ColorSlot::LinkHover, c(md.link_hover))),
            link_pressed: s.color(ColorSlot::LinkPressed).map(unpack),
            link_underline_style: match s.link_underline_style {
                UnderlineStyle::Solid => LineStyle::Solid,
                UnderlineStyle::Dashed => LineStyle::Dashed,
                UnderlineStyle::Dotted => LineStyle::Dotted,
                UnderlineStyle::Double => LineStyle::Double,
            },
            link_underline_thickness: 0.0,
            link_underline_color: None,
            link_tooltips: s.link_tooltips,
            heading_margin_top: s.heading_margin_top,
            heading_margin_bottom: s.heading_margin_bottom,
            rule_margin: s.rule_margin,
            list_item_gap: s.list_item_gap,
            rule_thickness: f32::from(s.rule_thickness),
            quote_padding: s.quote_padding,
            quote_bar_width: s.quote_bar_width,
            list_marker_gap: s.list_marker_gap,
            definition_indent: s.definition_indent,
            bullets: if bullets.is_empty() { defaults.bullets.clone() } else { bullets },
            number_format: match s.number_style {
                NumberStyle::Decimal => NumberFormat::Decimal,
                NumberStyle::LowerAlpha => NumberFormat::LowerAlpha,
                NumberStyle::UpperAlpha => NumberFormat::UpperAlpha,
                NumberStyle::LowerRoman => NumberFormat::LowerRoman,
                NumberStyle::UpperRoman => NumberFormat::UpperRoman,
            },
            number_suffix: defaults.number_suffix.clone(),
            table_header_background: Some(color(ColorSlot::TableHeader, c(md.table_header))),
            table_header_color: Some(c(md.table_header_text)),
            table_corner_radius: 8.0,
            table_column_dividers: true,
            table_zebra: color(ColorSlot::TableZebra, c(md.table_zebra)),
            table_border: Some(color(ColorSlot::TableBorder, c(md.table_border))),
            table_cell_padding_x: s.table_padding_x,
            table_cell_padding_y: s.table_padding_y,
            code_padding: s.code_padding,
            code_corner_radius: f32::from(s.code_corner_radius),
            code_colors: CodeColors {
                keyword: color(ColorSlot::CodeKeyword, c(md.keyword)),
                string: color(ColorSlot::CodeString, c(md.string)),
                comment: color(ColorSlot::CodeComment, c(md.comment)),
                number: color(ColorSlot::CodeNumber, c(md.number)),
                ty: color(ColorSlot::CodeType, c(md.ty)),
                function: color(ColorSlot::CodeFunction, c(md.function)),
                punctuation: color(ColorSlot::CodePunctuation, c(md.punctuation)),
            },
            highlight_code: s.highlight_code,
            code_language_label: s.code_language_label,
            code_copy_button: s.code_copy_button,
            selection_color: c(md.selection),
            code_scrollbar: sturdy::widgets::ScrollbarStyle { thumb_color: c(md.scroll_thumb), thumb_hovered_color: c(md.scroll_thumb_hover), thumb_dragging_color: c(md.scroll_thumb_drag), ..sturdy::widgets::ScrollbarStyle::default() },
            code_border: Some(c(md.code_border)),
            code_button: sturdy::widgets::ButtonStyle { idle: c(md.button_idle), hovered: c(md.button_hover), pressed: c(md.button_pressed), ..sturdy::widgets::ButtonStyle::default() },
            code_line_numbers: s.code_line_numbers,
            code_wrap: s.code_wrap,
            code_line_height: s.code_line_height,
            code_max_height: (s.code_max_height > 0).then(|| f32::from(s.code_max_height)),
            alert_colors: AlertColors {
                note: color(ColorSlot::AlertNote, c(md.note)),
                tip: color(ColorSlot::AlertTip, c(md.tip)),
                important: color(ColorSlot::AlertImportant, c(md.important)),
                warning: color(ColorSlot::AlertWarning, c(md.warning)),
                caution: color(ColorSlot::AlertCaution, c(md.caution)),
            },
            script_scale: f32::from(s.script_percent) / 100.0,
            superscript_shift: defaults.superscript_shift,
            subscript_shift: defaults.subscript_shift,
            math_color: Some(color(ColorSlot::Math, c(md.text))),
            // Always drawn as enabled boxes (so they show the pointer, not the "not allowed" cursor); a click that is not allowed is undone below.
            task_read_only: false,
            task_accent: color(ColorSlot::TaskBox, c(md.task_box)),
            task_box_size: defaults.task_box_size,
            image_max_height: defaults.image_max_height,
            image_upscale: false,
            cull_offscreen: true,
        }
    }

    /// What the views need besides the style: the list they scroll in (footnotes and `#heading` links scroll it).
    pub(super) fn markdown_resources(&self) -> MarkdownResources {
        // The pictures messages name, as far as they are had. One still being fetched or looked at is left out, so the Markdown shows its description in its
        // place; one that is hidden by the settings, or could not be had, is marked as failed, which does the same.
        let mut images = HashMap::new();
        for (url, state) in &self.web_images {
            match state {
                WebImage::Asked => {}
                WebImage::Failed => {
                    images.insert(url.clone(), MarkdownImage::Failed);
                }
                WebImage::Had(id) => {
                    let Some(image) = self.images.get(id) else { continue };
                    let file = cryptiom_client_model::app::FileSnap { id: id.clone(), ..Default::default() };
                    match self.image_reason(&file) {
                        Ok(None) => {
                            let (w, h) = image.size();
                            images.insert(url.clone(), MarkdownImage::Ready { texture: image.texture(), size: Vec2::new(w as f32, h as f32) });
                        }
                        Err(()) => {}
                        Ok(Some(_)) => {
                            images.insert(url.clone(), MarkdownImage::Failed);
                        }
                    }
                }
            }
        }
        MarkdownResources { scroll_container: Some("msgs".to_owned()), images, ..MarkdownResources::default() }
    }

    /// A message's Markdown asked for the picture at `url`. It is fetched only when the settings say so, and only once.
    pub(super) fn web_image_wanted(&mut self, url: &str) {
        let public = url.starts_with("http://") || url.starts_with("https://");
        if !self.settings.web_images || !public || self.web_images.contains_key(url) {
            return;
        }
        self.web_images.insert(url.to_owned(), WebImage::Asked);
        self.cmd(Command::WebImage { url: url.to_owned() });
    }

    /// One message's text. A message that has been decoded and is being shown is formatted as Markdown, in the fonts, sizes and colors
    /// chosen; the message being edited is shown as typed. `ctx` is the server and channel it is in (a direct message has none).
    pub(super) fn message_body(&mut self, ui: &mut Ui<'_>, t: &Theme, index: usize, m: &MessageSnap, ctx: Option<(&str, &str)>) {
        let editing_this = !m.id.is_empty() && self.editing.as_deref() == Some(m.id.as_str());
        if !self.settings.markdown || editing_this {
            ui.text(&m.text, &TextStyle { font_id: FontSlot::Body.font_id(), font_size: self.settings.size, color: c(t.text), ..TextStyle::default() });
            return;
        }
        // Check boxes can be ticked in your own messages, which that edits; nobody else's, and not where an edit would widen who
        // can read the message.
        let tickable = m.mine && ctx.is_some() && !m.id.is_empty() && !m.webhook && !matches!(m.protection, Protection::Chosen | Protection::Unencrypted | Protection::Disclosed | Protection::Webhook);
        let key = if m.id.is_empty() { format!("row-{index}") } else { format!("msg-{}", m.id) };
        let pieces = if self.settings.spoilers { spoiler::segments(&m.text) } else { Vec::new() };
        if !pieces.iter().any(|p| matches!(p, spoiler::Segment::Spoiler { .. })) {
            self.markdown_piece(ui, t, m, ctx, &key, &m.text, tickable);
            return;
        }
        // A message with spoilers is drawn in pieces: the text around each as Markdown, and each spoiler as an element of its own, so
        // it can be a rounded, blurred shape. (Task boxes are not tickable in such a message: their place in the text is per piece.)
        for (n, piece) in pieces.iter().enumerate() {
            match piece {
                spoiler::Segment::Text(text) => self.markdown_piece(ui, t, m, ctx, &format!("{key}#t{n}"), text, false),
                spoiler::Segment::Spoiler { number, text } => self.spoiler_chip(ui, t, m, ctx, &key, *number, text),
            }
        }
    }

    /// One run of a message's text, formatted as Markdown. `key` names the view; `text` is the run.
    #[allow(clippy::too_many_arguments)] // a message, where it is, which run, and whether its task boxes may be ticked
    pub(super) fn markdown_piece(&mut self, ui: &mut Ui<'_>, t: &Theme, m: &MessageSnap, ctx: Option<(&str, &str)>, key: &str, text: &str, tickable: bool) {
        let style = self.markdown_style(t);
        let resources = self.markdown_resources();
        // The pictures this text names that are showing are the ones to keep moving.
        for url in image_addresses(text) {
            if let Some(WebImage::Had(id)) = self.web_images.get(url) {
                self.anim_seen.insert(id.clone());
            }
        }
        // Mentions of this server's members are drawn as highlighted text, each in its own color where the message can be drawn that way.
        if let Some(g) = ctx.and_then(|(guild, _)| self.snapshot.guild(guild)).cloned()
            && self.mention_message(ui, t, &g, key, text)
        {
            return;
        }
        let source = match ctx.and_then(|(guild, _)| self.snapshot.guild(guild)) {
            Some(g) => cryptiom_client_model::members::highlight_mentions(&cryptiom_client_model::members::linked_mentions(text, &super::mentions::label_of(g)), &super::mentions::roster(g), &super::mentions::roles(g)),
            None => text.to_owned(),
        };
        // A message that names one person (and has no other link) shows that mention in the person's own color; any other mix keeps the
        // ordinary link color, because the Markdown view has one color for all of a message's links.
        let style = match cryptiom_client_model::members::lone_mentioned_account(&source) {
            Some(account) => {
                let mention = super::profile::rgb_vec(self.person_color(&account));
                MarkdownStyle { link: mention, link_hover: Some(mention), link_pressed: Some(mention), link_visited: Some(mention), ..style }
            }
            None => style,
        };
        let events = self.md_views.show(ui, key, &source, &style, &resources);
        for event in events {
            match event {
                // A mention opens that person's profile, beside the click. `@everyone` and `@online` name no one person.
                MarkdownEvent::LinkClicked(url) if url.starts_with("#mention:") => {
                    let who = url.trim_start_matches("#mention:");
                    if who != "everyone" && who != "online" {
                        let at = ui.pointer_position();
                        self.open_person(who, at);
                    }
                }
                MarkdownEvent::LinkClicked(url) if !url.starts_with('#') => self.link_pending = Some(url),
                // A picture that is showing opens over the whole window, to zoom and move; one that is not (still coming, or hidden) is a link to it.
                MarkdownEvent::ImageClicked(url) => {
                    let showing = match self.web_images.get(&url) {
                        Some(WebImage::Had(id)) if self.images.contains_key(id) => Some(id.clone()),
                        _ => None,
                    };
                    match showing {
                        Some(id) => {
                            let name = url.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or("Picture").to_owned();
                            self.viewer = Some(super::viewer::ImageViewer::new("", &id, &name));
                        }
                        None => self.link_pending = Some(url),
                    }
                }
                MarkdownEvent::WikiLinkClicked(page) => {
                    // A wiki link names something to look for: the search opens on it.
                    self.act(Action::OpenSearch);
                    self.act(Action::SearchSetText(page.clone()));
                    if let Some(input) = self.input.as_mut() {
                        input.set_text(&page);
                    }
                }
                MarkdownEvent::LinkHovered(link) => self.hovered_link = link.filter(|url| spoiler::spoiler_number(url).is_none() && !url.starts_with("#mention:")),
                MarkdownEvent::LinkContext { url, .. } if spoiler::spoiler_number(&url).is_some() || url.starts_with("#mention:") => {}
                MarkdownEvent::LinkContext { url, x, y } => {
                    let entries = vec![menu::Entry::new("Open link", Some(Icon::Link), menu::Act::OpenLink(url.clone())), menu::Entry::new("Copy link address", Some(Icon::Copy), menu::Act::Copy(url))];
                    self.open_menu(Vec2::new(x as f32, y as f32), entries);
                }
                MarkdownEvent::CopyCode(text) | MarkdownEvent::CopySelection(text) => copy_text(ui, &text),
                MarkdownEvent::TaskToggled { item, checked, .. } => {
                    if let (true, Some((guild, channel))) = (tickable, ctx) {
                        let range = self.md_views.view_for(key, text, &style).task_source_range(item);
                        let rewritten = range.and_then(|r| Some(format!("{}{}{}", text.get(..r.start)?, if checked { "[x]" } else { "[ ]" }, text.get(r.end..)?)));
                        if let Some(text) = rewritten {
                            self.cmd(Command::EditMessage { guild: guild.to_owned(), channel: channel.to_owned(), message: m.id.clone(), text });
                        }
                    } else if let Some(view) = self.md_views.get_mut(key) {
                        // Not yours to tick: the box only shows the state, so it goes back to it.
                        let source = view.source().to_owned();
                        view.set_source(&source);
                    }
                }
                // Nothing is fetched for a message, and nothing here follows a footnote or a block click.
                MarkdownEvent::ImageRequested { url, .. } => self.web_image_wanted(&url),
                MarkdownEvent::AnchorClicked(_) | MarkdownEvent::BlockClicked { .. } | MarkdownEvent::LinkClicked(_) => {}
            }
        }
    }


    /// Where a link points, shown in the corner while the pointer is on it, as a browser does.
    pub(super) fn link_status(&self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(url) = &self.hovered_link else { return };
        let mut f = Floating::new(FloatTarget::Root);
        f.element_attach_point = AttachPoint::LeftBottom;
        f.parent_attach_point = AttachPoint::LeftBottom;
        f.offset = Vec2::new(0.0, 0.0);
        f.z_index = UiLayer::Tooltip.z(10);
        f.capture_pointer = false;
        let _bar = ui.element(&ElementDesc::new().id("linkstatus".into()).width(Sizing::Fit).height(Sizing::Fit).padding(Padding::symmetric(10, 4)).background(c(t.raised)).border(Border::all(c(t.divider), 1)).corner_radius(CornerRadius { top_left: 0.0, top_right: 6.0, bottom_left: 0.0, bottom_right: 0.0 }).floating(Some(f)));
        ui.text(url, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 12, true) });
    }

    /// One setting with a checkbox or a radio button (`kind`) in front of its label. The row is what is clicked, so
    /// the box only shows `on` and never changes by itself. True when the row or the box was clicked this frame.
    pub(super) fn option_row(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, words: (&str, Option<&str>), on: bool, kind: OptionKind) -> bool {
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
            let state = self.toggle_states.entry(format!("{id}.box")).or_default();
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
    pub(super) fn text_settings_section(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Messages are formatted with Markdown. Choose how each kind of text looks and which parts of Markdown are used. Changes apply at once and are kept on this computer.", &text(t, 13, true));
        self.settings_dirty = false;
        let step_row = |ui: &mut Ui<'_>, id: &str, label: &str, shown: &str| -> i32 {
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
        };
        let choice = |ui: &mut Ui<'_>, id: &str, label: &str, shown: &str| -> bool {
            let _row = ui.element(&ElementDesc::new().id(format!("text.choice.{id}.row")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _l = ui.element(&ElementDesc::new().id(format!("text.choice.{id}.label")).width(Sizing::Fixed(250.0)).height(Sizing::Fit));
                ui.text(label, &text(t, 14, false));
            }
            button(ui, t, &format!("text.choice.{id}"), shown, false)
        };
        self.group(ui, t, ("text.markdown.group", "Markdown in messages"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| {
            // The checkbox only shows the setting: it is not interactive, and the whole row is what is clicked.
            let on = this.settings.markdown;
            if this.option_row(ui, t, "text.markdown", ("Format messages with Markdown", None), on, OptionKind::Checkbox) {
                this.settings.markdown = !on;
                this.settings_dirty = true;
            }

            this.group(ui, t, ("text.preview.group", "Preview"), 2, true, |this: &mut Self, ui: &mut Ui<'_>| {
            {
                let _box = ui.element(&ElementDesc::new().id("text.preview".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(14)).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)));
                if this.settings.markdown {
                    let style = this.markdown_style(t);
                    let resources = MarkdownResources::default();
                    // Spoilers in the sample open and close like they do in messages: the text is rewritten with the open ones shown.
                    let opened: HashSet<usize> = this.spoilers_open.iter().filter(|(k, _)| k == "text.preview").map(|(_, n)| *n).collect();
                    let source = if this.settings.spoilers { spoiler::rewrite(SAMPLE, &opened).text } else { SAMPLE.to_owned() };
                    if this.md_sample.source() != source {
                        this.md_sample.set_source(&source);
                    }
                    for event in this.md_sample.show_with(ui, "text.preview.md", &style, &resources) {
                        match event {
                            MarkdownEvent::LinkClicked(url) => {
                                if let Some(n) = spoiler::spoiler_number(&url)
                                    && !this.spoilers_open.remove(&("text.preview".to_owned(), n))
                                {
                                    this.spoilers_open.insert(("text.preview".to_owned(), n));
                                }
                            }
                            // The boxes in the sample only show a state: a click on one is undone.
                            MarkdownEvent::TaskToggled { .. } => this.md_sample.set_source(&source),
                            MarkdownEvent::CopyCode(text) | MarkdownEvent::CopySelection(text) => copy_text(ui, &text),
                            _ => {}
                        }
                    }
                } else {
                    ui.text(SAMPLE, &TextStyle { font_id: FontSlot::Body.font_id(), font_size: this.settings.size, color: c(t.text), ..TextStyle::default() });
                }
            }

            });
        });
        self.group(ui, t, ("text.fonts.group", "Fonts"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| {
            for slot in FontSlot::ALL {
                let family = this.settings.font(slot).family.clone();
                let _row = ui.element(&ElementDesc::new().id(format!("text.font.{slot:?}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                {
                    let _label = ui.element(&ElementDesc::new().id(format!("text.font.{slot:?}.label")).width(Sizing::Fixed(210.0)).height(Sizing::Fit).direction(Direction::TopToBottom));
                    {
                        let _line = ui.element(&ElementDesc::new().id(format!("text.font.{slot:?}.line")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                        ui.text(slot.label(), &text(t, 14, false));
                        this.info_icon(ui, t, &format!("text.font.{slot:?}"), slot.hint());
                    }
                }
                let shown = if !family.is_empty() { family.clone() } else if slot.inherits() { "Same as the text around it".to_owned() } else { "Built-in (Maple Mono)".to_owned() };
                if button(ui, t, &format!("text.font.{slot:?}.pick"), &shown, false) && this.font_picker.is_none() {
                    this.font_picker = Some(FontPicker { target: FontTarget::Slot(slot) });
                }
                if !family.is_empty() && button(ui, t, &format!("text.font.{slot:?}.reset"), "Reset", false) {
                    this.settings.font_mut(slot).family.clear();
                    this.settings_dirty = true;
                    this.fonts_dirty = true;
                }
                // How heavy the letters are, from the thin 100 to the black 900; a font that lacks the weight may look different.
                let weight = this.settings.font(slot).weight;
                let shown = if weight == 0 { "Weight: font's own".to_owned() } else { format!("Weight: {weight}") };
                let less = button(ui, t, &format!("text.font.{slot:?}.lighter"), "-", false);
                ui.text(&shown, &text(t, 13, true));
                let more = button(ui, t, &format!("text.font.{slot:?}.heavier"), "+", false);
                if less || more {
                    let from = if weight == 0 { 400 } else { weight };
                    let next = if less { from.saturating_sub(100).max(100) } else { (from + 100).min(900) };
                    this.settings.font_mut(slot).weight = next;
                    this.settings_dirty = true;
                    this.fonts_dirty = true;
                }
                if weight != 0 && button(ui, t, &format!("text.font.{slot:?}.weightreset"), "Own weight", false) {
                    this.settings.font_mut(slot).weight = 0;
                    this.settings_dirty = true;
                    this.fonts_dirty = true;
                }
            }

        });
        self.group(ui, t, ("text.fallback.group", "Fallback fonts and OpenType"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.fallback_font_settings(ui, t));
        self.group(ui, t, ("text.sizes.group", "Sizes and spacing"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| {
            for st in steppers() {
                let d = step_row(ui, &format!("text.step.{}", st.id), st.label, &(st.show)(&this.settings));
                if d != 0 {
                    (st.step)(&mut this.settings, d);
                    this.settings_dirty = true;
                }
            }
            this.group(ui, t, ("text.headings.group", "Heading sizes"), 2, false, |this: &mut Self, ui: &mut Ui<'_>| {
            for level in 0..6 {
                let Some(scale) = this.settings.heading_scale.get_mut(level) else { continue };
                let value = *scale;
                let d = step_row(ui, &format!("text.h{}", level + 1), &format!("Heading {} size", level + 1), &format!("x{value:.2}"));
                if d != 0 {
                    *scale = (value + 0.05 * d as f32).clamp(HEADING_SCALE_RANGE.0, HEADING_SCALE_RANGE.1);
                    this.settings_dirty = true;
                }
            }
            });
            // `SIZE_RANGE` is the range of the message text size, shown here so the limits are in one place.
            ui.text(&format!("Message text can be {} to {} pixels.", SIZE_RANGE.0, SIZE_RANGE.1), &text(t, 11, true));

        });
        self.group(ui, t, ("text.what.group", "What Markdown does"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| {
            this.group(ui, t, ("text.toggles.group", "Switches"), 2, true, |this: &mut Self, ui: &mut Ui<'_>| {
            for tg in toggles() {
                let on = (tg.get)(&this.settings);
                // A radio button per option: selected when that part of Markdown is used.
                if this.option_row(ui, t, &format!("text.toggle.{}", tg.id), (tg.label, Some(tg.hint)), on, OptionKind::Radio) {
                    (tg.flip)(&mut this.settings);
                    this.settings_dirty = true;
                    // The parser switches re-parse every message by themselves; fonts are unaffected.
                }
            }
            });
            this.group(ui, t, ("text.looks.group", "Links, math and lists"), 2, false, |this: &mut Self, ui: &mut Ui<'_>| {
            if choice(ui, "underline", "Underline links", this.settings.link_underline.label()) {
                this.settings.link_underline = this.settings.link_underline.next();
                this.settings_dirty = true;
            }
            if choice(ui, "underline_style", "Underline style", this.settings.link_underline_style.label()) {
                this.settings.link_underline_style = this.settings.link_underline_style.next();
                this.settings_dirty = true;
            }
            if choice(ui, "math", "Math", this.settings.math.label()) {
                this.settings.math = this.settings.math.next();
                this.settings_dirty = true;
            }
            if choice(ui, "numbers", "Numbered lists", this.settings.number_style.label()) {
                this.settings.number_style = this.settings.number_style.next();
                this.settings_dirty = true;
            }
            if choice(ui, "bullets", "Bullets", &this.settings.bullets.chars().map(|c| format!("{c} ")).collect::<String>()) {
                let at = BULLET_SETS.iter().position(|b| *b == this.settings.bullets).map_or(0, |i| i + 1);
                this.settings.bullets = BULLET_SETS.get(at % BULLET_SETS.len()).copied().unwrap_or(BULLET_SETS[0]).to_owned();
                this.settings_dirty = true;
            }

            });
            this.group(ui, t, ("text.parts.group", "Parts of Markdown"), 2, false, |this: &mut Self, ui: &mut Ui<'_>| {
                ui.text("A part that is off is shown as written (a # stays a #).", &text(t, 12, true));
            for (name, label, syntax) in FEATURES {
                let on = this.settings.feature_on(name);
                if this.option_row(ui, t, &format!("text.feature.{name}"), (&format!("{label}   {syntax}"), None), on, OptionKind::Radio) {
                    this.settings.set_feature(name, !on);
                    this.settings_dirty = true;
                }
            }
            });
        });
        self.group(ui, t, ("text.colors.group", "Colors"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| {
            let style = this.markdown_style(t);
            for (group, title) in COLOR_GROUPS {
                this.group(ui, t, (&format!("text.colors.{group}"), title), 2, false, |this: &mut Self, ui: &mut Ui<'_>| {
                    for slot in ColorSlot::ALL.into_iter().filter(|s| color_group(*s) == group) {
                    let current = this.settings.color(slot);
                    let swatch = match slot {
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
                    };
                    let _row = ui.element(&ElementDesc::new().id(format!("text.color.{slot:?}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                    {
                        let _l = ui.element(&ElementDesc::new().id(format!("text.color.{slot:?}.label")).width(Sizing::Fixed(250.0)).height(Sizing::Fit));
                        ui.text(slot.label(), &text(t, 14, false));
                    }
                    {
                        let _s = ui.element(&ElementDesc::new().id(format!("text.color.{slot:?}.swatch")).width(Sizing::Fixed(34.0)).height(Sizing::Fixed(34.0)).background(swatch).corner_radius(CornerRadius::all(8.0)).border(Border::all(c(t.divider), 1)));
                    }
                    if button(ui, t, &format!("text.color.{slot:?}.change"), "Change", false) && this.color_dialog.is_none() {
                        this.color_dialog = Some(super::ColorDialog { state: sturdy::widgets::ColorPickerState::new(), color: Vec4::new(swatch.x, swatch.y, swatch.z, swatch.w), target: ColorTarget::Text(slot) });
                    }
                    if current.is_some() && button(ui, t, &format!("text.color.{slot:?}.reset"), "Theme default", false) {
                        this.settings.set_color(slot, None);
                        this.settings_dirty = true;
                    }
        
                    }
                });
            }
        });
        if button(ui, t, "text.reset", "Reset all text settings", false) {
            self.settings = TextSettings::default();
            self.settings_dirty = true;
            self.fonts_dirty = true;
        }
        if self.settings_dirty {
            self.save_settings();
        }
    }

    /// Writes the theme and text settings to this computer's settings file.
    pub(super) fn save_settings(&self) {
        let saved = self.current_saved();
        text_settings::save(&saved);
        // They are the open account's: kept in its own file as well as in this computer's last-used file.
        text_settings::save_for(&self.current_account, &saved);
    }

    /// Every setting as it is now, in the form it is kept.
    pub(super) fn current_saved(&self) -> text_settings::Saved {
        text_settings::Saved { theme: self.theme.name.clone(), text: self.settings.clone(), typing_hidden: self.typing_hidden.clone(), censor: self.censor_level.key().to_owned(), hide_gore: self.censor_gore, reply_ping_off: self.reply_ping_off.clone(), zone: text_settings::zone_key(self.zone), autolock_minutes: self.autolock_minutes, blur: self.blur_quality.key().to_owned(), displayed_time: self.displayed_time.clone(), audio: self.audio.clone(), graphics: self.graphics.clone() }
    }

    /// The emoji and CJK fonts, and the OpenType features text is shaped with.
    fn fallback_font_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Every kind of text above draws its own font first. Emoji and the scripts it lacks fall back to these.", &text(t, 13, true));
        for (id, label, family, target, none) in [("emoji", "Emoji font", self.settings.emoji_family.clone(), FontTarget::Emoji, "Built-in (Noto Color Emoji)"), ("cjk", "CJK font", self.settings.cjk_family.clone(), FontTarget::Cjk, "The first one installed")] {
            let _row = ui.element(&ElementDesc::new().id(format!("text.fallback.{id}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _label = ui.element(&ElementDesc::new().id(format!("text.fallback.{id}.label")).width(Sizing::Fixed(210.0)).height(Sizing::Fit));
                ui.text(label, &text(t, 14, false));
            }
            if button(ui, t, &format!("text.fallback.{id}.pick"), if family.is_empty() { none } else { &family }, false) && self.font_picker.is_none() {
                self.font_picker = Some(FontPicker { target });
            }
            if !family.is_empty() && button(ui, t, &format!("text.fallback.{id}.reset"), "Reset", false) {
                match target {
                    FontTarget::Emoji => self.settings.emoji_family.clear(),
                    _ => self.settings.cjk_family.clear(),
                }
                self.fonts_dirty = true;
                self.save_settings();
            }
        }
        self.extra_font_settings(ui, t);
        let on = self.settings.open_type;
        if self.option_row(ui, t, "text.opentype", ("OpenType features", Some("Kerning, ligatures, alternates and number styles in the fonts that have them")), on, OptionKind::Checkbox) {
            self.settings.open_type = !on;
            self.fonts_dirty = true;
            self.save_settings();
        }
        if self.settings.open_type {
            ui.text("Features to turn on, by their four-letter tags, separated by commas or spaces; a minus turns one off (like -calt). Empty uses kern, liga, calt, onum and pnum.", &text(t, 12, true));
            if !self.fields.contains_key("text.opentype.tags") {
                self.fields.entry("text.opentype.tags".to_owned()).or_default().set_text(&self.settings.open_type_features);
            }
            self.field(ui, t, "text.opentype.tags", "kern, liga, calt, onum, pnum", false);
            let typed: String = self.value("text.opentype.tags").chars().take(400).collect();
            if typed != self.settings.open_type_features {
                self.settings.open_type_features = typed;
                self.fonts_dirty = true;
                self.save_settings();
            }
        }
    }

    /// The extra fallback fonts: a list, tried in order after the CJK font, with a way to add, change, reorder and remove them.
    fn extra_font_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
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
            if button(ui, t, &format!("text.extra.{i}.pick"), &family, false) && self.font_picker.is_none() {
                self.font_picker = Some(FontPicker { target: FontTarget::Extra(i) });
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
        if button(ui, t, "text.extra.add", "Add a font", false) && self.font_picker.is_none() {
            self.font_picker = Some(FontPicker { target: FontTarget::Extra(count) });
        }
        if changed {
            self.fonts_dirty = true;
            self.save_settings();
        }
    }

    /// The body of the font picker: every installed family, searchable, and the built-in face.
    pub(super) fn font_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(picker) = &self.font_picker else { return };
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
            self.fonts_dirty = true;
            self.save_settings();
            self.clear("font.search");
            self.font_picker = None;
        } else if cancel {
            self.clear("font.search");
            self.font_picker = None;
        }
    }

    /// The question before a link in a message is opened.
    pub(super) fn link_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(url) = self.link_pending.clone() else { return };
        ui.text("Open this link?", &text(t, 20, false));
        ui.text("It opens in your browser, outside Cryptiom. Check that the address is where you expect before you go:", &text(t, 13, true));
        {
            let _box = ui.element(&ElementDesc::new().id("link.url".into()).width(Sizing::Grow).height(Sizing::Fit).padding(Padding::all(10)).background(c(t.surface)).corner_radius(CornerRadius::all(6.0)));
            ui.text(&url, &text(t, 13, false));
        }
        let mut done = None;
        {
            let _buttons = ui.element(&ElementDesc::new().id("link.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "link.open", "Open link", true) {
                done = Some(true);
            }
            if button(ui, t, "link.copy", "Copy address", false) {
                copy_text(ui, &url);
            }
            if button(ui, t, "link.cancel", "Cancel", false) {
                done = Some(false);
            }
        }
        match done {
            Some(true) => {
                // Starting the browser is a program being run: off the window thread.
                let link = url.clone();
                self.notice_jobs.push(exec::job(move || open_in_browser(&link).err()));
                self.link_pending = None;
            }
            Some(false) => self.link_pending = None,
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_color_setting_is_in_a_listed_group() {
        for slot in ColorSlot::ALL {
            assert!(COLOR_GROUPS.iter().any(|(id, _)| *id == color_group(slot)), "{slot:?}");
        }
        for (id, _) in COLOR_GROUPS {
            assert!(ColorSlot::ALL.into_iter().any(|s| color_group(s) == id), "group {id} would be empty");
        }
    }

    #[test]
    fn the_preview_holds_one_spoiler_that_hides_and_shows() {
        let hidden = spoiler::rewrite(SAMPLE, &HashSet::new());
        assert_eq!(hidden.count, 1);
        assert!(!hidden.text.contains("the answer is hidden") && hidden.text.contains(spoiler::SCHEME));
        let shown = spoiler::rewrite(SAMPLE, &HashSet::from([0]));
        assert!(shown.text.contains("the answer is hidden until you click it"));
    }

    #[test]
    fn colors_pack_and_unpack() {
        assert_eq!(pack(unpack(0x33AAFF80)), 0x33AAFF80);
        assert_eq!(pack(Vec4::new(1.0, 0.0, 0.0, 1.0)), 0xFF0000FF);
    }

    #[test]
    fn only_ordinary_links_open() {
        assert!(open_in_browser("javascript:alert(1)").is_err());
        assert!(open_in_browser("file:///etc/passwd").is_err());
        assert!(open_in_browser("steam://run/1").is_err());
    }

    #[test]
    fn the_preview_uses_every_part_of_markdown_the_settings_can_switch() {
        for (_, label, syntax) in FEATURES {
            assert!(!label.is_empty() && !syntax.is_empty());
        }
        // Every part named in the settings is one the style knows (a name left out of the style's mapping would silently do nothing).
        let mut off = TextSettings::default();
        for (name, ..) in FEATURES {
            off.set_feature(name, false);
        }
        assert_eq!(off.features_off.len(), FEATURES.len());
        let none_on = MarkdownFeatures { headings: false, heading_attributes: false, emphasis: false, strong: false, strikethrough: false, inline_code: false, links: false, wikilinks: false, images: false, footnotes: false, math: false, superscript: false, subscript: false, tables: false, task_lists: false, lists: false, block_quotes: false, alerts: false, code_blocks: false, rules: false, definition_lists: false };
        assert_ne!(MarkdownFeatures::all(), none_on);
        assert_eq!(BULLET_SETS.len(), 5);
        assert!(BULLET_SETS.iter().all(|b| !b.is_empty()));
    }
}

#[cfg(test)]
mod image_tests {
    use super::image_addresses;

    #[test]
    fn the_pictures_a_text_names_are_found() {
        assert_eq!(image_addresses("look ![a cat](https://x.org/cat.gif) and ![](http://y/z.png \"title\") end"), vec!["https://x.org/cat.gif", "http://y/z.png"]);
        assert!(image_addresses("no [link](https://x.org) here, nor ![broken").is_empty());
        assert_eq!(image_addresses("![w](<https://x.org/a b.png>)"), vec!["https://x.org/a"]);
    }
}
