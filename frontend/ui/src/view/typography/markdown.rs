//! Message text drawn as Markdown.

use super::*;


/// What the preview shows: one of everything Markdown can say.
pub(in crate::view) const SAMPLE: &str = "# Heading 1 {#top}\n## Heading 2\n### Heading 3\n#### Heading 4\n##### Heading 5\n###### Heading 6\n\n\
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
pub(in crate::view) fn image_addresses(text: &str) -> Vec<&str> {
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

impl ClientView {
    /// The Markdown look: the theme's colors, then the person's choices.
    pub(in crate::view) fn markdown_style(&self, t: &Theme) -> MarkdownStyle {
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
    pub(in crate::view) fn markdown_resources(&self) -> MarkdownResources {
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
    pub(in crate::view) fn web_image_wanted(&mut self, url: &str) {
        let public = url.starts_with("http://") || url.starts_with("https://");
        if !self.settings.web_images || !public || self.web_images.contains_key(url) {
            return;
        }
        self.web_images.insert(url.to_owned(), WebImage::Asked);
        self.cmd(Command::WebImage { url: url.to_owned() });
    }

    /// One message's text. A message that has been decoded and is being shown is formatted as Markdown, in the fonts, sizes and colors
    /// chosen; the message being edited is shown as typed. `ctx` is the server and channel it is in (a direct message has none).
    pub(in crate::view) fn message_body(&mut self, ui: &mut Ui<'_>, t: &Theme, index: usize, m: &MessageSnap, ctx: Option<(&str, &str)>) {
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
    pub(in crate::view) fn markdown_piece(&mut self, ui: &mut Ui<'_>, t: &Theme, m: &MessageSnap, ctx: Option<(&str, &str)>, key: &str, text: &str, tickable: bool) {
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
    pub(in crate::view) fn link_status(&self, ui: &mut Ui<'_>, t: &Theme) {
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
}
