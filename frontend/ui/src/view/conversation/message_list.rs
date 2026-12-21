//! The scrolling list of messages (channels and conversations share it), one row at a time: the picture and name of the sender, the message, its files, poll, thread,
//! reactions, and the bar of buttons that floats over it when the pointer is on it.

use client_model::app::FileSnap;

use super::*;

impl ClientView {
    /// The scrolling list of messages (channels and conversations share it). `ctx` is `(guild, channel)` for a
    /// channel, which enables replying, editing, deleting and reacting.
    pub(in crate::view) fn message_list(&mut self, ui: &mut Ui<'_>, t: &Theme, messages: &[MessageSnap], ctx: Option<(&str, &str)>) {
        let _list = ui.element(&ElementDesc::new().id("msgs".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::symmetric(16, 12)).child_gap(10).clip(Clip::vertical()));
        if messages.is_empty() {
            ui.text("This is the start of the conversation. Say something.", &text(t, 14, true));
        }
        let list_key = ctx.map_or_else(|| self.selected_dm.clone().unwrap_or_default(), |(_, channel)| channel.to_owned());
        self.follow_jump(ui, messages, &list_key);
        for (i, m) in messages.iter().enumerate() {
            self.draw_message(ui, t, i, m, messages, ctx, &list_key);
        }
    }

    /// A click on "replying to ..." scrolls to the message it answers and lights it up for a moment. It waits until this list is the
    /// one the jump is about, and until the message's row has been laid out.
    fn follow_jump(&mut self, ui: &mut Ui<'_>, messages: &[MessageSnap], list_key: &str) {
        if let Some((_, target)) = self.history.jump_to.clone().filter(|(key, _)| key == list_key) {
            match messages.iter().position(|m| m.id == target) {
                Some(j) => {
                    if let (Some((row, _)), Some((top, _)), Some(metrics)) = (ui.element_bounds(&format!("msg.{j}")), ui.element_bounds("msgs"), ui.scroll_metrics("msgs")) {
                        // The list is scrolled by a negative offset; the row's distance from the list's top edge already includes the scroll.
                        let wanted = (-metrics.offset.y + (row.y - top.y) - 48.0).max(0.0);
                        ui.set_scroll_offset("msgs", Vec2::new(0.0, -wanted));
                        self.history.flash = Some((target, std::time::Instant::now()));
                        self.history.jump_to = None;
                    } else {
                        ui.engine().request_redraw();
                    }
                }
                None => {
                    self.notify(notify::Severity::Info, "That message is no longer here.");
                    self.history.jump_to = None;
                }
            }
        }
    }

    /// One message: its row (tinted and barred if it names you), the sender's picture, the head and the text, and, in a channel, everything that hangs from it.
    #[allow(clippy::too_many_arguments)] // the message, the list it is in, and where
    fn draw_message(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, m: &MessageSnap, messages: &[MessageSnap], ctx: Option<(&str, &str)>, list_key: &str) {
        let row_id = format!("msg.{i}");
        // The bar of action buttons floats over the row: the pointer over the bar, in the gaps and the padding between the buttons, still counts as over the message.
        let hot = ui.hovered(&row_id) || ui.hovered(&format!("msg.{i}.actions")) || (0..6).any(|k| ui.hovered(&format!("act.{i}.{k}")));
        // A message that pings you (your name, a role you hold, `@everyone` or `@online`, whoever else it names) has a 2 point bar in the theme's warning color down its left edge
        // and the warning color at a quarter strength over the whole row. The row is the background of everything in it, so it lies under the sender's picture and name.
        let named = self.names_me(m);
        let tint = if named { [t.warning[0], t.warning[1], t.warning[2], PING_TINT] } else { flash_color(t, &self.history.flash, &m.id, hot) };
        let bar = if named { Border { color: c([t.warning[0], t.warning[1], t.warning[2], 1.0]), left: 2, ..Border::default() } } else { Border::default() };
        let _row = ui.element(&ElementDesc::new().id(row_id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).padding(Padding::symmetric(6, 4)).corner_radius(CornerRadius::all(4.0)).border(bar).background(c(tint)));
        let who = if m.mine { "You".to_owned() } else if m.name.is_empty() { short(&m.sender) } else { m.name.to_string() };
        {
            let picture = client_model::app::CardSnap { avatar: m.avatar.as_deref().map(str::to_owned), ..Default::default() };
            let _hit = ui.element(&ElementDesc::new().id(format!("msg.{i}.avatarhit")).width(Sizing::Fixed(38.0)).height(Sizing::Fixed(38.0)).cursor(if m.webhook { sturdy::ui::Cursor::Default } else { HAND }));
            self.avatar(ui, &format!("msg.{i}.avatar"), &m.sender, if m.mine { &self.snapshot.handle } else { &who }, Some(&picture), 38.0);
        }
        if !m.webhook && !m.sender.starts_with("webhook:") {
            for id in [format!("msg.{i}.avatarhit"), format!("msg.{i}.who")] {
                if ui.clicked(&id) {
                    let at = ui.pointer_position();
                    self.open_person(&m.sender, at);
                }
                if let Some(at) = self.right_click(ui, &id) {
                    let entries = self.person_entries(&m.sender);
                    self.open_menu(at, entries);
                }
            }
        }
        let _col = ui.element(&ElementDesc::new().id(format!("msg.{i}.col")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2));
        if m.reply.is_some() && self.reply_line(ui, t, i, m) && !m.reply_to().is_empty() {
            self.history.jump_to = Some((list_key.to_owned(), m.reply_to().to_owned()));
        }
        {
            let _head = ui.element(&ElementDesc::new().id(format!("msg.{i}.head")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            {
                let _name = ui.element(&ElementDesc::new().id(format!("msg.{i}.who")).width(Sizing::Fit).height(Sizing::Fit).cursor(if m.webhook { sturdy::ui::Cursor::Default } else { HAND }));
                if m.webhook {
                    ui.text(&who, &TextStyle { color: c(t.text), font_size: 15, ..TextStyle::default() });
                } else {
                    let gid = ctx.map_or("", |(g, _)| g);
                    let look = self.name_look(&m.sender, gid, self.person_color(&m.sender));
                    self.name_plate(ui, t, &format!("msg.{i}.plate"), gid, &who, 15, &look);
                }
            }
            if m.webhook {
                ui.text("WEBHOOK - unverified, nobody signed this", &TextStyle { color: c(t.danger), font_size: 11, ..TextStyle::default() });
            }
            ui.text(&clock(m.at_micros), &text(t, 12, true));
            if m.edited && !m.deleted {
                ui.text("(edited)", &text(t, 12, true));
            }
            self.message_lock(ui, t, i, m);
        }
        if m.deleted {
            ui.text("(message deleted)", &text(t, 13, true));
        } else if m.readable {
            self.message_body(ui, t, i, m, ctx);
        } else {
            ui.text("<You do not have the encryption key to see this message>", &text(t, 13, true));
        }
        let Some((gid, cid)) = ctx else { return };
        if m.deleted || m.id.is_empty() {
            return;
        }
        self.message_context_menu(ui, i, m, &who, gid, cid);
        self.message_files(ui, t, i, m, gid);
        if m.poll.is_some() {
            self.poll_view(ui, t, i, m, gid, cid);
        }
        self.emoji_row(ui, i, m, gid);
        self.preview_card(ui, t, i, m);
        self.thread_chip(ui, t, i, m, gid, cid);
        self.thread_prompt(ui, t, i, messages, gid, cid);
        self.message_reactions(ui, t, i, m, gid, cid);
        if hot {
            self.message_action_bar(ui, t, i, m, &who, gid, cid);
        }
    }

    /// What a right click on a message (not on its sender) offers.
    fn message_context_menu(&mut self, ui: &mut Ui<'_>, i: usize, m: &MessageSnap, who: &str, gid: &str, cid: &str) {
        let row_id = format!("msg.{i}");
        let over_person = ui.hovered(&format!("msg.{i}.avatarhit")) || ui.hovered(&format!("msg.{i}.who"));
        if let Some(at) = self.right_click(ui, &row_id).filter(|_| !over_person) {
            let mut entries = vec![
                menu::Entry::new("Reply", Some(Icon::ArrowBackUp), menu::Act::Reply { id: m.id.clone(), who: who.to_owned() }),
                menu::Entry::new(if m.thread_replies > 0 { "Open thread" } else { "Start thread" }, Some(Icon::Hash), menu::Act::OpenThread { guild: gid.to_owned(), channel: cid.to_owned(), id: m.id.clone() }),
                menu::Entry::new("Add reaction", Some(Icon::MoodSmile), menu::Act::ReactTo { guild: gid.to_owned(), channel: cid.to_owned(), id: m.id.clone() }),
                menu::Entry::new("Copy text", Some(Icon::Copy), menu::Act::Copy(m.text.clone())).after_line(),
                menu::Entry::new("Copy message ID", Some(Icon::Copy), menu::Act::Copy(m.id.clone())),
            ];
            // An edit is sent to everyone in the channel, so a message meant for chosen people (or sent unencrypted on purpose)
            // cannot be edited: delete it and send it again instead.
            let editable = m.mine && !matches!(m.protection, Protection::Chosen | Protection::Unencrypted);
            if editable {
                entries.push(menu::Entry::new("Edit message", Some(Icon::Edit), menu::Act::Edit { id: m.id.clone(), text: m.text.clone() }).after_line());
            }
            // Someone else's encrypted message can be reported: the moderators are shown that one message, verified.
            if !m.mine && m.readable && !m.id.is_empty() && !matches!(m.protection, Protection::Unencrypted | Protection::Disclosed | Protection::Webhook) {
                entries.push(menu::Entry::new("Report message", Some(Icon::AlertTriangle), menu::Act::Report { guild: gid.to_owned(), channel: cid.to_owned(), id: m.id.clone(), who: who.to_owned(), preview: m.text.chars().take(200).collect() }).after_line().danger());
            }
            if m.mine {
                entries.push(menu::Entry::new("Delete message", Some(Icon::TrashX), menu::Act::Delete { guild: gid.to_owned(), channel: cid.to_owned(), id: m.id.clone() }).danger());
            }
            self.open_menu(at, entries);
        }
    }

    /// The files of a message, each as the picture, the hidden picture, the spoiler or the card it is.
    fn message_files(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, m: &MessageSnap, gid: &str) {
        for (fi, f) in m.files.iter().enumerate() {
            if f.is_inline_image() {
                self.inline_image(ui, t, i, fi, f, gid);
            } else if f.spoiler && !self.censor.revealed.contains(&f.id) {
                self.spoiler_file(ui, t, i, fi, f);
            } else {
                self.file_card(ui, t, i, fi, m, f, gid);
            }
        }
    }

    /// A picture in a message: asked for before it is downloaded if it is big, hidden behind its reason if it may be unwanted, else drawn (a click opens it over the window).
    fn inline_image(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, fi: usize, f: &FileSnap, gid: &str) {
        let picture = self.media.images.get(&f.id).map(|img| {
            let (w, h) = img.size();
            let k = (360.0 / w.max(1) as f32).min(280.0 / h.max(1) as f32).min(1.0);
            (img.texture(), (w as f32 * k).round().max(1.0), (h as f32 * k).round().max(1.0))
        });
        // A big picture waits to be asked for: nothing is downloaded until the person says so.
        let wanted = !f.asks_before_preview() || self.history.asked_preview.contains(&f.id);
        if picture.is_none() && !wanted {
            let _card = ui.element(&ElementDesc::new().id(format!("bigimg.{i}.{fi}")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(10)).child_gap(12).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text(&format!("{}  ({})", f.name, human_size(f.size)), &text(t, 14, false));
            if button(ui, t, &format!("preview.{i}.{fi}"), "Download to preview", false) {
                self.history.asked_preview.insert(f.id.clone());
            }
            if button(ui, t, &format!("save.{i}.{fi}"), "Save", false) {
                self.cmd(Command::SaveFile { guild: gid.to_owned(), file_id: f.id.clone(), name: f.name.clone() });
            }
            return;
        }
        if picture.is_none() && wanted && self.history.requested.insert(f.id.clone()) {
            self.cmd(Command::FetchFile { guild: gid.to_owned(), file_id: f.id.clone() });
        }
        // Hidden pictures are blurred with the reason over them; the sender's mark never waits for anything else.
        let reason = self.image_reason(f);
        // A picture whose verdict is out of date (it was looked at before checking was switched on) is fetched once more so it gets a new one. One
        // with no verdict yet is simply still being checked: asking again would make the device check it twice.
        if reason.is_err() && picture.is_some() && self.censor.scans.contains_key(&f.id) && self.censor.scan_asked.insert(f.id.clone()) {
            self.cmd(Command::FetchFile { guild: gid.to_owned(), file_id: f.id.clone() });
        }
        if !matches!(reason, Ok(None)) {
            // While the device is still checking (`Err`), nothing of the picture is drawn at all, not even blurred.
            let checking = reason.is_err();
            let reason = reason.ok().flatten();
            if self.hidden_image(ui, t, &format!("img.{i}.{fi}"), if checking { None } else { picture }, reason.as_ref()) {
                self.censor.revealed.insert(f.id.clone());
            }
            return;
        }
        if let Some((texture, w, h)) = picture {
            let id = format!("img.{i}.{fi}");
            ui.image(&ElementDesc::new().id(id.clone()).width(Sizing::Fixed(w)).height(Sizing::Fixed(h)).corner_radius(CornerRadius::all(8.0)).cursor(HAND), texture);
            self.anim.seen.insert(f.id.clone());
            // A click opens it over the whole window, to zoom and move.
            if ui.clicked(&id) {
                self.media.viewer = Some(viewer::ImageViewer::new(gid, &f.id, &f.name));
            }
            return;
        }
        ui.text(&format!("Loading {}...", f.name), &text(t, 13, true));
        return;
    }

    /// A file that is not a picture, marked as a spoiler: its name is hidden too until it is shown.
    fn spoiler_file(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, fi: usize, f: &FileSnap) {
        // A file that is not a picture, marked as a spoiler: its name is hidden too until it is shown.
        let _card = ui.element(&ElementDesc::new().id(format!("file.{i}.{fi}")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(10)).child_gap(12).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        ui.text(&client_model::censor::Reason::Sender.message(), &text(t, 14, true));
        if button(ui, t, &format!("show.{i}.{fi}"), "Show Spoiler", false) {
            self.censor.revealed.insert(f.id.clone());
        }
        return;
    }

    /// A file: its name and size, and buttons to play it (a video, or a sound among the message's sounds) and save it.
    #[allow(clippy::too_many_arguments)] // the file, the message it is in and where
    fn file_card(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, fi: usize, m: &MessageSnap, f: &FileSnap, gid: &str) {
        let _card = ui.element(&ElementDesc::new().id(format!("file.{i}.{fi}")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(10)).child_gap(12).background(c(t.raised)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        ui.text(&format!("{}  ({})", f.name, human_size(f.size)), &text(t, 14, false));
        if f.is_video() && button(ui, t, &format!("play.{i}.{fi}"), "Play", true) {
            self.play_attachment(gid, &f.id, &f.name);
        }
        if f.is_audio() && button(ui, t, &format!("play.{i}.{fi}"), "Play", true) {
            // The sounds of this message are the list: previous and next go through them.
            let queue: Vec<musicplayer::Track> = m.files.iter().filter(|x| x.is_audio()).map(|x| musicplayer::Track { id: x.id.clone(), name: x.name.clone(), url: None }).collect();
            let index = queue.iter().position(|x| x.id == f.id).unwrap_or(0);
            self.play_audio(gid, queue, index);
        }
        if button(ui, t, &format!("save.{i}.{fi}"), "Save", false) {
            self.cmd(Command::SaveFile { guild: gid.to_owned(), file_id: f.id.clone(), name: f.name.clone() });
    }
    }

    /// The reactions under a message, and what clicking one does.
    fn message_reactions(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, m: &MessageSnap, gid: &str, cid: &str) {
        if !m.reactions.is_empty() {
            let _rr = ui.element(&ElementDesc::new().id(format!("msg.{i}.reactions")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6));
            for (k, r) in m.reactions.iter().enumerate() {
                let id = format!("react.{i}.{k}");
                let hot = ui.hovered(&id);
                {
                    let _chip = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fit).height(Sizing::Fixed(24.0)).padding(Padding::symmetric(8, 0)).corner_radius(CornerRadius::all(12.0)).background(c(if r.mine { t.accent } else if hot { t.hover } else { t.raised })).align(ChildAlignment::center()));
                    // A custom emoji reaction is its picture; if that cannot be shown, its name.
                    let custom = r.emoji.strip_prefix(':').and_then(|e| e.strip_suffix(':')).and_then(|n| self.snapshot.guild(gid).and_then(|g| g.expressions.iter().find(|e| !e.sound && e.name.eq_ignore_ascii_case(n)).cloned()));
                    let drawn = match &custom {
                        Some(e) => self.draw_emoji(ui, &format!("{id}.pic"), gid, e, 18.0),
                        None => false,
                    };
                    ui.text(&if drawn { format!(" {}", r.count) } else { format!("{} {}", r.emoji, r.count) }, &TextStyle { color: c(if r.mine { t.accent_text } else { t.text }), font_size: 13, ..TextStyle::default() });
                }
                if hot {
                    // Stock and custom alike say how they are written.
                    if let Some(code) = emoji::code_of(&r.emoji) {
                        layout::tooltip_at(ui, t, &id, &code, "", false);
                    }
                }
                if ui.clicked(&id) {
                    self.cmd(Command::React { guild: gid.to_owned(), channel: cid.to_owned(), message: m.id.clone(), emoji: r.emoji.clone(), add: !r.mine });
                }
            }
    }
    }

    /// The bar of buttons that floats over a message while the pointer is on it.
    #[allow(clippy::too_many_arguments)] // the message, who wrote it and where it is
    fn message_action_bar(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, m: &MessageSnap, who: &str, gid: &str, cid: &str) {
        let row_id = format!("msg.{i}");
        // The controls float at the message's top right, over its first line, so showing them moves nothing.
        // It is attached to the message list and clipped to it, so it never draws over the header or the message box; at the top of the list
        // it is moved down to stay whole. (Without the list's position yet, it hangs from the message as before.)
        let mut floating = match (ui.element_bounds(&format!("msg.{i}")), ui.element_bounds("msgs")) {
            (Some((row, size)), Some((list, _))) => {
                let mut f = Floating::new(FloatTarget::Element("msgs".into()));
                f.element_attach_point = AttachPoint::RightTop;
                f.parent_attach_point = AttachPoint::LeftTop;
                f.offset = Vec2::new(row.x + size.x - list.x - 30.0, (row.y - list.y - 14.0).max(2.0));
                f.clip_to_target = true;
                f
            }
            _ => {
                let mut f = Floating::new(FloatTarget::Parent);
                f.element_attach_point = AttachPoint::RightTop;
                f.parent_attach_point = AttachPoint::RightTop;
                f.offset = Vec2::new(-30.0, -14.0);
                f
            }
        };
        floating.z_index = 100;
        // The bar does not block the pointer from what is under it: the wheel over it still scrolls the list (its buttons still get their clicks).
        floating.capture_pointer = false;
        let _bar = ui.element(&ElementDesc::new().id(format!("msg.{i}.actions")).width(Sizing::Fit).height(Sizing::Fixed(30.0)).direction(Direction::LeftToRight).padding(Padding::all(2)).child_gap(2).background(c(t.raised)).corner_radius(CornerRadius::all(6.0)).border(Border::all(c(t.divider), 1)).align(ChildAlignment::center()).floating(Some(floating)));
        if tool_button(ui, t, &mut self.icons, &format!("act.{i}.1"), Icon::MoodSmile, false) {
            self.composer.react_target = Some(emoji::ReactTarget { guild: gid.to_owned(), channel: cid.to_owned(), message: m.id.clone(), anchor: row_id.clone() });
        }
        if tool_button(ui, t, &mut self.icons, &format!("act.{i}.0"), Icon::ArrowBackUp, false) {
            self.begin_reply(gid, m.id.clone(), who.to_owned());
        }
        if m.mine {
            if !matches!(m.protection, Protection::Chosen | Protection::Unencrypted) && tool_button(ui, t, &mut self.icons, &format!("act.{i}.2"), Icon::Edit, false) {
                self.composer.editing = Some(m.id.clone());
                self.composer.replying = None;
                let typed = self.decode_mentions_in(gid, &m.text);
                if let Some(f) = self.inputs.fields.get_mut("composer.text") {
                    f.set_text(&typed);
                }
            }
            if tool_button(ui, t, &mut self.icons, &format!("act.{i}.3"), Icon::TrashX, true) {
                self.cmd(Command::DeleteMessage { guild: gid.to_owned(), channel: cid.to_owned(), message: m.id.clone() });
            }
        }
    }
}
