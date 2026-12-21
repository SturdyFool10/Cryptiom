//! A channel or a direct conversation: its messages, the composer and typing.

use super::*;

mod message_list;

impl ClientView {
    pub(super) fn channel_view(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str, ch: &client_model::app::ChannelSnap) {
        {
            let _h = ui.element(&ElementDesc::new().id("chan.header".into()).width(Sizing::Grow).height(Sizing::Fixed(48.0)).padding(Padding::symmetric(16, 0)).background(c(t.surface)).border(Border { color: c(t.divider), bottom: 1, ..Border::default() }).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            self.icons.draw(ui, "chan.header.icon", Icon::Hash, t.text_muted, 20.0);
            ui.text(&format!(" {}", ch.name), &text(t, 18, false));
            // Where messages do not stay, say so.
            let expire = self.snapshot.guild(gid).and_then(|g| g.layout.iter().find(|l| l.id == ch.id)).map_or(0, |l| l.expire_secs);
            if expire != 0 {
                ui.text(&format!("   Messages are deleted {} after they are sent", client_model::humantime::format_duration(std::time::Duration::from_secs(u64::from(expire)))), &text(t, 12, true));
            }
            if !ch.voice {
                // The threads of the channel, as an icon at the right of the channel's bar like Discord's toolbar. It floats at the bar's right edge
                // (a spacer in the line left it under the title instead).
                let mut at = Floating::new(FloatTarget::Parent);
                at.element_attach_point = AttachPoint::RightCenter;
                at.parent_attach_point = AttachPoint::RightCenter;
                at.offset = Vec2::new(-12.0, 0.0);
                at.z_index = 50;
                {
                    let _bar = ui.element(&ElementDesc::new().id("chan.toolbar".into()).width(Sizing::Fit).height(Sizing::Fit).floating(Some(at)));
                    if icon_button(ui, t, &mut self.icons, "chan.threads", Icon::Hash, "Threads", self.form.as_ref().is_some_and(|f| matches!(f, Form::Threads { .. }))) {
                        self.form = Some(Form::Threads { guild: gid.to_owned(), channel: ch.id.clone() });
                    }
                }
                if ui.hovered("chan.threads") {
                    layout::tooltip(ui, t, "chan.threads", "Threads", "The threads in this channel, and private ones you are in");
                }
            }
        }
        self.standing_banner(ui, t, gid);
        if let Some(w) = self.snapshot.guild(gid).and_then(|g| g.warning.clone()) {
            let _bar = ui.element(&ElementDesc::new().id("chan.warning".into()).width(Sizing::Grow).height(Sizing::Fit).padding(Padding::symmetric(16, 8)).background(c(t.danger)));
            ui.text(&w, &TextStyle { color: c(t.accent_text), font_size: 13, ..TextStyle::default() });
        }
        let jumping = self.history.jump_to.is_some();
        self.message_list(ui, t, &ch.messages, Some((gid, &ch.id)));
        self.history.seen.insert(ch.id.clone(), ch.messages.len());
        // Keep the newest message in view (not while jumping to a found message: the jump sets the scroll itself).
        self.keep_bottom(ui, &ch.id, ch.messages.len(), ch.messages.last().is_some_and(|m| m.mine), jumping);
        self.older_tend(ui, gid, ch, jumping);
        // Reply and edit bars sit on the message box, as one piece with it.
        let attached = self.composer.replying.is_some() || self.composer.editing.is_some();
        self.mention_strip(ui, t, gid);
        let _wrap = ui.element(&ElementDesc::new().id("composer.wrap".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding { left: 16, right: 16, top: 4, bottom: 0 }));
        self.pending_row(ui, t, gid, &ch.id);
        if attached {
            let replying = self.composer.replying.as_ref().map(|(_, who)| who.clone());
            let line = match &replying {
                Some(who) => format!("Replying to {who}  (Esc to cancel)"),
                None => "Editing your message  (Esc to cancel)".to_owned(),
            };
            let _bar = ui.element(&ElementDesc::new().id("composer.attached".into()).width(Sizing::Grow).height(Sizing::Fixed(30.0)).direction(Direction::LeftToRight).padding(Padding::symmetric(12, 0)).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).background(c(t.sidebar)).corner_radius(CornerRadius { top_left: 8.0, top_right: 8.0, bottom_left: 0.0, bottom_right: 0.0 }));
            {
                let _text = ui.element(&ElementDesc::new().id("composer.attached.text".into()).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                ui.text(&line, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 12, true) });
            }
            if replying.is_some() {
                // Whether this reply tells the person it answers, as in Discord: "@ ON" does, "@ OFF" does not. Where it starts is a
                // setting per server (right-click the server).
                let id = "composer.replyping";
                let hot = ui.hovered(id);
                {
                    let (bg, fg) = if self.composer.reply_ping { (t.accent, t.accent_text) } else if hot { (t.hover, t.text) } else { (t.raised, t.text_muted) };
                    let _chip = ui.element(&ElementDesc::new().id(id.into()).width(Sizing::Fit).height(Sizing::Fixed(22.0)).padding(Padding::symmetric(8, 0)).background(c(bg)).corner_radius(CornerRadius::all(11.0)).align(ChildAlignment::center()).cursor(HAND));
                    ui.text(if self.composer.reply_ping { "@ ON" } else { "@ OFF" }, &TextStyle { color: c(fg), font_size: 11, ..TextStyle::default() });
                }
                if hot {
                    layout::tooltip_at(ui, t, id, if self.composer.reply_ping { "This reply pings them" } else { "This reply does not ping them" }, "Click to change it for this reply. To change where replies start out, right-click the server.", true);
                }
                if ui.clicked(id) {
                    self.composer.reply_ping = !self.composer.reply_ping;
                }
            }
        }
        {
            let radius = if attached { CornerRadius { top_left: 0.0, top_right: 0.0, bottom_left: 8.0, bottom_right: 8.0 } } else { CornerRadius::all(8.0) };
            let _bar = ui.element(&ElementDesc::new().id("composer".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(4)).child_gap(4).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).background(c(t.raised)).corner_radius(radius));
            self.composer_plus(ui, t, gid, &ch.id);
            // Ctrl+V with a file or picture on the clipboard attaches it. What the box holds is put back afterwards, because a file manager
            // also puts the file's path on the clipboard as text and the box would paste that too.
            let before_paste = self.rich_paste(ui, gid, &ch.id);
            let submitted = self.composer_box(ui, t, "composer.text", &format!("Message #{}", ch.name), Some(gid));
            if let Some(text) = before_paste
                && self.value("composer.text") != text
            {
                self.set_field("composer.text", &text);
            }
            self.composer_tools(ui, t, gid, &ch.id, &ch.name);
            let clicked = button(ui, t, "composer.send", if self.composer.editing.is_some() { "Save" } else { "Send" }, true);
            if (submitted || clicked) && self.composer.plain_pending.is_none() {
                let text_value = self.encode_mentions_in(gid, client_model::emoji::replace_shortcodes(&self.value("composer.text")));
                if !self.composer.outgoing_files.is_empty() && self.composer.editing.is_none() && self.composer.pending_for.as_ref() == Some(&(gid.to_owned(), ch.id.clone())) {
                    // The files and what was typed go in one message; the text becomes its caption.
                    let (mut files, mut pasted) = (Vec::new(), Vec::new());
                    for f in self.composer.outgoing_files.drain(..) {
                        match f.bytes {
                            Some(bytes) => pasted.push((f.name, bytes, f.spoiler)),
                            None => files.push((f.path.to_string_lossy().into_owned(), f.name, f.spoiler)),
                        }
                    }
                    self.busy = Some("Encrypting and uploading...".into());
                    self.cmd(Command::SendFiles { guild: gid.to_owned(), channel: ch.id.clone(), files, pasted, caption: text_value.trim().to_owned() });
                    self.composer.replying = None;
                    self.clear("composer.text");
                } else if !text_value.trim().is_empty() {
                    if let Some(id) = self.composer.editing.take() {
                        self.cmd(Command::EditMessage { guild: gid.to_owned(), channel: ch.id.clone(), message: id, text: text_value });
                        self.clear("composer.text");
                    } else if matches!(self.mode_in(&ch.id), client_model::app::SendMode::Unencrypted) {
                        // Every unencrypted message is confirmed first; the text stays in the box until it is.
                        self.composer.plain_pending = Some(encryption::PendingPlain { guild: gid.to_owned(), channel: ch.id.clone(), text: text_value, reply_to: self.composer.replying.as_ref().map(|(id, _)| id.clone()), reply_ping: self.composer.reply_ping });
                    } else {
                        let reply_to = self.composer.replying.take().map(|(id, _)| id);
                        let mode = self.mode_in(&ch.id);
                        self.cmd(Command::Send { guild: gid.to_owned(), channel: ch.id.clone(), text: text_value, reply_to, reply_ping: self.composer.reply_ping, mode });
                        self.clear("composer.text");
                    }
                }
            }
        }
        self.typing_tick(ui, gid, &ch.id);
    }

    /// When the message box is focused and Ctrl+V (or Shift+Insert) is pressed with files or a picture on the clipboard, attaches them to the
    /// message like dropped files. Returns what the box held beforehand when something was attached, so a text copy of the paths is not pasted too.
    pub(super) fn rich_paste(&mut self, ui: &mut Ui<'_>, gid: &str, channel: &str) -> Option<String> {
        if self.composer.editing.is_some() || !self.inputs.fields.get("composer.text").is_some_and(|f| f.focused()) || self.modal_open() {
            return None;
        }
        let pressed = {
            let engine = ui.engine();
            let input = engine.input();
            let m = input.modifiers();
            (m.control && !m.alt && input.key_just_pressed(Key::V)) || (m.shift && !m.control && input.key_just_pressed(Key::Insert))
        };
        if !pressed {
            return None;
        }
        let mut engine = ui.engine();
        let found = crate::paste::from_clipboard(&mut engine.primary_window_control()?);
        if found.is_empty() {
            return None;
        }
        if self.composer.pending_for.as_ref() != Some(&(gid.to_owned(), channel.to_owned())) {
            self.composer.outgoing_files.clear();
            self.composer.pending_for = Some((gid.to_owned(), channel.to_owned()));
        }
        for item in found {
            if self.composer.outgoing_files.len() >= composer::MAX_PENDING {
                self.notify(notify::Severity::Warn, format!("A message can carry at most {}.", notify::natural::counted(composer::MAX_PENDING, "file")));
                break;
            }
            self.composer.outgoing_files.push(match item {
                crate::paste::Pasted::File(path) => composer::PendingFile::new(path),
                crate::paste::Pasted::Picture { name, bytes } => composer::PendingFile::in_memory(name, bytes),
            });
        }
        Some(self.value("composer.text"))
    }

    /// Shares that the person is typing (a keystroke or an input method composing), repeated every 25 seconds until they are done,
    /// and follows who else is typing here. Both are off for a server whose typing toggle is off.
    pub(super) fn typing_tick(&mut self, ui: &mut Ui<'_>, gid: &str, channel: &str) {
        self.composer.typing_box_shown = true;
        let shared = !self.composer.typing_hidden.iter().any(|g| g == gid) && !self.modal_open();
        let want = shared.then(|| (gid.to_owned(), channel.to_owned()));
        if self.composer.typing_watch != want {
            self.composer.typing_watch = want.clone();
            self.composer.typing_names.clear();
            self.cmd(Command::WatchTyping { channel: want });
        }
        let (focused, text) = (self.inputs.fields.get("composer.text").is_some_and(|f| f.focused()), self.value("composer.text"));
        let composing = focused && ui.text_input().composing;
        let signals = self.composer.typing.step(std::time::Instant::now(), self.composer.typing_watch.as_ref().map(|(g, c)| (g.as_str(), c.as_str())), &text, focused, composing);
        self.send_typing(signals);
    }

    pub(super) fn send_typing(&mut self, signals: Vec<client_model::typing::Signal>) {
        use client_model::typing::Signal;
        for signal in signals {
            let (guild, channel, typing) = match signal {
                Signal::Start { guild, channel } => (guild, channel, true),
                Signal::Stop { guild, channel } => (guild, channel, false),
            };
            self.cmd(Command::Typing { guild, channel, typing });
        }
    }

    /// Starts a reply to a message. Whether it pings the author starts as this server's default (replies ping unless turned off for the
    /// server), and can be changed for this one reply.
    pub(super) fn begin_reply(&mut self, guild: &str, id: String, who: String) {
        self.composer.reply_ping = !self.composer.reply_ping_off.iter().any(|g| g == guild);
        self.composer.replying = Some((id, who));
        self.composer.editing = None;
    }

    /// The message box is not on screen (another page, or no channel open): whatever was being typed has ended.
    pub(super) fn typing_release(&mut self) {
        let signals = self.composer.typing.release();
        self.send_typing(signals);
        if self.composer.typing_watch.take().is_some() {
            self.composer.typing_names.clear();
            self.cmd(Command::WatchTyping { channel: None });
        }
    }

    /// The typing toggle of a server, in the row of buttons at the right of the message box (left of the emoji button).
    pub(super) fn typing_toggle(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str) {
        let shown = !self.composer.typing_hidden.iter().any(|g| g == gid);
        let id = "composer.typing";
        let hot = ui.hovered(id);
        icon_button(ui, t, &mut self.icons, id, if shown { Icon::Keyboard } else { Icon::KeyboardOff }, "Typing", false);
        if hot {
            let (head, body) = if shown { ("Typing is shown in this server", "People typing here appear under the message box, and yours is shared. Click to turn it off for this server.") } else { ("Typing is hidden in this server", "You will not see who is typing here, and yours is not shared. Click to turn it on for this server.") };
            layout::tooltip_at(ui, t, id, head, body, true);
        }
        if ui.clicked(id) {
            if shown {
                self.composer.typing_hidden.push(gid.to_owned());
            } else {
                self.composer.typing_hidden.retain(|g| g != gid);
            }
            self.save_settings();
        }
    }

    pub(super) fn dm_view(&mut self, ui: &mut Ui<'_>, t: &Theme, dm: &client_model::app::DmSnap) {
        let name = if dm.name.is_empty() { short(&dm.peer) } else { dm.name.clone() };
        {
            let _h = ui.element(&ElementDesc::new().id("dm.header".into()).width(Sizing::Grow).height(Sizing::Fixed(48.0)).padding(Padding::symmetric(16, 0)).border(Border { color: c(t.divider), bottom: 1, ..Border::default() }).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text(&format!("@{name}"), &text(t, 18, false));
            let (label, strong) = match dm.safety {
                client_model::app::SafetyState::Verified => ("Verified", false),
                client_model::app::SafetyState::Changed => ("NUMBER CHANGED - check", true),
                client_model::app::SafetyState::Unverified => ("Safety number", false),
            };
            if button(ui, t, "dm.safety", label, strong) {
                self.cmd(Command::Safety { peer: dm.peer.clone(), verified: None });
            }
        }
        if !dm.accepted {
            let _b = ui.element(&ElementDesc::new().id("dm.request".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(12)).child_gap(8).background(c(t.raised)));
            ui.text(&format!("{name} wants to message you. They can't see whether you read it until you accept."), &text(t, 14, false));
            let _row = ui.element(&ElementDesc::new().id("dm.request.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "dm.accept", "Accept", true) {
                self.cmd(Command::AcceptDm { peer: dm.peer.clone() });
            }
            if button(ui, t, "dm.decline", "Decline", false) {
                self.cmd(Command::DeclineDm { peer: dm.peer.clone() });
                self.selected_dm = None;
                self.shell.here = Destination::DirectMessages;
            }
        }
        let jumping = self.history.jump_to.is_some();
        self.message_list(ui, t, &dm.messages, None);
        self.history.seen.insert(dm.peer.clone(), dm.messages.len());
        self.keep_bottom(ui, &dm.peer, dm.messages.len(), dm.messages.last().is_some_and(|m| m.mine), jumping);
        let _bar = ui.element(&ElementDesc::new().id("dm.composer".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(12)).child_gap(8));
        let submitted = self.composer_box(ui, t, "dm.text", &format!("Message @{name}"), None);
        let clicked = button(ui, t, "dm.send", "Send", true);
        if submitted || clicked {
            let v = self.value("dm.text");
            if !v.trim().is_empty() {
                self.cmd(Command::SendDm { peer: dm.peer.clone(), text: client_model::emoji::replace_shortcodes(&v) });
                self.clear("dm.text");
            }
        }
    }

    /// The lock beside a message's time: how it was protected. Hovering it explains.
    pub(super) fn message_lock(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, m: &MessageSnap) {
            {
                // The lock sits in the line with the name and time, so it is part of the message and never under its text; hovering it explains the encryption.
                let lock_id = format!("msg.{i}.lock");
                {
                    let _lock = ui.element(&ElementDesc::new().id(lock_id.clone()).width(Sizing::Fixed(18.0)).height(Sizing::Fixed(18.0)).align(ChildAlignment::center()).cursor(sturdy::ui::Cursor::Default));
                    let tint = match m.protection {
                        Protection::Disclosed if m.disclosure.as_ref().is_some_and(|d| d.verified) => t.success,
                        Protection::Disclosed | Protection::Unencrypted | Protection::Webhook => t.danger,
                        Protection::NoKey => t.text_muted,
                        _ => t.accent,
                    };
                    let icon = if matches!(m.protection, Protection::Unencrypted | Protection::Webhook | Protection::NoKey) { Icon::LockCancel } else { Icon::LockKey };
                    self.icons.draw(ui, &format!("{lock_id}.icon"), icon, tint, 15.0);
                }
                if ui.hovered(&lock_id) {
                    match &m.disclosure {
                        Some(d) if d.verified => layout::tooltip_tinted(ui, t, &lock_id, "Shown to you by a report", &format!("Someone other than the sender has decrypted and re-encrypted this for you to see, the chain of trust is: verified. The original sender's signature was checked against their device certificate and key log, and the server's receipt. Shared by {}.", d.reporter), false, Some(t.success)),
                        Some(d) => layout::tooltip_tinted(ui, t, &lock_id, "Shown to you by a report", &format!("Someone other than the sender has decrypted and re-encrypted this for you to see, the chain of trust is: this may not be original, please verify. {} Shared by {}.", d.detail, d.reporter), false, Some(t.danger)),
                        None => layout::tooltip(ui, t, &lock_id, m.protection.headline(), m.protection.detail()),
                    }
                }
            }
    }

    /// Which row of the open channel's message list shows message `id`.
    pub(super) fn message_row(&self, guild: &str, channel: &str, id: &str) -> Option<usize> {
        self.snapshot.guild(guild)?.channels.iter().find(|c| c.id == channel)?.messages.iter().position(|m| m.id == id)
    }

    /// Infinite scroll: when the person scrolls back to the top of what is loaded, the next chunk of older messages is asked for, and when it arrives the list is kept where it
    /// was (the message that was at the top stays under the pointer) instead of jumping to the new top.
    pub(super) fn older_tend(&mut self, ui: &mut Ui<'_>, gid: &str, ch: &client_model::app::ChannelSnap, jumping: bool) {
        // Another channel: nothing carries over.
        if self.history.older_asked.as_ref().is_some_and(|(c, _, _)| *c != ch.id) {
            self.history.older_asked = None;
            self.history.older_anchor = None;
        }
        let first = ch.messages.first().map(|m| m.id.clone()).unwrap_or_default();
        // They arrived (or none came): the list may be asked again, and the message that was at the top goes back to where it was.
        if let Some((_, was, at)) = &self.history.older_asked
            && (*was != first || at.elapsed() > std::time::Duration::from_secs(5) || !ch.older)
        {
            if *was != first {
                self.history.older_anchor = self.history.older_anchor.take().map(|(id, from_top, _)| (id, from_top, 3));
            }
            self.history.older_asked = None;
        }
        if let Some((id, from_top, left)) = self.history.older_anchor.clone().filter(|(_, _, left)| *left > 0) {
            match (ch.messages.iter().position(|m| m.id == id), ui.element_bounds("msgs"), ui.scroll_metrics("msgs")) {
                (Some(j), Some((list, _)), Some(metrics)) => {
                    if let Some((row, _)) = ui.element_bounds(&format!("msg.{j}")) {
                        let wanted = (-metrics.offset.y + (row.y - list.y) - from_top).max(0.0);
                        ui.set_scroll_offset("msgs", Vec2::new(0.0, -wanted));
                    }
                    self.history.older_anchor = Some((id, from_top, left - 1));
                    ui.engine().request_redraw();
                }
                _ => self.history.older_anchor = None,
            }
            return;
        }
        if jumping || !ch.older || self.history.older_asked.is_some() {
            return;
        }
        let Some(metrics) = ui.scroll_metrics("msgs") else { return };
        // At the top (within a screenful of it), or a list too short to scroll at all.
        let near_top = -metrics.offset.y < metrics.container_size.y.max(120.0) * 0.5 || !metrics.vertical;
        if !near_top {
            return;
        }
        let anchor = ch.messages.first().and_then(|m| match (ui.element_bounds("msg.0"), ui.element_bounds("msgs")) {
            (Some((row, _)), Some((list, _))) => Some((m.id.clone(), row.y - list.y, 0)),
            _ => None,
        });
        self.history.older_anchor = anchor;
        self.history.older_asked = Some((ch.id.clone(), first, std::time::Instant::now()));
        self.cmd(Command::LoadOlder { guild: gid.to_owned(), channel: ch.id.clone() });
    }

    /// Keeps the newest message in view while the person is at the bottom of the list, and leaves the list alone once they scroll up to read.
    ///
    /// The engine does the following (`set_scroll_follow_end`): a list that was at its end stays there as it grows, and one the person scrolled
    /// up in is left alone. What it cannot know is that the person wants the end anyway: a different channel, or a message they just sent. For
    /// those the list is put at its end by hand for a few frames, while the new content is being laid out.
    pub(super) fn keep_bottom(&mut self, ui: &mut Ui<'_>, key: &str, count: usize, newest_is_mine: bool, jumping: bool) {
        let grew = count > self.history.shown_messages;
        self.history.shown_messages = count;
        if self.history.follow_key != key {
            self.history.follow_key = key.to_owned();
            self.history.msgs_snap = 3;
        } else if grew && newest_is_mine {
            self.history.msgs_snap = 3;
        }
        // The jump to a found message sets the scroll itself, and the list stays where it was put.
        ui.set_scroll_follow_end("msgs", !jumping);
        if jumping {
            self.history.msgs_snap = 0;
        } else if self.history.msgs_snap > 0
            && let Some(m) = ui.scroll_metrics("msgs")
        {
            self.history.msgs_snap -= 1;
            let bottom = (m.content_size.y - m.container_size.y).max(0.0);
            ui.set_scroll_offset("msgs", Vec2::new(0.0, -bottom));
        }
        if ui.take_relayout_request() {
            ui.engine().request_redraw();
        }
    }

    /// Your profile on its own: what other people see, and the status you show. Opens from the account button.
    pub(super) fn profile_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let _page = ui.element(&ElementDesc::new().id("profilepage".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::all(24)).child_gap(10).clip(Clip::vertical()));
        self.profile_editor(ui, t);
        ui.text("Status", &text(t, 16, false));
        self.status_picker(ui, t);
    }

    /// The status you tell every server you are in.
    pub(super) fn status_picker(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("What you tell every server you are in. You choose it; nothing is guessed from what you do. Invisible shows you as offline.", &text(t, 13, true));
        let _row = ui.element(&ElementDesc::new().id("status.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
        for st in client_model::app::Status::ALL {
            if button(ui, t, &format!("status.{st:?}"), st.label(), self.snapshot.status == st) {
                self.cmd(Command::SetStatus { status: st });
            }
        }
    }
}
