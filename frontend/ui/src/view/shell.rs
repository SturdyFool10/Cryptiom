//! The shell of the window: the frame, the title bar, the rail, the sidebar and the content area.

use super::*;

mod frame;

impl ClientView {
    /// Draws the gradient on an element that fills the window behind everything else (the panels above it are see-through). It takes no
    /// clicks. Floating elements of negative z are drawn before the root, so the root must have no background of its own while this is drawn.
    pub(super) fn gradient_backdrop(&self, ui: &mut Ui<'_>) {
        if let Some((_, _, effect)) = &self.appearance.backdrop {
            gradient_fill(ui, "backdrop", effect, -100);
        }
    }

    pub(super) fn cmd(&self, c: Command) {
        // A call starts with the sound settings the window has (the devices, and each person's volume and output).
        if matches!(c, Command::JoinCall { .. }) {
            let _ = self.commands.send(Command::SetAudio { audio: self.sound.settings.clone() });
        }
        // A camera starts with the camera settings the window has (which camera, its size and rate): the app that runs it knows only what it was last told, and a window that
        // has just started, or an account that has just been opened, has told it nothing.
        if matches!(c, Command::JoinCall { .. } | Command::SetCamera { on: true } | Command::TestCamera { on: true }) {
            let _ = self.commands.send(Command::SetVideo { video: self.camera.settings.clone() });
        }
        let _ = self.commands.send(c);
    }

    pub(super) fn act(&mut self, a: Action) {
        // Going anywhere else leaves the voice screen.
        if matches!(a, Action::Go(_)) {
            self.calls.voice_screen = None;
        }
        // So does going anywhere (or to a search result) leave the moderation pages.
        if matches!(a, Action::Go(_) | Action::SearchPick(_)) {
            self.forms.member_admin = None;
        }
        let e = self.shell.update(a, &self.dir, &self.snapshot);
        match e {
            Some(Effect::StartAdd(AddChoice::CreateServer)) => self.form = Some(Form::CreateGuild),
            Some(Effect::StartAdd(AddChoice::JoinWithInvite)) => self.form = Some(Form::Join),
            Some(Effect::StartAdd(AddChoice::Discover)) => self.form = Some(Form::Discover),
            Some(Effect::Navigate(Destination::Channel { server, channel })) => self.selected = Some((server, channel)),
            Some(Effect::Navigate(Destination::Server(id))) => self.select_server(&id),
            Some(Effect::Navigate(Destination::Conversation(peer))) => self.selected_dm = Some(peer),
            Some(Effect::JumpToMessage { server, channel, message }) => {
                let key = channel.clone();
                match server {
                    Some(server) => self.selected = Some((server, channel)),
                    None => self.selected_dm = Some(channel),
                }
                // The list scrolls to it once that channel is on screen and laid out.
                self.history.jump_to = Some((key, message));
            }
            Some(Effect::OpenDirectMessageWith(person)) => {
                if self.snapshot.dm(&person).is_some() {
                    self.selected_dm = Some(person.clone());
                    self.shell.here = Destination::Conversation(person);
                } else if let Some(p) = self.dir.people.iter().find(|p| p.id == person) {
                    self.cmd(Command::StartDm { handle: p.name.clone() });
                }
            }
            _ => {}
        }
    }

    pub(super) fn select_server(&mut self, id: &str) {
        self.selected = self.snapshot.guild(id).and_then(|g| g.channels.first().map(|c| (g.id.clone(), c.id.clone())));
    }

    /// Takes in everything the worker has sent since the last frame.
    pub(super) fn pump(&mut self) {
        while let Ok(ev) = self.events.try_recv() {
            self.on_event(ev);
        }
    }

    /// One thing the worker sent: small ones are handled here, the rest by the method of their kind.
    fn on_event(&mut self, ev: Event) {
        match ev {
            Event::Start { profile_exists } => {
                self.forget_session();
                self.screen = Screen::Setup { create: !profile_exists };
            }
            Event::Reset => self.forget_session(),
            Event::DuressSet(on) => self.security.duress_set = on,
            Event::Wiped => self.on_wiped(),
            Event::Accounts { list, current } => self.on_accounts(list, current),
            Event::ApplicationQuestions(q) => self.forms.application_questions = q,
            Event::Busy(m) => {
                self.busy = Some(m);
                self.error = None;
            }
            Event::Error(m) => {
                self.busy = None;
                self.notify(notify::Severity::Error, m);
            }
            Event::RecoveryCodes(codes) => self.screen = Screen::Recovery(codes),
            Event::OwnerWelcome => self.forms.owner_welcome = true,
            Event::Ready(s) => self.on_ready(s),
            Event::Snapshot(s) => self.on_snapshot(s),
            Event::OpenDm { peer } => {
                self.selected_dm = Some(peer.clone());
                self.shell.here = Destination::Conversation(peer);
                self.shell.search = None;
            }
            Event::Pairing(update) => self.on_pairing(update),
            Event::Passkey(update) => self.on_passkey(update),
            Event::Safety { peer, number, state } => {
                self.busy = None;
                self.security.safety = Some((peer.clone(), number, state));
                self.form = Some(Form::Safety(peer));
            }
            Event::Call(c) => self.on_call(c),
            Event::CallPictures { fresh, present } => self.faces_arrived(fresh, present),
            Event::CameraTest { on } => self.camera.testing = on,
            Event::VideoAbilities(found) => {
                self.busy = None;
                self.camera.probing = false;
                self.camera.abilities = Some(found);
            }
            Event::FileReady { file_id, bytes } => self.on_file_ready(file_id, bytes),
            Event::WebAudio { id, queue, .. } => self.web_audio_ready(id, queue),
            Event::WebVideo { id, .. } => self.on_web_video(id),
            Event::Preview { url, page } => {
                self.history.previews.insert(url, page);
            }
            Event::WebImage { url, id } => {
                self.media.web_images.insert(url, id.map_or(WebImage::Failed, WebImage::Had));
            }
            Event::Notice(m) => {
                self.busy = None;
                self.say(m);
                if matches!(self.form, Some(Form::Apply { .. })) {
                    self.form = None;
                }
            }
            Event::Apply { link, guild_name, description, traits, questions } => {
                self.busy = None;
                let about = [description, traits.join("  -  ")].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("\n");
                self.form = Some(Form::Apply { link, guild: guild_name, about, questions });
            }
            Event::FileScan { file_id, verdict } => {
                self.censor.scans.insert(file_id, verdict);
            }
            Event::Typing { guild, channel, names } => {
                if self.composer.typing_watch.as_ref() == Some(&(guild, channel)) {
                    self.composer.typing_names = names;
                }
            }
        }
    }

    /// Everything of this computer's accounts, and of how the app was set up, is gone: nothing of it is kept in the window or on disk.
    fn on_wiped(&mut self) {
        self.forget_session();
        self.composer.typing_hidden.clear();
        self.composer.reply_ping_off.clear();
        self.security.autolock_minutes = 0;
        self.security.duress_set = false;
        text_settings::erase();
    }

    /// The accounts kept on this computer, and which is open. All settings are the account's: what the one being left had is kept (it is saved as it changes), and the one
    /// being opened has its own. An account that has none yet starts from what this computer last used, which is what the window has now, and keeps its own from then on.
    fn on_accounts(&mut self, list: Vec<client_model::app::AccountEntry>, current: String) {
        self.accounts = list;
        if !current.is_empty() && current != self.current_account {
            match text_settings::load_for(&current) {
                Some(own) => self.apply_saved(own),
                None => text_settings::save_for(&current, &self.current_saved()),
            }
        }
        self.current_account = current;
    }

    /// An account is open: its first snapshot, shown as soon as any recovery codes have been read.
    fn on_ready(&mut self, s: Snapshot) {
        self.busy = None;
        self.error = None;
        self.send_censor();
        // A newly shown account looks at everything until told what is on screen.
        self.history.watch_sent = None;
        let _ = self.commands.send(Command::SetVideo { video: self.camera.settings.clone() });
        if matches!(self.screen, Screen::Recovery(_)) {
            self.ready_after_recovery = Some(s);
        } else {
            self.adopt(s);
            self.screen = Screen::Main;
        }
    }

    /// A dialog closes when the thing it asked for has been done (the worker answers a command with a snapshot). A snapshot that was not asked for (a message, someone's
    /// status, a poll that found news) is not that answer, and must not close a dialog somebody is typing in.
    fn on_snapshot(&mut self, s: Snapshot) {
        let answered = self.busy.take().is_some();
        if answered && self.form.is_some() {
            self.form = None;
        }
        self.adopt(s);
    }

    /// Another device is being paired: its code, then how it went.
    fn on_pairing(&mut self, update: client_model::app::PairingUpdate) {
        use client_model::app::PairingUpdate;
        self.busy = None;
        let d = self.security.pairing.get_or_insert_with(PairingDialog::default);
        match update {
            PairingUpdate::Code(c) => d.code = Some(c),
            PairingUpdate::Done(m) => d.outcome = Some(Ok(m)),
            PairingUpdate::Failed(m) => d.outcome = Some(Err(m)),
        }
    }

    /// A passkey is being made or used: the steps the person is asked to take, then how it went.
    fn on_passkey(&mut self, update: client_model::app::PasskeyUpdate) {
        use client_model::app::PasskeyUpdate;
        self.busy = None;
        let d = self.security.passkey.get_or_insert_with(PasskeyDialog::default);
        match update {
            PasskeyUpdate::Message(m) => d.message = m,
            PasskeyUpdate::Qr { url } => match client_qr::render_png(&url, client_qr::Palette::default()) {
                Ok(png) => {
                    self.security.pending_qr = Some(png);
                    d.qr = true;
                    d.message = "Scan this code with your phone's camera, and keep Bluetooth on.".into();
                }
                Err(e) => d.outcome = Some(Err(format!("The QR code could not be drawn: {e}"))),
            },
            PasskeyUpdate::HideQr => d.qr = false,
            PasskeyUpdate::NeedPin => {
                d.need_pin = true;
                d.message = "Enter your security key's PIN.".into();
            }
            PasskeyUpdate::Done(m) => {
                d.qr = false;
                d.need_pin = false;
                d.outcome = Some(Ok(m));
            }
            PasskeyUpdate::Failed(m) => {
                d.qr = false;
                d.need_pin = false;
                d.outcome = Some(Err(m));
            }
        }
    }

    /// The call changed. One that ends closes its voice screen (joining one does not open it).
    fn on_call(&mut self, c: Option<client_model::app::CallSnap>) {
        self.busy = None;
        if c.is_none() {
            self.calls.voice_screen = None;
            self.calls.pref_priority = false;
            self.calls.pref_live = false;
            self.faces_end();
        }
        self.calls.call = c;
    }

    /// A file arrived. A video that was asked to be played goes to the player, not to the picture decoder.
    fn on_file_ready(&mut self, file_id: String, bytes: Vec<u8>) {
        let for_music = self.media.music_wait.as_ref().is_some_and(|w| w.queue.get(w.index).is_some_and(|t| t.id == file_id || (t.url.is_some() && file_id.starts_with("webm."))));
        let for_video = self.media.video_wait.as_ref().filter(|w| if w.web { file_id.starts_with("webv.") } else { w.id == file_id }).cloned();
        match (for_music, for_video) {
            (true, _) => self.open_music(bytes),
            (false, Some(wait)) => self.open_video(bytes, &wait.name),
            (false, None) => self.media.pending_files.push((file_id, bytes)),
        }
    }

    /// A video from a video site: a stream to read as it plays, or (with no id) the app having said why it cannot be, and the card going back to how it was.
    fn on_web_video(&mut self, id: Option<String>) {
        match id {
            Some(id) if id.starts_with("webs.") => {
                if let Some(wait) = self.media.video_wait.clone().filter(|w| w.web)
                    && let Some(source) = frontend_video::stream::take(&id)
                {
                    self.open_stream(source, &wait.name);
                }
            }
            None if self.media.video_wait.as_ref().is_some_and(|w| w.web) => {
                self.media.video_wait = None;
                self.media.video_loading = None;
            }
            _ => {}
        }
    }

    pub(super) fn adopt(&mut self, s: Snapshot) {
        // Anything this device no longer has access to is destroyed here too: images decoded from files of a
        // guild it left, half-typed messages, open dialogs, selections that point into it.
        let mut live_files: HashSet<&str> = s.guilds.iter().flat_map(|g| &g.channels).flat_map(|c| &c.messages).flat_map(|m| &m.files).map(|f| f.id.as_str()).collect();
        // The pictures of link previews are kept for as long as the preview is.
        live_files.extend(self.history.previews.values().flatten().filter_map(|p| p.image.as_deref()));
        // So are the pictures messages name in their Markdown.
        live_files.extend(self.media.web_images.values().filter_map(|w| if let WebImage::Had(id) = w { Some(id.as_str()) } else { None }));
        let emoji_ids: Vec<String> = s.guilds.iter().flat_map(|g| &g.expressions).filter(|e| !e.sound).map(|e| format!("expr.{}", e.hash)).collect();
        live_files.extend(emoji_ids.iter().map(String::as_str));
        self.media.images.retain(|id, _| live_files.contains(id.as_str()));
        self.history.requested.retain(|id| live_files.contains(id.as_str()));
        self.media.pending_files.retain(|(id, _)| live_files.contains(id.as_str()));
        let guild_ids: HashSet<&str> = s.guilds.iter().map(|g| g.id.as_str()).collect();
        if let Some((g, _)) = &self.selected
            && !guild_ids.contains(g.as_str())
        {
            self.selected = None;
            self.composer.replying = None;
            self.composer.editing = None;
            self.forms.member_open = None;
            self.history.shown_messages = 0;
            for f in ["composer.text", "form.invite", "form.channel", "form.link"] {
                self.clear(f);
            }
            self.shell.here = Destination::DirectMessages;
        }
        // A dialog about a guild that is gone (or an invite link for it) closes.
        let dialog_gone = match &self.form {
            Some(Form::NewChannel(g, ..) | Form::Invite(g)) => !guild_ids.contains(g.as_str()),
            _ => false,
        };
        if dialog_gone {
            tracing::info!("the open dialog was closed: its server is not in the snapshot");
            self.form = None;
        }
        if self.calls.call.as_ref().is_some_and(|c| !guild_ids.contains(c.guild.as_str())) {
            self.calls.call = None;
        }
        self.dir = s.directory();
        self.snapshot = s;
        let valid = self.selected.as_ref().is_some_and(|(g, c)| self.snapshot.guild(g).is_some_and(|g| g.channels.iter().any(|x| &x.id == c)));
        if !valid {
            self.selected = self.snapshot.guilds.first().and_then(|g| g.channels.first().map(|c| (g.id.clone(), c.id.clone())));
            if let Some((g, c)) = self.selected.clone() {
                self.shell.here = Destination::Channel { server: g, channel: c };
            }
        }
    }

    /// Moves every animated picture that was drawn last frame on to the frame it should be showing now, and asks for the next frame to be drawn when the
    /// next change of picture is due (the app draws only when something changes, so a GIF would otherwise stand still). Still pictures cost nothing.
    pub(super) fn animate_images(&mut self, ui: &mut Ui<'_>) {
        let now = std::time::Instant::now();
        let seconds = now.duration_since(self.anim.last).as_secs_f64().min(0.25);
        self.anim.last = now;
        self.anim.frame_seconds = seconds as f32;
        self.anim.clock = (self.anim.clock + seconds as f32) % 3600.0;
        let seen = std::mem::take(&mut self.anim.seen);
        let mut next: Option<std::time::Duration> = None;
        let mut engine = ui.engine();
        for id in seen {
            if let Some(due) = self.media.images.get_mut(&id).and_then(|image| image.advance(&mut engine, seconds)) {
                next = Some(next.map_or(due, |n| n.min(due)));
            }
        }
        // The pictures waiting in the message box are always on show.
        for image in self.composer.pending_previews.values_mut() {
            if let Some(due) = image.advance(&mut engine, seconds) {
                next = Some(next.map_or(due, |n| n.min(due)));
            }
        }
        self.anim.scheduled = next.is_some();
        if let Some(due) = next {
            engine.request_redraw_after(due);
        }
    }

    /// Called after a frame is drawn. A picture that has just come on screen has not been moved on yet, so nothing has asked for the frame that does it (the
    /// app draws only when something changes): ask for it here, and `animate_images` keeps the chain going from then on.
    pub(super) fn start_animation(&mut self, ui: &mut Ui<'_>) {
        if !self.anim.scheduled && self.anim.seen.iter().any(|id| self.media.images.get(id).is_some_and(|image| image.is_animated())) {
            ui.engine().request_redraw_after(std::time::Duration::from_millis(30));
        }
    }

    /// Our own title bar: the app name and the minimize, maximize and close buttons. The space between is the drag
    /// area (the OS moves the window from it); it is left empty for now so it can hold more later.
    pub(super) fn title_bar(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let maximized = {
            let mut e = ui.engine();
            e.primary_window_control().is_some_and(|mut w| w.is_maximized())
        };
        let _bar = ui.element(&ElementDesc::new().id(chrome::BAR_ID.into()).width(Sizing::Grow).height(Sizing::Fixed(chrome::BAR_HEIGHT)).direction(Direction::LeftToRight).background(c(t.rail)).border(Border { color: c(t.divider), bottom: 1, ..Border::default() }).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        {
            // Not a drag region (see `chrome::TITLE_ID`), so the app sees clicks here: double-click maximizes.
            let _title = ui.element(&ElementDesc::new().id(chrome::TITLE_ID.into()).width(Sizing::Fixed(chrome::TITLE_ZONE_WIDTH)).height(Sizing::Grow).direction(Direction::LeftToRight).padding(Padding::symmetric(12, 0)).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            self.icons.draw(ui, "chrome.lock", Icon::LockKey, t.text_muted, 16.0);
            ui.text("Cryptiom", &TextStyle { color: c(t.text_muted), font_size: 13, ..TextStyle::default() });
        }
        if ui.double_clicked(chrome::TITLE_ID) {
            let mut e = ui.engine();
            if let Some(mut w) = e.primary_window_control() {
                let _ = w.toggle_maximized();
            }
        }
        // The drag area: everything between the title and the buttons.
        {
            let _fill = ui.element(&ElementDesc::new().id("chrome.fill".into()).width(Sizing::Grow).height(Sizing::Grow));
        }
        if window_button(ui, t, &mut self.icons, chrome::MINIMIZE_ID, Icon::Minus, false) {
            let mut e = ui.engine();
            if let Some(mut w) = e.primary_window_control() {
                let _ = w.minimize();
            }
        }
        if window_button(ui, t, &mut self.icons, chrome::MAXIMIZE_ID, if maximized { Icon::ArrowsMinimize } else { Icon::ArrowsMaximize }, false) {
            let mut e = ui.engine();
            if let Some(mut w) = e.primary_window_control() {
                let _ = w.toggle_maximized();
            }
        }
        if window_button(ui, t, &mut self.icons, chrome::CLOSE_ID, Icon::X, true) {
            let mut e = ui.engine();
            if let Some(mut w) = e.primary_window_control() {
                w.request_close();
            }
        }
    }

    /// Tells the OS where the title bar and its buttons are (so it can drag and resize the window), and opens the
    /// system menu on a right click in the bar. Runs every frame; the OS is only told when something changed.
    pub(super) fn sync_window_regions(&mut self, ui: &mut Ui<'_>) {
        let rect = |ui: &Ui<'_>, id: &str| ui.element_bounds(id).map(|(p, s)| chrome::Rect::new(p.x, p.y, s.x, s.y));
        let bar = rect(ui, chrome::BAR_ID);
        let controls: Vec<chrome::Rect> = chrome::CONTROL_IDS.iter().filter_map(|id| rect(ui, id)).collect();
        let viewport = ui.viewport_size();
        let mut e = ui.engine();
        let Some(mut w) = e.primary_window_control() else { return };
        let regions = chrome::hit_test_regions(bar, &controls, w.is_maximized(), (viewport.x, viewport.y));
        if self.appearance.last_regions.as_ref() != Some(&regions) {
            if let Err(err) = w.set_hit_test_regions(&regions) {
                tracing::warn!(error = %err, "could not set the window drag regions");
            }
            self.appearance.last_regions = Some(regions);
        }
        // Right-clicking the bar (not a button) opens the window menu, as a native title bar would.
        let right = e.input().mouse_just_pressed(sturdy::MouseButton::Right);
        if right && let Some(b) = bar {
            let p = e.input().mouse_position();
            let on_bar = p.x >= b.x && p.x < b.x + b.w && p.y >= b.y && p.y < b.y + b.h;
            let on_control = controls.iter().any(|c| p.x >= c.x && p.x < c.x + c.w && p.y >= c.y && p.y < c.y + c.h);
            if on_bar && !on_control && let Some(mut w) = e.primary_window_control() {
                let _ = w.show_system_menu(sturdy::glam::IVec2::new(p.x as i32, p.y as i32));
            }
        }
    }

    /// A column in the middle of the window. Everything sits in a container that scrolls up and down (never sideways), so a card taller
    /// than the window is reached by scrolling instead of running over what is under it; the two spacers share what is left over, which
    /// keeps a short card centred.
    pub(super) fn centered(&mut self, ui: &mut Ui<'_>, t: &Theme, body: impl FnOnce(&mut Self, &mut Ui<'_>, &Theme)) {
        let _scroll = ui.element(&ElementDesc::new().id("center".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::symmetric(16, 24)).align(ChildAlignment::new(AlignX::Center, AlignY::Top)).background(c(t.rail)).clip(Clip::vertical()));
        {
            let _top = ui.element(&ElementDesc::new().id("center.top".into()).width(Sizing::Fixed(1.0)).height(Sizing::Grow));
        }
        {
            let _card = ui.element(&ElementDesc::new().id("card".into()).width(Sizing::Fixed(480.0)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(28)).child_gap(12).background(c(t.surface)).corner_radius(CornerRadius::all(12.0)).border(Border::all(c(t.divider), 1)));
            body(self, ui, t);
        }
        {
            let _bottom = ui.element(&ElementDesc::new().id("center.bottom".into()).width(Sizing::Fixed(1.0)).height(Sizing::Grow));
        }
    }
}
