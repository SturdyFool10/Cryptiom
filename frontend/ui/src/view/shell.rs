//! The shell of the window: the frame, the title bar, the rail, the sidebar and the content area.

use super::*;

impl ClientView {
    /// Draws the gradient on an element that fills the window behind everything else (the panels above it are see-through). It takes no
    /// clicks. Floating elements of negative z are drawn before the root, so the root must have no background of its own while this is drawn.
    pub(super) fn gradient_backdrop(&self, ui: &mut Ui<'_>) {
        if let Some((_, _, effect)) = &self.backdrop {
            gradient_fill(ui, "backdrop", effect, -100);
        }
    }

    pub(super) fn cmd(&self, c: Command) {
        // A call starts with the sound settings the window has (the devices, and each person's volume and output).
        if matches!(c, Command::JoinCall { .. }) {
            let _ = self.commands.send(Command::SetAudio { audio: self.audio.clone() });
        }
        // A camera starts with the camera settings the window has (which camera, its size and rate): the app that runs it knows only what it was last told, and a window that
        // has just started, or an account that has just been opened, has told it nothing.
        if matches!(c, Command::JoinCall { .. } | Command::SetCamera { on: true } | Command::TestCamera { on: true }) {
            let _ = self.commands.send(Command::SetVideo { video: self.camera_settings.clone() });
        }
        let _ = self.commands.send(c);
    }

    pub(super) fn act(&mut self, a: Action) {
        // Going anywhere else leaves the voice screen.
        if matches!(a, Action::Go(_)) {
            self.voice_screen = None;
        }
        // So does going anywhere (or to a search result) leave the moderation pages.
        if matches!(a, Action::Go(_) | Action::SearchPick(_)) {
            self.member_admin = None;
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
                self.jump_to = Some((key, message));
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

    pub(super) fn pump(&mut self) {
        while let Ok(ev) = self.events.try_recv() {
            match ev {
                Event::Start { profile_exists } => {
                    self.forget_session();
                    self.screen = Screen::Setup { create: !profile_exists };
                }
                Event::Reset => self.forget_session(),
                Event::DuressSet(on) => self.duress_set = on,
                Event::Wiped => {
                    // Nothing of this computer's accounts, or of how the app was set up, is kept in the window or on disk.
                    self.forget_session();
                    self.typing_hidden.clear();
                    self.reply_ping_off.clear();
                    self.autolock_minutes = 0;
                    self.duress_set = false;
                    text_settings::erase();
                }
                Event::Accounts { list, current } => {
                    self.accounts = list;
                    // All settings are the account's: what the one being left had is kept (it is saved as it changes), and the one being opened has its own. An account
                    // that has none yet starts from what this computer last used, which is what the window has now, and keeps its own from then on.
                    if !current.is_empty() && current != self.current_account {
                        match text_settings::load_for(&current) {
                            Some(own) => self.apply_saved(own),
                            None => text_settings::save_for(&current, &self.current_saved()),
                        }
                    }
                    self.current_account = current;
                }
                Event::ApplicationQuestions(q) => self.application_questions = q,
                Event::Busy(m) => {
                    self.busy = Some(m);
                    self.error = None;
                }
                Event::Error(m) => {
                    self.busy = None;
                    self.notify(cryptiom_notify::Severity::Error, m);
                }
                Event::RecoveryCodes(codes) => self.screen = Screen::Recovery(codes),
                Event::OwnerWelcome => self.owner_welcome = true,
                Event::Ready(s) => {
                    self.busy = None;
                    self.error = None;
                    self.send_censor();
                    // A newly shown account looks at everything until told what is on screen.
                    self.watch_sent = None;
                    let _ = self.commands.send(Command::SetVideo { video: self.camera_settings.clone() });
                    if matches!(self.screen, Screen::Recovery(_)) {
                        self.ready_after_recovery = Some(s);
                    } else {
                        self.adopt(s);
                        self.screen = Screen::Main;
                    }
                }
                Event::Snapshot(s) => {
                    // A dialog closes when the thing it asked for has been done (the worker answers a command with a snapshot). A snapshot that was not asked for
                    // (a message, someone's status, a poll that found news) is not that answer, and must not close a dialog somebody is typing in.
                    let answered = self.busy.take().is_some();
                    if answered && self.form.is_some() {
                        self.form = None;
                    }
                    self.adopt(s);
                }
                Event::OpenDm { peer } => {
                    self.selected_dm = Some(peer.clone());
                    self.shell.here = Destination::Conversation(peer);
                    self.shell.search = None;
                }
                Event::Pairing(update) => {
                    use cryptiom_client_model::app::PairingUpdate;
                    self.busy = None;
                    let d = self.pairing.get_or_insert_with(PairingDialog::default);
                    match update {
                        PairingUpdate::Code(c) => d.code = Some(c),
                        PairingUpdate::Done(m) => d.outcome = Some(Ok(m)),
                        PairingUpdate::Failed(m) => d.outcome = Some(Err(m)),
                    }
                }
                Event::Passkey(update) => {
                    use cryptiom_client_model::app::PasskeyUpdate;
                    self.busy = None;
                    let d = self.passkey.get_or_insert_with(PasskeyDialog::default);
                    match update {
                        PasskeyUpdate::Message(m) => d.message = m,
                        PasskeyUpdate::Qr { url } => match cryptiom_client_qr::render_png(&url, cryptiom_client_qr::Palette::default()) {
                            Ok(png) => {
                                self.pending_qr = Some(png);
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
                Event::Safety { peer, number, state } => {
                    self.busy = None;
                    self.safety = Some((peer.clone(), number, state));
                    self.form = Some(Form::Safety(peer));
                }
                Event::Call(c) => {
                    self.busy = None;
                    // A call that ends closes its voice screen (joining one does not open it).
                    match (&c, &self.call) {
                        (None, _) => self.voice_screen = None,
                        _ => {}
                    }
                    if c.is_none() {
                        self.pref_priority = false;
                        self.pref_live = false;
                        self.faces_end();
                    }
                    self.call = c;
                }
                Event::CallPictures { fresh, present } => self.faces_arrived(fresh, present),
                Event::CameraTest { on } => self.camera_testing = on,
                Event::VideoAbilities(found) => {
                    self.busy = None;
                    self.video_probing = false;
                    self.video_abilities = Some(found);
                }
                Event::FileReady { file_id, bytes } => {
                    // A video that was asked to be played goes to the player, not to the picture decoder.
                    let for_music = self.music_wait.as_ref().is_some_and(|w| w.queue.get(w.index).is_some_and(|t| t.id == file_id || (t.url.is_some() && file_id.starts_with("webm."))));
                    let for_video = self.video_wait.as_ref().filter(|w| if w.web { file_id.starts_with("webv.") } else { w.id == file_id }).cloned();
                    match (for_music, for_video) {
                        (true, _) => self.open_music(bytes),
                        (false, Some(wait)) => self.open_video(bytes, &wait.name),
                        (false, None) => self.pending_files.push((file_id, bytes)),
                    }
                }
                Event::WebAudio { id, queue, .. } => self.web_audio_ready(id, queue),
                Event::WebVideo { id: Some(id), .. } if id.starts_with("webs.") => {
                    // A video from a video site, to be read as it plays.
                    if let Some(wait) = self.video_wait.clone().filter(|w| w.web)
                        && let Some(source) = cryptiom_video::stream::take(&id)
                    {
                        self.open_stream(source, &wait.name);
                    }
                }
                Event::WebVideo { id, .. } => {
                    if id.is_none() && self.video_wait.as_ref().is_some_and(|w| w.web) {
                        // The app has said why (a notification); the card goes back to how it was.
                        self.video_wait = None;
                        self.video_loading = None;
                    }
                }
                Event::Preview { url, page } => {
                    self.previews.insert(url, page);
                }
                Event::WebImage { url, id } => {
                    self.web_images.insert(url, id.map_or(WebImage::Failed, WebImage::Had));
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
                    self.scans.insert(file_id, verdict);
                }
                Event::Typing { guild, channel, names } => {
                    if self.typing_watch.as_ref() == Some(&(guild, channel)) {
                        self.typing_names = names;
                    }
                }
            }
        }
    }

    pub(super) fn adopt(&mut self, s: Snapshot) {
        // Anything this device no longer has access to is destroyed here too: images decoded from files of a
        // guild it left, half-typed messages, open dialogs, selections that point into it.
        let mut live_files: HashSet<&str> = s.guilds.iter().flat_map(|g| &g.channels).flat_map(|c| &c.messages).flat_map(|m| &m.files).map(|f| f.id.as_str()).collect();
        // The pictures of link previews are kept for as long as the preview is.
        live_files.extend(self.previews.values().flatten().filter_map(|p| p.image.as_deref()));
        // So are the pictures messages name in their Markdown.
        live_files.extend(self.web_images.values().filter_map(|w| if let WebImage::Had(id) = w { Some(id.as_str()) } else { None }));
        let emoji_ids: Vec<String> = s.guilds.iter().flat_map(|g| &g.expressions).filter(|e| !e.sound).map(|e| format!("expr.{}", e.hash)).collect();
        live_files.extend(emoji_ids.iter().map(String::as_str));
        self.images.retain(|id, _| live_files.contains(id.as_str()));
        self.requested.retain(|id| live_files.contains(id.as_str()));
        self.pending_files.retain(|(id, _)| live_files.contains(id.as_str()));
        let guild_ids: HashSet<&str> = s.guilds.iter().map(|g| g.id.as_str()).collect();
        if let Some((g, _)) = &self.selected
            && !guild_ids.contains(g.as_str())
        {
            self.selected = None;
            self.replying = None;
            self.editing = None;
            self.member_open = None;
            self.shown_messages = 0;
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
        if self.call.as_ref().is_some_and(|c| !guild_ids.contains(c.guild.as_str())) {
            self.call = None;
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
        let seconds = now.duration_since(self.anim_last).as_secs_f64().min(0.25);
        self.anim_last = now;
        self.frame_seconds = seconds as f32;
        self.anim_clock = (self.anim_clock + seconds as f32) % 3600.0;
        let seen = std::mem::take(&mut self.anim_seen);
        let mut next: Option<std::time::Duration> = None;
        let mut engine = ui.engine();
        for id in seen {
            if let Some(due) = self.images.get_mut(&id).and_then(|image| image.advance(&mut engine, seconds)) {
                next = Some(next.map_or(due, |n| n.min(due)));
            }
        }
        // The pictures waiting in the message box are always on show.
        for image in self.pending_previews.values_mut() {
            if let Some(due) = image.advance(&mut engine, seconds) {
                next = Some(next.map_or(due, |n| n.min(due)));
            }
        }
        self.anim_scheduled = next.is_some();
        if let Some(due) = next {
            engine.request_redraw_after(due);
        }
    }

    /// Called after a frame is drawn. A picture that has just come on screen has not been moved on yet, so nothing has asked for the frame that does it (the
    /// app draws only when something changes): ask for it here, and `animate_images` keeps the chain going from then on.
    pub(super) fn start_animation(&mut self, ui: &mut Ui<'_>) {
        if !self.anim_scheduled && self.anim_seen.iter().any(|id| self.images.get(id).is_some_and(|image| image.is_animated())) {
            ui.engine().request_redraw_after(std::time::Duration::from_millis(30));
        }
    }

    pub(super) fn frame(&mut self, ui: &mut Ui<'_>) {
        // Fonts are registered at the start and again whenever one is changed in the settings.
        if self.fonts_dirty {
            self.fonts_dirty = false;
            crate::fonts::apply(ui, &self.settings);
        }
        // A change of the setting for pictures from the web starts them afresh, and the Markdown views ask for their pictures again.
        if self.settings.web_images != self.web_images_applied {
            self.web_images_applied = self.settings.web_images;
            self.web_images.clear();
            self.md_views = sturdy::markdown::MarkdownViews::new(600);
        }
        self.animate_images(ui);
        self.touch_tend(ui);
        self.camera_focus_tend(ui);
        // Graphics: the app (which has the engine and the window) is told what is wanted and applies it; how glyphs and icons are rasterised is set here.
        crate::graphics::publish(&self.graphics);
        if let Some(note) = crate::graphics::take_notice() {
            self.notify(cryptiom_notify::Severity::Warn, note);
        }
        {
            use cryptiom_client_model::graphics::TextRaster;
            use sturdy::widgets::TextRasterMode;
            let mode = match self.graphics.text_raster {
                TextRaster::Auto => TextRasterMode::Auto,
                // The engine has no plain alpha-mask atlas; SDF is its single-channel equivalent.
                TextRaster::AlphaMask | TextRaster::Sdf => TextRasterMode::Sdf,
                TextRaster::Msdf => TextRasterMode::Msdf,
            };
            if ui.text_raster_mode() != mode {
                ui.set_text_raster_mode(mode);
            }
            let supersample = self.graphics.svg_aa.supersample();
            if self.svg_scale_applied != Some(supersample) {
                self.svg_scale_applied = Some(supersample);
                // The engine draws every icon again once when this changes, so none is missing for a frame.
                ui.set_svg_raster_scale(supersample as f32);
            }
        }
        self.pump();
        self.sync_watch();
        if !std::mem::take(&mut self.typing_box_shown) {
            self.typing_release();
        }
        // A call you join starts muted or deafened if your buttons say so.
        let in_call = self.call.is_some();
        if in_call && !self.was_in_call && (self.pref_muted || self.pref_deafened) {
            self.apply_call_prefs();
        }
        self.was_in_call = in_call;
        // Typing that is not plain ASCII, or an input method composing, is logged: those are the paths where the platform's text
        // events have gone wrong before, and the log says exactly what the engine was handed.
        let typed = ui.text_input();
        // The engine is sometimes handed an input method's pre-edit text that is not text at all: bytes from a freed buffer. It keeps
        // that as the current composition, and every text field then fails on every frame ("UString requires strict UTF-8"), so no
        // field takes typing. A composition that is not valid text (the engine's own copy shows it as replacement characters or
        // control characters) is ended here, before any field reads it. A real composition (accents, CJK) is left alone.
        if typed.composing && (typed.composition_text.contains('\u{FFFD}') || typed.composition_text.chars().any(char::is_control)) {
            if self.last_bad_composition != typed.composition_text {
                tracing::warn!(composition = ?typed.composition_text, "the input method sent a damaged composition; it was cleared so typing keeps working");
                self.last_bad_composition = typed.composition_text.clone();
            }
            ui.set_composition("", 0, 0);
        } else if typed.composing || typed.typed_text.chars().any(|ch| !ch.is_ascii() || ch.is_control()) {
            // Other non-ASCII typing and compositions are logged, once per change.
            let line = format!("{:?}/{}/{:?}", typed.typed_text, typed.composing, typed.composition_text);
            if self.last_text_event != line {
                tracing::info!(typed = ?typed.typed_text, composing = typed.composing, composition = ?typed.composition_text, "text input event");
                self.last_text_event = line;
            }
        }
        for (id, bytes) in std::mem::take(&mut self.pending_files) {
            if id.starts_with("avatar.")
                && let Some(tint) = call_screen::avatar_tint(&bytes)
            {
                self.avatar_tints.insert(id.clone(), tint);
            }
            match AnimatedImage::new(&mut ui.engine(), &bytes, &id) {
                Ok(img) => {
                    self.images.insert(id, img);
                }
                Err(e) => tracing::warn!(error = %e, "could not decode an image"),
            }
        }
        if let Some(png) = self.pending_qr.take() {
            match AnimatedImage::new(&mut ui.engine(), &png, "passkey.qr") {
                Ok(img) => self.qr_image = Some(img),
                Err(e) => tracing::warn!(error = %e, "could not show the QR code"),
            }
        }
        // Files chosen with the plus button wait in the message box, like dropped ones.
        if let Some(pending) = &self.upload_dialog
            && let Some(result) = pending.poll()
        {
            self.upload_dialog = None;
            if let (sturdy::desktop::FileDialogResult::Chosen { paths, .. }, Some((g, ch))) = (result, self.selected.clone()) {
                if self.pending_for.as_ref() != Some(&(g.clone(), ch.clone())) {
                    self.outgoing_files.clear();
                    self.pending_for = Some((g, ch));
                }
                for path in paths {
                    if self.outgoing_files.len() >= composer::MAX_PENDING {
                        self.notify(cryptiom_notify::Severity::Warn, format!("A message can carry at most {}.", cryptiom_notify::natural::counted(composer::MAX_PENDING, "file")));
                        break;
                    }
                    self.outgoing_files.push(composer::PendingFile::new(path));
                }
            }
        }
        // A file dropped on the window goes to the open channel.
        for ev in ui.engine().take_drop_events() {
            // A file dropped while the emoji and sounds dialog is open fills in its path, and says what kind it is by its ending.
            if let sturdy::window::DropEvent::File { path, .. } = &ev
                && self.server_settings.as_ref().is_some_and(|s| matches!(s.page, serversettings::ServerPage::Emoji | serversettings::ServerPage::Soundboard))
            {
                let name = path.to_string_lossy().into_owned();
                self.expr_sound = self.server_settings.as_ref().is_some_and(|s| s.page == serversettings::ServerPage::Soundboard);
                self.set_field("form.expr.path", &name);
                continue;
            }
            if let sturdy::window::DropEvent::File { path, .. } = ev
                && matches!(self.screen, Screen::Main)
                && !self.modal_open()
            {
                match (&self.selected, &self.shell.here) {
                    (Some((g, ch)), Destination::Channel { .. } | Destination::Server(_)) => {
                        // It waits in the message box, so each can be marked as a spoiler before it is sent.
                        if self.pending_for.as_ref() != Some(&(g.clone(), ch.clone())) {
                            self.outgoing_files.clear();
                            self.pending_for = Some((g.clone(), ch.clone()));
                        }
                        if self.outgoing_files.len() >= composer::MAX_PENDING {
                            self.notify(cryptiom_notify::Severity::Warn, format!("A message can carry at most {}.", cryptiom_notify::natural::counted(composer::MAX_PENDING, "file")));
                        } else {
                            self.outgoing_files.push(composer::PendingFile::new(path));
                        }
                    }
                    _ => self.notify(cryptiom_notify::Severity::Info, "Open a channel first, then drop the file on the window."),
                }
            }
        }
        // One theme for the whole frame, whatever is switching it meanwhile.
        self.theme = cryptiom_client_model::theme::store().get();
        // A window that is see-through shows what is behind it through the interface's panels, as much as the settings say.
        let window = self.graphics.window.clone();
        let opacity = window.effective_ui_opacity_percent();
        let theme = if opacity < 100 { std::sync::Arc::new(Theme::clone(&self.theme).with_ui_opacity(opacity)) } else { self.theme.clone() };
        let t: &Theme = &theme;
        self.better_blur.poll();
        self.better_blur.ensure_covered(window.transparency == cryptiom_client_model::window::WindowTransparency::Blurred && window.linux_blur == cryptiom_client_model::window::LinuxBlur::BetterBlurDx);
        // A modal takes the window: popups close, and Escape is the modal host's (it does what the modal's Cancel does).
        // Escape is read once per frame. A press that came and went between two frames still counts (the release is seen).
        {
            let engine = ui.engine();
            let input = engine.input();
            let down = input.key_down(Key::Escape);
            self.escape = input.key_just_pressed(Key::Escape) || (down && !self.escape_down) || (input.key_just_released(Key::Escape) && !self.escape_down);
            self.escape_down = down;
        }
        self.auto_lock(ui);
        let modal_open = self.modal_open();
        if modal_open {
            self.close_popups_for_modal();
        }
        if !modal_open && self.escape && self.server_settings_open() {
            self.close_server_settings();
        } else if !modal_open && self.escape {
            tracing::info!("Escape was read as pressed this frame (it closes menus and dialogs)");
            if self.editing.is_some() || self.replying.is_some() {
                self.editing = None;
                self.replying = None;
                self.clear("composer.text");
            } else {
                self.act(Action::Escape);
            }
        }
        // A gradient is drawn below the root, so the root has no fill of its own then (the dark base color stands in if it could not be made).
        let has_backdrop = self.prepare_backdrop(t, opacity);
        let root_fill = if has_backdrop { Rgba::default() } else if t.gradient.is_some() { t.palette.bg_dark.to_rgba() } else { t.surface };
        let root = ElementDesc::new().id("root".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).background(c(root_fill));
        let _root = ui.element(&root);
        self.gradient_backdrop(ui);
        self.debug.show(ui, t, &self.graphics);
        self.video_mini(ui, t);
        self.music_player(ui, t);
        self.jobs_tick(ui);
        if self.custom_chrome {
            self.title_bar(ui, t);
        }
        if matches!(self.screen, Screen::Main) {
            self.resize_logic(ui);
            self.top_bar(ui, t);
        }
        let _body = ui.element(&ElementDesc::new().id("body".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::LeftToRight));
        match &self.screen {
            Screen::Boot => self.centered(ui, t, |_, ui, t| ui.text("Starting...", &text(t, 18, true))),
            Screen::Setup { create } => {
                let create = *create;
                self.setup(ui, t, create);
            }
            Screen::Recovery(codes) => {
                let codes = codes.clone();
                self.recovery(ui, t, &codes);
            }
            Screen::Main if self.server_settings_open() => self.server_settings_page(ui, t),
            Screen::Main => {
                // The left area is the rail plus the sidebar; the search dropover covers both. Settings and the inbox have nothing
                // to list, so they get the rail only.
                {
                    let sidebar = self.sidebar_visible();
                    let width = RAIL_W + if sidebar { self.sidebar_width() + layout::HANDLE_W } else { 0.0 };
                    let _left = ui.element(&ElementDesc::new().id("left".into()).width(Sizing::Fixed(width)).height(Sizing::Grow).direction(Direction::LeftToRight));
                    self.rail(ui, t);
                    if sidebar {
                        self.sidebar(ui, t);
                        self.resize_handle(ui, t, "resize.sidebar");
                    }
                    if self.shell.search_covers_sidebars() {
                        self.search_dropover(ui, t);
                    }
                }
                self.content(ui, t);
            }
        }
        // Popups are for when nothing else has the window; modals take everything, and are drawn last, on top.
        self.emoji_picker(ui, t);
        // Notifications are drawn last, over everything else.
        self.toasts(ui, t);
        self.person_card(ui, t);
        self.voice_card(ui, t);
        self.channel_card(ui, t);
        self.permission_card(ui, t);
        self.context_menu(ui, t);
        self.faces_tend(ui);
        self.modals(ui, t);
        self.link_status(ui, t);
        if self.custom_chrome {
            self.sync_window_regions(ui);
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
        if self.last_regions.as_ref() != Some(&regions) {
            if let Err(err) = w.set_hit_test_regions(&regions) {
                tracing::warn!(error = %err, "could not set the window drag regions");
            }
            self.last_regions = Some(regions);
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
