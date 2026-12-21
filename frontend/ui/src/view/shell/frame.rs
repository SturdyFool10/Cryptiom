//! One frame of the window: what is brought up to date before anything is drawn (fonts, graphics, pictures that arrived, files that were chosen or dropped, the keys), and then
//! the screen itself, one part at a time.

use super::*;

impl ClientView {
    /// Draws one frame.
    pub(in crate::view) fn frame(&mut self, ui: &mut Ui<'_>) {
        self.apply_text_and_picture_settings(ui);
        self.animate_images(ui);
        self.touch_tend(ui);
        self.camera_focus_tend(ui);
        self.apply_graphics(ui);
        self.pump();
        self.sync_watch();
        if !std::mem::take(&mut self.composer.typing_box_shown) {
            self.typing_release();
        }
        self.start_call_muted_if_chosen();
        self.guard_text_input(ui);
        self.take_new_pictures(ui);
        self.take_chosen_files();
        self.take_dropped_files(ui);
        let (theme, opacity) = self.frame_theme();
        self.read_escape(ui);
        self.auto_lock(ui);
        self.close_for_modal_or_escape();
        self.draw_screen(ui, &theme, opacity);
        self.draw_overlays(ui, &theme);
    }

    /// Fonts are registered at the start and again whenever one is changed in the settings; a change of the setting for pictures from the web starts them afresh, and the Markdown
    /// views ask for their pictures again.
    fn apply_text_and_picture_settings(&mut self, ui: &mut Ui<'_>) {
        if self.text.fonts_dirty {
            self.text.fonts_dirty = false;
            crate::fonts::apply(ui, &self.settings);
        }
        if self.settings.web_images != self.media.web_images_applied {
            self.media.web_images_applied = self.settings.web_images;
            self.media.web_images.clear();
            self.text.md_views = sturdy::markdown::MarkdownViews::new(600);
        }
    }

    /// Graphics: the app (which has the engine and the window) is told what is wanted and applies it; how glyphs and icons are rasterised is set here.
    fn apply_graphics(&mut self, ui: &mut Ui<'_>) {
        crate::graphics::publish(&self.gfx.settings);
        if let Some(note) = crate::graphics::take_notice() {
            self.notify(notify::Severity::Warn, note);
        }
        use client_model::graphics::TextRaster;
        use sturdy::widgets::TextRasterMode;
        let mode = match self.gfx.settings.text_raster {
            TextRaster::Auto => TextRasterMode::Auto,
            // The engine has no plain alpha-mask atlas; SDF is its single-channel equivalent.
            TextRaster::AlphaMask | TextRaster::Sdf => TextRasterMode::Sdf,
            TextRaster::Msdf => TextRasterMode::Msdf,
        };
        if ui.text_raster_mode() != mode {
            ui.set_text_raster_mode(mode);
        }
        let supersample = self.gfx.settings.svg_aa.supersample();
        if self.gfx.svg_scale_applied != Some(supersample) {
            self.gfx.svg_scale_applied = Some(supersample);
            // The engine draws every icon again once when this changes, so none is missing for a frame.
            ui.set_svg_raster_scale(supersample as f32);
        }
    }

    /// A call you join starts muted or deafened if your buttons say so.
    fn start_call_muted_if_chosen(&mut self) {
        let in_call = self.calls.call.is_some();
        if in_call && !self.calls.was_in_call && (self.calls.pref_muted || self.calls.pref_deafened) {
            self.apply_call_prefs();
        }
        self.calls.was_in_call = in_call;
    }

    /// Typing that is not plain ASCII, or an input method composing, is logged: those are the paths where the platform's text events have gone wrong before, and the log says
    /// exactly what the engine was handed. The engine is sometimes handed an input method's pre-edit text that is not text at all (bytes from a freed buffer); it keeps that as
    /// the current composition, and every text field then fails on every frame, so no field takes typing. A composition that is not valid text is ended here, before any field
    /// reads it. A real composition (accents, CJK) is left alone.
    fn guard_text_input(&mut self, ui: &mut Ui<'_>) {
        let typed = ui.text_input();
        if typed.composing && (typed.composition_text.contains('\u{FFFD}') || typed.composition_text.chars().any(char::is_control)) {
            if self.text.last_bad_composition != typed.composition_text {
                tracing::warn!(composition = ?typed.composition_text, "the input method sent a damaged composition; it was cleared so typing keeps working");
                self.text.last_bad_composition = typed.composition_text.clone();
            }
            ui.set_composition("", 0, 0);
        } else if typed.composing || typed.typed_text.chars().any(|ch| !ch.is_ascii() || ch.is_control()) {
            // Other non-ASCII typing and compositions are logged, once per change.
            let line = format!("{:?}/{}/{:?}", typed.typed_text, typed.composing, typed.composition_text);
            if self.text.last_text_event != line {
                tracing::info!(typed = ?typed.typed_text, composing = typed.composing, composition = ?typed.composition_text, "text input event");
                self.text.last_text_event = line;
            }
        }
    }

    /// Pictures that arrived (and the passkey QR code) become images the window can draw.
    fn take_new_pictures(&mut self, ui: &mut Ui<'_>) {
        for (id, bytes) in std::mem::take(&mut self.media.pending_files) {
            if id.starts_with("avatar.")
                && let Some(tint) = call_screen::avatar_tint(&bytes)
            {
                self.media.avatar_tints.insert(id.clone(), tint);
            }
            match AnimatedImage::new(&mut ui.engine(), &bytes, &id) {
                Ok(img) => {
                    self.media.images.insert(id, img);
                }
                Err(e) => tracing::warn!(error = %e, "could not decode an image"),
            }
        }
        if let Some(png) = self.security.pending_qr.take() {
            match AnimatedImage::new(&mut ui.engine(), &png, "passkey.qr") {
                Ok(img) => self.security.qr_image = Some(img),
                Err(e) => tracing::warn!(error = %e, "could not show the QR code"),
            }
        }
    }

    /// Makes a file wait in the message box of the open channel, so each can be marked as a spoiler before it is sent. A message carries only so many.
    fn wait_in_message_box(&mut self, path: std::path::PathBuf, channel: (String, String)) {
        if self.composer.pending_for.as_ref() != Some(&channel) {
            self.composer.outgoing_files.clear();
            self.composer.pending_for = Some(channel);
        }
        if self.composer.outgoing_files.len() >= composer::MAX_PENDING {
            self.notify(notify::Severity::Warn, format!("A message can carry at most {}.", notify::natural::counted(composer::MAX_PENDING, "file")));
        } else {
            self.composer.outgoing_files.push(composer::PendingFile::new(path));
        }
    }

    /// Files chosen with the plus button wait in the message box, like dropped ones.
    fn take_chosen_files(&mut self) {
        let Some(result) = self.composer.upload_dialog.as_ref().and_then(|pending| pending.poll()) else { return };
        self.composer.upload_dialog = None;
        if let (sturdy::desktop::FileDialogResult::Chosen { paths, .. }, Some(channel)) = (result, self.selected.clone()) {
            for path in paths {
                self.wait_in_message_box(path, channel.clone());
            }
        }
    }

    /// Files dropped on the window go to the open channel (or, in the emoji and sounds dialog, fill in its path).
    fn take_dropped_files(&mut self, ui: &mut Ui<'_>) {
        for event in ui.engine().take_drop_events() {
            let sturdy::window::DropEvent::File { path, .. } = event else { continue };
            if self.dropped_on_expressions_dialog(&path) || !matches!(self.screen, Screen::Main) || self.modal_open() {
                continue;
            }
            match (&self.selected, &self.shell.here) {
                (Some(channel), Destination::Channel { .. } | Destination::Server(_)) => self.wait_in_message_box(path, channel.clone()),
                _ => self.notify(notify::Severity::Info, "Open a channel first, then drop the file on the window."),
            }
        }
    }

    /// A file dropped while the emoji and sounds dialog is open fills in its path, and says what kind it is by its ending. Returns whether it was taken.
    fn dropped_on_expressions_dialog(&mut self, path: &std::path::Path) -> bool {
        let Some(page) = self.forms.server_settings.as_ref().map(|s| s.page).filter(|p| matches!(p, serversettings::ServerPage::Emoji | serversettings::ServerPage::Soundboard)) else { return false };
        self.forms.expr_sound = page == serversettings::ServerPage::Soundboard;
        self.set_field("form.expr.path", &path.to_string_lossy());
        true
    }

    /// One theme for the whole frame, whatever is switching it meanwhile; a window that is see-through shows what is behind it through the interface's panels, as much as the
    /// settings say. Returns the theme to draw with and how opaque the interface is.
    fn frame_theme(&mut self) -> (std::sync::Arc<Theme>, u8) {
        self.theme = client_model::theme::store().get();
        let window = self.gfx.settings.window.clone();
        let opacity = window.effective_ui_opacity_percent();
        let theme = if opacity < 100 { std::sync::Arc::new(Theme::clone(&self.theme).with_ui_opacity(opacity)) } else { self.theme.clone() };
        self.gfx.better_blur.poll();
        self.gfx.better_blur.ensure_covered(window.transparency == client_model::window::WindowTransparency::Blurred && window.linux_blur == client_model::window::LinuxBlur::BetterBlurDx);
        (theme, opacity)
    }

    /// Escape is read once per frame. A press that came and went between two frames still counts (the release is seen).
    fn read_escape(&mut self, ui: &mut Ui<'_>) {
        let engine = ui.engine();
        let input = engine.input();
        let down = input.key_down(Key::Escape);
        self.inputs.escape = input.key_just_pressed(Key::Escape) || (down && !self.inputs.escape_down) || (input.key_just_released(Key::Escape) && !self.inputs.escape_down);
        self.inputs.escape_down = down;
    }

    /// A modal takes the window: popups close, and Escape is the modal host's (it does what the modal's Cancel does). With no modal, Escape closes the server settings, or
    /// what is being edited or replied to, or else goes on to the rest of the window.
    fn close_for_modal_or_escape(&mut self) {
        if self.modal_open() {
            self.close_popups_for_modal();
            return;
        }
        if !self.inputs.escape {
            return;
        }
        if self.server_settings_open() {
            self.close_server_settings();
            return;
        }
        tracing::info!("Escape was read as pressed this frame (it closes menus and dialogs)");
        if self.composer.editing.is_some() || self.composer.replying.is_some() {
            self.composer.editing = None;
            self.composer.replying = None;
            self.clear("composer.text");
        } else {
            self.act(Action::Escape);
        }
    }

    /// The root, the bars, and the screen the window is on.
    fn draw_screen(&mut self, ui: &mut Ui<'_>, t: &Theme, opacity: u8) {
        // A gradient is drawn below the root, so the root has no fill of its own then (the dark base color stands in if it could not be made).
        let has_backdrop = self.prepare_backdrop(t, opacity);
        let root_fill = if has_backdrop { Rgba::default() } else if t.gradient.is_some() { t.palette.bg_dark.to_rgba() } else { t.surface };
        let _root = ui.element(&ElementDesc::new().id("root".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).background(c(root_fill)));
        self.gradient_backdrop(ui);
        self.gfx.debug.show(ui, t, &self.gfx.settings);
        self.video_mini(ui, t);
        self.music_player(ui, t);
        self.jobs_tick(ui);
        if self.appearance.custom_chrome {
            self.title_bar(ui, t);
        }
        if matches!(self.screen, Screen::Main) {
            self.resize_logic(ui);
            self.top_bar(ui, t);
        }
        let _body = ui.element(&ElementDesc::new().id("body".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::LeftToRight));
        self.draw_body(ui, t);
    }

    /// What fills the window under the bars: the start-up screens, or the main window.
    fn draw_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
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
                self.left_area(ui, t);
                self.content(ui, t);
            }
        }
    }

    /// The left area is the rail plus the sidebar; the search dropover covers both. Settings and the inbox have nothing to list, so they get the rail only.
    fn left_area(&mut self, ui: &mut Ui<'_>, t: &Theme) {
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

    /// Popups are for when nothing else has the window; modals take everything, and are drawn last, on top. Notifications are drawn over everything else.
    fn draw_overlays(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        self.emoji_picker(ui, t);
        self.toasts(ui, t);
        self.person_card(ui, t);
        self.voice_card(ui, t);
        self.channel_card(ui, t);
        self.permission_card(ui, t);
        self.context_menu(ui, t);
        self.faces_tend(ui);
        self.modals(ui, t);
        self.link_status(ui, t);
        if self.appearance.custom_chrome {
            self.sync_window_regions(ui);
        }
    }
}
