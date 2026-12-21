//! The video in a corner of the window, and the card shown while one is being fetched.

use super::*;

impl ClientView {
    /// Gives up on a web video that is loading when Escape is pressed or it has taken too long, putting its card back as it was.
    pub(super) fn loading_watch(&mut self, ui: &mut Ui<'_>) -> bool {
        let Some((_, since)) = self.media.video_loading.clone() else { return false };
        let late = since.elapsed() > LOAD_LIMIT;
        if self.inputs.escape || late {
            if late {
                self.notify(notify::Severity::Error, "That video did not start in time, so it was given up on.");
            }
            self.media.video_wait = None;
            self.media.video_loading = None;
            self.drop_video(ui);
            return true;
        }
        ui.engine().request_redraw_after(Duration::from_millis(100));
        false
    }

    /// While the video is being fetched: a small card in the corner, so the window stays usable; the small player replaces it as soon as there is a player.
    pub(super) fn video_wait_card(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(wait) = self.media.video_wait.clone() else { return };
        let mut at = Floating::new(FloatTarget::Root);
        at.element_attach_point = AttachPoint::RightBottom;
        at.parent_attach_point = AttachPoint::RightBottom;
        at.offset = Vec2::new(-16.0, -16.0);
        at.z_index = UiLayer::Dropdown.z(40);
        let mut cancel = false;
        {
            let _card = ui.element(&ElementDesc::new().id("video.wait".into()).width(Sizing::Fixed(380.0)).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(12)).child_gap(12).background(c(t.raised)).border(Border::all(c(t.divider), 1)).corner_radius(CornerRadius::all(10.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).floating(Some(at)));
            {
                let _text = ui.element(&ElementDesc::new().id("video.wait.text".into()).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                ui.text(&format!("Getting {}...", wait.name), &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 14, false) });
            }
            cancel = button(ui, t, "video.cancel", "Cancel", false) || cancel;
        }
        if cancel {
            self.media.video_wait = None;
        }
        ui.engine().request_redraw_after(Duration::from_millis(100));
    }

    /// The small player in a corner of the window, over the app (which stays usable). It plays on while the app is used; the picture pauses and plays with a
    /// click, and its buttons make it big again or close it.
    pub(in crate::view) fn video_mini(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        // Textures of videos that were replaced.
        if !self.media.video_unload.is_empty() {
            let mut engine = ui.engine();
            let mut assets = engine.assets();
            for asset in std::mem::take(&mut self.media.video_unload) {
                let _ = assets.unload(asset);
            }
        }
        // Another video was asked for while one played in the corner: that one goes.
        if self.media.video_wait.is_some() && self.media.video.as_ref().is_some_and(|v| v.mini) {
            self.drop_video(ui);
        }
        // A web video that is loading shows in its own card, in place of its thumbnail; a long wait, or Escape, gives it up.
        if self.media.video_loading.is_some() && self.loading_watch(ui) {
            return;
        }
        let Some(mut v) = self.media.video.take() else {
            // Nothing to draw for a web video (its card shows it); a video of a message gets a small card in the corner.
            if self.media.video_loading.is_none() {
                self.video_wait_card(ui, t);
            }
            return;
        };
        if !v.mini {
            self.media.video = Some(v);
            return;
        }
        let state = v.player.state();
        if let Some(frame) = v.player.poll_frame() {
            upload(ui, &mut v.texture, &frame);
        }
        // Loading, and so with no controls (nothing to lock anyone into): until there is a picture, then the full player takes over. One that cannot play is put away,
        // with the reason in a notification, instead of being opened.
        if v.auto_expand {
            if state == State::Failed {
                let why = v.player.error().unwrap_or_else(|| "it could not be played".to_owned());
                self.notify(notify::Severity::Error, format!("That video could not be played: {why}"));
                self.media.video = Some(v);
                self.media.video_loading = None;
                self.drop_video(ui);
                return;
            }
            if v.texture.is_some() || v.player.info().is_some_and(|i| i.height == 0) {
                v.auto_expand = false;
                v.mini = false;
                v.last_motion = Instant::now();
                self.media.video_loading = None;
                self.media.video = Some(v);
                ui.engine().request_redraw_after(Duration::from_millis(16));
                return;
            }
            if self.media.video_loading.is_some() {
                // Decoding goes on; nothing is drawn here.
                self.media.video = Some(v);
                ui.engine().request_redraw_after(Duration::from_millis(33));
                return;
            }
        }
        let (width, height) = (380.0f32, 214.0f32);
        let mut at = Floating::new(FloatTarget::Root);
        at.element_attach_point = AttachPoint::RightBottom;
        at.parent_attach_point = AttachPoint::RightBottom;
        at.offset = Vec2::new(-16.0, -16.0);
        at.z_index = UiLayer::Dropdown.z(40);
        let hot = ui.hovered("video.mini");
        let (mut expand, mut toggle) = (false, false);
        let close;
        {
            let _box = ui.element(&ElementDesc::new().id("video.mini".into()).width(Sizing::Fixed(width)).height(Sizing::Fixed(height)).background(Vec4::new(0.0, 0.0, 0.0, 1.0)).corner_radius(CornerRadius::all(10.0)).border(Border::all(c(t.divider), 1)).clip(Clip { follow_corners: true, ..Clip::vertical() }).cursor(HAND).floating(Some(at)));
            if let Some(texture) = &v.texture {
                let k = (width / texture.width.max(1) as f32).min(height / texture.height.max(1) as f32);
                let mut place = Floating::new(FloatTarget::Parent);
                place.element_attach_point = AttachPoint::CenterCenter;
                place.parent_attach_point = AttachPoint::CenterCenter;
                place.capture_pointer = false;
                place.z_index = 1;
                ui.image(&ElementDesc::new().id("video.mini.picture".into()).width(Sizing::Fixed((texture.width as f32 * k).max(1.0))).height(Sizing::Fixed((texture.height as f32 * k).max(1.0))).floating(Some(place)), texture.handle);
            }
            if state == State::Failed || state == State::Opening || v.player.is_buffering() {
                let mut middle = Floating::new(FloatTarget::Parent);
                middle.element_attach_point = AttachPoint::CenterCenter;
                middle.parent_attach_point = AttachPoint::CenterCenter;
                middle.capture_pointer = false;
                middle.z_index = 2;
                let _m = ui.element(&ElementDesc::new().id("video.mini.message".into()).width(Sizing::Fit).height(Sizing::Fit).padding(Padding::all(8)).background(Vec4::new(0.0, 0.0, 0.0, 0.7)).corner_radius(CornerRadius::all(6.0)).floating(Some(middle)));
                ui.text(&if state == State::Failed { "Could not play".to_owned() } else { "Loading...".to_owned() }, &TextStyle { color: Vec4::ONE, font_size: 13, ..TextStyle::default() });
            }
            // A thin line of how far it has played, along the bottom.
            let fraction = if v.player.duration() > 0.0 { (v.player.position() / v.player.duration()).clamp(0.0, 1.0) as f32 } else { 0.0 };
            let mut line = Floating::new(FloatTarget::Parent);
            line.element_attach_point = AttachPoint::LeftBottom;
            line.parent_attach_point = AttachPoint::LeftBottom;
            line.capture_pointer = false;
            line.z_index = 3;
            {
                let _track = ui.element(&ElementDesc::new().id("video.mini.track".into()).width(Sizing::Grow).height(Sizing::Fixed(3.0)).background(Vec4::new(1.0, 1.0, 1.0, 0.3)).floating(Some(line)));
                drop(ui.element(&ElementDesc::new().id("video.mini.fill".into()).width(Sizing::Percent(fraction)).height(Sizing::Grow).background(c(t.accent))));
            }
            // The close button is always at the top right; the way back to the full player and the play mark show under the pointer.
            {
                let mut top = Floating::new(FloatTarget::Parent);
                top.element_attach_point = AttachPoint::RightTop;
                top.parent_attach_point = AttachPoint::RightTop;
                top.offset = Vec2::new(-6.0, 6.0);
                top.z_index = 4;
                let _bar = ui.element(&ElementDesc::new().id("video.mini.bar".into()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(2).background(Vec4::new(0.0, 0.0, 0.0, 0.6)).corner_radius(CornerRadius::all(20.0)).floating(Some(top)));
                if hot {
                    expand = self.video_button(ui, "video.mini.expand", Icon::ArrowsMaximize, false, t);
                }
                close = self.video_button(ui, "video.mini.close", Icon::X, false, t);
            }
            if hot {
                let mut middle = Floating::new(FloatTarget::Parent);
                middle.element_attach_point = AttachPoint::CenterCenter;
                middle.parent_attach_point = AttachPoint::CenterCenter;
                middle.capture_pointer = false;
                middle.z_index = 3;
                let playing = state == State::Playing;
                let _m = ui.element(&ElementDesc::new().id("video.mini.state".into()).width(Sizing::Fixed(48.0)).height(Sizing::Fixed(48.0)).background(Vec4::new(0.0, 0.0, 0.0, 0.55)).corner_radius(CornerRadius::all(24.0)).align(ChildAlignment::center()).floating(Some(middle)));
                self.icons.draw(ui, "video.mini.state.icon", if playing { Icon::PlayerPause } else { Icon::PlayerPlay }, [1.0, 1.0, 1.0, 1.0], 24.0);
            }
            if ui.clicked("video.mini") && !ui.hovered("video.mini.bar") {
                toggle = true;
            }
        }
        if toggle {
            v.player.toggle();
            v.auto_paused = false;
        }
        // A video the layout has clipped away entirely (the window shrunk past it) stops, and carries on when it is back. Only the layout counts, not whether it is seen.
        let clipped = clipped_away(ui, "video.mini");
        if clipped && state == State::Playing {
            v.player.pause();
            v.auto_paused = true;
        } else if !clipped && v.auto_paused {
            v.auto_paused = false;
            if state == State::Paused {
                v.player.play();
            }
        }
        if expand {
            v.mini = false;
            v.auto_expand = false;
        }
        if state == State::Playing || state == State::Opening || v.player.is_buffering() {
            ui.engine().request_redraw_after(Duration::from_millis(16));
        }
        if close {
            self.media.video = Some(v);
            self.drop_video(ui);
            return;
        }
        self.media.video = Some(v);
    }
}

/// Whether the element's laid-out box lies wholly outside the window (as of the last layout). An element not laid out yet is not clipped.
fn clipped_away(ui: &Ui<'_>, id: &str) -> bool {
    let window = ui.viewport_size();
    ui.element_bounds(id).is_some_and(|(at, size)| at.x >= window.x || at.y >= window.y || at.x + size.x <= 0.0 || at.y + size.y <= 0.0)
}
