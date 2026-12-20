//! The call bar and the people in it.

use super::*;

impl ClientView {
    /// How many seconds the call has lasted: the start the server keeps, and the time now. `None` when there is no call or the server did not say.
    pub(super) fn call_lasted(&self) -> Option<u32> {
        let started = self.call.as_ref()?.started_micros;
        (started > 0).then(|| u32::try_from(now_micros().saturating_sub(started).max(0) / 1_000_000).unwrap_or(u32::MAX))
    }

    /// The narrowest the sidebar can be while a call is on (0 when there is none): the sidebar's and the call card's padding, and every button at its smallest.
    pub(super) fn call_min_width(&self) -> f32 {
        if self.call.is_none() {
            return 0.0;
        }
        // Three buttons a row, in two rows.
        let buttons = 3.0;
        2.0 * 12.0 + 2.0 * 10.0 + buttons * CALL_BUTTON_MIN + (buttons - 1.0) * 4.0
    }

    pub(super) fn call_bar(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(call) = self.call.clone() else { return };
        let (guild_name, channel) = self.snapshot.guild(&call.guild).map(|g| (g.name.clone(), g.channels.iter().find(|c| c.id == call.channel).cloned())).unwrap_or_default();
        let name = channel.as_ref().map(|c| c.name.clone()).unwrap_or_default();
        let _bar = ui.element(&ElementDesc::new().id("callbar".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(10)).child_gap(6).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).clip(Clip::horizontal()));
        {
            let _head = ui.element(&ElementDesc::new().id("callbar.head".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _title = ui.element(&ElementDesc::new().id("callbar.title".into()).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                ui.text(&format!("Connected to {name}"), &TextStyle { color: c(t.success), font_size: 14, ..TextStyle::default() });
            }
            // How long it has been going: from when the server says it began, by this computer's own clock.
            if let Some(seconds) = self.call_lasted() {
                ui.text(&previews::clock_text(seconds), &text(t, 13, true));
                ui.engine().request_redraw_after(std::time::Duration::from_secs(1));
            }
        }
        // It stays through every server and conversation, so it says whose call it is.
        if !guild_name.is_empty() {
            ui.text(&guild_name, &text(t, 12, true));
        }
        // What went wrong with the call is a notification, said once when it appears: a line of text here would make the controls as wide as the sentence.
        if call.error != self.last_call_error {
            if let Some(e) = &call.error {
                self.notify(cryptiom_notify::Severity::Warn, e.clone());
            }
            self.last_call_error = call.error.clone();
        }
        // The pictures of the people who have a camera on (this device's own included).
        // Not while the voice screen of this very call is in front of the person: the pictures are there, larger.
        if !self.looking_at_call_screen() {
            self.call_pictures(ui, t, (self.sidebar_width() - 44.0).max(40.0));
        }
        // Who is in the call is shown under its channel in the channel list, so the controls do not list them again.
        // The buttons share the width the panel gives them, so a narrow panel makes them smaller instead of pushing the last one out.
        // Two rows of up to three: mute, deafen and camera; then priority speaking (for those who may use it), go live and leave.
        {
            let _row = ui.element(&ElementDesc::new().id("callbar.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(4).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            if self.call_button(ui, t, "call.mute", Icon::microphone(call.muted), if call.muted { "Unmute" } else { "Mute" }, "Stops your microphone from being heard.", call.muted, false) {
                self.toggle_mute();
            }
            if self.call_button(ui, t, "call.deafen", Icon::headphones(call.deafened), if call.deafened { "Undeafen" } else { "Deafen" }, "Hear nothing from the call; this also mutes you.", call.deafened, false) {
                self.toggle_deafen();
            }
            // The camera is separate from going live: the others are shown a picture only while it is on.
            if self.call_button(ui, t, "call.camera", Icon::camera(call.camera), if call.camera { "Turn camera off" } else { "Turn camera on" }, "Shows the others your picture, encrypted for the call and never saved.", call.camera, false) {
                self.set_camera(!call.camera);
            }
        }
        let camera_error = call.camera_error.clone().filter(|_| !call.camera);
        if camera_error != self.last_camera_error {
            if let Some(e) = &camera_error {
                self.notify(cryptiom_notify::Severity::Warn, e.clone());
            }
            self.last_camera_error = camera_error;
        }
        {
            let _row = ui.element(&ElementDesc::new().id("callbar.buttons2".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(4).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            // Priority speaking turns everyone else down while you talk. It is a tool, not the default: it is offered to people who may use it, and starts off.
            if self.snapshot.guild(&call.guild).is_some_and(|g| g.can(1 << 40)) && self.call_button(ui, t, "call.priority", Icon::VolumePriority, if self.pref_priority { "Stop priority speaking" } else { "Priority speaking" }, "Everyone else is turned down while you talk.", self.pref_priority, false) {
                self.pref_priority = !self.pref_priority;
                self.apply_call_prefs();
            }
            // Going live is a mark the others see.
            if self.call_button(ui, t, "call.live", Icon::DeviceTv, if self.pref_live { "Stop going live" } else { "Go live" }, "Marks you as broadcasting in the call.", self.pref_live, false) {
                self.pref_live = !self.pref_live;
                self.apply_call_prefs();
            }
            if self.call_button(ui, t, "call.leave", Icon::PhoneX, "Leave the call", "", false, true) {
                self.cmd(Command::LeaveCall);
            }
        }
    }

    /// A call button that takes an equal share of the row, with its explanation on hover. `danger` paints it for leaving.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn call_button(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, icon: Icon, title: &str, body: &str, active: bool, danger: bool) -> bool {
        let hot = ui.hovered(id);
        let bg = if danger { if hot { t.danger } else { t.surface } } else if active { t.accent } else if hot { t.hover } else { t.surface };
        let fg = if active && !danger { t.accent_text } else if danger { if hot { [1.0, 1.0, 1.0, 1.0] } else { t.danger } } else { t.text };
        {
            let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(self.tap_height(30.0))).background(c(bg)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
            if !self.icons.draw(ui, &format!("{id}.icon"), icon, fg, 18.0) {
                ui.text(title, &TextStyle { color: c(fg), font_size: 11, ..TextStyle::default() });
            }
        }
        if hot {
            layout::tooltip(ui, t, id, title, body);
        }
        ui.clicked(id)
    }

    /// One person in a call, as the call bar and the channel list both show them: a small round copy of their picture, their name as the sidebar shows it (nickname
    /// included) in the plain text color, and on the right what they are doing: a crossed-out microphone for muted, a crossed-out headset for deafened, then a red
    /// LIVE. An icon in the quiet color is what the person chose; one in the danger color is a moderator's doing, whatever they wanted. `reasons` is why the call
    /// may not come through well for them (a warning mark with the tooltip), when there is one.
    pub(super) fn call_person(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, indent: u16, p: &cryptiom_client_model::app::ParticipantSnap, reasons: &[String], talking: bool) {
        let name = if p.name.is_empty() { short(&p.account) } else { p.name.clone() };
        let card = self.find_member(&p.account).and_then(|m| m.card.clone());
        let warn = format!("{id}.warn");
        {
            let _row = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(self.tap_height(30.0))).direction(Direction::LeftToRight).padding(Padding { left: indent + 3, ..Padding::default() }).child_gap(9).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            self.avatar_box(ui, &format!("{id}.avatar"), &p.account, &name, card.as_ref(), 22.0, 11.0);
            // Quiet: the picture is washed over with the muted text color and the name is in it. Speaking: a ring in the success color, the name in the plain text
            // color, at once; when they stop, the picture and the name fade back.
            let quiet = self.talk_fade(ui, id, talking);
            {
                let target = format!("{id}.avatar.box");
                let mut over = Floating::new(FloatTarget::Element(target.clone()));
                over.element_attach_point = AttachPoint::LeftTop;
                over.parent_attach_point = AttachPoint::LeftTop;
                over.z_index = UiLayer::Base.z(5);
                over.capture_pointer = false;
                let mut wash = t.text_muted;
                wash[3] *= 0.5 * quiet;
                let _wash = ui.element(&ElementDesc::new().id(format!("{id}.wash")).width(Sizing::Fixed(22.0)).height(Sizing::Fixed(22.0)).background(c(wash)).corner_radius(CornerRadius::all(11.0)).floating(Some(over)));
            }
            if talking {
                let mut ring = Floating::new(FloatTarget::Element(format!("{id}.avatar.box")));
                ring.element_attach_point = AttachPoint::LeftTop;
                ring.parent_attach_point = AttachPoint::LeftTop;
                ring.offset = Vec2::new(-3.0, -3.0);
                ring.z_index = UiLayer::Base.z(6);
                ring.capture_pointer = false;
                let _ring = ui.element(&ElementDesc::new().id(format!("{id}.ring")).width(Sizing::Fixed(28.0)).height(Sizing::Fixed(28.0)).border(Border::all(c(t.success), 3)).corner_radius(CornerRadius::all(14.0)).floating(Some(ring)));
            }
            {
                let _label = ui.element(&ElementDesc::new().id(format!("{id}.name")).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                let color: Rgba = std::array::from_fn(|i| t.text[i] + (t.text_muted[i] - t.text[i]) * quiet);
                let gid = self.call.as_ref().map(|k| k.guild.clone()).unwrap_or_default();
                let look = self.name_look(&p.account, &gid, color);
                self.name_plate(ui, t, &format!("{id}.plate"), &gid, &name, 13, &look);
            }
            if !reasons.is_empty() {
                let _icon = ui.element(&ElementDesc::new().id(warn.clone()).width(Sizing::Fixed(18.0)).height(Sizing::Fixed(18.0)).align(ChildAlignment::center()).cursor(sturdy::ui::Cursor::Default));
                self.icons.draw(ui, &format!("{warn}.icon"), Icon::AlertTriangle, [0.98, 0.80, 0.18, 1.0], 15.0);
            }
            // A deafened person's microphone is off whatever else is set, so deafened is shown alone, never with the microphone.
            let deaf = p.deafened || p.server_deafened;
            if (p.muted || p.server_muted) && !deaf {
                self.icons.draw(ui, &format!("{id}.mute"), Icon::microphone(true), if p.server_muted { t.danger } else { t.text_muted }, 16.0);
            }
            if deaf {
                self.icons.draw(ui, &format!("{id}.deaf"), Icon::headphones(true), if p.server_deafened { t.danger } else { t.text_muted }, 16.0);
            }
            if p.priority {
                self.icons.draw(ui, &format!("{id}.priority"), Icon::VolumePriority, t.text_muted, 16.0);
            }
            if p.camera {
                self.icons.draw(ui, &format!("{id}.camera"), Icon::camera(true), t.text_muted, 16.0);
            }
            if p.live {
                let _live = ui.element(&ElementDesc::new().id(format!("{id}.live")).width(Sizing::Fit).height(Sizing::Fixed(16.0)).padding(Padding::symmetric(5, 0)).background(c(t.danger)).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::center()));
                ui.text("LIVE", &TextStyle { color: Vec4::ONE, font_size: 10, ..TextStyle::default() });
            }
        }
        if !reasons.is_empty() && ui.hovered(&warn) {
            layout::tooltip(ui, t, &warn, "This call may not come through well", &reasons.join("\n\n"));
        }
    }

    /// How far a person in a call has faded to the not-speaking look: 0 while they speak (at once), and back up to 1 over a third of a second once they stop.
    pub(super) fn talk_fade(&mut self, ui: &mut Ui<'_>, id: &str, talking: bool) -> f32 {
        let seconds = self.frame_seconds;
        let fade = self.talk_fade.entry(id.to_owned()).or_insert(1.0);
        if talking {
            *fade = 0.0;
        } else if *fade < 1.0 {
            *fade = (*fade + seconds / 0.35).min(1.0);
            // The app draws only when something changes: this is a change.
            ui.engine().request_redraw_after(std::time::Duration::from_millis(16));
        }
        *fade
    }
}

impl ClientView {
    /// A bar across the top of a guild's page when its server does not answer, has no such guild any more, or the guild moved: what happened, and (when it helps) a button to
    /// point this computer at where it went.
    pub(super) fn standing_banner(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str) {
        let Some(g) = self.snapshot.guild(gid) else { return };
        let Some(message) = g.standing.message(now_micros(), &g.name) else { return };
        let can_reconnect = g.standing.can_reconnect();
        {
            let _bar = ui.element(&ElementDesc::new().id("chan.standing".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::symmetric(16, 8)).child_gap(6).background(c(t.raised)));
            ui.text(&message, &TextStyle { color: c(t.warning), font_size: 13, ..TextStyle::default() });
            if can_reconnect && button(ui, t, "chan.standing.reconnect", "Paste where it went...", false) {
                self.set_field("form.reconnect.link", "");
                self.form = Some(Form::Reconnect(gid.to_owned()));
            }
        }
        // The time it has been gone changes only slowly.
        ui.engine().request_redraw_after(std::time::Duration::from_secs(60));
    }
}
