//! The frame around the content: the top bar, resizable side panels, animated rail buttons, status badges and the home tabs.


use client_model::app::{CardSnap, MemberSnap, Status};

use super::*;

pub(super) use constants::frontend::ui::view::layout::HANDLE_W;
pub(super) use constants::frontend::ui::view::layout::TOP_BAR_H;
pub(super) use constants::frontend::ui::view::layout::PANEL_MIN;
pub(super) use constants::frontend::ui::view::layout::PANEL_MAX;

/// Which side panel a drag is resizing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Panel {
    Sidebar,
    Members,
}

/// A resize in progress: which panel, where the pointer was, and how wide the panel was.
pub(super) struct Resize {
    panel: Panel,
    start_x: f32,
    start_w: f32,
}

/// What the home sidebar shows.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum HomeTab {
    #[default]
    Dms,
    Friends,
}

pub(super) use constants::frontend::ui::view::layout::GLIDE_SECONDS;

/// The value of the glide `id` this frame, moving toward `target`. The engine keeps the state; the first call returns `target` itself.
pub(super) fn glide(ui: &Ui<'_>, id: &str, target: f32) -> f32 {
    ui.tween(id, target, GLIDE_SECONDS, sturdy::widgets::Easing::CubicInOut)
}

/// A small icon button for the top bar.
pub(super) fn bar_button(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, icon: Icon, active: bool) -> bool {
    let hot = ui.hovered(id);
    let (bg, fg) = if active { (t.accent, t.accent_text) } else if hot { (t.hover, t.text) } else { (Rgba::default(), t.text_muted) };
    {
        let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(TOP_BAR_H - 2.0)).height(Sizing::Fixed(TOP_BAR_H - 2.0)).background(c(bg)).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::center()).cursor(HAND));
        icons.draw(ui, &format!("{id}.icon"), icon, fg, 13.0);
    }
    ui.clicked(id)
}

/// The color of a status dot.
pub(super) fn status_color(t: &Theme, status: Status) -> Rgba {
    match status {
        Status::Online => t.success,
        Status::Idle => [0.94, 0.70, 0.19, 1.0],
        Status::DoNotDisturb => t.danger,
        Status::Invisible => t.text_muted,
    }
}

impl ClientView {
    /// Whether the channel/direct-message panel is shown: not on Settings or the Inbox, which have nothing to put in it.
    pub(super) fn sidebar_visible(&self) -> bool {
        !matches!(self.shell.here, Destination::Settings(_) | Destination::Profile | Destination::Inbox)
    }

    /// Whether a server is open (the user-list toggle and top bar belong to it).
    pub(super) fn in_server(&self) -> bool {
        matches!(self.shell.here, Destination::Server(_) | Destination::Channel { .. })
    }

    /// The bar under the window controls. It exists only when it has something to show, which today is the member-list toggle
    /// in a server.
    pub(super) fn top_bar(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        if !self.in_server() {
            return;
        }
        let _bar = ui.element(&ElementDesc::new().id("topbar".into()).width(Sizing::Grow).height(Sizing::Fixed(TOP_BAR_H)).direction(Direction::LeftToRight).padding(Padding::symmetric(8, 1)).child_gap(4).background(c(t.surface)).border(Border { color: c(t.divider), bottom: 1, ..Border::default() }).align(ChildAlignment::new(AlignX::Right, AlignY::Center)));
        if bar_button(ui, t, &mut self.icons, "topbar.members", Icon::User, self.panels.show_members) {
            self.panels.show_members = !self.panels.show_members;
        }
    }

    /// Dragging a panel's edge resizes it. Called once a frame, before the panels are drawn.
    pub(super) fn resize_logic(&mut self, ui: &mut Ui<'_>) {
        let (down, position) = (ui.pointer_down(), ui.pointer_position());
        let pressed = ui.pointer_state().pressed_this_frame;
        if pressed && self.panels.resizing.is_none() {
            if ui.hovered("resize.sidebar") {
                self.panels.resizing = Some(Resize { panel: Panel::Sidebar, start_x: position.x, start_w: self.sidebar_width() });
            } else if ui.hovered("resize.members") {
                self.panels.resizing = Some(Resize { panel: Panel::Members, start_x: position.x, start_w: self.panels.members_w });
            }
        }
        let Some(r) = &self.panels.resizing else { return };
        if !down {
            self.panels.resizing = None;
            return;
        }
        let dx = position.x - r.start_x;
        match r.panel {
            Panel::Sidebar => self.panels.sidebar_w = (r.start_w + dx).clamp(SIDEBAR_MIN_W.max(self.call_min_width()), PANEL_MAX),
            Panel::Members => self.panels.members_w = (r.start_w - dx).clamp(PANEL_MIN, PANEL_MAX),
        }
    }

    /// The thin strip between panels that can be dragged.
    pub(super) fn resize_handle(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str) {
        let active = self.panels.resizing.as_ref().is_some_and(|r| (id == "resize.sidebar") == (r.panel == Panel::Sidebar));
        let hot = ui.hovered(id) || active;
        let _h = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(HANDLE_W)).height(Sizing::Grow).background(c(if hot { t.accent } else { Rgba::default() })).cursor(sturdy::ui::Cursor::ResizeHorizontal));
    }

    /// A round picture with a status dot cut into its lower right: green online, orange AFK, red do not disturb. `ring` is the
    /// color of what is behind it, so the dot looks cut out of the picture. `None` for status draws no dot (offline).
    /// The dot takes no room: the picture is exactly `size`, wherever it is placed.
    #[allow(clippy::too_many_arguments)] // one call site per list; a struct would only move the arguments
    pub(super) fn avatar_with_status(&self, ui: &mut Ui<'_>, t: &Theme, id: &str, account: &str, name: &str, card: Option<&CardSnap>, size: f32, status: Option<Status>, ring: Rgba, radius: f32, z: i16) {
        self.avatar_box(ui, id, account, name, card, size, radius);
        status_dot(ui, t, id, size, status, ring, z);
    }

    /// The picture alone, inside a box of exactly its size (the thing a [`status_dot`] attaches to).
    #[allow(clippy::too_many_arguments)] // a picture, who it is of, and its shape
    pub(super) fn avatar_box(&self, ui: &mut Ui<'_>, id: &str, account: &str, name: &str, card: Option<&CardSnap>, size: f32, radius: f32) {
        let _box = ui.element(&ElementDesc::new().id(format!("{id}.box")).width(Sizing::Fixed(size)).height(Sizing::Fixed(size)));
        self.avatar_shaped(ui, id, account, name, card, size, radius);
    }

    /// The person in the member lists with this account, from any server you share (for a name, picture and status in
    /// places that only know an account).
    /// Whether this account is the person at this window ("me" is how some places name them).
    pub(super) fn is_me(&self, account: &str) -> bool {
        account == "me" || self.find_member(account).is_some_and(|m| m.is_me)
    }

    pub(super) fn find_member(&self, account: &str) -> Option<&MemberSnap> {
        self.snapshot.guilds.iter().flat_map(|g| &g.members).find(|m| m.account == account)
    }

    /// DMs and Friends: two equal buttons at the top of the home panel.
    pub(super) fn home_tabs(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let _row = ui.element(&ElementDesc::new().id("home.tabs".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6));
        for (tab, id, label) in [(HomeTab::Dms, "home.tab.dms", "DMs"), (HomeTab::Friends, "home.tab.friends", "Friends")] {
            let active = self.panels.home_tab == tab;
            let hot = ui.hovered(id);
            {
                let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(32.0)).background(c(if active { t.accent } else if hot { t.hover } else { t.raised })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
                ui.text(label, &TextStyle { color: c(if active { t.accent_text } else { t.text }), font_size: 14, ..TextStyle::default() });
            }
            if ui.clicked(id) {
                self.panels.home_tab = tab;
            }
        }
    }

    /// The Friends tab: the people you have accepted conversations with, and requests waiting for you.
    pub(super) fn friends_list(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let (accepted, requests): (Vec<_>, Vec<_>) = self.snapshot.dms.clone().into_iter().partition(|d| d.accepted);
        ui.text(&format!("FRIENDS - {}", accepted.len()), &text(t, 12, true));
        if accepted.is_empty() {
            ui.text("Nobody yet. Message someone from a server's member list to start.", &text(t, 13, true));
        }
        for d in &accepted {
            self.person_row(ui, t, &format!("friend.{}", d.peer), &d.peer, &d.name, true);
        }
        if !requests.is_empty() {
            ui.text(&format!("REQUESTS - {}", requests.len()), &text(t, 12, true));
            for d in &requests {
                self.person_row(ui, t, &format!("friend.req.{}", d.peer), &d.peer, &d.name, false);
            }
        }
    }

    /// A row with someone's picture, status and name; clicking opens the conversation.
    fn person_row(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, account: &str, name: &str, friend: bool) {
        let shown = if name.is_empty() { short(account) } else { name.to_owned() };
        let member = self.find_member(account).cloned();
        let hot = ui.hovered(id);
        {
            let _row = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(40.0)).direction(Direction::LeftToRight).padding(Padding::symmetric(6, 4)).child_gap(10).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
            let status = member.as_ref().and_then(|m| m.status);
            self.avatar_with_status(ui, t, &format!("{id}.avatar"), account, &shown, member.as_ref().and_then(|m| m.card.as_deref()), 30.0, status, if hot { t.hover } else { t.sidebar }, 15.0, 50);
            let _col = ui.element(&ElementDesc::new().id(format!("{id}.text")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).clip(Clip::horizontal()));
            ui.text(&shown, &text(t, 14, false));
            let sub = if !friend { "Wants to message you".to_owned() } else { member.as_ref().and_then(|m| m.card.as_ref()).map(|c| c.status_text.clone()).filter(|s| !s.is_empty()).or_else(|| status.map(|s| s.label().to_owned())).unwrap_or_else(|| "Offline".into()) };
            ui.text(&sub, &text(t, 11, true));
        }
        if ui.clicked(id) {
            self.act(Action::Go(Destination::Conversation(account.to_owned())));
        }
        if let Some(at) = self.right_click(ui, id) {
            let entries = self.person_entries(account);
            self.open_menu(at, entries);
        }
    }
}

/// The one hover box of the app: a heading and a few words about `target`, drawn while the caller finds the pointer on it. Every explanation of this kind goes
/// through here ([`tooltip`], [`tooltip_at`], [`tooltip_tinted`]); the (i) of the settings has the engine's own delayed tooltip, which places itself the same way.
///
/// It is placed from what it measures, so it is right on the first frame: as wide as its words up to [`TIP_MAX`] (and never wider than the window less the
/// margins, so a long one wraps at the screen's edges), under the target (above when asked, or when below does not fit) with its right edge on the target's,
/// then slid as far from every window edge as it needs to be to sit fully inside it.
pub(super) fn tooltip_tinted(ui: &mut Ui<'_>, t: &Theme, target: &str, head: &str, body: &str, above: bool, tint: Option<Rgba>) {
    const TIP_MAX: f32 = 280.0;
    const MARGIN: f32 = 8.0;
    const PAD: f32 = 10.0;
    const GAP: f32 = 4.0;
    let viewport = ui.viewport_size();
    let head_style = TextStyle { color: c(tint.unwrap_or(t.text)), font_size: 14, ..TextStyle::default() };
    let body_style = text(t, 12, true);
    // The widest it may be: its own limit, or what the window leaves.
    let limit = (TIP_MAX.min(viewport.x - 2.0 * MARGIN) - 2.0 * PAD).max(40.0);
    let widest = ui.measure_text(&head_style, head).x.max(if body.is_empty() { 0.0 } else { ui.measure_text(&body_style, body).x });
    let inner = (widest.ceil() + 2.0).clamp(40.0, limit);
    let body_h = if body.is_empty() { 0.0 } else { GAP + ui.measure_text_wrapped(&body_style, body, inner).y };
    let size = Vec2::new(inner + 2.0 * PAD, ui.measure_text_wrapped(&head_style, head, inner).y + body_h + 2.0 * PAD);
    let (at, extent) = ui.element_bounds(target).unwrap_or((ui.pointer_position(), Vec2::ZERO));
    let below = at.y + extent.y + 4.0;
    let over = at.y - size.y - 4.0;
    let fits_below = below + size.y <= viewport.y - MARGIN;
    let y = if above { if over >= MARGIN { over } else { below } } else if fits_below || over < MARGIN { below } else { over };
    let y = y.min(viewport.y - size.y - MARGIN).max(MARGIN);
    let x = (at.x + extent.x - size.x).min(viewport.x - size.x - MARGIN).max(MARGIN);
    let mut f = root_float(Vec2::new(x, y), UiLayer::Tooltip.z(0));
    f.capture_pointer = false;
    let _tip = ui.element(&ElementDesc::new().id(format!("{target}.tip")).width(Sizing::Fixed(size.x)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(PAD as u16)).child_gap(GAP as u16).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).border(Border::all(c(t.divider), 1)).floating(Some(f)));
    ui.text(head, &head_style);
    if !body.is_empty() {
        ui.text(body, &body_style);
    }
}

/// [`tooltip_tinted`] with the heading in the plain color, under the target.
pub(super) fn tooltip(ui: &mut Ui<'_>, t: &Theme, target: &str, head: &str, body: &str) {
    tooltip_tinted(ui, t, target, head, body, false, None);
}

/// [`tooltip`], above the target when `above`, for things at the bottom of the window.
pub(super) fn tooltip_at(ui: &mut Ui<'_>, t: &Theme, target: &str, head: &str, body: &str, above: bool) {
    tooltip_tinted(ui, t, target, head, body, above, None);
}

/// The size of a status dot and of the ring around it for a picture of `size`: whole, even pixels, so the circles have a pixel
/// at their centre and their edges fall on the pixel grid (fractional sizes blur one edge and make it look clipped).
pub(super) fn dot_metrics(size: f32) -> (f32, f32) {
    let dot = ((size * 0.30) / 2.0).round().max(4.0) * 2.0;
    (dot, dot + 6.0)
}

/// The status dot of the picture drawn by [`ClientView::avatar_box`] with the same `id`: a ring in `ring`'s color with the dot
/// in it, hanging 3 px past the picture's lower right so it overlaps the circle's edge. It is declared next to the picture's
/// box, not inside it, so it is not part of anything that picture is clipped to, and it takes no room, so it cannot move the
/// picture. Call it after the box (and anything the box sits in that clips) has closed.
pub(super) fn status_dot(ui: &mut Ui<'_>, t: &Theme, id: &str, size: f32, status: Option<Status>, ring: Rgba, z: i16) {
    let Some(status) = status.filter(|s| *s != Status::Invisible) else { return };
    let (dot, cut) = dot_metrics(size);
    let mut f = Floating::new(FloatTarget::Element(format!("{id}.box")));
    f.element_attach_point = AttachPoint::RightBottom;
    f.parent_attach_point = AttachPoint::RightBottom;
    f.offset = Vec2::new(3.0, 3.0);
    // Above whatever it sits in: a card is itself a floating layer, and the dot is drawn behind it if its own layer is lower.
    f.z_index = z;
    f.capture_pointer = false;
    let _ring = ui.element(&ElementDesc::new().id(format!("{id}.cut")).width(Sizing::Fixed(cut)).height(Sizing::Fixed(cut)).background(c(ring)).corner_radius(CornerRadius::all(cut / 2.0)).align(ChildAlignment::center()).floating(Some(f)));
    let _dot = ui.element(&ElementDesc::new().id(format!("{id}.dot")).width(Sizing::Fixed(dot)).height(Sizing::Fixed(dot)).background(c(status_color(t, status))).corner_radius(CornerRadius::all(dot / 2.0)));
}

/// A floating element whose top-left corner sits at `at` in the window, attached to the root so no ancestor clips or scrolls it.
/// Whether a card `height` tall opens under its button: when it fits under, else when it does not fit over either and there is more room under (it then fills that room).
fn opens_below(height: f32, below: f32, over: f32) -> bool {
    height <= below || (height > over && below >= over)
}

/// Where a dropdown card `height` tall goes against `button`, and the tallest it may be there.
///
/// Under the button when it fits there; if not, over it when it fits there; if it fits in neither, on the side with more room, as tall as that room (the caller makes
/// the card scroll within it), so every option can be reached without the window being made bigger. The card's left edge is on the button's.
pub(super) fn dropdown_float(ui: &Ui<'_>, button: &str, height: f32, z: i16) -> (Floating, f32) {
    const MARGIN: f32 = 8.0;
    const GAP: f32 = 4.0;
    let viewport = ui.viewport_size();
    let (at, extent) = ui.element_bounds(button).unwrap_or((Vec2::ZERO, Vec2::ZERO));
    let below = (viewport.y - (at.y + extent.y) - GAP - MARGIN).max(0.0);
    let over = (at.y - GAP - MARGIN).max(0.0);
    let go_below = opens_below(height, below, over);
    let mut floating = Floating::new(FloatTarget::Element(button.to_owned()));
    if go_below {
        floating.element_attach_point = AttachPoint::LeftTop;
        floating.parent_attach_point = AttachPoint::LeftBottom;
        floating.offset = Vec2::new(0.0, GAP);
    } else {
        floating.element_attach_point = AttachPoint::LeftBottom;
        floating.parent_attach_point = AttachPoint::LeftTop;
        floating.offset = Vec2::new(0.0, -GAP);
    }
    floating.z_index = z;
    (floating, if go_below { below } else { over }.max(64.0))
}

pub(super) fn root_float(at: Vec2, z: i16) -> Floating {
    let mut f = Floating::new(FloatTarget::Root);
    f.element_attach_point = AttachPoint::LeftTop;
    f.parent_attach_point = AttachPoint::LeftTop;
    f.offset = at;
    f.z_index = z;
    f
}

#[cfg(test)]
mod tests {
    use super::dot_metrics;

    #[test]
    fn status_dots_are_whole_even_pixels_and_their_ring_hangs_three_pixels_either_side() {
        for size in [30.0_f32, 32.0, 38.0, 48.0, 64.0, 72.0] {
            let (dot, cut) = dot_metrics(size);
            assert_eq!(dot % 2.0, 0.0, "{size}");
            assert_eq!(cut - dot, 6.0, "{size}");
            assert!(dot >= 8.0 && cut < size / 2.0 + 6.0, "{size}: dot {dot}, ring {cut}");
        }
    }
}

#[cfg(test)]
mod dropdown_tests {
    use super::opens_below;

    #[test]
    fn a_dropdown_opens_where_it_fits_and_else_where_there_is_more_room() {
        assert!(opens_below(200.0, 300.0, 100.0), "fits under: under");
        assert!(!opens_below(200.0, 100.0, 300.0), "does not fit under but fits over: over");
        assert!(opens_below(200.0, 150.0, 120.0), "fits in neither: the side with more room (under)");
        assert!(!opens_below(500.0, 120.0, 150.0), "fits in neither: the side with more room (over)");
        assert!(opens_below(100.0, 400.0, 400.0), "fits both: under, as usual");
    }
}

/// The smallest a thing to tap with a finger should be (UI units): a mouse can aim at less.
pub(super) const TOUCH_TARGET: f32 = 44.0;

impl ClientView {
    /// Once a frame: a finger dragging inside a scroll area scrolls it (with momentum), and whether a finger or a mouse is in use decides how big controls are.
    pub(super) fn touch_tend(&mut self, ui: &mut Ui<'_>) {
        if !self.inputs.touch_scroll_on {
            let mut scroll = ui.scroll_settings();
            scroll.touch_drag_scroll = true;
            ui.set_scroll_settings(&scroll);
            self.inputs.touch_scroll_on = true;
        }
        self.inputs.touch = ui.pointer_is_touch();
    }

    /// How tall a control is that is `mouse` tall with a mouse: at least a fingertip when a finger is in use.
    pub(super) fn tap_height(&self, mouse: f32) -> f32 {
        if self.inputs.touch { mouse.max(TOUCH_TARGET) } else { mouse }
    }
}
