//! Dragging channels and categories (the engine tracks the drag; this decides what a drop means and draws it).

use super::*;

/// Where a drop on a row would land, from where over the row the pointer is: a category takes another category before or after it and anything else into it; a channel takes
/// anything before or after it.
pub(super) fn drop_on_row(row: &LayoutSnap, dragged: LayoutKind, upper_half: bool) -> DropAt {
    let beside = || if upper_half { DropAt::Before(row.id.clone()) } else { DropAt::After(row.id.clone()) };
    match (row.kind, dragged) {
        (LayoutKind::Category, LayoutKind::Category) => beside(),
        (LayoutKind::Category, _) => DropAt::Into(row.id.clone()),
        (_, _) => beside(),
    }
}

/// A drag of one row of the list as it goes: what is dragged, the rows drawn this frame (for the markers), and where a drop would land now and where one just happened.
pub(super) struct ChannelDrag {
    pub dragged: Option<LayoutSnap>,
    pub active: bool,
    pub rows: Vec<(String, String)>,
    pub hint: Option<DropAt>,
    pub dropped: Option<DropAt>,
    /// Where the drop would land as of the last frame (drawn as highlighted on the row).
    pub shown: Option<DropAt>,
}

impl ChannelDrag {
    /// Starts looking at the drag (if one is running) over `entries`, the rows in the order they are drawn.
    pub(super) fn begin(ui: &Ui<'_>, entries: &[&LayoutSnap], shown: Option<DropAt>) -> Self {
        let drag = ui.drag();
        let dragged = drag.and_then(|d| entries.get(d.payload as usize)).map(|l| (*l).clone());
        Self { dragged, active: drag.is_some(), rows: Vec::new(), hint: None, dropped: None, shown }
    }

    /// Whether the category `id` is what a drop would go into.
    pub(super) fn drops_into(&self, id: &str) -> bool {
        matches!(&self.shown, Some(DropAt::Into(c)) if c == id)
    }

    /// Records where a drop would land (and that it happened), if it is a drop that is allowed.
    fn note(&mut self, allowed: Option<DropAt>, dropped: bool) {
        if let Some(at) = allowed {
            if dropped {
                self.dropped = Some(at.clone());
            }
            self.hint = Some(at);
        }
    }
}

impl ClientView {
    /// Makes a row draggable if it may be moved, and takes a drop onto it into account.
    pub(super) fn row_drag_and_drop(&mut self, ui: &mut Ui<'_>, g: &GuildSnap, drag: &mut ChannelDrag, l: &LayoutSnap, element: &str, index: usize) {
        if l.can_manage {
            ui.drag_source(element, index as u64);
        }
        let over = ui.drop_target(element);
        let Some(from) = drag.dragged.clone().filter(|_| over.over) else { return };
        let allowed = self.allowed_drop(g, &from.id, drop_on_row(l, from.kind, over.fraction.y < 0.5));
        drag.note(allowed, over.dropped);
    }

    /// The empty space below the last row is the end of the list.
    pub(super) fn tail_drop(&mut self, ui: &mut Ui<'_>, g: &GuildSnap, drag: &mut ChannelDrag) {
        {
            let _tail = ui.element(&ElementDesc::new().id("side.tail".into()).width(Sizing::Grow).height(Sizing::Grow));
        }
        let tail = ui.drop_target("side.tail");
        let Some(from) = drag.dragged.clone().filter(|_| tail.over) else { return };
        let allowed = self.allowed_drop(g, &from.id, DropAt::End);
        drag.note(allowed, tail.dropped);
    }

    /// Ends the frame of a drag: a drop that happened moves the channels, and while the drag goes the markers are drawn.
    pub(super) fn finish_drag(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, drag: ChannelDrag) {
        if let (Some(at), Some(from)) = (&drag.dropped, &drag.dragged)
            && let Some(moves) = layout::plan_move(&g.layout, &from.id, at)
        {
            self.cmd(Command::MoveChannels { guild: g.id.clone(), moves });
        }
        self.panels.last_hint = drag.hint.clone();
        if let (Some(d), Some(from)) = (ui.drag().filter(|d| !d.dropped), &drag.dragged) {
            self.drop_markers(ui, t, drag.hint.as_ref(), (from, d.position), &drag.rows);
        }
    }

    /// Whether this drop does anything and is one you are allowed to make (the server re-checks, but there is no point offering it).
    fn allowed_drop(&self, g: &GuildSnap, dragged: &str, at: DropAt) -> Option<DropAt> {
        let plan = layout::plan_move(&g.layout, dragged, &at)?;
        let (_, parent, _) = plan.iter().find(|(id, _, _)| id == dragged)?;
        let may = match parent {
            Some(p) => g.layout.iter().find(|l| l.id == *p).is_some_and(|l| l.can_manage),
            None => g.can_make_channels(),
        };
        may.then_some(at)
    }

    /// The insertion line or highlighted category, and the name following the pointer.
    fn drop_markers(&mut self, ui: &mut Ui<'_>, t: &Theme, hint: Option<&DropAt>, (drag, pointer): (&LayoutSnap, Vec2), rows: &[(String, String)]) {
        let row_element = |id: &str| rows.iter().find(|(r, _)| r == id).map(|(_, e)| e.clone());
        let bar = |ui: &mut Ui<'_>, x: f32, y: f32, w: f32| {
            let floating = Floating { offset: Vec2::new(x, y), capture_pointer: false, ..root_float(Vec2::ZERO, UiLayer::Drag.z(0)) };
            let _b = ui.element(&ElementDesc::new().id("drop.bar".into()).width(Sizing::Fixed(w)).height(Sizing::Fixed(3.0)).background(c(t.accent)).corner_radius(CornerRadius::all(2.0)).floating(Some(floating)));
        };
        match hint {
            Some(DropAt::Before(id) | DropAt::After(id)) => {
                if let Some((p, s)) = row_element(id).and_then(|e| ui.element_bounds(&e)) {
                    let y = if matches!(hint, Some(DropAt::Before(_))) { p.y - 1.0 } else { p.y + s.y - 1.0 };
                    bar(ui, p.x, y, s.x);
                }
            }
            Some(DropAt::End) => {
                if let Some((p, s)) = rows.last().and_then(|(_, e)| ui.element_bounds(e)) {
                    bar(ui, p.x, p.y + s.y + 1.0, s.x);
                }
            }
            _ => {}
        }
        let floating = Floating { offset: pointer + Vec2::new(14.0, 10.0), capture_pointer: false, ..root_float(Vec2::ZERO, UiLayer::Drag.z(1)) };
        let _ghost = ui.element(&ElementDesc::new().id("drag.ghost".into()).width(Sizing::Fit).height(Sizing::Fixed(28.0)).padding(Padding::symmetric(10, 0)).background(c(t.raised)).corner_radius(CornerRadius::all(6.0)).border(Border::all(c(t.accent), 1)).align(ChildAlignment::center()).floating(Some(floating)));
        let label = match drag.kind {
            LayoutKind::Category => drag.name.to_uppercase(),
            LayoutKind::Voice | LayoutKind::Text => drag.name.clone(),
        };
        ui.text(&label, &text(t, 13, false));
    }
}
