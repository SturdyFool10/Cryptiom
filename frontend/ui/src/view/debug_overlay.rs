//! Debug overlays, switched on in Settings, Advanced: an FPS counter and a live per-pass frame graph, ported from the Vertex launcher's. Both float
//! over the window without taking the pointer. The pass times come from the engine's last completed frame (CPU always, GPU where the device
//! supports timestamp queries), so they trail what is on screen by a frame or two. Also the Ctrl+Shift+D shortcut for the engine's layout inspector.

use std::collections::VecDeque;
use std::time::Instant;

use sturdy::diagnostics::FrameTimings;
use sturdy::ui::ElementScope;

use super::*;

use cryptiom_constants::frontend::ui::view::debug_overlay::HISTORY;
use cryptiom_constants::frontend::ui::view::debug_overlay::BUDGET_MS;
use cryptiom_constants::frontend::ui::view::debug_overlay::PANEL_WIDTH;
use cryptiom_constants::frontend::ui::view::debug_overlay::MARGIN;
use cryptiom_constants::frontend::ui::view::debug_overlay::HISTORY_HEIGHT;
use cryptiom_constants::frontend::ui::view::debug_overlay::BAR_WIDTH;
use cryptiom_constants::frontend::ui::view::debug_overlay::BAR_HEIGHT;
use cryptiom_constants::frontend::ui::view::debug_overlay::MAX_ROWS;
use cryptiom_constants::frontend::ui::view::debug_overlay::TIMINGS_REFRESH_SECONDS;

pub(super) struct DebugOverlay {
    /// Milliseconds between frames, newest last.
    frame_ms: VecDeque<f32>,
    last_frame: Instant,
    window_id: Option<u64>,
    timings: FrameTimings,
    since_timings: f32,
    inspector_open: bool,
}

impl Default for DebugOverlay {
    fn default() -> Self {
        Self { frame_ms: VecDeque::new(), last_frame: Instant::now(), window_id: None, timings: FrameTimings::default(), since_timings: 0.0, inspector_open: false }
    }
}

impl DebugOverlay {
    /// Records this frame's time and draws whichever overlays the settings ask for.
    pub(super) fn show(&mut self, ui: &mut Ui<'_>, t: &Theme, settings: &cryptiom_client_model::graphics::GraphicsSettings) {
        let now = Instant::now();
        let delta_seconds = now.duration_since(self.last_frame).as_secs_f32().min(0.25);
        self.last_frame = now;
        self.inspector_shortcut(ui, settings.layout_inspector_shortcut);
        if delta_seconds > 0.0 {
            if self.frame_ms.len() == HISTORY {
                self.frame_ms.pop_front();
            }
            self.frame_ms.push_back(delta_seconds * 1000.0);
        }
        let (fps, graph) = (settings.debug_fps_counter, settings.debug_framegraph);
        if !fps && !graph {
            return;
        }
        if graph {
            self.refresh_timings(ui, delta_seconds);
        }
        let mut at = Floating::new(FloatTarget::Root);
        at.element_attach_point = AttachPoint::LeftTop;
        at.parent_attach_point = AttachPoint::LeftTop;
        at.offset = Vec2::new(MARGIN, crate::chrome::BAR_HEIGHT + MARGIN);
        at.z_index = 1400;
        // Look, don't touch: whatever is underneath stays clickable.
        at.capture_pointer = false;
        let _column = ui.element(&ElementDesc::new().id("debug-overlay".into()).width(Sizing::Fixed(PANEL_WIDTH)).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(6).floating(Some(at)));
        if fps {
            self.fps_card(ui, t);
        }
        if graph {
            self.graph_card(ui, t);
        }
        // Frames keep coming while a readout is on, or it would freeze between interactions.
        ui.engine().request_redraw();
    }

    /// Ctrl+Shift+D opens and closes the layout inspector, when the setting allows it. The engine only knows whether it is on; how it is opened is up
    /// to the application. The inspector's own close button is followed back into `inspector_open`.
    fn inspector_shortcut(&mut self, ui: &mut Ui<'_>, allowed: bool) {
        let engine_on = sturdy::ui::debug_view();
        if self.inspector_open && !engine_on {
            // It was on and the engine turned it off: the person pressed its close button.
            self.inspector_open = false;
        }
        let (pressed, modifiers) = {
            let engine = ui.engine();
            let input = engine.input();
            (input.key_just_pressed(Key::D), input.modifiers())
        };
        if allowed && pressed && modifiers.control && modifiers.shift {
            self.inspector_open = !self.inspector_open;
        }
        if !allowed {
            self.inspector_open = false;
        }
        if self.inspector_open != sturdy::ui::debug_view() {
            sturdy::ui::set_debug_view(self.inspector_open);
        }
    }

    fn refresh_timings(&mut self, ui: &mut Ui<'_>, delta_seconds: f32) {
        self.since_timings += delta_seconds;
        if self.since_timings < TIMINGS_REFRESH_SECONDS && self.timings.has_data {
            return;
        }
        self.since_timings = 0.0;
        let mut engine = ui.engine();
        let diagnostics = engine.diagnostics();
        if self.window_id.is_none() {
            self.window_id = diagnostics.primary_window().map(|window| window.window_id);
        }
        if let Some(window_id) = self.window_id {
            self.timings = diagnostics.frame_timings(window_id);
        }
    }

    /// Frames per second over the history, the latest frame time, and the slowest frame in the history.
    fn stats(&self) -> Option<(f32, f32, f32)> {
        let latest = *self.frame_ms.back()?;
        let total: f32 = self.frame_ms.iter().sum();
        let worst = self.frame_ms.iter().copied().fold(0.0, f32::max);
        Some((self.frame_ms.len() as f32 * 1000.0 / total.max(0.001), latest, worst))
    }

    fn card(ui: &mut Ui<'_>, t: &Theme, id: &str) -> ElementScope {
        ui.element(&ElementDesc::new().id(id.into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(4).padding(Padding::all(8)).background(Vec4::new(t.rail[0], t.rail[1], t.rail[2], 0.88)).corner_radius(CornerRadius::all(8.0)).border(Border::all(c(t.divider), 1)))
    }

    fn fps_card(&self, ui: &mut Ui<'_>, t: &Theme) {
        let _card = Self::card(ui, t, "debug-overlay.fps");
        match self.stats() {
            Some((fps, latest, worst)) => {
                ui.text(&format!("{fps:.0} FPS"), &text(t, 14, false));
                ui.text(&format!("{latest:.2} ms frame  ·  {worst:.1} ms worst of {}", self.frame_ms.len()), &text(t, 12, true));
            }
            None => {
                ui.text("Measuring...", &text(t, 12, true));
            }
        }
    }

    fn graph_card(&self, ui: &mut Ui<'_>, t: &Theme) {
        let _card = Self::card(ui, t, "debug-overlay.graph");
        ui.text("Frame graph", &text(t, 14, false));
        self.history_strip(ui, t);
        if !self.timings.has_data {
            ui.text("Waiting for the engine's first timings...", &text(t, 12, true));
            return;
        }
        pass_list(ui, t, "GPU passes", &self.timings.gpu_passes, "No GPU timings: this device has no timestamp queries.");
        pass_list(ui, t, "CPU passes", &self.timings.cpu_passes, "No CPU pass timings.");
        pass_list(ui, t, "CPU stages", &self.timings.cpu_stages, "No CPU stage timings.");
    }

    /// One bar per recent frame, tall for slow ones, over a line at the 60 Hz budget.
    fn history_strip(&self, ui: &mut Ui<'_>, t: &Theme) {
        // The strip's top is twice the budget unless a frame was slower than that.
        let ceiling = self.frame_ms.iter().copied().fold(BUDGET_MS * 2.0, f32::max);
        let bar_width = (PANEL_WIDTH - 18.0) / HISTORY as f32;
        let _strip = ui.element(&ElementDesc::new().id("debug-overlay.strip".into()).width(Sizing::Grow).height(Sizing::Fixed(HISTORY_HEIGHT)).direction(Direction::LeftToRight).align(ChildAlignment::new(AlignX::Right, AlignY::Bottom)).background(Vec4::new(t.surface[0], t.surface[1], t.surface[2], 0.35)).corner_radius(CornerRadius::all(4.0)));
        for (i, ms) in self.frame_ms.iter().enumerate() {
            let color = if *ms <= BUDGET_MS { t.accent } else if *ms <= BUDGET_MS * 2.0 { t.warning } else { t.danger };
            drop(ui.element(&ElementDesc::new().id(format!("debug-overlay.bar.{i}")).width(Sizing::Fixed(bar_width)).height(Sizing::Fixed((ms / ceiling * HISTORY_HEIGHT).clamp(1.0, HISTORY_HEIGHT))).background(c(color))));
        }
        // The budget line, floated over the strip at the height one 60 Hz frame reaches.
        let mut at = Floating::new(FloatTarget::Parent);
        at.element_attach_point = AttachPoint::LeftBottom;
        at.parent_attach_point = AttachPoint::LeftBottom;
        at.offset = Vec2::new(0.0, -(BUDGET_MS / ceiling * HISTORY_HEIGHT));
        at.z_index = 1401;
        at.capture_pointer = false;
        drop(ui.element(&ElementDesc::new().id("debug-overlay.budget".into()).width(Sizing::Grow).height(Sizing::Fixed(1.0)).background(Vec4::new(1.0, 1.0, 1.0, 0.45)).floating(Some(at))));
    }
}

/// A titled list of passes with a bar each, scaled so the 60 Hz budget is a full bar (longer passes overflow to full).
fn pass_list(ui: &mut Ui<'_>, t: &Theme, title: &str, passes: &[(String, f64)], empty: &str) {
    let total: f64 = passes.iter().map(|(_, ms)| ms).sum();
    ui.text(&if passes.is_empty() { title.to_owned() } else { format!("{title}  ({total:.2} ms)") }, &text(t, 12, true));
    if passes.is_empty() {
        ui.text(empty, &text(t, 12, true));
        return;
    }
    for (i, (name, ms)) in passes.iter().take(MAX_ROWS).enumerate() {
        row(ui, t, &format!("{title}.{i}"), name, *ms);
    }
    if passes.len() > MAX_ROWS {
        let rest: f64 = passes[MAX_ROWS..].iter().map(|(_, ms)| ms).sum();
        row(ui, t, &format!("{title}.more"), &format!("{} more", passes.len() - MAX_ROWS), rest);
    }
}

fn row(ui: &mut Ui<'_>, t: &Theme, id: &str, name: &str, ms: f64) {
    let _row = ui.element(&ElementDesc::new().id(format!("debug-overlay.row.{id}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
    {
        let _name = ui.element(&ElementDesc::new().id(format!("debug-overlay.name.{id}")).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
        ui.text(name, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 13, false) });
    }
    let fraction = (ms as f32 / BUDGET_MS).clamp(0.0, 1.0);
    let color = if ms as f32 > BUDGET_MS * 0.5 { t.danger } else if ms as f32 > BUDGET_MS * 0.15 { t.warning } else { t.accent };
    {
        let _track = ui.element(&ElementDesc::new().id(format!("debug-overlay.track.{id}")).width(Sizing::Fixed(BAR_WIDTH)).height(Sizing::Fixed(BAR_HEIGHT)).background(Vec4::new(t.surface[0], t.surface[1], t.surface[2], 0.5)).corner_radius(CornerRadius::all(3.0)));
        drop(ui.element(&ElementDesc::new().id(format!("debug-overlay.fill.{id}")).width(Sizing::Fixed((BAR_WIDTH * fraction).max(1.0))).height(Sizing::Fixed(BAR_HEIGHT)).background(c(color)).corner_radius(CornerRadius::all(3.0))));
    }
    ui.text(&format!("{ms:>6.2}"), &text(t, 12, true));
}
