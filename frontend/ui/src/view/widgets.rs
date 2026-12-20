//! Buttons, icons and rows the screens are made of.

use super::*;

/// Icons rasterised once per color. The files draw with `currentColor`, so each tint is its own asset.
#[derive(Default)]
pub(super) struct Icons {
    pub(super) handles: HashMap<String, RendererTextureHandle>,
}

impl Icons {
    /// Draws `icon` in `color` at `size` logical pixels. Returns false if it could not be loaded (the caller then
    /// shows a text label instead).
    pub(super) fn draw(&mut self, ui: &mut Ui<'_>, id: &str, icon: Icon, color: Rgba, size: f32) -> bool {
        self.draw_turned(ui, id, icon, color, size, 0)
    }

    /// Like [`draw`](Self::draw), turned clockwise by `degrees`: the same drawing, wrapped in a rotation when it is rasterised (one raster for each color, size and turn), not a
    /// second file.
    pub(super) fn draw_turned(&mut self, ui: &mut Ui<'_>, id: &str, icon: Icon, color: Rgba, size: f32, degrees: u16) -> bool {
        let rgb = [(color[0] * 255.0).round() as u8, (color[1] * 255.0).round() as u8, (color[2] * 255.0).round() as u8];
        // One raster per color and size: an icon first drawn small would otherwise be stretched when drawn larger elsewhere.
        let name = format!("{}@{}", icon.turned_name(rgb, degrees), size.round() as u32);
        let handle = match self.handles.get(&name) {
            Some(h) => *h,
            // Rasterised at twice the drawn size so it stays crisp on high-density screens.
            None => match ui.load_svg_data(&name, icon.turned(rgb, degrees).as_bytes(), size * 2.0) {
                Ok(h) => {
                    self.handles.insert(name, h);
                    h
                }
                Err(e) => {
                    tracing::warn!(icon = icon.name(), error = %e, "could not load an icon");
                    return false;
                }
            },
        };
        ui.svg(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(size)).height(Sizing::Fixed(size)), handle);
        true
    }
}

/// A title bar button: wide, flush with the bar, red when it is the close button and hovered.
pub(super) fn window_button(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, icon: Icon, is_close: bool) -> bool {
    let hot = ui.hovered(id);
    let bg = if hot && is_close { t.danger } else if hot { t.hover } else { Rgba::default() };
    let fg = if hot && is_close { [1.0, 1.0, 1.0, 1.0] } else { t.text };
    {
        let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(chrome::BUTTON_WIDTH)).height(Sizing::Grow).background(c(bg)).align(ChildAlignment::center()).cursor(sturdy::ui::Cursor::Default));
        icons.draw(ui, &format!("{id}.icon"), icon, fg, 16.0);
    }
    ui.clicked(id)
}

/// A square button showing only an icon.
pub(super) fn icon_button(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, icon: Icon, label: &str, active: bool) -> bool {
    let hot = ui.hovered(id);
    let bg = if active { t.accent } else if hot { t.hover } else { t.surface };
    let fg = if active { t.accent_text } else { t.text };
    {
        let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(34.0)).height(Sizing::Fixed(34.0)).background(c(bg)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
        if !icons.draw(ui, &format!("{id}.icon"), icon, fg, 20.0) {
            ui.text(label, &TextStyle { color: c(fg), font_size: 12, ..TextStyle::default() });
        }
    }
    ui.clicked(id)
}

/// A small icon button for a message's control bar; the delete one turns red under the pointer.
pub(super) fn tool_button(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, icon: Icon, danger: bool) -> bool {
    let hot = ui.hovered(id);
    let (bg, fg) = if hot && danger { (t.danger, [1.0, 1.0, 1.0, 1.0]) } else if hot { (t.hover, t.text) } else { (Rgba::default(), t.text_muted) };
    {
        let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(26.0)).height(Sizing::Fixed(26.0)).background(c(bg)).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::center()).cursor(HAND));
        icons.draw(ui, &format!("{id}.icon"), icon, fg, 16.0);
    }
    ui.clicked(id)
}

/// A rail button: a rounded square that squares off further when selected or hovered.
#[allow(clippy::too_many_arguments)] // one call per rail slot; a struct would only move the arguments
pub(super) fn rail_button(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, label: &str, icon: Option<Icon>, selected: bool, accent: bool) -> bool {
    let hovered = ui.hovered(id);
    let bg = if accent && hovered { t.success } else if selected { t.accent } else if hovered { t.hover } else { t.raised };
    let fg = if selected { t.accent_text } else { t.text };
    {
        let _b = ui.element(
            &ElementDesc::new()
                .id(id.to_owned())
                .width(Sizing::Fixed(ICON))
                .height(Sizing::Fixed(ICON))
                .background(c(bg))
                .corner_radius(CornerRadius::all(layout::glide(ui, &format!("{id}.corner"), if selected || hovered { 16.0 } else { ICON / 2.0 })))
                .align(ChildAlignment::center())
                .cursor(HAND),
        );
        let drawn = icon.is_some_and(|i| icons.draw(ui, &format!("{id}.icon"), i, fg, 26.0));
        if !drawn {
            ui.text(label, &TextStyle { color: c(fg), font_size: 14, ..TextStyle::default() });
        }
    }
    ui.clicked(id)
}

pub(super) fn kind_heading(k: HitKind) -> &'static str {
    match k {
        HitKind::Server => "SERVERS",
        HitKind::Channel => "CHANNELS",
        HitKind::Person => "PEOPLE",
        HitKind::Conversation => "CONVERSATIONS",
        HitKind::Message => "MESSAGES",
    }
}

pub(super) fn list_row(ui: &mut Ui<'_>, t: &Theme, id: &str, label: &str, selected: bool) -> bool {
    let hot = ui.hovered(id);
    {
        let _r = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(32.0)).padding(Padding::symmetric(8, 0)).background(c(if selected { t.selected } else if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
        ui.text(label, &text(t, 15, false));
    }
    ui.clicked(id)
}

pub(super) fn hit_row(ui: &mut Ui<'_>, t: &Theme, id: &str, h: &Hit, selected: bool) -> bool {
    let hot = ui.hovered(id);
    {
        let _r = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(44.0)).direction(Direction::TopToBottom).padding(Padding::symmetric(8, 4)).background(c(if selected { t.selected } else if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(4.0)).clip(Clip::horizontal()).cursor(HAND));
        // One line each, cut off at the edge: a long message must not grow the row.
        ui.text(&h.title, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 15, false) });
        ui.text(&h.subtitle, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 12, true) });
    }
    ui.clicked(id)
}

pub(super) fn button(ui: &mut Ui<'_>, t: &Theme, id: &str, label: &str, primary: bool) -> bool {
    let hot = ui.hovered(id);
    let bg = if primary { if hot { t.success } else { t.accent } } else if hot { t.hover } else { t.surface };
    let fg = if primary { t.accent_text } else { t.text };
    {
        let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fit).height(Sizing::Fixed(34.0)).padding(Padding::symmetric(16, 0)).background(c(bg)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
        ui.text(label, &TextStyle { color: c(fg), font_size: 14, ..TextStyle::default() });
    }
    ui.clicked(id)
}

/// A smaller [`button`]: for a row of several that has to fit a narrow card (the timeout choices on a person's card).
pub(super) fn chip_button(ui: &mut Ui<'_>, t: &Theme, id: &str, label: &str, primary: bool) -> bool {
    let hot = ui.hovered(id);
    let bg = if primary { if hot { t.success } else { t.accent } } else if hot { t.hover } else { t.surface };
    let fg = if primary { t.accent_text } else { t.text };
    {
        let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fit).height(Sizing::Fixed(28.0)).padding(Padding::symmetric(8, 0)).background(c(bg)).corner_radius(CornerRadius::all(5.0)).align(ChildAlignment::center()).cursor(HAND));
        ui.text(label, &TextStyle { color: c(fg), font_size: 12, ..TextStyle::default() });
    }
    ui.clicked(id)
}
