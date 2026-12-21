//! The theme picker: a dropdown with a search box (so hundreds of themes stay easy to get through), and the themes folder it reads.

use super::typography::open_folder;

/// What a job on the themes folder found.
pub(super) struct ThemeWork {
    pub(super) notice: Option<String>,
    pub(super) themes: Option<Vec<Theme>>,
    /// A theme from the editor was written: the editor closes.
    pub(super) saved_from_editor: bool,
}
use super::*;

use constants::frontend::ui::view::themes::ROW;
use constants::frontend::ui::view::themes::CARD_SQUARE;
use constants::frontend::ui::view::themes::LIST_HEIGHT;
use constants::frontend::ui::view::themes::DROP_WIDTH;

impl ClientView {
    /// The body of the Theme group: the dropdown and the buttons for the themes folder.
    pub(super) fn theme_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        if self.pages.theme_editor.is_some() {
            self.theme_editor_body(ui, t);
            return;
        }
        ui.text("Themes are all free. The choice is kept on this computer. Gradient themes show a gradient behind the window.", &text(t, 13, true));
        let hot = ui.hovered("theme.drop");
        {
            let _button = ui.element(&ElementDesc::new().id("theme.drop".into()).width(Sizing::Fixed(DROP_WIDTH)).height(Sizing::Fixed(38.0)).direction(Direction::LeftToRight).child_gap(8).padding(Padding::symmetric(12, 0)).background(c(if hot { t.hover } else { t.raised })).border(Border::all(c(if self.pages.theme_menu { t.accent } else { t.divider }), 1)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
            self.theme_swatch(ui, "theme.drop.swatch", &self.theme.clone(), 26.0);
            {
                let _name = ui.element(&ElementDesc::new().id("theme.drop.name".into()).width(Sizing::Grow).height(Sizing::Fit));
                ui.text(&self.theme.name, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 14, false) });
            }
            self.icons.draw(ui, "theme.drop.chevron", if self.pages.theme_menu { Icon::ChevronDown } else { Icon::ChevronRight }, t.text_muted, 16.0);
        }
        if ui.clicked("theme.drop") {
            self.pages.theme_menu = !self.pages.theme_menu;
            if self.pages.theme_menu {
                self.clear("theme.search");
                // Typing goes to the search box at once.
                self.inputs.fields.entry("theme.search".to_owned()).or_default().set_focused(true);
            }
        }
        if self.pages.theme_menu {
            self.theme_list(ui, t);
        }
        let mine = self.appearance.themes.len().saturating_sub(client_model::theme::builtin().len());
        ui.text(&format!("{} themes, {mine} of them yours.", self.appearance.themes.len()), &text(t, 12, true));
        if let Some(dir) = text_settings::themes_dir() {
            ui.text(&format!("Your own themes go in {} as .json files, one theme each.", dir.display()), &text(t, 12, true));
        }
        let (customize, fresh) = {
            let _row = ui.element(&ElementDesc::new().id("theme.make".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            (button(ui, t, "theme.customize", "Customize this theme", true), button(ui, t, "theme.new", "New custom theme", false))
        };
        if customize || fresh {
            self.start_theme_editor(customize);
        }
        let (open, reload, save) = {
            let _row = ui.element(&ElementDesc::new().id("theme.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            (button(ui, t, "theme.folder", "Open themes folder", false), button(ui, t, "theme.reload", "Reload themes", false), button(ui, t, "theme.export", "Save this theme to the folder", false))
        };
        if open {
            // Making the folder and starting the file manager both happen off the window thread; a failure comes back as a notice.
            self.notice_jobs.push(exec::job(|| {
                text_settings::themes_dir()
                    .ok_or_else(|| "there is no configuration folder on this computer".to_owned())
                    .and_then(|dir| {
                        std::fs::create_dir_all(&dir).map_err(|e| format!("could not make the themes folder: {e}"))?;
                        open_folder(&dir)
                    })
                    .err()
            }));
        }
        if reload {
            self.start_themes_job(None);
        }
        if save {
            self.start_themes_job(Some((self.theme.as_ref().clone(), false)));
        }
    }

    /// Reads the themes folder again, after writing `export` into it first if there is one (the theme, and whether it came from the editor, which closes
    /// when the theme is saved). Runs off the window thread; `jobs_tick` takes the answer. One at a time.
    pub(super) fn start_themes_job(&mut self, export: Option<(Theme, bool)>) {
        if self.pages.themes_job.is_some() {
            return;
        }
        self.pages.themes_job = Some(exec::job(move || match export {
            Some((theme, from_editor)) => match text_settings::export_theme(&theme) {
                Ok(file) => ThemeWork { notice: Some(format!("Saved the theme to {}", file.display())), themes: Some(text_settings::load_themes()), saved_from_editor: from_editor },
                Err(e) => ThemeWork { notice: Some(e), themes: None, saved_from_editor: false },
            },
            None => ThemeWork { notice: None, themes: Some(text_settings::load_themes()), saved_from_editor: false },
        }));
    }

    /// A square showing what a theme looks like, as Discord's gradient theme cards do: the whole gradient for a gradient theme, and for a plain
    /// one the rail, content and sidebar colors with the accent along the bottom.
    fn theme_swatch(&mut self, ui: &mut Ui<'_>, id: &str, theme: &Theme, size: f32) {
        let effect = self.swatch_effect(theme);
        let _swatch = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(size)).height(Sizing::Fixed(size)).direction(Direction::TopToBottom).corner_radius(CornerRadius::all(size / 7.0)).border(Border::all(c(self.theme.divider), 1)).clip(Clip { follow_corners: true, ..Clip::vertical() }));
        if let Some(effect) = effect {
            gradient_fill(ui, &format!("{id}.gradient"), &effect, 0);
            return;
        }
        let p = &theme.palette;
        {
            let _top = ui.element(&ElementDesc::new().id(format!("{id}.top")).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::LeftToRight));
            for (i, color) in [p.bg_dark, p.bg, p.bg_light].into_iter().enumerate() {
                let _part = ui.element(&ElementDesc::new().id(format!("{id}.{i}")).width(Sizing::Grow).height(Sizing::Grow).background(c(color.to_rgba())));
            }
        }
        let _accent = ui.element(&ElementDesc::new().id(format!("{id}.accent")).width(Sizing::Grow).height(Sizing::Fixed((size / 4.0).round())).background(c(p.primary.to_rgba())));
    }

    /// The engine effect that draws a gradient theme's gradient on its card (made once per theme, again if the theme's gradient changes).
    fn swatch_effect(&mut self, theme: &Theme) -> Option<sturdy::ui_effects::UiEffect> {
        let g = theme.gradient.as_ref()?;
        if let Some((made_for, effect)) = self.appearance.theme_effects.get(&theme.name) {
            if made_for.colors == g.colors && made_for.angle == g.angle {
                return Some(effect.clone());
            }
        }
        match gradient_effect(g, 100) {
            Ok(effect) => {
                self.appearance.theme_effects.insert(theme.name.clone(), (g.clone(), effect.clone()));
                Some(effect)
            }
            Err(e) => {
                tracing::warn!(error = %e, theme = %theme.name, "could not make a theme card's gradient");
                None
            }
        }
    }

    /// The open dropdown: a search box and the themes whose names have what was typed, only the rows in view drawn.
    fn theme_list(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        if ui.clicked_outside("theme.pop") && !ui.hovered("theme.drop") {
            self.pages.theme_menu = false;
            return;
        }
        let query = self.value("theme.search").trim().to_lowercase();
        let shown: Vec<usize> = (0..self.appearance.themes.len()).filter(|&i| query.is_empty() || self.appearance.themes[i].name.to_lowercase().contains(&query)).collect();
        let mut chosen: Option<usize> = None;
        // The card is its padding, the search box and the list; the list shrinks (and scrolls) when the window has no room for all of it.
        let list_wanted = LIST_HEIGHT.min(shown.len().max(1) as f32 * ROW);
        let (floating, room) = super::layout::dropdown_float(ui, "theme.drop", list_wanted + 70.0, UiLayer::Dropdown.z(10));
        let list_height = list_wanted.min((room - 70.0).max(ROW));
        {
            let _card = ui.element(&ElementDesc::new().id("theme.pop".into()).width(Sizing::Fixed(DROP_WIDTH)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(8)).child_gap(6).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).border(Border::all(c(t.divider), 1)).floating(Some(floating)));
            if self.field(ui, t, "theme.search", "Search themes", false) && shown.len() == 1 {
                // Enter takes the only theme left.
                chosen = Some(shown[0]);
            }
            {
                let _list = ui.element(&ElementDesc::new().id("theme.list".into()).width(Sizing::Grow).height(Sizing::Fixed(list_height)).direction(Direction::TopToBottom).clip(Clip::vertical()));
                let offset = ui.scroll_metrics("theme.list").map_or(0.0, |m| -m.offset.y);
                let first = ((offset / ROW).floor().max(0.0) as usize).saturating_sub(2).min(shown.len());
                let last = (first + (LIST_HEIGHT / ROW).ceil() as usize + 5).min(shown.len());
                if first > 0 {
                    let _top = ui.element(&ElementDesc::new().id("theme.top".into()).width(Sizing::Grow).height(Sizing::Fixed(first as f32 * ROW)));
                }
                for &i in &shown[first..last] {
                    let id = format!("theme.row.{i}");
                    let (on, hot) = (self.appearance.themes[i].name == self.theme.name, ui.hovered(&id));
                    {
                        let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(ROW)).direction(Direction::LeftToRight).child_gap(10).padding(Padding::symmetric(8, 6)).background(c(if on { t.selected } else if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
                        let theme = self.appearance.themes[i].clone();
                        self.theme_swatch(ui, &format!("{id}.swatch"), &theme, CARD_SQUARE);
                        {
                            let _words = ui.element(&ElementDesc::new().id(format!("{id}.words")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2));
                            ui.text(&theme.name, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 14, false) });
                            let kind = theme.gradient.as_ref().map_or_else(|| "Plain colors".to_owned(), |g| format!("Gradient, {} colors", g.colors.len()));
                            ui.text(&kind, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 12, true) });
                        }
                    }
                    if ui.clicked(&id) {
                        chosen = Some(i);
                    }
                }
                if last < shown.len() {
                    let _bottom = ui.element(&ElementDesc::new().id("theme.bottom".into()).width(Sizing::Grow).height(Sizing::Fixed((shown.len() - last) as f32 * ROW)));
                }
            }
            if shown.is_empty() {
                ui.text("No theme has that name.", &text(t, 13, true));
            }
        }
        if let Some(i) = chosen {
            let theme = self.appearance.themes[i].clone();
            // One atomic switch for every thread; the frame after this one draws with it.
            client_model::theme::store().set(theme.clone());
            self.theme = std::sync::Arc::new(theme);
            self.pages.theme_menu = false;
            self.clear("theme.search");
            self.save_settings();
        }
    }
}
