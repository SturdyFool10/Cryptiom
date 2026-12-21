//! The voice screen: everyone in a call as a tile, like Discord's. A person with no camera on is their picture on a color taken from it; a camera is the picture it
//! sends, in a tile of the camera's own shape; a person who is live has a second tile for their stream. Tiles are 16:9 unless a picture says otherwise.

use super::*;

/// A tile that no picture says the shape of.
const DEFAULT_ASPECT: f32 = 16.0 / 9.0;
const GAP: f32 = 12.0;
const TALLEST: f32 = 360.0;
const SHORTEST: f32 = 60.0;

/// What a tile shows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TileKind {
    /// Their picture on a color from it.
    Person,
    /// Their camera.
    Camera,
    /// What they are streaming (a game): there is nothing to show of it yet, so it waits.
    Stream,
}

struct Tile {
    id: String,
    kind: TileKind,
    aspect: f32,
    participant: client_model::app::ParticipantSnap,
}

/// The color of a picture on average, from a small copy of it.
pub(super) fn avatar_tint(bytes: &[u8]) -> Option<[f32; 3]> {
    let small = image::load_from_memory(bytes).ok()?.thumbnail(16, 16).to_rgba8();
    let (mut sum, mut n) = ([0.0f32; 3], 0.0f32);
    for px in small.pixels().filter(|p| p.0[3] > 16) {
        for (s, v) in sum.iter_mut().zip(px.0) {
            *s += f32::from(v) / 255.0;
        }
        n += 1.0;
    }
    (n > 0.0).then(|| sum.map(|s| s / n))
}

/// What a stream's pictures are called among the faces of a call, before the account (a camera's are called by the account alone). Nothing sends them yet.
pub const STREAM_PREFIX: &str = "stream.";

impl ClientView {
    /// The voice screen of the call this device is in is what the person is looking at.
    pub(super) fn looking_at_call_screen(&self) -> bool {
        let on_server = matches!(self.shell.here, Destination::Server(_) | Destination::Channel { .. });
        on_server && self.calls.call.as_ref().is_some_and(|c| self.calls.voice_screen.as_ref().is_some_and(|(g, ch)| *g == c.guild && *ch == c.channel))
    }

    /// Opens the voice screen of a channel.
    pub(super) fn open_voice_screen(&mut self, guild: String, channel: String) {
        self.calls.voice_screen = Some((guild, channel));
    }

    /// The tiles of a channel's call, in the order of the call: each person's, then their stream's if they are live.
    fn call_tiles(&self, people: &[client_model::app::ParticipantSnap]) -> Vec<Tile> {
        let mut tiles = vec![];
        for p in people {
            let shape = |key: &str| self.camera.faces.get(key).and_then(|f| f.texture_size()).map(|(w, h)| w / h.max(1.0));
            let camera = p.camera.then(|| shape(&p.account)).flatten();
            tiles.push(Tile { id: format!("vc.tile.{}", p.account), kind: if camera.is_some() { TileKind::Camera } else { TileKind::Person }, aspect: camera.unwrap_or(DEFAULT_ASPECT), participant: p.clone() });
            if p.live {
                let aspect = shape(&format!("{STREAM_PREFIX}{}", p.account)).unwrap_or(DEFAULT_ASPECT);
                tiles.push(Tile { id: format!("vc.stream.{}", p.account), kind: TileKind::Stream, aspect, participant: p.clone() });
            }
        }
        tiles
    }

    /// Splits tiles into rows of the given height that fit `width`; each is (index, width, height).
    fn tile_rows(aspects: &[f32], height: f32, width: f32) -> Vec<Vec<(usize, f32, f32)>> {
        let mut rows: Vec<Vec<(usize, f32, f32)>> = vec![vec![]];
        let mut used = 0.0;
        for (i, a) in aspects.iter().enumerate() {
            let w = (height * a).min(width);
            let h = w / a;
            if used > 0.0 && used + GAP + w > width {
                rows.push(vec![]);
                used = 0.0;
            }
            used += if used > 0.0 { GAP + w } else { w };
            if let Some(row) = rows.last_mut() {
                row.push((i, w, h));
            }
        }
        rows
    }

    /// The tallest row height at which every tile fits in the room.
    fn tile_height(aspects: &[f32], width: f32, room: f32) -> f32 {
        let mut h = TALLEST;
        while h > SHORTEST {
            let rows = Self::tile_rows(aspects, h, width);
            if rows.len() as f32 * h + (rows.len() as f32 - 1.0) * GAP <= room {
                return h;
            }
            h -= 6.0;
        }
        SHORTEST
    }

    /// The voice screen, in place of the channel; false when there is nothing to show (the screen is closed then).
    pub(super) fn voice_screen_view(&mut self, ui: &mut Ui<'_>, t: &Theme) -> bool {
        let Some((gid, cid)) = self.calls.voice_screen.clone() else { return false };
        let Some((name, people)) = self.snapshot.guild(&gid).and_then(|g| g.channels.iter().find(|c| c.id == cid)).map(|c| (c.name.clone(), c.participants.clone())) else {
            self.calls.voice_screen = None;
            return false;
        };
        {
            let _h = ui.element(&ElementDesc::new().id("vc.header".into()).width(Sizing::Grow).height(Sizing::Fixed(48.0)).padding(Padding::symmetric(16, 0)).background(c(t.surface)).border(Border { color: c(t.divider), bottom: 1, ..Border::default() }).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            self.icons.draw(ui, "vc.header.icon", Icon::Volume, t.text_muted, 20.0);
            ui.text(&format!(" {name}"), &text(t, 18, false));
            ui.text(&format!("   {}", notify::natural::counted(people.len(), "person")), &text(t, 13, true));
            let mut at = Floating::new(FloatTarget::Parent);
            at.element_attach_point = AttachPoint::RightCenter;
            at.parent_attach_point = AttachPoint::RightCenter;
            at.offset = Vec2::new(-12.0, 0.0);
            at.z_index = 50;
            let _bar = ui.element(&ElementDesc::new().id("vc.toolbar".into()).width(Sizing::Fit).height(Sizing::Fit).floating(Some(at)));
            if widgets::icon_button(ui, t, &mut self.icons, "vc.close", Icon::X, "Close the voice screen", false) {
                self.calls.voice_screen = None;
            }
        }
        let tiles = self.call_tiles(&people);
        let aspects: Vec<f32> = tiles.iter().map(|k| k.aspect).collect();
        let viewport = ui.viewport_size();
        let width = (viewport.x - RAIL_W - self.sidebar_width() - 48.0).max(160.0);
        let room = (viewport.y - 48.0 - 48.0).max(100.0);
        let height = Self::tile_height(&aspects, width, room);
        let _grid = ui.element(&ElementDesc::new().id("vc.grid".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::all(24)).child_gap(GAP as u16).align(ChildAlignment::center()).clip(Clip::vertical()));
        if tiles.is_empty() {
            ui.text("Nobody is in this call.", &text(t, 14, true));
        }
        for (r, row) in Self::tile_rows(&aspects, height, width).into_iter().enumerate() {
            let _row = ui.element(&ElementDesc::new().id(format!("vc.row.{r}")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(GAP as u16));
            for (i, w, h) in row {
                self.call_tile(ui, t, &gid, &cid, &tiles[i], w, h);
            }
        }
        // A picture changes on its own: the window is drawn again soon.
        if tiles.iter().any(|k| k.kind != TileKind::Person) {
            ui.engine().request_redraw_after(self.camera.settings.picture_pace());
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn call_tile(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str, cid: &str, tile: &Tile, w: f32, h: f32) {
        let p = &tile.participant;
        let name = if p.name.is_empty() { short(&p.account) } else { p.name.clone() };
        let card = self.find_member(&p.account).and_then(|m| m.card.clone());
        let talking = self.calls.call.as_ref().is_some_and(|k| k.channel == cid && k.speaking.contains(&p.account)) && tile.kind != TileKind::Stream;
        let quiet = self.talk_fade(ui, &tile.id, talking);
        // The picture's average color, a little darker so a name on it can be read; one from the account when the picture has no color to give.
        let tint = card.as_ref().and_then(|k| k.avatar.as_deref()).and_then(|a| self.media.avatar_tints.get(&format!("avatar.{a}")).copied()).unwrap_or_else(|| {
            let [r, g, b, _] = profile::rgb(client_model::app::accent_for(&p.account, card.as_ref().map_or(0, |k| k.accent)));
            [r, g, b]
        });
        let back: Rgba = [tint[0] * 0.55, tint[1] * 0.55, tint[2] * 0.55, 1.0];
        let ring = if talking || quiet < 1.0 { Border { color: c([t.success[0], t.success[1], t.success[2], 1.0 - quiet]), left: 3, right: 3, top: 3, bottom: 3, ..Border::default() } } else { Border::default() };
        let key = match tile.kind {
            TileKind::Stream => format!("{STREAM_PREFIX}{}", p.account),
            _ => p.account.clone(),
        };
        let picture = self.camera.faces.get(&key).and_then(|f| f.texture_handle());
        {
            let _tile = ui.element(&ElementDesc::new().id(tile.id.clone()).width(Sizing::Fixed(w)).height(Sizing::Fixed(h)).background(c(if tile.kind == TileKind::Stream { t.raised } else { back })).corner_radius(CornerRadius::all(10.0)).border(ring).align(ChildAlignment::center()).clip(Clip::both()));
            match (tile.kind, picture) {
                (TileKind::Camera | TileKind::Stream, Some((handle, _, _))) => {
                    ui.image(&ElementDesc::new().id(format!("{}.picture", tile.id)).width(Sizing::Fixed(w)).height(Sizing::Fixed(h)).corner_radius(CornerRadius::all(10.0)), handle);
                }
                (TileKind::Stream, None) => {
                    self.icons.draw(ui, &format!("{}.icon", tile.id), Icon::DeviceTv, t.text_muted, (h * 0.3).clamp(18.0, 64.0));
                }
                _ => {
                    let size = (h * 0.42).clamp(32.0, 140.0);
                    self.avatar_box(ui, &format!("{}.avatar", tile.id), &p.account, &name, card.as_deref(), size, size / 2.0);
                }
            }
            // The name, and what they are doing, over the bottom-left corner.
            let mut at = Floating::new(FloatTarget::Parent);
            at.element_attach_point = AttachPoint::LeftBottom;
            at.parent_attach_point = AttachPoint::LeftBottom;
            at.offset = Vec2::new(8.0, -8.0);
            at.z_index = UiLayer::Base.z(8);
            at.capture_pointer = false;
            let title = if tile.kind == TileKind::Stream { format!("{name}'s stream") } else { name.clone() };
            let _chip = ui.element(&ElementDesc::new().id(format!("{}.chip", tile.id)).width(Sizing::Fit).height(Sizing::Fixed(24.0)).padding(Padding::symmetric(8, 0)).child_gap(6).direction(Direction::LeftToRight).background(c([0.0, 0.0, 0.0, 0.6])).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).floating(Some(at)));
            if tile.kind != TileKind::Stream {
                let deaf = p.deafened || p.server_deafened;
                if deaf {
                    self.icons.draw(ui, &format!("{}.deaf", tile.id), Icon::headphones(true), if p.server_deafened { t.danger } else { [1.0; 4] }, 14.0);
                } else if p.muted || p.server_muted {
                    self.icons.draw(ui, &format!("{}.mute", tile.id), Icon::microphone(true), if p.server_muted { t.danger } else { [1.0; 4] }, 14.0);
                }
                if p.priority {
                    self.icons.draw(ui, &format!("{}.priority", tile.id), Icon::VolumePriority, [1.0; 4], 14.0);
                }
            }
            if tile.kind == TileKind::Stream {
                ui.text(&title, &TextStyle { color: Vec4::ONE, font_size: 13, ..TextStyle::default() });
            } else {
                let look = self.name_look(&p.account, gid, [1.0; 4]);
                self.name_plate(ui, t, &format!("{}.plate", tile.id), gid, &title, 13, &look);
            }
            if tile.kind == TileKind::Stream && picture.is_none() {
                ui.text("  waiting for the stream", &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 0.7), font_size: 12, ..TextStyle::default() });
            }
        }
        // The usual menu for a person in a call.
        if let Some(at) = self.right_click(ui, &tile.id) {
            let mut entries = self.person_entries(&p.account);
            if !self.find_member(&p.account).is_some_and(|m| m.is_me) && p.account != "me" {
                entries.push(super::menu::Entry::new("Volume and output", Some(Icon::Volume), super::menu::Act::VoiceAudio(p.account.clone())).after_line());
            }
            if let Some(g) = self.snapshot.guild_arc(gid) {
                entries.extend(self.voice_entries(&g, cid, p));
            }
            self.open_menu(at, entries);
        }
    }
}
