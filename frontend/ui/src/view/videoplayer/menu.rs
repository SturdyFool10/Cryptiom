//! The gear's menu: speed, quality, captions and the audio track.

use super::*;

impl ClientView {
    /// One row of the gear's menu: a name, what it is now (or a check), and a mark that it opens a page.
    pub(super) fn menu_row(&mut self, ui: &mut Ui<'_>, id: &str, label: &str, value: &str, checked: bool, opens: bool) -> bool {
        let hot = ui.hovered(id);
        {
            let _row = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(34.0)).direction(Direction::LeftToRight).child_gap(8).padding(Padding::symmetric(10, 0)).background(Vec4::new(1.0, 1.0, 1.0, if hot { 0.12 } else { 0.0 })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
            if checked {
                self.icons.draw(ui, &format!("{id}.check"), Icon::Check, [1.0, 1.0, 1.0, 1.0], 16.0);
            } else {
                let _pad = ui.element(&ElementDesc::new().id(format!("{id}.pad")).width(Sizing::Fixed(16.0)).height(Sizing::Fixed(16.0)));
            }
            {
                let _name = ui.element(&ElementDesc::new().id(format!("{id}.name")).width(Sizing::Grow).height(Sizing::Fit));
                ui.text(label, &TextStyle { color: Vec4::ONE, font_size: 14, wrap: sturdy::ui::TextWrap::None, ..TextStyle::default() });
            }
            if !value.is_empty() {
                ui.text(value, &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 0.65), font_size: 13, wrap: sturdy::ui::TextWrap::None, ..TextStyle::default() });
            }
            if opens {
                self.icons.draw(ui, &format!("{id}.more"), Icon::ChevronRight, [1.0, 1.0, 1.0, 0.65], 16.0);
            }
        }
        ui.clicked(id)
    }

    /// The gear's menu, above its button: a main page, and a page each for speed, quality, captions and the audio track.
    pub(super) fn video_menu(&mut self, ui: &mut Ui<'_>, v: &mut VideoView) {
        let Some(page) = v.menu else { return };
        let info = v.player.info().unwrap_or_default();
        let mut card = Floating::new(FloatTarget::Element("video.gear".into()));
        card.element_attach_point = AttachPoint::RightBottom;
        card.parent_attach_point = AttachPoint::RightTop;
        card.offset = Vec2::new(0.0, -10.0);
        card.z_index = 4;
        let _card = ui.element(&ElementDesc::new().id("video.menu".into()).width(Sizing::Fixed(290.0)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(6)).child_gap(2).background(Vec4::new(0.08, 0.08, 0.1, 0.96)).corner_radius(CornerRadius::all(10.0)).floating(Some(card)));
        let speed = v.player.speed();
        let captions = v.player.subtitle_track().and_then(|i| info.subtitle_tracks.iter().find(|t| t.index == i)).map(|t| t.label.clone());
        let audio = info.audio_tracks.iter().find(|t| t.index == v.player.audio_track()).map(|t| t.label.clone());
        if page != Menu::Main {
            let title = match page {
                Menu::Speed => "Playback speed",
                Menu::Quality => "Quality",
                Menu::Captions => "Subtitles",
                Menu::Audio => "Audio track",
                Menu::Output => "Sound output",
                Menu::Main => "",
            };
            let hot = ui.hovered("video.menu.back");
            {
                let _back = ui.element(&ElementDesc::new().id("video.menu.back".into()).width(Sizing::Grow).height(Sizing::Fixed(36.0)).direction(Direction::LeftToRight).child_gap(8).padding(Padding::symmetric(8, 0)).background(Vec4::new(1.0, 1.0, 1.0, if hot { 0.12 } else { 0.0 })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
                self.icons.draw(ui, "video.menu.back.icon", Icon::ChevronLeft, [1.0, 1.0, 1.0, 1.0], 18.0);
                ui.text(title, &TextStyle { color: Vec4::ONE, font_size: 14, ..TextStyle::default() });
            }
            if ui.clicked("video.menu.back") {
                v.menu = Some(Menu::Main);
                return;
            }
        }
        match page {
            Menu::Main => {
                if self.menu_row(ui, "video.menu.speed", "Playback speed", &speed_label(speed), false, true) {
                    v.menu = Some(Menu::Speed);
                }
                // Only when the video offers other sizes (a video from the network does; a file is one size).
                if info.renditions.len() > 1 && self.menu_row(ui, "video.menu.quality", "Quality", info.renditions.get(v.player.rendition()).map_or("", String::as_str), false, true) {
                    v.menu = Some(Menu::Quality);
                }
                if !info.subtitle_tracks.is_empty() && self.menu_row(ui, "video.menu.captions", "Subtitles", captions.as_deref().unwrap_or("Off"), false, true) {
                    v.menu = Some(Menu::Captions);
                }
                if info.audio_tracks.len() > 1 && self.menu_row(ui, "video.menu.audio", "Audio track", audio.as_deref().unwrap_or(""), false, true) {
                    v.menu = Some(Menu::Audio);
                }
                let playing_on = v.player.output_name();
                if self.menu_row(ui, "video.menu.output", "Sound output", if playing_on.is_empty() { "No sound device" } else { &playing_on }, false, true) {
                    self.scan_sound();
                    v.menu = Some(Menu::Output);
                }
                if !info.decoder.is_empty() {
                    ui.text(&format!("  Decoded by: {}  ·  {}x{}", info.decoder, info.width, info.height), &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 0.5), font_size: 12, ..TextStyle::default() });
                }
            }
            Menu::Speed => {
                for (i, option) in SPEEDS.iter().copied().enumerate() {
                    if self.menu_row(ui, &format!("video.menu.speed.{i}"), &speed_label(option), "", (option - speed).abs() < 0.001, false) {
                        v.player.set_speed(option);
                        v.menu = None;
                    }
                }
            }
            Menu::Quality => {
                for (i, label) in info.renditions.iter().enumerate() {
                    if self.menu_row(ui, &format!("video.menu.quality.{i}"), label, "", v.player.rendition() == i, false) {
                        v.player.select_rendition(i);
                        v.menu = None;
                    }
                }
            }
            Menu::Captions => {
                if self.menu_row(ui, "video.menu.captions.off", "Off", "", v.player.subtitle_track().is_none(), false) {
                    v.player.select_subtitle(None);
                    v.menu = None;
                }
                for track in &info.subtitle_tracks {
                    let label = if track.supported { track.label.clone() } else { format!("{} (pictures, not supported)", track.label) };
                    if self.menu_row(ui, &format!("video.menu.captions.{}", track.index), &label, "", v.player.subtitle_track() == Some(track.index), false) && track.supported {
                        v.player.select_subtitle(Some(track.index));
                        v.last_captions = Some(track.index);
                        v.menu = None;
                    }
                }
                if v.player.captions_loading() {
                    ui.text("  Reading the captions...", &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 0.6), font_size: 12, ..TextStyle::default() });
                }
            }
            Menu::Output => {
                self.scan_sound();
                let current = self.sound.settings.media.clone();
                for (i, (id, label)) in self.sound_choices(true, current.as_deref()).into_iter().enumerate() {
                    if self.menu_row(ui, &format!("video.menu.output.{i}"), &label, "", current == id, false) {
                        if current != id {
                            // The player is out of `self.media.video` while it is drawn, so it is told here; the setting is saved and any other player follows.
                            v.player.set_output(id.clone(), self.sound.settings.media_speakers.channels());
                            self.set_output(client_model::audio::Bus::Media, id);
                        }
                        v.menu = None;
                    }
                }
            }
            Menu::Audio => {
                for track in &info.audio_tracks {
                    if self.menu_row(ui, &format!("video.menu.audio.{}", track.index), &track.label, &track.codec, v.player.audio_track() == track.index, false) {
                        v.player.select_audio(track.index);
                        v.menu = None;
                    }
                }
            }
        }
    }
}
