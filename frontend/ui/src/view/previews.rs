//! The embed under a message that links to a web page, as Discord draws one: a bar in the page's own color, its site, title and description, and its
//! picture (large under the text when the page asks for that, else small beside it).

use cryptiom_client_model::app::MessageSnap;
use cryptiom_client_model::links::first_url;

use super::*;

impl ClientView {
    /// Draws the preview of the first link in `m`, asking for it the first time. Only with the setting on, for a sender who may embed links,
    /// and never for a message that is hidden, deleted or unreadable.
    pub(super) fn preview_card(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, m: &MessageSnap) {
        if !self.settings.link_previews || !m.may_embed || m.deleted || !m.readable || m.webhook || m.text.is_empty() {
            return;
        }
        let Some(url) = first_url(&m.text) else { return };
        if self.previews_asked.insert(url.clone()) {
            self.cmd(Command::Preview { url: url.clone() });
        }
        let Some(Some(page)) = self.previews.get(&url).cloned() else { return };
        // A picture shown before checking was switched on has no verdict: fetch the page once more so that it gets one.
        if let Some(image) = &page.image {
            let file = cryptiom_client_model::app::FileSnap { id: image.clone(), media_type: "image/png".into(), ..Default::default() };
            if self.images.contains_key(image) && self.image_reason(&file).is_err() && self.scan_asked.insert(image.clone()) {
                self.previews.remove(&url);
                self.previews_asked.remove(&url);
                return;
            }
        }
        let id = format!("preview.{i}");
        // Its picture, if it has one: hidden or shown by the same settings as any picture in a message.
        let file = page.image.as_ref().map(|id| cryptiom_client_model::app::FileSnap { id: id.clone(), media_type: "image/png".into(), ..Default::default() });
        // A video is a large picture with a play button; a page may also ask for a large picture.
        let site_audio = cryptiom_client_model::links::audio_site(&url);
        let loading = self.video_loading.as_ref().is_some_and(|(loading_url, _)| *loading_url == url);
        let site_video = cryptiom_client_model::links::video_site(&url);
        let video = page.kind == "video" || page.video_url.is_some() || site_video;
        let large = page.large_image || video;
        let hot = ui.hovered(&id);
        // The bar down the side is the page's own color when it gave one, as in Discord; else the accent.
        let bar = page.color.map_or(t.accent, |rgb| [((rgb >> 16) & 0xff) as f32 / 255.0, ((rgb >> 8) & 0xff) as f32 / 255.0, (rgb & 0xff) as f32 / 255.0, 1.0]);
        // The site's name, or the address it is on when the page did not give one.
        let site = if page.site.is_empty() { url.split("://").nth(1).and_then(|rest| rest.split(['/', '?', '#']).next()).unwrap_or_default().trim_start_matches("www.").to_owned() } else { page.site.clone() };
        {
            let _card = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fixed(440.0)).height(Sizing::Fit).direction(Direction::LeftToRight).background(c(if hot { t.hover } else { t.raised })).corner_radius(CornerRadius::all(8.0)).clip(Clip::vertical()).cursor(HAND));
            drop(ui.element(&ElementDesc::new().id(format!("{id}.bar")).width(Sizing::Fixed(4.0)).height(Sizing::Grow).background(c(bar))));
            {
                let _body = ui.element(&ElementDesc::new().id(format!("{id}.body")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding { left: 12, right: 12, top: 8, bottom: 10 }).child_gap(12));
                {
                    let _text = ui.element(&ElementDesc::new().id(format!("{id}.text")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(3));
                    if !site.is_empty() {
                        ui.text(&site, &text(t, 12, true));
                    }
                    // Who made it (a video's channel), as oEmbed says.
                    if !page.author.is_empty() {
                        ui.text(&page.author, &text(t, 13, false));
                    }
                    ui.text(&page.title, &TextStyle { color: c(t.accent), font_size: 15, ..TextStyle::default() });
                    if !page.description.is_empty() {
                        ui.text(&page.description, &text(t, 13, false));
                    }
                    // A page that asked for a large picture has it under the text, and so does a video, with a play button and how long it runs.
                    if large && let Some(file) = &file {
                        let media = format!("{id}.media");
                        let _wrap = ui.element(&ElementDesc::new().id(media.clone()).width(Sizing::Fit).height(Sizing::Fit));
                        self.preview_picture(ui, t, &format!("{id}.pic"), file, (396.0, 260.0), !video && !site_audio);
                        if video && loading {
                            // The player is small and has no controls until there is a picture: it is this card's thumbnail that says so.
                            self.loading_overlay(ui, &media);
                        } else if video {
                            self.play_overlay(ui, &media, page.duration_secs);
                        }
                    }
                }
                // Otherwise it is a small one beside the text.
                if !large && let Some(file) = &file {
                    self.preview_picture(ui, t, &format!("{id}.pic"), file, (80.0, 80.0), !site_audio);
                }
            }
        }
        // A click on a picture that opens in the viewer is that picture's: it does not also ask about the link.
        let on_picture = !video && file.is_some() && ui.hovered(&format!("{id}.pic"));
        if ui.clicked(&id) && loading {
            // A click while it loads gives it up.
            self.video_wait = None;
            self.drop_video(ui);
        } else if ui.clicked(&id) && site_audio {
            // A song of a music site plays in the music player, from the card or its cover.
            let name = if page.title.is_empty() { "Song".to_owned() } else { page.title.clone() };
            self.play_web_audio(&url, &name);
        } else if ui.clicked(&id) && !on_picture {
            match page.video_url.clone() {
                // A page that names a video file plays it here.
                Some(video) => {
                    let name = if page.title.is_empty() { "Video".to_owned() } else { page.title.clone() };
                    self.play_web_video(&video, &name);
                }
                // A video site's own page plays here, in the same player.
                None if video => {
                    let name = if page.title.is_empty() { "Video".to_owned() } else { page.title.clone() };
                    self.play_web_video(&url, &name);
                }
                // Anything else goes through the same confirmation a link in the text goes through.
                None => self.link_pending = Some(url),
            }
        }
    }

    /// The picture in a preview: under the same rules as a picture sent in a message. It is blurred, with the reason over it, while this
    /// device is checking it and when the settings say to hide it.
    fn preview_picture(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, file: &cryptiom_client_model::app::FileSnap, room: (f32, f32), viewable: bool) {
        let picture = self.images.get(&file.id).map(|img| {
            let (w, h) = img.size();
            // Fitted into `room`; a small picture is not blown up.
            let k = (room.0 / w.max(1) as f32).min(room.1 / h.max(1) as f32).min(1.0);
            (img.texture(), (w as f32 * k).round().max(1.0), (h as f32 * k).round().max(1.0))
        });
        let Some(shown) = picture else { return };
        match self.image_reason(file) {
            Ok(None) => {
                ui.image(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(shown.1)).height(Sizing::Fixed(shown.2)).corner_radius(CornerRadius::all(6.0)).cursor(HAND), shown.0);
                self.anim_seen.insert(file.id.clone());
                // A click opens it over the whole window, to zoom and move (a video's picture is clicked to play it instead).
                if viewable && ui.clicked(id) {
                    self.viewer = Some(super::viewer::ImageViewer::new("", &file.id, "Picture from a link preview"));
                }
            }
            other => {
                let reason = other.ok().flatten();
                if self.hidden_image(ui, t, id, Some(shown), reason.as_ref()) {
                    self.revealed.insert(file.id.clone());
                }
            }
        }
    }

    /// What the thumbnail of a loading video says: it is loading, and a click gives it up. Nothing to press and nothing that could lock anyone in.
    fn loading_overlay(&mut self, ui: &mut Ui<'_>, anchor: &str) {
        let mut center = Floating::new(FloatTarget::Parent);
        center.element_attach_point = AttachPoint::CenterCenter;
        center.parent_attach_point = AttachPoint::CenterCenter;
        center.capture_pointer = false;
        center.z_index = 1;
        {
            let _pill = ui.element(&ElementDesc::new().id(format!("{anchor}.loading")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::symmetric(16, 10)).child_gap(2).background(Vec4::new(0.0, 0.0, 0.0, 0.75)).corner_radius(CornerRadius::all(12.0)).align(ChildAlignment::center()).floating(Some(center)));
            ui.text("Loading...", &TextStyle { color: Vec4::ONE, font_size: 15, ..TextStyle::default() });
            ui.text("Click to cancel", &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 0.6), font_size: 11, ..TextStyle::default() });
        }
        ui.engine().request_redraw_after(std::time::Duration::from_millis(100));
    }

    /// The round play button over the middle of a video's picture, and its length in the corner, as on YouTube. They take no clicks: the card does.
    fn play_overlay(&mut self, ui: &mut Ui<'_>, anchor: &str, seconds: u32) {
        let hot = ui.hovered(anchor);
        let mut center = Floating::new(FloatTarget::Parent);
        center.element_attach_point = AttachPoint::CenterCenter;
        center.parent_attach_point = AttachPoint::CenterCenter;
        center.z_index = 1;
        center.capture_pointer = false;
        {
            let _button = ui.element(&ElementDesc::new().id(format!("{anchor}.play")).width(Sizing::Fixed(58.0)).height(Sizing::Fixed(58.0)).background(Vec4::new(0.0, 0.0, 0.0, if hot { 0.85 } else { 0.62 })).corner_radius(CornerRadius::all(29.0)).align(ChildAlignment::center()).floating(Some(center)));
            self.icons.draw(ui, &format!("{anchor}.play.icon"), Icon::PlayerPlay, [1.0, 1.0, 1.0, 1.0], 28.0);
        }
        if seconds > 0 {
            let mut corner = Floating::new(FloatTarget::Parent);
            corner.element_attach_point = AttachPoint::RightBottom;
            corner.parent_attach_point = AttachPoint::RightBottom;
            corner.offset = Vec2::new(-8.0, -8.0);
            corner.z_index = 1;
            corner.capture_pointer = false;
            let _badge = ui.element(&ElementDesc::new().id(format!("{anchor}.length")).width(Sizing::Fit).height(Sizing::Fit).padding(Padding::symmetric(6, 2)).background(Vec4::new(0.0, 0.0, 0.0, 0.8)).corner_radius(CornerRadius::all(4.0)).floating(Some(corner)));
            ui.text(&clock_text(seconds), &TextStyle { color: Vec4::ONE, font_size: 12, ..TextStyle::default() });
        }
    }
}

/// A length of time the way a video shows it: `3:32`, or `1:02:03` from an hour.
pub(super) fn clock_text(seconds: u32) -> String {
    let (h, m, s) = (seconds / 3600, seconds % 3600 / 60, seconds % 60);
    if h > 0 { format!("{h}:{m:02}:{s:02}") } else { format!("{m}:{s:02}") }
}

#[cfg(test)]
mod tests {
    use super::clock_text;

    #[test]
    fn a_length_is_written_like_a_video_writes_it() {
        assert_eq!((clock_text(0).as_str(), clock_text(9).as_str(), clock_text(212).as_str(), clock_text(3600).as_str(), clock_text(3723).as_str()), ("0:00", "0:09", "3:32", "1:00:00", "1:02:03"));
    }
}
