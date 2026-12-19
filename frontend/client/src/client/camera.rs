//! The camera in a call: turning it on and off, and what it is doing.
//!
//! A camera is only ever on inside a call, and the server is told (and may refuse, if the channel does not allow video) before the first picture is sent. Everyone in
//! the call is shown pictures only from people who have said they have a camera on. A person leaving the call, or turning the camera off, lets go of every picture.

use cryptiom_client_model::app::CameraOffers;
use cryptiom_client_model::video::Video;
use cryptiom_webcam::capture::{Camera, FrameSource};

use super::*;
use crate::video_call::{SenderInfo, Shown, VideoHub};

/// One person's picture, copied out for a window to draw.
pub struct Face {
    pub account: String,
    pub width: u32,
    pub height: u32,
    pub rgba: zeroize::Zeroizing<Vec<u8>>,
    /// The size of the whole picture (`width` and `height` may be of a smaller copy).
    pub full: (u32, u32),
    pub number: u64,
}

impl Client {
    /// The video settings this computer uses for a camera.
    pub fn set_video(&mut self, video: Video) {
        self.video = video;
    }

    pub fn video_settings(&self) -> &Video {
        &self.video
    }

    /// The cameras this computer has and which ways of encoding start on it, for the settings page.
    pub fn probe_video() -> cryptiom_client_model::app::VideoAbilities {
        let (cameras, error) = match cryptiom_webcam::capture::list() {
            Ok(list) => (list.into_iter().map(|c| (c.id, c.name)).collect(), None),
            Err(e) => (vec![], Some(e.to_string())),
        };
        // Each camera is asked what it offers (this turns none of them on). A device that cannot say is not a camera that can be used (a camera is often listed several
        // times, the other entries being for its metadata): it is left out, unless that leaves nothing.
        let asked: Vec<((String, String), Option<CameraOffers>)> = cameras
            .into_iter()
            .map(|c: (String, String)| {
                let offers = cryptiom_webcam::capture::offers(Some(&c.0)).ok().map(|o| match o {
                    cryptiom_webcam::capture::Offers::Modes(native) => {
                        let mut pairs: Vec<(u32, u32)> = native.iter().map(|m| (m.height, m.fps)).collect();
                        pairs.sort_unstable();
                        pairs.dedup();
                        CameraOffers::Modes(pairs)
                    }
                    cryptiom_webcam::capture::Offers::AnySize(r) => CameraOffers::AnySize { min: r.min, max: r.max },
                });
                (c, offers)
            })
            .collect();
        let usable = asked.iter().any(|(_, p)| p.is_some());
        let (cameras, modes): (Vec<_>, Vec<_>) = asked.into_iter().filter(|(_, p)| p.is_some() || !usable).map(|(c, p)| (c.clone(), p.map(|p| (c.0, p)))).unzip();
        let modes: Vec<(String, CameraOffers)> = modes.into_iter().flatten().collect();
        cryptiom_client_model::app::VideoAbilities { cameras, works: cryptiom_webcam::encode::what_works(), modes, error }
    }

    /// Turns the camera on in the call this device is in, with the camera and the way of encoding the settings name.
    pub fn start_camera(&mut self) -> Result<()> {
        let (id, size, height, fps, steady) = (self.video.camera.clone(), self.video.size, self.video.send_height(), self.video.frames_per_second(), self.video.steady_fps);
        self.start_camera_from(move || Camera::open(id.as_deref(), size, height, fps, steady).map(|c| Box::new(c) as Box<dyn FrameSource>).map_err(|e| e.to_string()))
    }

    /// Like [`start_camera`](Self::start_camera) with another source of pictures (a test pattern): `open` runs on the camera's own thread.
    #[doc(hidden)]
    pub fn start_camera_from(&mut self, open: impl FnOnce() -> std::result::Result<Box<dyn FrameSource>, String> + Send + 'static) -> Result<()> {
        if self.call.is_none() {
            return Err(local("a camera can be turned on only in a call"));
        }
        // The server is asked first: if this channel does not allow cameras, nothing is turned on.
        self.set_camera_state(true)?;
        let video = self.video.clone();
        if let Some(call) = self.call.as_ref() {
            call.handle.start_camera(open, video);
        }
        Ok(())
    }

    /// Turns the camera off (the last picture of it is let go of at once).
    pub fn stop_camera(&mut self) -> Result<()> {
        let Some(call) = self.call.as_ref() else { return Ok(()) };
        call.handle.stop_camera();
        self.set_camera_state(false)
    }

    /// Whether this device has a camera on in its call.
    pub fn camera_on(&self) -> bool {
        self.call.as_ref().is_some_and(|c| c.camera)
    }

    /// What the camera is doing: how it is encoding, or why it stopped.
    pub fn camera_info(&self) -> Option<SenderInfo> {
        self.call.as_ref().and_then(|c| c.handle.camera())
    }

    /// The pictures on screen in the call (everyone's, this device's own too), by the relay slot of whom they are of.
    pub fn call_pictures(&self) -> Option<std::sync::Arc<VideoHub>> {
        self.call.as_ref().map(|c| c.handle.video.clone())
    }

    /// The picture on screen of one person in the call.
    pub fn call_picture(&self, slot: u32) -> Option<std::sync::Arc<Shown>> {
        self.call.as_ref().and_then(|c| c.handle.video.get(slot))
    }

    /// The pictures in the call that are new since `seen` (account hex to the number of the picture last taken), as (account hex, width, height, a copy of the pixels, number),
    /// and the accounts that have a picture on screen now (so a window can let go of the rest). This device's own is among them, as a preview. Nothing is kept: the copies
    /// are the caller's to let go of.
    pub fn call_faces(&self, seen: &mut std::collections::HashMap<String, u64>) -> (Vec<Face>, Vec<String>) {
        let (mut fresh, mut present) = (vec![], vec![]);
        if let Some(face) = self.camera_test_face(seen) {
            fresh.push(face);
        }
        if self.camera_test_present() {
            present.push(super::camera_test::TEST_FACE.to_owned());
        }
        let Some(call) = self.call.as_ref() else {
            seen.retain(|a, _| present.contains(a));
            return (fresh, present);
        };
        let roster = self.guilds.iter().flat_map(|g| &g.channels).find(|ch| ch.id == call.channel).map(|ch| ch.roster.as_slice()).unwrap_or(&[]);
        let mut people: Vec<(String, u32)> = roster.iter().map(|p| (Self::peer_hex(&p.account), p.slot)).collect();
        let mine = self.my_sender_id();
        people.push((mine.clone(), call.handle.slot));
        for (account, slot) in people {
            let Some(shown) = call.handle.video.get(slot) else { continue };
            present.push(account.clone());
            if seen.get(&account) != Some(&shown.number) {
                seen.insert(account.clone(), shown.number);
                let mut rgba = zeroize::Zeroizing::new(shown.picture.rgba.to_vec());
                // Your own preview is a mirror, as a mirror is: what others see is not flipped.
                if account == mine && self.video.mirror_preview {
                    mirror(&mut rgba, shown.picture.width as usize);
                }
                fresh.push(Face { account, width: shown.picture.width, height: shown.picture.height, rgba, full: (shown.picture.width, shown.picture.height), number: shown.number });
            }
        }
        seen.retain(|a, _| present.contains(a));
        (fresh, present)
    }

    /// A camera that stopped by itself (it was unplugged, or no encoder would start) is turned off for everyone else too, and the person is told.
    pub(super) fn tend_camera(&mut self) {
        let Some(call) = self.call.as_ref().filter(|c| c.camera) else { return };
        let failed = match call.handle.camera() {
            None => Some("The camera is off.".to_owned()),
            Some(info) => info.error.map(|e| format!("The camera stopped: {e}")),
        };
        if let Some(why) = failed {
            self.notices.push(why);
            let _ = self.stop_camera();
        }
    }
}

/// Flips a picture left to right, in place.
pub(super) fn mirror(rgba: &mut [u8], width: usize) {
    for row in rgba.chunks_exact_mut(width * 4) {
        for x in 0..width / 2 {
            for k in 0..4 {
                row.swap(x * 4 + k, (width - 1 - x) * 4 + k);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mirror;

    #[test]
    fn a_mirrored_picture_swaps_left_and_right_in_every_row() {
        // Two rows of three pixels, each pixel four bytes valued by its place.
        let mut rgba: Vec<u8> = (0..24).collect();
        mirror(&mut rgba, 3);
        let pixel = |row: usize, x: usize| rgba[(row * 3 + x) * 4];
        assert_eq!([pixel(0, 0), pixel(0, 1), pixel(0, 2)], [8, 4, 0]);
        assert_eq!([pixel(1, 0), pixel(1, 1), pixel(1, 2)], [20, 16, 12]);
        // The four bytes of a pixel stay together.
        assert_eq!(&rgba[0..4], &[8, 9, 10, 11]);
    }
}
