//! Video in a call: what is on screen of each person, and the two threads that make it: one that turns a camera into encoded pictures to send, and one that decodes the
//! pictures that arrive.
//!
//! Nothing here keeps a picture longer than it is shown. The hub holds at most one picture for each person (the next one replaces it, and the old one is wiped as it is
//! dropped), forgets a person whose pictures stop, and is emptied when the call ends. Nothing is ever written to disk.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use cryptiom_client_model::video::{Video, VideoFormat};
use cryptiom_core::MutexExt;
use cryptiom_webcam::capture::FrameSource;
use cryptiom_webcam::convert::{fit, scale, yuv_to_picture};
use cryptiom_webcam::frame::YuvFrame;
use cryptiom_webcam::decode::Decoder;
use cryptiom_webcam::{Picture, encode};

use crate::media::VideoPacket;

/// How long a person's last picture stays up after their pictures stop (their camera went off, or they left).
const STALE: Duration = Duration::from_secs(3);

/// The tallest a picture is made for the screen. The largest place one is drawn is a tile a few hundred points tall, so more than this would only be work: turning a
/// whole 1080p picture into RGBA on every frame is what held a call's pictures to a few a second, and the encoder with them.
pub const DISPLAY_HEIGHT: u32 = 540;

/// A picture on screen, with a number that changes whenever it is replaced (so a window can tell whether it has to draw it again).
pub struct Shown {
    /// What is drawn: never taller than [`DISPLAY_HEIGHT`], however large the picture is.
    pub picture: Picture,
    /// The size of the whole picture that was sent (what `picture` is a copy of).
    pub full: (u32, u32),
    pub number: u64,
    at: Instant,
}

/// The newest picture of each person in the call, by relay slot (this device's own too, as a preview).
#[derive(Default)]
pub struct VideoHub {
    frames: Mutex<HashMap<u32, Arc<Shown>>>,
    counter: AtomicU64,
}

impl VideoHub {
    /// Puts a decoded (or about to be sent) picture on screen, made small enough to draw first (in YUV, before the costly part).
    pub fn put(&self, slot: u32, frame: &YuvFrame) {
        let full = (frame.width(), frame.height());
        let (w, h) = fit(full.0, full.1, DISPLAY_HEIGHT);
        let small = if (w, h) == full || w == 0 { None } else { scale(frame, w, h) };
        let picture = yuv_to_picture(small.as_ref().unwrap_or(frame));
        let number = self.counter.fetch_add(1, Ordering::Relaxed) + 1;
        self.frames.lock_or_recover().insert(slot, Arc::new(Shown { picture, full, number, at: Instant::now() }));
    }

    /// The picture on screen for a person, if they have one.
    pub fn get(&self, slot: u32) -> Option<Arc<Shown>> {
        self.frames.lock_or_recover().get(&slot).filter(|s| s.at.elapsed() < STALE).cloned()
    }

    /// Who has a picture on screen.
    pub fn slots(&self) -> Vec<u32> {
        self.frames.lock_or_recover().iter().filter(|(_, s)| s.at.elapsed() < STALE).map(|(k, _)| *k).collect()
    }

    pub fn remove(&self, slot: u32) {
        self.frames.lock_or_recover().remove(&slot);
    }

    /// Forgets pictures that have not been replaced for a while.
    fn prune(&self) {
        self.frames.lock_or_recover().retain(|_, s| s.at.elapsed() < STALE);
    }

    /// Lets go of every picture.
    pub fn clear(&self) {
        self.frames.lock_or_recover().clear();
    }
}

/// What one sender's pictures need to be decoded: their decoder, and whether it has what it needs to carry on.
struct Incoming {
    decoder: Decoder,
    last: Option<u32>,
    /// A picture was lost (or this is where it started), so nothing is shown until the next key frame.
    waiting_for_key: bool,
}

/// Decodes the pictures that arrive until the call ends.
pub(crate) fn receive(packets: Receiver<VideoPacket>, hub: Arc<VideoHub>, stop: Arc<AtomicBool>, allowed: Arc<Mutex<HashSet<u32>>>) {
    let mut senders: HashMap<u32, Incoming> = HashMap::new();
    while !stop.load(Ordering::Relaxed) {
        let packet = match packets.recv_timeout(Duration::from_millis(500)) {
            Ok(p) => p,
            Err(RecvTimeoutError::Timeout) => {
                hub.prune();
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        };
        // Only people the server says have a camera on (which it allows only to those with the right) are shown. Anyone else's pictures are dropped unseen.
        if !allowed.lock_or_recover().contains(&packet.slot) {
            senders.remove(&packet.slot);
            hub.remove(packet.slot);
            continue;
        }
        let stale = senders.get(&packet.slot).is_none_or(|s| s.decoder.format() != packet.format);
        if stale {
            match Decoder::new(packet.format) {
                Ok(decoder) => {
                    senders.insert(packet.slot, Incoming { decoder, last: None, waiting_for_key: true });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "a picture arrived in a format this computer cannot decode");
                    continue;
                }
            }
        }
        let Some(from) = senders.get_mut(&packet.slot) else { continue };
        if from.last.is_some_and(|l| packet.number != l.wrapping_add(1)) && !packet.key {
            from.waiting_for_key = true;
        }
        from.last = Some(packet.number);
        if from.waiting_for_key && !packet.key {
            continue;
        }
        from.waiting_for_key = false;
        for frame in from.decoder.decode(&packet.data) {
            hub.put(packet.slot, &frame);
        }
    }
    hub.clear();
}

/// What a running camera says about itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SenderInfo {
    /// What is encoding ("H.264 on the graphics card (h264_vulkan)").
    pub encoder: Option<String>,
    /// What was tried first and could not be had, and why.
    pub passed_over: Vec<String>,
    /// Why it stopped, if it did.
    pub error: Option<String>,
}

/// What a sender needs from the call it is in.
pub(crate) trait Outlet: Send + Sync {
    /// Sends one encoded picture. `false` when the call has stopped (the camera should stop too).
    fn send(&self, format: VideoFormat, key: bool, data: Vec<u8>) -> bool;
}

/// A camera (or a pattern) being made into video for a call. Dropping it stops the camera.
pub struct VideoSender {
    stop: Arc<AtomicBool>,
    key: Arc<AtomicBool>,
    pub info: Arc<Mutex<SenderInfo>>,
    thread: Option<JoinHandle<()>>,
}

impl VideoSender {
    pub(crate) fn start(open: Box<dyn FnOnce() -> Result<Box<dyn FrameSource>, String> + Send>, video: Video, outlet: Arc<dyn Outlet>, hub: Arc<VideoHub>, my_slot: u32) -> Self {
        let (stop, key, info) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(true)), Arc::new(Mutex::new(SenderInfo::default())));
        let (s, k, i) = (stop.clone(), key.clone(), info.clone());
        let thread = std::thread::Builder::new()
            .name("camera".into())
            .spawn(move || {
                let fail = |e: String| {
                    tracing::warn!(error = %e, "the camera stopped");
                    i.lock_or_recover().error = Some(e);
                };
                // Opened here, on the thread that uses it (a camera cannot be moved from the one that opened it).
                let mut source = match open() {
                    Ok(source) => source,
                    Err(e) => return fail(e),
                };
                let first = match source.next() {
                    Ok(f) => f,
                    Err(e) => return fail(e.to_string()),
                };
                let (w, h) = fit(first.width(), first.height(), video.send_height());
                let mut opened = match encode::open(&video, w, h) {
                    Ok(o) => o,
                    Err(e) => return fail(e.to_string()),
                };
                *i.lock_or_recover() = SenderInfo { encoder: Some(opened.encoder.name()), passed_over: std::mem::take(&mut opened.passed_over), error: None };
                let format = opened.encoder.format();
                let mut pending = Some(first);
                while !s.load(Ordering::Relaxed) {
                    let raw = match pending.take() {
                        Some(f) => f,
                        None => match source.next() {
                            Ok(f) => f,
                            Err(e) => return fail(e.to_string()),
                        },
                    };
                    let Some(frame) = (if (raw.width(), raw.height()) == (w, h) { Some(raw) } else { scale(&raw, w, h) }) else { continue };
                    // Your own picture, so you see what is sent: every one of them.
                    hub.put(my_slot, &frame);
                    match opened.encoder.encode(&frame, k.swap(false, Ordering::Relaxed)) {
                        Ok(pictures) => {
                            for p in pictures {
                                if !outlet.send(format, p.key, p.data.to_vec()) {
                                    return;
                                }
                            }
                        }
                        Err(e) => return fail(e.to_string()),
                    }
                }
                hub.remove(my_slot);
            })
            .ok();
        Self { stop, key, info, thread }
    }

    /// Makes the next picture a key frame (someone has joined who needs one to start).
    pub fn request_key(&self) {
        self.key.store(true, Ordering::Relaxed);
    }

    /// Whether the camera is still running (it stops by itself if it fails or the call ends).
    pub fn running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
}

impl Drop for VideoSender {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
