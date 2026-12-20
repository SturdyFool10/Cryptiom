// On Windows, no console window opens behind the app (build with `--features console` to have one).
#![cfg_attr(all(windows, not(feature = "console")), windows_subsystem = "windows")]

mod accounts;
mod controller;
mod logging;
mod preview;
mod scanner;
mod security;
mod shutdown;
mod sites;
mod stream;

use std::path::PathBuf;
use std::process::ExitCode;
use cryptiom_ui::exec::{EventReceiver as Receiver, Sender};

use cryptiom_client_model::app::{Command, Event};
use cryptiom_client_model::theme::Theme;
use sturdy::prelude::*;

fn default_profile_path() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share"))).unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("cryptiom");
    let _ = std::fs::create_dir_all(&dir);
    dir.join("profile.bin")
}

struct App {
    channels: Option<(Sender<Command>, Receiver<Event>)>,
    /// The worker that talks to the servers: started on the engine's runtime in `init`, because the engine's pool does not exist before.
    worker: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    /// Draw our own window frame (the default). `--system-frame` keeps the OS title bar instead.
    custom_chrome: bool,
    /// The cursor last asked of the window, so it is only changed when it changes.
    cursor: u8,
    /// The graphics settings last applied to the engine (see `cryptiom_ui::graphics`).
    graphics: cryptiom_ui::graphics::GraphicsState,
}

impl GameLogic for App {
    fn init(&mut self, engine: &mut Engine<'_>) -> Result<(), Error> {
        let (tx, rx) = self.channels.take().ok_or_else(|| Error("the window was initialised twice; the app's channels were already handed to the first one".into()))?;
        if let Some(worker) = self.worker.take() {
            cryptiom_ui::exec::spawn(worker);
        }
        cryptiom_ui::install(tx, rx, Theme::dark(), self.custom_chrome);
        if let Some(mut w) = engine.primary_window_control() {
            let (mw, mh) = cryptiom_ui::MIN_SIZE;
            let _ = w.set_minimum_size(sturdy::glam::UVec2::new(mw, mh));
        }
        Ok(())
    }

    /// The engine is shutting down: a call, its sound devices and the voice filters are told to stop, and the process is ended if it has not stopped in a few seconds.
    fn shutdown(&mut self, engine: &mut Engine<'_>) {
        let _ = engine;
        shutdown::begin();
    }

    fn frame(&mut self, engine: &mut Engine<'_>, frame: &Frame) -> Option<FrameDescription> {
        // The graphics card, API, frame limit and HDR the settings ask for.
        cryptiom_ui::graphics::follow(engine, frame.window_id, &mut self.graphics);
        // The interface says which cursor suits what the pointer is over (I-beam on text, hand on buttons); the window shows it.
        let wanted = cryptiom_ui::wanted_cursor();
        if wanted != self.cursor {
            self.cursor = wanted;
            let icon = match wanted {
                2 => sturdy::render::CursorIcon::Pointer,
                3 => sturdy::render::CursorIcon::Text,
                4 => sturdy::render::CursorIcon::Grab,
                5 => sturdy::render::CursorIcon::Grabbing,
                6 => sturdy::render::CursorIcon::ResizeHorizontal,
                7 => sturdy::render::CursorIcon::ResizeVertical,
                8 => sturdy::render::CursorIcon::ResizeNwse,
                9 => sturdy::render::CursorIcon::ResizeNesw,
                10 => sturdy::render::CursorIcon::NotAllowed,
                _ => sturdy::render::CursorIcon::Default,
            };
            engine.set_cursor_icon(sturdy::render::SurfaceHandle::from_window_id(frame.window_id), icon);
        }
        Some(FrameDescription::ui_only())
    }
}

fn main() -> ExitCode {
    let _engine_log = logging::init();
    tracing::info!("cryptiom starting");
    // Downloaded files are kept as ciphertext in a cache that is kept within its size limit.
    cryptiom_client::filecache::trim(&cryptiom_client::filecache::cache_dir(), cryptiom_client::filecache::CACHE_LIMIT_BYTES);
    let args: Vec<String> = std::env::args().collect();
    let path = args.iter().position(|a| a == "--profile").and_then(|i| args.get(i + 1)).map(PathBuf::from).unwrap_or_else(default_profile_path);
    let (commands, events, worker) = controller::start(path);
    let channels = (commands, events);
    // Our own title bar and resize handles replace the OS frame, unless asked not to (a fallback for window managers
    // that cannot honour custom drag regions).
    let custom_chrome = !args.iter().any(|a| a == "--system-frame");
    // Ask for the saved graphics API and card up front: the engine resolves the request before it makes the device, so it comes up once on the right one.
    let device = cryptiom_ui::graphics::initial_device_request();
    // A window saved as see-through is made able to show what is behind it; the applier then sets the real state live. The app id is the
    // window class a desktop (and the Better Blur DX effect) knows the window by.
    let alpha = cryptiom_ui::graphics::initial_alpha_window();
    let code = sturdy::run(
        RuntimeConfig::new("Cryptiom").app_id(cryptiom_ui::better_blur::WINDOW_CLASS).size(1280, 800).decorated(!custom_chrome).device_request(device).transparent(alpha).transparent_composition(alpha),
        App { channels: Some(channels), worker: Some(Box::pin(worker)), custom_chrome, cursor: 0, graphics: cryptiom_ui::graphics::GraphicsState::new(alpha) },
    );
    // The window is gone (the engine's own shutdown ran just before); whatever is left is stopped, and the process ended if it will not.
    shutdown::begin();
    code
}
