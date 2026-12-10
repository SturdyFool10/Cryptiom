//! Making sure the program ends when the engine does.
//!
//! The window going away is not the program ending: a call is a thread of its own with the microphone and speakers open, and the voice filters are jobs on the engine's
//! pool, which the engine waits for before it can finish. One of them still going keeps the process alive (and a call in it playing) with no window to show it.
//! [`begin`] asks all of that to stop, and starts a watchdog that ends the process if it has not stopped by itself after [`GRACE`].

use std::sync::atomic::{AtomicBool, Ordering};

use cryptiom_constants::frontend::app::shutdown::GRACE;

static BEGUN: AtomicBool = AtomicBool::new(false);

/// Stops what is still running (calls, voice filters) and makes sure the process ends. Safe to call more than once.
pub fn begin() {
    cryptiom_client::request_shutdown();
    if BEGUN.swap(true, Ordering::SeqCst) {
        return;
    }
    let started = std::thread::Builder::new().name("shutdown-watchdog".into()).spawn(|| {
        std::thread::sleep(GRACE);
        tracing::error!("the program did not stop by itself within {GRACE:?}; ending it");
        force_exit();
    });
    if let Err(e) = started {
        tracing::warn!(error = %e, "the shutdown watchdog could not start");
    }
}

/// Ends the process without waiting for anything (no destructors, which are what can hang): the system's kill, then the ordinary exit if that is not possible.
fn force_exit() -> ! {
    let pid = std::process::id().to_string();
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill").args(["-9", &pid]).status();
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill").args(["/F", "/PID", &pid]).status();
    }
    std::process::exit(0)
}
