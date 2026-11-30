//! One logging pipeline: everything (Rust `tracing` events, spans, and the engine's own C++ log
//! messages) ends up in the same `tracing` subscriber, which writes to the console.

use sturdy::diagnostics::{self, LogLevel, LogSinkHandle};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::EnvFilter;

/// Installs the global subscriber and routes engine logs into it. Call once, first thing in `main`.
/// Keep the returned handle alive for the life of the program.
pub fn init() -> LogSinkHandle {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::builder()
                .with_default_directive(LevelFilter::INFO.into())
                .from_env_lossy(),
        )
        .init();

    // Nothing in this program panics on purpose, so a panic is a bug: make sure it is never silent.
    std::panic::set_hook(Box::new(|info| {
        let place = info.location().map_or_else(|| "an unknown place".to_owned(), |l| format!("{}:{}", l.file(), l.line()));
        let what = info.payload().downcast_ref::<&str>().map(|s| (*s).to_owned()).or_else(|| info.payload().downcast_ref::<String>().cloned()).unwrap_or_else(|| "no message".to_owned());
        tracing::error!(place = %place, message = %what, "internal error: a thread stopped unexpectedly. This is a bug; please report it");
        eprintln!("internal error at {place}: {what}\nThis is a bug in Cryptiom or a library it uses. Please report it with this message and what you were doing.");
    }));

    // The engine's console output would duplicate what the fmt layer prints; its file log and our
    // sink stay on. Let everything through at the engine and filter once, in the subscriber.
    diagnostics::set_console_logging(false);
    diagnostics::set_log_level(LogLevel::Trace);
    diagnostics::add_log_sink(|level, message| match level {
        LogLevel::Trace => tracing::trace!(target: "sturdy", "{message}"),
        LogLevel::Debug => tracing::debug!(target: "sturdy", "{message}"),
        LogLevel::Info => tracing::info!(target: "sturdy", "{message}"),
        LogLevel::Warn => tracing::warn!(target: "sturdy", "{message}"),
        _ => tracing::error!(target: "sturdy", "{message}"),
    })
}
