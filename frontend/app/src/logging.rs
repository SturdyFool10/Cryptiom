//! One logging pipeline: everything (Rust `tracing` events, spans, and the engine's own C++ log
//! messages, with the place in the C++ each came from) ends up in the same `tracing` subscriber, which writes to the console.

use std::fmt;

use sturdy::diagnostics::{self, LogLevel, LogSinkHandle};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::{Event, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

/// What one event says, taken apart: the message, the place the engine reported (the C++ file and line), and every other field.
#[derive(Default)]
struct Parts {
    message: String,
    file: Option<String>,
    line: Option<u64>,
    rest: Vec<(String, String)>,
}

impl Visit for Parts {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "message" => self.message = value.to_owned(),
            "file" => self.file = Some(value.to_owned()),
            name => self.rest.push((name.to_owned(), value.to_owned())),
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "line" => self.line = Some(value),
            name => self.rest.push((name.to_owned(), value.to_string())),
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        match field.name() {
            "message" => self.message = format!("{value:?}"),
            name => self.rest.push((name.to_owned(), format!("{value:?}"))),
        }
    }
}

impl Parts {
    /// Where the line was logged from: the engine's C++ file and line when it said, else the Rust file and line.
    fn place(&self, meta: &tracing::Metadata<'_>) -> String {
        match (self.file.as_deref(), self.line) {
            (Some(file), Some(line)) => format!("{file}:{line}"),
            (Some(file), None) => file.to_owned(),
            _ => match (meta.file(), meta.line()) {
                (Some(file), Some(line)) => format!("{file}:{line}"),
                _ => meta.target().to_owned(),
            },
        }
    }
}

/// Everything logged also goes to the console that the settings page shows (see `frontend-console`).
struct ToConsole;

impl<S: Subscriber> tracing_subscriber::Layer<S> for ToConsole {
    fn on_event(&self, event: &Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        let meta = event.metadata();
        let mut parts = Parts::default();
        event.record(&mut parts);
        let level = match *meta.level() {
            tracing::Level::TRACE => frontend_console::Level::Trace,
            tracing::Level::DEBUG => frontend_console::Level::Debug,
            tracing::Level::INFO => frontend_console::Level::Info,
            tracing::Level::WARN => frontend_console::Level::Warn,
            tracing::Level::ERROR => frontend_console::Level::Error,
        };
        let mut message = std::mem::take(&mut parts.message);
        for (name, value) in &parts.rest {
            message.push_str(&format!(" {name}={value}"));
        }
        frontend_console::log(level, parts.place(meta), message);
    }
}

/// `[LEVEL][time][place]: message`, then any other fields. The place is where the line was logged from: for the engine's messages the C++ file and line it reported
/// for ours the Rust file and line. (The function the engine reports is left out: it is more than a line needs.)
struct Line;

impl<S, N> FormatEvent<S, N> for Line
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(&self, _ctx: &FmtContext<'_, S, N>, mut writer: Writer<'_>, event: &Event<'_>) -> fmt::Result {
        let meta = event.metadata();
        let mut parts = Parts::default();
        event.record(&mut parts);
        // The level in colour, when the terminal takes it (the subscriber turns it off for a pipe or a file, or when NO_COLOR is set).
        let level = meta.level();
        if writer.has_ansi_escapes() {
            let colour = match *level {
                tracing::Level::TRACE => "35",
                tracing::Level::DEBUG => "34",
                tracing::Level::INFO => "32",
                tracing::Level::WARN => "33",
                tracing::Level::ERROR => "1;31",
            };
            write!(writer, "[\x1b[{colour}m{level}\x1b[0m][")?;
        } else {
            write!(writer, "[{level}][")?;
        }
        SystemTime.format_time(&mut writer)?;
        let place = parts.place(meta);
        write!(writer, "][{place}]: {}", parts.message)?;
        for (name, value) in &parts.rest {
            write!(writer, " {name}={value}")?;
        }
        writeln!(writer)
    }
}

/// Installs the global subscriber and routes engine logs into it. Call once, first thing in `main`.
/// Keep the returned handle alive for the life of the program.
pub fn init() -> LogSinkHandle {
    // Colour only for a terminal that is not asked to go without (NO_COLOR): a log piped to a file or another program is plain text.
    let colour = std::io::IsTerminal::is_terminal(&std::io::stdout()) && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    tracing_subscriber::registry()
        .with(EnvFilter::builder().with_default_directive(LevelFilter::INFO.into()).from_env_lossy())
        .with(tracing_subscriber::fmt::layer().with_ansi(colour).event_format(Line))
        .with(ToConsole)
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
    // The record sink also says where in the engine's C++ (or in the engine's Rust binding) a message was logged: the file, relative to the engine's project, with the line.
    // (Its function is left out: more than a line needs.) They are fields of the event, so they print next to the message and a log viewer can filter or link by them.
    diagnostics::add_log_record_sink(|level, at, message| {
        // One event per level (a `tracing` level is fixed where the event is written), with the place when the engine knew it.
        macro_rules! event {
            ($level:ident) => {
                if at.known() {
                    tracing::$level!(target: "sturdy", file = at.file, line = at.line, "{message}")
                } else {
                    tracing::$level!(target: "sturdy", "{message}")
                }
            };
        }
        match level {
            LogLevel::Trace => event!(trace),
            LogLevel::Debug => event!(debug),
            LogLevel::Info => event!(info),
            LogLevel::Warn => event!(warn),
            _ => event!(error),
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().map_or(Ok(0), |mut v| {
                v.extend_from_slice(bytes);
                Ok(bytes.len())
            })
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
        type Writer = Sink;

        fn make_writer(&'a self) -> Sink {
            self.clone()
        }
    }

    #[test]
    fn a_line_is_level_time_place_then_the_message_with_the_engines_own_place_for_its_messages() {
        let sink = Sink::default();
        let subscriber = tracing_subscriber::fmt().with_ansi(false).event_format(Line).with_writer(sink.clone()).with_max_level(LevelFilter::TRACE).finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "sturdy", file = "Renderer/src/Renderer/RendererLifecycle.cpp", line = 123u32, "the card is slow");
            tracing::info!(count = 3, "a Rust line");
        });
        let text = String::from_utf8(sink.0.lock().map(|v| v.clone()).unwrap_or_default()).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(lines[0].starts_with("[WARN]["), "{}", lines[0]);
        assert!(lines[0].ends_with("][Renderer/src/Renderer/RendererLifecycle.cpp:123]: the card is slow"), "{}", lines[0]);
        assert!(lines[1].starts_with("[INFO][") && lines[1].contains("logging.rs:") && lines[1].ends_with("]: a Rust line count=3"), "{}", lines[1]);
    }

    #[test]
    fn the_level_is_coloured_by_how_serious_it_is_when_the_terminal_takes_colour() {
        let sink = Sink::default();
        let subscriber = tracing_subscriber::fmt().with_ansi(true).event_format(Line).with_writer(sink.clone()).with_max_level(LevelFilter::TRACE).finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::trace!("t");
            tracing::debug!("d");
            tracing::info!("i");
            tracing::warn!("w");
            tracing::error!("e");
        });
        let text = String::from_utf8(sink.0.lock().map(|v| v.clone()).unwrap_or_default()).unwrap_or_default();
        for (level, colour) in [("TRACE", "35"), ("DEBUG", "34"), ("INFO", "32"), ("WARN", "33"), ("ERROR", "1;31")] {
            assert!(text.contains(&format!("[\x1b[{colour}m{level}\x1b[0m][")), "{level}: {text:?}");
        }
        // Only the level: the brackets, time and place are plain.
        assert!(text.lines().all(|l| l.matches('\x1b').count() == 2), "{text:?}");
    }
}
