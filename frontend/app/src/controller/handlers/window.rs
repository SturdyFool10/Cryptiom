//! What the window is looking at: the channel on screen, what is typed, previews and the picture filter.

use super::*;

/// Does the command if it is one of these; hands it back if it is not.
pub(in crate::controller) fn handle(c: &mut Client, env: &mut Env<'_>, cmd: Command) -> Result<Flow, cryptiom_client::ClientError> {
    let send = env.send;
    let tx = env.tx;
    let scanner = env.scanner;
    match cmd {
        Command::Preview { url } => {
            // On its own thread, a few at a time: a slow website must not hold up the app.
            static BUSY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            use std::sync::atomic::Ordering;
            let (events, scanner) = (tx.clone(), scanner.clone());
            if BUSY.fetch_add(1, Ordering::SeqCst) >= 3 {
                BUSY.fetch_sub(1, Ordering::SeqCst);
                let _ = events.send(Event::Preview { url, page: None });
            } else {
                exec::spawn_blocking(move || {
                    let page = crate::preview::fetch(&url).map_err(|e| tracing::debug!(error = %e, "no preview")).ok().map(|p| {
                        let mut snap = cryptiom_client_model::app::PreviewSnap { title: emoji::clean(&p.snap.title), description: emoji::clean(&p.snap.description), site: emoji::clean(&p.snap.site), image: None, color: p.snap.color, large_image: p.snap.large_image, image_alt: emoji::clean(&p.snap.image_alt), kind: p.snap.kind.clone(), author: emoji::clean(&p.snap.author), duration_secs: p.snap.duration_secs, video_url: p.snap.video_url.clone() };
                        if let Some(image_url) = p.image {
                            match crate::preview::fetch_image(&image_url) {
                                Ok(bytes) => {
                                    // The picture is looked at on this computer like any picture in a message, and hidden by the same settings.
                                    use std::hash::{Hash, Hasher};
                                    let mut h = std::collections::hash_map::DefaultHasher::new();
                                    image_url.hash(&mut h);
                                    let id = format!("preview.{:016x}", h.finish());
                                    scanner.submit(id.clone(), bytes.clone());
                                    let _ = events.send(Event::FileReady { file_id: id.clone(), bytes });
                                    snap.image = Some(id);
                                }
                                Err(e) => tracing::debug!(error = %e, "no preview picture"),
                            }
                        }
                        snap
                    });
                    BUSY.fetch_sub(1, Ordering::SeqCst);
                    let _ = events.send(Event::Preview { url, page });
                });
            }
        }
        Command::WebImage { url } => {
            // On its own thread, a few at a time. The picture is looked at on this computer like any picture in a message, and hidden by the same settings.
            static BUSY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            use std::sync::atomic::Ordering;
            let (events, scanner) = (tx.clone(), scanner.clone());
            if BUSY.fetch_add(1, Ordering::SeqCst) >= 4 {
                BUSY.fetch_sub(1, Ordering::SeqCst);
                let _ = events.send(Event::WebImage { url, id: None });
            } else {
                exec::spawn_blocking(move || {
                    let id = match crate::preview::fetch_web_image(&url) {
                        Ok(bytes) => {
                            use std::hash::{Hash, Hasher};
                            let mut h = std::collections::hash_map::DefaultHasher::new();
                            url.hash(&mut h);
                            let id = format!("web.{:016x}", h.finish());
                            scanner.submit(id.clone(), bytes.clone());
                            let _ = events.send(Event::FileReady { file_id: id.clone(), bytes });
                            Some(id)
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, "no picture");
                            None
                        }
                    };
                    BUSY.fetch_sub(1, Ordering::SeqCst);
                    let _ = events.send(Event::WebImage { url, id });
                });
            }
        }
        Command::WebVideo { url } => {
            // On its own thread, one at a time (a video is big). It is played from memory and never written to disk.
            static BUSY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            use std::sync::atomic::Ordering;
            let events = tx.clone();
            if BUSY.fetch_add(1, Ordering::SeqCst) >= 1 {
                BUSY.fetch_sub(1, Ordering::SeqCst);
                cryptiom_notify::warn("video", "Another video is still being fetched; try again in a moment.");
                let _ = events.send(Event::WebVideo { url, id: None });
            } else {
                exec::spawn_blocking(move || {
                    if cryptiom_client_model::links::video_site(&url) {
                        // A video site: found out what it offers, then played as it arrives (nothing is fetched whole).
                        let id = match crate::stream::resolve(&url) {
                            Ok(source) => {
                                use std::hash::{Hash, Hasher};
                                let mut h = std::collections::hash_map::DefaultHasher::new();
                                url.hash(&mut h);
                                let id = format!("webs.{:016x}", h.finish());
                                cryptiom_video::stream::stash(&id, source);
                                Some(id)
                            }
                            Err(e) => {
                                cryptiom_notify::error("video", format!("That video could not be played: {e}"));
                                None
                            }
                        };
                        BUSY.fetch_sub(1, Ordering::SeqCst);
                        let _ = events.send(Event::WebVideo { url, id });
                        return;
                    }
                    let id = match crate::preview::fetch_video(&url) {
                        Ok(bytes) => {
                            use std::hash::{Hash, Hasher};
                            let mut h = std::collections::hash_map::DefaultHasher::new();
                            url.hash(&mut h);
                            let id = format!("webv.{:016x}", h.finish());
                            let _ = events.send(Event::FileReady { file_id: id.clone(), bytes });
                            Some(id)
                        }
                        Err(e) => {
                            cryptiom_notify::error("video", format!("That video could not be played: {e}"));
                            None
                        }
                    };
                    BUSY.fetch_sub(1, Ordering::SeqCst);
                    let _ = events.send(Event::WebVideo { url, id });
                });
            }
        }
        Command::WebAudio { url } => {
            // One at a time, on its own thread. A whole song is read as it plays (nothing is fetched whole); a preview is a small file.
            static BUSY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            use std::sync::atomic::Ordering;
            let events = tx.clone();
            if BUSY.fetch_add(1, Ordering::SeqCst) >= 1 {
                BUSY.fetch_sub(1, Ordering::SeqCst);
                cryptiom_notify::warn("music", "Another song is still being fetched; try again in a moment.");
                let _ = events.send(Event::WebAudio { url, id: None, queue: Vec::new() });
            } else {
                exec::spawn_blocking(move || {
                    use std::hash::{Hash, Hasher};
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    url.hash(&mut h);
                    let key = h.finish();
                    let (id, queue) = if cryptiom_client_model::links::music_stream_site(&url) {
                        match crate::stream::resolve_audio(&url) {
                            Ok((source, queue)) => {
                                let id = format!("webs.{key:016x}");
                                cryptiom_video::stream::stash(&id, source);
                                (Some(id), queue)
                            }
                            Err(e) => {
                                cryptiom_notify::error("music", format!("That song could not be played: {e}"));
                                (None, Vec::new())
                            }
                        }
                    } else if cryptiom_client_model::links::music_preview_site(&url) {
                        match crate::preview::fetch_preview_audio(&url) {
                            Ok((bytes, _title)) => {
                                let id = format!("webm.{key:016x}");
                                let _ = events.send(Event::FileReady { file_id: id.clone(), bytes });
                                (Some(id), Vec::new())
                            }
                            Err(e) => {
                                cryptiom_notify::error("music", format!("That preview could not be played: {e}"));
                                (None, Vec::new())
                            }
                        }
                    } else {
                        (None, Vec::new())
                    };
                    BUSY.fetch_sub(1, Ordering::SeqCst);
                    let _ = events.send(Event::WebAudio { url, id, queue });
                });
            }
        }
        Command::Typing { guild, channel, typing } => {
            // Best effort: a failure to say so is not worth interrupting the person for.
            let (g, ch) = ids(&guild, &channel)?;
            if let Err(e) = c.set_typing(&g, &ch, typing) {
                tracing::debug!(error = %e, "typing was not sent");
            }
        }
        Command::WatchTyping { channel } => {
            if *env.watching != channel {
                *env.watching = channel;
                env.typers.clear();
                *env.kick_typing = true;
                if let Some((guild, channel)) = env.watching.clone() {
                    send(Event::Typing { guild, channel, names: Vec::new() });
                }
            }
        }
        Command::SetCensor { level, gore } => scanner.set(level, gore),
        Command::Watch { guilds } => {
            c.set_watch(Some(guilds.iter().filter_map(|g| gid16(g).ok()).collect()));
        }
        Command::SeenChannel { guild, channel } => {
            c.clear_pings(&guild, Some(&channel));
            send(Event::Snapshot(snapshot(c)));
        }
        other => return Ok(Flow::Unhandled(other)),
    }
    Ok(Flow::Snapshot)
}
