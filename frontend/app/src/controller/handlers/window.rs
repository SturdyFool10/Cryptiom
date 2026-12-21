//! What the window is looking at: the channel on screen, what is typed, previews and the picture filter.

use super::*;

/// Does the command if it is one of these; hands it back if it is not.
pub(in crate::controller) fn handle(c: &mut Client, env: &mut Env<'_>, cmd: Command) -> Result<Flow, frontend_client::ClientError> {
    let send = env.send;
    let tx = env.tx;
    let scanner = env.scanner;
    match cmd {
        Command::Preview { url } => web::preview(tx, scanner, url),
        Command::WebImage { url } => web::web_image(tx, scanner, url),
        Command::WebVideo { url } => web::web_video(tx, url),
        Command::WebAudio { url } => web::web_audio(tx, url),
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
