//! Direct messages, safety numbers, cards, status and who is ignored or blocked.

use super::*;

/// Does the command if it is one of these; hands it back if it is not.
pub(in crate::controller) fn handle(c: &mut Client, env: &mut Env<'_>, cmd: Command) -> Result<Flow, cryptiom_client::ClientError> {
    let send = env.send;
    match cmd {
        Command::SaveCard { display_name, status_text, about, accent, clan_tag, avatar_path, clear_avatar } => {
            let avatar = if clear_avatar {
                Some(Vec::new())
            } else if avatar_path.trim().is_empty() {
                None
            } else {
                let path = avatar_path.trim();
                Some(std::fs::read(path).map_err(|e| cryptiom_client::ClientError::Local(format!("could not read the picture {path}: {e}")))?)
            };
            let card = cryptiom_client::card::Card { display_name: display_name.trim().to_owned(), status_text: status_text.trim().to_owned(), about: about.trim().to_owned(), accent, clan_tag: clan_tag.trim().to_owned() };
            c.set_my_card(card, avatar)?;
            send(Event::Notice("Profile saved.".into()));
            send(Event::Snapshot(snapshot(c)));
        }
        Command::Ignore { account, on } => {
            if on { c.ignore(&account)? } else { c.unignore(&account)? }
            send(Event::Snapshot(snapshot(c)));
        }
        Command::Block { account, on } => {
            if on { c.block(&account)? } else { c.unblock(&account)? }
            send(Event::Snapshot(snapshot(c)));
        }
        Command::SetPingLevel { guild, level } => {
            c.set_ping_level(
                &gid16(&guild)?,
                match level {
                    NotifyLevel::Nothing => cryptiom_pings::Level::Nothing,
                    NotifyLevel::Mentions => cryptiom_pings::Level::Mentions,
                    NotifyLevel::All => cryptiom_pings::Level::All,
                },
            )?;
        }
        Command::SetStatus { status } => c.set_status(match status {
            Status::Online => cryptiom_client::Presence::Online,
            Status::Idle => cryptiom_client::Presence::Idle,
            Status::DoNotDisturb => cryptiom_client::Presence::DoNotDisturb,
            Status::Invisible => cryptiom_client::Presence::Invisible,
        }),
        Command::StartDm { handle } => {
            let peer = c.start_dm(&handle)?;
            send(Event::Snapshot(snapshot(c)));
            send(Event::OpenDm { peer });
            return Ok(Flow::Quiet);
        }
        Command::StartDmWith { account } => {
            let peer = c.start_dm_with(&account)?;
            send(Event::Snapshot(snapshot(c)));
            send(Event::OpenDm { peer });
            return Ok(Flow::Quiet);
        }
        Command::Safety { peer, verified } => {
            if let Some(v) = verified {
                c.set_verified(&peer, v)?;
                send(Event::Snapshot(snapshot(c)));
            }
            let view = c.safety_number(&peer)?;
            send(Event::Safety { peer, number: view.number, state: safety_state(Some(view.status)) });
            return Ok(Flow::Quiet);
        }
        Command::SendDm { peer, text } => c.dm_send(&peer, &text)?,
        Command::AcceptDm { peer } => c.dm_accept(&peer)?,
        Command::DeclineDm { peer } => c.dm_decline(&peer)?,
        other => return Ok(Flow::Unhandled(other)),
    }
    Ok(Flow::Snapshot)
}
