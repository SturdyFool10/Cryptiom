//! Making and shaping servers: channels, invites, webhooks, events, emoji, and joining.

use super::*;

/// Does the command if it is one of these; hands it back if it is not.
pub(in crate::controller) fn handle(c: &mut Client, env: &mut Env<'_>, cmd: Command) -> Result<Flow, cryptiom_client::ClientError> {
    let send = env.send;
    let scanner = env.scanner;
    match cmd {
        Command::CreateGuild { server_link, name } => {
            send(Event::Busy("Creating the server...".into()));
            c.create_guild(&server_link, name.trim())?;
        }
        Command::CreateChannel { guild, name, kind, parent } => {
            use cryptiom_client_model::app::LayoutKind;
            send(Event::Busy("Creating...".into()));
            let g = gid16(&guild)?;
            let kind = match kind {
                LayoutKind::Text => cryptiom_client::NewChannel::Text,
                LayoutKind::Voice => cryptiom_client::NewChannel::Voice,
                LayoutKind::Category => cryptiom_client::NewChannel::Category,
            };
            c.create_channel(&g, &name, kind, parent.as_deref())?;
        }
        Command::MoveChannels { guild, moves } => {
            c.move_channels(&gid16(&guild)?, &moves)?;
        }
        Command::SetChannelPermissions { guild, channel, overwrites } => {
            c.set_channel_permissions(&gid16(&guild)?, &channel, &overwrites)?;
        }
        Command::SyncChannelPermissions { guild, channel } => {
            c.sync_channel_permissions(&gid16(&guild)?, &channel)?;
        }
        Command::DeleteChannel { guild, channel } => {
            c.delete_channel(&gid16(&guild)?, &channel)?;
        }
        Command::CreateInvite { guild, expires_secs, max_uses, requires_approval, role } => {
            let settings = cryptiom_client::InviteSettings { expires_in: (expires_secs > 0).then(|| std::time::Duration::from_secs(expires_secs)), max_uses, requires_approval, role: unhex16(&role) };
            c.create_invite(&gid16(&guild)?, &settings)?;
        }
        Command::RevokeInvite { guild, invite } => c.revoke_invite(&gid16(&guild)?, &invite)?,
        Command::CreateWebhook { guild, channel, name } => {
            let channel = cryptiom_core::ChannelId::from_bytes(unhex16(&channel).ok_or_else(|| cryptiom_client::ClientError::Local("unknown channel".into()))?);
            c.create_webhook(&gid16(&guild)?, &channel, name.trim())?;
        }
        Command::RevokeWebhook { guild, webhook } => c.revoke_webhook(&gid16(&guild)?, &webhook)?,
        Command::Join { link } => {
            send(Event::Busy("Joining...".into()));
            match c.application_form(link.trim())? {
                // The invite needs approval: the person answers the server's questions first.
                Some(form) => {
                    send(Event::Apply { link: link.trim().to_owned(), guild_name: form.guild_name, description: emoji::clean(&form.description), traits: form.traits.iter().map(|t| emoji::clean(t)).collect(), questions: form.questions });
                    return Ok(Flow::Quiet);
                }
                None => {
                    c.join(link.trim())?;
                }
            }
        }
        Command::Apply { link, answers } => {
            c.apply(link.trim(), answers)?;
            send(Event::Notice("Your application was sent. You will be let in as soon as someone accepts it.".into()));
        }
        Command::SetQuestions { guild, questions } => c.set_application_questions(&gid16(&guild)?, questions)?,
        Command::AcceptApplication { guild, member } => c.accept_application(&gid16(&guild)?, &member)?,
        Command::RejectApplication { guild, member } => c.reject_application(&gid16(&guild)?, &member)?,
        Command::SetExpiry { guild, channel, secs } => {
            let (g, ch) = ids(&guild, &channel)?;
            c.set_message_expiry(&g, &ch, secs)?;
        }
        Command::LoadOlder { guild, channel } => {
            let (g, ch) = ids(&guild, &channel)?;
            c.load_older(&g, &ch)?;
        }
        Command::LeaveGuild { guild } => c.leave_guild(&gid16(&guild)?)?,
        Command::ReconnectGuild { guild, link } => {
            send(Event::Busy("Looking for the community there...".into()));
            c.reconnect_guild(&gid16(&guild)?, &link)?;
        }
        Command::SetFallbacks { guild, links } => c.set_guild_fallbacks(&gid16(&guild)?, &links)?,
        Command::TransferGuild { guild, member } => c.transfer_guild_ownership(&gid16(&guild)?, &member)?,
        Command::MoveGuild { guild, to_link } => {
            send(Event::Busy("Moving the server... this can take a while for a big one".into()));
            let report = c.move_guild(&gid16(&guild)?, to_link.trim())?;
            send(Event::Notice(format!("The server moved. {} message{} and {} file{} came along; everyone follows the next time their computer looks.", report.messages, if report.messages == 1 { "" } else { "s" }, report.files, if report.files == 1 { "" } else { "s" })));
        }
        Command::SaveEvent { guild, id, title, description, starts_at, ends_at, place, channel } => {
            let channel = channel.map(|ch| ids(&guild, &ch)).transpose()?.map(|(_, ch)| ch);
            c.save_event(&gid16(&guild)?, id.as_deref(), &title, &description, starts_at, ends_at, &place, channel.as_ref())?
        }
        Command::DeleteEvent { guild, id } => c.delete_event(&gid16(&guild)?, &id)?,
        Command::EventInterest { guild, id, interested } => c.event_interest(&gid16(&guild)?, &id, interested)?,
        Command::AddExpression { guild, sound, name, path } => {
            let path = PathBuf::from(path.trim().trim_matches('"'));
            let bytes = std::fs::read(&path).map_err(|e| cryptiom_client::ClientError::Local(format!("could not read {}: {e}", path.display())))?;
            let file_name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            // With no name typed, the file's own name (without its ending) is used, made to fit.
            let name = if name.trim().is_empty() { path.file_stem().map(|n| n.to_string_lossy().chars().map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' }).take(32).collect::<String>()).unwrap_or_default() } else { name };
            send(Event::Busy("Adding...".into()));
            c.add_expression(&gid16(&guild)?, sound, &name, &file_name, bytes)?;
        }
        Command::RenameExpression { guild, id, name } => c.rename_expression(&gid16(&guild)?, &id, &name)?,
        Command::DeleteExpression { guild, id } => c.delete_expression(&gid16(&guild)?, &id)?,
        Command::FetchExpression { guild, hash } => {
            let bytes = c.expression_file(&gid16(&guild)?, &hash)?;
            let file_id = format!("expr.{hash}");
            // A custom emoji is a picture like any other: looked at here, and hidden by the same settings.
            scanner.submit(file_id.clone(), bytes.to_vec());
            send(Event::FileReady { file_id, bytes: bytes.to_vec() });
            return Ok(Flow::Quiet);
        }
        Command::PlaySound { guild, hash } => match hash {
            Some(hash) => c.play_sound(&gid16(&guild)?, &hash)?,
            None => c.stop_sound(),
        },
        Command::SaveServerProfile { guild, name, description, traits, default_notify } => {
            let profile = cryptiom_client::ServerProfile { name, description, traits, default_notify: default_notify.map(|n| match n { NotifyLevel::Nothing => 0, NotifyLevel::Mentions => 1, NotifyLevel::All => 2 }) };
            c.set_server_profile(&gid16(&guild)?, &profile)?;
        }
        other => return Ok(Flow::Unhandled(other)),
    }
    Ok(Flow::Snapshot)
}
