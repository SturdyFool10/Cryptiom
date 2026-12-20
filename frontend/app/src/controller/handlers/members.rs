//! What is done about and for members: removal, roles, timeouts, nicknames and the identity server's team.

use super::*;

/// Does the command if it is one of these; hands it back if it is not.
pub(in crate::controller) fn handle(c: &mut Client, env: &mut Env<'_>, cmd: Command) -> Result<Flow, cryptiom_client::ClientError> {
    let send = env.send;
    match cmd {
        Command::SaveGuildPersona { guild, display_name, status_text, about, accent, clan_tag } => {
            let card = cryptiom_client::card::Card { display_name: display_name.trim().to_owned(), status_text: status_text.trim().to_owned(), about: about.trim().to_owned(), accent, clan_tag: clan_tag.trim().to_owned() };
            c.set_guild_persona(&gid16(&guild)?, card)?;
            send(Event::Notice("Server persona saved for this server.".into()));
            send(Event::Snapshot(snapshot(c)));
        }
        Command::ClearGuildPersona { guild } => {
            c.clear_guild_persona(&gid16(&guild)?)?;
            send(Event::Notice("Server persona removed.".into()));
            send(Event::Snapshot(snapshot(c)));
        }
        Command::Kick { guild, member } => c.kick(&gid16(&guild)?, &member)?,
        Command::Ban { guild, member } => c.ban(&gid16(&guild)?, &member)?,
        Command::Unban { guild, member } => c.unban(&gid16(&guild)?, &member)?,
        Command::SaveRole { guild, role, name, color, gradient, bloom, hoist, icon, permissions, default } => {
            let spec = cryptiom_client::RoleSpec { name, color, gradient, bloom, hoist, icon, permissions, default };
            match role {
                Some(role) => c.edit_role(&gid16(&guild)?, &role, &spec)?,
                None => c.create_role_with(&gid16(&guild)?, &spec)?,
            }
        }
        Command::Timeout { guild, member, secs } => c.timeout(&gid16(&guild)?, &member, secs)?,
        Command::EndTimeout { guild, member } => c.end_timeout(&gid16(&guild)?, &member)?,
        Command::VoiceModerate { guild, channel, member, what, to } => {
            let (g, ch) = ids(&guild, &channel)?;
            let to = to.map(|t| ids(&guild, &t)).transpose()?.map(|(_, t)| t);
            c.voice_moderate(&g, &ch, &member, &what, to.as_ref())?;
            send(Event::Snapshot(snapshot(c)));
        }
        Command::Team(action) => {
            use cryptiom_client_model::app::TeamCommand;
            match action {
                TeamCommand::Refresh => c.refresh_team()?,
                TeamCommand::MakeCode { days, uses } => c.team_make_code(days, uses)?,
                TeamCommand::SetRegistration { mode, questions } => c.team_set_registration(&mode, &questions)?,
                TeamCommand::SetPasskeys { enabled, rp_id, origins } => c.team_set_passkeys(enabled, &rp_id, &origins)?,
                TeamCommand::Act { who, action } => c.team_act(&who, &action)?,
                TeamCommand::SaveRole { id, name, rights, rank } => c.team_save_role(id.as_deref(), &name, rights, rank)?,
                TeamCommand::RemoveRole { id } => c.team_remove_role(&id)?,
                TeamCommand::Assign { who, role, on } => c.team_assign(&who, &role, on)?,
                TeamCommand::Users { query, offset } => c.team_users(&query, offset)?,
                TeamCommand::TransferOwner { who } => c.team_transfer_owner(&who)?,
            }
            send(Event::Snapshot(snapshot(c)));
            return Ok(Flow::Quiet);
        }
        Command::SetNickname { guild, member, nickname } => c.set_nickname(&gid16(&guild)?, &member, &nickname)?,
        Command::DeleteRole { guild, role } => c.delete_role(&gid16(&guild)?, &role)?,
        Command::SetRole { guild, member, role, assign } => c.set_role(&gid16(&guild)?, &member, &role, assign)?,
        other => return Ok(Flow::Unhandled(other)),
    }
    Ok(Flow::Snapshot)
}
