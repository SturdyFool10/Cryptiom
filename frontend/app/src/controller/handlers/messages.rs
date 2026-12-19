//! Sending, changing and reporting messages, files, threads and polls.

use super::*;
use cryptiom_core::GuildId;

/// Does the command if it is one of these; hands it back if it is not.
pub(in crate::controller) fn handle(c: &mut Client, env: &mut Env<'_>, cmd: Command) -> Result<Flow, cryptiom_client::ClientError> {
    let send = env.send;
    let scanner = env.scanner;
    match cmd {
        Command::Send { guild, channel, text, reply_to, reply_ping, mode } => {
            let (g, ch) = ids(&guild, &channel)?;
            let mode = match mode {
                SendMode::Everyone => cryptiom_client::SendMode::Everyone,
                SendMode::Only { accounts, roles } => cryptiom_client::SendMode::Only { accounts, roles },
                SendMode::Unencrypted => cryptiom_client::SendMode::Unencrypted,
            };
            c.send_as_replying(&g, &ch, &text, reply_to.as_deref(), reply_ping, &mode)?;
        }
        Command::ReportMessage { guild, channel, message, reason, note } => {
            let (g, ch) = ids(&guild, &channel)?;
            c.report_message(&g, &ch, &message, &reason, &note)?;
            send(Event::Notice("Report sent. The moderators of this server can now see that message, and that you reported it.".into()));
        }
        Command::DismissReport { guild, report } => {
            let g = unhex16(&guild).map(cryptiom_core::GuildId::from_bytes).ok_or_else(|| cryptiom_client::ClientError::Local("unknown server".into()))?;
            c.dismiss_report(&g, &report)?;
        }
        Command::RefreshReports => c.refresh_reports(true)?,
        Command::EditMessage { guild, channel, message, text } => {
            let (g, ch) = ids(&guild, &channel)?;
            c.edit(&g, &ch, &message, text.trim())?;
        }
        Command::DeleteMessage { guild, channel, message } => {
            let (g, ch) = ids(&guild, &channel)?;
            c.delete(&g, &ch, &message)?;
        }
        Command::React { guild, channel, message, emoji, add } => {
            let (g, ch) = ids(&guild, &channel)?;
            c.react(&g, &ch, &message, &emoji, add)?;
        }
        Command::SendFiles { guild, channel, files, pasted, caption } => {
            let (g, ch) = ids(&guild, &channel)?;
            send(Event::Busy("Encrypting and uploading...".into()));
            let files: Vec<(PathBuf, String, bool)> = files.into_iter().map(|(path, name, spoiler)| (PathBuf::from(path), name, spoiler)).collect();
            if pasted.is_empty() {
                c.send_files_as(&g, &ch, &files, &caption)?;
            } else {
                // Pictures from the clipboard go from memory, in the same message as any files.
                let mut all = Vec::with_capacity(files.len() + pasted.len());
                for (path, name, spoiler) in &files {
                    let bytes = std::fs::read(path).map_err(|e| cryptiom_client::ClientError::Local(format!("cannot read {}: {e}", path.display())))?;
                    all.push((name.clone(), bytes, *spoiler));
                }
                all.extend(pasted);
                c.send_attachments(&g, &ch, all, &caption)?;
            }
        }
        Command::FetchFile { guild, file_id } => {
            let g = GuildId::from_bytes(unhex16(&guild).ok_or_else(|| cryptiom_client::ClientError::Local("unknown server".into()))?);
            let bytes = c.fetch_file(&g, &file_id)?;
            scanner.submit(file_id.clone(), bytes.clone());
            send(Event::FileReady { file_id, bytes });
            return Ok(Flow::Quiet);
        }
        Command::SaveFile { guild, file_id, name } => {
            let g = GuildId::from_bytes(unhex16(&guild).ok_or_else(|| cryptiom_client::ClientError::Local("unknown server".into()))?);
            // Decrypted a piece at a time straight into the new file: a big video is never held in memory.
            send(Event::Busy("Downloading and decrypting...".into()));
            let path = unique_download_path(&safe_file_name(&name));
            c.save_file(&g, &file_id, &path)?;
            send(Event::Notice(format!("Saved to {}", path.display())));
            return Ok(Flow::Quiet);
        }
        Command::SendPoll { guild, channel, question, options, multi, ends_secs } => {
            let (g, ch) = ids(&guild, &channel)?;
            c.send_poll(&g, &ch, &question, &options, multi, (ends_secs > 0).then(|| std::time::Duration::from_secs(ends_secs)), None)?;
        }
        Command::Vote { guild, channel, poll, choices } => {
            let (g, ch) = ids(&guild, &channel)?;
            c.vote(&g, &ch, &poll, &choices)?;
        }
        Command::SendInThread { guild, channel, root, text } => {
            let (g, ch) = ids(&guild, &channel)?;
            c.send_in_thread(&g, &ch, &root, &text)?;
        }
        Command::CreateThread { guild, channel, name, private, members, root } => {
            let (g, ch) = ids(&guild, &channel)?;
            c.create_thread(&g, &ch, &name, private, &members, root.as_deref())?;
        }
        Command::UpdateThread { guild, channel, thread, name, archived, members } => {
            let (g, ch) = ids(&guild, &channel)?;
            c.update_thread(&g, &ch, &thread, name.as_deref(), archived, members.as_deref())?;
        }
        other => return Ok(Flow::Unhandled(other)),
    }
    Ok(Flow::Snapshot)
}
