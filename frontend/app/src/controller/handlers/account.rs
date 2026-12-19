//! The account's computers, passkeys and password.

use super::*;

/// Does the command if it is one of these; hands it back if it is not.
pub(in crate::controller) fn handle(c: &mut Client, env: &mut Env<'_>, cmd: Command) -> Result<Flow, cryptiom_client::ClientError> {
    let send = env.send;
    let tx = env.tx;
    let pin_slot = env.pin_slot;
    let profile = env.profile;
    match cmd {
        Command::RevokeDevice { device } => c.revoke_device(&device)?,
        Command::AddComputer => {
            use cryptiom_client_model::app::PairingUpdate;
            let outcome = c.pair_new_device(|text| {
                send(Event::Pairing(PairingUpdate::Code(text.to_owned())));
            }, cryptiom_client::pairing::PAIRING_WAIT);
            match outcome {
                Ok(()) => {
                    send(Event::Pairing(PairingUpdate::Done("The new computer was added. It can now sign in and join your servers.".into())));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "adding a computer failed");
                    send(Event::Pairing(PairingUpdate::Failed(e.user_message())));
                }
            }
            return Ok(Flow::Quiet);
        }
        Command::JoinAccount { .. } | Command::RecoverAccount { .. } => return Ok(Flow::Quiet),
        Command::AddPasskey { phone } => {
            use cryptiom_client_model::app::PasskeyUpdate;
            let method = if phone { "phone" } else { "key" };
            send(Event::Passkey(PasskeyUpdate::Message(if phone { "Starting... a QR code will appear.".into() } else { "Starting... plug in or hold up your security key.".into() })));
            let outcome = passkey_provider(method, tx, pin_slot).map(|p| c.set_passkey_provider(p)).and_then(|()| c.add_passkey());
            match outcome {
                Ok(()) => {
                    // Remember how to ask for it at the next sign-in.
                    if let Err(e) = std::fs::write(method_file(&profile), method) {
                        tracing::warn!(error = %e, "could not remember the passkey method");
                    }
                    send(Event::Passkey(PasskeyUpdate::Done("Passkey added. From now on, signing in needs it as well as your password.".into())));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "adding a passkey failed");
                    send(Event::Passkey(PasskeyUpdate::Failed(e.user_message())));
                }
            }
            return Ok(Flow::Quiet);
        }
        Command::PasskeyPin { .. } => return Ok(Flow::Quiet),
        Command::ChangePassword { current, new } => {
            c.change_password(&current, &new)?;
            send(Event::Notice("Your password was changed. Other devices will be asked to sign in again.".into()));
            return Ok(Flow::Quiet);
        }
        Command::MoveAccount { to_link, password, invite } => {
            send(Event::Busy("Moving your account...".into()));
            let codes = c.move_account(to_link.trim(), &password, Some(invite.as_str()))?;
            send(Event::Notice("Your account moved. Everyone you talk to is told, and your servers carry you over.".into()));
            if !codes.is_empty() {
                send(Event::RecoveryCodes(codes));
            }
        }
        other => return Ok(Flow::Unhandled(other)),
    }
    Ok(Flow::Snapshot)
}
