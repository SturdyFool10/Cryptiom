//! What the person asks for, one command at a time: signing in and out, and handing the rest to the handlers.

use super::*;

/// What the person asks for, one command at a time and in order. It has the account to itself while one runs.
pub(super) async fn commands_step(ctx: std::sync::Arc<Ctx>, mut rx: Receiver<Command>) {
    let mut ended = false;
    while !ended {
        let Some(cmd) = rx.recv().await else { break };
        let mut core = ctx.core.lock().await;
        let mut pk = ctx.parked.lock().await;
        // The account's state is handed to the code below as plain variables and put back when the command is done.
        let mut profile = std::mem::take(&mut core.profile);
        let mut client = core.client.take();
        let mut labelled = core.labelled;
        let mut watching = core.watching.take();
        let mut typers = std::mem::take(&mut core.typers);
        let mut sent_avatar = core.sent_avatar.take();
        let mut parked = std::mem::take(&mut pk.clients);
        let mut news = std::mem::take(&mut pk.news);
        let (tx, scanner, accounts, pin_slot) = (&ctx.tx, &ctx.scanner, &ctx.accounts, &ctx.pin_slot);
        let send = |e: Event| tx.send(e).is_ok();
        let list_of = |profile: &std::path::Path, shown: bool, parked: &std::collections::HashMap<String, Client>, news: &std::collections::HashSet<String>| ctx.accounts_event(profile, shown, parked, news);
        let mut kick_typing = false;
        'body: {
        let mut go_to: Option<PathBuf> = None;
        let mut wiped = false;
        let result: Result<(), cryptiom_client::ClientError> = (|| {
            match cmd {
                Command::Quit => return Ok(()),
                Command::Lock => {
                    // Back to the passphrase. A call keeps the app open (the window does not ask while one is on, and this does not either).
                    if client.as_ref().is_some_and(|c| c.call().is_some()) {
                        return Ok(());
                    }
                    for mut c in client.take().into_iter().chain(parked.drain().map(|(_, c)| c)) {
                        c.go_offline();
                    }
                    news.clear();
                    sent_avatar = None;
                    watching = None;
                    labelled = false;
                    go_to = Some(profile.clone());
                }
                Command::SetDuress { passphrase, duress } => {
                    if cryptiom_client::ProfileStore::open(&profile, &passphrase).is_err() {
                        return Err(cryptiom_client::ClientError::Local("That is not this account's passphrase.".into()));
                    }
                    if let Some(d) = &duress {
                        if d.chars().count() < 4 {
                            return Err(cryptiom_client::ClientError::Local("A duress password is at least 4 characters.".into()));
                        }
                        if *d == passphrase {
                            return Err(cryptiom_client::ClientError::Local("The duress password has to be different from your passphrase, or unlocking would delete your accounts.".into()));
                        }
                    }
                    crate::security::set(&profile, duress.as_deref()).map_err(cryptiom_client::ClientError::Local)?;
                    send(Event::DuressSet(crate::security::is_set(&profile)));
                }
                Command::SwitchAccount { id } => go_to = Some(accounts.path_of(&id).ok_or_else(|| cryptiom_client::ClientError::Local(format!("the account \"{id}\" is not kept on this computer")))?),
                Command::AddAccount => go_to = Some(accounts.fresh_path()),
                Command::RemoveAccount { id } => {
                    let path = accounts.path_of(&id).ok_or_else(|| cryptiom_client::ClientError::Local(format!("the account \"{id}\" is not kept on this computer")))?;
                    let shown = accounts.id_for(&profile) == id;
                    let gone = if shown { client.take() } else { parked.remove(&id) };
                    if let Some(mut c) = gone {
                        let _ = c.leave_call();
                        c.go_offline();
                    }
                    news.remove(&id);
                    crate::accounts::delete(&path).map_err(cryptiom_client::ClientError::Local)?;
                    if shown {
                        // Show another account on this computer, or the sign-up screen when it was the last.
                        let others = accounts.entries(&profile);
                        go_to = others.iter().filter(|a| a.id != id).filter_map(|a| accounts.path_of(&a.id)).find(|p| p.exists()).or(Some(path));
                        sent_avatar = None;
                    } else {
                        send(list_of(&profile, client.is_some(), &parked, &news));
                    }
                }
                Command::DeleteMyAccount { password } => {
                    let id = accounts.id_for(&profile);
                    let path = accounts.path_of(&id).ok_or_else(|| cryptiom_client::ClientError::Local("this account is not kept on this computer".into()))?;
                    let c = client.as_mut().ok_or_else(|| cryptiom_client::ClientError::Local("no account is open".into()))?;
                    send(Event::Busy("Ending your account...".into()));
                    c.delete_my_account(&password)?;
                    if let Some(mut c) = client.take() {
                        let _ = c.leave_call();
                        c.go_offline();
                    }
                    news.remove(&id);
                    crate::accounts::delete(&path).map_err(cryptiom_client::ClientError::Local)?;
                    // Another account on this computer, or the sign-up screen when it was the last.
                    let others = accounts.entries(&profile);
                    go_to = others.iter().filter(|a| a.id != id).filter_map(|a| accounts.path_of(&a.id)).find(|p| p.exists()).or(Some(path));
                    sent_avatar = None;
                    send(Event::Notice("Your account was ended. Its keys and messages were removed from this computer.".into()));
                }
                Command::CreateAccount { home_link, handle, password, realm_invite, application, passphrase } => {
                    send(Event::Busy("Creating your account and encrypting your profile...".into()));
                    let (c, codes) = Client::create_account_with(&profile, &passphrase, &home_link, &handle, &password, realm_invite.as_deref().filter(|s| !s.trim().is_empty()), &application)?;
                    send(Event::RecoveryCodes(codes));
                    let mut c = c;
                    if c.take_owner_welcome() {
                        send(Event::OwnerWelcome);
                    }
                    send(Event::Ready(snapshot(&c)));
                    client = Some(c);
                }
                Command::RecoverAccount { home_link, handle, recovery_code, new_password, passphrase } => {
                    send(Event::Busy("Recovering your account and rejoining your servers...".into()));
                    let (mut c, codes) = Client::recover_account(&profile, &passphrase, &home_link, &handle, &recovery_code, &new_password)?;
                    let _ = c.poll();
                    send(Event::RecoveryCodes(codes));
                    send(Event::Ready(snapshot(&c)));
                    client = Some(c);
                }
                Command::JoinAccount { home_link, handle, password, pairing, passphrase, passkey } => {
                    use cryptiom_client_model::app::PasskeyChoice;
                    send(Event::Busy("Signing in and joining your servers...".into()));
                    let method = match passkey {
                        PasskeyChoice::None => None,
                        PasskeyChoice::Key => Some("key"),
                        PasskeyChoice::Phone => Some("phone"),
                    };
                    let provider = match method {
                        Some(m) => Some(passkey_provider(m, tx, pin_slot)?),
                        None => None,
                    };
                    // With no pairing code, the username and password alone bring the account here.
                    let mut c = if handle.trim().is_empty() {
                        // No username: the passkey says which account this is.
                        let provider = provider.ok_or_else(|| cryptiom_client::ClientError::Local("leave the username empty only when signing in with a passkey; choose a passkey option below, or type your username".into()))?;
                        Client::sign_in_with_passkey(&profile, &passphrase, &home_link, &password, provider)?
                    } else if pairing.trim().is_empty() { Client::sign_in_with_password(&profile, &passphrase, &home_link, &handle, &password, provider)? } else { Client::join_account(&profile, &passphrase, &home_link, &handle, &password, &pairing, provider)? };
                    if let Some(m) = method
                        && let Err(e) = std::fs::write(method_file(&profile), m)
                    {
                        tracing::warn!(error = %e, "could not remember the passkey method");
                    }
                    let _ = c.poll();
                    send(Event::Ready(snapshot(&c)));
                    client = Some(c);
                }
                Command::Unlock { passphrase } if crate::security::is_duress(&profile, &passphrase) => {
                    // Nothing is said, asked, or sent anywhere: every account here is deleted and the app is a fresh install.
                    for mut c in client.take().into_iter().chain(parked.drain().map(|(_, c)| c)) {
                        let _ = c.leave_call();
                        c.go_offline();
                    }
                    news.clear();
                    if let Err(e) = crate::security::wipe(&profile, &accounts.all_paths()) {
                        tracing::warn!(error = %e, "the duress wipe left something behind");
                    }
                    wiped = true;
                }
                Command::Unlock { passphrase } => {
                    send(Event::Busy("Unlocking...".into()));
                    // An account with a passkey asks for it right here, so the provider is ready before the password is tried.
                    let method = std::fs::read_to_string(method_file(&profile)).unwrap_or_default();
                    let provider = match method.trim() {
                        m @ ("phone" | "key") => Some(passkey_provider(m, tx, pin_slot)?),
                        _ => None,
                    };
                    let mut c = Client::unlock(&profile, &passphrase, provider)?;
                    let _ = c.poll();
                    let _ = c.refresh_team();
                    send(Event::Ready(snapshot(&c)));
                    client = Some(c);
                }
                other => {
                    // The window tells the controller what is on screen and what to hide as soon as it opens, before anyone has signed in. That is
                    // not something to complain about on the sign-in screen: there is nothing to apply it to yet (the censor setting is sent again
                    // once signed in).
                    if client.is_none() && matches!(other, Command::Watch { .. } | Command::WatchTyping { .. } | Command::SeenChannel { .. } | Command::Typing { .. } | Command::SetCensor { .. }) {
                        if let Command::SetCensor { level, gore } = &other {
                            scanner.set(*level, *gore);
                        }
                        return Ok(());
                    }
                    let Some(c) = client.as_mut() else { return Err(cryptiom_client::ClientError::Local("sign in first".into())) };
                    let mut env = handlers::Env { send: &send, tx, scanner, pin_slot, profile: &profile, watching: &mut watching, typers: &mut typers, kick_typing: &mut kick_typing };
                    match handlers::dispatch(c, &mut env, other)? {
                        handlers::Flow::Snapshot => {
                            send(Event::Snapshot(snapshot(c)));
                        }
                        _ => {}
                    }
                }
            }
            Ok(())
        })();
        if wiped {
            profile = accounts.first_path();
            sent_avatar = None;
            watching = None;
            labelled = false;
            send(Event::Wiped);
            send(Event::Start { profile_exists: false });
            send(list_of(&profile, false, &parked, &news));
            send(Event::DuressSet(false));
            break 'body;
        }
        if result.is_ok()
            && let Some(next) = go_to.take()
        {
            // The account that was shown stays unlocked and online in the background, except that a call ends:
            // voice is one place at a time.
            if let Some(mut c) = client.take() {
                let _ = c.leave_call();
                // An account that is not shown looks at no guild all the time; it hears of them by ping.
                c.set_watch(Some(Vec::new()));
                parked.insert(accounts.id_for(&profile), c);
            }
            sent_avatar = None;
            let next_id = accounts.id_for(&next);
            profile = next;
            news.remove(&next_id);
            if let Some(c) = parked.remove(&next_id) {
                // Already unlocked: no passphrase needed, it just comes to the front.
                labelled = true;
                send(Event::Reset);
                send(Event::Ready(snapshot(&c)));
                client = Some(c);
            } else {
                labelled = false;
                send(Event::Start { profile_exists: profile.exists() });
                send(Event::DuressSet(crate::security::is_set(&profile)));
            }
            send(list_of(&profile, client.is_some(), &parked, &news));
        }
        if !labelled && let Some(c) = client.as_ref() {
            labelled = true;
            crate::accounts::remember(&profile, c.handle());
            send(list_of(&profile, true, &parked, &news));
        }
        if let Err(e) = result {
            tracing::warn!(error = %e, "command failed");
            if let cryptiom_client::ClientError::ApplicationNeeded(questions) = &e {
                send(Event::ApplicationQuestions(questions.clone()));
            }
            if !send(Event::Error(e.user_message())) {
                ended = true;
            }
        }
        }
        core.profile = profile;
        core.client = client;
        core.labelled = labelled;
        core.watching = watching;
        core.typers = typers;
        core.sent_avatar = sent_avatar;
        pk.clients = parked;
        pk.news = news;
        drop(pk);
        drop(core);
        if kick_typing {
            let _ = ctx.typing_kick.send(());
        }
    }
    // The window closed: say so, so others do not wait for the declaration to expire.
    ctx.closed.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut core = ctx.core.lock().await;
    // A call is left now rather than left to the server's idle sweep, so the others do not see a ghost for however long that takes.
    if let Some(c) = core.client.as_mut() {
        let _ = c.leave_call();
        c.go_offline();
    }
    for c in ctx.parked.lock().await.clients.values_mut() {
        let _ = c.leave_call();
        c.go_offline();
    }
    let _ = ctx.publish.send(());
    let _ = ctx.typing_kick.send(());
}
