//! The things the worker does on its own, without being asked: looking for news, keeping up with other accounts, and telling the window.

use super::*;

/// Tells the window what the steps found, once however many found something.
pub(super) async fn publisher(ctx: std::sync::Arc<Ctx>, mut wake: Receiver<()>) {
    use std::sync::atomic::Ordering::AcqRel;
    while wake.recv().await.is_some() {
        if ctx.is_closed() {
            return;
        }
        let (snapshot_now, accounts_now) = (ctx.snapshot_dirty.swap(false, AcqRel), ctx.accounts_dirty.swap(false, AcqRel));
        if snapshot_now {
            let core = ctx.core.lock().await;
            if let Some(c) = core.client.as_ref() {
                ctx.send(Event::Snapshot(snapshot(c)));
            }
        }
        if accounts_now {
            let core = ctx.core.lock().await;
            let parked = ctx.parked.lock().await;
            ctx.send(ctx.accounts_event(&core.profile, core.client.is_some(), &parked.clients, &parked.news));
        }
    }
}

/// What a guild server says as it happens (somebody joined, left, muted or deafened in a call): the rosters are read and the window told at once, where the poll would
/// have found it up to a second and a half later. A wake can come at any time, from a connection of the client's own.
pub(super) async fn push_step(ctx: std::sync::Arc<Ctx>, mut kick: Receiver<()>) {
    while kick.recv().await.is_some() {
        if ctx.is_closed() {
            return;
        }
        let mut core = ctx.core.lock().await;
        let Some(c) = core.client.as_mut() else { continue };
        match c.apply_pushed() {
            Ok(true) => ctx.publish_snapshot(),
            Ok(false) => {}
            Err(e) => tracing::debug!(error = %e, "could not apply what a server said"),
        }
        // Being taken out of a call, or moved to another, is part of what a roster says.
        if c.follow_move().unwrap_or(false) {
            ctx.send(Event::Snapshot(snapshot(c)));
        }
        for n in c.take_notices() {
            ctx.send(Event::Notice(n));
        }
    }
}

/// New messages, roster changes and notices for the account on screen, and who is speaking in a call.
pub(super) async fn messages_step(ctx: std::sync::Arc<Ctx>) {
    let mut last_call_tick = std::time::Instant::now();
    let mut last_call_event = std::time::Instant::now();
    loop {
        let (in_call, testing, pictures, pace) = {
            let core = ctx.core.lock().await;
            (core.client.as_ref().is_some_and(|c| c.call().is_some()), core.client.as_ref().is_some_and(|c| c.camera_testing()), !core.shown_faces.is_empty(), core.client.as_ref().map(|c| c.picture_pace()))
        };
        // Pictures of cameras (the test's, or people in a call) are looked for in step with the rate the camera is set to give; otherwise they would arrive at the pace of the call's own beat.
        sturdy::time::sleep(if testing || pictures { pace.unwrap_or(Duration::from_millis(8)) } else if in_call { Duration::from_millis(120) } else { POLL_EVERY }).await;
        if ctx.is_closed() {
            return;
        }
        let mut core = ctx.core.lock().await;
        let core = &mut *core;
        let Some(c) = core.client.as_mut() else { continue };
        // A server's news wakes the worker through here (set again each time, so a client made since is covered).
        let kick = ctx.voice_kick.clone();
        c.set_push_waker(std::sync::Arc::new(move || {
            let _ = kick.send(());
        }));
        let id = c.my_avatar_id();
        if id != core.sent_avatar {
            if let Some(bytes) = id.as_deref().and_then(|i| c.avatar_bytes(i)) {
                ctx.send(Event::FileReady { file_id: format!("avatar.{}", id.as_deref().unwrap_or_default()), bytes: bytes.to_vec() });
            }
            core.sent_avatar = id;
        }
        if let Some(why) = c.camera_test_error() {
            ctx.send(Event::Notice(format!("The camera could not be tried: {why}")));
            ctx.send(Event::CameraTest { on: false });
        }
        if c.call().is_none() && c.camera_testing() {
            // Only the picture, as often as the camera gives one: a look at the servers in between would make it stutter.
            send_faces(&ctx, c, &mut core.seen_faces, &mut core.shown_faces);
            continue;
        } else if c.call().is_some() {
            // The call's own beat, apart from the poll below (which can stall or fail on things that have nothing to do with the call): its heartbeat, and who is in it.
            if last_call_tick.elapsed() >= CALL_TICK {
                last_call_tick = std::time::Instant::now();
                match c.call_tick() {
                    Ok(true) => ctx.publish_snapshot(),
                    Ok(false) => {}
                    Err(e) => tracing::debug!(error = %e, "call tick failed"),
                }
                if c.follow_move().unwrap_or(false) {
                    ctx.send(Event::Snapshot(snapshot(c)));
                }
                for n in c.take_notices() {
                    ctx.send(Event::Notice(n));
                }
            }
            // Cheap and frequent: who is speaking. The heavier check for new messages runs at the normal pace.
            if last_call_event.elapsed() >= Duration::from_millis(120) {
                last_call_event = std::time::Instant::now();
                ctx.send(Event::Call(call_snap(c)));
            }
            send_faces(&ctx, c, &mut core.seen_faces, &mut core.shown_faces);
            if core.last_poll.elapsed() < POLL_EVERY {
                continue;
            }
        } else {
            send_faces(&ctx, c, &mut core.seen_faces, &mut core.shown_faces);
        }
        core.last_poll = std::time::Instant::now();
        let guild_news = match c.poll() {
            Ok(u) => !u.is_empty(),
            Err(e) => {
                tracing::debug!(error = %e, "poll failed");
                false
            }
        };
        for n in c.take_notices() {
            ctx.send(Event::Notice(n));
            ctx.send(Event::Snapshot(snapshot(c)));
        }
        for reminder in c.event_reminders() {
            ctx.send(Event::Notice(reminder));
        }
        // A moderator may have moved this device to another voice channel: follow.
        if c.follow_move().unwrap_or_else(|e| {
            tracing::debug!(error = %e, "could not follow a move");
            false
        }) {
            ctx.send(Event::Snapshot(snapshot(c)));
        }
        let who_is_online = c.take_presence_changed();
        for id in c.take_new_avatars() {
            if let Some(bytes) = c.avatar_bytes(&id) {
                ctx.send(Event::FileReady { file_id: format!("avatar.{id}"), bytes: bytes.to_vec() });
            }
        }
        if guild_news || who_is_online {
            ctx.publish_snapshot();
        }
    }
}

/// What guilds not on screen have to say arrives by ping, through the one connection to the realm; the realm also answers it the moment
/// a direct message comes, so direct messages are looked at then, and every so often as a safety net.
pub(super) async fn directs_step(ctx: std::sync::Arc<Ctx>) {
    loop {
        sturdy::time::sleep(POLL_EVERY).await;
        if ctx.is_closed() {
            return;
        }
        let mut core = ctx.core.lock().await;
        let core = &mut *core;
        let Some(c) = core.client.as_mut() else { continue };
        let tick = c.pings_tick();
        let ping_news = !tick.notes.is_empty();
        let dm_news = if tick.dm_wake || !tick.listening || core.last_dm_poll.elapsed() >= Duration::from_secs(60) {
            core.last_dm_poll = std::time::Instant::now();
            c.poll_dms().unwrap_or_else(|e| {
                tracing::debug!(error = %e, "dm poll failed");
                false
            })
        } else {
            false
        };
        if ping_news || dm_news {
            ctx.publish_snapshot();
        }
    }
}

/// Moderators: new reports, and the messages they make visible.
pub(super) async fn reports_step(ctx: std::sync::Arc<Ctx>) {
    loop {
        sturdy::time::sleep(POLL_EVERY).await;
        if ctx.is_closed() {
            return;
        }
        let mut core = ctx.core.lock().await;
        let Some(c) = core.client.as_mut() else { continue };
        let before: Vec<String> = c.reports().iter().map(|r| r.id.clone()).collect();
        if let Err(e) = c.refresh_reports(false) {
            tracing::debug!(error = %e, "report check failed");
        }
        if c.reports().iter().map(|r| r.id.as_str()).ne(before.iter().map(String::as_str)) {
            ctx.publish_snapshot();
        }
    }
}

/// Who else is typing where the person is looking: a light check, a little quicker than the message poll, and at once when the watched
/// channel changes.
pub(super) async fn typing_step(ctx: std::sync::Arc<Ctx>, mut kick: Receiver<()>) {
    loop {
        let _ = sturdy::time::timeout(TYPING_LOOK_EVERY, kick.recv()).await;
        if ctx.is_closed() {
            return;
        }
        let mut core = ctx.core.lock().await;
        let core = &mut *core;
        let (Some(c), Some((guild, channel))) = (core.client.as_mut(), core.watching.clone()) else { continue };
        let now_typing = match ids(&guild, &channel) {
            Ok((g, ch)) => c.typers(&g, &ch).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        if now_typing != core.typers {
            core.typers = now_typing.clone();
            ctx.send(Event::Typing { guild, channel, names: now_typing });
        }
    }
}

/// Accounts that are unlocked but not shown keep up (and keep saying they are online), and the window is told what arrives. Each is
/// looked at as a task of its own, all at once.
pub(super) async fn parked_step(ctx: std::sync::Arc<Ctx>) {
    loop {
        sturdy::time::sleep(POLL_EVERY * 2).await;
        if ctx.is_closed() {
            return;
        }
        let mut parked = ctx.parked.lock().await;
        if parked.clients.is_empty() {
            continue;
        }
        let taken: Vec<(String, Client)> = parked.clients.drain().collect();
        let looks = taken
            .into_iter()
            .map(|(id, mut c)| async move {
                // A signed-in account that is not shown looks at no guild all the time (it hears of them by ping), and looks at its direct
                // messages when its realm says one may have come.
                let tick = c.pings_tick();
                let dms = if tick.dm_wake || !tick.listening { c.poll_dms().unwrap_or(false) } else { false };
                let arrived = c.poll().map(|u| !u.is_empty()).unwrap_or(false) | dms | !tick.notes.is_empty();
                (id, c, arrived)
            })
            .collect();
        let mut changed = false;
        for (id, c, arrived) in exec::join_all(looks).await.into_iter().flatten() {
            if arrived && parked.news.insert(id.clone()) {
                changed = true;
            }
            parked.clients.insert(id, c);
        }
        drop(parked);
        if changed {
            ctx.publish_accounts();
        }
    }
}

/// Tells the window about new pictures of the people in the call (and of the camera test), and who has one on screen now.
fn send_faces(ctx: &Ctx, c: &Client, seen: &mut std::collections::HashMap<String, u64>, shown: &mut Vec<String>) {
    let (fresh, present) = c.call_faces(seen);
    if !fresh.is_empty() || present != *shown {
        *shown = present.clone();
        let fresh = fresh.into_iter().map(|f| cryptiom_client_model::app::CallPicture { account: f.account, width: f.width, height: f.height, full: f.full, rgba: cryptiom_client_model::app::Pixels::new(f.rgba), number: f.number }).collect();
        ctx.send(Event::CallPictures { fresh, present });
    }
}
