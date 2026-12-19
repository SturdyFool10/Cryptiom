//! The worker: the shared state, its start and the loop that runs the steps.

use super::*;

/// Where a security key's PIN request waits for the person's answer.
pub(super) type PinSlot = std::sync::Arc<std::sync::Mutex<Option<StdSender<String>>>>;

/// Starts the worker that owns the account and talks to the servers. Returns the window's two ends and the work itself, a future for
/// the caller to hand to the engine's runtime (`exec::spawn`) once that is running: the engine's pool does not exist before then.
pub fn start(profile: PathBuf) -> (CommandSender<Command>, EventReceiver<Event>, impl std::future::Future<Output = ()> + Send + 'static) {
    let (cmd_tx, mut ui_rx) = channel::<Command>();
    let (main_tx, cmd_rx) = channel::<Command>();
    let (ev_tx, ev_rx) = event_channel();
    let pin_slot: PinSlot = Default::default();
    // The worker can be busy for minutes inside a passkey ceremony (waiting for a phone), and a PIN typed meanwhile must
    // still reach it. This task hands PINs straight to the waiting ceremony and everything else on to the worker.
    let slot = pin_slot.clone();
    let route = async move {
        while let Some(cmd) = ui_rx.recv().await {
            match cmd {
                Command::PasskeyPin { pin } => {
                    if let Some(reply) = slot.lock_or_recover().take() {
                        let _ = reply.send(pin);
                    }
                }
                other => {
                    if main_tx.send(other).is_err() {
                        return;
                    }
                }
            }
        }
    };
    let work = async move {
        exec::spawn(route);
        run(profile, cmd_rx, ev_tx, pin_slot).await;
    };
    (cmd_tx, ev_rx, work)
}

/// Forwards a ceremony's prompts to the window until the ceremony ends (its sender is dropped).
pub(super) fn forward_prompts(rx: StdReceiver<cryptiom_client_passkey::Prompt>, events: Sender<Event>, slot: PinSlot) {
    use cryptiom_client_model::app::PasskeyUpdate;
    use cryptiom_client_passkey::Prompt;
    let _ = std::thread::Builder::new().name("passkey-prompts".into()).spawn(move || {
        while let Ok(prompt) = rx.recv() {
            let update = match prompt {
                Prompt::ShowQr { url } => PasskeyUpdate::Qr { url },
                Prompt::HideQr => PasskeyUpdate::HideQr,
                Prompt::NeedPin { reply } => {
                    *slot.lock_or_recover() = Some(reply);
                    PasskeyUpdate::NeedPin
                }
                other => PasskeyUpdate::Message(cryptiom_client_passkey::describe(&other)),
            };
            if events.send(Event::Passkey(update)).is_err() {
                return;
            }
        }
    });
}

/// How a passkey is reached, remembered beside the profile so the next sign-in knows what to ask for. Not a secret.
pub(super) fn method_file(profile: &std::path::Path) -> PathBuf {
    profile.with_extension("passkey")
}

/// The passkey provider for a method (`"phone"` or `"key"`), wired to the window.
pub(super) fn passkey_provider(method: &str, events: &Sender<Event>, slot: &PinSlot) -> Result<Box<dyn cryptiom_client::PasskeyProvider>, cryptiom_client::ClientError> {
    use cryptiom_client_passkey::{AuthenticatorProvider, HardwareKeys, PhoneAuthenticator, prompts};
    let (tx, rx) = prompts();
    forward_prompts(rx, events.clone(), slot.clone());
    // Two minutes: the realm's challenge lasts about that long.
    let timeout = Duration::from_secs(110);
    Ok(if method == "phone" {
        Box::new(AuthenticatorProvider::new(PhoneAuthenticator::new(timeout), tx, false))
    } else {
        let keys = HardwareKeys::new(timeout).map_err(|e| cryptiom_client::ClientError::Local(format!("security keys cannot be used here: {}", e.user_message())))?;
        Box::new(AuthenticatorProvider::new(keys, tx, true))
    })
}

/// What the tasks share. Whoever holds the lock has the account to themselves, as the single worker did.
pub(super) struct Core {
    pub(super) profile: PathBuf,
    /// The account on screen.
    pub(super) client: Option<Client>,
    /// Whether the open account's name has been written beside its profile for the chooser.
    pub(super) labelled: bool,
    /// The channel whose typing is followed, and who was typing in it at the last look.
    pub(super) watching: Option<(String, String)>,
    pub(super) typers: Vec<String>,
    /// The id of our own avatar the window has been given the picture of.
    pub(super) sent_avatar: Option<String>,
    /// For each person in a call whose picture the window has been given, the number of the last one.
    pub(super) seen_faces: std::collections::HashMap<String, u64>,
    /// Who had a picture on screen the last time the window was told.
    pub(super) shown_faces: Vec<String>,
    pub(super) last_poll: std::time::Instant,
    pub(super) last_dm_poll: std::time::Instant,
}

/// Accounts already unlocked in this window but not shown. They have a lock of their own, so keeping them up to date does not hold up the
/// account on screen.
pub(super) struct Parked {
    pub(super) clients: std::collections::HashMap<String, Client>,
    /// Which of them have had something arrive since they were last shown.
    pub(super) news: std::collections::HashSet<String>,
}

/// The tasks and what they share. Lock order, where both are needed: `core`, then `parked`.
pub(super) struct Ctx {
    pub(super) core: AsyncMutex<Core>,
    pub(super) parked: AsyncMutex<Parked>,
    pub(super) tx: Sender<Event>,
    pub(super) accounts: crate::accounts::Accounts,
    pub(super) scanner: crate::scanner::Scanner,
    pub(super) pin_slot: PinSlot,
    /// The window is gone: every task ends at its next look.
    pub(super) closed: std::sync::atomic::AtomicBool,
    /// Something changed that the window has to be told, and the publisher is asked once however many steps said so.
    pub(super) snapshot_dirty: std::sync::atomic::AtomicBool,
    pub(super) accounts_dirty: std::sync::atomic::AtomicBool,
    pub(super) publish: CommandSender<()>,
    /// Look at who is typing now (the channel being watched changed).
    pub(super) typing_kick: CommandSender<()>,
    /// A guild server said something changed in a voice call (from a connection that is not on this task): the rosters are read now.
    pub(super) voice_kick: CommandSender<()>,
}

impl Ctx {
    pub(super) fn send(&self, e: Event) -> bool {
        self.tx.send(e).is_ok()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Asks for a fresh snapshot to go to the window. Many steps asking at once cost one snapshot.
    pub(super) fn publish_snapshot(&self) {
        if !self.snapshot_dirty.swap(true, std::sync::atomic::Ordering::AcqRel) {
            let _ = self.publish.send(());
        }
    }

    /// Asks for the list of accounts to be sent again.
    pub(super) fn publish_accounts(&self) {
        if !self.accounts_dirty.swap(true, std::sync::atomic::Ordering::AcqRel) {
            let _ = self.publish.send(());
        }
    }

    pub(super) fn accounts_event(&self, profile: &std::path::Path, shown: bool, parked: &std::collections::HashMap<String, Client>, news: &std::collections::HashSet<String>) -> Event {
        let current = self.accounts.id_for(profile);
        let mut list = self.accounts.entries(profile);
        for a in &mut list {
            a.signed_in = parked.contains_key(&a.id) || (shown && a.id == current);
            a.news = news.contains(&a.id);
        }
        Event::Accounts { list, current }
    }
}

/// The worker, as tasks. Each step is a task of its own and waits (an `.await`, so it holds no thread) for its own timer or for what it
/// depends on; steps that touch the account on screen take turns on its lock, so a command waits for one step at most, never for a whole
/// round; accounts that are not on screen are polled all at once, each as its own task; and the window is told by one task that merges
/// whatever the steps found. Nothing here starts before the first event is out, and the commands task is the last to end.
pub(super) async fn run(profile: PathBuf, rx: Receiver<Command>, tx: Sender<Event>, pin_slot: PinSlot) {
    let accounts = crate::accounts::Accounts::new(&profile);
    // Pictures are looked at by a task of their own: the first look may have to fetch the model.
    let scanner = crate::scanner::Scanner::start(tx.clone());
    let (publish, publish_rx) = channel::<()>();
    let (typing_kick, typing_kick_rx) = channel::<()>();
    let (voice_kick, voice_kick_rx) = channel::<()>();
    let now = std::time::Instant::now();
    let ctx = std::sync::Arc::new(Ctx {
        core: AsyncMutex::new(Core { profile: profile.clone(), client: None, labelled: false, watching: None, typers: Vec::new(), sent_avatar: None, seen_faces: Default::default(), shown_faces: Vec::new(), last_poll: now, last_dm_poll: now }),
        parked: AsyncMutex::new(Parked { clients: Default::default(), news: Default::default() }),
        tx,
        accounts,
        scanner,
        pin_slot,
        closed: Default::default(),
        snapshot_dirty: Default::default(),
        accounts_dirty: Default::default(),
        publish,
        typing_kick,
        voice_kick,
    });
    {
        let empty = Default::default();
        if !ctx.send(Event::Start { profile_exists: profile.exists() }) || !ctx.send(ctx.accounts_event(&profile, false, &empty, &Default::default())) || !ctx.send(Event::DuressSet(crate::security::is_set(&profile))) {
            return;
        }
    }
    // Voice isolation runs as jobs on the engine's pool, started when there is sound to filter and over when there is none.
    cryptiom_client::set_task_runner(Box::new(exec::spawn_blocking_boxed));
    exec::spawn(publisher(ctx.clone(), publish_rx));
    exec::spawn(messages_step(ctx.clone()));
    exec::spawn(directs_step(ctx.clone()));
    exec::spawn(reports_step(ctx.clone()));
    exec::spawn(typing_step(ctx.clone(), typing_kick_rx));
    exec::spawn(push_step(ctx.clone(), voice_kick_rx));
    exec::spawn(parked_step(ctx.clone()));
    commands_step(ctx, rx).await;
}
