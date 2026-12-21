//! The window's own state: what is on screen, the forms and dialogs open, and the settings it keeps.

use super::*;

mod message_list;
mod overlays;
mod profile_ui;
mod appearance;
mod inputs;
mod time;

pub(super) use self::message_list::MessageListState;
pub(super) use self::overlays::OverlayState;
pub(super) use self::profile_ui::ProfileUiState;
pub(super) use self::appearance::AppearanceState;
pub(super) use self::inputs::InputState;
pub(super) use self::time::TimeState;

mod camera;
mod session;
mod sound;
mod graphics;
mod media;
mod animation;
mod composer;
mod censor;
mod panels;
mod calls;
mod threads;
mod guild_forms;
mod security;
mod console;
mod text_view;
mod settings_page;

pub(super) use self::camera::CameraState;
pub(super) use self::sound::SoundState;
pub(super) use self::graphics::GraphicsState;
pub(super) use self::media::MediaState;
pub(super) use self::animation::AnimationState;
pub(super) use self::composer::ComposerState;
pub(super) use self::censor::CensorState;
pub(super) use self::panels::PanelState;
pub(super) use self::calls::CallUiState;
pub(super) use self::threads::ThreadState;
pub(super) use self::guild_forms::GuildFormState;
pub(super) use self::security::SecurityState;
pub(super) use self::console::ConsoleState;
pub(super) use self::text_view::TextViewState;
pub(super) use self::settings_page::SettingsPageState;

/// What became of a picture a message names in its Markdown.
pub(super) enum WebImage {
    Asked,
    /// The id the picture is known by in `images`.
    Had(String),
    Failed,
}

pub(super) enum Screen {
    /// Waiting for the controller to say whether a profile exists.
    Boot,
    Setup { create: bool },
    /// Shown once after creating an account.
    Recovery(Vec<String>),
    Main,
}

pub(super) enum Form {
    CreateGuild,
    Join,
    /// A new channel, voice channel or category: the guild, what it is, and the category it goes into.
    NewChannel(String, client_model::app::LayoutKind, Option<String>),
    Discover,
    /// The invite options and list of one guild.
    Invite(String),
    /// The safety number shared with one person.
    Safety(String),
    /// Applying to join: the invite link, the server's name, what it says about itself, and its questions.
    Apply { link: String, guild: String, about: String, questions: Vec<String> },
    /// The planned events of one guild.
    Events(String),
    /// A channel's threads: guild, channel.
    Threads { guild: String, channel: String },
    /// A new private thread: guild, channel.
    NewThread { guild: String, channel: String },
    /// The thread hanging from one message: guild, channel, message.
    Thread { guild: String, channel: String, root: String },
    /// Asking a channel a question: guild, channel.
    NewPoll { guild: String, channel: String },
    /// Moving a server to another provider: the guild.
    MoveGuild(String),
    /// Moving this account to another identity server.
    MoveAccount,
    /// Ending this account for good.
    DeleteAccount,
    /// Pointing a guild whose server is gone at the server it went to: the guild.
    Reconnect(String),
    /// How long a channel's messages live before the server deletes them: guild, channel.
    Expiry { guild: String, channel: String },
}

/// Adding another computer to this account, seen from the computer that already has it.
#[derive(Default)]
pub(super) struct PairingDialog {
    /// What to type on the other computer, once the session is open.
    pub(super) code: Option<String>,
    pub(super) outcome: Option<Result<String, String>>,
}

/// A passkey being made or used: what to tell the person, and what they can do.
#[derive(Default)]
pub(super) struct PasskeyDialog {
    pub(super) message: String,
    /// A QR code is showing.
    pub(super) qr: bool,
    /// The security key is waiting for its PIN.
    pub(super) need_pin: bool,
    /// How it ended: `Ok` with what happened, `Err` with why not.
    pub(super) outcome: Option<Result<String, String>>,
}

/// The color picker modal: the engine's picker state and the color it holds.
pub(super) struct ColorDialog {
    pub(super) state: sturdy::widgets::ColorPickerState,
    pub(super) color: Vec4,
    /// What the color is for.
    pub(super) target: typography::ColorTarget,
}

/// Everything the view owns between frames.
pub struct ClientView {
    pub shell: Shell,
    pub dir: Directory,
    /// The theme being drawn with: taken from the shared store at the start of every frame, so a switch from any thread lands between frames.
    pub theme: std::sync::Arc<Theme>,
    pub(super) snapshot: Snapshot,
    pub(super) commands: Sender<Command>,
    pub(super) events: Receiver<Event>,
    pub(super) screen: Screen,
    /// Signed in while the recovery codes are still on screen.
    pub(super) ready_after_recovery: Option<Snapshot>,
    pub(super) busy: Option<String>,
    pub(super) error: Option<String>,
    pub(super) form: Option<Form>,
    pub(super) selected: Option<(String, String)>,
    pub(super) selected_dm: Option<String>,
    /// Slider states, by id.
    pub(super) sliders: HashMap<String, sturdy::widgets::SliderState>,
    /// Jobs that end in a line to show (a folder opened, a link opened).
    pub(super) notice_jobs: Vec<exec::Job<Option<String>>>,
    /// Scroll position of each message box that has more lines than it shows.
    pub(super) scrolls: HashMap<String, ScrollAreaState>,
    pub(super) icons: Icons,
    /// How text looks (fonts, sizes, colors), whether fonts need registering again, the Markdown already parsed for messages by id
    /// (with a hash of the text it was parsed from), the Markdown of the settings preview, the font being chosen, and a link waiting for
    /// the question about opening it to be answered.
    pub(super) settings: text_settings::TextSettings,
    pub(super) enc_manager: Option<encryption::Manager>,
    /// The accounts kept on this computer, and which is open.
    pub(super) accounts: Vec<AccountEntry>,
    pub(super) current_account: String,
    /// The camera and its test: what the device can do, what is being tried, and the pictures of the call.
    pub(super) camera: CameraState,
    /// Sound: the settings, the devices, the cards and tests that are open and the jobs that find things out.
    pub(super) sound: SoundState,
    /// Graphics: the settings, what the computer can do, and what the window is drawn with.
    pub(super) gfx: GraphicsState,
    /// Pictures, video and music on screen, and the files being read for them.
    pub(super) media: MediaState,
    /// What moves: the clock the animations run on, which pictures are playing, and the effects made for moving names.
    pub(super) anim: AnimationState,
    /// The message box and what hangs from it: files waiting, replies, edits, typing, emoji and who may read.
    pub(super) composer: ComposerState,
    /// Hiding what may be unwanted: what is hidden and how, what was checked and what was uncovered.
    pub(super) censor: CensorState,
    /// How the window is divided: the widths of the panels, which are open or folded, and menus of the channel list.
    pub(super) panels: PanelState,
    /// The call this device is in, as the window knows it, and what the person chose for the next one.
    pub(super) calls: CallUiState,
    /// Threads: whose are being edited and whether put-away ones are listed.
    pub(super) threads: ThreadState,
    /// The dialogs and choices of a server: roles, emoji, events, polls, invites, webhooks, applications and its settings.
    pub(super) forms: GuildFormState,
    /// Locking, pairing, passkeys, recovery and the agreements: what keeps the account safe and what is open to do with it.
    pub(super) security: SecurityState,
    /// The console page: which levels are shown and which stacked groups are open.
    pub(super) console: ConsoleState,
    /// How text is drawn: the Markdown views, links, spoilers, the rich blocks of messages and what the text input last said.
    pub(super) text: TextViewState,
    /// The settings pages: which groups are open, the menus, the theme editor and the explanations shown.
    pub(super) pages: SettingsPageState,
    /// The message list: how far it has been seen, where it is, what was asked of the server for it and the message to flash or jump to.
    pub(super) history: MessageListState,
    /// What is drawn over the page: menus, cards and the confirmation, and the modal host.
    pub(super) overlays: OverlayState,
    /// The profile page and the team page: the card being edited and the colors chosen for it.
    pub(super) profile: ProfileUiState,
    /// How the window looks: the themes, the effects made for them, the crowns and the window chrome.
    pub(super) appearance: AppearanceState,
    /// What is typed and pointed: the text inputs, touch, whether the window is active and the escape key.
    pub(super) inputs: InputState,
    /// How times are shown: the zone and the format of dates.
    pub(super) time: TimeState,
}

impl ClientView {
    /// A view with nothing open: what the window starts as, and what it goes back to when you change accounts.
    pub(super) fn blank(commands: Sender<Command>, events: Receiver<Event>, theme: std::sync::Arc<Theme>, custom_chrome: bool, settings: text_settings::TextSettings) -> Self {
        Self {
            shell: Shell::default(),
            dir: Directory::default(),
            theme,
            snapshot: Snapshot::default(),
            commands,
            events,
            screen: Screen::Boot,
            ready_after_recovery: None,
            busy: None,
            error: None,
            form: None,
            selected: None,
            selected_dm: None,
            notice_jobs: Vec::new(),
            sliders: HashMap::new(),
            scrolls: HashMap::new(),
            icons: Icons::default(),
        settings,
        enc_manager: None,
        accounts: Vec::new(),
        current_account: String::new(),
            camera: CameraState::new(),
            sound: SoundState::new(),
            gfx: GraphicsState::new(),
            media: MediaState::new(),
            anim: AnimationState::new(),
            composer: ComposerState::new(),
            censor: CensorState::new(),
            panels: PanelState::new(),
            calls: CallUiState::new(),
            threads: ThreadState::new(),
            forms: GuildFormState::new(),
            security: SecurityState::new(),
            console: ConsoleState::new(),
            text: TextViewState::new(),
            pages: SettingsPageState::new(),
            history: MessageListState::new(),
            overlays: OverlayState::new(),
            profile: ProfileUiState::new(),
            appearance: AppearanceState::new(custom_chrome),
            inputs: InputState::new(),
            time: TimeState::new(),
        }
    }

    /// Makes the engine effect of a gradient theme's gradient, again only when the gradient (or how opaque the interface is) changes. Returns whether there is
    /// one to draw.
    pub(super) fn prepare_backdrop(&mut self, t: &Theme, opacity: u8) -> bool {
        let Some(g) = &t.gradient else {
            self.appearance.backdrop = None;
            return false;
        };
        if self.appearance.backdrop.as_ref().is_none_or(|(made_for, at, _)| made_for.colors != g.colors || made_for.angle != g.angle || *at != opacity) {
            match gradient_effect(g, opacity) {
                Ok(effect) => self.appearance.backdrop = Some((g.clone(), opacity, effect)),
                Err(e) => {
                    tracing::warn!(error = %e, "could not make the theme's gradient");
                    self.appearance.backdrop = None;
                }
            }
        }
        self.appearance.backdrop.is_some()
    }
}
