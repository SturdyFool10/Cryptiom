//! Draws the shell: the left rail, the search dropover, the sidebar and the content area.

use std::collections::{HashMap, HashSet};
use crate::exec::{self, EventReceiver as Receiver, Sender};

use cryptiom_client_model::app::{AccountEntry, CallSnap, Command, Event, MessageSnap, Protection, Snapshot, clock, human_size, short, unread};
use cryptiom_client_model::search::{Directory, Hit, HitKind, Suggestion};
use cryptiom_client_model::shell::{ADD_CHOICES, Action, AddChoice, Destination, Effect, RailItem, Shell, rail_layout};
use cryptiom_client_model::theme::{Rgba, Theme};
mod channels;
mod debug_overlay;
mod viewer;
mod videoplayer;
mod musicplayer;
mod soundpanel;
mod permcard;
mod info;
mod graphics_page;
mod settings_index;
mod composer;
mod emoji;
mod toasts;
mod encryption;
mod layout;
mod manage;
mod mentionrich;
mod mentions;
mod replies;
mod applications;
mod events;
mod expressions;
mod serverprofile;
mod team;
use team::TeamEdit;
mod serversettings;
mod previews;
mod roles;
mod threads;
mod menu;
mod settings;
mod spoilers;
mod modal;
mod profile;
mod typography;
mod themes;
mod theme_editor;

use sturdy::glam::{Vec2, Vec4};
use sturdy::Key;
use sturdy::interaction::UiLayer;
use crate::text_settings;
use crate::chrome;
use cryptiom_icons::Icon;
use sturdy::assets::RendererTextureHandle;
use sturdy::ui_kit::AnimatedImage;
use sturdy::ui::{self, AlignX, AlignY, AttachPoint, Border, ChildAlignment, Clip, CornerRadius, Direction, ElementDesc, FloatTarget, Floating, Padding, Sizing, TextStyle, Ui};
use sturdy::widgets::{ScrollAreaState, TextEditState, TextInputStyle, ToggleState, ToggleStyle};

/// The cursor over anything that can be clicked.
const HAND: sturdy::ui::Cursor = sturdy::ui::Cursor::Pointer;

static WANTED_CURSOR: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// The cursor the interface wants right now, as the engine's cursor number (0 and 1 mean the ordinary arrow). The window
/// owner applies it after every frame; see `cursor_icon`.
pub fn wanted_cursor() -> u8 {
    WANTED_CURSOR.load(std::sync::atomic::Ordering::Relaxed)
}

use cryptiom_constants::frontend::ui::view::RAIL_W;
use cryptiom_constants::frontend::ui::view::SIDEBAR_W;
use cryptiom_constants::frontend::ui::view::CALL_BUTTON_MIN;
use cryptiom_constants::frontend::ui::view::ICON;

fn c(v: Rgba) -> Vec4 {
    Vec4::from_array(v)
}

/// An account's name in a list, with what is notable about it.
fn account_label(a: &AccountEntry) -> String {
    if a.news {
        format!("{}  (new activity)", a.label)
    } else if !a.signed_in {
        format!("{}  (locked)", a.label)
    } else {
        a.label.clone()
    }
}

fn text(theme: &Theme, size: u16, muted: bool) -> TextStyle {
    TextStyle { color: c(if muted { theme.text_muted } else { theme.text }), font_size: size, ..TextStyle::default() }
}

/// What became of a picture a message names in its Markdown.
enum WebImage {
    Asked,
    /// The id the picture is known by in `images`.
    Had(String),
    Failed,
}

enum Screen {
    /// Waiting for the controller to say whether a profile exists.
    Boot,
    Setup { create: bool },
    /// Shown once after creating an account.
    Recovery(Vec<String>),
    Main,
}

enum Form {
    CreateGuild,
    Join,
    /// A new channel, voice channel or category: the guild, what it is, and the category it goes into.
    NewChannel(String, cryptiom_client_model::app::LayoutKind, Option<String>),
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
}

/// Adding another computer to this account, seen from the computer that already has it.
#[derive(Default)]
struct PairingDialog {
    /// What to type on the other computer, once the session is open.
    code: Option<String>,
    outcome: Option<Result<String, String>>,
}

/// A passkey being made or used: what to tell the person, and what they can do.
#[derive(Default)]
struct PasskeyDialog {
    message: String,
    /// A QR code is showing.
    qr: bool,
    /// The security key is waiting for its PIN.
    need_pin: bool,
    /// How it ended: `Ok` with what happened, `Err` with why not.
    outcome: Option<Result<String, String>>,
}

/// The color picker modal: the engine's picker state and the color it holds.
struct ColorDialog {
    state: sturdy::widgets::ColorPickerState,
    color: Vec4,
    /// What the color is for.
    target: typography::ColorTarget,
}

/// Everything the view owns between frames.
pub struct ClientView {
    pub shell: Shell,
    pub dir: Directory,
    /// The theme being drawn with: taken from the shared store at the start of every frame, so a switch from any thread lands between frames.
    pub theme: std::sync::Arc<Theme>,
    snapshot: Snapshot,
    commands: Sender<Command>,
    events: Receiver<Event>,
    screen: Screen,
    /// Signed in while the recovery codes are still on screen.
    ready_after_recovery: Option<Snapshot>,
    busy: Option<String>,
    error: Option<String>,
    form: Option<Form>,
    selected: Option<(String, String)>,
    selected_dm: Option<String>,
    /// The member whose action buttons are showing.
    member_open: Option<String>,
    /// The role being made or edited in the roles dialog.
    role_edit: Option<roles::Editing>,
    /// What each link's page said about itself (`None` when it could not be read), and the links already asked about.
    previews: HashMap<String, Option<cryptiom_client_model::app::PreviewSnap>>,
    previews_asked: HashSet<String>,
    /// The time zone times are shown in.
    zone: cryptiom_client_model::app::Zone,
    /// Every theme the person can pick: the built-in ones, then their own from the themes folder.
    themes: Vec<Theme>,
    /// Whether the theme dropdown is open.
    theme_menu: bool,
    /// The id of the short-list dropdown that is open in the settings (date and time), if any.
    choice_menu: Option<String>,
    /// The theme being made in the customizer.
    theme_editor: Option<theme_editor::ThemeEditor>,
    /// Slider states, by id.
    sliders: HashMap<String, sturdy::widgets::SliderState>,
    /// The gradient behind the window, drawn by the engine, and the gradient it was made for.
    backdrop: Option<(cryptiom_client_model::theme::Gradient, u8, sturdy::ui_effects::UiEffect)>,
    /// The gradient of each theme shown as a card in the theme list, by the theme's name, made the first time its card is drawn.
    theme_effects: HashMap<String, (cryptiom_client_model::theme::Gradient, sturdy::ui_effects::UiEffect)>,
    /// How dates and times are written on messages older than a day.
    displayed_time: cryptiom_client_model::displayed_time::DisplayedTime,
    /// Where sound goes and how loud each person in a call is (saved; a call follows it).
    audio: cryptiom_client_model::audio::Audio,
    /// The sound devices this computer has, and when they were last looked for.
    sound_devices: cryptiom_audio::Devices,
    sound_scanned: Option<std::time::Instant>,
    /// The volume card of a person in a call (opened from their right-click menu).
    voice_card: Option<soundpanel::VoiceCard>,
    /// The card that sets a voice channel's bitrate.
    channel_card: Option<soundpanel::ChannelCard>,
    /// The card that edits who may do what in a channel or category.
    perm_card: Option<permcard::PermCard>,
    /// How far each person in a call has faded to the not-speaking look (0 is speaking, 1 is quiet), by their row's id.
    talk_fade: HashMap<String, f32>,
    /// The microphone being listened to on the sound page, and whether that page was drawn this frame (it stops when it was not).
    mic_test: Option<soundpanel::MicTest>,
    mic_test_seen: bool,
    /// What the gate's hold-time box said when it was last looked at, so typing can be told from the box being filled in.
    gate_hold_seen: Option<String>,
    /// Until when the noise gate in the voice test counts as open: the hold time after the last moment a channel was above the line.
    gate_open_until: Option<std::time::Instant>,
    /// The licences of the voice isolation filters are open on the sound page.
    show_isolation_notice: bool,
    /// Looking for sound devices, and the test chime being started: both run off the window thread and are looked at once a frame (`jobs_tick`).
    sound_scan: Option<exec::Job<cryptiom_audio::Devices>>,
    chime_job: Option<exec::Job<Result<(), String>>>,
    /// Jobs that end in a line to show (a folder opened, a link opened).
    notice_jobs: Vec<exec::Job<Option<String>>>,
    /// Themes being saved or read again, and whether the editor is waiting on it.
    themes_job: Option<exec::Job<themes::ThemeWork>>,
    /// Waiting pictures being read from disk for their preview, by key.
    pending_reads: HashMap<String, exec::Job<Option<Vec<u8>>>>,
    /// The music player, when a sound file is open.
    music: Option<musicplayer::MusicView>,
    music_wait: Option<musicplayer::MusicWait>,
    /// The graphics settings, the GPUs the engine found (name and the settings' hash of each, read once when the Graphics page first opens) and the one it runs on.
    graphics: cryptiom_client_model::graphics::GraphicsSettings,
    adapters: Option<Vec<(String, u64)>>,
    /// The graphics APIs some card can draw to the window with, as far as the engine knows.
    gpu_apis: Option<Vec<cryptiom_client_model::graphics::GraphicsApi>>,
    /// What the display says about HDR, and when it was asked (it is asked again every couple of seconds while the settings show it).
    hdr_info: Option<(std::time::Instant, Option<sturdy::render::HdrCapabilities>)>,
    active_gpu: Option<String>,
    /// The icon supersampling last given to the engine, so it is only given again when it changes.
    svg_scale_applied: Option<u32>,
    /// Until when the graphics cards are read again (the engine switches a frame or two after the choice changes).
    gpu_refresh_until: Option<std::time::Instant>,
    debug: debug_overlay::DebugOverlay,
    /// The picture being looked at over the whole window, if one is.
    viewer: Option<viewer::ImageViewer>,
    /// The video being played over the window, and the one being fetched to play.
    video: Option<videoplayer::VideoView>,
    video_wait: Option<videoplayer::VideoWait>,
    /// The address of the web video being loaded, and since when: its card shows the loading in place of its thumbnail, with no player controls until there is a picture.
    video_loading: Option<(String, std::time::Instant)>,
    /// Textures of videos that were replaced, to give back.
    video_unload: Vec<sturdy::assets::Asset>,
    /// Pictures a message names in its Markdown, by address: asked for, had (the id of the picture in `images`), or not to be had.
    web_images: HashMap<String, WebImage>,
    /// Whether the setting for them was on when `web_images` was last filled, so a change starts it afresh.
    web_images_applied: bool,
    /// The animated pictures drawn this frame (by their id in `images`): the ones that are moved on to their next frame, and when that was last done.
    anim_seen: HashSet<String>,
    anim_last: std::time::Instant,
    /// Whether the next change of an animated picture is already asked for.
    anim_scheduled: bool,
    /// Seconds the last frame took (at most a quarter), for things that wait on the pointer.
    frame_seconds: f32,
    /// Where the pointer has rested on each (i) beside a setting, by its id.
    info_tips: HashMap<String, f32>,
    /// What the next dropdown drawn is to say about itself (see `describe`).
    info_next: Option<String>,
    better_blur: crate::better_blur::BetterBlurWatch,
    /// The thread window: whose members are being edited, and who is ticked; the new private thread's members; whether put-away threads show.
    thread_members_for: Option<String>,
    thread_members: HashSet<String>,
    new_thread_members: HashSet<String>,
    show_archived_threads: bool,
    /// The server settings page, when open.
    server_settings: Option<serversettings::ServerSettings>,
    /// The server profile dialog: which notification level is chosen.
    profile_notify: Option<cryptiom_client_model::app::NotifyLevel>,
    /// The emoji and sounds dialog: which kind is being added, which one is being renamed, and the page of each list.
    expr_sound: bool,
    expr_edit: Option<String>,
    expr_page: (usize, usize),
    /// The event being changed in the events dialog, if any.
    event_edit: Option<String>,
    /// The poll form: whether more than one answer is allowed, and which of `POLL_LENGTHS` it runs for.
    poll_multi: bool,
    poll_length: usize,
    /// Whether the next invite needs applications.
    invite_approval: bool,
    /// Which of `EXPIRY_CHOICES` and `USE_CHOICES` the next invite uses.
    invite_expiry: usize,
    invite_uses: usize,
    /// Which role a new invite hands out: 0 is none, then the server's roles but @everyone.
    invite_role: usize,
    /// Which text channel the next webhook posts into.
    webhook_channel: usize,
    /// Adding another computer, if in progress.
    pairing: Option<PairingDialog>,
    /// On the setup screen: making this computer another device of an existing account.
    joining: bool,
    /// Whether the End User License Agreement is shown on the sign-up screen, and whether this person accepted it.
    eula_open: bool,
    /// The questions the server asked before it would consider a new account (shown on the sign-up screen once it has said so).
    application_questions: Vec<String>,
    /// Set when this account turned out to be the first on its identity server: the recovery screen says so.
    owner_welcome: bool,
    /// Whether a duress password is set on this computer.
    duress_set: bool,
    /// Minutes without interaction before the app locks (0: never), when the last interaction was, and whether the lock was already asked for.
    autolock_minutes: u32,
    last_input: std::time::Instant,
    lock_asked: bool,
    /// What the identity-server team page is typing: code days and uses, role name, who.
    team_edit: TeamEdit,
    eula_ok: bool,
    recovering: bool,
    /// How the account being joined reaches its passkey.
    join_passkey: cryptiom_client_model::app::PasskeyChoice,
    /// The passkey ceremony in progress, if any, and the QR code image for it.
    passkey: Option<PasskeyDialog>,
    pending_qr: Option<Vec<u8>>,
    qr_image: Option<AnimatedImage>,
    /// Whether the list of who holds a channel's keys is expanded.
    /// The safety number last fetched: (person, number, state).
    safety: Option<(String, String, cryptiom_client_model::app::SafetyState)>,
    /// The call this device is in.
    call: Option<CallSnap>,
    /// Where a drop would go, as of the last frame (only to highlight the category it goes into).
    last_hint: Option<cryptiom_client_model::layout::DropAt>,
    /// The save dialog for the recovery codes file, while it is open, and how saving went.
    codes_dialog: Option<sturdy::desktop::PendingFileDialog>,
    /// The file chooser opened by the message box's plus button, and whether the new thread form makes a private one.
    upload_dialog: Option<sturdy::desktop::PendingFileDialog>,
    new_thread_private: bool,
    /// Reply runs whose "move this to a thread" nudge was dismissed (by the id of the message they started from).
    thread_prompt_dismissed: HashSet<String>,
    codes_saved: Option<Result<String, String>>,
    /// A message that was just jumped to, and when: it is highlighted for a moment.
    flash: Option<(String, std::time::Instant)>,
    /// A jump waiting for the message to be laid out: the channel (or conversation) it is in, and the message id.
    jump_to: Option<(String, String)>,
    /// Your own mute, deafen and game-activity choices (applied to calls you join).
    pref_muted: bool,
    pref_deafened: bool,
    /// Whether this person has said they are broadcasting in the call they are in (the red LIVE mark); cleared when the call ends.
    pref_live: bool,
    /// Priority speaking is asked for, not given: it stays off until the person switches it on, and ends with the call.
    pref_priority: bool,
    pref_game_activity: bool,
    was_in_call: bool,
    /// The right-click menu that is open, where it was opened, a yes/no waiting, and the card of a person who was clicked.
    menu: Option<menu::Menu>,
    menu_origin: Vec2,
    confirm: Option<menu::Confirm>,
    /// The question being asked is the duress password one: its answers read "Yes" and a red "Oh no, go back".
    confirm_duress: bool,
    person_card: Option<menu::PersonCard>,
    /// The message a reaction is being picked for.
    react_target: Option<emoji::ReactTarget>,
    /// The emoji picker's open category (0 is the recently used), the skin tone (0 is none), and the emoji picked last, newest first.
    emoji_tab: usize,
    emoji_tone: usize,
    recent_emoji: Vec<String>,
    /// Servers whose typing indicator is turned off (saved with the appearance settings).
    typing_hidden: Vec<String>,
    /// Files dropped on the window that go with the next message, each marked as a spoiler or not, and the channel they are for.
    outgoing_files: Vec<composer::PendingFile>,
    /// The pictures shown as previews of the files waiting to be sent, by the file's key, and the keys already tried (a file that cannot be
    /// shown is not read again every frame).
    pending_previews: HashMap<String, AnimatedImage>,
    pending_tried: HashSet<String>,
    /// The waiting file whose name is being changed.
    pending_renaming: Option<usize>,
    /// The effects that blur a hidden picture at this quality, made once (and again when the quality changes): the color finish, then each
    /// blur from the outside in.
    picture_blur: Option<(cryptiom_client_model::censor::BlurQuality, Vec<Option<sturdy::ui_effects::UiEffect>>)>,
    /// The guilds the app was last told are on screen, and the channel whose pings it was last asked to clear.
    /// Whether the reply being written pings the person it answers, and the servers where that starts off (saved with the settings).
    reply_ping: bool,
    reply_ping_off: Vec<String>,
    /// The text state of each reply line shown, by message.
    reply_lines: HashMap<String, (TextEditState, ScrollAreaState)>,
    /// Messages drawn with colored mentions (see `mentionrich`).
    rich_msgs: HashMap<String, (TextEditState, ScrollAreaState)>,
    watch_sent: Option<Vec<String>>,
    seen_asked: Option<(String, String, std::time::Instant)>,
    /// What this device made of each picture it fetched, by file id; and the pictures the person chose to look at anyway.
    scans: HashMap<String, cryptiom_client_model::censor::Verdict>,
    /// Pictures already asked to be looked at again (after checking was switched on), so each is asked for once.
    scan_asked: HashSet<String>,
    revealed: HashSet<String>,
    /// What this device hides on its own (kept with the appearance settings).
    censor_level: cryptiom_client_model::censor::Level,
    censor_gore: bool,
    /// How hidden pictures are blurred (a graphics setting).
    blur_quality: cryptiom_client_model::censor::BlurQuality,
    pending_for: Option<(String, String)>,
    /// Scroll position of each message box that has more lines than it shows.
    scrolls: HashMap<String, ScrollAreaState>,
    /// Animation state of each checkbox and radio button.
    toggle_states: HashMap<String, ToggleState>,
    /// Which settings groups are open (by id); a group not listed is in its first state.
    settings_open: HashMap<String, bool>,
    /// A text setting changed while the text settings were drawn this frame, so they are saved after.
    settings_dirty: bool,
    /// When to tell the server we are typing, and which channel's typing is being followed.
    typing: cryptiom_client_model::typing::Tracker,
    typing_watch: Option<(String, String)>,
    /// Who else is typing in the followed channel.
    typing_names: Vec<String>,
    /// The message box was drawn this frame (so typing in it is still going on).
    typing_box_shown: bool,
    /// Widths of the two side panels (the user can drag their edges), and a drag in progress.
    sidebar_w: f32,
    members_w: f32,
    resizing: Option<layout::Resize>,
    /// Whether the member list shows in a server (the top bar's toggle).
    show_members: bool,
    /// Values that glide to their target (the rail buttons' corners).
    /// Which tab the home panel shows.
    home_tab: layout::HomeTab,
    /// Your own profile card stays open until this moment after the pointer leaves your picture.
    account_card_until: Option<std::time::Instant>,
    /// The profile color being edited, and the picker while it is open.
    card_accent: u32,
    color_dialog: Option<ColorDialog>,
    /// The profile fields have been filled in from the saved card.
    card_loaded: bool,
    /// If profile editing was opened from a member card, the server whose persona is being edited.
    profile_guild: Option<String>,
    /// Categories shown folded, by id.
    collapsed: HashSet<String>,
    chan_menu: Option<channels::ChanMenu>,
    /// Replying to (message id, name).
    replying: Option<(String, String)>,
    /// Editing this message id.
    editing: Option<String>,
    /// How many messages of each channel or conversation were showing when it was last viewed.
    seen: HashMap<String, usize>,
    shown_messages: usize,
    /// Which list the message view is about, and how many more frames to put it at its end by hand (a new channel, or your own message).
    /// The engine keeps a list at its end while it grows (`set_scroll_follow_end`), but only when it was already there.
    follow_key: String,
    msgs_snap: u8,
    /// Decoded images by file id, and the bytes waiting for the engine to decode them.
    images: HashMap<String, AnimatedImage>,
    pending_files: Vec<(String, Vec<u8>)>,
    requested: HashSet<String>,
    /// Big pictures the person asked to see (they are not previewed by themselves).
    asked_preview: HashSet<String>,
    /// Text inputs by id. Created on first use: engine text state is not `Send`.
    fields: HashMap<String, TextEditState>,
    /// The password boxes (by id) whose text is shown instead of dots, because their eye was clicked. A box goes back to dots when it is cleared.
    shown_secrets: HashSet<String>,
    /// The search box (a field of its own because the model mirrors its text).
    input: Option<TextEditState>,
    icons: Icons,
    /// Whether we draw the window frame ourselves (the OS decorations are off).
    custom_chrome: bool,
    last_regions: Option<sturdy::window::HitTestRegions>,
    /// How the next message goes out, per channel (absent: to everyone), the encryption manager, and an unencrypted message
    /// waiting for the warning to be answered.
    /// The open modals, and whether the one being drawn right now is a modal (its fields may take typing while others may not).
    modal_host: modal::Host,
    /// The tab open on the Home page, and the message being reported.
    manage_tab: manage::Tab,
    report_draft: Option<manage::ReportDraft>,
    in_modal: bool,
    /// Escape was pressed this frame (read once, so every part of the window agrees), and whether it is held.
    escape: bool,
    escape_down: bool,
    /// The last damaged composition cleared, and the last text event logged (each is logged once, not on every frame).
    last_bad_composition: String,
    last_text_event: String,
    /// How text looks (fonts, sizes, colors), whether fonts need registering again, the Markdown already parsed for messages by id
    /// (with a hash of the text it was parsed from), the Markdown of the settings preview, the font being chosen, and a link waiting for
    /// the question about opening it to be answered.
    settings: text_settings::TextSettings,
    fonts_dirty: bool,
    md_views: sturdy::markdown::MarkdownViews,
    /// The link the pointer is on in a message, shown in the corner.
    hovered_link: Option<String>,
    /// Spoilers opened in this window: the message's markdown key and the spoiler's number.
    spoilers_open: HashSet<(String, usize)>,
    md_sample: sturdy::markdown::MarkdownView,
    font_picker: Option<typography::FontPicker>,
    link_pending: Option<String>,
    send_modes: HashMap<String, cryptiom_client_model::app::SendMode>,
    enc_manager: Option<encryption::Manager>,
    plain_pending: Option<encryption::PendingPlain>,
    /// The accounts kept on this computer, and which is open.
    accounts: Vec<AccountEntry>,
    current_account: String,
}

impl ClientView {
    /// A view with nothing open: what the window starts as, and what it goes back to when you change accounts.
    fn blank(commands: Sender<Command>, events: Receiver<Event>, theme: std::sync::Arc<Theme>, custom_chrome: bool, settings: text_settings::TextSettings) -> Self {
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
            member_open: None,
            role_edit: None,
            previews: HashMap::new(),
            previews_asked: HashSet::new(),
            zone: cryptiom_client_model::app::Zone::System,
            displayed_time: Default::default(),
            audio: Default::default(),
            sound_devices: Default::default(),
            sound_scanned: None,
            voice_card: None,
            channel_card: None,
            perm_card: None,
            talk_fade: HashMap::new(),
            mic_test: None,
            mic_test_seen: false,
            gate_hold_seen: None,
            gate_open_until: None,
            show_isolation_notice: false,
            sound_scan: None,
            chime_job: None,
            notice_jobs: Vec::new(),
            themes_job: None,
            pending_reads: HashMap::new(),
            music: None,
            music_wait: None,
            graphics: Default::default(),
            adapters: None,
            gpu_apis: None,
            hdr_info: None,
            active_gpu: None,
            svg_scale_applied: None,
            gpu_refresh_until: None,
            debug: Default::default(),
            viewer: None,
            video: None,
            video_wait: None,
            video_loading: None,
            video_unload: Vec::new(),
            web_images: HashMap::new(),
            web_images_applied: false,
            anim_seen: HashSet::new(),
            anim_last: std::time::Instant::now(),
            anim_scheduled: false,
            frame_seconds: 0.016,
            info_tips: HashMap::new(),
            info_next: None,
            better_blur: Default::default(),
            themes: cryptiom_client_model::theme::builtin(),
            theme_menu: false,
            choice_menu: None,
            theme_editor: None,
            sliders: HashMap::new(),
            backdrop: None,
            theme_effects: HashMap::new(),
            thread_members_for: None,
            thread_members: HashSet::new(),
            new_thread_members: HashSet::new(),
            show_archived_threads: false,
            server_settings: None,
            profile_notify: None,
            expr_sound: false,
            expr_edit: None,
            expr_page: (0, 0),
            event_edit: None,
            poll_multi: false,
            poll_length: 0,
            invite_approval: false,
            invite_expiry: 5,
            invite_uses: 0,
            invite_role: 0,
            webhook_channel: 0,
            pairing: None,
            joining: false,
            eula_open: false,
            application_questions: vec![],
            owner_welcome: false,
            duress_set: false,
            autolock_minutes: 0,
            last_input: std::time::Instant::now(),
            lock_asked: false,
            team_edit: TeamEdit::default(),
            eula_ok: false,
            recovering: false,
            join_passkey: Default::default(),
            passkey: None,
            pending_qr: None,
            qr_image: None,
            safety: None,
            call: None,
            last_hint: None,
            codes_dialog: None,
            upload_dialog: None,
            new_thread_private: false,
            thread_prompt_dismissed: HashSet::new(),
            codes_saved: None,
            flash: None,
            jump_to: None,
            pref_muted: false,
            pref_deafened: false,
            pref_live: false,
            pref_priority: false,
            pref_game_activity: true,
            was_in_call: false,
            menu: None,
            menu_origin: Vec2::ZERO,
            confirm: None,
            confirm_duress: false,
            person_card: None,
            react_target: None,
            emoji_tab: 1,
            emoji_tone: 0,
            recent_emoji: Vec::new(),
            typing_hidden: Vec::new(),
            outgoing_files: Vec::new(),
            pending_previews: HashMap::new(),
            pending_tried: HashSet::new(),
            pending_renaming: None,
            picture_blur: None,
            reply_ping: true,
            reply_ping_off: Vec::new(),
            reply_lines: HashMap::new(),
            rich_msgs: HashMap::new(),
            watch_sent: None,
            seen_asked: None,
            scans: HashMap::new(),
            scan_asked: HashSet::new(),
            revealed: HashSet::new(),
            censor_level: cryptiom_client_model::censor::Level::default(),
            censor_gore: true,
            blur_quality: cryptiom_client_model::censor::BlurQuality::default(),
            pending_for: None,
            scrolls: HashMap::new(),
            toggle_states: HashMap::new(),
            settings_open: HashMap::new(),
            settings_dirty: false,
            typing: Default::default(),
            typing_watch: None,
            typing_names: Vec::new(),
            typing_box_shown: false,
            sidebar_w: SIDEBAR_W,
            members_w: 230.0,
            resizing: None,
            show_members: true,
            home_tab: layout::HomeTab::default(),
            account_card_until: None,
            card_accent: 0,
            color_dialog: None,
            card_loaded: false,
            profile_guild: None,
            collapsed: HashSet::new(),
            chan_menu: None,
            replying: None,
            editing: None,
            seen: HashMap::new(),
            shown_messages: 0,
            follow_key: String::new(),
            msgs_snap: 3,
            images: HashMap::new(),
            pending_files: Vec::new(),
            requested: HashSet::new(),
            asked_preview: HashSet::new(),
            fields: HashMap::new(),
            shown_secrets: HashSet::new(),
            input: None,
            icons: Icons::default(),
            custom_chrome,
            last_regions: None,
        modal_host: modal::Host::default(),
        manage_tab: manage::Tab::default(),
        report_draft: None,
        in_modal: false,
        escape: false,
        escape_down: false,
        last_bad_composition: String::new(),
        last_text_event: String::new(),
        settings,
        fonts_dirty: true,
        md_views: sturdy::markdown::MarkdownViews::new(600),
        hovered_link: None,
        spoilers_open: HashSet::new(),
        md_sample: sturdy::markdown::MarkdownView::with_style(typography::SAMPLE, &sturdy::markdown::MarkdownStyle::chat()),
        font_picker: None,
        link_pending: None,
        send_modes: HashMap::new(),
        enc_manager: None,
        plain_pending: None,
        accounts: Vec::new(),
        current_account: String::new(),
        }
    }

    /// Forgets everything of the account that was open (its messages, pictures, open dialogs and typed text), keeping
    /// only the window itself. Used when you switch to another account.
    /// The auto-lock: a click, a key, typed text or scrolling counts as being there (a hover does not). With no call on and none of that
    /// for the chosen time, the window asks to go back to the passphrase. Nothing is deleted.
    fn auto_lock(&mut self, ui: &mut Ui<'_>) {
        let touched = {
            let engine = ui.engine();
            let input = engine.input();
            [sturdy::MouseButton::Left, sturdy::MouseButton::Middle, sturdy::MouseButton::Right, sturdy::MouseButton::Extra1, sturdy::MouseButton::Extra2].into_iter().any(|b| input.mouse_just_pressed(b) || input.mouse_down(b)) || !input.text().is_empty() || input.wheel_delta() != sturdy::glam::Vec2::ZERO || [Key::Enter, Key::Backspace, Key::Tab, Key::Escape, Key::Up, Key::Down, Key::Left, Key::Right, Key::Delete, Key::PageUp, Key::PageDown].into_iter().any(|k| input.key_just_pressed(k))
        };
        if touched || self.call.is_some() || !matches!(self.screen, Screen::Main) {
            self.last_input = std::time::Instant::now();
            self.lock_asked = false;
            return;
        }
        if self.autolock_minutes > 0 && !self.lock_asked && self.last_input.elapsed() >= std::time::Duration::from_secs(u64::from(self.autolock_minutes) * 60) {
            self.lock_asked = true;
            self.cmd(Command::Lock);
        }
    }

    fn forget_session(&mut self) {
        let (commands, theme, custom_chrome) = (self.commands.clone(), self.theme.clone(), self.custom_chrome);
        let events = std::mem::replace(&mut self.events, crate::exec::event_channel().1);
        let icons = std::mem::take(&mut self.icons);
        let (accounts, current) = (std::mem::take(&mut self.accounts), std::mem::take(&mut self.current_account));
        let settings = self.settings.clone();
        let typing_hidden = std::mem::take(&mut self.typing_hidden);
        let reply_ping_off = std::mem::take(&mut self.reply_ping_off);
        let (censor_level, censor_gore, blur_quality) = (self.censor_level, self.censor_gore, self.blur_quality);
        let (duress_set, autolock_minutes, zone) = (self.duress_set, self.autolock_minutes, self.zone);
        let (displayed_time, audio, graphics, themes) = (self.displayed_time.clone(), self.audio.clone(), self.graphics.clone(), std::mem::take(&mut self.themes));
        *self = Self::blank(commands, events, theme, custom_chrome, settings);
        self.typing_hidden = typing_hidden;
        self.reply_ping_off = reply_ping_off;
        self.censor_level = censor_level;
        self.censor_gore = censor_gore;
        self.blur_quality = blur_quality;
        self.duress_set = duress_set;
        self.autolock_minutes = autolock_minutes;
        self.zone = zone;
        self.displayed_time = displayed_time;
        self.audio = audio;
        self.graphics = graphics;
        self.themes = themes;
        self.icons = icons;
        self.accounts = accounts;
        self.current_account = current;
    }
}

/// This computer's offset from UTC at a moment (Unix microseconds), in seconds, daylight saving included.
fn system_offset(at_micros: i64) -> i32 {
    use chrono::{Offset, TimeZone};
    chrono::Local.timestamp_micros(at_micros).single().map_or(0, |t| t.offset().fix().local_minus_utc())
}

/// The engine effect that draws a theme's gradient: the engine's gradient maker, with the colors spaced evenly and mixed in sRGB as a CSS
/// gradient is. The angle is CSS's (0 is upward); the engine's is 0 left to right, growing clockwise.
fn gradient_effect(g: &cryptiom_client_model::theme::Gradient, opacity_percent: u8) -> Result<sturdy::ui_effects::UiEffect, String> {
    use sturdy::ui_effects::{ColorSpace, EffectOptions, HueMethod, Interpolation};
    // A window that is see-through shows what is behind it through the gradient too: its colors are as opaque as the interface is.
    let alpha = f32::from(opacity_percent.min(100)) / 100.0;
    let colors: Vec<Vec4> = g.colors.iter().map(|k| c(k.to_rgba()) * Vec4::new(1.0, 1.0, 1.0, alpha)).collect();
    sturdy::ui_gradient::Gradient::linear((g.angle as f32 - 90.0).to_radians())
        .interpolation(Interpolation { space: ColorSpace::Srgb, hue: HueMethod::Shorter })
        .evenly(&colors)
        .dither(dither_amount(&colors))
        .build(EffectOptions::default())
}

/// How much noise (in the engine's units of 1/255 of linear light) hides the banding of a gradient on an 8-bit display. The engine mixes the
/// gradient in half floats, so the steps come from the display's 8 bits; one 8-bit step is much smaller in linear light when the colors are
/// dark than when they are pale, so the noise is sized to one step at the gradient's average brightness. A display that takes half floats
/// (HDR) has no such steps, and the same noise is far below what it can show.
fn dither_amount(colors: &[Vec4]) -> f32 {
    let brightness = colors.iter().map(|k| 0.2126 * k.x + 0.7152 * k.y + 0.0722 * k.z).sum::<f32>() / colors.len().max(1) as f32;
    // The size of one 8-bit sRGB step in linear light, times 255.
    (2.4 / 1.055 * ((brightness + 0.055) / 1.055).powf(1.4) * 1.5).clamp(0.1, 4.0)
}

/// Draws a gradient made by [`gradient_effect`] on an element that fills the parent at `z` (the engine sizes a floating element to its parent only when it grows; a percentage leaves it empty), taking no clicks. Call it inside the element to fill
/// (the window, or a preview strip).
fn gradient_fill(ui: &mut Ui<'_>, id: &str, effect: &sturdy::ui_effects::UiEffect, z: i16) {
    let mut at = Floating::new(FloatTarget::Parent);
    at.element_attach_point = AttachPoint::LeftTop;
    at.parent_attach_point = AttachPoint::LeftTop;
    at.z_index = z;
    at.capture_pointer = false;
    let _fill = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Grow).background(Vec4::ONE).effect(Some(effect.clone())).floating(Some(at)));
}

impl ClientView {
    /// Makes the engine effect of a gradient theme's gradient, again only when the gradient (or how opaque the interface is) changes. Returns whether there is
    /// one to draw.
    fn prepare_backdrop(&mut self, t: &Theme, opacity: u8) -> bool {
        let Some(g) = &t.gradient else {
            self.backdrop = None;
            return false;
        };
        if self.backdrop.as_ref().is_none_or(|(made_for, at, _)| made_for.colors != g.colors || made_for.angle != g.angle || *at != opacity) {
            match gradient_effect(g, opacity) {
                Ok(effect) => self.backdrop = Some((g.clone(), opacity, effect)),
                Err(e) => {
                    tracing::warn!(error = %e, "could not make the theme's gradient");
                    self.backdrop = None;
                }
            }
        }
        self.backdrop.is_some()
    }

    /// Draws the gradient on an element that fills the window behind everything else (the panels above it are see-through). It takes no
    /// clicks. Floating elements of negative z are drawn before the root, so the root must have no background of its own while this is drawn.
    fn gradient_backdrop(&self, ui: &mut Ui<'_>) {
        if let Some((_, _, effect)) = &self.backdrop {
            gradient_fill(ui, "backdrop", effect, -100);
        }
    }
}

/// The computer's clock now, in Unix microseconds.
fn now_micros() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}

impl ClientView {
    /// Takes up a set of settings as the window's own: the theme, how text looks, what is hidden and how, the time zone and format, the auto-lock, the graphics and the
    /// sound. (The graphics and fonts are applied by the next frame, as when they are changed in the settings.)
    fn apply_saved(&mut self, saved: text_settings::Saved) {
        // A theme that is not on this computer (the account's settings came from elsewhere, or the file was removed) leaves the one that is shown.
        if let Some(chosen) = self.themes.iter().find(|t| t.name == saved.theme).cloned() {
            cryptiom_client_model::theme::store().set(chosen.clone());
            self.theme = std::sync::Arc::new(chosen);
        }
        self.settings = saved.text;
        self.fonts_dirty = true;
        self.typing_hidden = saved.typing_hidden;
        self.censor_level = cryptiom_client_model::censor::Level::from_key(&saved.censor);
        self.censor_gore = saved.hide_gore;
        self.blur_quality = cryptiom_client_model::censor::BlurQuality::from_key(&saved.blur);
        self.reply_ping_off = saved.reply_ping_off;
        self.zone = text_settings::zone_from_key(&saved.zone);
        self.displayed_time = saved.displayed_time;
        self.audio = saved.audio;
        migrate_device_names(&mut self.audio);
        self.audio.isolation = self.audio.isolation.upgraded();
        self.graphics = saved.graphics.clamped();
        self.autolock_minutes = saved.autolock_minutes;
        self.send_censor();
    }
}

/// Installs the view as the engine's per-frame UI. It sends `commands` to the client worker and draws what
/// `events` bring back.
pub fn install(commands: Sender<Command>, events: Receiver<Event>, theme: Theme, custom_chrome: bool) {
    // What was chosen last time: the theme and how text looks.
    let saved = text_settings::load();
    let store = cryptiom_client_model::theme::store();
    let themes = text_settings::load_themes();
    match themes.iter().find(|t| t.name == saved.theme) {
        Some(chosen) => {
            store.set(chosen.clone());
        }
        None => {
            store.set(theme);
        }
    }
    let mut view = ClientView::blank(commands, events, store.get(), custom_chrome, saved.text);
    view.themes = themes;
    view.typing_hidden = saved.typing_hidden;
    view.censor_level = cryptiom_client_model::censor::Level::from_key(&saved.censor);
    view.censor_gore = saved.hide_gore;
    view.blur_quality = cryptiom_client_model::censor::BlurQuality::from_key(&saved.blur);
    view.reply_ping_off = saved.reply_ping_off;
    view.zone = text_settings::zone_from_key(&saved.zone);
    view.displayed_time = saved.displayed_time;
    view.audio = saved.audio;
    view.graphics = saved.graphics.clamped();
    view.autolock_minutes = saved.autolock_minutes;
    ui::install_draw_hook(move |ui| {
        // Times are written in the chosen zone, by what the computer's clock says for each moment where that is the choice.
        cryptiom_client_model::app::set_system_offset(system_offset);
        cryptiom_client_model::app::set_zone(view.zone);
        cryptiom_client_model::app::set_displayed_time(view.displayed_time.clone());
        cryptiom_client_model::app::set_now_micros(now_micros());
        view.frame(ui);
        view.start_animation(ui);
        WANTED_CURSOR.store(ui.desired_cursor().repr, std::sync::atomic::Ordering::Relaxed);
        // A glide that has not arrived needs the next frame drawn to be seen moving.
        if ui.any_tween_active() {
            ui.engine().request_redraw();
        }
    });
}

/// Icons rasterised once per color. The files draw with `currentColor`, so each tint is its own asset.
#[derive(Default)]
struct Icons {
    handles: HashMap<String, RendererTextureHandle>,
}

impl Icons {
    /// Draws `icon` in `color` at `size` logical pixels. Returns false if it could not be loaded (the caller then
    /// shows a text label instead).
    fn draw(&mut self, ui: &mut Ui<'_>, id: &str, icon: Icon, color: Rgba, size: f32) -> bool {
        let rgb = [(color[0] * 255.0).round() as u8, (color[1] * 255.0).round() as u8, (color[2] * 255.0).round() as u8];
        // One raster per color and size: an icon first drawn small would otherwise be stretched when drawn larger elsewhere.
        let name = format!("{}@{}", icon.tinted_name(rgb), size.round() as u32);
        let handle = match self.handles.get(&name) {
            Some(h) => *h,
            // Rasterised at twice the drawn size so it stays crisp on high-density screens.
            None => match ui.load_svg_data(&name, icon.tinted(rgb).as_bytes(), size * 2.0) {
                Ok(h) => {
                    self.handles.insert(name, h);
                    h
                }
                Err(e) => {
                    tracing::warn!(icon = icon.name(), error = %e, "could not load an icon");
                    return false;
                }
            },
        };
        ui.svg(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(size)).height(Sizing::Fixed(size)), handle);
        true
    }
}

/// A title bar button: wide, flush with the bar, red when it is the close button and hovered.
fn window_button(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, icon: Icon, is_close: bool) -> bool {
    let hot = ui.hovered(id);
    let bg = if hot && is_close { t.danger } else if hot { t.hover } else { Rgba::default() };
    let fg = if hot && is_close { [1.0, 1.0, 1.0, 1.0] } else { t.text };
    {
        let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(chrome::BUTTON_WIDTH)).height(Sizing::Grow).background(c(bg)).align(ChildAlignment::center()).cursor(sturdy::ui::Cursor::Default));
        icons.draw(ui, &format!("{id}.icon"), icon, fg, 16.0);
    }
    ui.clicked(id)
}

/// A square button showing only an icon.
fn icon_button(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, icon: Icon, label: &str, active: bool) -> bool {
    let hot = ui.hovered(id);
    let bg = if active { t.accent } else if hot { t.hover } else { t.surface };
    let fg = if active { t.accent_text } else { t.text };
    {
        let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(34.0)).height(Sizing::Fixed(34.0)).background(c(bg)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
        if !icons.draw(ui, &format!("{id}.icon"), icon, fg, 20.0) {
            ui.text(label, &TextStyle { color: c(fg), font_size: 12, ..TextStyle::default() });
        }
    }
    ui.clicked(id)
}

/// A small icon button for a message's control bar; the delete one turns red under the pointer.
fn tool_button(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, icon: Icon, danger: bool) -> bool {
    let hot = ui.hovered(id);
    let (bg, fg) = if hot && danger { (t.danger, [1.0, 1.0, 1.0, 1.0]) } else if hot { (t.hover, t.text) } else { (Rgba::default(), t.text_muted) };
    {
        let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(26.0)).height(Sizing::Fixed(26.0)).background(c(bg)).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::center()).cursor(HAND));
        icons.draw(ui, &format!("{id}.icon"), icon, fg, 16.0);
    }
    ui.clicked(id)
}

/// A rail button: a rounded square that squares off further when selected or hovered.
#[allow(clippy::too_many_arguments)] // one call per rail slot; a struct would only move the arguments
fn rail_button(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, label: &str, icon: Option<Icon>, selected: bool, accent: bool) -> bool {
    let hovered = ui.hovered(id);
    let bg = if accent && hovered { t.success } else if selected { t.accent } else if hovered { t.hover } else { t.raised };
    let fg = if selected { t.accent_text } else { t.text };
    {
        let _b = ui.element(
            &ElementDesc::new()
                .id(id.to_owned())
                .width(Sizing::Fixed(ICON))
                .height(Sizing::Fixed(ICON))
                .background(c(bg))
                .corner_radius(CornerRadius::all(layout::glide(ui, &format!("{id}.corner"), if selected || hovered { 16.0 } else { ICON / 2.0 })))
                .align(ChildAlignment::center())
                .cursor(HAND),
        );
        let drawn = icon.is_some_and(|i| icons.draw(ui, &format!("{id}.icon"), i, fg, 26.0));
        if !drawn {
            ui.text(label, &TextStyle { color: c(fg), font_size: 14, ..TextStyle::default() });
        }
    }
    ui.clicked(id)
}

/// Writes a file only its owner can read (the recovery codes are as good as a password).
fn save_private_file(path: &std::path::Path, contents: &str) -> Result<(), String> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| format!("Could not save to {}: {e}", path.display()))?;
    file.write_all(contents.as_bytes()).map_err(|e| format!("Could not write to {}: {e}", path.display()))
}

/// The background of a message row: the hover color, or the accent fading out for a message that was just jumped to.
/// The yellow of a message that pings you (and of warnings).
const PING_YELLOW: Rgba = [0.98, 0.80, 0.18, 1.0];

fn flash_color(t: &Theme, flash: &Option<(String, std::time::Instant)>, id: &str, hot: bool) -> Rgba {
    if let Some((flashed, at)) = flash
        && flashed == id
    {
        let seconds = at.elapsed().as_secs_f32();
        if seconds < 1.8 {
            let strength = 0.40 * (1.0 - seconds / 1.8);
            return [t.accent[0], t.accent[1], t.accent[2], strength];
        }
    }
    if hot { t.hover } else { Rgba::default() }
}

fn initials(name: &str) -> String {
    let w: Vec<&str> = name.split_whitespace().collect();
    match w.as_slice() {
        [] => "?".into(),
        [one] => one.chars().take(2).collect::<String>().to_uppercase(),
        [a, .., z] => format!("{}{}", a.chars().next().unwrap_or('?'), z.chars().next().unwrap_or('?')).to_uppercase(),
    }
}

impl ClientView {
    fn cmd(&self, c: Command) {
        // A call starts with the sound settings the window has (the devices, and each person's volume and output).
        if matches!(c, Command::JoinCall { .. }) {
            let _ = self.commands.send(Command::SetAudio { audio: self.audio.clone() });
        }
        let _ = self.commands.send(c);
    }

    fn act(&mut self, a: Action) {
        let e = self.shell.update(a, &self.dir, &self.snapshot);
        match e {
            Some(Effect::StartAdd(AddChoice::CreateServer)) => self.form = Some(Form::CreateGuild),
            Some(Effect::StartAdd(AddChoice::JoinWithInvite)) => self.form = Some(Form::Join),
            Some(Effect::StartAdd(AddChoice::Discover)) => self.form = Some(Form::Discover),
            Some(Effect::Navigate(Destination::Channel { server, channel })) => self.selected = Some((server, channel)),
            Some(Effect::Navigate(Destination::Server(id))) => self.select_server(&id),
            Some(Effect::Navigate(Destination::Conversation(peer))) => self.selected_dm = Some(peer),
            Some(Effect::JumpToMessage { server, channel, message }) => {
                let key = channel.clone();
                match server {
                    Some(server) => self.selected = Some((server, channel)),
                    None => self.selected_dm = Some(channel),
                }
                // The list scrolls to it once that channel is on screen and laid out.
                self.jump_to = Some((key, message));
            }
            Some(Effect::OpenDirectMessageWith(person)) => {
                if self.snapshot.dm(&person).is_some() {
                    self.selected_dm = Some(person.clone());
                    self.shell.here = Destination::Conversation(person);
                } else if let Some(p) = self.dir.people.iter().find(|p| p.id == person) {
                    self.cmd(Command::StartDm { handle: p.name.clone() });
                }
            }
            _ => {}
        }
    }

    fn select_server(&mut self, id: &str) {
        self.selected = self.snapshot.guild(id).and_then(|g| g.channels.first().map(|c| (g.id.clone(), c.id.clone())));
    }

    fn pump(&mut self) {
        while let Ok(ev) = self.events.try_recv() {
            match ev {
                Event::Start { profile_exists } => {
                    self.forget_session();
                    self.screen = Screen::Setup { create: !profile_exists };
                }
                Event::Reset => self.forget_session(),
                Event::DuressSet(on) => self.duress_set = on,
                Event::Wiped => {
                    // Nothing of this computer's accounts, or of how the app was set up, is kept in the window or on disk.
                    self.forget_session();
                    self.typing_hidden.clear();
                    self.reply_ping_off.clear();
                    self.autolock_minutes = 0;
                    self.duress_set = false;
                    text_settings::erase();
                }
                Event::Accounts { list, current } => {
                    self.accounts = list;
                    // All settings are the account's: what the one being left had is kept (it is saved as it changes), and the one being opened has its own. An account
                    // that has none yet starts from what this computer last used, which is what the window has now, and keeps its own from then on.
                    if !current.is_empty() && current != self.current_account {
                        match text_settings::load_for(&current) {
                            Some(own) => self.apply_saved(own),
                            None => text_settings::save_for(&current, &self.current_saved()),
                        }
                    }
                    self.current_account = current;
                }
                Event::ApplicationQuestions(q) => self.application_questions = q,
                Event::Busy(m) => {
                    self.busy = Some(m);
                    self.error = None;
                }
                Event::Error(m) => {
                    self.busy = None;
                    self.notify(cryptiom_notify::Severity::Error, m);
                }
                Event::RecoveryCodes(codes) => self.screen = Screen::Recovery(codes),
                Event::OwnerWelcome => self.owner_welcome = true,
                Event::Ready(s) => {
                    self.busy = None;
                    self.error = None;
                    self.send_censor();
                    // A newly shown account looks at everything until told what is on screen.
                    self.watch_sent = None;
                    if matches!(self.screen, Screen::Recovery(_)) {
                        self.ready_after_recovery = Some(s);
                    } else {
                        self.adopt(s);
                        self.screen = Screen::Main;
                    }
                }
                Event::Snapshot(s) => {
                    // A dialog closes when the thing it asked for has been done (the worker answers a command with a snapshot). A snapshot that was not asked for
                    // (a message, someone's status, a poll that found news) is not that answer, and must not close a dialog somebody is typing in.
                    let answered = self.busy.take().is_some();
                    if answered && self.form.is_some() {
                        self.form = None;
                    }
                    self.adopt(s);
                }
                Event::OpenDm { peer } => {
                    self.selected_dm = Some(peer.clone());
                    self.shell.here = Destination::Conversation(peer);
                    self.shell.search = None;
                }
                Event::Pairing(update) => {
                    use cryptiom_client_model::app::PairingUpdate;
                    self.busy = None;
                    let d = self.pairing.get_or_insert_with(PairingDialog::default);
                    match update {
                        PairingUpdate::Code(c) => d.code = Some(c),
                        PairingUpdate::Done(m) => d.outcome = Some(Ok(m)),
                        PairingUpdate::Failed(m) => d.outcome = Some(Err(m)),
                    }
                }
                Event::Passkey(update) => {
                    use cryptiom_client_model::app::PasskeyUpdate;
                    self.busy = None;
                    let d = self.passkey.get_or_insert_with(PasskeyDialog::default);
                    match update {
                        PasskeyUpdate::Message(m) => d.message = m,
                        PasskeyUpdate::Qr { url } => match cryptiom_client_qr::render_png(&url, cryptiom_client_qr::Palette::default()) {
                            Ok(png) => {
                                self.pending_qr = Some(png);
                                d.qr = true;
                                d.message = "Scan this code with your phone's camera, and keep Bluetooth on.".into();
                            }
                            Err(e) => d.outcome = Some(Err(format!("The QR code could not be drawn: {e}"))),
                        },
                        PasskeyUpdate::HideQr => d.qr = false,
                        PasskeyUpdate::NeedPin => {
                            d.need_pin = true;
                            d.message = "Enter your security key's PIN.".into();
                        }
                        PasskeyUpdate::Done(m) => {
                            d.qr = false;
                            d.need_pin = false;
                            d.outcome = Some(Ok(m));
                        }
                        PasskeyUpdate::Failed(m) => {
                            d.qr = false;
                            d.need_pin = false;
                            d.outcome = Some(Err(m));
                        }
                    }
                }
                Event::Safety { peer, number, state } => {
                    self.busy = None;
                    self.safety = Some((peer.clone(), number, state));
                    self.form = Some(Form::Safety(peer));
                }
                Event::Call(c) => {
                    self.busy = None;
                    if c.is_none() {
                        self.pref_live = false;
                        self.pref_priority = false;
                    }
                    self.call = c;
                }
                Event::FileReady { file_id, bytes } => {
                    // A video that was asked to be played goes to the player, not to the picture decoder.
                    let for_music = self.music_wait.as_ref().is_some_and(|w| w.queue.get(w.index).is_some_and(|t| t.id == file_id || (t.url.is_some() && file_id.starts_with("webm."))));
                    let for_video = self.video_wait.as_ref().filter(|w| if w.web { file_id.starts_with("webv.") } else { w.id == file_id }).cloned();
                    match (for_music, for_video) {
                        (true, _) => self.open_music(bytes),
                        (false, Some(wait)) => self.open_video(bytes, &wait.name),
                        (false, None) => self.pending_files.push((file_id, bytes)),
                    }
                }
                Event::WebAudio { id, queue, .. } => self.web_audio_ready(id, queue),
                Event::WebVideo { id: Some(id), .. } if id.starts_with("webs.") => {
                    // A video from a video site, to be read as it plays.
                    if let Some(wait) = self.video_wait.clone().filter(|w| w.web)
                        && let Some(source) = cryptiom_video::stream::take(&id)
                    {
                        self.open_stream(source, &wait.name);
                    }
                }
                Event::WebVideo { id, .. } => {
                    if id.is_none() && self.video_wait.as_ref().is_some_and(|w| w.web) {
                        // The app has said why (a notification); the card goes back to how it was.
                        self.video_wait = None;
                        self.video_loading = None;
                    }
                }
                Event::Preview { url, page } => {
                    self.previews.insert(url, page);
                }
                Event::WebImage { url, id } => {
                    self.web_images.insert(url, id.map_or(WebImage::Failed, WebImage::Had));
                }
                Event::Notice(m) => {
                    self.busy = None;
                    self.say(m);
                    if matches!(self.form, Some(Form::Apply { .. })) {
                        self.form = None;
                    }
                }
                Event::Apply { link, guild_name, description, traits, questions } => {
                    self.busy = None;
                    let about = [description, traits.join("  -  ")].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("\n");
                    self.form = Some(Form::Apply { link, guild: guild_name, about, questions });
                }
                Event::FileScan { file_id, verdict } => {
                    self.scans.insert(file_id, verdict);
                }
                Event::Typing { guild, channel, names } => {
                    if self.typing_watch.as_ref() == Some(&(guild, channel)) {
                        self.typing_names = names;
                    }
                }
            }
        }
    }

    fn adopt(&mut self, s: Snapshot) {
        // Anything this device no longer has access to is destroyed here too: images decoded from files of a
        // guild it left, half-typed messages, open dialogs, selections that point into it.
        let mut live_files: HashSet<&str> = s.guilds.iter().flat_map(|g| &g.channels).flat_map(|c| &c.messages).flat_map(|m| &m.files).map(|f| f.id.as_str()).collect();
        // The pictures of link previews are kept for as long as the preview is.
        live_files.extend(self.previews.values().flatten().filter_map(|p| p.image.as_deref()));
        // So are the pictures messages name in their Markdown.
        live_files.extend(self.web_images.values().filter_map(|w| if let WebImage::Had(id) = w { Some(id.as_str()) } else { None }));
        let emoji_ids: Vec<String> = s.guilds.iter().flat_map(|g| &g.expressions).filter(|e| !e.sound).map(|e| format!("expr.{}", e.hash)).collect();
        live_files.extend(emoji_ids.iter().map(String::as_str));
        self.images.retain(|id, _| live_files.contains(id.as_str()));
        self.requested.retain(|id| live_files.contains(id.as_str()));
        self.pending_files.retain(|(id, _)| live_files.contains(id.as_str()));
        let guild_ids: HashSet<&str> = s.guilds.iter().map(|g| g.id.as_str()).collect();
        if let Some((g, _)) = &self.selected
            && !guild_ids.contains(g.as_str())
        {
            self.selected = None;
            self.replying = None;
            self.editing = None;
            self.member_open = None;
            self.shown_messages = 0;
            for f in ["composer.text", "form.invite", "form.channel", "form.link"] {
                self.clear(f);
            }
            self.shell.here = Destination::DirectMessages;
        }
        // A dialog about a guild that is gone (or an invite link for it) closes.
        let dialog_gone = match &self.form {
            Some(Form::NewChannel(g, ..) | Form::Invite(g)) => !guild_ids.contains(g.as_str()),
            _ => false,
        };
        if dialog_gone {
            tracing::info!("the open dialog was closed: its server is not in the snapshot");
            self.form = None;
        }
        if self.call.as_ref().is_some_and(|c| !guild_ids.contains(c.guild.as_str())) {
            self.call = None;
        }
        self.dir = s.directory();
        self.snapshot = s;
        let valid = self.selected.as_ref().is_some_and(|(g, c)| self.snapshot.guild(g).is_some_and(|g| g.channels.iter().any(|x| &x.id == c)));
        if !valid {
            self.selected = self.snapshot.guilds.first().and_then(|g| g.channels.first().map(|c| (g.id.clone(), c.id.clone())));
            if let Some((g, c)) = self.selected.clone() {
                self.shell.here = Destination::Channel { server: g, channel: c };
            }
        }
    }

    /// Moves every animated picture that was drawn last frame on to the frame it should be showing now, and asks for the next frame to be drawn when the
    /// next change of picture is due (the app draws only when something changes, so a GIF would otherwise stand still). Still pictures cost nothing.
    fn animate_images(&mut self, ui: &mut Ui<'_>) {
        let now = std::time::Instant::now();
        let seconds = now.duration_since(self.anim_last).as_secs_f64().min(0.25);
        self.anim_last = now;
        self.frame_seconds = seconds as f32;
        let seen = std::mem::take(&mut self.anim_seen);
        let mut next: Option<std::time::Duration> = None;
        let mut engine = ui.engine();
        for id in seen {
            if let Some(due) = self.images.get_mut(&id).and_then(|image| image.advance(&mut engine, seconds)) {
                next = Some(next.map_or(due, |n| n.min(due)));
            }
        }
        // The pictures waiting in the message box are always on show.
        for image in self.pending_previews.values_mut() {
            if let Some(due) = image.advance(&mut engine, seconds) {
                next = Some(next.map_or(due, |n| n.min(due)));
            }
        }
        self.anim_scheduled = next.is_some();
        if let Some(due) = next {
            engine.request_redraw_after(due);
        }
    }

    /// Called after a frame is drawn. A picture that has just come on screen has not been moved on yet, so nothing has asked for the frame that does it (the
    /// app draws only when something changes): ask for it here, and `animate_images` keeps the chain going from then on.
    fn start_animation(&mut self, ui: &mut Ui<'_>) {
        if !self.anim_scheduled && self.anim_seen.iter().any(|id| self.images.get(id).is_some_and(|image| image.is_animated())) {
            ui.engine().request_redraw_after(std::time::Duration::from_millis(30));
        }
    }

    fn frame(&mut self, ui: &mut Ui<'_>) {
        // Fonts are registered at the start and again whenever one is changed in the settings.
        if self.fonts_dirty {
            self.fonts_dirty = false;
            crate::fonts::apply(ui, &self.settings);
        }
        // A change of the setting for pictures from the web starts them afresh, and the Markdown views ask for their pictures again.
        if self.settings.web_images != self.web_images_applied {
            self.web_images_applied = self.settings.web_images;
            self.web_images.clear();
            self.md_views = sturdy::markdown::MarkdownViews::new(600);
        }
        self.animate_images(ui);
        // Graphics: the app (which has the engine and the window) is told what is wanted and applies it; how glyphs and icons are rasterised is set here.
        crate::graphics::publish(&self.graphics);
        if let Some(note) = crate::graphics::take_notice() {
            self.notify(cryptiom_notify::Severity::Warn, note);
        }
        {
            use cryptiom_client_model::graphics::TextRaster;
            use sturdy::widgets::TextRasterMode;
            let mode = match self.graphics.text_raster {
                TextRaster::Auto => TextRasterMode::Auto,
                // The engine has no plain alpha-mask atlas; SDF is its single-channel equivalent.
                TextRaster::AlphaMask | TextRaster::Sdf => TextRasterMode::Sdf,
                TextRaster::Msdf => TextRasterMode::Msdf,
            };
            if ui.text_raster_mode() != mode {
                ui.set_text_raster_mode(mode);
            }
            let supersample = self.graphics.svg_aa.supersample();
            if self.svg_scale_applied != Some(supersample) {
                self.svg_scale_applied = Some(supersample);
                // The engine draws every icon again once when this changes, so none is missing for a frame.
                ui.set_svg_raster_scale(supersample as f32);
            }
        }
        self.pump();
        self.sync_watch();
        if !std::mem::take(&mut self.typing_box_shown) {
            self.typing_release();
        }
        // A call you join starts muted or deafened if your buttons say so.
        let in_call = self.call.is_some();
        if in_call && !self.was_in_call && (self.pref_muted || self.pref_deafened) {
            self.apply_call_prefs();
        }
        self.was_in_call = in_call;
        // Typing that is not plain ASCII, or an input method composing, is logged: those are the paths where the platform's text
        // events have gone wrong before, and the log says exactly what the engine was handed.
        let typed = ui.text_input();
        // The engine is sometimes handed an input method's pre-edit text that is not text at all: bytes from a freed buffer. It keeps
        // that as the current composition, and every text field then fails on every frame ("UString requires strict UTF-8"), so no
        // field takes typing. A composition that is not valid text (the engine's own copy shows it as replacement characters or
        // control characters) is ended here, before any field reads it. A real composition (accents, CJK) is left alone.
        if typed.composing && (typed.composition_text.contains('\u{FFFD}') || typed.composition_text.chars().any(char::is_control)) {
            if self.last_bad_composition != typed.composition_text {
                tracing::warn!(composition = ?typed.composition_text, "the input method sent a damaged composition; it was cleared so typing keeps working");
                self.last_bad_composition = typed.composition_text.clone();
            }
            ui.set_composition("", 0, 0);
        } else if typed.composing || typed.typed_text.chars().any(|ch| !ch.is_ascii() || ch.is_control()) {
            // Other non-ASCII typing and compositions are logged, once per change.
            let line = format!("{:?}/{}/{:?}", typed.typed_text, typed.composing, typed.composition_text);
            if self.last_text_event != line {
                tracing::info!(typed = ?typed.typed_text, composing = typed.composing, composition = ?typed.composition_text, "text input event");
                self.last_text_event = line;
            }
        }
        for (id, bytes) in std::mem::take(&mut self.pending_files) {
            match AnimatedImage::new(&mut ui.engine(), &bytes, &id) {
                Ok(img) => {
                    self.images.insert(id, img);
                }
                Err(e) => tracing::warn!(error = %e, "could not decode an image"),
            }
        }
        if let Some(png) = self.pending_qr.take() {
            match AnimatedImage::new(&mut ui.engine(), &png, "passkey.qr") {
                Ok(img) => self.qr_image = Some(img),
                Err(e) => tracing::warn!(error = %e, "could not show the QR code"),
            }
        }
        // Files chosen with the plus button wait in the message box, like dropped ones.
        if let Some(pending) = &self.upload_dialog
            && let Some(result) = pending.poll()
        {
            self.upload_dialog = None;
            if let (sturdy::desktop::FileDialogResult::Chosen { paths, .. }, Some((g, ch))) = (result, self.selected.clone()) {
                if self.pending_for.as_ref() != Some(&(g.clone(), ch.clone())) {
                    self.outgoing_files.clear();
                    self.pending_for = Some((g, ch));
                }
                for path in paths {
                    if self.outgoing_files.len() >= composer::MAX_PENDING {
                        self.notify(cryptiom_notify::Severity::Warn, format!("A message can carry at most {}.", cryptiom_notify::natural::counted(composer::MAX_PENDING, "file")));
                        break;
                    }
                    self.outgoing_files.push(composer::PendingFile::new(path));
                }
            }
        }
        // A file dropped on the window goes to the open channel.
        for ev in ui.engine().take_drop_events() {
            // A file dropped while the emoji and sounds dialog is open fills in its path, and says what kind it is by its ending.
            if let sturdy::window::DropEvent::File { path, .. } = &ev
                && self.server_settings.as_ref().is_some_and(|s| matches!(s.page, serversettings::ServerPage::Emoji | serversettings::ServerPage::Soundboard))
            {
                let name = path.to_string_lossy().into_owned();
                self.expr_sound = self.server_settings.as_ref().is_some_and(|s| s.page == serversettings::ServerPage::Soundboard);
                self.set_field("form.expr.path", &name);
                continue;
            }
            if let sturdy::window::DropEvent::File { path, .. } = ev
                && matches!(self.screen, Screen::Main)
                && !self.modal_open()
            {
                match (&self.selected, &self.shell.here) {
                    (Some((g, ch)), Destination::Channel { .. } | Destination::Server(_)) => {
                        // It waits in the message box, so each can be marked as a spoiler before it is sent.
                        if self.pending_for.as_ref() != Some(&(g.clone(), ch.clone())) {
                            self.outgoing_files.clear();
                            self.pending_for = Some((g.clone(), ch.clone()));
                        }
                        if self.outgoing_files.len() >= composer::MAX_PENDING {
                            self.notify(cryptiom_notify::Severity::Warn, format!("A message can carry at most {}.", cryptiom_notify::natural::counted(composer::MAX_PENDING, "file")));
                        } else {
                            self.outgoing_files.push(composer::PendingFile::new(path));
                        }
                    }
                    _ => self.notify(cryptiom_notify::Severity::Info, "Open a channel first, then drop the file on the window."),
                }
            }
        }
        // One theme for the whole frame, whatever is switching it meanwhile.
        self.theme = cryptiom_client_model::theme::store().get();
        // A window that is see-through shows what is behind it through the interface's panels, as much as the settings say.
        let window = self.graphics.window.clone();
        let opacity = window.effective_ui_opacity_percent();
        let theme = if opacity < 100 { std::sync::Arc::new(Theme::clone(&self.theme).with_ui_opacity(opacity)) } else { self.theme.clone() };
        let t: &Theme = &theme;
        self.better_blur.poll();
        self.better_blur.ensure_covered(window.transparency == cryptiom_client_model::window::WindowTransparency::Blurred && window.linux_blur == cryptiom_client_model::window::LinuxBlur::BetterBlurDx);
        // A modal takes the window: popups close, and Escape is the modal host's (it does what the modal's Cancel does).
        // Escape is read once per frame. A press that came and went between two frames still counts (the release is seen).
        {
            let engine = ui.engine();
            let input = engine.input();
            let down = input.key_down(Key::Escape);
            self.escape = input.key_just_pressed(Key::Escape) || (down && !self.escape_down) || (input.key_just_released(Key::Escape) && !self.escape_down);
            self.escape_down = down;
        }
        self.auto_lock(ui);
        let modal_open = self.modal_open();
        if modal_open {
            self.close_popups_for_modal();
        }
        if !modal_open && self.escape && self.server_settings_open() {
            self.close_server_settings();
        } else if !modal_open && self.escape {
            tracing::info!("Escape was read as pressed this frame (it closes menus and dialogs)");
            if self.editing.is_some() || self.replying.is_some() {
                self.editing = None;
                self.replying = None;
                self.clear("composer.text");
            } else {
                self.act(Action::Escape);
            }
        }
        // A gradient is drawn below the root, so the root has no fill of its own then (the dark base color stands in if it could not be made).
        let has_backdrop = self.prepare_backdrop(t, opacity);
        let root_fill = if has_backdrop { Rgba::default() } else if t.gradient.is_some() { t.palette.bg_dark.to_rgba() } else { t.surface };
        let root = ElementDesc::new().id("root".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).background(c(root_fill));
        let _root = ui.element(&root);
        self.gradient_backdrop(ui);
        self.debug.show(ui, t, &self.graphics);
        self.video_mini(ui, t);
        self.music_player(ui, t);
        self.jobs_tick(ui);
        if self.custom_chrome {
            self.title_bar(ui, t);
        }
        if matches!(self.screen, Screen::Main) {
            self.resize_logic(ui);
            self.top_bar(ui, t);
        }
        let _body = ui.element(&ElementDesc::new().id("body".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::LeftToRight));
        match &self.screen {
            Screen::Boot => self.centered(ui, t, |_, ui, t| ui.text("Starting...", &text(t, 18, true))),
            Screen::Setup { create } => {
                let create = *create;
                self.setup(ui, t, create);
            }
            Screen::Recovery(codes) => {
                let codes = codes.clone();
                self.recovery(ui, t, &codes);
            }
            Screen::Main if self.server_settings_open() => self.server_settings_page(ui, t),
            Screen::Main => {
                // The left area is the rail plus the sidebar; the search dropover covers both. Settings and the inbox have nothing
                // to list, so they get the rail only.
                {
                    let sidebar = self.sidebar_visible();
                    let width = RAIL_W + if sidebar { self.sidebar_width() + layout::HANDLE_W } else { 0.0 };
                    let _left = ui.element(&ElementDesc::new().id("left".into()).width(Sizing::Fixed(width)).height(Sizing::Grow).direction(Direction::LeftToRight));
                    self.rail(ui, t);
                    if sidebar {
                        self.sidebar(ui, t);
                        self.resize_handle(ui, t, "resize.sidebar");
                    }
                    if self.shell.search_covers_sidebars() {
                        self.search_dropover(ui, t);
                    }
                }
                self.content(ui, t);
            }
        }
        // Popups are for when nothing else has the window; modals take everything, and are drawn last, on top.
        self.emoji_picker(ui, t);
        // Notifications are drawn last, over everything else.
        self.toasts(ui, t);
        self.person_card(ui, t);
        self.voice_card(ui, t);
        self.channel_card(ui, t);
        self.permission_card(ui, t);
        self.context_menu(ui, t);
        self.modals(ui, t);
        self.link_status(ui, t);
        if self.custom_chrome {
            self.sync_window_regions(ui);
        }
    }

    /// Adding another computer: the code to type there, and how it went.
    fn pairing_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(d) = &self.pairing else { return };
        let (code, outcome) = (d.code.clone(), d.outcome.clone());
        ui.text("Add another computer", &text(t, 20, false));
        match &outcome {
            Some(Ok(m)) => ui.text(m, &TextStyle { color: c(t.success), font_size: 14, ..TextStyle::default() }),
            Some(Err(m)) => ui.text(m, &TextStyle { color: c(t.danger), font_size: 14, ..TextStyle::default() }),
            None => match &code {
                None => ui.text("Opening a pairing session...", &text(t, 14, true)),
                Some(code) => {
                    ui.text("On the other computer, open Cryptiom, choose \"I already have an account\", and type this code. It works once, for a few minutes.", &text(t, 13, true));
                    let st = self.fields.entry("pairing.code".into()).or_default();
                    if st.text() != *code {
                        st.set_text(code);
                    }
                    let style = TextInputStyle { idle: c(t.surface), hovered: c(t.surface), focused: c(t.surface), text_color: c(t.text), border_idle: c(t.divider), border_focused: c(t.accent), read_only: true, ..TextInputStyle::default() };
                    ui.text_field(&ElementDesc::new().id("pairing.code".into()).width(Sizing::Grow).height(Sizing::Fixed(36.0)).padding(Padding::symmetric(10, 6)), &style, st, "", true);
                    ui.text("Waiting for the other computer...", &text(t, 13, true));
                }
            },
        }
        if button(ui, t, "pairing.close", if outcome.is_some() { "Done" } else { "Hide" }, outcome.is_some()) {
            self.pairing = None;
        }
    }

    /// The passkey ceremony, over whatever screen is showing (it can start while unlocking).
    fn passkey_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(d) = &self.passkey else { return };
        let (message, qr, need_pin, outcome) = (d.message.clone(), d.qr, d.need_pin, d.outcome.clone());
        ui.text("Passkey", &text(t, 20, false));
        match &outcome {
            Some(Ok(m)) => ui.text(m, &TextStyle { color: c(t.success), font_size: 14, ..TextStyle::default() }),
            Some(Err(m)) => ui.text(m, &TextStyle { color: c(t.danger), font_size: 14, ..TextStyle::default() }),
            None => ui.text(&message, &text(t, 14, true)),
        }
        if qr && outcome.is_none() {
            if let Some(img) = &self.qr_image {
                ui.image(&ElementDesc::new().id("passkey.qr".into()).width(Sizing::Fixed(300.0)).height(Sizing::Fixed(300.0)), img.texture());
            }
            ui.text("Open your phone's camera, point it at the code, and choose the passkey option that appears.", &text(t, 12, true));
        }
        if need_pin && outcome.is_none() {
            let go = self.field(ui, t, "passkey.pin", "PIN", true);
            if button(ui, t, "passkey.pin.send", "Send PIN", true) || go {
                let pin = self.value("passkey.pin");
                self.cmd(Command::PasskeyPin { pin });
                self.clear("passkey.pin");
                if let Some(d) = &mut self.passkey {
                    d.need_pin = false;
                    d.message = "Touch your security key.".into();
                }
            }
        }
        if button(ui, t, "passkey.close", if outcome.is_some() { "Done" } else { "Hide" }, outcome.is_some()) {
            self.passkey = None;
            self.qr_image = None;
        }
    }

    /// Our own title bar: the app name and the minimize, maximize and close buttons. The space between is the drag
    /// area (the OS moves the window from it); it is left empty for now so it can hold more later.
    fn title_bar(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let maximized = {
            let mut e = ui.engine();
            e.primary_window_control().is_some_and(|mut w| w.is_maximized())
        };
        let _bar = ui.element(&ElementDesc::new().id(chrome::BAR_ID.into()).width(Sizing::Grow).height(Sizing::Fixed(chrome::BAR_HEIGHT)).direction(Direction::LeftToRight).background(c(t.rail)).border(Border { color: c(t.divider), bottom: 1, ..Border::default() }).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        {
            // Not a drag region (see `chrome::TITLE_ID`), so the app sees clicks here: double-click maximizes.
            let _title = ui.element(&ElementDesc::new().id(chrome::TITLE_ID.into()).width(Sizing::Fixed(chrome::TITLE_ZONE_WIDTH)).height(Sizing::Grow).direction(Direction::LeftToRight).padding(Padding::symmetric(12, 0)).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            self.icons.draw(ui, "chrome.lock", Icon::LockKey, t.text_muted, 16.0);
            ui.text("Cryptiom", &TextStyle { color: c(t.text_muted), font_size: 13, ..TextStyle::default() });
        }
        if ui.double_clicked(chrome::TITLE_ID) {
            let mut e = ui.engine();
            if let Some(mut w) = e.primary_window_control() {
                let _ = w.toggle_maximized();
            }
        }
        // The drag area: everything between the title and the buttons.
        {
            let _fill = ui.element(&ElementDesc::new().id("chrome.fill".into()).width(Sizing::Grow).height(Sizing::Grow));
        }
        if window_button(ui, t, &mut self.icons, chrome::MINIMIZE_ID, Icon::Minus, false) {
            let mut e = ui.engine();
            if let Some(mut w) = e.primary_window_control() {
                let _ = w.minimize();
            }
        }
        if window_button(ui, t, &mut self.icons, chrome::MAXIMIZE_ID, if maximized { Icon::ArrowsMinimize } else { Icon::ArrowsMaximize }, false) {
            let mut e = ui.engine();
            if let Some(mut w) = e.primary_window_control() {
                let _ = w.toggle_maximized();
            }
        }
        if window_button(ui, t, &mut self.icons, chrome::CLOSE_ID, Icon::X, true) {
            let mut e = ui.engine();
            if let Some(mut w) = e.primary_window_control() {
                w.request_close();
            }
        }
    }

    /// Tells the OS where the title bar and its buttons are (so it can drag and resize the window), and opens the
    /// system menu on a right click in the bar. Runs every frame; the OS is only told when something changed.
    fn sync_window_regions(&mut self, ui: &mut Ui<'_>) {
        let rect = |ui: &Ui<'_>, id: &str| ui.element_bounds(id).map(|(p, s)| chrome::Rect::new(p.x, p.y, s.x, s.y));
        let bar = rect(ui, chrome::BAR_ID);
        let controls: Vec<chrome::Rect> = chrome::CONTROL_IDS.iter().filter_map(|id| rect(ui, id)).collect();
        let viewport = ui.viewport_size();
        let mut e = ui.engine();
        let Some(mut w) = e.primary_window_control() else { return };
        let regions = chrome::hit_test_regions(bar, &controls, w.is_maximized(), (viewport.x, viewport.y));
        if self.last_regions.as_ref() != Some(&regions) {
            if let Err(err) = w.set_hit_test_regions(&regions) {
                tracing::warn!(error = %err, "could not set the window drag regions");
            }
            self.last_regions = Some(regions);
        }
        // Right-clicking the bar (not a button) opens the window menu, as a native title bar would.
        let right = e.input().mouse_just_pressed(sturdy::MouseButton::Right);
        if right && let Some(b) = bar {
            let p = e.input().mouse_position();
            let on_bar = p.x >= b.x && p.x < b.x + b.w && p.y >= b.y && p.y < b.y + b.h;
            let on_control = controls.iter().any(|c| p.x >= c.x && p.x < c.x + c.w && p.y >= c.y && p.y < c.y + c.h);
            if on_bar && !on_control && let Some(mut w) = e.primary_window_control() {
                let _ = w.show_system_menu(sturdy::glam::IVec2::new(p.x as i32, p.y as i32));
            }
        }
    }

    /// A column in the middle of the window. Everything sits in a container that scrolls up and down (never sideways), so a card taller
    /// than the window is reached by scrolling instead of running over what is under it; the two spacers share what is left over, which
    /// keeps a short card centred.
    fn centered(&mut self, ui: &mut Ui<'_>, t: &Theme, body: impl FnOnce(&mut Self, &mut Ui<'_>, &Theme)) {
        let _scroll = ui.element(&ElementDesc::new().id("center".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::symmetric(16, 24)).align(ChildAlignment::new(AlignX::Center, AlignY::Top)).background(c(t.rail)).clip(Clip::vertical()));
        {
            let _top = ui.element(&ElementDesc::new().id("center.top".into()).width(Sizing::Fixed(1.0)).height(Sizing::Grow));
        }
        {
            let _card = ui.element(&ElementDesc::new().id("card".into()).width(Sizing::Fixed(480.0)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(28)).child_gap(12).background(c(t.surface)).corner_radius(CornerRadius::all(12.0)).border(Border::all(c(t.divider), 1)));
            body(self, ui, t);
        }
        {
            let _bottom = ui.element(&ElementDesc::new().id("center.bottom".into()).width(Sizing::Fixed(1.0)).height(Sizing::Grow));
        }
    }

    fn field(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, placeholder: &str, secret: bool) -> bool {
        self.field_in(ui, t, id, placeholder, secret, false)
    }

    /// A text field; `bare` draws it without its own border or fill, for one that sits inside a box of its own (the message box).
    fn field_in(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, placeholder: &str, secret: bool, bare: bool) -> bool {
        // Behind a modal nothing takes typing: a field that is not part of the modal gives up the focus before it can read keys.
        let blocked = !self.in_modal && self.modal_open();
        if blocked {
            ui.clear_focus(id);
        }
        let show = secret && self.shown_secrets.contains(id);
        let st = self.fields.entry(id.to_owned()).or_default();
        if blocked {
            st.set_focused(false);
        }
        let style = TextInputStyle { idle: c(t.raised), hovered: c(t.raised), focused: c(t.raised), text_color: c(t.text), placeholder_color: c(t.text_muted), border_idle: if bare { c(t.raised) } else { c(t.divider) }, border_focused: if bare { c(t.raised) } else { c(t.accent) }, mask_characters: secret && !show, caret_color: c(t.text), ..TextInputStyle::default() };
        // A password box has an eye on its right that shows what was typed, or hides it again.
        let eyed = secret && !bare;
        let _row = if eyed { Some(ui.element(&ElementDesc::new().id(format!("{id}.row")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)))) } else { None };
        let res = ui.text_field(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(38.0)).padding(Padding::symmetric(10, 8)), &style, st, placeholder, true);
        if eyed {
            let eye = format!("{id}.eye");
            let hot = ui.hovered(&eye);
            {
                let _button = ui.element(&ElementDesc::new().id(eye.clone()).width(Sizing::Fixed(38.0)).height(Sizing::Fixed(38.0)).background(c(if hot { t.hover } else { t.raised })).border(Border::all(c(t.divider), 1)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
                self.icons.draw(ui, &format!("{eye}.icon"), if show { Icon::EyeOff } else { Icon::Eye }, t.text_muted, 18.0);
            }
            if ui.clicked(&eye) {
                if show {
                    self.shown_secrets.remove(id);
                } else {
                    self.shown_secrets.insert(id.to_owned());
                }
            }
        }
        res.submitted
    }

    fn value(&self, id: &str) -> String {
        self.fields.get(id).map(|f| f.text()).unwrap_or_default()
    }

    fn clear(&mut self, id: &str) {
        // A password box that is emptied goes back to dots.
        self.shown_secrets.remove(id);
        if let Some(f) = self.fields.get_mut(id) {
            f.set_text("");
        }
    }

    fn status(&self, ui: &mut Ui<'_>, t: &Theme) {
        if let Some(b) = &self.busy {
            ui.text(b, &text(t, 14, true));
        }
        if let Some(e) = &self.error {
            ui.text(e, &TextStyle { color: c(t.danger), font_size: 14, ..TextStyle::default() });
        }
    }

    fn setup(&mut self, ui: &mut Ui<'_>, t: &Theme, create: bool) {
        self.centered(ui, t, |me, ui, t| {
            ui.text("Cryptiom", &text(t, 28, false));
            ui.text(if create { "Create your account. Everything stays encrypted on this device." } else { "Welcome back." }, &text(t, 14, true));
            let mut go = false;
            me.account_choices(ui, t, create);
            if create && me.joining && me.recovering {
                me.field(ui, t, "setup.server", "Your server's link (cryptiom://server/...)", false);
                me.field(ui, t, "setup.code", "One of your recovery codes", false);
                me.field(ui, t, "setup.handle", "Your username", false);
                me.field(ui, t, "setup.password", "Choose a new password (8 or more characters)", true);
                me.field(ui, t, "setup.password2", "Type the new password again", true);
                ui.text("This replaces your password, removes your passkeys, and signs out every computer that was on the account.", &text(t, 12, true));
                go |= me.field(ui, t, "setup.pass", "Choose a passphrase for this computer", true);
            } else if create && me.joining {
                me.field(ui, t, "setup.server", "Your server's link (cryptiom://server/...)", false);
                me.field(ui, t, "setup.handle", "Your username (empty: choose it from your passkey)", false);
                me.field(ui, t, "setup.password", "Your account password", true);
                me.field(ui, t, "setup.pairing", "Pairing code (leave empty to sign in with just your password)", false);
                ui.text("Your username and password are enough, even if none of your other computers are on. A pairing code (Settings, Add another computer, on a computer that has the account) is only needed for accounts made before password sign-in existed.", &text(t, 12, true));
                {
                    use cryptiom_client_model::app::PasskeyChoice;
                    let label = match me.join_passkey {
                        PasskeyChoice::None => "My account has no passkey",
                        PasskeyChoice::Key => "My account uses a security key",
                        PasskeyChoice::Phone => "My account uses a passkey on my phone",
                    };
                    if button(ui, t, "setup.passkey", label, false) {
                        me.join_passkey = match me.join_passkey {
                            PasskeyChoice::None => PasskeyChoice::Key,
                            PasskeyChoice::Key => PasskeyChoice::Phone,
                            PasskeyChoice::Phone => PasskeyChoice::None,
                        };
                    }
                }
                go |= me.field(ui, t, "setup.pass", "Choose a passphrase for this computer", true);
                ui.text("The passphrase encrypts your keys and messages on this computer.", &text(t, 12, true));
            } else if create {
                me.field(ui, t, "setup.server", "An invite link, or your server's link (cryptiom://...)", false);
                me.field(ui, t, "setup.handle", "Choose a username", false);
                me.field(ui, t, "setup.password", "Choose a password for your account (8 or more characters)", true);
                me.field(ui, t, "setup.password2", "Type the password again", true);
                ui.text("The password signs you in to your server. Your server only ever receives a scrambled form of it, never the password itself.", &text(t, 12, true));
                me.field(ui, t, "setup.invite", "Registration code (only if the server asks for one; a brand-new server asks for its setup code)", false);
                if !me.application_questions.is_empty() {
                    ui.text("This server looks at new accounts before letting them in. Answer its questions (the server's team can read your answers):", &text(t, 12, true));
                    for (i, q) in me.application_questions.clone().iter().enumerate() {
                        me.field(ui, t, &format!("setup.application.{i}"), q, false);
                    }
                }
                go |= me.field(ui, t, "setup.pass", "Choose a passphrase for this device", true);
                ui.text("The passphrase encrypts your keys and messages on this computer. If you forget it they cannot be recovered from here.", &text(t, 12, true));
                me.eula_choice(ui, t);
            } else {
                go |= me.field(ui, t, "setup.pass", "Passphrase", true);
            }
            me.status(ui, t);
            let busy = me.busy.is_some();
            if create && me.joining && button(ui, t, "setup.recover", if me.recovering { "I do still have another computer" } else { "I lost all my computers: use a recovery code" }, false) {
                me.recovering = !me.recovering;
                me.error = None;
            }
            if create && button(ui, t, "setup.toggle", if me.joining { "I want to make a new account instead" } else { "I already have an account" }, false) {
                me.joining = !me.joining;
                me.error = None;
            }
            if (button(ui, t, "setup.go", if create && me.joining && me.recovering { "Recover my account" } else if create && me.joining { "Add this computer" } else if create { "Create account" } else { "Unlock" }, true) || go) && !busy {
                let passphrase = me.value("setup.pass");
                if create && me.joining && me.recovering {
                    let new_password = me.value("setup.password");
                    if new_password.chars().count() < 8 {
                        me.error = Some("Choose a password of at least 8 characters.".into());
                    } else if new_password != me.value("setup.password2") {
                        me.error = Some("The two passwords are not the same.".into());
                    } else {
                        me.error = None;
                        me.cmd(Command::RecoverAccount { home_link: me.value("setup.server"), handle: me.value("setup.handle").trim().to_owned(), recovery_code: me.value("setup.code").trim().to_owned(), new_password, passphrase });
                    }
                } else if create && me.joining {
                    me.cmd(Command::JoinAccount { home_link: me.value("setup.server"), handle: me.value("setup.handle").trim().to_owned(), password: me.value("setup.password"), pairing: me.value("setup.pairing"), passphrase, passkey: me.join_passkey });
                } else if create {
                    let password = me.value("setup.password");
                    if !me.eula_ok {
                        me.error = Some("Read and accept the End User License Agreement to make an account.".into());
                    } else if password.chars().count() < 8 {
                        me.error = Some("Choose a password of at least 8 characters.".into());
                    } else if password != me.value("setup.password2") {
                        me.error = Some("The two passwords are not the same.".into());
                    } else {
                        me.error = None;
                        me.cmd(Command::CreateAccount { home_link: me.value("setup.server"), handle: me.value("setup.handle").trim().to_owned(), password, realm_invite: Some(me.value("setup.invite")), application: (0..me.application_questions.len()).map(|i| me.value(&format!("setup.application.{i}")).trim().to_owned()).collect(), passphrase });
                    }
                } else {
                    me.cmd(Command::Unlock { passphrase });
                }
            }
        });
    }

    /// The agreement a new account has to accept: a button to read it, and the box that says it was accepted.
    fn eula_choice(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        if button(ui, t, "setup.eula.read", if self.eula_open { "Hide the End User License Agreement" } else { "Read the End User License Agreement" }, false) {
            self.eula_open = !self.eula_open;
        }
        if self.eula_open {
            let style = self.markdown_style(t);
            let resources = self.markdown_resources();
            let _box = ui.element(&ElementDesc::new().id("eula.text".into()).width(Sizing::Grow).height(Sizing::Fixed(240.0)).direction(Direction::TopToBottom).padding(Padding::all(10)).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).clip(Clip::vertical()));
            for event in self.md_views.show(ui, "eula.md", cryptiom_eula::TEXT, &style, &resources) {
                if let sturdy::markdown::MarkdownEvent::CopyCode(text) | sturdy::markdown::MarkdownEvent::CopySelection(text) = event {
                    typography::copy_text(ui, &text);
                }
            }
        }
        let label = if self.eula_ok { "[x] I have read and accept the End User License Agreement" } else { "[ ] I have read and accept the End User License Agreement" };
        if button(ui, t, "setup.eula.accept", label, false) {
            self.eula_ok = !self.eula_ok;
        }
    }

    /// Which account this is, and the way to the others kept on this computer (or to a new one).
    fn account_choices(&mut self, ui: &mut Ui<'_>, t: &Theme, create: bool) {
        let me_entry = self.accounts.iter().find(|a| a.id == self.current_account).cloned();
        let others: Vec<AccountEntry> = self.accounts.iter().filter(|a| a.id != self.current_account).cloned().collect();
        if !create && let Some(me) = me_entry {
            if me.named {
                ui.text(&format!("Unlocking {}", me.label), &text(t, 18, false));
            } else {
                ui.text("Unlocking your account on this computer", &text(t, 18, false));
                ui.text("Its username is shown here from the next time, once it has been unlocked.", &text(t, 12, true));
            }
        }
        if !others.is_empty() {
            ui.text(if create { "Or go back to an account on this computer:" } else { "Other accounts on this computer:" }, &text(t, 12, true));
            for a in &others {
                if button(ui, t, &format!("setup.account.{}", a.id), &account_label(a), false) && self.busy.is_none() {
                    self.cmd(Command::SwitchAccount { id: a.id.clone() });
                }
            }
        }
        if !create && button(ui, t, "setup.add_account", "Add another account", false) && self.busy.is_none() {
            self.cmd(Command::AddAccount);
        }
        if !create && let Some(me) = self.accounts.iter().find(|a| a.id == self.current_account).cloned() {
            let at = |ui: &mut Ui<'_>| button(ui, t, "setup.remove_account", "Remove this account from this computer", false);
            if at(ui) && self.busy.is_none() {
                self.confirm = Some(menu::remove_confirm(&me));
            }
        }
    }

    fn recovery(&mut self, ui: &mut Ui<'_>, t: &Theme, codes: &[String]) {
        self.centered(ui, t, |me, ui, t| {
            if me.owner_welcome {
                ui.text("You are the admin of this server", &text(t, 20, false));
                ui.text("As the first user on this identity server you have been given admin rights over it. You can make registration codes, approve or turn away new accounts, suspend accounts, and give others roles so a team can help you run it. Find it under Settings, Identity Server.", &text(t, 14, true));
            }
            ui.text("Save your recovery codes", &text(t, 24, false));
            ui.text("If you lose every device, these are the only way back into your account. Nobody, including the server operator, can reset them. Write them down and keep them somewhere safe. They will not be shown again.", &text(t, 14, true));
            for code in codes {
                ui.text(code, &text(t, 16, false));
            }
            // The save dialog is the system's own; the file is written only where the person says.
            if let Some(pending) = &me.codes_dialog
                && let Some(result) = pending.poll()
            {
                me.codes_dialog = None;
                me.codes_saved = Some(match result {
                    sturdy::desktop::FileDialogResult::Chosen { paths, .. } => match paths.first() {
                        Some(path) => save_private_file(path, &cryptiom_client_model::app::recovery_file_text(codes)).map(|()| format!("Saved to {}", path.display())),
                        None => Err("No place was chosen.".to_owned()),
                    },
                    sturdy::desktop::FileDialogResult::Cancelled => Err("Not saved: the dialog was closed.".to_owned()),
                    sturdy::desktop::FileDialogResult::Failed(why) => Err(format!("The save dialog failed: {why}")),
                });
            }
            if button(ui, t, "recovery.download", "Download recovery codes", false) && me.codes_dialog.is_none() {
                let start = std::env::var("HOME").map(|h| format!("{h}/cryptiom-recovery-codes.txt")).unwrap_or_else(|_| "cryptiom-recovery-codes.txt".into());
                let dialog = sturdy::desktop::FileDialog { kind: sturdy::desktop::FileDialogKind::SaveFile, title: "Save your recovery codes".into(), accept_label: "Save".into(), cancel_label: "Cancel".into(), default_location: start, filters: vec![sturdy::desktop::FileFilter { name: "Text file".into(), pattern: "txt".into() }], allow_multiple: false };
                match dialog.open() {
                    Ok(pending) => me.codes_dialog = Some(pending),
                    Err(e) => me.codes_saved = Some(Err(format!("Could not open the save dialog: {e}"))),
                }
            }
            match &me.codes_saved {
                Some(Ok(done)) => ui.text(done, &TextStyle { color: c(t.success), font_size: 13, ..TextStyle::default() }),
                Some(Err(why)) => ui.text(why, &TextStyle { color: c(t.danger), font_size: 13, ..TextStyle::default() }),
                None => ui.text("The file has one code per line. Anyone who has it can use your codes, so keep it somewhere private, such as a password manager or an encrypted drive.", &text(t, 12, true)),
            }
            if button(ui, t, "recovery.done", "I have saved them", true) {
                if let Some(s) = me.ready_after_recovery.take() {
                    me.adopt(s);
                }
                me.screen = Screen::Main;
            }
        });
    }

    /// Pinned top (search, DMs), scrolling servers, pinned bottom (add/discover, inbox, account).
    fn rail(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let ids: Vec<String> = self.dir.servers.iter().map(|s| s.id.clone()).collect();
        let layout = rail_layout(&ids);
        let _rail = ui.element(&ElementDesc::new().id("rail".into()).width(Sizing::Fixed(RAIL_W)).height(Sizing::Grow).direction(Direction::TopToBottom).background(c(t.rail)).padding(Padding::symmetric(12, 12)).child_gap(8).align(ChildAlignment::new(AlignX::Center, AlignY::Top)));
        for item in &layout.top {
            match item {
                RailItem::Search => {
                    let open = self.shell.search.is_some();
                    if rail_button(ui, t, &mut self.icons, "rail.search", "Find", Some(Icon::Search), open, false) {
                        self.act(if open { Action::CloseSearch } else { Action::OpenSearch });
                    }
                }
                RailItem::DirectMessages => {
                    let sel = matches!(self.shell.here, Destination::DirectMessages | Destination::Conversation(_));
                    if rail_button(ui, t, &mut self.icons, "rail.dms", "DMs", Some(Icon::Home), sel, false) {
                        self.act(Action::Go(Destination::DirectMessages));
                    }
                }
                _ => {}
            }
        }
        // The only scrolling part. It grows to fill the space between the pinned groups and clips its overflow.
        {
            let _scroll = ui.element(&ElementDesc::new().id("rail.servers".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).child_gap(8).clip(Clip::vertical()).align(ChildAlignment::new(AlignX::Center, AlignY::Top)));
            for item in &layout.scroll {
                if let RailItem::Server(id) = item {
                    let name = self.dir.servers.iter().find(|s| &s.id == id).map_or("?", |s| s.name.as_str()).to_owned();
                    let sel = matches!(&self.shell.here, Destination::Server(s) | Destination::Channel { server: s, .. } if s == id);
                    let new_here: usize = self.snapshot.guild(id).map_or(0, |g| g.channels.iter().map(|c| if sel && self.selected.as_ref().is_some_and(|(_, s)| s == &c.id) { 0 } else { unread(&c.messages, self.seen.get(&c.id).copied().unwrap_or(c.messages.len())) }).sum());
                    let pinged = self.snapshot.guild(id).map_or(0, |g| g.pings);
                    let label = if pinged > 0 { format!("{} @{pinged}", initials(&name)) } else if new_here > 0 { format!("{}*", initials(&name)) } else { initials(&name) };
                    if rail_button(ui, t, &mut self.icons, &format!("rail.server.{id}"), &label, None, sel, false) {
                        self.act(Action::Go(Destination::Server(id.clone())));
                    }
                    if let Some(at) = self.right_click(ui, &format!("rail.server.{id}"))
                        && let Some(g) = self.snapshot.guild(id).cloned()
                    {
                        let replies_ping = !self.reply_ping_off.contains(&g.id);
                        self.open_menu(at, menu::server_entries(&g, replies_ping));
                    }
                }
            }
        }
        for item in &layout.bottom {
            match item {
                RailItem::AddOrDiscover => {
                    if rail_button(ui, t, &mut self.icons, "rail.add", "+", Some(Icon::Plus), self.shell.add_menu_open, true) {
                        self.act(Action::ToggleAddMenu);
                    }
                    if self.shell.add_menu_open {
                        self.add_menu(ui, t);
                    }
                }
                RailItem::Inbox => {
                    if rail_button(ui, t, &mut self.icons, "rail.inbox", "Inbox", Some(if self.snapshot.dms.iter().any(|d| !d.accepted) { Icon::BellRinging } else { Icon::Bell }), self.shell.here == Destination::Inbox, false) {
                        self.act(Action::Go(Destination::Inbox));
                    }
                }
                RailItem::Account => {
                    // Profile and settings: one button, opens settings (profile is its first page).
                    if self.account_button(ui, t) {
                        self.profile_guild = None;
                        self.card_loaded = false;
                        self.act(Action::Go(Destination::Profile));
                    }
                }
                _ => {}
            }
        }
    }

    /// The single add/discover drop-down: create, join with an invite, or discover.
    fn add_menu(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let mut floating = Floating::new(FloatTarget::Element("rail.add".into()));
        floating.element_attach_point = AttachPoint::LeftBottom;
        floating.parent_attach_point = AttachPoint::RightBottom;
        floating.offset = Vec2::new(8.0, 0.0);
        floating.z_index = UiLayer::Dropdown.z(0);
        let _menu = ui.element(
            &ElementDesc::new()
                .id("add.menu".into())
                .width(Sizing::Fixed(220.0))
                .height(Sizing::Fit)
                .direction(Direction::TopToBottom)
                .padding(Padding::all(6))
                .child_gap(2)
                .background(c(t.raised))
                .corner_radius(CornerRadius::all(8.0))
                .border(Border::all(c(t.divider), 1))
                .floating(Some(floating)),
        );
        let mut picked = None;
        for (i, (choice, label)) in ADD_CHOICES.iter().enumerate() {
            let id = format!("add.choice.{i}");
            let hot = ui.hovered(&id);
            {
                let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(34.0)).padding(Padding::symmetric(10, 0)).background(c(if hot { t.hover } else { t.raised })).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                ui.text(label, &text(t, 15, false));
            }
            if ui.clicked(&id) {
                picked = Some(*choice);
            }
        }
        if let Some(choice) = picked {
            self.act(Action::ChooseAdd(choice));
        } else if ui.clicked_outside("add.menu") && !ui.hovered("rail.add") {
            tracing::info!("the add menu was closed by a press outside it");
            self.act(Action::Escape);
        }
    }

    /// The navigation panel: what the destination lists (channels, direct messages, friends), and, pinned under it whichever server or conversation is open, the
    /// controls of the call you are in.
    fn sidebar(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let _s = ui.element(&ElementDesc::new().id("sidebar".into()).width(Sizing::Fixed(self.sidebar_width())).height(Sizing::Grow).direction(Direction::TopToBottom).background(c(t.sidebar)).padding(Padding::all(12)).child_gap(6).clip(Clip::horizontal()));
        {
            // What the panel lists takes the room that is left, and is cut off rather than pushing the call controls out of the window.
            let _content = ui.element(&ElementDesc::new().id("sidebar.content".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).child_gap(6).clip(Clip::vertical()));
            self.sidebar_content(ui, t);
        }
        self.call_bar(ui, t);
    }

    fn sidebar_content(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let guild_id = match &self.shell.here {
            Destination::Server(id) | Destination::Channel { server: id, .. } => Some(id.clone()),
            _ => None,
        };
        match guild_id.and_then(|id| self.snapshot.guild(&id).cloned()) {
            Some(g) => self.channel_sidebar(ui, t, &g),
            None if matches!(self.shell.here, Destination::DirectMessages | Destination::Conversation(_)) => {
                self.home_tabs(ui, t);
                if self.home_tab == layout::HomeTab::Friends {
                    self.friends_list(ui, t);
                    return;
                }
                ui.text("Direct Messages", &text(t, 18, false));
                if self.field(ui, t, "dm.new", "Message someone: username", false) {
                    let h = self.value("dm.new");
                    self.cmd(Command::StartDm { handle: h });
                    self.clear("dm.new");
                }
                let (accepted, requests): (Vec<_>, Vec<_>) = self.snapshot.dms.clone().into_iter().partition(|d| d.accepted);
                for d in &accepted {
                    let sel = self.selected_dm.as_deref() == Some(d.peer.as_str());
                    let label = if d.name.is_empty() { short(&d.peer) } else { d.name.clone() };
                    if list_row(ui, t, &format!("dm.{}", d.peer), &format!("@{label}"), sel) {
                        self.act(Action::Go(Destination::Conversation(d.peer.clone())));
                    }
                    if let Some(at) = self.right_click(ui, &format!("dm.{}", d.peer)) {
                        let entries = self.person_entries(&d.peer);
                        self.open_menu(at, entries);
                    }
                }
                if !requests.is_empty() {
                    ui.text("MESSAGE REQUESTS", &text(t, 12, true));
                    for d in &requests {
                        let sel = self.selected_dm.as_deref() == Some(d.peer.as_str());
                        let label = if d.name.is_empty() { short(&d.peer) } else { d.name.clone() };
                        if list_row(ui, t, &format!("dm.{}", d.peer), &format!("@{label}"), sel) {
                            self.act(Action::Go(Destination::Conversation(d.peer.clone())));
                        }
                        if let Some(at) = self.right_click(ui, &format!("dm.{}", d.peer)) {
                            let entries = self.person_entries(&d.peer);
                            self.open_menu(at, entries);
                        }
                    }
                }
                self.status(ui, t);
            }
            None => {
                let title = match &self.shell.here {
                    Destination::DirectMessages | Destination::Conversation(_) => "Direct Messages",
                    Destination::Inbox => "Inbox",
                    Destination::Profile | Destination::Settings(_) => "Settings",
                    _ => "Cryptiom",
                };
                ui.text(title, &text(t, 18, false));
                if self.snapshot.guilds.is_empty() {
                    ui.text("You are not in any server yet. Use + to create one or join with an invite link.", &text(t, 13, true));
                }
            }
        }
    }

    /// How many seconds the call has lasted: the start the server keeps, and the time now. `None` when there is no call or the server did not say.
    pub(super) fn call_lasted(&self) -> Option<u32> {
        let started = self.call.as_ref()?.started_micros;
        (started > 0).then(|| u32::try_from(now_micros().saturating_sub(started).max(0) / 1_000_000).unwrap_or(u32::MAX))
    }

    /// The call you are in, pinned at the bottom of the navigation panel in every server and conversation: where, for how long (the server's count), who is in it
    /// with what they are doing (muted, deafened, live), and mute, deafen, live and leave.
    /// The width the sidebar is drawn at: as wide as the person made it, but never narrower than the call controls need, or the last button is cut off at the right.
    pub(super) fn sidebar_width(&self) -> f32 {
        self.sidebar_w.max(self.call_min_width())
    }

    /// The narrowest the sidebar can be while a call is on (0 when there is none): the sidebar's and the call card's padding, and every button at its smallest.
    pub(super) fn call_min_width(&self) -> f32 {
        let Some(call) = &self.call else { return 0.0 };
        // Mute, deafen, go live and leave, and priority speaking for those who may use it.
        let priority = self.snapshot.guild(&call.guild).is_some_and(|g| g.can(1 << 40));
        let buttons = if priority { 5.0 } else { 4.0 };
        2.0 * 12.0 + 2.0 * 10.0 + buttons * CALL_BUTTON_MIN + (buttons - 1.0) * 4.0
    }

    fn call_bar(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(call) = self.call.clone() else { return };
        let (guild_name, channel) = self.snapshot.guild(&call.guild).map(|g| (g.name.clone(), g.channels.iter().find(|c| c.id == call.channel).cloned())).unwrap_or_default();
        let name = channel.as_ref().map(|c| c.name.clone()).unwrap_or_default();
        let _bar = ui.element(&ElementDesc::new().id("callbar".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(10)).child_gap(6).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).clip(Clip::horizontal()));
        {
            let _head = ui.element(&ElementDesc::new().id("callbar.head".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _title = ui.element(&ElementDesc::new().id("callbar.title".into()).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                ui.text(&format!("Connected to {name}"), &TextStyle { color: c(t.success), font_size: 14, ..TextStyle::default() });
            }
            // How long it has been going: from when the server says it began, by this computer's own clock.
            if let Some(seconds) = self.call_lasted() {
                ui.text(&previews::clock_text(seconds), &text(t, 13, true));
                ui.engine().request_redraw_after(std::time::Duration::from_secs(1));
            }
        }
        // It stays through every server and conversation, so it says whose call it is.
        if !guild_name.is_empty() {
            ui.text(&guild_name, &text(t, 12, true));
        }
        if let Some(e) = &call.error {
            ui.text(e, &TextStyle { color: c(t.danger), font_size: 12, ..TextStyle::default() });
        }
        // Who is in the call is shown under its channel in the channel list, so the controls do not list them again.
        // The buttons share the width the panel gives them, so a narrow panel makes them smaller instead of pushing the last one out.
        let _row = ui.element(&ElementDesc::new().id("callbar.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(4).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        if self.call_button(ui, t, "call.mute", Icon::microphone(call.muted), if call.muted { "Unmute" } else { "Mute" }, "Stops your microphone from being heard.", call.muted, false) {
            self.toggle_mute();
        }
        if self.call_button(ui, t, "call.deafen", Icon::headphones(call.deafened), if call.deafened { "Undeafen" } else { "Deafen" }, "Hear nothing from the call; this also mutes you.", call.deafened, false) {
            self.toggle_deafen();
        }
        // Priority speaking turns everyone else down while you talk. It is a tool, not the default: it is offered to people who may use it, and starts off.
        if self.snapshot.guild(&call.guild).is_some_and(|g| g.can(1 << 40)) && self.call_button(ui, t, "call.priority", Icon::VolumePriority, if self.pref_priority { "Stop priority speaking" } else { "Priority speaking" }, "Everyone else is turned down while you talk.", self.pref_priority, false) {
            self.pref_priority = !self.pref_priority;
            self.apply_call_prefs();
        }
        if self.call_button(ui, t, "call.live", Icon::DeviceTv, if self.pref_live { "End live" } else { "Go live" }, "Show the others that you are live.", self.pref_live, false) {
            self.pref_live = !self.pref_live;
            self.apply_call_prefs();
        }
        if self.call_button(ui, t, "call.leave", Icon::PhoneX, "Leave the call", "", false, true) {
            self.cmd(Command::LeaveCall);
        }
    }

    /// A call button that takes an equal share of the row, with its explanation on hover. `danger` paints it for leaving.
    #[allow(clippy::too_many_arguments)]
    fn call_button(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, icon: Icon, title: &str, body: &str, active: bool, danger: bool) -> bool {
        let hot = ui.hovered(id);
        let bg = if danger { if hot { t.danger } else { t.surface } } else if active { t.accent } else if hot { t.hover } else { t.surface };
        let fg = if active && !danger { t.accent_text } else if danger { if hot { [1.0, 1.0, 1.0, 1.0] } else { t.danger } } else { t.text };
        {
            let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(30.0)).background(c(bg)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
            if !self.icons.draw(ui, &format!("{id}.icon"), icon, fg, 18.0) {
                ui.text(title, &TextStyle { color: c(fg), font_size: 11, ..TextStyle::default() });
            }
        }
        if hot {
            layout::tooltip(ui, t, id, title, body);
        }
        ui.clicked(id)
    }

    /// One person in a call, as the call bar and the channel list both show them: a small round copy of their picture, their name as the sidebar shows it (nickname
    /// included) in the plain text color, and on the right what they are doing: a crossed-out microphone for muted, a crossed-out headset for deafened, then a red
    /// LIVE. An icon in the quiet color is what the person chose; one in the danger color is a moderator's doing, whatever they wanted. `reasons` is why the call
    /// may not come through well for them (a warning mark with the tooltip), when there is one.
    pub(super) fn call_person(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, indent: u16, p: &cryptiom_client_model::app::ParticipantSnap, reasons: &[String], talking: bool) {
        let name = if p.name.is_empty() { short(&p.account) } else { p.name.clone() };
        let card = self.find_member(&p.account).and_then(|m| m.card.clone());
        let warn = format!("{id}.warn");
        {
            let _row = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(30.0)).direction(Direction::LeftToRight).padding(Padding { left: indent + 3, ..Padding::default() }).child_gap(9).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            self.avatar_box(ui, &format!("{id}.avatar"), &p.account, &name, card.as_ref(), 22.0, 11.0);
            // Quiet: the picture is washed over with the muted text color and the name is in it. Speaking: a ring in the success color, the name in the plain text
            // color, at once; when they stop, the picture and the name fade back.
            let quiet = self.talk_fade(ui, id, talking);
            {
                let target = format!("{id}.avatar.box");
                let mut over = Floating::new(FloatTarget::Element(target.clone()));
                over.element_attach_point = AttachPoint::LeftTop;
                over.parent_attach_point = AttachPoint::LeftTop;
                over.z_index = UiLayer::Base.z(5);
                over.capture_pointer = false;
                let mut wash = t.text_muted;
                wash[3] *= 0.5 * quiet;
                let _wash = ui.element(&ElementDesc::new().id(format!("{id}.wash")).width(Sizing::Fixed(22.0)).height(Sizing::Fixed(22.0)).background(c(wash)).corner_radius(CornerRadius::all(11.0)).floating(Some(over)));
            }
            if talking {
                let mut ring = Floating::new(FloatTarget::Element(format!("{id}.avatar.box")));
                ring.element_attach_point = AttachPoint::LeftTop;
                ring.parent_attach_point = AttachPoint::LeftTop;
                ring.offset = Vec2::new(-3.0, -3.0);
                ring.z_index = UiLayer::Base.z(6);
                ring.capture_pointer = false;
                let _ring = ui.element(&ElementDesc::new().id(format!("{id}.ring")).width(Sizing::Fixed(28.0)).height(Sizing::Fixed(28.0)).border(Border::all(c(t.success), 3)).corner_radius(CornerRadius::all(14.0)).floating(Some(ring)));
            }
            {
                let _label = ui.element(&ElementDesc::new().id(format!("{id}.name")).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                let color: Rgba = std::array::from_fn(|i| t.text[i] + (t.text_muted[i] - t.text[i]) * quiet);
                ui.text(&name, &TextStyle { color: c(color), font_size: 13, ..TextStyle::default() });
            }
            if !reasons.is_empty() {
                let _icon = ui.element(&ElementDesc::new().id(warn.clone()).width(Sizing::Fixed(18.0)).height(Sizing::Fixed(18.0)).align(ChildAlignment::center()).cursor(sturdy::ui::Cursor::Default));
                self.icons.draw(ui, &format!("{warn}.icon"), Icon::AlertTriangle, [0.98, 0.80, 0.18, 1.0], 15.0);
            }
            // A deafened person's microphone is off whatever else is set, so deafened is shown alone, never with the microphone.
            let deaf = p.deafened || p.server_deafened;
            if (p.muted || p.server_muted) && !deaf {
                self.icons.draw(ui, &format!("{id}.mute"), Icon::microphone(true), if p.server_muted { t.danger } else { t.text_muted }, 16.0);
            }
            if deaf {
                self.icons.draw(ui, &format!("{id}.deaf"), Icon::headphones(true), if p.server_deafened { t.danger } else { t.text_muted }, 16.0);
            }
            if p.live {
                let _live = ui.element(&ElementDesc::new().id(format!("{id}.live")).width(Sizing::Fit).height(Sizing::Fixed(16.0)).padding(Padding::symmetric(5, 0)).background(c(t.danger)).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::center()));
                ui.text("LIVE", &TextStyle { color: Vec4::ONE, font_size: 10, ..TextStyle::default() });
            }
        }
        if !reasons.is_empty() && ui.hovered(&warn) {
            layout::tooltip(ui, t, &warn, "This call may not come through well", &reasons.join("\n\n"));
        }
    }

    /// How far a person in a call has faded to the not-speaking look: 0 while they speak (at once), and back up to 1 over a third of a second once they stop.
    fn talk_fade(&mut self, ui: &mut Ui<'_>, id: &str, talking: bool) -> f32 {
        let seconds = self.frame_seconds;
        let fade = self.talk_fade.entry(id.to_owned()).or_insert(1.0);
        if talking {
            *fade = 0.0;
        } else if *fade < 1.0 {
            *fade = (*fade + seconds / 0.35).min(1.0);
            // The app draws only when something changes: this is a change.
            ui.engine().request_redraw_after(std::time::Duration::from_millis(16));
        }
        *fade
    }

    fn content(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let _c = ui.element(&ElementDesc::new().id("content".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::LeftToRight).background(c(t.surface)));
        let mut members_for: Option<String> = None;
        {
            let _main = ui.element(&ElementDesc::new().id("main".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom));
            self.content_main(ui, t, &mut members_for);
        }
        if let Some(g) = members_for
            && self.show_members
        {
            self.resize_handle(ui, t, "resize.members");
            self.member_panel(ui, t, &g);
        }
    }

    /// Who is in the guild, with moderation controls for those you may moderate.
    fn member_panel(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str) {
        let Some(g) = self.snapshot.guild(gid).cloned() else { return };
        let _p = ui.element(&ElementDesc::new().id("members".into()).width(Sizing::Fixed(self.members_w)).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::all(12)).child_gap(6).background(c(t.sidebar)).clip(Clip::vertical()));
        ui.text(&format!("MEMBERS - {}", g.members.len()), &text(t, 12, true));
        // Like Discord's list: who is online first, then everyone else. Invisible people have declared nothing, so they sit with
        // the offline. A status dot is cut into the picture of each online person: green online, orange AFK, red do not disturb.
        let (online, offline): (Vec<&cryptiom_client_model::app::MemberSnap>, Vec<&cryptiom_client_model::app::MemberSnap>) = g.members.iter().partition(|m| m.status.is_some_and(|s| s != cryptiom_client_model::app::Status::Invisible));
        for (title, group, dim) in [("ONLINE", online, false), ("OFFLINE", offline, true)] {
            if group.is_empty() {
                continue;
            }
            ui.text(&format!("{title} - {}", group.len()), &text(t, 12, true));
            for m in group {
                let id = format!("member.{}", m.account);
                let name = if m.name.is_empty() { short(&m.account) } else { m.name.clone() };
                let open = self.person_card.as_ref().is_some_and(|c| c.is_for(&m.account));
                let hot = ui.hovered(&id);
                let row_bg = if open { t.selected } else if hot { t.hover } else { t.sidebar };
                {
                    let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(6, 4)).child_gap(10).background(c(if open || hot { row_bg } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
                    self.avatar_with_status(ui, t, &format!("{id}.avatar"), &m.account, &name, m.card.as_ref(), 32.0, m.status, row_bg, 16.0, 50);
                    let _col = ui.element(&ElementDesc::new().id(format!("{id}.text")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).clip(Clip::horizontal()));
                    let mut style = text(t, 14, false);
                    if m.color != 0 {
                        // The color of their highest colored role; the offline are shown fainter, as on Discord.
                        let mut shown = profile::rgb(m.color);
                        if dim {
                            shown[3] = 0.55;
                        }
                        style.color = c(shown);
                    } else if dim {
                        style.color = c(t.text_muted);
                    }
                    ui.text(&format!("{name}{}{}", if m.is_owner { "  (owner)" } else { "" }, if m.is_me { "  (you)" } else { "" }), &style);
                    let line = m.card.as_ref().map(|k| k.status_text.clone()).filter(|s| !s.is_empty());
                    if let Some(line) = line {
                        ui.text(&line, &text(t, 11, true));
                    }
                }
                if ui.clicked(&id) {
                    let at = ui.pointer_position();
                    self.open_person(&m.account, at);
                }
                if let Some(at) = self.right_click(ui, &id) {
                    let entries = self.person_entries(&m.account);
                    self.open_menu(at, entries);
                }
            }
        }
    }

    fn content_main(&mut self, ui: &mut Ui<'_>, t: &Theme, members_for: &mut Option<String>) {
        let selected = self.selected.clone();
        let channel = selected.as_ref().and_then(|(g, ch)| self.snapshot.guild(g).and_then(|g| g.channels.iter().find(|c| &c.id == ch).map(|c| (g.id.clone(), c.clone()))));
        if let Destination::Conversation(peer) = &self.shell.here
            && let Some(dm) = self.snapshot.dm(peer).cloned()
        {
            self.dm_view(ui, t, &dm);
            return;
        }
        match (&self.shell.here, channel) {
            (Destination::Channel { .. } | Destination::Server(_), Some((gid, ch))) => {
                *members_for = Some(gid.clone());
                self.channel_view(ui, t, &gid, &ch)
            }
            _ if matches!(&self.shell.here, Destination::Profile) => self.profile_page(ui, t),
            _ if matches!(&self.shell.here, Destination::Settings(_)) => self.settings_page(ui, t),
            _ => {
                let _m = ui.element(&ElementDesc::new().id("empty".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::all(24)).child_gap(8).align(ChildAlignment::center()));
                match &self.shell.here {
                    Destination::Settings(_) | Destination::Profile => {}
                    Destination::Inbox => {
                        let waiting = self.snapshot.dms.iter().filter(|d| !d.accepted).count();
                        self.ping_list(ui, t);
                        if waiting == 0 {
                            if self.snapshot.inbox.is_empty() {
                                ui.text("Nothing needs your attention.", &text(t, 18, true));
                            }
                        } else {
                            ui.text(&format!("{waiting} message {} waiting for you to accept or decline.", if waiting == 1 { "request" } else { "requests" }), &text(t, 18, false));
                            if button(ui, t, "inbox.open", "Open direct messages", true) {
                                self.act(Action::Go(Destination::DirectMessages));
                            }
                        }
                    }
                    Destination::DirectMessages | Destination::Conversation(_) => self.home_manage(ui, t),
                    _ => ui.text("Create a server or join one with an invite link to start talking.", &text(t, 18, true)),
                }
            }
        }
    }

    fn channel_view(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str, ch: &cryptiom_client_model::app::ChannelSnap) {
        {
            let _h = ui.element(&ElementDesc::new().id("chan.header".into()).width(Sizing::Grow).height(Sizing::Fixed(48.0)).padding(Padding::symmetric(16, 0)).background(c(t.surface)).border(Border { color: c(t.divider), bottom: 1, ..Border::default() }).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            self.icons.draw(ui, "chan.header.icon", Icon::Hash, t.text_muted, 20.0);
            ui.text(&format!(" {}", ch.name), &text(t, 18, false));
            if !ch.voice {
                // The threads of the channel, as an icon at the right of the channel's bar like Discord's toolbar. It floats at the bar's right edge
                // (a spacer in the line left it under the title instead).
                let mut at = Floating::new(FloatTarget::Parent);
                at.element_attach_point = AttachPoint::RightCenter;
                at.parent_attach_point = AttachPoint::RightCenter;
                at.offset = Vec2::new(-12.0, 0.0);
                at.z_index = 50;
                {
                    let _bar = ui.element(&ElementDesc::new().id("chan.toolbar".into()).width(Sizing::Fit).height(Sizing::Fit).floating(Some(at)));
                    if icon_button(ui, t, &mut self.icons, "chan.threads", Icon::Hash, "Threads", self.form.as_ref().is_some_and(|f| matches!(f, Form::Threads { .. }))) {
                        self.form = Some(Form::Threads { guild: gid.to_owned(), channel: ch.id.clone() });
                    }
                }
                if ui.hovered("chan.threads") {
                    layout::tooltip(ui, t, "chan.threads", "Threads", "The threads in this channel, and private ones you are in");
                }
            }
        }
        if let Some(w) = self.snapshot.guild(gid).and_then(|g| g.warning.clone()) {
            let _bar = ui.element(&ElementDesc::new().id("chan.warning".into()).width(Sizing::Grow).height(Sizing::Fit).padding(Padding::symmetric(16, 8)).background(c(t.danger)));
            ui.text(&w, &TextStyle { color: c(t.accent_text), font_size: 13, ..TextStyle::default() });
        }
        let jumping = self.jump_to.is_some();
        self.message_list(ui, t, &ch.messages, Some((gid, &ch.id)));
        self.seen.insert(ch.id.clone(), ch.messages.len());
        // Keep the newest message in view (not while jumping to a found message: the jump sets the scroll itself).
        self.keep_bottom(ui, &ch.id, ch.messages.len(), ch.messages.last().is_some_and(|m| m.mine), jumping);
        // Reply and edit bars sit on the message box, as one piece with it.
        let attached = self.replying.is_some() || self.editing.is_some();
        self.mention_strip(ui, t, gid);
        let _wrap = ui.element(&ElementDesc::new().id("composer.wrap".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding { left: 16, right: 16, top: 4, bottom: 0 }));
        self.pending_row(ui, t, gid, &ch.id);
        if attached {
            let replying = self.replying.as_ref().map(|(_, who)| who.clone());
            let line = match &replying {
                Some(who) => format!("Replying to {who}  (Esc to cancel)"),
                None => "Editing your message  (Esc to cancel)".to_owned(),
            };
            let _bar = ui.element(&ElementDesc::new().id("composer.attached".into()).width(Sizing::Grow).height(Sizing::Fixed(30.0)).direction(Direction::LeftToRight).padding(Padding::symmetric(12, 0)).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).background(c(t.sidebar)).corner_radius(CornerRadius { top_left: 8.0, top_right: 8.0, bottom_left: 0.0, bottom_right: 0.0 }));
            {
                let _text = ui.element(&ElementDesc::new().id("composer.attached.text".into()).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                ui.text(&line, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 12, true) });
            }
            if replying.is_some() {
                // Whether this reply tells the person it answers, as in Discord: "@ ON" does, "@ OFF" does not. Where it starts is a
                // setting per server (right-click the server).
                let id = "composer.replyping";
                let hot = ui.hovered(id);
                {
                    let (bg, fg) = if self.reply_ping { (t.accent, t.accent_text) } else if hot { (t.hover, t.text) } else { (t.raised, t.text_muted) };
                    let _chip = ui.element(&ElementDesc::new().id(id.into()).width(Sizing::Fit).height(Sizing::Fixed(22.0)).padding(Padding::symmetric(8, 0)).background(c(bg)).corner_radius(CornerRadius::all(11.0)).align(ChildAlignment::center()).cursor(HAND));
                    ui.text(if self.reply_ping { "@ ON" } else { "@ OFF" }, &TextStyle { color: c(fg), font_size: 11, ..TextStyle::default() });
                }
                if hot {
                    layout::tooltip_at(ui, t, id, if self.reply_ping { "This reply pings them" } else { "This reply does not ping them" }, "Click to change it for this reply. To change where replies start out, right-click the server.", true);
                }
                if ui.clicked(id) {
                    self.reply_ping = !self.reply_ping;
                }
            }
        }
        {
            let radius = if attached { CornerRadius { top_left: 0.0, top_right: 0.0, bottom_left: 8.0, bottom_right: 8.0 } } else { CornerRadius::all(8.0) };
            let _bar = ui.element(&ElementDesc::new().id("composer".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(4)).child_gap(4).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).background(c(t.raised)).corner_radius(radius));
            self.composer_plus(ui, t, gid, &ch.id);
            // Ctrl+V with a file or picture on the clipboard attaches it. What the box holds is put back afterwards, because a file manager
            // also puts the file's path on the clipboard as text and the box would paste that too.
            let before_paste = self.rich_paste(ui, gid, &ch.id);
            let submitted = self.composer_box(ui, t, "composer.text", &format!("Message #{}", ch.name), Some(gid));
            if let Some(text) = before_paste
                && self.value("composer.text") != text
            {
                self.set_field("composer.text", &text);
            }
            self.composer_tools(ui, t, gid, &ch.id, &ch.name);
            let clicked = button(ui, t, "composer.send", if self.editing.is_some() { "Save" } else { "Send" }, true);
            if (submitted || clicked) && self.plain_pending.is_none() {
                let text_value = self.encode_mentions_in(gid, cryptiom_client_model::emoji::replace_shortcodes(&self.value("composer.text")));
                if !self.outgoing_files.is_empty() && self.editing.is_none() && self.pending_for.as_ref() == Some(&(gid.to_owned(), ch.id.clone())) {
                    // The files and what was typed go in one message; the text becomes its caption.
                    let (mut files, mut pasted) = (Vec::new(), Vec::new());
                    for f in self.outgoing_files.drain(..) {
                        match f.bytes {
                            Some(bytes) => pasted.push((f.name, bytes, f.spoiler)),
                            None => files.push((f.path.to_string_lossy().into_owned(), f.name, f.spoiler)),
                        }
                    }
                    self.busy = Some("Encrypting and uploading...".into());
                    self.cmd(Command::SendFiles { guild: gid.to_owned(), channel: ch.id.clone(), files, pasted, caption: text_value.trim().to_owned() });
                    self.replying = None;
                    self.clear("composer.text");
                } else if !text_value.trim().is_empty() {
                    if let Some(id) = self.editing.take() {
                        self.cmd(Command::EditMessage { guild: gid.to_owned(), channel: ch.id.clone(), message: id, text: text_value });
                        self.clear("composer.text");
                    } else if matches!(self.mode_in(&ch.id), cryptiom_client_model::app::SendMode::Unencrypted) {
                        // Every unencrypted message is confirmed first; the text stays in the box until it is.
                        self.plain_pending = Some(encryption::PendingPlain { guild: gid.to_owned(), channel: ch.id.clone(), text: text_value, reply_to: self.replying.as_ref().map(|(id, _)| id.clone()), reply_ping: self.reply_ping });
                    } else {
                        let reply_to = self.replying.take().map(|(id, _)| id);
                        let mode = self.mode_in(&ch.id);
                        self.cmd(Command::Send { guild: gid.to_owned(), channel: ch.id.clone(), text: text_value, reply_to, reply_ping: self.reply_ping, mode });
                        self.clear("composer.text");
                    }
                }
            }
        }
        self.typing_tick(ui, gid, &ch.id);
        self.composer_status(ui, t, gid);
    }

    /// When the message box is focused and Ctrl+V (or Shift+Insert) is pressed with files or a picture on the clipboard, attaches them to the
    /// message like dropped files. Returns what the box held beforehand when something was attached, so a text copy of the paths is not pasted too.
    fn rich_paste(&mut self, ui: &mut Ui<'_>, gid: &str, channel: &str) -> Option<String> {
        if self.editing.is_some() || !self.fields.get("composer.text").is_some_and(|f| f.focused()) || self.modal_open() {
            return None;
        }
        let pressed = {
            let engine = ui.engine();
            let input = engine.input();
            let m = input.modifiers();
            (m.control && !m.alt && input.key_just_pressed(Key::V)) || (m.shift && !m.control && input.key_just_pressed(Key::Insert))
        };
        if !pressed {
            return None;
        }
        let mut engine = ui.engine();
        let found = crate::paste::from_clipboard(&mut engine.primary_window_control()?);
        if found.is_empty() {
            return None;
        }
        if self.pending_for.as_ref() != Some(&(gid.to_owned(), channel.to_owned())) {
            self.outgoing_files.clear();
            self.pending_for = Some((gid.to_owned(), channel.to_owned()));
        }
        for item in found {
            if self.outgoing_files.len() >= composer::MAX_PENDING {
                self.notify(cryptiom_notify::Severity::Warn, format!("A message can carry at most {}.", cryptiom_notify::natural::counted(composer::MAX_PENDING, "file")));
                break;
            }
            self.outgoing_files.push(match item {
                crate::paste::Pasted::File(path) => composer::PendingFile::new(path),
                crate::paste::Pasted::Picture { name, bytes } => composer::PendingFile::in_memory(name, bytes),
            });
        }
        Some(self.value("composer.text"))
    }

    /// Shares that the person is typing (a keystroke or an input method composing), repeated every 25 seconds until they are done,
    /// and follows who else is typing here. Both are off for a server whose typing toggle is off.
    fn typing_tick(&mut self, ui: &mut Ui<'_>, gid: &str, channel: &str) {
        self.typing_box_shown = true;
        let shared = !self.typing_hidden.iter().any(|g| g == gid) && !self.modal_open();
        let want = shared.then(|| (gid.to_owned(), channel.to_owned()));
        if self.typing_watch != want {
            self.typing_watch = want.clone();
            self.typing_names.clear();
            self.cmd(Command::WatchTyping { channel: want });
        }
        let (focused, text) = (self.fields.get("composer.text").is_some_and(|f| f.focused()), self.value("composer.text"));
        let composing = focused && ui.text_input().composing;
        let signals = self.typing.step(std::time::Instant::now(), self.typing_watch.as_ref().map(|(g, c)| (g.as_str(), c.as_str())), &text, focused, composing);
        self.send_typing(signals);
    }

    fn send_typing(&mut self, signals: Vec<cryptiom_client_model::typing::Signal>) {
        use cryptiom_client_model::typing::Signal;
        for signal in signals {
            let (guild, channel, typing) = match signal {
                Signal::Start { guild, channel } => (guild, channel, true),
                Signal::Stop { guild, channel } => (guild, channel, false),
            };
            self.cmd(Command::Typing { guild, channel, typing });
        }
    }

    /// Starts a reply to a message. Whether it pings the author starts as this server's default (replies ping unless turned off for the
    /// server), and can be changed for this one reply.
    pub(super) fn begin_reply(&mut self, guild: &str, id: String, who: String) {
        self.reply_ping = !self.reply_ping_off.iter().any(|g| g == guild);
        self.replying = Some((id, who));
        self.editing = None;
    }

    /// The message box is not on screen (another page, or no channel open): whatever was being typed has ended.
    fn typing_release(&mut self) {
        let signals = self.typing.release();
        self.send_typing(signals);
        if self.typing_watch.take().is_some() {
            self.typing_names.clear();
            self.cmd(Command::WatchTyping { channel: None });
        }
    }

    /// The line under the message box, of fixed height so nothing here can run past the bottom of the window: the notice or error
    /// on the left, and the server's typing toggle on the right.
    fn composer_status(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str) {
        let _row = ui.element(&ElementDesc::new().id("composer.status".into()).width(Sizing::Grow).height(Sizing::Fixed(28.0)).direction(Direction::LeftToRight).padding(Padding::symmetric(4, 0)).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        {
            let _left = ui.element(&ElementDesc::new().id("composer.status.text".into()).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
            if let Some(e) = &self.error {
                ui.text(e, &TextStyle { color: c(t.danger), font_size: 12, wrap: sturdy::ui::TextWrap::None, ..TextStyle::default() });
            } else if !self.typing_names.is_empty() && !self.typing_hidden.iter().any(|g| g == gid) {
                ui.text(&cryptiom_client_model::typing::typing_text(&self.typing_names), &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 12, true) });
            }
        }
        let shown = !self.typing_hidden.iter().any(|g| g == gid);
        let id = "composer.typing";
        let hot = ui.hovered(id);
        {
            let _b = ui.element(&ElementDesc::new().id(id.into()).width(Sizing::Fixed(26.0)).height(Sizing::Fixed(24.0)).background(c(if hot { t.hover } else { t.surface })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
            let icon = if shown { Icon::Keyboard } else { Icon::KeyboardOff };
            self.icons.draw(ui, "composer.typing.icon", icon, if shown { t.text } else { t.text_muted }, 16.0);
        }
        if hot {
            let (head, body) = if shown { ("Typing is shown in this server", "People typing here appear under the message box, and yours is shared. Click to turn it off for this server.") } else { ("Typing is hidden in this server", "You will not see who is typing here, and yours is not shared. Click to turn it on for this server.") };
            layout::tooltip_at(ui, t, id, head, body, true);
        }
        if ui.clicked(id) {
            if shown {
                self.typing_hidden.push(gid.to_owned());
            } else {
                self.typing_hidden.retain(|g| g != gid);
            }
            self.save_settings();
        }
    }

    fn dm_view(&mut self, ui: &mut Ui<'_>, t: &Theme, dm: &cryptiom_client_model::app::DmSnap) {
        let name = if dm.name.is_empty() { short(&dm.peer) } else { dm.name.clone() };
        {
            let _h = ui.element(&ElementDesc::new().id("dm.header".into()).width(Sizing::Grow).height(Sizing::Fixed(48.0)).padding(Padding::symmetric(16, 0)).border(Border { color: c(t.divider), bottom: 1, ..Border::default() }).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text(&format!("@{name}"), &text(t, 18, false));
            let (label, strong) = match dm.safety {
                cryptiom_client_model::app::SafetyState::Verified => ("Verified", false),
                cryptiom_client_model::app::SafetyState::Changed => ("NUMBER CHANGED - check", true),
                cryptiom_client_model::app::SafetyState::Unverified => ("Safety number", false),
            };
            if button(ui, t, "dm.safety", label, strong) {
                self.cmd(Command::Safety { peer: dm.peer.clone(), verified: None });
            }
        }
        if !dm.accepted {
            let _b = ui.element(&ElementDesc::new().id("dm.request".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(12)).child_gap(8).background(c(t.raised)));
            ui.text(&format!("{name} wants to message you. They can't see whether you read it until you accept."), &text(t, 14, false));
            let _row = ui.element(&ElementDesc::new().id("dm.request.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "dm.accept", "Accept", true) {
                self.cmd(Command::AcceptDm { peer: dm.peer.clone() });
            }
            if button(ui, t, "dm.decline", "Decline", false) {
                self.cmd(Command::DeclineDm { peer: dm.peer.clone() });
                self.selected_dm = None;
                self.shell.here = Destination::DirectMessages;
            }
        }
        let jumping = self.jump_to.is_some();
        self.message_list(ui, t, &dm.messages, None);
        self.seen.insert(dm.peer.clone(), dm.messages.len());
        self.keep_bottom(ui, &dm.peer, dm.messages.len(), dm.messages.last().is_some_and(|m| m.mine), jumping);
        let _bar = ui.element(&ElementDesc::new().id("dm.composer".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(12)).child_gap(8));
        let submitted = self.composer_box(ui, t, "dm.text", &format!("Message @{name}"), None);
        let clicked = button(ui, t, "dm.send", "Send", true);
        if submitted || clicked {
            let v = self.value("dm.text");
            if !v.trim().is_empty() {
                self.cmd(Command::SendDm { peer: dm.peer.clone(), text: cryptiom_client_model::emoji::replace_shortcodes(&v) });
                self.clear("dm.text");
            }
        }
    }

    /// The lock beside a message's time: how it was protected. Hovering it explains.
    fn message_lock(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, m: &MessageSnap) {
            {
                // The lock sits in the line with the name and time, so it is part of the message and never under its text; hovering it explains the encryption.
                let lock_id = format!("msg.{i}.lock");
                {
                    let _lock = ui.element(&ElementDesc::new().id(lock_id.clone()).width(Sizing::Fixed(18.0)).height(Sizing::Fixed(18.0)).align(ChildAlignment::center()).cursor(sturdy::ui::Cursor::Default));
                    let tint = match m.protection {
                        Protection::Disclosed if m.disclosure.as_ref().is_some_and(|d| d.verified) => t.success,
                        Protection::Disclosed | Protection::Unencrypted | Protection::Webhook => t.danger,
                        Protection::NoKey => t.text_muted,
                        _ => t.accent,
                    };
                    let icon = if matches!(m.protection, Protection::Unencrypted | Protection::Webhook | Protection::NoKey) { Icon::LockCancel } else { Icon::LockKey };
                    self.icons.draw(ui, &format!("{lock_id}.icon"), icon, tint, 15.0);
                }
                if ui.hovered(&lock_id) {
                    match &m.disclosure {
                        Some(d) if d.verified => layout::tooltip_tinted(ui, t, &lock_id, "Shown to you by a report", &format!("Someone other than the sender has decrypted and re-encrypted this for you to see, the chain of trust is: verified. The original sender's signature was checked against their device certificate and key log, and the server's receipt. Shared by {}.", d.reporter), false, Some(t.success)),
                        Some(d) => layout::tooltip_tinted(ui, t, &lock_id, "Shown to you by a report", &format!("Someone other than the sender has decrypted and re-encrypted this for you to see, the chain of trust is: this may not be original, please verify. {} Shared by {}.", d.detail, d.reporter), false, Some(t.danger)),
                        None => layout::tooltip(ui, t, &lock_id, m.protection.headline(), m.protection.detail()),
                    }
                }
            }
    }

    /// Which row of the open channel's message list shows message `id`.
    fn message_row(&self, guild: &str, channel: &str, id: &str) -> Option<usize> {
        self.snapshot.guild(guild)?.channels.iter().find(|c| c.id == channel)?.messages.iter().position(|m| m.id == id)
    }

    /// Keeps the newest message in view while the person is at the bottom of the list, and leaves the list alone once they scroll up to read.
    ///
    /// The engine does the following (`set_scroll_follow_end`): a list that was at its end stays there as it grows, and one the person scrolled
    /// up in is left alone. What it cannot know is that the person wants the end anyway: a different channel, or a message they just sent. For
    /// those the list is put at its end by hand for a few frames, while the new content is being laid out.
    fn keep_bottom(&mut self, ui: &mut Ui<'_>, key: &str, count: usize, newest_is_mine: bool, jumping: bool) {
        let grew = count > self.shown_messages;
        self.shown_messages = count;
        if self.follow_key != key {
            self.follow_key = key.to_owned();
            self.msgs_snap = 3;
        } else if grew && newest_is_mine {
            self.msgs_snap = 3;
        }
        // The jump to a found message sets the scroll itself, and the list stays where it was put.
        ui.set_scroll_follow_end("msgs", !jumping);
        if jumping {
            self.msgs_snap = 0;
        } else if self.msgs_snap > 0
            && let Some(m) = ui.scroll_metrics("msgs")
        {
            self.msgs_snap -= 1;
            let bottom = (m.content_size.y - m.container_size.y).max(0.0);
            ui.set_scroll_offset("msgs", Vec2::new(0.0, -bottom));
        }
        if ui.take_relayout_request() {
            ui.engine().request_redraw();
        }
    }

    /// The scrolling list of messages (channels and conversations share it). `ctx` is `(guild, channel)` for a
    /// channel, which enables replying, editing, deleting and reacting.
    fn message_list(&mut self, ui: &mut Ui<'_>, t: &Theme, messages: &[MessageSnap], ctx: Option<(&str, &str)>) {
        let _list = ui.element(&ElementDesc::new().id("msgs".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::symmetric(16, 12)).child_gap(10).clip(Clip::vertical()));
        if messages.is_empty() {
            ui.text("This is the start of the conversation. Say something.", &text(t, 14, true));
        }
        // A click on "replying to ..." scrolls to the message it answers and lights it up for a moment. It waits until this list is the
        // one the jump is about, and until the message's row has been laid out.
        let list_key = ctx.map_or_else(|| self.selected_dm.clone().unwrap_or_default(), |(_, channel)| channel.to_owned());
        if let Some((_, target)) = self.jump_to.clone().filter(|(key, _)| *key == list_key) {
            match messages.iter().position(|m| m.id == target) {
                Some(j) => {
                    if let (Some((row, _)), Some((top, _)), Some(metrics)) = (ui.element_bounds(&format!("msg.{j}")), ui.element_bounds("msgs"), ui.scroll_metrics("msgs")) {
                        // The list is scrolled by a negative offset; the row's distance from the list's top edge already includes the scroll.
                        let wanted = (-metrics.offset.y + (row.y - top.y) - 48.0).max(0.0);
                        ui.set_scroll_offset("msgs", Vec2::new(0.0, -wanted));
                        self.flash = Some((target, std::time::Instant::now()));
                        self.jump_to = None;
                    } else {
                        ui.engine().request_redraw();
                    }
                }
                None => {
                    self.notify(cryptiom_notify::Severity::Info, "That message is no longer here.");
                    self.jump_to = None;
                }
            }
        }
        for (i, m) in messages.iter().enumerate() {
            let row_id = format!("msg.{i}");
            // The bar of action buttons floats over the row: the pointer over the bar, in the gaps and the padding between the buttons, still counts as over the message.
            let hot = ui.hovered(&row_id) || ui.hovered(&format!("msg.{i}.actions")) || (0..6).any(|k| ui.hovered(&format!("act.{i}.{k}")));
            // A message that pings you is tinted yellow and has a yellow bar down its left edge, whoever else it names.
            let named = self.names_me(m);
            let tint = if named { [PING_YELLOW[0], PING_YELLOW[1], PING_YELLOW[2], if hot { 0.20 } else { 0.12 }] } else { flash_color(t, &self.flash, &m.id, hot) };
            let bar = if named { Border { color: c(PING_YELLOW), left: 3, ..Border::default() } } else { Border::default() };
            let _row = ui.element(&ElementDesc::new().id(row_id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).padding(Padding::symmetric(6, 4)).corner_radius(CornerRadius::all(4.0)).border(bar).background(c(tint)));
            let who = if m.mine { "You".to_owned() } else if m.name.is_empty() { short(&m.sender) } else { m.name.clone() };
            {
                let picture = cryptiom_client_model::app::CardSnap { avatar: m.avatar.clone(), ..Default::default() };
                let _hit = ui.element(&ElementDesc::new().id(format!("msg.{i}.avatarhit")).width(Sizing::Fixed(38.0)).height(Sizing::Fixed(38.0)).cursor(if m.webhook { sturdy::ui::Cursor::Default } else { HAND }));
                self.avatar(ui, &format!("msg.{i}.avatar"), &m.sender, if m.mine { &self.snapshot.handle } else { &who }, Some(&picture), 38.0);
            }
            if !m.webhook && !m.sender.starts_with("webhook:") {
                for id in [format!("msg.{i}.avatarhit"), format!("msg.{i}.who")] {
                    if ui.clicked(&id) {
                        let at = ui.pointer_position();
                        self.open_person(&m.sender, at);
                    }
                    if let Some(at) = self.right_click(ui, &id) {
                        let entries = self.person_entries(&m.sender);
                        self.open_menu(at, entries);
                    }
                }
            }
            let _col = ui.element(&ElementDesc::new().id(format!("msg.{i}.col")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2));
            if m.reply.is_some() && self.reply_line(ui, t, i, m) && !m.reply_to.is_empty() {
                self.jump_to = Some((list_key.clone(), m.reply_to.clone()));
            }
            {
                let _head = ui.element(&ElementDesc::new().id(format!("msg.{i}.head")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
                {
                    let _name = ui.element(&ElementDesc::new().id(format!("msg.{i}.who")).width(Sizing::Fit).height(Sizing::Fit).cursor(if m.webhook { sturdy::ui::Cursor::Default } else { HAND }));
                    ui.text(&who, &TextStyle { color: c(if m.webhook { t.text } else { self.person_color(&m.sender) }), font_size: 15, ..TextStyle::default() });
                }
                if m.webhook {
                    ui.text("WEBHOOK - unverified, nobody signed this", &TextStyle { color: c(t.danger), font_size: 11, ..TextStyle::default() });
                }
                ui.text(&clock(m.at_micros), &text(t, 12, true));
                if m.edited && !m.deleted {
                    ui.text("(edited)", &text(t, 12, true));
                }
                self.message_lock(ui, t, i, m);
            }
            if m.deleted {
                ui.text("(message deleted)", &text(t, 13, true));
            } else if m.readable {
                self.message_body(ui, t, i, m, ctx);
            } else {
                ui.text("<You do not have the encryption key to see this message>", &text(t, 13, true));
            }
            let Some((gid, cid)) = ctx else { continue };
            if m.deleted || m.id.is_empty() {
                continue;
            }
            let over_person = ui.hovered(&format!("msg.{i}.avatarhit")) || ui.hovered(&format!("msg.{i}.who"));
            if let Some(at) = self.right_click(ui, &row_id).filter(|_| !over_person) {
                let mut entries = vec![
                    menu::Entry::new("Reply", Some(Icon::ArrowBackUp), menu::Act::Reply { id: m.id.clone(), who: who.clone() }),
                    menu::Entry::new(if m.thread_replies > 0 { "Open thread" } else { "Start thread" }, Some(Icon::Hash), menu::Act::OpenThread { guild: gid.to_owned(), channel: cid.to_owned(), id: m.id.clone() }),
                    menu::Entry::new("Add reaction", Some(Icon::MoodSmile), menu::Act::ReactTo { guild: gid.to_owned(), channel: cid.to_owned(), id: m.id.clone() }),
                    menu::Entry::new("Copy text", Some(Icon::Copy), menu::Act::Copy(m.text.clone())).after_line(),
                    menu::Entry::new("Copy message ID", Some(Icon::Copy), menu::Act::Copy(m.id.clone())),
                ];
                // An edit is sent to everyone in the channel, so a message meant for chosen people (or sent unencrypted on purpose)
                // cannot be edited: delete it and send it again instead.
                let editable = m.mine && !matches!(m.protection, Protection::Chosen | Protection::Unencrypted);
                if editable {
                    entries.push(menu::Entry::new("Edit message", Some(Icon::Edit), menu::Act::Edit { id: m.id.clone(), text: m.text.clone() }).after_line());
                }
                // Someone else's encrypted message can be reported: the moderators are shown that one message, verified.
                if !m.mine && m.readable && !m.id.is_empty() && !matches!(m.protection, Protection::Unencrypted | Protection::Disclosed | Protection::Webhook) {
                    entries.push(menu::Entry::new("Report message", Some(Icon::AlertTriangle), menu::Act::Report { guild: gid.to_owned(), channel: cid.to_owned(), id: m.id.clone(), who: who.clone(), preview: m.text.chars().take(200).collect() }).after_line().danger());
                }
                if m.mine {
                    entries.push(menu::Entry::new("Delete message", Some(Icon::TrashX), menu::Act::Delete { guild: gid.to_owned(), channel: cid.to_owned(), id: m.id.clone() }).danger());
                }
                self.open_menu(at, entries);
            }
            for (fi, f) in m.files.iter().enumerate() {
                if f.is_inline_image() {
                    let picture = self.images.get(&f.id).map(|img| {
                        let (w, h) = img.size();
                        let k = (360.0 / w.max(1) as f32).min(280.0 / h.max(1) as f32).min(1.0);
                        (img.texture(), (w as f32 * k).round().max(1.0), (h as f32 * k).round().max(1.0))
                    });
                    // A big picture waits to be asked for: nothing is downloaded until the person says so.
                    let wanted = !f.asks_before_preview() || self.asked_preview.contains(&f.id);
                    if picture.is_none() && !wanted {
                        let _card = ui.element(&ElementDesc::new().id(format!("bigimg.{i}.{fi}")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(10)).child_gap(12).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                        ui.text(&format!("{}  ({})", f.name, human_size(f.size)), &text(t, 14, false));
                        if button(ui, t, &format!("preview.{i}.{fi}"), "Download to preview", false) {
                            self.asked_preview.insert(f.id.clone());
                        }
                        if button(ui, t, &format!("save.{i}.{fi}"), "Save", false) {
                            self.cmd(Command::SaveFile { guild: gid.to_owned(), file_id: f.id.clone(), name: f.name.clone() });
                        }
                        continue;
                    }
                    if picture.is_none() && wanted && self.requested.insert(f.id.clone()) {
                        self.cmd(Command::FetchFile { guild: gid.to_owned(), file_id: f.id.clone() });
                    }
                    // Hidden pictures are blurred with the reason over them; the sender's mark never waits for anything else.
                    let reason = self.image_reason(f);
                    // A picture whose verdict is out of date (it was looked at before checking was switched on) is fetched once more so it gets a new one. One
                    // with no verdict yet is simply still being checked: asking again would make the device check it twice.
                    if reason.is_err() && picture.is_some() && self.scans.contains_key(&f.id) && self.scan_asked.insert(f.id.clone()) {
                        self.cmd(Command::FetchFile { guild: gid.to_owned(), file_id: f.id.clone() });
                    }
                    if !matches!(reason, Ok(None)) {
                        // While the device is still checking (`Err`), nothing of the picture is drawn at all, not even blurred.
                        let checking = reason.is_err();
                        let reason = reason.ok().flatten();
                        if self.hidden_image(ui, t, &format!("img.{i}.{fi}"), if checking { None } else { picture }, reason.as_ref()) {
                            self.revealed.insert(f.id.clone());
                        }
                        continue;
                    }
                    if let Some((texture, w, h)) = picture {
                        let id = format!("img.{i}.{fi}");
                        ui.image(&ElementDesc::new().id(id.clone()).width(Sizing::Fixed(w)).height(Sizing::Fixed(h)).corner_radius(CornerRadius::all(8.0)).cursor(HAND), texture);
                        self.anim_seen.insert(f.id.clone());
                        // A click opens it over the whole window, to zoom and move.
                        if ui.clicked(&id) {
                            self.viewer = Some(viewer::ImageViewer::new(gid, &f.id, &f.name));
                        }
                        continue;
                    }
                    ui.text(&format!("Loading {}...", f.name), &text(t, 13, true));
                    continue;
                }
                if f.spoiler && !self.revealed.contains(&f.id) {
                    // A file that is not a picture, marked as a spoiler: its name is hidden too until it is shown.
                    let _card = ui.element(&ElementDesc::new().id(format!("file.{i}.{fi}")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(10)).child_gap(12).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                    ui.text(&cryptiom_client_model::censor::Reason::Sender.message(), &text(t, 14, true));
                    if button(ui, t, &format!("show.{i}.{fi}"), "Show Spoiler", false) {
                        self.revealed.insert(f.id.clone());
                    }
                    continue;
                }
                let _card = ui.element(&ElementDesc::new().id(format!("file.{i}.{fi}")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(10)).child_gap(12).background(c(t.raised)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                ui.text(&format!("{}  ({})", f.name, human_size(f.size)), &text(t, 14, false));
                if f.is_video() && button(ui, t, &format!("play.{i}.{fi}"), "Play", true) {
                    self.play_attachment(gid, &f.id, &f.name);
                }
                if f.is_audio() && button(ui, t, &format!("play.{i}.{fi}"), "Play", true) {
                    // The sounds of this message are the list: previous and next go through them.
                    let queue: Vec<musicplayer::Track> = m.files.iter().filter(|x| x.is_audio()).map(|x| musicplayer::Track { id: x.id.clone(), name: x.name.clone(), url: None }).collect();
                    let index = queue.iter().position(|x| x.id == f.id).unwrap_or(0);
                    self.play_audio(gid, queue, index);
                }
                if button(ui, t, &format!("save.{i}.{fi}"), "Save", false) {
                    self.cmd(Command::SaveFile { guild: gid.to_owned(), file_id: f.id.clone(), name: f.name.clone() });
                }
            }
            if m.poll.is_some() {
                self.poll_view(ui, t, i, m, gid, cid);
            }
            self.emoji_row(ui, i, m, gid);
            self.preview_card(ui, t, i, m);
            self.thread_chip(ui, t, i, m, gid, cid);
            self.thread_prompt(ui, t, i, messages, gid, cid);
            if !m.reactions.is_empty() {
                let _rr = ui.element(&ElementDesc::new().id(format!("msg.{i}.reactions")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6));
                for (k, r) in m.reactions.iter().enumerate() {
                    let id = format!("react.{i}.{k}");
                    let hot = ui.hovered(&id);
                    {
                        let _chip = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fit).height(Sizing::Fixed(24.0)).padding(Padding::symmetric(8, 0)).corner_radius(CornerRadius::all(12.0)).background(c(if r.mine { t.accent } else if hot { t.hover } else { t.raised })).align(ChildAlignment::center()));
                        // A custom emoji reaction is its picture; if that cannot be shown, its name.
                        let custom = r.emoji.strip_prefix(':').and_then(|e| e.strip_suffix(':')).and_then(|n| self.snapshot.guild(gid).and_then(|g| g.expressions.iter().find(|e| !e.sound && e.name.eq_ignore_ascii_case(n)).cloned()));
                        let drawn = match &custom {
                            Some(e) => self.draw_emoji(ui, &format!("{id}.pic"), gid, e, 18.0),
                            None => false,
                        };
                        ui.text(&if drawn { format!(" {}", r.count) } else { format!("{} {}", r.emoji, r.count) }, &TextStyle { color: c(if r.mine { t.accent_text } else { t.text }), font_size: 13, ..TextStyle::default() });
                    }
                    if hot {
                        // Stock and custom alike say how they are written.
                        if let Some(code) = emoji::code_of(&r.emoji) {
                            layout::tooltip_at(ui, t, &id, &code, "", false);
                        }
                    }
                    if ui.clicked(&id) {
                        self.cmd(Command::React { guild: gid.to_owned(), channel: cid.to_owned(), message: m.id.clone(), emoji: r.emoji.clone(), add: !r.mine });
                    }
                }
            }
            if hot {
                // The controls float at the message's top right, over its first line, so showing them moves nothing.
                // It is attached to the message list and clipped to it, so it never draws over the header or the message box; at the top of the list
                // it is moved down to stay whole. (Without the list's position yet, it hangs from the message as before.)
                let mut floating = match (ui.element_bounds(&format!("msg.{i}")), ui.element_bounds("msgs")) {
                    (Some((row, size)), Some((list, _))) => {
                        let mut f = Floating::new(FloatTarget::Element("msgs".into()));
                        f.element_attach_point = AttachPoint::RightTop;
                        f.parent_attach_point = AttachPoint::LeftTop;
                        f.offset = Vec2::new(row.x + size.x - list.x - 30.0, (row.y - list.y - 14.0).max(2.0));
                        f.clip_to_target = true;
                        f
                    }
                    _ => {
                        let mut f = Floating::new(FloatTarget::Parent);
                        f.element_attach_point = AttachPoint::RightTop;
                        f.parent_attach_point = AttachPoint::RightTop;
                        f.offset = Vec2::new(-30.0, -14.0);
                        f
                    }
                };
                floating.z_index = 100;
                // The bar does not block the pointer from what is under it: the wheel over it still scrolls the list (its buttons still get their clicks).
                floating.capture_pointer = false;
                let _bar = ui.element(&ElementDesc::new().id(format!("msg.{i}.actions")).width(Sizing::Fit).height(Sizing::Fixed(30.0)).direction(Direction::LeftToRight).padding(Padding::all(2)).child_gap(2).background(c(t.raised)).corner_radius(CornerRadius::all(6.0)).border(Border::all(c(t.divider), 1)).align(ChildAlignment::center()).floating(Some(floating)));
                if tool_button(ui, t, &mut self.icons, &format!("act.{i}.1"), Icon::MoodSmile, false) {
                    self.react_target = Some(emoji::ReactTarget { guild: gid.to_owned(), channel: cid.to_owned(), message: m.id.clone(), anchor: row_id.clone() });
                }
                if tool_button(ui, t, &mut self.icons, &format!("act.{i}.0"), Icon::ArrowBackUp, false) {
                    self.begin_reply(gid, m.id.clone(), who.clone());
                }
                if m.mine {
                    if !matches!(m.protection, Protection::Chosen | Protection::Unencrypted) && tool_button(ui, t, &mut self.icons, &format!("act.{i}.2"), Icon::Edit, false) {
                        self.editing = Some(m.id.clone());
                        self.replying = None;
                        let typed = self.decode_mentions_in(gid, &m.text);
                        if let Some(f) = self.fields.get_mut("composer.text") {
                            f.set_text(&typed);
                        }
                    }
                    if tool_button(ui, t, &mut self.icons, &format!("act.{i}.3"), Icon::TrashX, true) {
                        self.cmd(Command::DeleteMessage { guild: gid.to_owned(), channel: cid.to_owned(), message: m.id.clone() });
                    }
                }
            }
        }
    }

    /// Your profile on its own: what other people see, and the status you show. Opens from the account button.
    fn profile_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let _page = ui.element(&ElementDesc::new().id("profilepage".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::all(24)).child_gap(10).clip(Clip::vertical()));
        self.profile_editor(ui, t);
        ui.text("Status", &text(t, 16, false));
        self.status_picker(ui, t);
    }

    /// The status you tell every server you are in.
    fn status_picker(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("What you tell every server you are in. You choose it; nothing is guessed from what you do. Invisible shows you as offline.", &text(t, 13, true));
        let _row = ui.element(&ElementDesc::new().id("status.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
        for st in cryptiom_client_model::app::Status::ALL {
            if button(ui, t, &format!("status.{st:?}"), st.label(), self.snapshot.status == st) {
                self.cmd(Command::SetStatus { status: st });
            }
        }
    }

    /// Dialogs, drawn over everything.
    /// The body of whichever form is open (drawn inside the modal host's panel).
    fn form_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(form) = &self.form else { return };
        let kind = match form {
            Form::CreateGuild => ("Create a server", 0),
            Form::Join => ("Join with an invite", 1),
            Form::NewChannel(_, kind, parent) => (channels::new_entry_title(*kind, parent.is_some()), 2),
            Form::Discover => ("Discover servers", 6),
            Form::Invite(_) => ("Invite link", 3),
            Form::Safety(_) => ("Safety number", 8),
            Form::Apply { .. } => ("Apply to join", 9),
            Form::Thread { .. } => ("Thread", 11),
            Form::Threads { .. } => ("Threads", 14),
            Form::NewThread { .. } => ("Create thread", 15),
            Form::Events(_) => ("Events", 13),
            Form::NewPoll { .. } => ("Ask a question", 12),
        };
        let channel_guild = if let Form::NewChannel(g, ..) | Form::Invite(g) | Form::Safety(g) | Form::Events(g) = form { Some(g.clone()) } else { None };
        ui.text(kind.0, &text(t, 20, false));
        let mut go = false;
        match kind.1 {
            0 => {
                self.field(ui, t, "form.server", "Guild server link (cryptiom://server/...)", false);
                go |= self.field(ui, t, "form.name", "Server name", false);
            }
            1 => go |= self.field(ui, t, "form.link", "Paste the invite link (cryptiom://share/...)", false),
            6 => {
                ui.text("No server directory is configured here.", &text(t, 15, false));
                ui.text("Servers are joined with an invite link from someone already in them. When a server you belong to publishes a public directory of communities that chose to be listed, they will appear here.", &text(t, 13, true));
            }
            2 => {
                let placeholder = match &self.form {
                    Some(Form::NewChannel(_, cryptiom_client_model::app::LayoutKind::Category, _)) => "Category name",
                    _ => "Channel name",
                };
                go |= self.field(ui, t, "form.channel", placeholder, false)
            }
            8 => {
                use cryptiom_client_model::app::SafetyState;
                let peer = channel_guild.clone().unwrap_or_default();
                let Some((p, number, state)) = self.safety.clone().filter(|(p, ..)| *p == peer) else {
                    ui.text("Looking up the keys...", &text(t, 13, true));
                    self.status(ui, t);
                    if button(ui, t, "form.cancel", "Close", false) {
                        self.form = None;
                    }
                    return;
                };
                let name = self.snapshot.dm(&p).map_or_else(|| short(&p), |d| if d.name.is_empty() { short(&p) } else { d.name.clone() });
                ui.text(&format!("Compare this number with {name} in person, on a call, or over any channel you trust other than this one. If it matches on both screens, nobody is sitting between you."), &text(t, 13, true));
                let groups: Vec<&str> = number.split(' ').collect();
                for row in groups.chunks(4) {
                    ui.text(&row.join("   "), &TextStyle { color: c(t.text), font_size: 22, ..TextStyle::default() });
                }
                match state {
                    SafetyState::Verified => ui.text("You marked this number as matching.", &TextStyle { color: c(t.success), font_size: 13, ..TextStyle::default() }),
                    SafetyState::Changed => ui.text("WARNING: this is NOT the number you verified before. This may be a different account or someone in between. Do not trust this conversation until you have compared again.", &TextStyle { color: c(t.danger), font_size: 13, ..TextStyle::default() }),
                    SafetyState::Unverified => ui.text("Not verified yet.", &text(t, 13, true)),
                }
                let _row = ui.element(&ElementDesc::new().id("safety.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
                if button(ui, t, "safety.match", "It matches", true) {
                    self.cmd(Command::Safety { peer: p.clone(), verified: Some(true) });
                }
                if state != SafetyState::Unverified && button(ui, t, "safety.clear", "Forget verification", false) {
                    self.cmd(Command::Safety { peer: p.clone(), verified: Some(false) });
                }
            }
            9 => self.apply_body(ui, t),
            11 => self.thread_body(ui, t),
            14 => self.threads_body(ui, t),
            15 => self.new_thread_body(ui, t),
            13 => {
                let guild = channel_guild.clone().unwrap_or_default();
                let Some(g) = self.snapshot.guild(&guild).cloned() else { return };
                self.events_body(ui, t, &g);
            }
            12 => self.poll_form_body(ui, t),
            _ => {
                let guild = channel_guild.clone().unwrap_or_default();
                let Some(g) = self.snapshot.guild(&guild).cloned() else { return };
                self.invite_body(ui, t, &g);
            }
        }
        self.status(ui, t);
        let mut close = false;
        {
            let _row = ui.element(&ElementDesc::new().id("form.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            let primary = if matches!(kind.1, 3 | 5 | 6 | 7 | 8 | 10 | 11 | 13 | 14 | 16) { "Done" } else if kind.1 == 9 { "Send application" } else if kind.1 == 12 { "Ask" } else if kind.1 == 15 { "Start thread" } else { "Go" };
            if (button(ui, t, "form.go", primary, true) || go) && self.busy.is_none() {
                match kind.1 {
                    0 => {
                        self.cmd(Command::CreateGuild { server_link: self.value("form.server"), name: self.value("form.name") });
                        self.busy = Some("Creating the server...".into());
                    }
                    1 => {
                        self.cmd(Command::Join { link: self.value("form.link") });
                        self.busy = Some("Joining...".into());
                    }
                    9 => {
                        if let Some(Form::Apply { link, questions, .. }) = &self.form {
                            let answers: Vec<String> = (0..questions.len()).map(|i| self.value(&format!("form.answer.{i}"))).collect();
                            if answers.iter().any(|a| a.trim().is_empty()) {
                                self.error = Some("Answer every question.".into());
                            } else {
                                let link = link.clone();
                                self.cmd(Command::Apply { link, answers });
                                self.busy = Some("Sending your application...".into());
                            }
                        }
                    }
                    2 => {
                        if let (Some(g), Some(Form::NewChannel(_, what, parent))) = (channel_guild.clone(), &self.form) {
                            let (what, parent) = (*what, parent.clone());
                            let name = self.value("form.channel").trim().to_owned();
                            if name.is_empty() {
                                self.error = Some("Give it a name.".into());
                            } else {
                                self.cmd(Command::CreateChannel { guild: g, name, kind: what, parent });
                                self.busy = Some("Creating...".into());
                            }
                        }
                    }
                    15 => {
                        if let Some(Form::NewThread { guild, channel }) = &self.form {
                            let (guild, channel) = (guild.clone(), channel.clone());
                            close = self.create_private_thread(guild, channel);
                        }
                    }
                    12 => {
                        if let Some(Form::NewPoll { guild, channel }) = &self.form {
                            let (guild, channel) = (guild.clone(), channel.clone());
                            close = self.send_poll_form(guild, channel);
                        }
                    }
                    5 | 3 | 6 | 7 | 8 => close = true,
                    _ => close = true,
                }
            }
            if !matches!(kind.1, 3 | 5 | 6 | 7 | 8 | 11 | 13 | 14 | 16) && button(ui, t, "form.cancel", "Cancel", false) {
                close = true;
            }
        }
        if close {
            self.form = None;
            self.error = None;
        }
    }

    /// The one-stop search. It covers the rail and the sidebar below its own box, hiding them.
    fn search_dropover(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let mut floating = Floating::new(FloatTarget::Element("left".into()));
        floating.element_attach_point = AttachPoint::LeftTop;
        floating.parent_attach_point = AttachPoint::LeftTop;
        floating.z_index = UiLayer::Dropdown.z(100);
        let _panel = ui.element(
            &ElementDesc::new()
                .id("search.panel".into())
                .width(Sizing::Fixed(RAIL_W + SIDEBAR_W))
                .height(Sizing::Grow)
                .direction(Direction::TopToBottom)
                .background(c(t.sidebar))
                .padding(Padding::all(12))
                .child_gap(8)
                .floating(Some(floating)),
        );
        // The way out, at the top left of the panel (Escape and a click elsewhere also close it).
        {
            let hot = ui.hovered("search.close");
            {
                let _close = ui.element(&ElementDesc::new().id("search.close".into()).width(Sizing::Fixed(28.0)).height(Sizing::Fixed(28.0)).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(14.0)).align(ChildAlignment::center()).cursor(HAND));
                self.icons.draw(ui, "search.close.icon", Icon::X, t.text, 16.0);
            }
            if ui.clicked("search.close") {
                self.act(Action::CloseSearch);
                return;
            }
        }
        // Chips, then the field.
        let (tags, suggestions, results, cursor) = {
            let Some(s) = self.shell.search.as_ref() else { return };
            (s.composer.tags.clone(), s.suggestions.clone(), s.results.clone(), s.cursor)
        };
        {
            let _row = ui.element(&ElementDesc::new().id("search.chips".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).padding(Padding::symmetric(0, 0)));
            for (i, tag) in tags.iter().enumerate() {
                let id = format!("search.chip.{i}");
                {
                    let _chip = ui.element(&ElementDesc::new().id(id.clone()).height(Sizing::Fixed(24.0)).padding(Padding::symmetric(8, 0)).background(c(t.accent)).corner_radius(CornerRadius::all(12.0)).align(ChildAlignment::center()));
                    ui.text(&format!("{}  x", tag.label()), &TextStyle { color: c(t.accent_text), font_size: 13, ..TextStyle::default() });
                }
                if ui.clicked(&id) {
                    self.act(Action::SearchRemoveChip(i));
                    return;
                }
            }
        }
        let input = self.input.get_or_insert_with(|| {
            let mut s = TextEditState::new();
            s.set_focused(true);
            s
        });
        let style = TextInputStyle { idle: c(t.raised), hovered: c(t.raised), focused: c(t.raised), text_color: c(t.text), placeholder_color: c(t.text_muted), border_idle: c(t.divider), border_focused: c(t.accent), caret_color: c(t.text), ..TextInputStyle::default() };
        let res = ui.text_field(&ElementDesc::new().id("search.input".into()).width(Sizing::Grow).height(Sizing::Fixed(36.0)).padding(Padding::symmetric(10, 8)), &style, input, "Search messages and servers   (# channels, @ people)", true);
        let typed = input.text();
        let empty_before = typed.is_empty();
        if res.changed {
            self.act(Action::SearchSetText(typed.clone()));
            // The model may have turned the text into a chip; mirror what it kept.
            let kept = self.shell.search.as_ref().map(|s| s.composer.text.clone()).unwrap_or_default();
            if kept != typed
                && let Some(i) = self.input.as_mut()
            {
                i.set_text(&kept);
            }
        }
        let (up, down, back) = {
            let engine = ui.engine();
            let keys = engine.input();
            (keys.key_just_pressed(Key::Up), keys.key_just_pressed(Key::Down), keys.key_just_pressed(Key::Backspace))
        };
        let enter = res.submitted;
        if up {
            self.act(Action::SearchMove(-1));
        }
        if down {
            self.act(Action::SearchMove(1));
        }
        if enter {
            self.act(Action::SearchCommit);
            let kept = self.shell.search.as_ref().map(|s| s.composer.text.clone()).unwrap_or_default();
            if let Some(i) = self.input.as_mut() {
                i.set_text(&kept);
            }
            return;
        }
        if back && empty_before && !tags.is_empty() {
            self.act(Action::SearchBackspace);
        }
        // Suggestions, then results, one list; `cursor` runs across both.
        let _list = ui.element(&ElementDesc::new().id("search.list".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).child_gap(2).clip(Clip::vertical()));
        for (i, s) in suggestions.iter().enumerate() {
            let label = match s {
                Suggestion::TagKey { label, .. } => format!("{label}..."),
                Suggestion::TagValue(tag) => tag.label(),
            };
            if list_row(ui, t, &format!("search.sug.{i}"), &label, cursor == i) {
                self.act(Action::SearchAccept(i));
                return;
            }
        }
        let mut last: Option<HitKind> = None;
        for (i, h) in results.iter().enumerate() {
            if last != Some(h.kind) {
                last = Some(h.kind);
                ui.text(kind_heading(h.kind), &text(t, 12, true));
            }
            let sel = cursor == suggestions.len() + i;
            if hit_row(ui, t, &format!("search.hit.{i}"), h, sel) {
                self.act(Action::SearchPick(i));
                return;
            }
        }
        let typed = self.shell.search.as_ref().map(|s| s.composer.text.trim().to_owned()).unwrap_or_default();
        // `@name` can also start a conversation with someone not in the list yet.
        if let Some(name) = typed.strip_prefix('@').map(str::trim).filter(|n| !n.is_empty() && !n.contains(':'))
            && list_row(ui, t, "search.start-dm", &format!("Message @{name}"), false)
        {
            self.cmd(Command::StartDm { handle: name.to_owned() });
            return;
        }
        if results.is_empty() && suggestions.is_empty() {
            if typed.is_empty() {
                ui.text("Type to search the messages you have and servers by name.", &text(t, 13, true));
                ui.text("# finds a channel, @ finds a person. server:, user: and in: narrow messages down.", &text(t, 12, true));
            } else {
                ui.text(&format!("No messages or servers match \"{typed}\"."), &text(t, 13, true));
            }
        }
    }
}

fn kind_heading(k: HitKind) -> &'static str {
    match k {
        HitKind::Server => "SERVERS",
        HitKind::Channel => "CHANNELS",
        HitKind::Person => "PEOPLE",
        HitKind::Conversation => "CONVERSATIONS",
        HitKind::Message => "MESSAGES",
    }
}

fn list_row(ui: &mut Ui<'_>, t: &Theme, id: &str, label: &str, selected: bool) -> bool {
    let hot = ui.hovered(id);
    {
        let _r = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(32.0)).padding(Padding::symmetric(8, 0)).background(c(if selected { t.selected } else if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
        ui.text(label, &text(t, 15, false));
    }
    ui.clicked(id)
}

fn hit_row(ui: &mut Ui<'_>, t: &Theme, id: &str, h: &Hit, selected: bool) -> bool {
    let hot = ui.hovered(id);
    {
        let _r = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(44.0)).direction(Direction::TopToBottom).padding(Padding::symmetric(8, 4)).background(c(if selected { t.selected } else if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(4.0)).clip(Clip::horizontal()).cursor(HAND));
        // One line each, cut off at the edge: a long message must not grow the row.
        ui.text(&h.title, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 15, false) });
        ui.text(&h.subtitle, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 12, true) });
    }
    ui.clicked(id)
}

fn button(ui: &mut Ui<'_>, t: &Theme, id: &str, label: &str, primary: bool) -> bool {
    let hot = ui.hovered(id);
    let bg = if primary { if hot { t.success } else { t.accent } } else if hot { t.hover } else { t.surface };
    let fg = if primary { t.accent_text } else { t.text };
    {
        let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fit).height(Sizing::Fixed(34.0)).padding(Padding::symmetric(16, 0)).background(c(bg)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
        ui.text(label, &TextStyle { color: c(fg), font_size: 14, ..TextStyle::default() });
    }
    ui.clicked(id)
}

/// Devices chosen before the engine took over the sound were kept by another kind of id, which the engine cannot find: those choices become the system's default.
fn migrate_device_names(audio: &mut cryptiom_client_model::audio::Audio) {
    let fix = |name: &mut Option<String>, _output: bool| {
        if name.as_deref().is_some_and(cryptiom_audio::is_legacy_id) {
            *name = None;
        }
    };
    fix(&mut audio.interface, true);
    fix(&mut audio.voice, true);
    fix(&mut audio.media, true);
    fix(&mut audio.microphone, false);
    fix(&mut audio.soundboard_device, false);
    for person in audio.people.values_mut() {
        fix(&mut person.output, true);
    }
}
