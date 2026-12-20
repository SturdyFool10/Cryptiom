//! The window's own state: what is on screen, the forms and dialogs open, and the settings it keeps.

use super::*;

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
    /// The member whose action buttons are showing.
    pub(super) member_open: Option<String>,
    /// The role being made or edited in the roles dialog.
    pub(super) role_edit: Option<roles::Editing>,
    /// What each link's page said about itself (`None` when it could not be read), and the links already asked about.
    pub(super) previews: HashMap<String, Option<cryptiom_client_model::app::PreviewSnap>>,
    pub(super) previews_asked: HashSet<String>,
    /// The time zone times are shown in.
    pub(super) zone: cryptiom_client_model::app::Zone,
    /// Every theme the person can pick: the built-in ones, then their own from the themes folder.
    pub(super) themes: Vec<Theme>,
    /// Whether the theme dropdown is open.
    pub(super) theme_menu: bool,
    /// The id of the short-list dropdown that is open in the settings (date and time), if any.
    pub(super) choice_menu: Option<String>,
    /// The theme being made in the customizer.
    pub(super) theme_editor: Option<theme_editor::ThemeEditor>,
    /// Slider states, by id.
    pub(super) sliders: HashMap<String, sturdy::widgets::SliderState>,
    /// The gradient behind the window, drawn by the engine, and the gradient it was made for.
    pub(super) backdrop: Option<(cryptiom_client_model::theme::Gradient, u8, sturdy::ui_effects::UiEffect)>,
    /// The gradient of each theme shown as a card in the theme list, by the theme's name, made the first time its card is drawn.
    pub(super) theme_effects: HashMap<String, (cryptiom_client_model::theme::Gradient, sturdy::ui_effects::UiEffect)>,
    /// How dates and times are written on messages older than a day.
    pub(super) displayed_time: cryptiom_client_model::displayed_time::DisplayedTime,
    /// Where sound goes and how loud each person in a call is (saved; a call follows it).
    pub(super) audio: cryptiom_client_model::audio::Audio,
    /// The camera and how its picture is sent (saved; a call starts with it).
    pub(super) camera_settings: cryptiom_client_model::video::Video,
    /// The cameras this computer has and which ways of encoding start on it, once looked for.
    pub(super) video_abilities: Option<cryptiom_client_model::app::VideoAbilities>,
    pub(super) video_probing: bool,
    /// The camera is being tried out on the settings page, and whether that page was drawn this frame (the test ends when it was not).
    pub(super) camera_testing: bool,
    pub(super) camera_test_seen: bool,
    /// Whether the window is the one in use: false while it is not focused, minimised or hidden (heard from the engine's window events).
    pub(super) window_active: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub(super) window_events_heard: bool,
    /// The camera test was on when the window stopped being in use, and starts again when it is.
    pub(super) camera_test_paused: bool,
    /// When the camera test's pictures arrived lately, to say how many a second there really are.
    pub(super) camera_test_arrivals: std::collections::VecDeque<std::time::Instant>,
    /// The size of the whole of the camera test's newest picture.
    pub(super) camera_test_full: (u32, u32),
    /// A finger (not a mouse) is what drives the pointer just now: controls are made bigger to be hit with it.
    pub(super) touch: bool,
    /// The engine's touch scrolling has been turned on.
    pub(super) touch_scroll_on: bool,
    /// The newest picture of each person in the call with a camera on, by hex account: in memory and on a texture only, let go of when the call or the camera ends.
    pub(super) faces: std::collections::BTreeMap<String, camera_ui::FaceTexture>,
    /// The sound devices this computer has, and when they were last looked for.
    pub(super) sound_devices: cryptiom_audio::Devices,
    pub(super) sound_scanned: Option<std::time::Instant>,
    /// The volume card of a person in a call (opened from their right-click menu).
    pub(super) voice_card: Option<soundpanel::VoiceCard>,
    /// The card that sets a voice channel's bitrate.
    pub(super) channel_card: Option<soundpanel::ChannelCard>,
    /// The card that edits who may do what in a channel or category.
    pub(super) perm_card: Option<permcard::PermCard>,
    /// How far each person in a call has faded to the not-speaking look (0 is speaking, 1 is quiet), by their row's id.
    pub(super) talk_fade: HashMap<String, f32>,
    /// The microphone being listened to on the sound page, and whether that page was drawn this frame (it stops when it was not).
    pub(super) mic_test: Option<soundpanel::MicTest>,
    pub(super) mic_test_seen: bool,
    /// What the gate's hold-time box said when it was last looked at, so typing can be told from the box being filled in.
    pub(super) gate_hold_seen: Option<String>,
    /// Until when the noise gate in the voice test counts as open: the hold time after the last moment a channel was above the line.
    pub(super) gate_open_until: Option<std::time::Instant>,
    /// The licences of the voice isolation filters are open on the sound page.
    pub(super) show_isolation_notice: bool,
    /// Looking for sound devices, and the test chime being started: both run off the window thread and are looked at once a frame (`jobs_tick`).
    pub(super) sound_scan: Option<exec::Job<cryptiom_audio::Devices>>,
    pub(super) chime_job: Option<exec::Job<Result<(), String>>>,
    /// Jobs that end in a line to show (a folder opened, a link opened).
    pub(super) notice_jobs: Vec<exec::Job<Option<String>>>,
    /// Themes being saved or read again, and whether the editor is waiting on it.
    pub(super) themes_job: Option<exec::Job<themes::ThemeWork>>,
    /// Waiting pictures being read from disk for their preview, by key.
    pub(super) pending_reads: HashMap<String, exec::Job<Option<Vec<u8>>>>,
    /// The music player, when a sound file is open.
    pub(super) music: Option<musicplayer::MusicView>,
    pub(super) music_wait: Option<musicplayer::MusicWait>,
    /// The graphics settings, the GPUs the engine found (name and the settings' hash of each, read once when the Graphics page first opens) and the one it runs on.
    pub(super) graphics: cryptiom_client_model::graphics::GraphicsSettings,
    pub(super) adapters: Option<Vec<(String, u64)>>,
    /// The graphics APIs some card can draw to the window with, as far as the engine knows.
    pub(super) gpu_apis: Option<Vec<cryptiom_client_model::graphics::GraphicsApi>>,
    /// What the display says about HDR, and when it was asked (it is asked again every couple of seconds while the settings show it).
    pub(super) hdr_info: Option<(std::time::Instant, Option<sturdy::render::HdrCapabilities>)>,
    pub(super) active_gpu: Option<String>,
    /// The icon supersampling last given to the engine, so it is only given again when it changes.
    pub(super) svg_scale_applied: Option<u32>,
    /// Until when the graphics cards are read again (the engine switches a frame or two after the choice changes).
    pub(super) gpu_refresh_until: Option<std::time::Instant>,
    pub(super) debug: debug_overlay::DebugOverlay,
    /// The picture being looked at over the whole window, if one is.
    pub(super) viewer: Option<viewer::ImageViewer>,
    /// The video being played over the window, and the one being fetched to play.
    pub(super) video: Option<videoplayer::VideoView>,
    pub(super) video_wait: Option<videoplayer::VideoWait>,
    /// The address of the web video being loaded, and since when: its card shows the loading in place of its thumbnail, with no player controls until there is a picture.
    pub(super) video_loading: Option<(String, std::time::Instant)>,
    /// Textures of videos that were replaced, to give back.
    pub(super) video_unload: Vec<sturdy::assets::Asset>,
    /// Pictures a message names in its Markdown, by address: asked for, had (the id of the picture in `images`), or not to be had.
    pub(super) web_images: HashMap<String, WebImage>,
    /// Whether the setting for them was on when `web_images` was last filled, so a change starts it afresh.
    pub(super) web_images_applied: bool,
    /// The animated pictures drawn this frame (by their id in `images`): the ones that are moved on to their next frame, and when that was last done.
    pub(super) anim_seen: HashSet<String>,
    pub(super) anim_last: std::time::Instant,
    /// Whether the next change of an animated picture is already asked for.
    pub(super) anim_scheduled: bool,
    /// Seconds the last frame took (at most a quarter), for things that wait on the pointer.
    pub(super) frame_seconds: f32,
    /// Seconds since the window opened (what a moving gradient runs on).
    pub(super) anim_clock: f32,
    /// The effect of the gradient designer's bar, with the colors and places it was made for.
    pub(super) designer_bar: Option<((Vec<u32>, Vec<u8>), sturdy::ui_effects::UiEffect)>,
    pub(super) name_gradients: HashMap<super::nameplate::GradientKey, sturdy::ui_effects::UiEffect>,
    /// Where the pointer has rested on each (i) beside a setting, by its id.
    pub(super) info_tips: HashMap<String, f32>,
    /// What the next dropdown drawn is to say about itself (see `describe`).
    pub(super) info_next: Option<String>,
    pub(super) better_blur: crate::better_blur::BetterBlurWatch,
    /// The thread window: whose members are being edited, and who is ticked; the new private thread's members; whether put-away threads show.
    pub(super) thread_members_for: Option<String>,
    pub(super) thread_members: HashSet<String>,
    pub(super) new_thread_members: HashSet<String>,
    pub(super) show_archived_threads: bool,
    /// The server settings page, when open.
    pub(super) server_settings: Option<serversettings::ServerSettings>,
    /// The server profile dialog: which notification level is chosen.
    pub(super) profile_notify: Option<cryptiom_client_model::app::NotifyLevel>,
    /// The emoji and sounds dialog: which kind is being added, which one is being renamed, and the page of each list.
    pub(super) expr_sound: bool,
    pub(super) expr_edit: Option<String>,
    pub(super) expr_page: (usize, usize),
    /// The event being changed in the events dialog, if any.
    pub(super) event_edit: Option<String>,
    /// The poll form: whether more than one answer is allowed, and which of `POLL_LENGTHS` it runs for.
    pub(super) poll_multi: bool,
    pub(super) poll_length: usize,
    /// Whether the next invite needs applications.
    pub(super) invite_approval: bool,
    /// Which of `EXPIRY_CHOICES` and `USE_CHOICES` the next invite uses.
    pub(super) invite_expiry: usize,
    pub(super) invite_uses: usize,
    /// Which role a new invite hands out: 0 is none, then the server's roles but @everyone.
    pub(super) invite_role: usize,
    /// Which text channel the next webhook posts into.
    pub(super) webhook_channel: usize,
    /// Adding another computer, if in progress.
    pub(super) pairing: Option<PairingDialog>,
    /// On the setup screen: making this computer another device of an existing account.
    pub(super) joining: bool,
    /// Whether the End User License Agreement is shown on the sign-up screen, and whether this person accepted it.
    pub(super) eula_open: bool,
    /// The questions the server asked before it would consider a new account (shown on the sign-up screen once it has said so).
    pub(super) application_questions: Vec<String>,
    /// Set when this account turned out to be the first on its identity server: the recovery screen says so.
    pub(super) owner_welcome: bool,
    /// Whether a duress password is set on this computer.
    pub(super) duress_set: bool,
    /// Minutes without interaction before the app locks (0: never), when the last interaction was, and whether the lock was already asked for.
    pub(super) autolock_minutes: u32,
    /// Which way the crowns in the member list face.
    /// The last call and camera problems that were posted as notifications, so each is said once, not every frame.
    pub(super) last_call_error: Option<String>,
    pub(super) last_camera_error: Option<String>,
    pub(super) crown_facing: cryptiom_client_model::app::CrownFacing,
    pub(super) last_input: std::time::Instant,
    pub(super) lock_asked: bool,
    /// What the identity-server team page is typing: code days and uses, role name, who.
    pub(super) team_edit: TeamEdit,
    pub(super) eula_ok: bool,
    pub(super) recovering: bool,
    /// How the account being joined reaches its passkey.
    pub(super) join_passkey: cryptiom_client_model::app::PasskeyChoice,
    /// The passkey ceremony in progress, if any, and the QR code image for it.
    pub(super) passkey: Option<PasskeyDialog>,
    pub(super) pending_qr: Option<Vec<u8>>,
    pub(super) qr_image: Option<AnimatedImage>,
    /// Whether the list of who holds a channel's keys is expanded.
    /// The safety number last fetched: (person, number, state).
    pub(super) safety: Option<(String, String, cryptiom_client_model::app::SafetyState)>,
    /// The call this device is in.
    pub(super) call: Option<CallSnap>,
    /// Where a drop would go, as of the last frame (only to highlight the category it goes into).
    pub(super) last_hint: Option<cryptiom_client_model::layout::DropAt>,
    /// The save dialog for the recovery codes file, while it is open, and how saving went.
    pub(super) codes_dialog: Option<sturdy::desktop::PendingFileDialog>,
    /// The file chooser opened by the message box's plus button, and whether the new thread form makes a private one.
    pub(super) upload_dialog: Option<sturdy::desktop::PendingFileDialog>,
    pub(super) new_thread_private: bool,
    /// Reply runs whose "move this to a thread" nudge was dismissed (by the id of the message they started from).
    pub(super) thread_prompt_dismissed: HashSet<String>,
    pub(super) codes_saved: Option<Result<String, String>>,
    /// A message that was just jumped to, and when: it is highlighted for a moment.
    pub(super) flash: Option<(String, std::time::Instant)>,
    /// A jump waiting for the message to be laid out: the channel (or conversation) it is in, and the message id.
    pub(super) jump_to: Option<(String, String)>,
    /// Your own mute, deafen and game-activity choices (applied to calls you join).
    pub(super) pref_muted: bool,
    pub(super) pref_deafened: bool,
    /// Whether this person has said they are broadcasting in the call they are in (the red LIVE mark); cleared when the call ends.
    /// Priority speaking is asked for, not given: it stays off until the person switches it on, and ends with the call.
    pub(super) pref_priority: bool,
    pub(super) pref_live: bool,
    pub(super) pref_game_activity: bool,
    pub(super) was_in_call: bool,
    /// The right-click menu that is open, where it was opened, a yes/no waiting, and the card of a person who was clicked.
    pub(super) menu: Option<menu::Menu>,
    pub(super) menu_origin: Vec2,
    pub(super) confirm: Option<menu::Confirm>,
    /// The question being asked is the duress password one: its answers read "Yes" and a red "Oh no, go back".
    pub(super) confirm_duress: bool,
    pub(super) person_card: Option<menu::PersonCard>,
    /// The message a reaction is being picked for.
    pub(super) react_target: Option<emoji::ReactTarget>,
    /// The emoji picker's open category (0 is the recently used), the skin tone (0 is none), and the emoji picked last, newest first.
    pub(super) emoji_tab: usize,
    pub(super) emoji_tone: usize,
    pub(super) recent_emoji: Vec<String>,
    /// Servers whose typing indicator is turned off (saved with the appearance settings).
    pub(super) typing_hidden: Vec<String>,
    /// Files dropped on the window that go with the next message, each marked as a spoiler or not, and the channel they are for.
    pub(super) outgoing_files: Vec<composer::PendingFile>,
    /// The pictures shown as previews of the files waiting to be sent, by the file's key, and the keys already tried (a file that cannot be
    /// shown is not read again every frame).
    pub(super) pending_previews: HashMap<String, AnimatedImage>,
    pub(super) pending_tried: HashSet<String>,
    /// The waiting file whose name is being changed.
    pub(super) pending_renaming: Option<usize>,
    /// The effects that blur a hidden picture at this quality, made once (and again when the quality changes): the color finish, then each
    /// blur from the outside in.
    pub(super) picture_blur: Option<(cryptiom_client_model::censor::BlurQuality, Vec<Option<sturdy::ui_effects::UiEffect>>)>,
    /// The guilds the app was last told are on screen, and the channel whose pings it was last asked to clear.
    /// Whether the reply being written pings the person it answers, and the servers where that starts off (saved with the settings).
    pub(super) reply_ping: bool,
    pub(super) reply_ping_off: Vec<String>,
    /// The text state of each reply line shown, by message.
    pub(super) reply_lines: HashMap<String, (TextEditState, ScrollAreaState)>,
    /// Messages drawn with colored mentions (see `mentionrich`).
    /// Where the mentions that are drawn as name plates sit in each message's text (see `mentionrich.rs`).
    pub(super) mention_plates: HashMap<String, super::mentionrich::PlateSpots>,
    pub(super) rich_msgs: HashMap<String, (TextEditState, ScrollAreaState)>,
    pub(super) watch_sent: Option<Vec<String>>,
    pub(super) seen_asked: Option<(String, String, std::time::Instant)>,
    /// What this device made of each picture it fetched, by file id; and the pictures the person chose to look at anyway.
    pub(super) scans: HashMap<String, cryptiom_client_model::censor::Verdict>,
    /// Pictures already asked to be looked at again (after checking was switched on), so each is asked for once.
    pub(super) scan_asked: HashSet<String>,
    pub(super) revealed: HashSet<String>,
    /// What this device hides on its own (kept with the appearance settings).
    pub(super) censor_level: cryptiom_client_model::censor::Level,
    pub(super) censor_gore: bool,
    /// How hidden pictures are blurred (a graphics setting).
    pub(super) blur_quality: cryptiom_client_model::censor::BlurQuality,
    pub(super) pending_for: Option<(String, String)>,
    /// Scroll position of each message box that has more lines than it shows.
    pub(super) scrolls: HashMap<String, ScrollAreaState>,
    /// Animation state of each checkbox and radio button.
    pub(super) toggle_states: HashMap<String, ToggleState>,
    /// Which settings groups are open (by id); a group not listed is in its first state.
    pub(super) settings_open: HashMap<String, bool>,
    /// A text setting changed while the text settings were drawn this frame, so they are saved after.
    pub(super) settings_dirty: bool,
    /// When to tell the server we are typing, and which channel's typing is being followed.
    pub(super) typing: cryptiom_client_model::typing::Tracker,
    pub(super) typing_watch: Option<(String, String)>,
    /// Who else is typing in the followed channel.
    pub(super) typing_names: Vec<String>,
    /// The message box was drawn this frame (so typing in it is still going on).
    pub(super) typing_box_shown: bool,
    /// Widths of the two side panels (the user can drag their edges), and a drag in progress.
    pub(super) sidebar_w: f32,
    pub(super) members_w: f32,
    pub(super) resizing: Option<layout::Resize>,
    /// Whether the member list shows in a server (the top bar's toggle).
    pub(super) show_members: bool,
    /// Values that glide to their target (the rail buttons' corners).
    /// Which tab the home panel shows.
    pub(super) home_tab: layout::HomeTab,
    /// Your own profile card stays open until this moment after the pointer leaves your picture.
    pub(super) account_card_until: Option<std::time::Instant>,
    /// The profile color being edited, and the picker while it is open.
    pub(super) card_accent: u32,
    pub(super) color_dialog: Option<ColorDialog>,
    /// The profile fields have been filled in from the saved card.
    pub(super) card_loaded: bool,
    /// If profile editing was opened from a member card, the server whose persona is being edited.
    pub(super) profile_guild: Option<String>,
    /// Categories shown folded, by id.
    pub(super) collapsed: HashSet<String>,
    pub(super) chan_menu: Option<channels::ChanMenu>,
    /// Replying to (message id, name).
    pub(super) replying: Option<(String, String)>,
    /// Editing this message id.
    pub(super) editing: Option<String>,
    /// How many messages of each channel or conversation were showing when it was last viewed.
    pub(super) seen: HashMap<String, usize>,
    pub(super) shown_messages: usize,
    /// Which list the message view is about, and how many more frames to put it at its end by hand (a new channel, or your own message).
    /// The engine keeps a list at its end while it grows (`set_scroll_follow_end`), but only when it was already there.
    pub(super) follow_key: String,
    pub(super) msgs_snap: u8,
    /// Decoded images by file id, and the bytes waiting for the engine to decode them.
    pub(super) images: HashMap<String, AnimatedImage>,
    pub(super) pending_files: Vec<(String, Vec<u8>)>,
    /// Older messages have been asked for: the channel, the id of its first message then, and when. Until the first message changes (they arrived) or a few seconds go by, no more are asked for.
    pub(super) older_asked: Option<(String, String, std::time::Instant)>,
    /// The message that was at the top of the list when older ones were asked for, and how far below the list's top edge: it is put back there when they arrive, so the list does
    /// not jump. The number is how many more frames it is put back for (the new rows are laid out over a frame or two).
    pub(super) older_anchor: Option<(String, f32, u8)>,
    /// The console page: which levels are shown and which stacked groups are open (by the id of their first line).
    pub(super) console_levels: [bool; 5],
    pub(super) console_open: HashSet<u64>,
    /// The average color of each avatar picture by file id: what a person with no camera on has behind their picture on the voice screen.
    pub(super) avatar_tints: HashMap<String, [f32; 3]>,
    /// The voice screen is open on this (guild, channel).
    pub(super) voice_screen: Option<(String, String)>,
    /// The Members page of a server's moderation group is open in the place of its channel.
    pub(super) member_admin: Option<super::member_admin::MemberAdmin>,
    pub(super) requested: HashSet<String>,
    /// Big pictures the person asked to see (they are not previewed by themselves).
    pub(super) asked_preview: HashSet<String>,
    /// Text inputs by id. Created on first use: engine text state is not `Send`.
    pub(super) fields: HashMap<String, TextEditState>,
    /// The password boxes (by id) whose text is shown instead of dots, because their eye was clicked. A box goes back to dots when it is cleared.
    pub(super) shown_secrets: HashSet<String>,
    /// The search box (a field of its own because the model mirrors its text).
    pub(super) input: Option<TextEditState>,
    pub(super) icons: Icons,
    /// Whether we draw the window frame ourselves (the OS decorations are off).
    pub(super) custom_chrome: bool,
    pub(super) last_regions: Option<sturdy::window::HitTestRegions>,
    /// How the next message goes out, per channel (absent: to everyone), the encryption manager, and an unencrypted message
    /// waiting for the warning to be answered.
    /// The open modals, and whether the one being drawn right now is a modal (its fields may take typing while others may not).
    pub(super) modal_host: modal::Host,
    /// The tab open on the Home page, and the message being reported.
    pub(super) manage_tab: manage::Tab,
    pub(super) report_draft: Option<manage::ReportDraft>,
    pub(super) in_modal: bool,
    /// Escape was pressed this frame (read once, so every part of the window agrees), and whether it is held.
    pub(super) escape: bool,
    pub(super) escape_down: bool,
    /// The last damaged composition cleared, and the last text event logged (each is logged once, not on every frame).
    pub(super) last_bad_composition: String,
    pub(super) last_text_event: String,
    /// How text looks (fonts, sizes, colors), whether fonts need registering again, the Markdown already parsed for messages by id
    /// (with a hash of the text it was parsed from), the Markdown of the settings preview, the font being chosen, and a link waiting for
    /// the question about opening it to be answered.
    pub(super) settings: text_settings::TextSettings,
    pub(super) fonts_dirty: bool,
    pub(super) md_views: sturdy::markdown::MarkdownViews,
    /// The link the pointer is on in a message, shown in the corner.
    pub(super) hovered_link: Option<String>,
    /// Spoilers opened in this window: the message's markdown key and the spoiler's number.
    pub(super) spoilers_open: HashSet<(String, usize)>,
    pub(super) md_sample: sturdy::markdown::MarkdownView,
    pub(super) font_picker: Option<typography::FontPicker>,
    pub(super) link_pending: Option<String>,
    pub(super) send_modes: HashMap<String, cryptiom_client_model::app::SendMode>,
    pub(super) enc_manager: Option<encryption::Manager>,
    pub(super) plain_pending: Option<encryption::PendingPlain>,
    /// The accounts kept on this computer, and which is open.
    pub(super) accounts: Vec<AccountEntry>,
    pub(super) current_account: String,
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
            member_open: None,
            role_edit: None,
            previews: HashMap::new(),
            previews_asked: HashSet::new(),
            zone: cryptiom_client_model::app::Zone::System,
            displayed_time: Default::default(),
            audio: Default::default(),
            camera_settings: Default::default(),
            video_abilities: None,
            video_probing: false,
            camera_testing: false,
            camera_test_seen: false,
            window_active: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            window_events_heard: false,
            camera_test_paused: false,
            camera_test_arrivals: Default::default(),
            camera_test_full: (0, 0),
            touch: false,
            touch_scroll_on: false,
            faces: Default::default(),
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
            anim_clock: 0.0,
            designer_bar: None,
            name_gradients: HashMap::new(),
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
            last_call_error: None,
            last_camera_error: None,
            crown_facing: cryptiom_client_model::app::CrownFacing::default(),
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
            pref_priority: false,
            pref_live: false,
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
            mention_plates: HashMap::new(),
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
            older_asked: None,
            older_anchor: None,
            console_levels: [false, false, true, true, true],
            console_open: HashSet::new(),
            avatar_tints: HashMap::new(),
            voice_screen: None,
            member_admin: None,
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
    pub(super) fn auto_lock(&mut self, ui: &mut Ui<'_>) {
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

    pub(super) fn forget_session(&mut self) {
        let (commands, theme, custom_chrome) = (self.commands.clone(), self.theme.clone(), self.custom_chrome);
        let events = std::mem::replace(&mut self.events, crate::exec::event_channel().1);
        let icons = std::mem::take(&mut self.icons);
        let (accounts, current) = (std::mem::take(&mut self.accounts), std::mem::take(&mut self.current_account));
        let settings = self.settings.clone();
        let typing_hidden = std::mem::take(&mut self.typing_hidden);
        let reply_ping_off = std::mem::take(&mut self.reply_ping_off);
        let (censor_level, censor_gore, blur_quality) = (self.censor_level, self.censor_gore, self.blur_quality);
        let (duress_set, autolock_minutes, zone, crown_facing) = (self.duress_set, self.autolock_minutes, self.zone, self.crown_facing);
        let (displayed_time, audio, video, graphics, themes) = (self.displayed_time.clone(), self.audio.clone(), self.camera_settings.clone(), self.graphics.clone(), std::mem::take(&mut self.themes));
        *self = Self::blank(commands, events, theme, custom_chrome, settings);
        self.typing_hidden = typing_hidden;
        self.reply_ping_off = reply_ping_off;
        self.censor_level = censor_level;
        self.censor_gore = censor_gore;
        self.blur_quality = blur_quality;
        self.duress_set = duress_set;
        self.autolock_minutes = autolock_minutes;
        self.crown_facing = crown_facing;
        self.zone = zone;
        self.displayed_time = displayed_time;
        self.audio = audio;
        self.camera_settings = video;
        self.graphics = graphics;
        self.themes = themes;
        self.icons = icons;
        self.accounts = accounts;
        self.current_account = current;
    }

    /// Makes the engine effect of a gradient theme's gradient, again only when the gradient (or how opaque the interface is) changes. Returns whether there is
    /// one to draw.
    pub(super) fn prepare_backdrop(&mut self, t: &Theme, opacity: u8) -> bool {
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

    /// Takes up a set of settings as the window's own: the theme, how text looks, what is hidden and how, the time zone and format, the auto-lock, the graphics and the
    /// sound. (The graphics and fonts are applied by the next frame, as when they are changed in the settings.)
    pub(super) fn apply_saved(&mut self, saved: text_settings::Saved) {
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
        self.camera_settings = saved.video;
        migrate_device_names(&mut self.audio);
        self.audio.isolation = self.audio.isolation.upgraded();
        self.graphics = saved.graphics.clamped();
        self.autolock_minutes = saved.autolock_minutes;
        self.crown_facing = cryptiom_client_model::app::CrownFacing::from_key(&saved.crown_facing);
        self.send_censor();
    }
}
