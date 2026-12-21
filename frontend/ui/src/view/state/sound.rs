//! Sound: the settings, the devices, the cards and tests that are open and the jobs that find things out.

use super::super::*;

/// Sound: the settings, the devices, the cards and tests that are open and the jobs that find things out.
pub(in crate::view) struct SoundState {
    /// Where sound goes and how loud each person in a call is (saved; a call follows it).
    pub(in crate::view) settings: client_model::audio::Audio,
    /// The sound devices this computer has, and when they were last looked for.
    pub(in crate::view) devices: frontend_audio::Devices,
    pub(in crate::view) scanned: Option<std::time::Instant>,
    /// The volume card of a person in a call (opened from their right-click menu).
    pub(in crate::view) voice_card: Option<soundpanel::VoiceCard>,
    /// The card that sets a voice channel's bitrate.
    pub(in crate::view) channel_card: Option<soundpanel::ChannelCard>,
    /// How far each person in a call has faded to the not-speaking look (0 is speaking, 1 is quiet), by their row's id.
    pub(in crate::view) talk_fade: HashMap<String, f32>,
    /// The microphone being listened to on the sound page, and whether that page was drawn this frame (it stops when it was not).
    pub(in crate::view) mic_test: Option<soundpanel::MicTest>,
    pub(in crate::view) mic_test_seen: bool,
    /// What the gate's hold-time box said when it was last looked at, so typing can be told from the box being filled in.
    pub(in crate::view) gate_hold_seen: Option<String>,
    /// Until when the noise gate in the voice test counts as open: the hold time after the last moment a channel was above the line.
    pub(in crate::view) gate_open_until: Option<std::time::Instant>,
    /// The licences of the voice isolation filters are open on the sound page.
    pub(in crate::view) show_isolation_notice: bool,
    /// Looking for sound devices, and the test chime being started: both run off the window thread and are looked at once a frame (`jobs_tick`).
    pub(in crate::view) scan: Option<exec::Job<frontend_audio::Devices>>,
    pub(in crate::view) chime_job: Option<exec::Job<Result<(), String>>>,
}

impl SoundState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            settings: Default::default(),
            devices: Default::default(),
            scanned: None,
            voice_card: None,
            channel_card: None,
            talk_fade: HashMap::new(),
            mic_test: None,
            mic_test_seen: false,
            gate_hold_seen: None,
            gate_open_until: None,
            show_isolation_notice: false,
            scan: None,
            chime_job: None,
        }
    }

    pub(in crate::view) fn carry_over(&mut self, old: &Self) {
        self.settings = old.settings.clone();
    }

    /// The sound settings as kept, brought up to date: devices chosen before the engine took over the sound are the system's default now, and the isolation setting is upgraded.
    pub(in crate::view) fn apply_saved(&mut self, saved: &text_settings::Saved) {
        self.settings = saved.audio.clone();
        migrate_device_names(&mut self.settings);
        self.settings.isolation = self.settings.isolation.upgraded();
    }

    pub(in crate::view) fn save_into(&self, saved: &mut text_settings::Saved) {
        saved.audio = self.settings.clone();
    }
}
