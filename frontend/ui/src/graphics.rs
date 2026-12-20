//! Graphics settings as engine calls, ported from the Vertex launcher's `settings_apply`: which API and GPU the window draws with, the
//! frame limit and HDR output. The pure functions map the saved settings onto the engine's request types; [`apply`] runs them against a
//! live engine, from the app's frame (the only place that has the engine and the window).

use std::sync::Mutex;

use cryptiom_client_model::graphics::{AdapterChoice, AdapterProfile, GraphicsApi, GraphicsSettings, HdrColorSpace};
use cryptiom_client_model::window::{LinuxBlur, MacBlending, MacEffectState, MacMaterial, WindowSettings, WindowTransparency, WindowsBackdrop};
use sturdy::device::{Adapter, Backend, DevicePreference, DeviceRequest, SwitchOutcome};
use sturdy::render::{FrameRateLimit, LinuxBlurProtocol, PresentationSettings, SurfaceHandle, WindowEffectKind, WindowEffectParams};
use sturdy::Engine;

/// The settings the interface wants, for the app's frame to apply, and the words about the last attempt, for the interface to show.
static WANTED: Mutex<Option<GraphicsSettings>> = Mutex::new(None);
static NOTICE: Mutex<Option<String>> = Mutex::new(None);

pub(crate) fn publish(settings: &GraphicsSettings) {
    let settings = settings.for_engine();
    if let Ok(mut wanted) = WANTED.lock()
        && wanted.as_ref() != Some(&settings)
    {
        *wanted = Some(settings);
    }
}

/// Leaves a line for the interface to show (a blur that was refused, a card that could not be switched to).
pub(crate) fn push_notice(note: String) {
    if let Ok(mut slot) = NOTICE.lock() {
        *slot = Some(note);
    }
}

pub(crate) fn take_notice() -> Option<String> {
    NOTICE.lock().ok().and_then(|mut n| n.take())
}

/// The settings the interface wants now (none before it has started).
pub fn wanted() -> Option<GraphicsSettings> {
    WANTED.lock().ok().and_then(|w| w.clone())
}

/// A stable 64-bit id for an engine adapter, kept in the settings. FNV-1a: tiny and the same on every platform and release.
pub fn adapter_hash(stable_id: &str) -> u64 {
    stable_id.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3))
}

fn backend_for(api: GraphicsApi) -> Option<Backend> {
    match api {
        GraphicsApi::Auto => None,
        GraphicsApi::Vulkan => Some(Backend::Vulkan),
        GraphicsApi::Dx12 => Some(Backend::D3D12),
        GraphicsApi::WebGpu => Some(Backend::WebGpu),
    }
}

/// The API Auto tries first on this platform; none where the engine's own choice is right (macOS is WebGPU only).
fn native_backend() -> Option<Backend> {
    if cfg!(target_os = "windows") {
        Some(Backend::D3D12)
    } else if cfg!(target_os = "macos") {
        None
    } else {
        Some(Backend::Vulkan)
    }
}

fn preference_for(profile: AdapterProfile) -> DevicePreference {
    match profile {
        AdapterProfile::Default => DevicePreference::Default,
        AdapterProfile::HighPerformance => DevicePreference::HighPerformance,
        AdapterProfile::LowPower => DevicePreference::LowPower,
        AdapterProfile::DiscreteOnly => DevicePreference::DiscreteOnly,
        AdapterProfile::IntegratedOnly => DevicePreference::IntegratedOnly,
    }
}

/// The request for these settings. `explicit_stable_id` is the engine adapter whose hash is the saved one, if it is still there.
fn device_request(settings: &GraphicsSettings, explicit_stable_id: Option<String>) -> DeviceRequest {
    let mut request = DeviceRequest::new();
    if let Some(backend) = backend_for(settings.api) {
        request = request.backend(backend);
    }
    match settings.adapter_choice {
        AdapterChoice::Profile => request.preference(preference_for(settings.adapter_profile)),
        // A GPU that is gone falls back to the high performance profile.
        AdapterChoice::Explicit => {
            let request = request.preference(DevicePreference::HighPerformance);
            match explicit_stable_id {
                Some(id) => request.adapter(id),
                None => request,
            }
        }
    }
}

fn explicit_adapter(settings: &GraphicsSettings, adapters: &[Adapter]) -> Option<String> {
    let hash = settings.explicit_adapter?;
    adapters.iter().find(|a| adapter_hash(&a.stable_id) == hash).map(|a| a.stable_id.clone())
}

/// The request and the native API it pinned, if any. Auto means the platform's native API first, with WebGPU only where neither it nor the other
/// native API can run; the engine's own default could otherwise pick WebGPU when it is built in.
fn startup_request(settings: &GraphicsSettings, adapters: &[Adapter]) -> (DeviceRequest, Option<Backend>) {
    let request = device_request(settings, explicit_adapter(settings, adapters));
    let wanted = if settings.api == GraphicsApi::Auto { native_backend() } else { None };
    // Only where some GPU really offers it: pinning an API nothing offers would just be refused.
    let native = wanted.filter(|native| adapters.iter().any(|a| a.backends.iter().any(|offer| offer.backend == *native)));
    match native {
        Some(native) => (request.backend(native), Some(native)),
        None => (request, None),
    }
}

/// The request to start the engine on, from the saved settings and this computer's GPUs: made before the device exists, so the engine comes up once
/// on the right one. Enumerates without a window.
pub fn initial_device_request() -> DeviceRequest {
    let saved = crate::text_settings::load().graphics.clamped();
    startup_request(&saved, &sturdy::device::enumerate_adapters()).0
}

/// Whether the window is made able to be see-through when it is created: it is saved as see-through, or as round-cornered. The applier then sets the real
/// state live.
pub fn initial_alpha_window() -> bool {
    crate::text_settings::load().graphics.clamped().window.needs_alpha()
}

fn hdr_space(space: HdrColorSpace) -> sturdy::render::HdrColorSpace {
    match space {
        HdrColorSpace::Hdr10St2084 => sturdy::render::HdrColorSpace::Hdr10St2084,
        HdrColorSpace::ScrgbLinear => sturdy::render::HdrColorSpace::ScrgbLinear,
        HdrColorSpace::Hdr10Hlg => sturdy::render::HdrColorSpace::Hdr10Hlg,
        HdrColorSpace::DolbyVision => sturdy::render::HdrColorSpace::DolbyVision,
    }
}

fn presentation(settings: &GraphicsSettings, base: PresentationSettings) -> PresentationSettings {
    let limit = if settings.frame_limiter { FrameRateLimit::Fps(f64::from(settings.frame_limit_fps)) } else { FrameRateLimit::Unlimited };
    // The limit is the number chosen: the engine would otherwise round it down to a fraction of the display's refresh rate.
    PresentationSettings { hdr_enabled: settings.hdr, hdr_color_space: hdr_space(settings.hdr_color_space), frame_rate_limit: limit, snap_frame_rate_limit_to_refresh: false, ..base }
}

/// Whether two settings differ in what the device is chosen by.
fn device_differs(a: &GraphicsSettings, b: &GraphicsSettings) -> bool {
    (a.api, a.adapter_choice, a.adapter_profile, a.explicit_adapter) != (b.api, b.adapter_choice, b.adapter_profile, b.explicit_adapter)
}

/// Applies a change from `before` to `now`: switches the device if it was chosen differently, and sets presentation and HDR. A failure keeps
/// the old state running and leaves a line for the interface to show.
pub fn apply(engine: &mut Engine<'_>, window_id: u64, before: &GraphicsSettings, now: &GraphicsSettings) {
    let surface = SurfaceHandle::from_window_id(window_id);
    let mut notice: Option<String> = None;
    if device_differs(before, now) {
        let adapters = engine.available_adapters();
        let explicit = explicit_adapter(now, &adapters);
        let (request, native) = startup_request(now, &adapters);
        let mut switch = engine.switch_device(&request);
        if native.is_some() && matches!(switch.outcome, SwitchOutcome::Failed(_)) {
            switch = engine.switch_device(&device_request(now, explicit));
        }
        // Said every time, so a switch that did nothing (already on that API and card) and one that worked are both seen.
        let now_on = switch.backend.map_or_else(|| "no device".to_owned(), |b| format!("{b:?}"));
        tracing::info!(adapter = %switch.adapter_name, api = %now_on, outcome = ?switch.outcome, "graphics device switch");
        match switch.outcome {
            SwitchOutcome::Switched => notice = Some(format!("Drawing on {} using {now_on}.", switch.adapter_name)),
            SwitchOutcome::SwitchedWithFallback(reason) => notice = Some(format!("The graphics card was switched, but not as asked: {reason}")),
            SwitchOutcome::Failed(reason) => notice = Some(format!("Could not switch the graphics card: {reason}")),
        }
    }
    let settings = presentation(now, engine.presentation_settings(surface));
    if let Err(e) = engine.set_presentation_settings(surface, settings) {
        notice = Some(format!("Could not change the display settings: {e}"));
    }
    sturdy::ui::set_bindless_textures(now.bindless_textures);
    sturdy::ui::set_hdr_reference_white(now.hdr_ui_white_scale);
    sturdy::ui::set_hdr_paper_white_nits(now.hdr_paper_white_nits as f32);
    if let Some(n) = notice {
        push_notice(n);
    }
}

/// What [`follow`] keeps between frames.
#[derive(Default)]
pub struct GraphicsState {
    applied: Option<GraphicsSettings>,
    effects: WindowEffects,
    /// Whether the window was created able to be see-through (see [`initial_alpha_window`]), so the first apply does not set that again.
    created_alpha: bool,
    /// The HDR light levels still to be sent to the display (MaxCLL, MaxFALL, and the attempts so far).
    pending_light: Option<(f32, f32, u8)>,
}

impl GraphicsState {
    pub fn new(created_alpha: bool) -> Self {
        Self { applied: None, effects: WindowEffects::default(), created_alpha, pending_light: None }
    }
}

/// Applies what the interface wants whenever it changes, and keeps the window's blur right. Call it every frame with the same `state`. The first time it
/// only applies what start-up could not: the device was chosen when the engine started, so only presentation, HDR and the window's composition are set
/// then, and only if they are not the defaults.
pub fn follow(engine: &mut Engine<'_>, window_id: u64, state: &mut GraphicsState) {
    if let Some(now) = wanted() {
        match &mut state.applied {
            None => {
                // The window was created as the settings say, and the engine started on the card they name: only what differs from the engine's own
                // defaults is set, so a start-up with nothing changed touches nothing.
                let before = GraphicsSettings { api: now.api, adapter_choice: now.adapter_choice, adapter_profile: now.adapter_profile, explicit_adapter: now.explicit_adapter, window: now.window.clone(), ..GraphicsSettings::default() };
                state.applied = Some(now.clone());
                if now != before {
                    apply(engine, window_id, &before, &now);
                    state.pending_light = light_levels(&now);
                }
                if now.window != WindowSettings::default() {
                    let surface_set = state.created_alpha == now.window.needs_alpha();
                    state.effects.apply(engine, window_id, &now.window, surface_set);
                }
            }
            Some(previous) if *previous != now => {
                let before = std::mem::replace(previous, now.clone());
                apply(engine, window_id, &before, &now);
                state.pending_light = light_levels(&now);
                if before.window != now.window {
                    state.effects.apply(engine, window_id, &now.window, false);
                }
            }
            Some(_) => {}
        }
    }
    state.effects.poll_status(engine, window_id);
    poll_light_levels(engine, window_id, &mut state.pending_light);
}

/// The light levels to report to the display: only an HDR10 (PQ) signal carries them, and only while HDR is on.
fn light_levels(settings: &GraphicsSettings) -> Option<(f32, f32, u8)> {
    (settings.hdr && settings.hdr_color_space == HdrColorSpace::Hdr10St2084).then(|| (settings.hdr_max_cll_nits as f32, (settings.hdr_max_fall_nits as f32).min(settings.hdr_max_cll_nits as f32), 0))
}

/// Sends the pending HDR light levels once the swapchain can take them. The HDR swapchain is made a frame or so after HDR is switched on, and until
/// then the display refuses them, so it is tried again for a while (and the next frame asked for, since the app draws only when something changes).
/// Running out of attempts is not worth a notice: not every driver takes this.
fn poll_light_levels(engine: &mut Engine<'_>, window_id: u64, pending: &mut Option<(f32, f32, u8)>) {
    const ATTEMPTS: u8 = 20;
    let Some((cll, fall, tries)) = *pending else { return };
    match engine.update_hdr_content_light_level(SurfaceHandle::from_window_id(window_id), cll, fall) {
        Ok(()) => *pending = None,
        Err(e) if tries + 1 >= ATTEMPTS => {
            tracing::debug!("HDR light levels not applied: {e}");
            *pending = None;
        }
        Err(_) => {
            *pending = Some((cll, fall, tries + 1));
            engine.request_redraw_after(std::time::Duration::from_millis(50));
        }
    }
}

/// The window's own composition: see-through or not, and the blur the system draws behind it. Ported from the Vertex launcher.
#[derive(Default)]
pub struct WindowEffects {
    active_blur: Option<WindowEffectKind>,
    /// The Linux protocol the active blur was last asked with (it changes when the compositor refuses one).
    blur_protocol: Option<LinuxBlurProtocol>,
    /// The Windows tint and macOS material the active blur was asked with, kept for asking again.
    blur_tint_argb: u32,
    blur_mac: sturdy::render::MacVisualEffect,
    /// Linux blur protocols still worth trying if the compositor refuses the one in use, in order.
    fallbacks: Vec<LinuxBlurProtocol>,
    /// Why the protocols were refused, kept to say why the blur ended up plain transparency.
    refusals: Vec<String>,
    /// How many frames are left to read the system's verdict on the last blur request.
    polls_left: u32,
}

fn linux_protocol(blur: LinuxBlur) -> LinuxBlurProtocol {
    match blur {
        LinuxBlur::Auto => LinuxBlurProtocol::Automatic,
        LinuxBlur::ExtBackgroundEffect => LinuxBlurProtocol::ExtBackgroundEffect,
        LinuxBlur::KdeBlur => LinuxBlurProtocol::KdeBlur,
        // Never sent: Better Blur DX is not a protocol (the window asks for nothing), this only keeps the match whole.
        LinuxBlur::BetterBlurDx => LinuxBlurProtocol::Automatic,
    }
}

fn windows_effect(backdrop: WindowsBackdrop) -> WindowEffectKind {
    match backdrop {
        WindowsBackdrop::Auto => WindowEffectKind::BackdropAuto,
        WindowsBackdrop::None => WindowEffectKind::BackdropNone,
        WindowsBackdrop::Mica => WindowEffectKind::Mica,
        WindowsBackdrop::Acrylic => WindowEffectKind::Acrylic,
        WindowsBackdrop::MicaAlt => WindowEffectKind::MicaAlt,
        WindowsBackdrop::LegacyBlur => WindowEffectKind::AccentBlur,
        WindowsBackdrop::LegacyAcrylic => WindowEffectKind::AccentAcrylic,
    }
}

/// The tint of the Windows accent (legacy) blur and acrylic, as the ARGB the engine takes: the strength is the alpha. Zero is no tint at all.
fn windows_tint_argb(window: &WindowSettings) -> u32 {
    let alpha = (u32::from(window.windows_tint_opacity_percent) * 255 + 50) / 100;
    (alpha << 24) | (window.windows_tint_rgb & 0x00ff_ffff)
}

/// The macOS visual effect. "Light" and "dark" are the engine's own presets.
fn mac_effect(window: &WindowSettings) -> sturdy::render::MacVisualEffect {
    use sturdy::render::{MacAppearance, MacBlendingMode, MacEffectState as State, MacMaterial as Material, MacVisualEffect};
    let (material, appearance) = match window.mac_material {
        MacMaterial::AppearanceBased | MacMaterial::WindowBackground => (Material::WindowBackground, MacAppearance::Inherit),
        MacMaterial::Light => {
            let preset = MacVisualEffect::light();
            (preset.material, preset.appearance)
        }
        MacMaterial::Dark => {
            let preset = MacVisualEffect::dark();
            (preset.material, preset.appearance)
        }
        MacMaterial::Titlebar => (Material::Titlebar, MacAppearance::Inherit),
        MacMaterial::Selection => (Material::Selection, MacAppearance::Inherit),
        MacMaterial::Menu => (Material::Menu, MacAppearance::Inherit),
        MacMaterial::Popover => (Material::Popover, MacAppearance::Inherit),
        MacMaterial::Sidebar => (Material::Sidebar, MacAppearance::Inherit),
        MacMaterial::HeaderView => (Material::HeaderView, MacAppearance::Inherit),
        MacMaterial::Sheet => (Material::Sheet, MacAppearance::Inherit),
        MacMaterial::HudWindow => (Material::HudWindow, MacAppearance::Inherit),
        MacMaterial::FullScreenUi => (Material::FullScreenUi, MacAppearance::Inherit),
        MacMaterial::Tooltip => (Material::ToolTip, MacAppearance::Inherit),
        MacMaterial::ContentBackground => (Material::ContentBackground, MacAppearance::Inherit),
        MacMaterial::UnderWindowBackground => (Material::UnderWindowBackground, MacAppearance::Inherit),
        MacMaterial::UnderPageBackground => (Material::UnderPageBackground, MacAppearance::Inherit),
    };
    MacVisualEffect {
        material,
        blending: match window.mac_blending {
            MacBlending::BehindWindow => MacBlendingMode::BehindWindow,
            MacBlending::WithinWindow => MacBlendingMode::WithinWindow,
        },
        state: match window.mac_state {
            MacEffectState::FollowsWindowActiveState => State::FollowsWindowActiveState,
            MacEffectState::Active => State::Active,
            MacEffectState::Inactive => State::Inactive,
        },
        emphasized: window.mac_emphasized,
        appearance,
    }
}

/// The window effect that is the blur on this platform.
fn blur_kind(window: &WindowSettings) -> WindowEffectKind {
    if cfg!(target_os = "windows") {
        windows_effect(window.windows_backdrop)
    } else if cfg!(target_os = "macos") {
        WindowEffectKind::VisualEffect
    } else {
        WindowEffectKind::Blur
    }
}

impl WindowEffects {
    fn params(&self, protocol: LinuxBlurProtocol) -> WindowEffectParams {
        let mut params = WindowEffectParams { protocol, ..Default::default() };
        params.options.tint_argb = self.blur_tint_argb;
        params.options.mac = self.blur_mac;
        params
    }

    /// Makes the window see-through (or not), and asks the system for blur when it is blurred.
    /// `surface_set` is true when the window was created with the see-through state it should have, so the surface is left as it is.
    pub fn apply(&mut self, engine: &mut Engine<'_>, window_id: u64, window: &WindowSettings, surface_set: bool) {
        let surface = SurfaceHandle::from_window_id(window_id);
        let see_through = window.needs_alpha();
        // Windows 11 rounds window frames itself; a see-through window keeps the system's own corners, so the rounding is left as the system has it.
        if cfg!(windows) {
            use sturdy::render::{WindowCornerPreference, WindowEffectOptions};
            let mut params = WindowEffectParams::default();
            params.options = WindowEffectOptions { corner_preference: WindowCornerPreference::Default, ..WindowEffectOptions::default() };
            engine.set_window_effect_with(surface, WindowEffectKind::CornerPreference, true, &params);
        }
        if !surface_set {
            engine.set_transparent(surface, see_through);
            // From the window's live settings, so only the composition changes.
            let presentation = PresentationSettings { transparent_composition: see_through, ..engine.presentation_settings(surface) };
            if let Err(e) = engine.set_presentation_settings(surface, presentation) {
                push_notice(format!("Could not change the window's transparency: {e}"));
                return;
            }
        }
        if let Some(kind) = self.active_blur.take() {
            engine.set_window_effect(surface, kind, false);
        }
        if window.transparency != WindowTransparency::Blurred {
            return;
        }
        // Better Blur DX is a KWin effect of its own: it blurs the windows whose class is on its list, so the window asks the compositor for nothing (a
        // protocol request would leave it to KWin's own blur, which the effect replaces). The window stays see-through and the effect blurs behind it.
        if cfg!(target_os = "linux") && window.linux_blur == LinuxBlur::BetterBlurDx {
            return;
        }
        let kind = blur_kind(window);
        let protocol = linux_protocol(window.linux_blur);
        // If the compositor refuses the chosen protocol, the others are tried rather than failing the whole setting.
        self.fallbacks = [LinuxBlurProtocol::ExtBackgroundEffect, LinuxBlurProtocol::KdeBlur, LinuxBlurProtocol::Automatic].into_iter().filter(|c| *c != protocol).collect();
        self.refusals.clear();
        self.blur_tint_argb = windows_tint_argb(window);
        self.blur_mac = mac_effect(window);
        let params = self.params(protocol);
        engine.set_window_effect_with(surface, kind, true, &params);
        self.active_blur = Some(kind);
        self.blur_protocol = Some(protocol);
        // The system gives its verdict a frame later; `poll_status` reads it.
        self.polls_left = 240;
    }

    /// Reads the system's verdict on the blur that was asked for. A refused blur never fails the setting: other Linux protocols are tried first, and if none
    /// work the window stays see-through and a notice says why.
    fn poll_status(&mut self, engine: &mut Engine<'_>, window_id: u64) {
        use sturdy::render::WindowEffectOutcome;
        let Some(kind) = self.active_blur else { return };
        if self.polls_left == 0 {
            return;
        }
        self.polls_left -= 1;
        let surface = SurfaceHandle::from_window_id(window_id);
        let Some(status) = engine.window_effect_status(surface, kind) else { return };
        // A stale verdict for the disable that came before this request.
        if !status.requested_enabled {
            return;
        }
        match status.outcome {
            WindowEffectOutcome::Applied => self.polls_left = 0,
            WindowEffectOutcome::Degraded => {
                self.polls_left = 0;
                push_notice(format!("The blur works, but not fully: {}", status.details));
            }
            _ => {
                self.refusals.push(status.details);
                if cfg!(target_os = "linux") && !self.fallbacks.is_empty() {
                    let protocol = self.fallbacks.remove(0);
                    self.blur_protocol = Some(protocol);
                    let params = self.params(protocol);
                    engine.set_window_effect_with(surface, kind, true, &params);
                    return;
                }
                self.polls_left = 0;
                let reasons: Vec<&str> = self.refusals.iter().map(String::as_str).filter(|r| !r.is_empty()).collect();
                let reasons = if reasons.is_empty() { "the system did not accept the blur request".to_owned() } else { reasons.join("; ") };
                push_notice(format!("Blur is unavailable ({reasons}); the window is plain transparent."));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_hash_is_stable_and_tells_adapters_apart() {
        assert_eq!(adapter_hash("abc"), adapter_hash("abc"));
        assert_ne!(adapter_hash("abc"), adapter_hash("abd"));
    }

    #[test]
    fn the_frame_limit_is_the_number_chosen() {
        let on = GraphicsSettings { frame_limiter: true, frame_limit_fps: 60, ..GraphicsSettings::default() };
        let shown = presentation(&on, PresentationSettings::default());
        assert_eq!(shown.frame_rate_limit, FrameRateLimit::Fps(60.0));
        assert!(!shown.snap_frame_rate_limit_to_refresh);
        // It is off only when it is turned off: unlimited, the interface is drawn thousands of times a second and the compositor's queue backs up into stalls of 100 ms or more.
        assert_eq!(presentation(&GraphicsSettings::default(), PresentationSettings::default()).frame_rate_limit, FrameRateLimit::Fps(60.0));
        let off = GraphicsSettings { frame_limiter: false, ..GraphicsSettings::default() };
        assert_eq!(presentation(&off, PresentationSettings::default()).frame_rate_limit, FrameRateLimit::Unlimited);
    }

    #[test]
    fn only_the_choice_of_device_switches_it() {
        let a = GraphicsSettings::default();
        assert!(!device_differs(&a, &GraphicsSettings { hdr: true, frame_limiter: true, ..a.clone() }));
        assert!(device_differs(&a, &GraphicsSettings { api: GraphicsApi::Vulkan, ..a.clone() }));
        assert!(device_differs(&a, &GraphicsSettings { adapter_profile: AdapterProfile::LowPower, ..a.clone() }));
    }
}
