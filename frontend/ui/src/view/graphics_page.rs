//! Settings, Graphics and Advanced: the graphics API and card the window draws with, the frame limit, HDR, how text and icons are drawn, and the debug
//! overlays. Ported from the Vertex launcher's Graphics & Performance and Debug sections.

use client_model::graphics::{AdapterChoice, AdapterProfile, FRAME_LIMIT_FPS, GraphicsApi, GraphicsSettings, HDR_LIGHT_LEVEL_NITS, HDR_PAPER_WHITE_NITS, HDR_UI_WHITE_SCALE, HdrColorSpace, SvgAa, TextRaster};

use client_model::window::{LinuxBlur, MacBlending, MacEffectState, MacMaterial, TINT_OPACITY_PERCENT, UI_OPACITY_PERCENT, WindowTransparency, WindowsBackdrop};

use super::typography::OptionKind::{Checkbox, Radio};
use crate::better_blur::BetterBlurDx;
use super::*;

impl ClientView {
    /// Settings, Graphics.
    pub(super) fn graphics_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Graphics", &text(t, 26, false));
        self.scan_gpus(ui);
        self.group(ui, t, ("graphics.device", "Graphics card and API"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.gpu_settings(ui, t));
        self.group(ui, t, ("graphics.performance", "Performance"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.performance_settings(ui, t));
        self.group(ui, t, ("graphics.quality", "Text and icons"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.rendering_settings(ui, t));
        self.group(ui, t, ("graphics.blur", "Hidden pictures"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| {
            ui.text("How a picture that is hidden is blurred. The better it looks, the more work it is for your graphics card.", &text(t, 13, true));
            for q in client_model::censor::BlurQuality::ALL {
                if this.option_row(ui, t, &format!("graphics.blur.{}", q.key()), (&format!("{} blur", q.label()), Some(q.hint())), this.censor.blur == q, Radio) && this.censor.blur != q {
                    this.censor.blur = q;
                    this.save_settings();
                }
            }
        });
        self.group(ui, t, ("graphics.hdr", "HDR"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.hdr_settings(ui, t));
    }

    /// Settings, Advanced.
    pub(super) fn advanced_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Advanced", &text(t, 26, false));
        self.group(ui, t, ("advanced.debug", "Debug overlays"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| {
            ui.text("Live readouts drawn over the window, and the engine's layout inspector. For finding out why something is slow or in the wrong place.", &text(t, 13, true));
            let mut n = this.gfx.settings.clone();
            let on = n.debug_fps_counter;
            if this.option_row(ui, t, "advanced.fps", ("FPS counter", Some("Frames per second, the last frame's time and the slowest recent one")), on, Checkbox) {
                n.debug_fps_counter = !on;
            }
            let on = n.debug_framegraph;
            if this.option_row(ui, t, "advanced.framegraph", ("Frame graph", Some("How long the engine spent on each pass of a frame, on the graphics card and the processor")), on, Checkbox) {
                n.debug_framegraph = !on;
            }
            let on = n.layout_inspector_shortcut;
            if this.option_row(ui, t, "advanced.inspector", ("Layout inspector shortcut", Some("Ctrl+Shift+D opens and closes a panel on the right that lists every element with its id and size, highlighting the one under the pointer")), on, Checkbox) {
                n.layout_inspector_shortcut = !on;
            }
            this.commit_graphics(n);
        });
    }

    /// Writes changed graphics settings back and saves them. A change of the card or API is read back for a few seconds, as the engine switches a frame or two later.
    fn commit_graphics(&mut self, now: GraphicsSettings) {
        if now == self.gfx.settings {
            return;
        }
        let device = |g: &GraphicsSettings| (g.api, g.adapter_choice, g.adapter_profile, g.explicit_adapter);
        if device(&now) != device(&self.gfx.settings) {
            self.gfx.gpu_refresh_until = Some(std::time::Instant::now() + std::time::Duration::from_secs(3));
        }
        self.gfx.settings = now.clamped();
        self.save_settings();
    }

    /// Reads the graphics cards the engine found, once (and again for a few seconds after the choice changes, to see which one it ends up on).
    fn scan_gpus(&mut self, ui: &mut Ui<'_>) {
        let refreshing = self.gfx.gpu_refresh_until.is_some_and(|until| std::time::Instant::now() < until);
        if !refreshing {
            self.gfx.gpu_refresh_until = None;
        }
        if self.gfx.adapters.is_some() && !refreshing {
            return;
        }
        let adapters = ui.engine().available_adapters();
        self.gfx.active_gpu = adapters.iter().find_map(|adapter| {
            adapter.backends.iter().find(|offer| offer.active).map(|offer| {
                let api = match offer.backend {
                    sturdy::device::Backend::WebGpu if !offer.api_version.trim().is_empty() => offer.api_version.trim().to_owned(),
                    sturdy::device::Backend::WebGpu => "WebGPU".to_owned(),
                    other => format!("{other:?}"),
                };
                format!("{} using {api}", adapter.name)
            })
        });
        // The APIs that some card offers and that are not known to be unable to draw to a window.
        let mut apis = Vec::new();
        for offer in adapters.iter().flat_map(|a| &a.backends).filter(|o| o.presentable != sturdy::device::Presentability::No) {
            let api = match offer.backend {
                sturdy::device::Backend::Vulkan => GraphicsApi::Vulkan,
                sturdy::device::Backend::D3D12 => GraphicsApi::Dx12,
                sturdy::device::Backend::WebGpu => GraphicsApi::WebGpu,
                sturdy::device::Backend::Metal => continue,
            };
            if !apis.contains(&api) {
                apis.push(api);
            }
        }
        self.gfx.gpu_apis = Some(apis);
        self.gfx.adapters = Some(adapters.into_iter().map(|a| (a.name, crate::graphics::adapter_hash(&a.stable_id))).collect());
        if refreshing {
            ui.engine().request_redraw();
        }
    }

    fn gpu_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        if let Some(gpu) = &self.gfx.active_gpu {
            ui.text(&format!("Drawing on {gpu}"), &text(t, 12, true));
        }
        let g = self.gfx.settings.clone();
        let mut n = g.clone();
        // Auto, and the APIs this platform offers that some card here can really use (and the one chosen, whatever it is, so it can be seen).
        let mut apis: Vec<GraphicsApi> = GraphicsApi::offered().iter().copied().filter(|a| *a == GraphicsApi::Auto || self.gfx.gpu_apis.as_ref().is_none_or(|found| found.contains(a))).collect();
        if !apis.contains(&g.api) {
            apis.push(g.api);
        }
        self.describe("Which graphics API and card the window draws with. A change is applied at once; if it cannot be, the old one keeps running and you are told.");
        n.api = self.choice(ui, t, "gfx.api", "Graphics API", &apis, g.api, GraphicsApi::label);
        self.describe("A performance profile picks a card by kind (the strongest, or the one that saves heat and battery); a specific card is picked by name from the ones found.");
        n.adapter_choice = self.choice(ui, t, "gfx.adapterkind", "Choose the card by", AdapterChoice::ALL, g.adapter_choice, AdapterChoice::label);
        match n.adapter_choice {
            AdapterChoice::Profile => {
                self.describe("High performance and discrete pick the strongest card; low power and integrated pick the one that saves heat and battery.");
                n.adapter_profile = self.choice(ui, t, "gfx.profile", "Card profile", AdapterProfile::ALL, g.adapter_profile, AdapterProfile::label);
            }
            AdapterChoice::Explicit => {
                let adapters = self.gfx.adapters.clone().unwrap_or_default();
                let mut labels: Vec<String> = adapters.iter().map(|(name, _)| name.clone()).collect();
                let found = g.explicit_adapter.and_then(|hash| adapters.iter().position(|(_, h)| *h == hash));
                // A card that was chosen and is gone is shown as such; the window falls back to the high performance profile.
                let missing = g.explicit_adapter.is_some() && found.is_none();
                if missing {
                    labels.insert(0, "Missing card (falls back to high performance)".to_owned());
                }
                if labels.is_empty() {
                    labels.push("No graphics cards found".to_owned());
                }
                let selected = found.map_or(0, |i| i + usize::from(missing));
                if let Some(i) = self.choice_by(ui, t, "gfx.adapter", "Graphics card", &labels, selected)
                    && !(missing && i == 0)
                    && let Some((_, hash)) = adapters.get(i.saturating_sub(usize::from(missing)))
                {
                    n.explicit_adapter = Some(*hash);
                }
            }
        }
        self.commit_graphics(n);
    }

    fn performance_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let mut n = self.gfx.settings.clone();
        let on = n.frame_limiter;
        if self.option_row(ui, t, "gfx.limiter", ("Limit the frame rate", Some("Redraws the window no more often than this, to save power and heat")), on, Checkbox) {
            n.frame_limiter = !on;
        }
        if n.frame_limiter {
            let fps = self.slider_setting(ui, t, "gfx.fps", "Frames per second", None, (f64::from(FRAME_LIMIT_FPS.0), f64::from(FRAME_LIMIT_FPS.1)), 1.0, f64::from(n.frame_limit_fps), &|v| format!("{v:.0} fps"));
            n.frame_limit_fps = fps.round() as u32;
        }
        let on = n.bindless_textures;
        if self.option_row(ui, t, "gfx.bindless", ("Bindless interface textures", Some("Draws the interface through one shared texture table, which needs fewer draw calls. Used only where the driver allows it; turn it off if images are missing or wrong")), on, Checkbox) {
            n.bindless_textures = !on;
        }
        self.commit_graphics(n);
    }

    fn rendering_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let g = self.gfx.settings.clone();
        let mut n = g.clone();
        self.describe("How letters are drawn. Auto uses sharp small letters and smooth large ones. SDF and MSDF scale best.");
        n.text_raster = self.choice(ui, t, "gfx.textraster", "Text rendering", TextRaster::ALL, g.text_raster, TextRaster::label);
        self.describe("Icons are drawn larger and shrunk, which smooths their edges. Higher costs a little more memory.");
        n.svg_aa = self.choice(ui, t, "gfx.svgaa", "Icon smoothing", SvgAa::ALL, g.svg_aa, SvgAa::label);
        self.commit_graphics(n);
    }

    /// What the display says about HDR, asked again every couple of seconds while this is looked at.
    fn hdr_capabilities(&mut self, ui: &mut Ui<'_>) -> Option<sturdy::render::HdrCapabilities> {
        let stale = self.gfx.hdr_info.as_ref().is_none_or(|(asked, _)| asked.elapsed() > std::time::Duration::from_secs(2));
        if stale {
            let mut engine = ui.engine();
            let id = engine.diagnostics().primary_window().map(|w| w.window_id);
            let caps = id.and_then(|id| engine.hdr_capabilities(sturdy::render::SurfaceHandle::from_window_id(id)).ok());
            self.gfx.hdr_info = Some((std::time::Instant::now(), caps));
        }
        self.gfx.hdr_info.as_ref().and_then(|(_, caps)| caps.clone())
    }

    fn hdr_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let g = self.gfx.settings.clone();
        let mut n = g.clone();
        // What this display can do, so it is clear why HDR does or does not turn on.
        let caps = self.hdr_capabilities(ui);
        match &caps {
            None => {
                ui.text("The display could not be asked about HDR.", &text(t, 12, true));
            }
            Some(c) if !c.hdr_supported => {
                ui.text("This display does not offer HDR to the app. Turn HDR on for it in your system's display settings first.", &text(t, 12, true));
            }
            Some(c) => {
                let mut words = vec!["This display offers HDR".to_owned()];
                if let Some(m) = &c.display_metadata {
                    words.push(format!("up to {:.0} nits", m.max_luminance_nits));
                }
                if c.sdr_white_nits > 0.0 {
                    words.push(format!("its white is {:.0} nits", c.sdr_white_nits));
                }
                ui.text(&format!("{}.", words.join(", ")), &text(t, 12, true));
                if !c.hdr_enabled_by_os && c.supported_modes.iter().any(|m| m.requires_os_hdr_mode) {
                    ui.text("The system's own HDR switch for this display is off; some HDR modes only work once it is on.", &text(t, 12, true));
                }
                if let Some(m) = &c.display_metadata
                    && button(ui, t, "gfx.hdr.usedisplay", "Use this display's brightness", false)
                {
                    n.hdr_max_cll_nits = m.max_luminance_nits.round().max(1.0) as u32;
                    n.hdr_max_fall_nits = m.max_full_frame_luminance_nits.round().max(1.0) as u32;
                    if c.sdr_white_nits > 0.0 {
                        n.hdr_paper_white_nits = c.sdr_white_nits.round() as u32;
                    }
                }
            }
        }
        if self.option_row(ui, t, "gfx.hdr", ("HDR when available", Some("Draws the window in HDR on displays that support it")), g.hdr, Checkbox) {
            n.hdr = !g.hdr;
        }
        if n.hdr {
            self.describe("HDR10 (PQ) suits most monitors; scRGB is Windows' own HDR format; HLG and Dolby Vision need display and system support.");
            n.hdr_color_space = self.choice(ui, t, "gfx.hdrspace", "HDR color space", HdrColorSpace::ALL, g.hdr_color_space, HdrColorSpace::label);
            let white = self.slider_setting(ui, t, "gfx.hdrwhite", "Interface brightness", Some("Multiplies the interface's brightness, on top of the paper white below. Lower it if the interface looks blown out."), (f64::from(HDR_UI_WHITE_SCALE.0), f64::from(HDR_UI_WHITE_SCALE.1)), 0.05, f64::from(n.hdr_ui_white_scale), &|v| format!("{v:.2}x"));
            n.hdr_ui_white_scale = white as f32;
            let paper = self.slider_setting(ui, t, "gfx.hdrpaper", "Paper white", Some("The brightness of the interface's white, in nits. 0 uses the display's own SDR white level; try 80 to 200 if the interface looks too bright."), (f64::from(HDR_PAPER_WHITE_NITS.0), f64::from(HDR_PAPER_WHITE_NITS.1)), 5.0, f64::from(n.hdr_paper_white_nits), &|v| if v < 1.0 { "Auto".to_owned() } else { format!("{v:.0} nits") });
            n.hdr_paper_white_nits = paper.round() as u32;
            // Only an HDR10 (PQ) signal carries light levels.
            if n.hdr_color_space == HdrColorSpace::Hdr10St2084 {
                let range = (f64::from(HDR_LIGHT_LEVEL_NITS.0), f64::from(HDR_LIGHT_LEVEL_NITS.1));
                let cll = self.slider_setting(ui, t, "gfx.hdrcll", "Brightest pixel", Some("MaxCLL: the brightest pixel the window reports to the display, in nits. Displays use it to decide how to tone-map."), range, 50.0, f64::from(n.hdr_max_cll_nits), &|v| format!("{v:.0} nits"));
                n.hdr_max_cll_nits = cll.round() as u32;
                let fall = self.slider_setting(ui, t, "gfx.hdrfall", "Brightest average frame", Some("MaxFALL: the brightest average frame the window reports, in nits (never above the brightest pixel)."), range, 50.0, f64::from(n.hdr_max_fall_nits), &|v| format!("{v:.0} nits"));
                n.hdr_max_fall_nits = fall.round() as u32;
            }
        }
        self.commit_graphics(n);
    }

    /// Settings, Appearance, Window: how see-through the window is.
    pub(super) fn window_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let w = self.gfx.settings.window.clone();
        let mut n = self.gfx.settings.clone();
        self.describe("Opaque is a solid window. Transparent lets what is behind the window show through its panels. Blurred blurs what shows through too, where the system can. A change is applied at once.");
        n.window.transparency = self.choice(ui, t, "win.transparency", "Window transparency", WindowTransparency::ALL, w.transparency, WindowTransparency::label);
        if n.window.transparency.is_translucent() {
            let opacity = self.slider_setting(ui, t, "win.opacity", "Interface opacity", Some("How solid the panels are while the window is transparent or blurred: 100% is solid, 0% shows only what is behind."), (f64::from(UI_OPACITY_PERCENT.0), f64::from(UI_OPACITY_PERCENT.1)), 1.0, f64::from(w.ui_opacity_percent), &|v| format!("{v:.0}%"));
            n.window.ui_opacity_percent = opacity.round() as u8;
        }
        self.commit_graphics(n);
    }

    /// The name of the platform's blur group on the Appearance page.
    pub(super) fn blur_group_title() -> &'static str {
        if cfg!(target_os = "windows") {
            "Windows backdrop"
        } else if cfg!(target_os = "macos") {
            "macOS visual effect"
        } else {
            "Linux blur"
        }
    }

    /// Settings, Appearance, the platform's blur: used only while the window is blurred.
    pub(super) fn blur_settings(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let w = self.gfx.settings.window.clone();
        let mut n = self.gfx.settings.clone();
        if cfg!(target_os = "linux") {
            // Better Blur DX is offered, first, only where the effect exists.
            let mut choices: Vec<LinuxBlur> = LinuxBlur::ALL.iter().copied().filter(|c| *c != LinuxBlur::BetterBlurDx).collect();
            if self.gfx.better_blur.available() {
                choices.insert(0, LinuxBlur::BetterBlurDx);
            }
            self.describe("The compositor protocol used when the window is Blurred. Auto prefers ext_background_effect_v1 and falls back to KDE blur. Better Blur DX, offered only where that KWin effect is installed, is not a protocol: the window asks for no blur and the effect blurs it by its window class.");
            n.window.linux_blur = self.choice(ui, t, "win.linuxblur", "Blur protocol", &choices, w.linux_blur, LinuxBlur::label);
            let own_path = n.window.linux_blur == LinuxBlur::BetterBlurDx;
            match self.gfx.better_blur.status() {
                BetterBlurDx::Active if own_path => {
                    ui.text("Better Blur DX blurs this window itself, by window class. Its strength, noise, saturation, brightness, contrast, corner radius and refraction are settings of the effect, not of any one window.", &text(t, 12, true));
                    if self.gfx.better_blur.blurs_window() {
                        ui.text(&format!("This window's class ({}) is on the effect's list, so it is blurred.", crate::better_blur::WINDOW_CLASS), &text(t, 12, true));
                    } else {
                        ui.text(&format!("This window's class ({}) is not on the effect's list, so the window stays plain transparent. It is added when this is chosen; if that did not work, add it here.", crate::better_blur::WINDOW_CLASS), &text(t, 12, true));
                        if button(ui, t, "win.bbdx.cover", "Add this window to Better Blur DX's window classes", true) {
                            self.gfx.better_blur.cover_window();
                        }
                    }
                    if button(ui, t, "win.bbdx.open", "Open Desktop Effects (Better Blur DX settings)", false) {
                        crate::better_blur::open_settings();
                    }
                }
                BetterBlurDx::Active => ui.text("Better Blur DX is on, so KWin blurs this window through the protocol above. Choose Better Blur DX as the protocol to let the effect blur it by window class instead.", &text(t, 12, true)),
                BetterBlurDx::Installed => ui.text("Better Blur DX is installed but not switched on. Turn it on in System Settings > Window Management > Desktop Effects (and turn KWin's own Blur off).", &text(t, 12, true)),
                BetterBlurDx::NotFound => ui.text("Linux blur protocols give a client only a region to blur; the app asks for the whole window. How strong the blur is, its radius, saturation and noise are the compositor's.", &text(t, 12, true)),
            }
        } else if cfg!(target_os = "windows") {
            self.describe("Used only while the window is Blurred. Mica, Mica Alt and the system Acrylic are drawn by Windows with no strength or tint control; the two Legacy backdrops take a tint.");
            n.window.windows_backdrop = self.choice(ui, t, "win.backdrop", "Window backdrop", WindowsBackdrop::ALL, w.windows_backdrop, WindowsBackdrop::label);
            if n.window.windows_backdrop.tintable() {
                let strength = self.slider_setting(ui, t, "win.tint", "Blur tint strength", Some("How strongly the blur is tinted with the color below; 0 is no tint. Only Legacy Blur and Legacy Acrylic can be tinted."), (f64::from(TINT_OPACITY_PERCENT.0), f64::from(TINT_OPACITY_PERCENT.1)), 1.0, f64::from(w.windows_tint_opacity_percent), &|v| format!("{v:.0}%"));
                n.window.windows_tint_opacity_percent = strength.round() as u8;
                if !self.inputs.fields.contains_key("win.tint.color") {
                    self.inputs.fields.entry("win.tint.color".to_owned()).or_default().set_text(&format!("#{:06x}", w.windows_tint_rgb));
                }
                ui.text("The tint color as #rrggbb. Ignored until it is a whole color.", &text(t, 12, true));
                self.field(ui, t, "win.tint.color", "#000000", false);
                if let Some(color) = client_model::theme::Color::from_hex(self.value("win.tint.color").trim()) {
                    n.window.windows_tint_rgb = u32::from(color.r) << 16 | u32::from(color.g) << 8 | u32::from(color.b);
                }
            }
        } else if cfg!(target_os = "macos") {
            self.describe("Used only while the window is Blurred.");
            n.window.mac_material = self.choice(ui, t, "win.macmaterial", "Visual effect material", MacMaterial::ALL, w.mac_material, MacMaterial::label);
            n.window.mac_blending = self.choice(ui, t, "win.macblending", "Visual effect blending", MacBlending::ALL, w.mac_blending, MacBlending::label);
            n.window.mac_state = self.choice(ui, t, "win.macstate", "Visual effect state", MacEffectState::ALL, w.mac_state, MacEffectState::label);
            let on = w.mac_emphasized;
            if self.option_row(ui, t, "win.macemphasized", ("Visual effect emphasized", None), on, Checkbox) {
                n.window.mac_emphasized = !on;
            }
        }
        self.commit_graphics(n);
    }
}
