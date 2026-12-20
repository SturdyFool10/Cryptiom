//! The settings search: what can be found, and the page of results. Every setting is listed here with the page and group it lives in and a few words
//! someone might look it up by; the matching is [`cryptiom_client_model::settings_search::fuzzy_matches`]. A result opens its page with its group unfolded.
//! The settings of the text page (the Markdown constructs, the sizes, the toggles, the fonts) are listed from the same tables the page draws from.

use cryptiom_client_model::SettingsPage;
use cryptiom_client_model::settings_search::fuzzy_matches;

use super::*;
use crate::text_settings::{FEATURES, FontSlot, steppers, toggles};

/// One setting that can be found.
struct Entry {
    page: SettingsPage,
    /// The id of the group on the page that holds it (opened when the result is chosen); empty if the page has none.
    group: &'static str,
    /// The group's name, for the line under the result.
    section: &'static str,
    label: &'static str,
    /// Other names it is known by.
    words: &'static str,
}

const fn entry(page: SettingsPage, group: &'static str, section: &'static str, label: &'static str, words: &'static str) -> Entry {
    Entry { page, group, section, label, words }
}

use SettingsPage::{Advanced, Appearance, Console, DateTime, Devices, Graphics, MyAccount, Privacy, Profile, Security, Text, Video, Voice};

const INDEX: &[Entry] = &[
    entry(MyAccount, "account.status", "Status", "Status", "online away busy do not disturb invisible presence"),
    entry(MyAccount, "account.password", "Change password", "Change password", "password sign in credentials"),
    entry(Profile, "", "Profile", "Profile", "display name avatar picture bio about color banner pronouns"),
    entry(Devices, "devices.computers", "Other computers", "Add another computer", "pair device sign in second"),
    entry(Devices, "devices.passkeys", "Passkeys", "Passkeys", "passkey webauthn security key fido"),
    entry(Privacy, "privacy.images", "Sensitive images", "Automatic hiding", "nsfw censor hide level pictures"),
    entry(Privacy, "privacy.images", "Sensitive images", "Hide pictures that show gore", "gore blood violence"),
    entry(Privacy, "privacy.typing", "Typing indicators", "Typing indicators", "typing show others server"),
    entry(Security, "security.autolock", "Auto-lock", "Auto-lock", "lock timeout idle passphrase minutes"),
    entry(Security, "security.duress", "Duress password", "Duress password", "duress panic fake decoy"),
    entry(Appearance, "appearance.theme", "Theme", "Theme", "color dark light dropdown pick search"),
    entry(Appearance, "appearance.theme", "Theme", "Custom theme", "customize make your own colors tones"),
    entry(Appearance, "appearance.theme", "Theme", "Gradient themes", "discord nitro gradient angle strength cosmic"),
    entry(Appearance, "appearance.theme", "Theme", "Themes folder", "import export json folder load reload save"),
    entry(Appearance, "appearance.members", "Member list", "Crown direction", "crown owner admin facing up down left right turn rotate orientation members list"),
    entry(Appearance, "appearance.window", "Window", "Window transparency", "opaque transparent blurred blur see-through translucent acrylic mica"),
    entry(Appearance, "appearance.window", "Window", "Interface opacity", "ui opacity panels translucent alpha"),
    entry(Appearance, "appearance.blur", "Platform blur", "Blur protocol", "linux kde kwin wayland ext_background_effect better blur dx compositor"),
    entry(Appearance, "appearance.blur", "Platform blur", "Window backdrop", "windows mica acrylic tint legacy dwm"),
    entry(Appearance, "appearance.blur", "Platform blur", "Visual effect material", "macos nsvisualeffectview blending state emphasized"),
    entry(Text, "text.markdown.group", "Markdown in messages", "Format messages with Markdown", "markdown formatting bold italic"),
    entry(Text, "text.fonts.group", "Fonts", "Interface font", "font family typeface"),
    entry(Text, "text.fonts.group", "Fonts", "Font weight", "bold thin heavy black 100 900"),
    entry(Text, "text.fallback.group", "Fallback fonts and OpenType", "Emoji font", "emoji noto color"),
    entry(Text, "text.fallback.group", "Fallback fonts and OpenType", "CJK font", "chinese japanese korean fallback script"),
    entry(Text, "text.fallback.group", "Fallback fonts and OpenType", "OpenType features", "ligatures kerning liga calt onum pnum tags shaping"),
    entry(Text, "text.colors.group", "Colors", "Markdown colors", "link code quote alert table color"),
    entry(Voice, "sound.outputs", "Where sound plays", "Output devices", "speakers headphones audio output interface voice media video music device virtual cable"),
    entry(Voice, "sound.outputs", "Where sound plays", "Test sound", "chime beep tone hear"),
    entry(Voice, "sound.microphone", "Microphone", "Microphone", "mic input device headset"),
    entry(Voice, "sound.quality", "Voice quality", "Voice format and bitrate", "opus codec kbps kilobits quality low medium good music low delay data"),
    entry(Voice, "sound.test", "Voice test and noise gate", "Noise gate", "threshold microphone level meter decibels db test mute quiet keyboard noise fan"),
    entry(Voice, "sound.isolation", "Voice isolation", "Voice isolation", "noise suppression cancellation rnnoise deepfilternet denoise background keyboard fan filter isolate"),
    entry(Voice, "sound.isolation", "Voice isolation", "DeepFilterNet", "post filter attenuation limit threshold mask erb deep filtering model"),
    entry(Voice, "sound.isolation", "Voice isolation", "RNNoise", "strength speech gate make-up gain xiph"),
    entry(Video, "video.camera", "Camera", "Camera", "webcam picture device mirror preview"),
    entry(Video, "video.encoding", "Encoding", "Hardware or software encoding", "gpu graphics card processor cpu vulkan encoder prefer"),
    entry(Video, "video.encoding", "Encoding", "Video formats", "h264 h.265 hevc av1 motion jpeg mjpeg codec order prefer"),
    entry(Video, "video.quality", "Picture quality", "Size, frame rate and bitrate", "resolution 720p 1080p 480p fps kbps kilobits smooth sharp"),
    entry(Voice, "sound.people", "People in calls", "Volume of people in calls", "gain loud quiet mute silence bleep output cable right click"),
    entry(Graphics, "graphics.device", "Graphics card and API", "Graphics API", "vulkan directx dx12 webgpu metal backend"),
    entry(Graphics, "graphics.device", "Graphics card and API", "Graphics card", "gpu adapter discrete integrated profile high performance low power"),
    entry(Graphics, "graphics.performance", "Performance", "Limit the frame rate", "fps frame limiter vsync"),
    entry(Graphics, "graphics.performance", "Performance", "Bindless interface textures", "bindless descriptor draw calls driver"),
    entry(Graphics, "graphics.quality", "Text and icons", "Text rendering", "sdf msdf alpha mask raster glyph atlas"),
    entry(Graphics, "graphics.quality", "Text and icons", "Icon smoothing", "svg anti-aliasing ssaa supersampling"),
    entry(Graphics, "graphics.blur", "Hidden pictures", "Blur of hidden pictures", "low high quality censor fast blur"),
    entry(Graphics, "graphics.hdr", "HDR", "HDR when available", "hdr10 scrgb hlg dolby vision color space brightness paper white nits tone map max cll fall"),
    entry(DateTime, "datetime.zone", "Time zone", "Time zone", "utc offset daylight saving system clock"),
    entry(DateTime, "datetime.format", "Date and time format", "Date layout", "format united states europe iso japan korea thailand taiwan order month separator"),
    entry(DateTime, "datetime.format", "Date and time format", "Human Era years", "holocene he calendar"),
    entry(DateTime, "datetime.format", "Date and time format", "Show the day of the week", "weekday monday"),
    entry(DateTime, "datetime.format", "Date and time format", "Clock", "12-hour 24-hour am pm meridiem"),
    entry(DateTime, "datetime.format", "Date and time format", "Time separator", "colon dot hour minute"),
    entry(DateTime, "datetime.format", "Date and time format", "Show seconds", "seconds pad hour zero"),
    entry(Advanced, "advanced.debug", "Debug overlays", "FPS counter", "frames per second performance"),
    entry(Advanced, "advanced.debug", "Debug overlays", "Frame graph", "passes gpu cpu timings profile"),
    entry(Console, "console.page", "Console", "Console", "log logs output errors warnings messages debug trace"),
    entry(Advanced, "advanced.debug", "Debug overlays", "Layout inspector shortcut", "ctrl shift d elements debug"),
];

/// Everything that can be found: the list above, and the settings of the text page from its own tables.
fn all_entries() -> Vec<Entry> {
    let mut all: Vec<Entry> = INDEX.iter().map(|e| entry(e.page, e.group, e.section, e.label, e.words)).collect();
    all.extend(FEATURES.iter().map(|(_, label, example)| entry(Text, "text.what.group", "What Markdown does", *label, *example)));
    all.extend(steppers().iter().map(|s| entry(Text, "text.sizes.group", "Sizes and spacing", s.label, "size spacing padding gap")));
    all.extend(toggles().iter().map(|t| entry(Text, "text.markdown.group", "Markdown in messages", t.label, t.hint)));
    all.extend(FontSlot::ALL.iter().map(|slot| entry(Text, "text.fonts.group", "Fonts", slot.label(), slot.hint())));
    all
}

/// The entries `query` finds, best first: those whose name matches come before those only a keyword or the section matches.
fn find(query: &str) -> Vec<Entry> {
    let (mut named, mut other): (Vec<Entry>, Vec<Entry>) = all_entries().into_iter().filter(|e| fuzzy_matches(query, &[e.label, e.section, e.words])).partition(|e| fuzzy_matches(query, &[e.label]));
    named.append(&mut other);
    named
}

fn page_name(page: SettingsPage) -> &'static str {
    match page {
        SettingsPage::Text => "Text and fonts",
        SettingsPage::DateTime => "Date and time",
        SettingsPage::Graphics => "Graphics",
        SettingsPage::Voice => "Sound",
        SettingsPage::Video => "Camera and video",
        SettingsPage::Advanced => "Advanced",
        SettingsPage::Console => "Console",
        SettingsPage::Appearance => "Appearance",
        SettingsPage::Privacy => "Privacy",
        SettingsPage::Security => "Security",
        SettingsPage::Profile => "Profile",
        SettingsPage::Devices => "Computers and sign-in",
        _ => "My account",
    }
}

impl ClientView {
    /// The results of the settings search, from every page. Choosing one opens its page with its group unfolded.
    pub(super) fn settings_search_results(&mut self, ui: &mut Ui<'_>, t: &Theme, query: &str) {
        ui.text("Search results", &text(t, 26, false));
        let hits = find(query);
        if hits.is_empty() {
            ui.text("No setting matches that.", &text(t, 14, true));
            return;
        }
        ui.text(&format!("{} found for \"{query}\". Click one to go to it.", hits.len().min(60)), &text(t, 13, true));
        let mut chosen = None;
        for (i, hit) in hits.iter().take(60).enumerate() {
            let id = format!("settings.hit.{i}");
            let over = ui.hovered(&id);
            {
                let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(46.0)).direction(Direction::TopToBottom).padding(Padding::symmetric(10, 4)).background(c(if over { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
                ui.text(hit.label, &text(t, 14, false));
                let path = if hit.section == page_name(hit.page) { page_name(hit.page).to_owned() } else { format!("{}  ›  {}", page_name(hit.page), hit.section) };
                ui.text(&path, &text(t, 12, true));
            }
            if ui.clicked(&id) {
                chosen = Some((hit.page, hit.group));
            }
        }
        if let Some((page, group)) = chosen {
            if !group.is_empty() {
                self.settings_open.insert(group.to_owned(), true);
            }
            self.clear("settings.search");
            self.act(Action::Go(Destination::Settings(page)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_search_finds_settings_by_name_by_keyword_and_by_a_slip_of_the_fingers() {
        let labels = |q: &str| find(q).iter().map(|e| e.label).collect::<Vec<_>>();
        assert!(labels("frame limit").contains(&"Limit the frame rate"));
        assert!(labels("gpu").contains(&"Graphics card"));
        assert!(labels("grphcs").iter().any(|l| l.contains("Graphics")) || find("grphcs").iter().any(|e| e.page == Graphics));
        assert!(labels("emoji").contains(&"Emoji font"));
        assert!(labels("ligatures").contains(&"OpenType features"));
        assert!(labels("zzzzqqqq").is_empty());
    }

    #[test]
    fn every_entry_names_a_page_that_is_in_the_list_of_pages() {
        for e in all_entries() {
            assert!(e.page == MyAccount || page_name(e.page) != "My account", "{} is on a page the names do not know", e.label);
        }
    }
}
