//! Setting the window up, and what it writes to this computer.

use super::*;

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
    view.crown_facing = cryptiom_client_model::app::CrownFacing::from_key(&saved.crown_facing);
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

/// Writes a file only its owner can read (the recovery codes are as good as a password).
pub(super) fn save_private_file(path: &std::path::Path, contents: &str) -> Result<(), String> {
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

/// Devices chosen before the engine took over the sound were kept by another kind of id, which the engine cannot find: those choices become the system's default.
pub(super) fn migrate_device_names(audio: &mut cryptiom_client_model::audio::Audio) {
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
