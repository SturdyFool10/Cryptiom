//! Small helpers: colours, folders and the clipboard.

use super::*;


pub(in crate::view) fn unpack(rgba: u32) -> Vec4 {
    Vec4::new(((rgba >> 24) & 0xFF) as f32 / 255.0, ((rgba >> 16) & 0xFF) as f32 / 255.0, ((rgba >> 8) & 0xFF) as f32 / 255.0, (rgba & 0xFF) as f32 / 255.0)
}


pub(in crate::view) fn pack(v: Vec4) -> u32 {
    let channel = |x: f32| (x.clamp(0.0, 1.0) * 255.0).round() as u32;
    (channel(v.x) << 24) | (channel(v.y) << 16) | (channel(v.z) << 8) | channel(v.w)
}


/// Opens a folder in the computer's file manager (Explorer, Finder, or whatever handles folders on Linux). The path is passed as an argument, never through a shell.
pub(in crate::view) fn open_folder(dir: &std::path::Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    let mut cmd = std::process::Command::new("explorer");
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new("open");
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let mut cmd = std::process::Command::new("xdg-open");
    cmd.arg(dir).spawn().map(|_| ()).map_err(|e| format!("could not open the folder: {e}"))
}


/// Puts text on the clipboard.
pub(in crate::view) fn copy_text(ui: &mut Ui<'_>, text: &str) {
    let mut engine = ui.engine();
    if let Some(mut window) = engine.primary_window_control()
        && let Err(e) = window.set_clipboard_text(text)
    {
        tracing::warn!(error = %e, "could not copy");
    }
}
