//! The question before a link is opened.

use super::*;


/// Opens a web address in the browser. Only ordinary links are opened, and nothing is run through a shell.
pub(in crate::view) fn open_in_browser(url: &str) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:")) {
        return Err("only web and email links can be opened".into());
    }
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler").arg(url);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    cmd.spawn().map(|_| ()).map_err(|e| format!("could not open the browser: {e}"))
}

impl ClientView {
    /// The question before a link in a message is opened.
    pub(in crate::view) fn link_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(url) = self.text.link_pending.clone() else { return };
        ui.text("Open this link?", &text(t, 20, false));
        ui.text("It opens in your browser, outside Cryptiom. Check that the address is where you expect before you go:", &text(t, 13, true));
        {
            let _box = ui.element(&ElementDesc::new().id("link.url".into()).width(Sizing::Grow).height(Sizing::Fit).padding(Padding::all(10)).background(c(t.surface)).corner_radius(CornerRadius::all(6.0)));
            ui.text(&url, &text(t, 13, false));
        }
        let mut done = None;
        {
            let _buttons = ui.element(&ElementDesc::new().id("link.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "link.open", "Open link", true) {
                done = Some(true);
            }
            if button(ui, t, "link.copy", "Copy address", false) {
                copy_text(ui, &url);
            }
            if button(ui, t, "link.cancel", "Cancel", false) {
                done = Some(false);
            }
        }
        match done {
            Some(true) => {
                // Starting the browser is a program being run: off the window thread.
                let link = url.clone();
                self.notice_jobs.push(exec::job(move || open_in_browser(&link).err()));
                self.text.link_pending = None;
            }
            Some(false) => self.text.link_pending = None,
            None => {}
        }
    }
}
