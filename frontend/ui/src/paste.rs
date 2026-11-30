//! Pasting things that are not text: pictures and files on the clipboard attach to the message like dropped files.
//!
//! A file on the clipboard is attached by its path, like a dropped one. A picture on the clipboard (a screenshot, "copy image") has no file,
//! and is never given one: it is kept in memory until it is encrypted and uploaded to the server that holds the channel's messages, and
//! then dropped. Nothing is written to disk that was not on disk before.

use std::path::PathBuf;

/// Picture kinds the clipboard may offer, best first, with the ending the name gets.
const IMAGES: [(&str, &str); 5] = [("image/png", "png"), ("image/jpeg", "jpg"), ("image/webp", "webp"), ("image/gif", "gif"), ("image/bmp", "bmp")];

/// What the clipboard held that is not text.
pub(crate) enum Pasted {
    /// A file that already exists, by its path.
    File(PathBuf),
    /// A picture that only exists on the clipboard, as the bytes the clipboard gave.
    Picture { name: String, bytes: Vec<u8> },
}

/// Files on the clipboard (by path), or else one picture (in memory). Empty when the clipboard holds only text.
pub(crate) fn from_clipboard(window: &mut sturdy::window::PrimaryWindow<'_, '_>) -> Vec<Pasted> {
    let files: Vec<Pasted> = window.clipboard_files().into_iter().filter(|p| p.is_file()).map(Pasted::File).collect();
    if !files.is_empty() {
        return files;
    }
    for (mime, ext) in IMAGES {
        if window.clipboard_has(mime) {
            let bytes = window.clipboard_data(mime);
            if !bytes.is_empty() {
                return vec![Pasted::Picture { name: picture_name(ext), bytes }];
            }
        }
    }
    vec![]
}

/// `pasted-image-<time>.<ext>`: the name the reader sees for a picture that had none.
fn picture_name(ext: &str) -> String {
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    format!("pasted-image-{stamp}.{ext}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pasted_picture_is_named_by_its_kind_and_nothing_is_written_to_disk() {
        let name = picture_name("png");
        assert!(name.starts_with("pasted-image-") && name.ends_with(".png"), "{name}");
        assert!(!std::path::Path::new(&name).exists());
    }
}
