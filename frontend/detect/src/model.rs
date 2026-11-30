//! Getting the detection model: fetched once into the person's cache directory the first time it is needed, and checked against a fixed
//! SHA-256 before it is ever loaded. A file that is not exactly the expected one is thrown away.

use std::io::Read;
use std::path::{Path, PathBuf};

use cryptiom_crypto_suite::hash::sha256;

use crate::DetectError;

/// A model this program can fetch: where from, and exactly what the file must be.
pub struct Model {
    /// The file name in the cache folder.
    pub file: &'static str,
    pub size: usize,
    pub sha256: [u8; 32],
    /// Tried in this order.
    pub urls: &'static [&'static str],
}

/// NudeNet 320n, release `v3.4-weights` (AGPL-3.0): finds exposed and covered body parts.
pub const NUDENET: Model = Model {
    file: "nudenet-320n-v3.4.onnx",
    size: 12_150_158,
    sha256: [
        0xc1, 0x5d, 0x82, 0x73, 0xad, 0xad, 0x2d, 0x0a, 0x92, 0xf0, 0x14, 0xcc, 0x69, 0xab, 0x2d, 0x6c, 0x31, 0x1a, 0x06, 0x77, 0x7a, 0x55, 0x54, 0x5f, 0x2c, 0x4e, 0xb4, 0x6f, 0x51, 0x91, 0x1f, 0x0f,
    ],
    // The release asset, then GitHub's API route to the same asset (which works when the first is turned away).
    urls: &["https://github.com/notAI-tech/NudeNet/releases/download/v3.4-weights/320n.onnx", "https://api.github.com/repos/notAI-tech/NudeNet/releases/assets/176831997"],
};

/// OwenElliott's image-safety-classifier-xs (MIT; SwiftFormer base Apache-2.0): says SFW, NSFW or NSFL (gore). Pinned to one revision.
pub const SAFETY: Model = Model {
    file: "image-safety-classifier-xs-2b336257.onnx",
    size: 13_137_569,
    sha256: [
        0x8c, 0x28, 0xc4, 0x9d, 0x90, 0x75, 0xf3, 0xad, 0x15, 0xeb, 0xdc, 0x29, 0x61, 0xf0, 0x2d, 0x5b, 0x3f, 0x99, 0xbe, 0x94, 0x48, 0x15, 0xb8, 0x48, 0xb4, 0x9c, 0x9f, 0x0e, 0x6f, 0x3f, 0xb6, 0x89,
    ],
    urls: &["https://huggingface.co/OwenElliott/image-safety-classifier-xs/resolve/2b33625727f94d117e9896bec2521d8fa030caa2/onnx/image-safety-classifier-xs.onnx"],
};

impl Model {
    /// Whether `bytes` are exactly the file this model must be.
    pub fn is(&self, bytes: &[u8]) -> bool {
        bytes.len() == self.size && sha256(bytes) == self.sha256
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn download(url: &str, size: usize) -> Result<Vec<u8>, DetectError> {
    let mut response = ureq::get(url).header("Accept", "application/octet-stream").header("User-Agent", "cryptiom").call().map_err(|e| DetectError::Download(e.to_string()))?;
    let mut bytes = Vec::with_capacity(size);
    // One byte more than the model is, so a file that is too big is noticed without reading all of it.
    response.body_mut().as_reader().take(size as u64 + 1).read_to_end(&mut bytes).map_err(|e| DetectError::Download(e.to_string()))?;
    Ok(bytes)
}

/// The path of `model` inside `dir`, fetching it first if it is not there (or is not the right file). `dir` is created if needed.
pub fn ensure(model: &Model, dir: &Path) -> Result<PathBuf, DetectError> {
    std::fs::create_dir_all(dir).map_err(|e| DetectError::Folder(format!("{}: {e}", dir.display())))?;
    let path = dir.join(model.file);
    if std::fs::read(&path).is_ok_and(|b| model.is(&b)) {
        return Ok(path);
    }
    tracing::info!(file = model.file, "fetching an image detection model, once");
    let mut last = DetectError::Download("no address to fetch it from".to_owned());
    for url in model.urls {
        match download(url, model.size) {
            Ok(bytes) if model.is(&bytes) => {
                // Written whole beside the file and moved over it, so a crash never leaves half a model.
                let temp = path.with_extension("onnx.part");
                std::fs::write(&temp, &bytes).and_then(|()| std::fs::rename(&temp, &path)).map_err(|e| DetectError::Folder(format!("{}: {e}", path.display())))?;
                return Ok(path);
            }
            Ok(bytes) => last = DetectError::WrongModel(hex(&sha256(&bytes))),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Where the model lives: `cryptiom/models` under the person's cache directory.
pub fn default_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache"))).or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))?;
    Some(base.join("cryptiom").join("models"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_model_is_accepted() {
        for model in [&NUDENET, &SAFETY] {
            assert!(!model.is(b""));
            assert!(!model.is(&vec![0u8; model.size]), "right size, wrong bytes");
            assert!(!model.is(b"<!DOCTYPE html> a login page instead of the file"));
        }
    }

    #[test]
    fn the_two_models_do_not_share_a_file() {
        assert_ne!(NUDENET.file, SAFETY.file);
        assert_ne!(NUDENET.sha256, SAFETY.sha256);
        assert!(SAFETY.urls.iter().all(|u| !u.contains("REVISION") && u.contains("/resolve/")), "pinned to one revision, not a branch");
    }

    #[test]
    fn a_folder_that_cannot_be_made_is_an_error_not_a_crash() {
        let e = ensure(&NUDENET, Path::new("/proc/definitely/not/here")).unwrap_err();
        assert!(matches!(e, DetectError::Folder(_)), "{e}");
    }

    /// Fetches the real models into a scratch folder. Needs the network: `cargo test -p cryptiom-detect -- --ignored`.
    #[test]
    #[ignore = "downloads 25 MB"]
    fn the_real_models_download_and_check_out() {
        let dir = std::env::temp_dir().join(format!("cryptiom-model-test-{}", std::process::id()));
        for model in [&NUDENET, &SAFETY] {
            let path = ensure(model, &dir).unwrap();
            assert!(model.is(&std::fs::read(&path).unwrap()));
            // A second call finds it and does not fetch again.
            assert_eq!(ensure(model, &dir).unwrap(), path);
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
