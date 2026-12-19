//! Files that go into a message: where their bytes come from, and their names and media types.


/// The most a picture may be, decrypted, to be shown in the window (it is held in memory and decoded).
pub(super) const MAX_SHOWN_BYTES: u64 = cryptiom_attachments::MAX_FILE_BYTES;

/// What a file to send is read from.
pub(super) enum FileSource {
    Path(std::path::PathBuf),
    /// Only in memory (a picture pasted from the clipboard).
    Memory(Vec<u8>),
}

impl FileSource {
    pub(super) fn len(&self) -> std::io::Result<u64> {
        match self {
            Self::Path(p) => std::fs::metadata(p).map(|m| m.len()),
            Self::Memory(b) => Ok(b.len() as u64),
        }
    }

    pub(super) fn open(&self) -> std::io::Result<Box<dyn std::io::Read + '_>> {
        match self {
            Self::Path(p) => Ok(Box::new(std::io::BufReader::new(std::fs::File::open(p)?))),
            Self::Memory(b) => Ok(Box::new(b.as_slice())),
        }
    }
}

/// The name a file is sent under: no folders, no control characters, at most 120 characters; the file's own name when nothing is left.
pub(super) fn clean_file_name(name: &str, path: &std::path::Path) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = last.chars().filter(|c| !c.is_control()).take(120).collect();
    let cleaned = cleaned.trim().to_owned();
    if cleaned.is_empty() { path.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_owned() } else { cleaned }
}

pub(super) struct OutgoingFile {
    pub(super) name: String,
    pub(super) source: FileSource,
    pub(super) spoiler: bool,
}

/// Names travel in `meta` as a small map. (Plaintext metadata: the guild opted out of encrypting it, RFC 0001
/// section 9.1; encrypted metadata needs the guild metadata key, which is not built yet.)
/// The media type of a picture by what its first bytes say, for the kinds an emoji may be.
pub(super) fn image_media_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF8") {
        Some("image/gif")
    } else if bytes.get(..4) == Some(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        Some("image/webp")
    } else {
        None
    }
}

/// A media type from the file name's extension; unknown ones are plain bytes.
pub(super) fn media_type_for(name: &str) -> &'static str {
    match name
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("txt") => "text/plain",
        Some("pdf") => "application/pdf",
        Some("mp3") => "audio/mpeg",
        Some("ogg" | "opus") => "audio/ogg",
        Some("mp4" | "m4v") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mov") => "video/quicktime",
        Some("mkv") => "video/x-matroska",
        Some("avi") => "video/x-msvideo",
        Some("bmp") => "image/bmp",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}
