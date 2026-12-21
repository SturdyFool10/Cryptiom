//! Small helpers the worker shares.

use super::*;

pub(super) fn hex(b: &[u8]) -> String {
    shared_core::hex::encode(b)
}

pub(super) fn unhex16(s: &str) -> Option<[u8; 16]> {
    shared_core::hex::decode_array(s)
}

/// `~/Downloads/<name>`, or `name (2)`, `name (3)`... so an existing file is never overwritten.
pub(super) fn unique_download_path(name: &str) -> PathBuf {
    let dir = std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Downloads")).filter(|d| d.is_dir()).unwrap_or_else(std::env::temp_dir);
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_owned(), format!(".{e}")),
        _ => (name.to_owned(), String::new()),
    };
    let mut path = dir.join(name);
    let mut n = 2;
    while path.exists() {
        path = dir.join(format!("{stem} ({n}){ext}"));
        n += 1;
    }
    path
}

pub(super) fn gid16(guild: &str) -> Result<shared_core::GuildId, frontend_client::ClientError> {
    unhex16(guild).map(shared_core::GuildId::from_bytes).ok_or_else(|| frontend_client::ClientError::Local("unknown server".into()))
}

pub(super) fn ids(guild: &str, channel: &str) -> Result<(shared_core::GuildId, shared_core::ChannelId), frontend_client::ClientError> {
    let (g, ch) = (unhex16(guild), unhex16(channel));
    match (g, ch) {
        (Some(g), Some(ch)) => Ok((shared_core::GuildId::from_bytes(g), shared_core::ChannelId::from_bytes(ch))),
        _ => Err(frontend_client::ClientError::Local("unknown channel".into())),
    }
}
