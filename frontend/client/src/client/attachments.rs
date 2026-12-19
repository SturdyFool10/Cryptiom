//! Files in messages: sending them, and fetching and saving what others sent.

use super::*;

impl Client {
    /// Encrypts files from disk and sends them to a channel in one message, with an optional caption. Each file says whether it is
    /// marked as a spoiler (`true`), so one message can hold some that are hidden and some that are not. A file is read, encrypted and
    /// uploaded a piece at a time, so it never has to fit in memory.
    pub fn send_files(&mut self, guild: &GuildId, channel: &ChannelId, files: &[(std::path::PathBuf, bool)], caption: &str) -> Result<()> {
        let named: Vec<(std::path::PathBuf, String, bool)> = files.iter().map(|(path, spoiler)| (path.clone(), path.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_owned(), *spoiler)).collect();
        self.send_files_as(guild, channel, &named, caption)
    }

    /// [`Client::send_files`] with the name each file is sent under: `(path, name, spoiler)`. A name is only a name: any folder in it is dropped.
    pub fn send_files_as(&mut self, guild: &GuildId, channel: &ChannelId, files: &[(std::path::PathBuf, String, bool)], caption: &str) -> Result<()> {
        let outgoing = files
            .iter()
            .map(|(path, name, spoiler)| OutgoingFile { name: clean_file_name(name, path), source: FileSource::Path(path.clone()), spoiler: *spoiler })
            .collect();
        self.send_sources(guild, channel, outgoing, caption)
    }

    /// Like [`Client::send_files`], for files that are already in memory as `(name, bytes, spoiler)`: a picture pasted from the clipboard has no
    /// file, and is never written to disk. The bytes are encrypted and uploaded, then dropped.
    pub fn send_attachments(&mut self, guild: &GuildId, channel: &ChannelId, files: Vec<(String, Vec<u8>, bool)>, caption: &str) -> Result<()> {
        let outgoing = files.into_iter().map(|(name, bytes, spoiler)| OutgoingFile { name, source: FileSource::Memory(bytes), spoiler }).collect();
        self.send_sources(guild, channel, outgoing, caption)
    }

    pub(super) fn send_sources(&mut self, guild: &GuildId, channel: &ChannelId, files: Vec<OutgoingFile>, caption: &str) -> Result<()> {
        if files.is_empty() {
            return Ok(());
        }
        if files.len() > MAX_FILES_PER_MESSAGE {
            return Err(local(format!("a message can carry at most {MAX_FILES_PER_MESSAGE} files")));
        }
        // A picture is cleaned of its hidden details (where it was taken, by what, and the rest) here, before anything of it is encrypted or sent.
        let mut cleaned_pictures = 0usize;
        let mut files = files;
        for f in &mut files {
            if let Some(clean) = clean_source(&f.name, &f.source)? {
                f.source = FileSource::Memory(clean.0);
                cleaned_pictures += usize::from(clean.1 > 0);
            }
        }
        if cleaned_pictures > 0 {
            self.notices.push(format!("The hidden details (location, camera, time and the like) were taken out of {cleaned_pictures} picture{} before sending.", if cleaned_pictures == 1 { "" } else { "s" }));
        }
        // First pass: learn each file's key and the hash of its ciphertext (its id). Nothing is kept; the file is encrypted again to send it.
        let mut prepared: Vec<(AttachmentRef, cryptiom_attachments::Sealer, FileSource)> = Vec::with_capacity(files.len());
        for f in files {
            let media = media_type_for(&f.name);
            let size = f.source.len().map_err(|e| local(format!("cannot read {}: {e}", f.name)))?;
            let sealer = cryptiom_attachments::Sealer::new(size, cryptiom_attachments::MAX_FILE_BYTES).map_err(|e| {
                local(match e {
                    cryptiom_attachments::AttachmentError::TooLarge => format!("{} is too large (the limit is 1 GB)", f.name),
                    other => other.to_string(),
                })
            })?;
            let id = sealer.id_of(f.source.open().map_err(|e| local(format!("cannot read {}: {e}", f.name)))?).map_err(|e| local(format!("cannot read {}: {e}", f.name)))?;
            let mut reference = sealer.clone().finish(id, media, &f.name);
            reference.spoiler = f.spoiler;
            prepared.push((reference, sealer, f.source));
        }
        let refs: Vec<AttachmentRef> = prepared.iter().map(|(r, _, _)| r.clone()).collect();
        let gi = self.index(guild)?;
        let ci = live_mut!(self, gi)
            .channels
            .iter()
            .position(|c| &c.id == channel)
            .ok_or_else(|| local("unknown channel"))?;
        let handle = self.me.handle.clone();
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let hidden = c.prepare_exclusions(&state);
                let chan = &mut live_channel_mut!(c, gi, ci).session;
                chan.exclude = hidden;
                for (file, sealer, source) in &prepared {
                    let mut ciphertext = sealer.reader(source.open().map_err(|e| local(format!("cannot read {}: {e}", file.file_name)))?);
                    conn.upload_attachment_stream(session, chan, &file.id, sealer.ciphertext_len(), &mut ciphertext)?;
                }
                let receipt = conn.send(session, &c.me, &c.dev, &c.peers, &state, chan, Outgoing::File { files: &refs, caption, name: &handle })?;
                for file in &refs {
                    conn.bind_attachment(session, guild, file, &receipt.message_id)?;
                }
                Ok(())
            })
        })?;
        self.poll_one(gi).map(|_| ())?;
        self.save()
    }

    /// The reference of a file attached to a message in this guild.
    pub(super) fn file_reference(&mut self, guild: &GuildId, file_id: &str) -> Result<(usize, AttachmentRef)> {
        let gi = self.index(guild)?;
        let reference = live_mut!(self, gi)
            .channels
            .iter()
            .flat_map(|c| &c.history)
            .flat_map(|m| &m.files)
            .find(|f| f.id == file_id)
            .map(|f| f.reference.clone())
            .ok_or_else(|| local("unknown file"))?;
        let v = cbor::decode(&reference, cbor::Limits::new(64 * 1024)).map_err(local)?;
        Ok((gi, AttachmentRef::from_value(&v).map_err(local)?))
    }

    /// Makes sure the file's ciphertext is on this computer (downloading it once if not) and says where.
    pub(super) fn cached_ciphertext(&mut self, guild: &GuildId, file_id: &str) -> Result<(AttachmentRef, std::path::PathBuf)> {
        let (gi, file) = self.file_reference(guild, file_id)?;
        if file.plaintext_size > cryptiom_attachments::MAX_FILE_BYTES {
            return Err(local(format!("{} is larger than the 1 GB a file may be", file.file_name)));
        }
        let dir = crate::filecache::cache_dir();
        let path = dir.join(hex(&file.id));
        if path.is_file() {
            return Ok((file, path));
        }
        crate::filecache::ensure_dir(&dir).map_err(|e| local(format!("cannot make the folder for downloaded files: {e}")))?;
        let part = path.with_extension("part");
        let most = cryptiom_attachments::Sealer::new(file.plaintext_size, u64::MAX).map_err(local)?.ciphertext_len();
        let downloaded = self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, _| {
                // A fresh file each try; a half-finished one is never mistaken for a whole one.
                let out = std::fs::File::create(&part).map_err(|e| local(format!("cannot write {}: {e}", part.display())))?;
                let mut out = crate::filecache::HashingWriter::new(std::io::BufWriter::new(out));
                conn.download_attachment_to(session, guild, &file.id, &mut out, most)?;
                let (mut writer, hash) = out.finish();
                std::io::Write::flush(&mut writer).map_err(|e| local(format!("cannot write {}: {e}", part.display())))?;
                Ok(hash)
            })
        });
        let hash = match downloaded {
            Ok(h) => h,
            Err(e) => {
                let _ = std::fs::remove_file(&part);
                return Err(e);
            }
        };
        if hash != file.id {
            let _ = std::fs::remove_file(&part);
            return Err(ClientError::BadReply("the server sent a file that is not the one in the message".into()));
        }
        std::fs::rename(&part, &path).map_err(|e| local(format!("cannot keep the downloaded file: {e}")))?;
        Ok((file, path))
    }

    /// Downloads (once) and decrypts a file attached to a message in this guild, into memory: for a picture that is about to be shown.
    /// The ciphertext stays on disk; the decrypted bytes never touch it.
    pub fn fetch_file(&mut self, guild: &GuildId, file_id: &str) -> Result<Vec<u8>> {
        let (file, path) = self.cached_ciphertext(guild, file_id)?;
        if file.plaintext_size > MAX_SHOWN_BYTES {
            return Err(local(format!("{} is too large to show here: save it instead", file.file_name)));
        }
        let mut plain = Vec::with_capacity(usize::try_from(file.plaintext_size).unwrap_or(0));
        let source = std::fs::File::open(&path).map_err(|e| local(format!("cannot read the downloaded file: {e}")))?;
        cryptiom_attachments::decrypt_to(&file, std::io::BufReader::new(source), &mut plain).map_err(|e| ClientError::BadReply(format!("the file is damaged: {e}")))?;
        Ok(plain)
    }

    /// Downloads (once) and decrypts a file straight into a new file at `dest`, a piece at a time. This is the one place the decrypted file
    /// is written anywhere, and only because the person asked to save it. Never overwrites.
    pub fn save_file(&mut self, guild: &GuildId, file_id: &str, dest: &std::path::Path) -> Result<()> {
        let (file, path) = self.cached_ciphertext(guild, file_id)?;
        let source = std::fs::File::open(&path).map_err(|e| local(format!("cannot read the downloaded file: {e}")))?;
        let out = std::fs::File::options().write(true).create_new(true).open(dest).map_err(|e| local(format!("could not save: {e}")))?;
        let result = cryptiom_attachments::decrypt_to(&file, std::io::BufReader::new(source), std::io::BufWriter::new(out));
        if let Err(e) = result {
            let _ = std::fs::remove_file(dest);
            return Err(ClientError::BadReply(format!("the file is damaged: {e}")));
        }
        Ok(())
    }
}

/// A picture's bytes without its hidden details, and how many bytes that took out; `None` for a file that is not a picture. A picture that cannot be cleaned is an error: it is
/// not sent as it is.
fn clean_source(name: &str, source: &FileSource) -> Result<Option<(Vec<u8>, usize)>> {
    use std::io::Read;
    let shown = |e: crate::picture::PictureError| local(format!("{name}: {e}"));
    let mut head = Vec::with_capacity(512);
    source.open().map_err(|e| local(format!("cannot read {name}: {e}")))?.take(512).read_to_end(&mut head).map_err(|e| local(format!("cannot read {name}: {e}")))?;
    if crate::picture::inspect(&head).map_err(shown)?.is_none() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    source.open().map_err(|e| local(format!("cannot read {name}: {e}")))?.take(cryptiom_constants::frontend::client::picture::MAX_PICTURE_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(|e| local(format!("cannot read {name}: {e}")))?;
    match crate::picture::clean(&bytes).map_err(shown)? {
        crate::picture::Cleaned::Picture { bytes, removed, .. } => Ok(Some((bytes, removed))),
        crate::picture::Cleaned::NotAPicture => Ok(None),
    }
}
