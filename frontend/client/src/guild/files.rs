//! Files and custom emoji: upload and download.

use super::*;

impl<T: Transport> GuildServer<T> {
    /// Uploads an encrypted file to a channel. The server checks it hashes to the id and keeps it unbound
    /// until a message that cites it is accepted (unbound uploads are deleted after a day).
    pub fn upload_attachment(&mut self, s: &GuildSession, ch: &ChannelSession, file: &AttachmentRef, ciphertext: &[u8]) -> Result<()> {
        let path = format!("/v1/guilds/{}/channels/{}/attachments/{}", hex(ch.guild.as_bytes()), hex(ch.channel.as_bytes()), hex(&file.id));
        check(self.call("PUT", &path, Some(&s.token), ciphertext)?, &[201]).map(|_| ())
    }

    /// Uploads encrypted file bytes as they are produced: `len` is the ciphertext's length, read from `ciphertext`. Nothing is held whole.
    pub fn upload_attachment_stream(&mut self, s: &GuildSession, ch: &ChannelSession, id: &[u8; 32], len: u64, ciphertext: &mut dyn std::io::Read) -> Result<()> {
        let path = format!("/v1/guilds/{}/channels/{}/attachments/{}", hex(ch.guild.as_bytes()), hex(ch.channel.as_bytes()), hex(id));
        check(self.transfer("PUT", &path, Some(&s.token), Some((len, ciphertext)), None)?, &[201]).map(|_| ())
    }

    /// Downloads a file's ciphertext straight into `sink` (a file on disk), at most `max` bytes. The caller checks it against the file's id.
    pub fn download_attachment_to(&mut self, s: &GuildSession, guild: &GuildId, id: &[u8; 32], sink: &mut dyn std::io::Write, max: u64) -> Result<()> {
        let path = format!("/v1/guilds/{}/attachments/{}", hex(guild.as_bytes()), hex(id));
        check(self.transfer("GET", &path, Some(&s.token), None, Some((sink, max)))?, &[200]).map(|_| ())
    }

    /// Stores the file of a custom emoji or sound under its hash (the server checks the hash).
    pub fn upload_expression(&mut self, s: &GuildSession, guild: &GuildId, hash: &[u8; 32], bytes: &[u8]) -> Result<()> {
        check(self.call("PUT", &format!("/v1/guilds/{}/expressions/{}", hex(guild.as_bytes()), hex(hash)), Some(&s.token), bytes)?, &[201]).map(|_| ())
    }

    /// Downloads the file of an emoji or sound and checks it against the hash the guild's record names.
    pub fn download_expression(&mut self, s: &GuildSession, guild: &GuildId, hash: &[u8; 32]) -> Result<Vec<u8>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/expressions/{}", hex(guild.as_bytes()), hex(hash)), Some(&s.token), &[])?, &[200])?;
        if cryptiom_attachments::sign_only_digest(&r.body) != *hash {
            return Err(ClientError::BadReply("the server sent a file that is not the one the guild's record names".into()));
        }
        Ok(r.body)
    }

    /// Ties an uploaded file to the message that carries it.
    pub fn bind_attachment(&mut self, s: &GuildSession, guild: &GuildId, file: &AttachmentRef, message_id: &MessageId) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, message_id.as_bytes()).build()).map_err(local)?;
        check(self.call("POST", &format!("/v1/guilds/{}/attachments/{}/bind", hex(guild.as_bytes()), hex(&file.id)), Some(&s.token), &body)?, &[200]).map(|_| ())
    }

    /// Downloads and decrypts a file. The server only ever holds ciphertext; the hash is checked before decrypting.
    pub fn download_attachment(&mut self, s: &GuildSession, guild: &GuildId, file: &AttachmentRef) -> Result<Vec<u8>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/attachments/{}", hex(guild.as_bytes()), hex(&file.id)), Some(&s.token), &[])?, &[200])?;
        cryptiom_attachments::decrypt(file, &r.body).map_err(|e| ClientError::BadReply(format!("the file is damaged: {e}")))
    }
}
