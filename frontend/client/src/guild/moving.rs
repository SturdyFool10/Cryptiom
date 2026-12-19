//! Moving a guild: reading it out of one server and putting it into another (Administrators only; the old server keeps answering after the guild has moved).

use cryptiom_messaging::{MovedBlob, TransferItem, TransferPage};

use super::*;

impl<T: Transport> GuildServer<T> {
    /// One page of what the guild is made of, from `cursor` (empty for the start).
    pub fn export_page(&mut self, s: &GuildSession, guild: &GuildId, cursor: &[u8]) -> Result<TransferPage> {
        let at = if cursor.is_empty() { String::new() } else { format!("?cursor={}", hex(cursor)) };
        let r = check(self.call("GET", &format!("/v1/guilds/{}/export{at}", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200])?;
        TransferPage::decode(&r.body).map_err(|e| ClientError::BadReply(format!("the server's export is damaged: {e}")))
    }

    /// A file of the guild straight into `sink`, at most `max` bytes.
    pub fn export_file(&mut self, s: &GuildSession, guild: &GuildId, id: &[u8; 32], sink: &mut dyn std::io::Write, max: u64) -> Result<()> {
        let path = format!("/v1/guilds/{}/export/files/{}", hex(guild.as_bytes()), hex(id));
        check(self.transfer("GET", &path, Some(&s.token), None, Some((sink, max)))?, &[200]).map(|_| ())
    }

    /// Hands a new server the guild's log, which it replays; it must be sent by someone who holds Administrator in the guild.
    pub fn import_begin(&mut self, s: &GuildSession, log: &[GuildEvent]) -> Result<Head> {
        let body = cbor::encode(&Value::Array(log.iter().map(|e| Value::Bytes(e.encode())).collect())).map_err(local)?;
        let r = check(self.call("POST", "/v1/import", Some(&s.token), &body)?, &[200])?;
        let v = dec(&r.body)?;
        Ok(Head::new(v.get(0).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply("head".into()))?, v.get(1).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("head".into()))?))
    }

    /// Hands a new server one page of an export, as it was read.
    pub fn import_page(&mut self, s: &GuildSession, guild: &GuildId, page: &TransferPage) -> Result<()> {
        check(self.call("POST", &format!("/v1/guilds/{}/import", hex(guild.as_bytes())), Some(&s.token), &page.encode())?, &[200]).map(|_| ())
    }

    /// Hands a new server a file, read from `source` (`blob.len` bytes).
    pub fn import_file(&mut self, s: &GuildSession, guild: &GuildId, blob: &MovedBlob, source: &mut dyn std::io::Read) -> Result<()> {
        let record = TransferPage { items: vec![TransferItem::Blob(blob.clone())], next: None }.encode();
        let path = format!("/v1/guilds/{}/import/files/{}?record={}", hex(guild.as_bytes()), hex(&blob.id), hex(&record));
        check(self.transfer("PUT", &path, Some(&s.token), Some((blob.len, source)), None)?, &[201]).map(|_| ())
    }
}
