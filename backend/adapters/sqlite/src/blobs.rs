use cryptiom_core::{AccountRef, ChannelId, GuildScope, IssuerId, MessageId, SubjectId, UtcMicros};
use cryptiom_storage::{BlobMeta, BlobStore, BlobWrite, EpochStore, ReportRecord, ReportStore, Result, StoreError, WebhookPost, WebhookStore};
use rusqlite::{OptionalExtension, params};

use crate::{SqliteStore, be};

fn arr<const N: usize>(b: Vec<u8>) -> Result<[u8; N]> {
    b.try_into().map_err(|_| StoreError::Corrupt("wrong-length id".into()))
}

/// The largest piece read from an upload at a time.
const PIECE: usize = 64 * 1024;

impl SqliteStore {
    /// Where the file of a blob is (or would be): one folder per guild.
    fn blob_path(&self, guild: &[u8], id: &[u8; 32]) -> std::path::PathBuf {
        self.blob_dir.join(cryptiom_core::hex::encode(guild)).join(cryptiom_core::hex::encode(id))
    }

    /// Deletes the files of blobs whose rows were just removed.
    fn remove_blob_files(&self, gone: &[(Vec<u8>, Vec<u8>)]) {
        for (guild, id) in gone {
            if let Ok(id) = <[u8; 32]>::try_from(id.as_slice()) {
                let _ = std::fs::remove_file(self.blob_path(guild, &id));
            }
        }
    }
}

impl BlobStore for SqliteStore {
    fn put_blob_stream(&self, scope: &GuildScope, m: &BlobMeta, source: &mut dyn std::io::Read) -> Result<BlobWrite> {
        use std::io::Write;
        let io = |e: std::io::Error| StoreError::Backend(e.to_string());
        let guild = scope.guild_id();
        let path = self.blob_path(guild.as_bytes(), &m.id);
        let dir = path.parent().ok_or_else(|| StoreError::Backend("no folder for the file".into()))?;
        std::fs::create_dir_all(dir).map_err(io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        // Written under a temporary name and moved into place only once it is known to be right: nothing half-written is ever served.
        let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(io)?;
        let mut hash = cryptiom_crypto_suite::hash::Sha256Stream::new();
        let (mut total, mut piece) = (0u64, vec![0u8; PIECE]);
        loop {
            let n = source.read(&mut piece).map_err(io)?;
            let Some(got) = piece.get(..n).filter(|g| !g.is_empty()) else { break };
            total += got.len() as u64;
            if total > m.len {
                return Ok(BlobWrite::WrongLength);
            }
            hash.update(got);
            tmp.write_all(got).map_err(io)?;
        }
        if total != m.len {
            return Ok(BlobWrite::WrongLength);
        }
        if !cryptiom_crypto_suite::kdf::ct_eq(&hash.finish(), &m.id) {
            return Ok(BlobWrite::WrongHash);
        }
        tmp.as_file().sync_all().map_err(io)?;
        tmp.persist(&path).map_err(|e| io(e.error))?;
        let inserted = self.lock().execute(
            "INSERT OR IGNORE INTO blobs (guild_id, id, channel_id, uploader_issuer, uploader_subject, len, message_id, created_at, bytes) VALUES (?1,?2,?3,?4,?5,?6,NULL,?7,x'')",
            params![guild.as_bytes(), m.id, m.channel.as_bytes(), m.uploader.issuer.as_bytes(), m.uploader.subject.as_bytes(), m.len as i64, m.created_at.as_unix_micros()],
        );
        if let Err(e) = inserted {
            let _ = std::fs::remove_file(&path);
            return Err(be(e));
        }
        Ok(BlobWrite::Stored)
    }

    fn open_blob(&self, scope: &GuildScope, id: &[u8; 32]) -> Result<Option<std::fs::File>> {
        match std::fs::File::open(self.blob_path(scope.guild_id().as_bytes(), id)) {
            Ok(f) => Ok(Some(f)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StoreError::Backend(e.to_string())),
        }
    }

    fn put_blob(&self, scope: &GuildScope, m: &BlobMeta, bytes: &[u8]) -> Result<()> {
        self.lock()
            .execute(
                "INSERT OR IGNORE INTO blobs (guild_id, id, channel_id, uploader_issuer, uploader_subject, len, message_id, created_at, bytes) VALUES (?1,?2,?3,?4,?5,?6,NULL,?7,?8)",
                params![scope.guild_id().as_bytes(), m.id, m.channel.as_bytes(), m.uploader.issuer.as_bytes(), m.uploader.subject.as_bytes(), bytes.len() as i64, m.created_at.as_unix_micros(), bytes],
            )
            .map_err(be)?;
        Ok(())
    }

    fn blob_meta(&self, scope: &GuildScope, id: &[u8; 32]) -> Result<Option<BlobMeta>> {
        let row = self
            .lock()
            .query_row("SELECT channel_id, uploader_issuer, uploader_subject, len, message_id, created_at FROM blobs WHERE guild_id = ?1 AND id = ?2", params![scope.guild_id().as_bytes(), id], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, i64>(3)?, r.get::<_, Option<Vec<u8>>>(4)?, r.get::<_, i64>(5)?))
            })
            .optional()
            .map_err(be)?;
        row.map(|(c, i, s, len, msg, at)| {
            Ok(BlobMeta {
                id: *id,
                channel: ChannelId::from_bytes(arr(c)?),
                uploader: AccountRef::new(IssuerId::from_bytes(arr(i)?), SubjectId::from_bytes(arr(s)?)),
                len: len as u64,
                message: msg.map(|m| arr(m).map(MessageId::from_bytes)).transpose()?,
                created_at: UtcMicros::from_unix_micros(at),
            })
        })
        .transpose()
    }

    fn blob_bytes(&self, scope: &GuildScope, id: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        if let Some(mut file) = self.open_blob(scope, id)? {
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut file, &mut bytes).map_err(|e| StoreError::Backend(e.to_string()))?;
            return Ok(Some(bytes));
        }
        self.lock().query_row("SELECT bytes FROM blobs WHERE guild_id = ?1 AND id = ?2", params![scope.guild_id().as_bytes(), id], |r| r.get(0)).optional().map_err(be)
    }

    fn bind_blob(&self, scope: &GuildScope, id: &[u8; 32], message: &MessageId) -> Result<bool> {
        let n = self.lock().execute("UPDATE blobs SET message_id = ?3 WHERE guild_id = ?1 AND id = ?2 AND message_id IS NULL", params![scope.guild_id().as_bytes(), id, message.as_bytes()]).map_err(be)?;
        Ok(n > 0)
    }

    fn delete_blobs_for_message(&self, scope: &GuildScope, message: &MessageId) -> Result<usize> {
        let gone: Vec<(Vec<u8>, Vec<u8>)> = {
            let conn = self.lock();
            let mut stmt = conn.prepare("DELETE FROM blobs WHERE guild_id = ?1 AND message_id = ?2 RETURNING guild_id, id").map_err(be)?;
            stmt.query_map(params![scope.guild_id().as_bytes(), message.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?))).map_err(be)?.collect::<rusqlite::Result<_>>().map_err(be)?
        };
        self.remove_blob_files(&gone);
        Ok(gone.len())
    }

    fn sweep_unbound(&self, before: UtcMicros) -> Result<usize> {
        let gone: Vec<(Vec<u8>, Vec<u8>)> = {
            let conn = self.lock();
            let mut stmt = conn.prepare("DELETE FROM blobs WHERE message_id IS NULL AND created_at < ?1 RETURNING guild_id, id").map_err(be)?;
            stmt.query_map(params![before.as_unix_micros()], |r| Ok((r.get(0)?, r.get(1)?))).map_err(be)?.collect::<rusqlite::Result<_>>().map_err(be)?
        };
        self.remove_blob_files(&gone);
        Ok(gone.len())
    }

    fn uploaded_bytes_since(&self, uploader: &AccountRef, since: UtcMicros) -> Result<u64> {
        let n: i64 = self
            .lock()
            .query_row("SELECT COALESCE(SUM(len), 0) FROM blobs WHERE uploader_issuer = ?1 AND uploader_subject = ?2 AND created_at >= ?3", params![uploader.issuer.as_bytes(), uploader.subject.as_bytes(), since.as_unix_micros()], |r| r.get(0))
            .map_err(be)?;
        Ok(n as u64)
    }
}

impl ReportStore for SqliteStore {
    fn put_report(&self, scope: &GuildScope, r: &ReportRecord) -> Result<()> {
        self.lock()
            .execute(
                "INSERT INTO reports (guild_id, id, destination, reporter_issuer, reporter_subject, enc, ciphertext, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![scope.guild_id().as_bytes(), r.id, r.destination, r.reporter.issuer.as_bytes(), r.reporter.subject.as_bytes(), r.enc, r.ciphertext, r.created_at.as_unix_micros()],
            )
            .map_err(be)?;
        Ok(())
    }

    fn reports(&self, scope: &GuildScope, destination: u8, limit: usize) -> Result<Vec<ReportRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT id, reporter_issuer, reporter_subject, enc, ciphertext, created_at FROM reports WHERE guild_id = ?1 AND destination = ?2 ORDER BY created_at, id LIMIT ?3").map_err(be)?;
        let rows = stmt
            .query_map(params![scope.guild_id().as_bytes(), destination, limit as i64], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, Vec<u8>>(4)?, r.get::<_, i64>(5)?)))
            .map_err(be)?;
        rows.map(|row| {
            let (id, i, s, enc, ct, at) = row.map_err(be)?;
            Ok(ReportRecord { id: arr(id)?, destination, reporter: AccountRef::new(IssuerId::from_bytes(arr(i)?), SubjectId::from_bytes(arr(s)?)), enc: arr(enc)?, ciphertext: ct, created_at: UtcMicros::from_unix_micros(at) })
        })
        .collect()
    }

    fn delete_report(&self, scope: &GuildScope, id: &[u8; 16]) -> Result<bool> {
        Ok(self.lock().execute("DELETE FROM reports WHERE guild_id = ?1 AND id = ?2", params![scope.guild_id().as_bytes(), id]).map_err(be)? > 0)
    }
}

impl EpochStore for SqliteStore {
    fn put_epoch_record(&self, scope: &GuildScope, channel: &ChannelId, epoch: u64, bytes: &[u8]) -> Result<bool> {
        let n = self.lock().execute("INSERT OR IGNORE INTO epoch_records (guild_id, channel_id, epoch, bytes) VALUES (?1, ?2, ?3, ?4)", params![scope.guild_id().as_bytes(), channel.as_bytes(), epoch as i64, bytes]).map_err(be)?;
        Ok(n > 0)
    }

    fn epoch_record(&self, scope: &GuildScope, channel: &ChannelId, epoch: u64) -> Result<Option<Vec<u8>>> {
        self.lock().query_row("SELECT bytes FROM epoch_records WHERE guild_id = ?1 AND channel_id = ?2 AND epoch = ?3", params![scope.guild_id().as_bytes(), channel.as_bytes(), epoch as i64], |r| r.get(0)).optional().map_err(be)
    }

    fn latest_epoch(&self, scope: &GuildScope, channel: &ChannelId) -> Result<Option<u64>> {
        let n: Option<i64> = self.lock().query_row("SELECT MAX(epoch) FROM epoch_records WHERE guild_id = ?1 AND channel_id = ?2", params![scope.guild_id().as_bytes(), channel.as_bytes()], |r| r.get(0)).map_err(be)?;
        Ok(n.map(|v| v as u64))
    }

    fn put_group_info(&self, scope: &GuildScope, channel: &ChannelId, epoch: u64, bytes: &[u8]) -> Result<bool> {
        let n = self.lock().execute("INSERT OR IGNORE INTO mls_group_info (guild_id, channel_id, epoch, bytes) VALUES (?1, ?2, ?3, ?4)", params![scope.guild_id().as_bytes(), channel.as_bytes(), epoch as i64, bytes]).map_err(be)?;
        Ok(n > 0)
    }

    fn latest_group_info(&self, scope: &GuildScope, channel: &ChannelId) -> Result<Option<(u64, Vec<u8>)>> {
        let row: Option<(i64, Vec<u8>)> = self
            .lock()
            .query_row("SELECT epoch, bytes FROM mls_group_info WHERE guild_id = ?1 AND channel_id = ?2 ORDER BY epoch DESC LIMIT 1", params![scope.guild_id().as_bytes(), channel.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        Ok(row.map(|(e, b)| (e as u64, b)))
    }

    fn append_mls_message(&self, scope: &GuildScope, channel: &ChannelId, bytes: &[u8]) -> Result<u64> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(be)?;
        let next: i64 = tx.query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM mls_messages WHERE guild_id = ?1 AND channel_id = ?2", params![scope.guild_id().as_bytes(), channel.as_bytes()], |r| r.get(0)).map_err(be)?;
        tx.execute("INSERT INTO mls_messages (guild_id, channel_id, seq, bytes) VALUES (?1, ?2, ?3, ?4)", params![scope.guild_id().as_bytes(), channel.as_bytes(), next, bytes]).map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(next as u64)
    }

    fn mls_messages(&self, scope: &GuildScope, channel: &ChannelId, after: u64, limit: usize) -> Result<Vec<(u64, Vec<u8>)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT seq, bytes FROM mls_messages WHERE guild_id = ?1 AND channel_id = ?2 AND seq > ?3 ORDER BY seq LIMIT ?4").map_err(be)?;
        let rows = stmt.query_map(params![scope.guild_id().as_bytes(), channel.as_bytes(), after as i64, limit as i64], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))).map_err(be)?.collect::<rusqlite::Result<Vec<_>>>().map_err(be)?;
        Ok(rows)
    }
}

impl WebhookStore for SqliteStore {
    fn put_webhook_post(&self, scope: &GuildScope, channel: &ChannelId, webhook: &[u8; 16], text: &str, at: UtcMicros) -> Result<u64> {
        let conn = self.lock();
        let next: i64 = conn
            .query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM webhook_posts WHERE guild_id = ?1 AND channel_id = ?2", params![scope.guild_id().as_bytes(), channel.as_bytes()], |r| r.get(0))
            .map_err(be)?;
        conn.execute(
            "INSERT INTO webhook_posts (guild_id, channel_id, seq, webhook_id, text, created_at) VALUES (?1,?2,?3,?4,?5,?6)",
            params![scope.guild_id().as_bytes(), channel.as_bytes(), next, webhook, text, at.as_unix_micros()],
        )
        .map_err(be)?;
        Ok(next as u64)
    }

    fn webhook_posts(&self, scope: &GuildScope, channel: &ChannelId, after: u64, limit: usize) -> Result<Vec<WebhookPost>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT seq, webhook_id, text, created_at FROM webhook_posts WHERE guild_id = ?1 AND channel_id = ?2 AND seq > ?3 ORDER BY seq LIMIT ?4")
            .map_err(be)?;
        let rows = stmt
            .query_map(params![scope.guild_id().as_bytes(), channel.as_bytes(), after as i64, limit as i64], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)))
            .map_err(be)?;
        rows.map(|row| {
            let (seq, id, text, at) = row.map_err(be)?;
            Ok(WebhookPost { seq: seq as u64, webhook: arr(id)?, text, created_at: UtcMicros::from_unix_micros(at) })
        })
        .collect()
    }
}
