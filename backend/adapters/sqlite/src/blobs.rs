use cryptiom_sql as sql;
use cryptiom_core::{AccountRef, ChannelId, GuildScope, IssuerId, MessageId, SubjectId, UtcMicros};
use cryptiom_storage::{BlobMeta, BlobStore, BlobWrite, EpochStore, ReportRecord, ReportStore, Result, StoreError, WebhookPost, WebhookStore};
use rusqlite::{OptionalExtension, params};

use crate::{SqliteStore, be};

fn arr<const N: usize>(b: Vec<u8>) -> Result<[u8; N]> {
    b.try_into().map_err(|_| StoreError::Corrupt("wrong-length id".into()))
}

use cryptiom_constants::backend::adapters_sqlite::blobs::PIECE;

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
            sql::blobs::PUT_BLOB_STREAM,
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
                sql::blobs::PUT_BLOB,
                params![scope.guild_id().as_bytes(), m.id, m.channel.as_bytes(), m.uploader.issuer.as_bytes(), m.uploader.subject.as_bytes(), bytes.len() as i64, m.created_at.as_unix_micros(), bytes],
            )
            .map_err(be)?;
        Ok(())
    }

    fn blob_meta(&self, scope: &GuildScope, id: &[u8; 32]) -> Result<Option<BlobMeta>> {
        let row = self
            .lock()
            .query_row(sql::blobs::BLOB_META, params![scope.guild_id().as_bytes(), id], |r| {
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
        self.lock().query_row(sql::blobs::BLOB_BYTES, params![scope.guild_id().as_bytes(), id], |r| r.get(0)).optional().map_err(be)
    }

    fn bind_blob(&self, scope: &GuildScope, id: &[u8; 32], message: &MessageId) -> Result<bool> {
        let n = self.lock().execute(sql::blobs::BIND_BLOB, params![scope.guild_id().as_bytes(), id, message.as_bytes()]).map_err(be)?;
        Ok(n > 0)
    }

    fn delete_blobs_for_message(&self, scope: &GuildScope, message: &MessageId) -> Result<usize> {
        let gone: Vec<(Vec<u8>, Vec<u8>)> = {
            let conn = self.lock();
            let mut stmt = conn.prepare(sql::blobs::DELETE_BLOBS_FOR_MESSAGE).map_err(be)?;
            stmt.query_map(params![scope.guild_id().as_bytes(), message.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?))).map_err(be)?.collect::<rusqlite::Result<_>>().map_err(be)?
        };
        self.remove_blob_files(&gone);
        Ok(gone.len())
    }

    fn sweep_unbound(&self, before: UtcMicros) -> Result<usize> {
        let gone: Vec<(Vec<u8>, Vec<u8>)> = {
            let conn = self.lock();
            let mut stmt = conn.prepare(sql::blobs::SWEEP_UNBOUND).map_err(be)?;
            stmt.query_map(params![before.as_unix_micros()], |r| Ok((r.get(0)?, r.get(1)?))).map_err(be)?.collect::<rusqlite::Result<_>>().map_err(be)?
        };
        self.remove_blob_files(&gone);
        Ok(gone.len())
    }

    fn list_blobs(&self, scope: &GuildScope, after: Option<[u8; 32]>, limit: usize) -> Result<Vec<BlobMeta>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(sql::blobs::LIST_BLOBS)
            .map_err(be)?;
        let from = after.unwrap_or([0; 32]);
        let rows = stmt
            .query_map(params![scope.guild_id().as_bytes(), from, limit as i64], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, i64>(4)?, r.get::<_, Option<Vec<u8>>>(5)?, r.get::<_, i64>(6)?))
            })
            .map_err(be)?;
        rows.map(|row| {
            let (id, c, i, s, len, msg, at) = row.map_err(be)?;
            Ok(BlobMeta {
                id: arr(id)?,
                channel: ChannelId::from_bytes(arr(c)?),
                uploader: AccountRef::new(IssuerId::from_bytes(arr(i)?), SubjectId::from_bytes(arr(s)?)),
                len: len as u64,
                message: msg.map(|m| arr(m).map(MessageId::from_bytes)).transpose()?,
                created_at: UtcMicros::from_unix_micros(at),
            })
        })
        .collect()
    }

    fn uploaded_bytes_since(&self, uploader: &AccountRef, since: UtcMicros) -> Result<u64> {
        let n: i64 = self
            .lock()
            .query_row(sql::blobs::UPLOADED_BYTES_SINCE, params![uploader.issuer.as_bytes(), uploader.subject.as_bytes(), since.as_unix_micros()], |r| r.get(0))
            .map_err(be)?;
        Ok(n as u64)
    }
}

impl ReportStore for SqliteStore {
    fn put_report(&self, scope: &GuildScope, r: &ReportRecord) -> Result<()> {
        self.lock()
            .execute(
                sql::blobs::PUT_REPORT,
                params![scope.guild_id().as_bytes(), r.id, r.destination, r.reporter.issuer.as_bytes(), r.reporter.subject.as_bytes(), r.enc, r.ciphertext, r.created_at.as_unix_micros()],
            )
            .map_err(be)?;
        Ok(())
    }

    fn reports(&self, scope: &GuildScope, destination: u8, limit: usize) -> Result<Vec<ReportRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(sql::blobs::REPORTS).map_err(be)?;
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
        Ok(self.lock().execute(sql::blobs::DELETE_REPORT, params![scope.guild_id().as_bytes(), id]).map_err(be)? > 0)
    }
}

impl EpochStore for SqliteStore {
    fn put_epoch_record(&self, scope: &GuildScope, channel: &ChannelId, epoch: u64, bytes: &[u8]) -> Result<bool> {
        let n = self.lock().execute(sql::blobs::PUT_EPOCH_RECORD, params![scope.guild_id().as_bytes(), channel.as_bytes(), epoch as i64, bytes]).map_err(be)?;
        Ok(n > 0)
    }

    fn epoch_record(&self, scope: &GuildScope, channel: &ChannelId, epoch: u64) -> Result<Option<Vec<u8>>> {
        self.lock().query_row(sql::blobs::EPOCH_RECORD, params![scope.guild_id().as_bytes(), channel.as_bytes(), epoch as i64], |r| r.get(0)).optional().map_err(be)
    }

    fn latest_epoch(&self, scope: &GuildScope, channel: &ChannelId) -> Result<Option<u64>> {
        let n: Option<i64> = self.lock().query_row(sql::blobs::LATEST_EPOCH, params![scope.guild_id().as_bytes(), channel.as_bytes()], |r| r.get(0)).map_err(be)?;
        Ok(n.map(|v| v as u64))
    }

    fn put_group_info(&self, scope: &GuildScope, channel: &ChannelId, epoch: u64, bytes: &[u8]) -> Result<bool> {
        let n = self.lock().execute(sql::blobs::PUT_GROUP_INFO, params![scope.guild_id().as_bytes(), channel.as_bytes(), epoch as i64, bytes]).map_err(be)?;
        Ok(n > 0)
    }

    fn latest_group_info(&self, scope: &GuildScope, channel: &ChannelId) -> Result<Option<(u64, Vec<u8>)>> {
        let row: Option<(i64, Vec<u8>)> = self
            .lock()
            .query_row(sql::blobs::LATEST_GROUP_INFO, params![scope.guild_id().as_bytes(), channel.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        Ok(row.map(|(e, b)| (e as u64, b)))
    }

    fn append_mls_message(&self, scope: &GuildScope, channel: &ChannelId, bytes: &[u8]) -> Result<u64> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(be)?;
        let next: i64 = tx.query_row(sql::blobs::APPEND_MLS_MESSAGE, params![scope.guild_id().as_bytes(), channel.as_bytes()], |r| r.get(0)).map_err(be)?;
        tx.execute(sql::blobs::APPEND_MLS_MESSAGE_INSERT_MLS_MESSAGES, params![scope.guild_id().as_bytes(), channel.as_bytes(), next, bytes]).map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(next as u64)
    }

    fn mls_messages(&self, scope: &GuildScope, channel: &ChannelId, after: u64, limit: usize) -> Result<Vec<(u64, Vec<u8>)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(sql::blobs::MLS_MESSAGES).map_err(be)?;
        let rows = stmt.query_map(params![scope.guild_id().as_bytes(), channel.as_bytes(), after as i64, limit as i64], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))).map_err(be)?.collect::<rusqlite::Result<Vec<_>>>().map_err(be)?;
        Ok(rows)
    }
}

impl WebhookStore for SqliteStore {
    fn put_webhook_post(&self, scope: &GuildScope, channel: &ChannelId, webhook: &[u8; 16], text: &str, at: UtcMicros) -> Result<u64> {
        let conn = self.lock();
        let next: i64 = conn
            .query_row(sql::blobs::PUT_WEBHOOK_POST, params![scope.guild_id().as_bytes(), channel.as_bytes()], |r| r.get(0))
            .map_err(be)?;
        conn.execute(
            sql::blobs::PUT_WEBHOOK_POST_INSERT_WEBHOOK_POSTS,
            params![scope.guild_id().as_bytes(), channel.as_bytes(), next, webhook, text, at.as_unix_micros()],
        )
        .map_err(be)?;
        Ok(next as u64)
    }

    fn webhook_posts(&self, scope: &GuildScope, channel: &ChannelId, after: u64, limit: usize) -> Result<Vec<WebhookPost>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(sql::blobs::WEBHOOK_POSTS)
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
