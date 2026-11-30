use cryptiom_core::{AccountRef, ChannelId, GuildId, GuildScope, Head, IssuerId, MessageId, SubjectId};
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_guild_state::GuildEvent;
use cryptiom_messaging::Receipt;
use cryptiom_storage::{AcceptOutcome, GuildStore, MAX_DELIVERY_ATTEMPTS, MessageStore, NewMessage, Outbox, OutboxItem, ReceiptDraft, Result, StoredMessage, StoreError};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::{SqliteStore, be};

fn corrupt(what: &str, e: impl std::fmt::Display) -> StoreError {
    StoreError::Corrupt(format!("{what}: {e}"))
}

fn arr<const N: usize>(b: Vec<u8>, what: &str) -> Result<[u8; N]> {
    b.try_into().map_err(|_| StoreError::Corrupt(format!("{what} has the wrong length")))
}

impl GuildStore for SqliteStore {
    fn create_guild(&self, genesis: &GuildEvent) -> Result<GuildScope> {
        let cryptiom_guild_state::EventBody::GuildCreate { guild_id, .. } = &genesis.body else {
            return Err(StoreError::Conflict("not a guild_create event"));
        };
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        tx.execute("INSERT INTO guilds (guild_id, created_at) VALUES (?1, ?2)", params![guild_id.as_bytes(), genesis.client_sent_at.as_unix_micros()]).map_err(be)?;
        tx.execute("INSERT INTO guild_events (guild_id, seq, hash, bytes) VALUES (?1, 0, ?2, ?3)", params![guild_id.as_bytes(), genesis.hash(), genesis.encode()]).map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(GuildScope::new(*guild_id))
    }

    fn append_guild_event(&self, scope: &GuildScope, ev: &GuildEvent) -> Result<()> {
        let gid = scope.guild_id();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let head: Option<(i64, Vec<u8>)> = tx
            .query_row("SELECT seq, hash FROM guild_events WHERE guild_id = ?1 ORDER BY seq DESC LIMIT 1", params![gid.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        let (seq, hash) = head.ok_or(StoreError::NotFound)?;
        if ev.seq != seq as u64 + 1 || ev.prev_hash[..] != hash[..] {
            return Err(StoreError::Conflict("event is not built on the current head"));
        }
        tx.execute("INSERT INTO guild_events (guild_id, seq, hash, bytes) VALUES (?1, ?2, ?3, ?4)", params![gid.as_bytes(), ev.seq as i64, ev.hash(), ev.encode()]).map_err(be)?;
        tx.commit().map_err(be)
    }

    fn guild_head(&self, scope: &GuildScope) -> Result<Option<Head>> {
        let conn = self.lock();
        let row: Option<(i64, Vec<u8>)> = conn
            .query_row("SELECT seq, hash FROM guild_events WHERE guild_id = ?1 ORDER BY seq DESC LIMIT 1", params![scope.guild_id().as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        row.map(|(s, h)| Ok(Head::new(s as u64, arr(h, "hash")?))).transpose()
    }

    fn guild_log(&self, scope: &GuildScope, after_seq: Option<u64>, limit: usize) -> Result<Vec<GuildEvent>> {
        let conn = self.lock();
        let from = after_seq.map_or(-1, |s| s as i64);
        let mut stmt = conn.prepare("SELECT bytes FROM guild_events WHERE guild_id = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3").map_err(be)?;
        let rows = stmt.query_map(params![scope.guild_id().as_bytes(), from, limit as i64], |r| r.get::<_, Vec<u8>>(0)).map_err(be)?;
        rows.map(|b| GuildEvent::decode(&b.map_err(be)?).map_err(|e| corrupt("guild event", e))).collect()
    }

    fn guilds(&self) -> Result<Vec<GuildId>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT guild_id FROM guilds ORDER BY guild_id").map_err(be)?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0)).map_err(be)?;
        rows.map(|b| Ok(GuildId::from_bytes(arr(b.map_err(be)?, "guild_id")?))).collect()
    }
}

impl MessageStore for SqliteStore {
    fn accept(&self, scope: &GuildScope, msg: &NewMessage<'_>, sign: &dyn Fn(&ReceiptDraft) -> Receipt) -> Result<AcceptOutcome> {
        let gid = scope.guild_id();
        let h = msg.header;
        let envelope_hash = sha256(msg.envelope);
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;

        // Idempotency on message_id.
        let existing: Option<(Vec<u8>, Vec<u8>)> = tx
            .query_row("SELECT envelope_hash, receipt FROM messages WHERE guild_id = ?1 AND message_id = ?2", params![gid.as_bytes(), h.message_id.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        if let Some((stored_hash, receipt)) = existing {
            return if stored_hash[..] == envelope_hash[..] {
                Ok(AcceptOutcome { receipt: Receipt::decode(&receipt).map_err(|e| corrupt("receipt", e))?, duplicate: true })
            } else {
                Err(StoreError::DuplicateIdConflict)
            };
        }

        // Gapless sequence and chain input, atomically with the insert.
        let state: Option<(i64, Vec<u8>)> = tx
            .query_row("SELECT last_seq, chain_hash FROM channel_state WHERE guild_id = ?1 AND channel_id = ?2", params![gid.as_bytes(), h.channel_id.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        let (last, prev_chain) = match state {
            Some((s, c)) => (s as u64, arr::<32>(c, "chain_hash")?),
            None => (0, [0; 32]),
        };
        let seq = last + 1;
        let receipt = sign(&ReceiptDraft { message_id: h.message_id, channel_id: h.channel_id, channel_seq: seq, prev_chain_hash: prev_chain });
        if receipt.channel_seq != seq || receipt.envelope_hash != envelope_hash || receipt.message_id != h.message_id {
            return Err(StoreError::Corrupt("signer returned a receipt that does not match the draft".into()));
        }

        tx.execute(
            "INSERT INTO messages (guild_id, channel_id, channel_seq, message_id, sender_issuer, sender_subject, envelope, envelope_hash, receipt)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![gid.as_bytes(), h.channel_id.as_bytes(), seq as i64, h.message_id.as_bytes(), h.sender.issuer.as_bytes(), h.sender.subject.as_bytes(), msg.envelope, envelope_hash, receipt.encode()],
        )
        .map_err(be)?;
        tx.execute(
            "INSERT INTO channel_state (guild_id, channel_id, last_seq, chain_hash) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (guild_id, channel_id) DO UPDATE SET last_seq = excluded.last_seq, chain_hash = excluded.chain_hash",
            params![gid.as_bytes(), h.channel_id.as_bytes(), seq as i64, receipt.chain_hash],
        )
        .map_err(be)?;
        tx.execute(
            "INSERT INTO outbox (guild_id, channel_id, channel_seq, message_id, guild_seq) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![gid.as_bytes(), h.channel_id.as_bytes(), seq as i64, h.message_id.as_bytes(), msg.guild_seq as i64],
        )
        .map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(AcceptOutcome { receipt, duplicate: false })
    }

    fn messages(&self, scope: &GuildScope, channel: &ChannelId, after_seq: u64, limit: usize) -> Result<Vec<StoredMessage>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT channel_seq, message_id, sender_issuer, sender_subject, envelope, envelope_hash, receipt, pinned
                 FROM messages WHERE guild_id = ?1 AND channel_id = ?2 AND channel_seq > ?3 ORDER BY channel_seq LIMIT ?4",
            )
            .map_err(be)?;
        let rows = stmt
            .query_map(params![scope.guild_id().as_bytes(), channel.as_bytes(), after_seq as i64, limit as i64], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, Option<Vec<u8>>>(4)?, r.get::<_, Vec<u8>>(5)?, r.get::<_, Vec<u8>>(6)?, r.get::<_, i64>(7)?))
            })
            .map_err(be)?;
        rows.map(|row| {
            let (seq, id, iss, sub, env, eh, receipt, pinned) = row.map_err(be)?;
            Ok(StoredMessage {
                channel_seq: seq as u64,
                message_id: MessageId::from_bytes(arr(id, "message_id")?),
                sender: AccountRef::new(IssuerId::from_bytes(arr(iss, "issuer")?), SubjectId::from_bytes(arr(sub, "subject")?)),
                envelope: env,
                envelope_hash: arr(eh, "envelope_hash")?,
                receipt: Receipt::decode(&receipt).map_err(|e| corrupt("receipt", e))?,
                pinned: pinned != 0,
            })
        })
        .collect()
    }

    fn channel_head(&self, scope: &GuildScope, channel: &ChannelId) -> Result<Head> {
        let conn = self.lock();
        let row: Option<(i64, Vec<u8>)> = conn
            .query_row("SELECT last_seq, chain_hash FROM channel_state WHERE guild_id = ?1 AND channel_id = ?2", params![scope.guild_id().as_bytes(), channel.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        match row {
            Some((s, c)) => Ok(Head::new(s as u64, arr(c, "chain_hash")?)),
            None => Ok(Head::new(0, [0; 32])),
        }
    }

    fn lookup_envelope_hash(&self, scope: &GuildScope, id: &MessageId) -> Result<Option<[u8; 32]>> {
        let conn = self.lock();
        let h: Option<Vec<u8>> = conn
            .query_row("SELECT envelope_hash FROM messages WHERE guild_id = ?1 AND message_id = ?2", params![scope.guild_id().as_bytes(), id.as_bytes()], |r| r.get(0))
            .optional()
            .map_err(be)?;
        h.map(|b| arr(b, "envelope_hash")).transpose()
    }

    fn lookup_author(&self, scope: &GuildScope, id: &[u8; 16]) -> Result<Option<AccountRef>> {
        let conn = self.lock();
        let row: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row("SELECT sender_issuer, sender_subject FROM messages WHERE guild_id = ?1 AND message_id = ?2", params![scope.guild_id().as_bytes(), id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        row.map(|(i, s)| Ok(AccountRef::new(IssuerId::from_bytes(arr(i, "issuer")?), SubjectId::from_bytes(arr(s, "subject")?)))).transpose()
    }

    fn tombstone(&self, scope: &GuildScope, id: &[u8; 16]) -> Result<bool> {
        let conn = self.lock();
        let n = conn.execute("UPDATE messages SET envelope = NULL WHERE guild_id = ?1 AND message_id = ?2 AND envelope IS NOT NULL", params![scope.guild_id().as_bytes(), id]).map_err(be)?;
        Ok(n > 0)
    }

    fn set_pinned(&self, scope: &GuildScope, id: &[u8; 16], pinned: bool) -> Result<bool> {
        let conn = self.lock();
        let n = conn.execute("UPDATE messages SET pinned = ?3 WHERE guild_id = ?1 AND message_id = ?2", params![scope.guild_id().as_bytes(), id, pinned as i64]).map_err(be)?;
        Ok(n > 0)
    }
}

impl Outbox for SqliteStore {
    fn claim(&self, limit: usize, now_micros: i64, lease_secs: u32) -> Result<Vec<OutboxItem>> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let items = {
            let mut stmt = tx
                .prepare(
                    "SELECT id, guild_id, channel_id, channel_seq, message_id, guild_seq, attempts FROM outbox
                     WHERE state = 0 AND next_attempt_at <= ?1 AND lease_until <= ?1 ORDER BY id LIMIT ?2",
                )
                .map_err(be)?;
            let rows = stmt.query_map(params![now_micros, limit as i64], row_to_item).map_err(be)?;
            rows.collect::<std::result::Result<Vec<_>, _>>().map_err(be)?
        };
        let lease_until = now_micros + lease_secs as i64 * 1_000_000;
        for i in &items {
            tx.execute("UPDATE outbox SET lease_until = ?2 WHERE id = ?1", params![i.id, lease_until]).map_err(be)?;
        }
        tx.commit().map_err(be)?;
        Ok(items)
    }

    fn complete(&self, id: i64) -> Result<()> {
        let n = self.lock().execute("UPDATE outbox SET state = 1 WHERE id = ?1", params![id]).map_err(be)?;
        if n == 0 { Err(StoreError::NotFound) } else { Ok(()) }
    }

    fn fail(&self, id: i64, now_micros: i64) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let attempts: i64 = tx.query_row("SELECT attempts FROM outbox WHERE id = ?1", params![id], |r| r.get(0)).optional().map_err(be)?.ok_or(StoreError::NotFound)?;
        let attempts = attempts as u32 + 1;
        let dead = attempts >= MAX_DELIVERY_ATTEMPTS;
        let next = now_micros + (1i64 << attempts.min(30)) * 1_000_000;
        tx.execute("UPDATE outbox SET attempts = ?2, state = ?3, next_attempt_at = ?4, lease_until = 0 WHERE id = ?1", params![id, attempts, if dead { 2 } else { 0 }, next]).map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(dead)
    }

    fn dead_letters(&self) -> Result<Vec<OutboxItem>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT id, guild_id, channel_id, channel_seq, message_id, guild_seq, attempts FROM outbox WHERE state = 2 ORDER BY id").map_err(be)?;
        let rows = stmt.query_map([], row_to_item).map_err(be)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(be)
    }
}

fn row_to_item(r: &rusqlite::Row<'_>) -> rusqlite::Result<OutboxItem> {
    let b16 = |i: usize| -> rusqlite::Result<[u8; 16]> {
        let v: Vec<u8> = r.get(i)?;
        v.try_into().map_err(|_| rusqlite::Error::InvalidQuery)
    };
    Ok(OutboxItem {
        id: r.get(0)?,
        guild: GuildId::from_bytes(b16(1)?),
        channel: ChannelId::from_bytes(b16(2)?),
        channel_seq: r.get::<_, i64>(3)? as u64,
        message_id: MessageId::from_bytes(b16(4)?),
        guild_seq: r.get::<_, i64>(5)? as u64,
        attempts: r.get::<_, i64>(6)? as u32,
    })
}
