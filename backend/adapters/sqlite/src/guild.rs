use cryptiom_sql as sql;
use cryptiom_core::{AccountRef, ChannelId, GuildId, GuildScope, Head, IssuerId, MessageId, SubjectId};
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_guild_state::GuildEvent;
use cryptiom_messaging::Receipt;
use cryptiom_storage::{AcceptOutcome, GuildStore, MAX_DELIVERY_ATTEMPTS, MessageLife, MessageStore, NewMessage, Outbox, OutboxItem, ReceiptDraft, Result, StoredMessage, StoreError};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::{SqliteStore, be};

fn corrupt(what: &str, e: impl std::fmt::Display) -> StoreError {
    StoreError::Corrupt(format!("{what}: {e}"))
}

fn arr<const N: usize>(b: Vec<u8>, what: &str) -> Result<[u8; N]> {
    b.try_into().map_err(|_| StoreError::Corrupt(format!("{what} has the wrong length")))
}

impl SqliteStore {
    /// Runs one of the queries that list messages (`?3` is the position it starts from, `?4` how many) and reads the rows.
    fn message_rows(&self, query: &str, scope: &GuildScope, channel: &ChannelId, from_seq: u64, limit: usize) -> Result<Vec<StoredMessage>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(query).map_err(be)?; // sql-static: only ever one of the `cryptiom-sql` message queries
        let rows = stmt
            .query_map(params![scope.guild_id().as_bytes(), channel.as_bytes(), from_seq as i64, limit as i64], |r| {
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
}

impl GuildStore for SqliteStore {
    fn create_guild(&self, genesis: &GuildEvent) -> Result<GuildScope> {
        let cryptiom_guild_state::EventBody::GuildCreate { guild_id, .. } = &genesis.body else {
            return Err(StoreError::Conflict("not a guild_create event"));
        };
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        tx.execute(sql::guild::CREATE_GUILD, params![guild_id.as_bytes(), genesis.client_sent_at.as_unix_micros()]).map_err(be)?;
        tx.execute(sql::guild::CREATE_GUILD_INSERT_GUILD_EVENTS, params![guild_id.as_bytes(), genesis.hash(), genesis.encode()]).map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(GuildScope::new(*guild_id))
    }

    fn append_guild_event(&self, scope: &GuildScope, ev: &GuildEvent) -> Result<()> {
        let gid = scope.guild_id();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let head: Option<(i64, Vec<u8>)> = tx
            .query_row(sql::guild::APPEND_GUILD_EVENT, params![gid.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        let (seq, hash) = head.ok_or(StoreError::NotFound)?;
        if ev.seq != seq as u64 + 1 || ev.prev_hash[..] != hash[..] {
            return Err(StoreError::Conflict("event is not built on the current head"));
        }
        tx.execute(sql::guild::APPEND_GUILD_EVENT_INSERT_GUILD_EVENTS, params![gid.as_bytes(), ev.seq as i64, ev.hash(), ev.encode()]).map_err(be)?;
        tx.commit().map_err(be)
    }

    fn guild_head(&self, scope: &GuildScope) -> Result<Option<Head>> {
        let conn = self.lock();
        let row: Option<(i64, Vec<u8>)> = conn
            .query_row(sql::guild::APPEND_GUILD_EVENT, params![scope.guild_id().as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        row.map(|(s, h)| Ok(Head::new(s as u64, arr(h, "hash")?))).transpose()
    }

    fn guild_log(&self, scope: &GuildScope, after_seq: Option<u64>, limit: usize) -> Result<Vec<GuildEvent>> {
        let conn = self.lock();
        let from = after_seq.map_or(-1, |s| s as i64);
        let mut stmt = conn.prepare(sql::guild::GUILD_LOG).map_err(be)?;
        let rows = stmt.query_map(params![scope.guild_id().as_bytes(), from, limit as i64], |r| r.get::<_, Vec<u8>>(0)).map_err(be)?;
        rows.map(|b| GuildEvent::decode(&b.map_err(be)?).map_err(|e| corrupt("guild event", e))).collect()
    }

    fn guilds(&self) -> Result<Vec<GuildId>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(sql::guild::GUILDS).map_err(be)?;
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
            .query_row(sql::guild::ACCEPT, params![gid.as_bytes(), h.message_id.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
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
            .query_row(sql::guild::ACCEPT_SELECT_CHANNEL_STATE, params![gid.as_bytes(), h.channel_id.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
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
            sql::guild::ACCEPT_INSERT_MESSAGES,
            params![gid.as_bytes(), h.channel_id.as_bytes(), seq as i64, h.message_id.as_bytes(), h.sender.issuer.as_bytes(), h.sender.subject.as_bytes(), msg.envelope, envelope_hash, receipt.encode()],
        )
        .map_err(be)?;
        tx.execute(
            sql::guild::ACCEPT_INSERT_CHANNEL_STATE,
            params![gid.as_bytes(), h.channel_id.as_bytes(), seq as i64, receipt.chain_hash],
        )
        .map_err(be)?;
        tx.execute(
            sql::guild::ACCEPT_INSERT_OUTBOX,
            params![gid.as_bytes(), h.channel_id.as_bytes(), seq as i64, h.message_id.as_bytes(), msg.guild_seq as i64],
        )
        .map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(AcceptOutcome { receipt, duplicate: false })
    }

    fn messages(&self, scope: &GuildScope, channel: &ChannelId, after_seq: u64, limit: usize) -> Result<Vec<StoredMessage>> {
        self.message_rows(sql::guild::MESSAGES, scope, channel, after_seq, limit)
    }

    fn messages_before(&self, scope: &GuildScope, channel: &ChannelId, before_seq: u64, limit: usize) -> Result<Vec<StoredMessage>> {
        self.message_rows(sql::guild::MESSAGES_BEFORE, scope, channel, before_seq, limit)
    }

    fn live_messages(&self, scope: &GuildScope, channel: &ChannelId, after_seq: u64, limit: usize) -> Result<Vec<MessageLife>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(sql::guild::LIVE_MESSAGES).map_err(be)?;
        let rows = stmt
            .query_map(params![scope.guild_id().as_bytes(), channel.as_bytes(), after_seq as i64, limit as i64], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, i64>(3)?, r.get::<_, Option<i64>>(4)?, r.get::<_, Option<i64>>(5)?)))
            .map_err(be)?;
        rows.map(|row| {
            let (seq, id, receipt, pinned, started, factor) = row.map_err(be)?;
            Ok(MessageLife {
                channel_seq: seq as u64,
                message_id: MessageId::from_bytes(arr(id, "message_id")?),
                accepted_at: Receipt::decode(&receipt).map_err(|e| corrupt("receipt", e))?.server_accepted_at,
                pinned: pinned != 0,
                restarted_at: started.map(cryptiom_core::UtcMicros::from_unix_micros),
                factor: factor.map_or(1, |f| u32::try_from(f).unwrap_or(1)),
            })
        })
        .collect()
    }

    fn restart_life(&self, scope: &GuildScope, channel: &ChannelId, id: &[u8; 16], now: cryptiom_core::UtcMicros) -> Result<u32> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let gid = scope.guild_id();
        let there: Option<i64> = tx.query_row(sql::guild::RESTART_LIFE_EXISTS, params![gid.as_bytes(), channel.as_bytes(), id], |r| r.get(0)).optional().map_err(be)?;
        if there.is_none() {
            return Ok(0);
        }
        // Only the first report counts: a message that has a clock already keeps it.
        tx.execute(sql::guild::RESTART_LIFE, params![gid.as_bytes(), id, now.as_unix_micros()]).map_err(be)?;
        let factor: i64 = tx.query_row(sql::guild::RESTART_LIFE_FACTOR, params![gid.as_bytes(), id], |r| r.get(0)).map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(u32::try_from(factor).unwrap_or(1))
    }

    fn expire(&self, scope: &GuildScope, channel: &ChannelId, id: &[u8; 16]) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let gid = scope.guild_id();
        if tx.execute(sql::guild::TOMBSTONE, params![gid.as_bytes(), id]).map_err(be)? == 0 {
            return Ok(false);
        }
        let n: i64 = tx.query_row(sql::guild::EXPIRE_NEXT, params![gid.as_bytes(), channel.as_bytes()], |r| r.get(0)).map_err(be)?;
        tx.execute(sql::guild::EXPIRE_RECORD, params![gid.as_bytes(), channel.as_bytes(), n, id]).map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(true)
    }

    fn expired_since(&self, scope: &GuildScope, channel: &ChannelId, after_n: u64, limit: usize) -> Result<Vec<(u64, MessageId)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(sql::guild::EXPIRED_SINCE).map_err(be)?;
        let rows = stmt.query_map(params![scope.guild_id().as_bytes(), channel.as_bytes(), after_n as i64, limit as i64], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))).map_err(be)?;
        rows.map(|row| {
            let (n, id) = row.map_err(be)?;
            Ok((n as u64, MessageId::from_bytes(arr(id, "message_id")?)))
        })
        .collect()
    }

    fn import_message(&self, scope: &GuildScope, channel: &ChannelId, msg: &StoredMessage, sign: &dyn Fn(&[u8; 32]) -> Receipt) -> Result<bool> {
        let gid = scope.guild_id();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let present: Option<i64> = tx
            .query_row(sql::guild::IMPORT_MESSAGE, params![gid.as_bytes(), msg.message_id.as_bytes()], |r| r.get(0))
            .optional()
            .map_err(be)?;
        if present.is_some() {
            return Ok(false);
        }
        let state: Option<(i64, Vec<u8>)> = tx
            .query_row(sql::guild::ACCEPT_SELECT_CHANNEL_STATE, params![gid.as_bytes(), channel.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        let (last, prev_chain) = match state {
            Some((s, c)) => (s as u64, arr::<32>(c, "chain_hash")?),
            None => (0, [0; 32]),
        };
        if msg.channel_seq != last + 1 {
            return Err(StoreError::Conflict("a moved message is not the next one in its channel"));
        }
        let receipt = sign(&prev_chain);
        if receipt.channel_seq != msg.channel_seq || receipt.envelope_hash != msg.envelope_hash || receipt.message_id != msg.message_id {
            return Err(StoreError::Corrupt("signer returned a receipt that does not match the message".into()));
        }
        tx.execute(
            sql::guild::IMPORT_MESSAGE_INSERT_MESSAGES,
            params![gid.as_bytes(), channel.as_bytes(), msg.channel_seq as i64, msg.message_id.as_bytes(), msg.sender.issuer.as_bytes(), msg.sender.subject.as_bytes(), msg.envelope, msg.envelope_hash, receipt.encode(), msg.pinned as i64],
        )
        .map_err(be)?;
        tx.execute(
            sql::guild::ACCEPT_INSERT_CHANNEL_STATE,
            params![gid.as_bytes(), channel.as_bytes(), msg.channel_seq as i64, receipt.chain_hash],
        )
        .map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(true)
    }

    fn channel_head(&self, scope: &GuildScope, channel: &ChannelId) -> Result<Head> {
        let conn = self.lock();
        let row: Option<(i64, Vec<u8>)> = conn
            .query_row(sql::guild::ACCEPT_SELECT_CHANNEL_STATE, params![scope.guild_id().as_bytes(), channel.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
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
            .query_row(sql::guild::LOOKUP_ENVELOPE_HASH, params![scope.guild_id().as_bytes(), id.as_bytes()], |r| r.get(0))
            .optional()
            .map_err(be)?;
        h.map(|b| arr(b, "envelope_hash")).transpose()
    }

    fn lookup_author(&self, scope: &GuildScope, id: &[u8; 16]) -> Result<Option<AccountRef>> {
        let conn = self.lock();
        let row: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(sql::guild::LOOKUP_AUTHOR, params![scope.guild_id().as_bytes(), id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        row.map(|(i, s)| Ok(AccountRef::new(IssuerId::from_bytes(arr(i, "issuer")?), SubjectId::from_bytes(arr(s, "subject")?)))).transpose()
    }

    fn tombstone(&self, scope: &GuildScope, id: &[u8; 16]) -> Result<bool> {
        let conn = self.lock();
        let n = conn.execute(sql::guild::TOMBSTONE, params![scope.guild_id().as_bytes(), id]).map_err(be)?;
        Ok(n > 0)
    }

    fn set_pinned(&self, scope: &GuildScope, id: &[u8; 16], pinned: bool) -> Result<bool> {
        let conn = self.lock();
        let n = conn.execute(sql::guild::SET_PINNED, params![scope.guild_id().as_bytes(), id, pinned as i64]).map_err(be)?;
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
                    sql::guild::CLAIM,
                )
                .map_err(be)?;
            let rows = stmt.query_map(params![now_micros, limit as i64], row_to_item).map_err(be)?;
            rows.collect::<std::result::Result<Vec<_>, _>>().map_err(be)?
        };
        let lease_until = now_micros + lease_secs as i64 * 1_000_000;
        for i in &items {
            tx.execute(sql::guild::CLAIM_UPDATE_OUTBOX, params![i.id, lease_until]).map_err(be)?;
        }
        tx.commit().map_err(be)?;
        Ok(items)
    }

    fn complete(&self, id: i64) -> Result<()> {
        let n = self.lock().execute(sql::guild::COMPLETE, params![id]).map_err(be)?;
        if n == 0 { Err(StoreError::NotFound) } else { Ok(()) }
    }

    fn fail(&self, id: i64, now_micros: i64) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let attempts: i64 = tx.query_row(sql::guild::FAIL, params![id], |r| r.get(0)).optional().map_err(be)?.ok_or(StoreError::NotFound)?;
        let attempts = attempts as u32 + 1;
        let dead = attempts >= MAX_DELIVERY_ATTEMPTS;
        let next = now_micros + (1i64 << attempts.min(30)) * 1_000_000;
        tx.execute(sql::guild::FAIL_UPDATE_OUTBOX, params![id, attempts, if dead { 2 } else { 0 }, next]).map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(dead)
    }

    fn dead_letters(&self) -> Result<Vec<OutboxItem>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(sql::guild::DEAD_LETTERS).map_err(be)?;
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
