use cryptiom_account_vault::VaultEntry;
use cryptiom_auth_recovery::Verifier;
use cryptiom_core::{AccountRef, IssuerId, SubjectId, UtcMicros};
use cryptiom_storage::{AccountRecord, AccountStatus, Credential, CredentialKind, DmItem, DmLimits, DmPolicy, DmRelation, DmStored, IdentityStore, NewDm, OutboundDm, RecoveryUpdate, RealmRecord, Result, StoreError, TeamRole};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::{SqliteStore, be};

fn arr<const N: usize>(b: Vec<u8>, what: &str) -> Result<[u8; N]> {
    b.try_into().map_err(|_| StoreError::Corrupt(format!("{what} has the wrong length")))
}

fn status(n: i64) -> Result<AccountStatus> {
    match n {
        0 => Ok(AccountStatus::Active),
        1 => Ok(AccountStatus::Suspended),
        2 => Ok(AccountStatus::Deleted),
        3 => Ok(AccountStatus::Pending),
        _ => Err(StoreError::Corrupt("unknown account status".into())),
    }
}

fn account_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(Vec<u8>, String, i64, i64)> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
}

fn to_record((subject, handle, st, created): (Vec<u8>, String, i64, i64)) -> Result<AccountRecord> {
    Ok(AccountRecord { subject: SubjectId::from_bytes(arr(subject, "subject")?), handle, status: status(st)?, created_at: UtcMicros::from_unix_micros(created) })
}

impl IdentityStore for SqliteStore {
    fn create_realm(&self, realm: &RealmRecord) -> Result<()> {
        self.lock().execute("INSERT INTO realms (issuer, public_key) VALUES (?1, ?2)", params![realm.issuer.as_bytes(), realm.public_key]).map_err(be)?;
        Ok(())
    }

    fn realm(&self, issuer: &IssuerId) -> Result<Option<RealmRecord>> {
        let pk: Option<Vec<u8>> = self.lock().query_row("SELECT public_key FROM realms WHERE issuer = ?1", params![issuer.as_bytes()], |r| r.get(0)).optional().map_err(be)?;
        pk.map(|b| Ok(RealmRecord { issuer: *issuer, public_key: arr(b, "public_key")? })).transpose()
    }

    fn only_realm(&self) -> Result<Option<RealmRecord>> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self.lock().query_row("SELECT issuer, public_key FROM realms LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(be)?;
        row.map(|(i, k)| Ok(RealmRecord { issuer: IssuerId::from_bytes(arr(i, "issuer")?), public_key: arr(k, "public_key")? })).transpose()
    }

    fn create_account(&self, issuer: &IssuerId, a: &AccountRecord, genesis_event: &[u8], binding: &[u8]) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        tx.execute(
            "INSERT INTO accounts (issuer, subject, handle, status, created_at, binding) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![issuer.as_bytes(), a.subject.as_bytes(), a.handle, a.status as i64, a.created_at.as_unix_micros(), binding],
        )
        .map_err(be)?;
        tx.execute("INSERT INTO account_log (issuer, subject, seq, bytes) VALUES (?1, ?2, 0, ?3)", params![issuer.as_bytes(), a.subject.as_bytes(), genesis_event]).map_err(be)?;
        tx.commit().map_err(be)
    }

    fn account(&self, issuer: &IssuerId, subject: &SubjectId) -> Result<Option<AccountRecord>> {
        let row = self
            .lock()
            .query_row("SELECT subject, handle, status, created_at FROM accounts WHERE issuer = ?1 AND subject = ?2", params![issuer.as_bytes(), subject.as_bytes()], account_row)
            .optional()
            .map_err(be)?;
        row.map(to_record).transpose()
    }

    fn account_by_handle(&self, issuer: &IssuerId, handle: &str) -> Result<Option<AccountRecord>> {
        let row = self
            .lock()
            .query_row("SELECT subject, handle, status, created_at FROM accounts WHERE issuer = ?1 AND handle = ?2", params![issuer.as_bytes(), handle], account_row)
            .optional()
            .map_err(be)?;
        row.map(to_record).transpose()
    }

    fn set_status(&self, a: &AccountRef, st: AccountStatus) -> Result<()> {
        let n = self.lock().execute("UPDATE accounts SET status = ?3 WHERE issuer = ?1 AND subject = ?2", params![a.issuer.as_bytes(), a.subject.as_bytes(), st as i64]).map_err(be)?;
        if n == 0 { Err(StoreError::NotFound) } else { Ok(()) }
    }

    fn pending_accounts(&self, issuer: &IssuerId) -> Result<Vec<AccountRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT subject, handle, status, created_at FROM accounts WHERE issuer = ?1 AND status = 3 ORDER BY created_at, handle").map_err(be)?;
        let rows = stmt.query_map(params![issuer.as_bytes()], account_row).map_err(be)?.collect::<rusqlite::Result<Vec<_>>>().map_err(be)?;
        rows.into_iter().map(to_record).collect()
    }

    fn account_count(&self) -> Result<u64> {
        let n: i64 = self.lock().query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get(0)).map_err(be)?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    fn account_binding(&self, a: &AccountRef) -> Result<Option<Vec<u8>>> {
        self.lock().query_row("SELECT binding FROM accounts WHERE issuer = ?1 AND subject = ?2", params![a.issuer.as_bytes(), a.subject.as_bytes()], |r| r.get(0)).optional().map_err(be)
    }

    fn append_account_log(&self, a: &AccountRef, event: &[u8], expected_seq: u64) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let len: i64 = tx.query_row("SELECT COUNT(*) FROM account_log WHERE issuer = ?1 AND subject = ?2", params![a.issuer.as_bytes(), a.subject.as_bytes()], |r| r.get(0)).map_err(be)?;
        if len as u64 != expected_seq {
            return Err(StoreError::Conflict("account log is not at the expected sequence"));
        }
        tx.execute("INSERT INTO account_log (issuer, subject, seq, bytes) VALUES (?1, ?2, ?3, ?4)", params![a.issuer.as_bytes(), a.subject.as_bytes(), expected_seq as i64, event]).map_err(be)?;
        tx.commit().map_err(be)
    }

    fn account_log(&self, a: &AccountRef) -> Result<Vec<Vec<u8>>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT bytes FROM account_log WHERE issuer = ?1 AND subject = ?2 ORDER BY seq").map_err(be)?;
        let rows = stmt.query_map(params![a.issuer.as_bytes(), a.subject.as_bytes()], |r| r.get(0)).map_err(be)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(be)
    }

    fn add_credential(&self, a: &AccountRef, c: &Credential) -> Result<()> {
        self.lock()
            .execute(
                "INSERT INTO credentials (issuer, subject, id, kind, data, user_verification, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![a.issuer.as_bytes(), a.subject.as_bytes(), c.id, c.kind as i64, c.data, c.user_verification as i64, c.created_at.as_unix_micros()],
            )
            .map_err(be)?;
        Ok(())
    }

    fn replace_credential_data(&self, a: &AccountRef, id: &[u8], old: &[u8], new: &[u8]) -> Result<bool> {
        let n = self.lock().execute("UPDATE credentials SET data = ?5 WHERE issuer = ?1 AND subject = ?2 AND id = ?3 AND data = ?4", params![a.issuer.as_bytes(), a.subject.as_bytes(), id, old, new]).map_err(be)?;
        Ok(n > 0)
    }

    fn remove_credentials_of_kind(&self, a: &AccountRef, kind: CredentialKind) -> Result<usize> {
        self.lock().execute("DELETE FROM credentials WHERE issuer = ?1 AND subject = ?2 AND kind = ?3", params![a.issuer.as_bytes(), a.subject.as_bytes(), kind as i64]).map_err(be)
    }

    fn accounts_by_passkey(&self, issuer: &IssuerId, credential_id: &[u8]) -> Result<Vec<AccountRef>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT subject FROM credentials WHERE issuer = ?1 AND id = ?2 AND kind = ?3 LIMIT 3").map_err(be)?;
        let rows = stmt.query_map(params![issuer.as_bytes(), credential_id, CredentialKind::Passkey as i64], |r| r.get::<_, Vec<u8>>(0)).map_err(be)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(AccountRef::new(*issuer, SubjectId::from_bytes(arr(row.map_err(be)?, "subject")?)));
        }
        Ok(out)
    }

    fn credentials(&self, a: &AccountRef) -> Result<Vec<Credential>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT id, kind, data, user_verification, created_at FROM credentials WHERE issuer = ?1 AND subject = ?2 ORDER BY created_at, id").map_err(be)?;
        let rows = stmt.query_map(params![a.issuer.as_bytes(), a.subject.as_bytes()], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?))).map_err(be)?;
        rows.map(|row| {
            let (id, kind, data, uv, at) = row.map_err(be)?;
            let kind = match kind {
                0 => CredentialKind::Passkey,
                1 => CredentialKind::Native,
                2 => CredentialKind::Password,
                3 => CredentialKind::Totp,
                _ => return Err(StoreError::Corrupt("unknown credential kind".into())),
            };
            Ok(Credential { id, kind, data, user_verification: uv != 0, created_at: UtcMicros::from_unix_micros(at) })
        })
        .collect()
    }

    fn vault_put(&self, a: &AccountRef, entry: &VaultEntry, expected: Option<u64>, quota_bytes: usize) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let current: Option<(i64, i64)> = tx
            .query_row("SELECT version, length(bytes) FROM vault WHERE issuer = ?1 AND subject = ?2 AND entry_id = ?3", params![a.issuer.as_bytes(), a.subject.as_bytes(), entry.entry_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(be)?;
        if current.map(|c| c.0 as u64) != expected || entry.version != expected.map_or(1, |v| v + 1) {
            return Err(StoreError::Conflict("vault version mismatch"));
        }
        let bytes = entry.encode();
        let used: i64 = tx.query_row("SELECT COALESCE(SUM(length(bytes)), 0) FROM vault WHERE issuer = ?1 AND subject = ?2", params![a.issuer.as_bytes(), a.subject.as_bytes()], |r| r.get(0)).map_err(be)?;
        if (used - current.map_or(0, |c| c.1)) as usize + bytes.len() > quota_bytes {
            return Err(StoreError::Conflict("vault quota exceeded"));
        }
        tx.execute(
            "INSERT INTO vault (issuer, subject, entry_id, bytes, version) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (issuer, subject, entry_id) DO UPDATE SET bytes = excluded.bytes, version = excluded.version",
            params![a.issuer.as_bytes(), a.subject.as_bytes(), entry.entry_id, bytes, entry.version as i64],
        )
        .map_err(be)?;
        tx.commit().map_err(be)
    }

    fn set_avatar(&self, a: &AccountRef, picture: Option<&[u8]>) -> Result<()> {
        let conn = self.lock();
        match picture {
            Some(bytes) => conn.execute("INSERT INTO avatars (issuer, subject, picture) VALUES (?1, ?2, ?3) ON CONFLICT (issuer, subject) DO UPDATE SET picture = excluded.picture", params![a.issuer.as_bytes(), a.subject.as_bytes(), bytes]),
            None => conn.execute("DELETE FROM avatars WHERE issuer = ?1 AND subject = ?2", params![a.issuer.as_bytes(), a.subject.as_bytes()]),
        }
        .map_err(be)?;
        Ok(())
    }

    fn avatar(&self, a: &AccountRef) -> Result<Option<Vec<u8>>> {
        self.lock().query_row("SELECT picture FROM avatars WHERE issuer = ?1 AND subject = ?2", params![a.issuer.as_bytes(), a.subject.as_bytes()], |r| r.get(0)).optional().map_err(be)
    }

    fn vault_entries(&self, a: &AccountRef) -> Result<Vec<VaultEntry>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT bytes FROM vault WHERE issuer = ?1 AND subject = ?2 ORDER BY entry_id").map_err(be)?;
        let rows = stmt.query_map(params![a.issuer.as_bytes(), a.subject.as_bytes()], |r| r.get::<_, Vec<u8>>(0)).map_err(be)?;
        rows.map(|b| VaultEntry::decode(&b.map_err(be)?).map_err(|e| StoreError::Corrupt(format!("vault entry: {e}")))).collect()
    }

    fn put_recovery_kit(&self, a: &AccountRef, sealed_asb: &[u8], verifiers: &[Verifier]) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let (i, s) = (a.issuer.as_bytes(), a.subject.as_bytes());
        tx.execute("DELETE FROM recovery_codes WHERE issuer = ?1 AND subject = ?2", params![i, s]).map_err(be)?;
        tx.execute("INSERT INTO recovery_kit (issuer, subject, sealed_asb) VALUES (?1, ?2, ?3) ON CONFLICT (issuer, subject) DO UPDATE SET sealed_asb = excluded.sealed_asb", params![i, s, sealed_asb]).map_err(be)?;
        for v in verifiers {
            tx.execute("INSERT INTO recovery_codes (issuer, subject, lookup, auth_hash, wrapped_rk) VALUES (?1, ?2, ?3, ?4, ?5)", params![i, s, v.lookup, v.auth_hash, v.wrapped_rk]).map_err(be)?;
        }
        tx.commit().map_err(be)
    }

    fn sealed_asb(&self, a: &AccountRef) -> Result<Option<Vec<u8>>> {
        self.lock().query_row("SELECT sealed_asb FROM recovery_kit WHERE issuer = ?1 AND subject = ?2", params![a.issuer.as_bytes(), a.subject.as_bytes()], |r| r.get(0)).optional().map_err(be)
    }

    fn find_recovery_code(&self, a: &AccountRef, lookup: &[u8; 16]) -> Result<Option<(Verifier, bool)>> {
        let row: Option<(Vec<u8>, Vec<u8>, i64)> = self
            .lock()
            .query_row("SELECT auth_hash, wrapped_rk, used FROM recovery_codes WHERE issuer = ?1 AND subject = ?2 AND lookup = ?3", params![a.issuer.as_bytes(), a.subject.as_bytes(), lookup], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()
            .map_err(be)?;
        row.map(|(h, w, used)| Ok((Verifier { lookup: *lookup, auth_hash: arr(h, "auth_hash")?, wrapped_rk: w }, used != 0))).transpose()
    }

    fn use_recovery_code(&self, a: &AccountRef, lookup: &[u8; 16]) -> Result<bool> {
        let n = self
            .lock()
            .execute("UPDATE recovery_codes SET used = 1 WHERE issuer = ?1 AND subject = ?2 AND lookup = ?3 AND used = 0", params![a.issuer.as_bytes(), a.subject.as_bytes(), lookup])
            .map_err(be)?;
        Ok(n > 0)
    }

    fn complete_recovery(&self, a: &AccountRef, update: RecoveryUpdate) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let (i, s) = (a.issuer.as_bytes(), a.subject.as_bytes());
        let next: i64 = tx.query_row("SELECT COUNT(*) FROM account_log WHERE issuer = ?1 AND subject = ?2", params![i, s], |r| r.get(0)).map_err(be)?;
        if next as u64 != update.expected_seq {
            return Err(StoreError::Conflict("account log changed during recovery"));
        }
        for (offset, event) in update.events.iter().enumerate() {
            tx.execute("INSERT INTO account_log (issuer, subject, seq, bytes) VALUES (?1, ?2, ?3, ?4)", params![i, s, next + offset as i64, event]).map_err(be)?;
        }
        match update.old_password {
            Some(old) => {
                let n = tx.execute("UPDATE credentials SET data = ?5 WHERE issuer = ?1 AND subject = ?2 AND id = ?3 AND kind = ?4 AND data = ?6", params![i, s, old.id, old.kind as i64, update.password.data, old.data]).map_err(be)?;
                if n != 1 {
                    return Err(StoreError::Conflict("the password changed during recovery"));
                }
            }
            None => {
                tx.execute("INSERT INTO credentials (issuer, subject, id, kind, data, user_verification, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)", params![i, s, update.password.id, update.password.kind as i64, update.password.data, update.password.user_verification as i64, update.password.created_at.as_unix_micros()]).map_err(be)?;
            }
        }
        tx.execute("DELETE FROM credentials WHERE issuer = ?1 AND subject = ?2 AND kind = ?3", params![i, s, CredentialKind::Passkey as i64]).map_err(be)?;
        tx.execute("DELETE FROM recovery_codes WHERE issuer = ?1 AND subject = ?2", params![i, s]).map_err(be)?;
        tx.execute("INSERT INTO recovery_kit (issuer, subject, sealed_asb) VALUES (?1, ?2, ?3) ON CONFLICT (issuer, subject) DO UPDATE SET sealed_asb = excluded.sealed_asb", params![i, s, update.sealed_asb]).map_err(be)?;
        for v in update.verifiers {
            tx.execute("INSERT INTO recovery_codes (issuer, subject, lookup, auth_hash, wrapped_rk) VALUES (?1, ?2, ?3, ?4, ?5)", params![i, s, v.lookup, v.auth_hash, v.wrapped_rk]).map_err(be)?;
        }
        tx.commit().map_err(be)
    }

    fn create_realm_invite(&self, issuer: &IssuerId, code_hash: &[u8; 32], expires_at: UtcMicros, uses: u32) -> Result<()> {
        self.lock().execute("INSERT INTO realm_invites (issuer, code_hash, expires_at, uses_left) VALUES (?1, ?2, ?3, ?4)", params![issuer.as_bytes(), code_hash, expires_at.as_unix_micros(), uses as i64]).map_err(be)?;
        Ok(())
    }

    fn clear_realm_invites(&self, issuer: &IssuerId) -> Result<()> {
        self.lock().execute("DELETE FROM realm_invites WHERE issuer = ?1", params![issuer.as_bytes()]).map_err(be)?;
        Ok(())
    }

    fn consume_realm_invite(&self, issuer: &IssuerId, code_hash: &[u8; 32], now: UtcMicros) -> Result<bool> {
        let n = self
            .lock()
            .execute("UPDATE realm_invites SET uses_left = CASE WHEN uses_left >= 4294967295 THEN uses_left ELSE uses_left - 1 END WHERE issuer = ?1 AND code_hash = ?2 AND uses_left > 0 AND expires_at > ?3", params![issuer.as_bytes(), code_hash, now.as_unix_micros()])
            .map_err(be)?;
        Ok(n > 0)
    }

    fn setting(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.lock().query_row("SELECT value FROM realm_settings WHERE key = ?1", params![key], |r| r.get(0)).optional().map_err(be)
    }

    fn set_setting(&self, key: &str, value: Option<&[u8]>) -> Result<()> {
        match value {
            Some(v) => self.lock().execute("INSERT INTO realm_settings (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value", params![key, v]),
            None => self.lock().execute("DELETE FROM realm_settings WHERE key = ?1", params![key]),
        }
        .map_err(be)?;
        Ok(())
    }

    // ---- the team that runs this server ----

    fn team_claim_owner(&self, a: &AccountRef) -> Result<bool> {
        // Only when this is the server's very first account: a server that already had people on it before it had a team keeps no
        // owner (the operator's socket still works), rather than handing the whole server to whoever registers next.
        let n = self
            .lock()
            .execute("INSERT OR IGNORE INTO team_owner (issuer, subject) SELECT ?1, ?2 WHERE (SELECT COUNT(*) FROM accounts) <= 1", params![a.issuer.as_bytes(), a.subject.as_bytes()])
            .map_err(be)?;
        Ok(n > 0)
    }

    fn team_owner(&self, issuer: &IssuerId) -> Result<Option<AccountRef>> {
        let s: Option<Vec<u8>> = self.lock().query_row("SELECT subject FROM team_owner WHERE issuer = ?1", params![issuer.as_bytes()], |r| r.get(0)).optional().map_err(be)?;
        s.map(|s| Ok(AccountRef::new(*issuer, SubjectId::from_bytes(arr(s, "subject")?)))).transpose()
    }

    fn team_role_put(&self, r: &TeamRole) -> Result<()> {
        self.lock()
            .execute("INSERT INTO team_roles (id, name, permissions, position) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(id) DO UPDATE SET name = ?2, permissions = ?3, position = ?4", params![r.id, r.name, r.permissions as i64, r.position as i64])
            .map_err(be)?;
        Ok(())
    }

    fn team_role_delete(&self, id: &[u8; 16]) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        tx.execute("DELETE FROM team_members WHERE role_id = ?1", params![id]).map_err(be)?;
        tx.execute("DELETE FROM team_roles WHERE id = ?1", params![id]).map_err(be)?;
        tx.commit().map_err(be)
    }

    fn team_roles(&self) -> Result<Vec<TeamRole>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT id, name, permissions, position FROM team_roles ORDER BY position DESC, id").map_err(be)?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))).map_err(be)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, permissions, position) = row.map_err(be)?;
            out.push(TeamRole { id: arr(id, "role id")?, name, permissions: permissions as u64, position: u32::try_from(position).unwrap_or(0) });
        }
        Ok(out)
    }

    fn team_assign(&self, a: &AccountRef, role: &[u8; 16], on: bool) -> Result<()> {
        let conn = self.lock();
        if on {
            conn.execute("INSERT OR IGNORE INTO team_members (issuer, subject, role_id) VALUES (?1, ?2, ?3)", params![a.issuer.as_bytes(), a.subject.as_bytes(), role]).map_err(be)?;
        } else {
            conn.execute("DELETE FROM team_members WHERE issuer = ?1 AND subject = ?2 AND role_id = ?3", params![a.issuer.as_bytes(), a.subject.as_bytes(), role]).map_err(be)?;
        }
        Ok(())
    }

    fn team_members(&self, issuer: &IssuerId) -> Result<Vec<(AccountRef, Vec<[u8; 16]>)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT subject, role_id FROM team_members WHERE issuer = ?1 ORDER BY subject, role_id").map_err(be)?;
        let rows = stmt.query_map(params![issuer.as_bytes()], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))).map_err(be)?;
        let mut out: Vec<(AccountRef, Vec<[u8; 16]>)> = Vec::new();
        for row in rows {
            let (s, role) = row.map_err(be)?;
            let who = AccountRef::new(*issuer, SubjectId::from_bytes(arr(s, "subject")?));
            let role = arr(role, "role id")?;
            match out.last_mut() {
                Some((last, roles)) if *last == who => roles.push(role),
                _ => out.push((who, vec![role])),
            }
        }
        Ok(out)
    }

    // ---- direct messages ----

    fn dm_policy(&self, a: &AccountRef) -> Result<DmPolicy> {
        let n: Option<i64> = self.lock().query_row("SELECT policy FROM dm_policy WHERE issuer = ?1 AND subject = ?2", params![a.issuer.as_bytes(), a.subject.as_bytes()], |r| r.get(0)).optional().map_err(be)?;
        Ok(match n {
            None => DmPolicy::default(),
            Some(0) => DmPolicy::Open,
            Some(1) => DmPolicy::Requests,
            Some(2) => DmPolicy::Closed,
            Some(_) => return Err(StoreError::Corrupt("unknown dm policy".into())),
        })
    }

    fn set_dm_policy(&self, a: &AccountRef, policy: DmPolicy) -> Result<()> {
        self.lock().execute("INSERT INTO dm_policy (issuer, subject, policy) VALUES (?1, ?2, ?3) ON CONFLICT (issuer, subject) DO UPDATE SET policy = ?3", params![a.issuer.as_bytes(), a.subject.as_bytes(), policy as i64]).map_err(be)?;
        Ok(())
    }

    fn dm_relation(&self, o: &AccountRef, p: &AccountRef) -> Result<Option<DmRelation>> {
        let n: Option<i64> = self
            .lock()
            .query_row("SELECT relation FROM dm_relation WHERE issuer = ?1 AND subject = ?2 AND peer_issuer = ?3 AND peer_subject = ?4", params![o.issuer.as_bytes(), o.subject.as_bytes(), p.issuer.as_bytes(), p.subject.as_bytes()], |r| r.get(0))
            .optional()
            .map_err(be)?;
        n.map(relation).transpose()
    }

    fn set_dm_relation(&self, o: &AccountRef, p: &AccountRef, rel: Option<DmRelation>) -> Result<()> {
        let conn = self.lock();
        let key = params![o.issuer.as_bytes(), o.subject.as_bytes(), p.issuer.as_bytes(), p.subject.as_bytes()];
        match rel {
            Some(r) => conn.execute("INSERT INTO dm_relation (issuer, subject, peer_issuer, peer_subject, relation) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (issuer, subject, peer_issuer, peer_subject) DO UPDATE SET relation = ?5", params![o.issuer.as_bytes(), o.subject.as_bytes(), p.issuer.as_bytes(), p.subject.as_bytes(), r as i64]),
            None => conn.execute("DELETE FROM dm_relation WHERE issuer = ?1 AND subject = ?2 AND peer_issuer = ?3 AND peer_subject = ?4", key),
        }
        .map_err(be)?;
        Ok(())
    }

    fn dm_relations(&self, o: &AccountRef, rel: DmRelation) -> Result<Vec<AccountRef>> {
        let conn = self.lock();
        let mut st = conn.prepare("SELECT peer_issuer, peer_subject FROM dm_relation WHERE issuer = ?1 AND subject = ?2 AND relation = ?3 ORDER BY peer_issuer, peer_subject").map_err(be)?;
        let rows = st.query_map(params![o.issuer.as_bytes(), o.subject.as_bytes(), rel as i64], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))).map_err(be)?;
        rows.map(|r| {
            let (i, s) = r.map_err(be)?;
            Ok(AccountRef::new(IssuerId::from_bytes(arr(i, "issuer")?), SubjectId::from_bytes(arr(s, "subject")?)))
        })
        .collect()
    }

    fn dm_store(&self, rcpt: &AccountRef, request: bool, dm: &NewDm, limits: &DmLimits) -> Result<DmStored> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        let (ri, rs) = (rcpt.issuer.as_bytes(), rcpt.subject.as_bytes());
        let (si, ss) = (dm.sender.issuer.as_bytes(), dm.sender.subject.as_bytes());
        let dup: i64 = tx.query_row("SELECT COUNT(*) FROM dm_inbox WHERE issuer = ?1 AND subject = ?2 AND sender_issuer = ?3 AND sender_subject = ?4 AND client_msg_id = ?5", params![ri, rs, si, ss, dm.client_msg_id], |r| r.get(0)).map_err(be)?;
        if dup > 0 {
            return Ok(DmStored::Duplicate);
        }
        let total: i64 = tx.query_row("SELECT COUNT(*) FROM dm_inbox WHERE issuer = ?1 AND subject = ?2", params![ri, rs], |r| r.get(0)).map_err(be)?;
        if total >= i64::from(limits.max_items) {
            return Ok(DmStored::Full);
        }
        if request {
            let from_sender: i64 = tx.query_row("SELECT COUNT(*) FROM dm_inbox WHERE issuer = ?1 AND subject = ?2 AND request = 1 AND sender_issuer = ?3 AND sender_subject = ?4", params![ri, rs, si, ss], |r| r.get(0)).map_err(be)?;
            if from_sender >= i64::from(limits.max_requests_per_sender) {
                return Ok(DmStored::Full);
            }
            if from_sender == 0 {
                let senders: i64 = tx.query_row("SELECT COUNT(DISTINCT sender_issuer || sender_subject) FROM dm_inbox WHERE issuer = ?1 AND subject = ?2 AND request = 1", params![ri, rs], |r| r.get(0)).map_err(be)?;
                if senders >= i64::from(limits.max_request_senders) {
                    return Ok(DmStored::Full);
                }
            }
        }
        let seq: i64 = tx.query_row("INSERT INTO dm_seq (issuer, subject, next) VALUES (?1, ?2, 2) ON CONFLICT (issuer, subject) DO UPDATE SET next = next + 1 RETURNING next - 1", params![ri, rs], |r| r.get(0)).map_err(be)?;
        tx.execute(
            "INSERT INTO dm_inbox (issuer, subject, seq, request, sender_issuer, sender_subject, client_msg_id, received_at, envelope) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![ri, rs, seq, request as i64, si, ss, dm.client_msg_id, dm.received_at.as_unix_micros(), dm.envelope],
        )
        .map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(DmStored::Stored(seq as u64))
    }

    fn dm_list(&self, a: &AccountRef, request: bool, after: u64, limit: u32) -> Result<Vec<DmItem>> {
        let conn = self.lock();
        let mut st = conn
            .prepare("SELECT seq, sender_issuer, sender_subject, client_msg_id, received_at, envelope FROM dm_inbox WHERE issuer = ?1 AND subject = ?2 AND request = ?3 AND seq > ?4 ORDER BY seq LIMIT ?5")
            .map_err(be)?;
        let rows = st
            .query_map(params![a.issuer.as_bytes(), a.subject.as_bytes(), request as i64, after as i64, limit], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, i64>(4)?, r.get::<_, Vec<u8>>(5)?)))
            .map_err(be)?;
        rows.map(|r| {
            let (seq, si, ss, id, at, envelope) = r.map_err(be)?;
            Ok(DmItem { seq: seq as u64, sender: AccountRef::new(IssuerId::from_bytes(arr(si, "issuer")?), SubjectId::from_bytes(arr(ss, "subject")?)), client_msg_id: arr(id, "client_msg_id")?, received_at: UtcMicros::from_unix_micros(at), envelope })
        })
        .collect()
    }

    fn dm_accept(&self, o: &AccountRef, sender: &AccountRef) -> Result<u64> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(be)?;
        tx.execute("INSERT INTO dm_relation (issuer, subject, peer_issuer, peer_subject, relation) VALUES (?1, ?2, ?3, ?4, 1) ON CONFLICT (issuer, subject, peer_issuer, peer_subject) DO UPDATE SET relation = 1", params![o.issuer.as_bytes(), o.subject.as_bytes(), sender.issuer.as_bytes(), sender.subject.as_bytes()]).map_err(be)?;
        let n = tx.execute("UPDATE dm_inbox SET request = 0 WHERE issuer = ?1 AND subject = ?2 AND request = 1 AND sender_issuer = ?3 AND sender_subject = ?4", params![o.issuer.as_bytes(), o.subject.as_bytes(), sender.issuer.as_bytes(), sender.subject.as_bytes()]).map_err(be)?;
        tx.commit().map_err(be)?;
        Ok(n as u64)
    }

    fn dm_decline(&self, o: &AccountRef, sender: &AccountRef) -> Result<u64> {
        let n = self.lock().execute("DELETE FROM dm_inbox WHERE issuer = ?1 AND subject = ?2 AND request = 1 AND sender_issuer = ?3 AND sender_subject = ?4", params![o.issuer.as_bytes(), o.subject.as_bytes(), sender.issuer.as_bytes(), sender.subject.as_bytes()]).map_err(be)?;
        Ok(n as u64)
    }

    fn dm_purge(&self, a: &AccountRef, up_to: u64) -> Result<u64> {
        let n = self.lock().execute("DELETE FROM dm_inbox WHERE issuer = ?1 AND subject = ?2 AND request = 0 AND seq <= ?3", params![a.issuer.as_bytes(), a.subject.as_bytes(), up_to as i64]).map_err(be)?;
        Ok(n as u64)
    }

    fn dm_sweep(&self, before: UtcMicros) -> Result<u64> {
        let n = self.lock().execute("DELETE FROM dm_inbox WHERE received_at < ?1", params![before.as_unix_micros()]).map_err(be)?;
        Ok(n as u64)
    }

    fn dm_enqueue(&self, dest: &IssuerId, envelope: &[u8], now: UtcMicros) -> Result<u64> {
        let conn = self.lock();
        conn.execute("INSERT INTO dm_outbound (dest, envelope, next_attempt, created_at) VALUES (?1, ?2, ?3, ?3)", params![dest.as_bytes(), envelope, now.as_unix_micros()]).map_err(be)?;
        Ok(conn.last_insert_rowid() as u64)
    }

    fn dm_due(&self, now: UtcMicros, limit: u32) -> Result<Vec<OutboundDm>> {
        let conn = self.lock();
        let mut st = conn.prepare("SELECT id, dest, envelope, attempts FROM dm_outbound WHERE state = 0 AND next_attempt <= ?1 ORDER BY id LIMIT ?2").map_err(be)?;
        let rows = st.query_map(params![now.as_unix_micros(), limit], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, i64>(3)?))).map_err(be)?;
        rows.map(|r| {
            let (id, dest, envelope, attempts) = r.map_err(be)?;
            Ok(OutboundDm { id: id as u64, dest: IssuerId::from_bytes(arr(dest, "dest")?), envelope, attempts: attempts as u32 })
        })
        .collect()
    }

    fn dm_delivered(&self, id: u64) -> Result<()> {
        self.lock().execute("DELETE FROM dm_outbound WHERE id = ?1", params![id as i64]).map_err(be)?;
        Ok(())
    }

    fn dm_retry(&self, id: u64, next: UtcMicros) -> Result<()> {
        self.lock().execute("UPDATE dm_outbound SET attempts = attempts + 1, next_attempt = ?2 WHERE id = ?1", params![id as i64, next.as_unix_micros()]).map_err(be)?;
        Ok(())
    }

    fn dm_dead(&self, id: u64) -> Result<()> {
        self.lock().execute("UPDATE dm_outbound SET state = 1, attempts = attempts + 1 WHERE id = ?1", params![id as i64]).map_err(be)?;
        Ok(())
    }

    fn dm_dead_count(&self) -> Result<u64> {
        let n: i64 = self.lock().query_row("SELECT COUNT(*) FROM dm_outbound WHERE state = 1", [], |r| r.get(0)).map_err(be)?;
        Ok(n as u64)
    }
}

fn relation(n: i64) -> Result<DmRelation> {
    match n {
        1 => Ok(DmRelation::Accepted),
        2 => Ok(DmRelation::Blocked),
        _ => Err(StoreError::Corrupt("unknown dm relation".into())),
    }
}
