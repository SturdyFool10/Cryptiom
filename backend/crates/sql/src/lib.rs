//! Every piece of SQL the adapters run, kept as `.sql` files and embedded at build time.
//!
//! A query is never put together at run time: it is one of these constants, and anything that came from outside is bound as a value beside it. The SQLite adapter's test
//! reads its source to check that every call that runs SQL names one of these.

pub mod identity {
    pub const CREATE_REALM: &str = include_str!("../sql/identity/create_realm.sql");
    pub const REALM: &str = include_str!("../sql/identity/realm.sql");
    pub const ONLY_REALM: &str = include_str!("../sql/identity/only_realm.sql");
    pub const CREATE_ACCOUNT: &str = include_str!("../sql/identity/create_account.sql");
    pub const CREATE_ACCOUNT_INSERT_ACCOUNT_LOG: &str = include_str!("../sql/identity/create_account_insert_account_log.sql");
    pub const ACCOUNT: &str = include_str!("../sql/identity/account.sql");
    pub const ACCOUNT_BY_HANDLE: &str = include_str!("../sql/identity/account_by_handle.sql");
    pub const SET_STATUS: &str = include_str!("../sql/identity/set_status.sql");
    pub const PENDING_ACCOUNTS: &str = include_str!("../sql/identity/pending_accounts.sql");
    pub const ACCOUNTS_PAGE: &str = include_str!("../sql/identity/accounts_page.sql");
    pub const ACCOUNTS_PAGE_SELECT_ACCOUNTS: &str = include_str!("../sql/identity/accounts_page_select_accounts.sql");
    pub const PURGE_ACCOUNT: &str = include_str!("../sql/identity/purge_account.sql");
    pub const PURGE_ACCOUNT_DELETE_RECOVERY_KIT: &str = include_str!("../sql/identity/purge_account_delete_recovery_kit.sql");
    pub const PURGE_ACCOUNT_DELETE_RECOVERY_CODES: &str = include_str!("../sql/identity/purge_account_delete_recovery_codes.sql");
    pub const PURGE_ACCOUNT_DELETE_VAULT: &str = include_str!("../sql/identity/purge_account_delete_vault.sql");
    pub const PURGE_ACCOUNT_DELETE_AVATARS: &str = include_str!("../sql/identity/purge_account_delete_avatars.sql");
    pub const PURGE_ACCOUNT_DELETE_DM_INBOX: &str = include_str!("../sql/identity/purge_account_delete_dm_inbox.sql");
    pub const PURGE_ACCOUNT_DELETE_DM_POLICY: &str = include_str!("../sql/identity/purge_account_delete_dm_policy.sql");
    pub const PURGE_ACCOUNT_DELETE_DM_RELATION: &str = include_str!("../sql/identity/purge_account_delete_dm_relation.sql");
    pub const PURGE_ACCOUNT_DELETE_DM_RELATION_2: &str = include_str!("../sql/identity/purge_account_delete_dm_relation_2.sql");
    pub const PURGE_ACCOUNT_DELETE_TEAM_MEMBERS: &str = include_str!("../sql/identity/purge_account_delete_team_members.sql");
    pub const PURGE_ACCOUNT_DELETE_GUILD_NOTES: &str = include_str!("../sql/identity/purge_account_delete_guild_notes.sql");
    pub const PURGE_ACCOUNT_UPDATE_ACCOUNTS: &str = include_str!("../sql/identity/purge_account_update_accounts.sql");
    pub const ACCOUNT_COUNT: &str = include_str!("../sql/identity/account_count.sql");
    pub const ACCOUNT_BINDING: &str = include_str!("../sql/identity/account_binding.sql");
    pub const APPEND_ACCOUNT_LOG: &str = include_str!("../sql/identity/append_account_log.sql");
    pub const APPEND_ACCOUNT_LOG_INSERT_ACCOUNT_LOG: &str = include_str!("../sql/identity/append_account_log_insert_account_log.sql");
    pub const ACCOUNT_LOG: &str = include_str!("../sql/identity/account_log.sql");
    pub const ADD_CREDENTIAL: &str = include_str!("../sql/identity/add_credential.sql");
    pub const REPLACE_CREDENTIAL_DATA: &str = include_str!("../sql/identity/replace_credential_data.sql");
    pub const REMOVE_CREDENTIALS_OF_KIND: &str = include_str!("../sql/identity/remove_credentials_of_kind.sql");
    pub const ACCOUNTS_BY_PASSKEY: &str = include_str!("../sql/identity/accounts_by_passkey.sql");
    pub const CREDENTIALS: &str = include_str!("../sql/identity/credentials.sql");
    pub const VAULT_PUT: &str = include_str!("../sql/identity/vault_put.sql");
    pub const VAULT_PUT_SELECT_VAULT: &str = include_str!("../sql/identity/vault_put_select_vault.sql");
    pub const VAULT_PUT_INSERT_VAULT: &str = include_str!("../sql/identity/vault_put_insert_vault.sql");
    pub const SET_AVATAR: &str = include_str!("../sql/identity/set_avatar.sql");
    pub const AVATAR: &str = include_str!("../sql/identity/avatar.sql");
    pub const VAULT_ENTRIES: &str = include_str!("../sql/identity/vault_entries.sql");
    pub const PUT_RECOVERY_KIT: &str = include_str!("../sql/identity/put_recovery_kit.sql");
    pub const PUT_RECOVERY_KIT_INSERT_RECOVERY_CODES: &str = include_str!("../sql/identity/put_recovery_kit_insert_recovery_codes.sql");
    pub const SEALED_ASB: &str = include_str!("../sql/identity/sealed_asb.sql");
    pub const FIND_RECOVERY_CODE: &str = include_str!("../sql/identity/find_recovery_code.sql");
    pub const USE_RECOVERY_CODE: &str = include_str!("../sql/identity/use_recovery_code.sql");
    pub const COMPLETE_RECOVERY: &str = include_str!("../sql/identity/complete_recovery.sql");
    pub const CREATE_REALM_INVITE: &str = include_str!("../sql/identity/create_realm_invite.sql");
    pub const CLEAR_REALM_INVITES: &str = include_str!("../sql/identity/clear_realm_invites.sql");
    pub const CONSUME_REALM_INVITE: &str = include_str!("../sql/identity/consume_realm_invite.sql");
    pub const SETTING: &str = include_str!("../sql/identity/setting.sql");
    pub const SET_SETTING: &str = include_str!("../sql/identity/set_setting.sql");
    pub const SET_SETTING_DELETE_REALM_SETTINGS: &str = include_str!("../sql/identity/set_setting_delete_realm_settings.sql");
    pub const TEAM_CLAIM_OWNER: &str = include_str!("../sql/identity/team_claim_owner.sql");
    pub const TEAM_OWNER: &str = include_str!("../sql/identity/team_owner.sql");
    pub const TEAM_TRANSFER_OWNER: &str = include_str!("../sql/identity/team_transfer_owner.sql");
    pub const PUT_GUILD_NOTE: &str = include_str!("../sql/identity/put_guild_note.sql");
    pub const PUT_GUILD_NOTE_INSERT_GUILD_NOTES: &str = include_str!("../sql/identity/put_guild_note_insert_guild_notes.sql");
    pub const PUT_GUILD_NOTE_DELETE_GUILD_NOTES: &str = include_str!("../sql/identity/put_guild_note_delete_guild_notes.sql");
    pub const PUT_GUILD_NOTE_DELETE_GUILD_NOTES_2: &str = include_str!("../sql/identity/put_guild_note_delete_guild_notes_2.sql");
    pub const GUILD_NOTES: &str = include_str!("../sql/identity/guild_notes.sql");
    pub const DELETE_GUILD_NOTES: &str = include_str!("../sql/identity/delete_guild_notes.sql");
    pub const TEAM_ROLE_PUT: &str = include_str!("../sql/identity/team_role_put.sql");
    pub const TEAM_ROLE_DELETE: &str = include_str!("../sql/identity/team_role_delete.sql");
    pub const TEAM_ROLE_DELETE_DELETE_TEAM_ROLES: &str = include_str!("../sql/identity/team_role_delete_delete_team_roles.sql");
    pub const TEAM_ROLES: &str = include_str!("../sql/identity/team_roles.sql");
    pub const TEAM_ASSIGN: &str = include_str!("../sql/identity/team_assign.sql");
    pub const TEAM_ASSIGN_DELETE_TEAM_MEMBERS: &str = include_str!("../sql/identity/team_assign_delete_team_members.sql");
    pub const TEAM_MEMBERS: &str = include_str!("../sql/identity/team_members.sql");
    pub const DM_POLICY: &str = include_str!("../sql/identity/dm_policy.sql");
    pub const SET_DM_POLICY: &str = include_str!("../sql/identity/set_dm_policy.sql");
    pub const DM_RELATION: &str = include_str!("../sql/identity/dm_relation.sql");
    pub const SET_DM_RELATION: &str = include_str!("../sql/identity/set_dm_relation.sql");
    pub const SET_DM_RELATION_DELETE_DM_RELATION: &str = include_str!("../sql/identity/set_dm_relation_delete_dm_relation.sql");
    pub const DM_RELATIONS: &str = include_str!("../sql/identity/dm_relations.sql");
    pub const DM_STORE: &str = include_str!("../sql/identity/dm_store.sql");
    pub const DM_STORE_SELECT_DM_INBOX: &str = include_str!("../sql/identity/dm_store_select_dm_inbox.sql");
    pub const DM_STORE_SELECT_DM_INBOX_2: &str = include_str!("../sql/identity/dm_store_select_dm_inbox_2.sql");
    pub const DM_STORE_SELECT_DM_INBOX_3: &str = include_str!("../sql/identity/dm_store_select_dm_inbox_3.sql");
    pub const DM_STORE_INSERT_DM_SEQ: &str = include_str!("../sql/identity/dm_store_insert_dm_seq.sql");
    pub const DM_STORE_INSERT_DM_INBOX: &str = include_str!("../sql/identity/dm_store_insert_dm_inbox.sql");
    pub const DM_LIST: &str = include_str!("../sql/identity/dm_list.sql");
    pub const DM_ACCEPT: &str = include_str!("../sql/identity/dm_accept.sql");
    pub const DM_ACCEPT_UPDATE_DM_INBOX: &str = include_str!("../sql/identity/dm_accept_update_dm_inbox.sql");
    pub const DM_DECLINE: &str = include_str!("../sql/identity/dm_decline.sql");
    pub const DM_PURGE: &str = include_str!("../sql/identity/dm_purge.sql");
    pub const DM_SWEEP: &str = include_str!("../sql/identity/dm_sweep.sql");
    pub const DM_ENQUEUE: &str = include_str!("../sql/identity/dm_enqueue.sql");
    pub const DM_DUE: &str = include_str!("../sql/identity/dm_due.sql");
    pub const DM_DELIVERED: &str = include_str!("../sql/identity/dm_delivered.sql");
    pub const DM_RETRY: &str = include_str!("../sql/identity/dm_retry.sql");
    pub const DM_DEAD: &str = include_str!("../sql/identity/dm_dead.sql");
    pub const DM_DEAD_COUNT: &str = include_str!("../sql/identity/dm_dead_count.sql");
}

pub mod guild {
    pub const CREATE_GUILD: &str = include_str!("../sql/guild/create_guild.sql");
    pub const CREATE_GUILD_INSERT_GUILD_EVENTS: &str = include_str!("../sql/guild/create_guild_insert_guild_events.sql");
    pub const APPEND_GUILD_EVENT: &str = include_str!("../sql/guild/append_guild_event.sql");
    pub const APPEND_GUILD_EVENT_INSERT_GUILD_EVENTS: &str = include_str!("../sql/guild/append_guild_event_insert_guild_events.sql");
    pub const GUILD_LOG: &str = include_str!("../sql/guild/guild_log.sql");
    pub const GUILDS: &str = include_str!("../sql/guild/guilds.sql");
    pub const ACCEPT: &str = include_str!("../sql/guild/accept.sql");
    pub const ACCEPT_SELECT_CHANNEL_STATE: &str = include_str!("../sql/guild/accept_select_channel_state.sql");
    pub const ACCEPT_INSERT_MESSAGES: &str = include_str!("../sql/guild/accept_insert_messages.sql");
    pub const ACCEPT_INSERT_CHANNEL_STATE: &str = include_str!("../sql/guild/accept_insert_channel_state.sql");
    pub const ACCEPT_INSERT_OUTBOX: &str = include_str!("../sql/guild/accept_insert_outbox.sql");
    pub const MESSAGES: &str = include_str!("../sql/guild/messages.sql");
    pub const MESSAGES_BEFORE: &str = include_str!("../sql/guild/messages_before.sql");
    pub const LIVE_MESSAGES: &str = include_str!("../sql/guild/live_messages.sql");
    pub const RESTART_LIFE_EXISTS: &str = include_str!("../sql/guild/restart_life_exists.sql");
    pub const RESTART_LIFE: &str = include_str!("../sql/guild/restart_life.sql");
    pub const RESTART_LIFE_FACTOR: &str = include_str!("../sql/guild/restart_life_factor.sql");
    pub const EXPIRE_NEXT: &str = include_str!("../sql/guild/expire_next.sql");
    pub const EXPIRE_RECORD: &str = include_str!("../sql/guild/expire_record.sql");
    pub const EXPIRED_SINCE: &str = include_str!("../sql/guild/expired_since.sql");
    pub const IMPORT_MESSAGE: &str = include_str!("../sql/guild/import_message.sql");
    pub const IMPORT_MESSAGE_INSERT_MESSAGES: &str = include_str!("../sql/guild/import_message_insert_messages.sql");
    pub const LOOKUP_ENVELOPE_HASH: &str = include_str!("../sql/guild/lookup_envelope_hash.sql");
    pub const LOOKUP_AUTHOR: &str = include_str!("../sql/guild/lookup_author.sql");
    pub const TOMBSTONE: &str = include_str!("../sql/guild/tombstone.sql");
    pub const SET_PINNED: &str = include_str!("../sql/guild/set_pinned.sql");
    pub const CLAIM: &str = include_str!("../sql/guild/claim.sql");
    pub const CLAIM_UPDATE_OUTBOX: &str = include_str!("../sql/guild/claim_update_outbox.sql");
    pub const COMPLETE: &str = include_str!("../sql/guild/complete.sql");
    pub const FAIL: &str = include_str!("../sql/guild/fail.sql");
    pub const FAIL_UPDATE_OUTBOX: &str = include_str!("../sql/guild/fail_update_outbox.sql");
    pub const DEAD_LETTERS: &str = include_str!("../sql/guild/dead_letters.sql");
}

pub mod blobs {
    pub const PUT_BLOB_STREAM: &str = include_str!("../sql/blobs/put_blob_stream.sql");
    pub const PUT_BLOB: &str = include_str!("../sql/blobs/put_blob.sql");
    pub const BLOB_META: &str = include_str!("../sql/blobs/blob_meta.sql");
    pub const BLOB_BYTES: &str = include_str!("../sql/blobs/blob_bytes.sql");
    pub const BIND_BLOB: &str = include_str!("../sql/blobs/bind_blob.sql");
    pub const DELETE_BLOBS_FOR_MESSAGE: &str = include_str!("../sql/blobs/delete_blobs_for_message.sql");
    pub const SWEEP_UNBOUND: &str = include_str!("../sql/blobs/sweep_unbound.sql");
    pub const LIST_BLOBS: &str = include_str!("../sql/blobs/list_blobs.sql");
    pub const UPLOADED_BYTES_SINCE: &str = include_str!("../sql/blobs/uploaded_bytes_since.sql");
    pub const PUT_REPORT: &str = include_str!("../sql/blobs/put_report.sql");
    pub const REPORTS: &str = include_str!("../sql/blobs/reports.sql");
    pub const DELETE_REPORT: &str = include_str!("../sql/blobs/delete_report.sql");
    pub const PUT_EPOCH_RECORD: &str = include_str!("../sql/blobs/put_epoch_record.sql");
    pub const EPOCH_RECORD: &str = include_str!("../sql/blobs/epoch_record.sql");
    pub const LATEST_EPOCH: &str = include_str!("../sql/blobs/latest_epoch.sql");
    pub const PUT_GROUP_INFO: &str = include_str!("../sql/blobs/put_group_info.sql");
    pub const LATEST_GROUP_INFO: &str = include_str!("../sql/blobs/latest_group_info.sql");
    pub const APPEND_MLS_MESSAGE: &str = include_str!("../sql/blobs/append_mls_message.sql");
    pub const APPEND_MLS_MESSAGE_INSERT_MLS_MESSAGES: &str = include_str!("../sql/blobs/append_mls_message_insert_mls_messages.sql");
    pub const MLS_MESSAGES: &str = include_str!("../sql/blobs/mls_messages.sql");
    pub const PUT_WEBHOOK_POST: &str = include_str!("../sql/blobs/put_webhook_post.sql");
    pub const PUT_WEBHOOK_POST_INSERT_WEBHOOK_POSTS: &str = include_str!("../sql/blobs/put_webhook_post_insert_webhook_posts.sql");
    pub const WEBHOOK_POSTS: &str = include_str!("../sql/blobs/webhook_posts.sql");
}

pub mod encryption {
    pub const READABLE: &str = include_str!("../sql/encryption/readable.sql");
    pub const ATTACH_ENCRYPTED: &str = include_str!("../sql/encryption/attach_encrypted.sql");
    pub const EXPORT_ENCRYPTED: &str = include_str!("../sql/encryption/export_encrypted.sql");
    pub const DETACH_ENCRYPTED: &str = include_str!("../sql/encryption/detach_encrypted.sql");
    pub const FILL: &str = include_str!("../sql/encryption/fill.sql");
    pub const SELECT_SECRET: &str = include_str!("../sql/encryption/select_secret.sql");
}

/// Whole-database work: checking, counting, copying and trimming.
pub mod store {
    pub const TRIM_GUILD_EVENTS: &str = include_str!("../sql/store/trim_guild_events.sql");
    pub const INTEGRITY_CHECK: &str = include_str!("../sql/store/integrity_check.sql");
    pub const TABLE_EXISTS: &str = include_str!("../sql/store/table_exists.sql");
    pub const COUNT_ACCOUNTS: &str = include_str!("../sql/store/count_accounts.sql");
    pub const COUNT_MESSAGES: &str = include_str!("../sql/store/count_messages.sql");
    pub const VACUUM_INTO: &str = include_str!("../sql/store/vacuum_into.sql");
}

/// The tables each kind of database is made of.
pub mod schema {
    pub const GUILD: &str = include_str!("../sql/schema/guild.sql");
    pub const IDENTITY: &str = include_str!("../sql/schema/identity.sql");
}
