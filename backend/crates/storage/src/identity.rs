use cryptiom_account_vault::VaultEntry;
use cryptiom_auth_recovery::Verifier;
use cryptiom_core::{AccountRef, IssuerId, SubjectId, UtcMicros};

use crate::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountStatus {
    Active = 0,
    Suspended = 1,
    /// Tombstoned permanently.
    Deleted = 2,
    /// Registered under an approval policy; cannot log in until an admin approves (section 8.5).
    Pending = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRecord {
    pub subject: SubjectId,
    /// Unique per realm and changeable; never used as an identifier (section 8.5).
    pub handle: String,
    pub status: AccountStatus,
    pub created_at: UtcMicros,
}

/// A role in the team that runs an identity server: a name, what it allows, and where it ranks (higher is above).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamRole {
    pub id: [u8; 16],
    pub name: String,
    pub permissions: u64,
    pub position: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    Passkey = 0,
    Native = 1,
    Password = 2,
    Totp = 3,
}

/// A login credential. There is deliberately no email or phone anywhere in this schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub id: Vec<u8>,
    pub kind: CredentialKind,
    /// Public key or verifier material, opaque to the store.
    pub data: Vec<u8>,
    pub user_verification: bool,
    pub created_at: UtcMicros,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmRecord {
    pub issuer: IssuerId,
    pub public_key: [u8; 32],
}

/// The complete durable state change for a successful account recovery.
/// Implementations must apply all fields atomically or none of them.
pub struct RecoveryUpdate {
    /// Number of log events observed while validating the recovery.
    pub expected_seq: u64,
    pub events: Vec<Vec<u8>>,
    pub password: Credential,
    pub old_password: Option<Credential>,
    pub sealed_asb: Vec<u8>,
    pub verifiers: Vec<Verifier>,
}

/// Who may start a conversation with an account (RFC 0001 amendment 21).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DmPolicy {
    /// Anyone who is not blocked lands in the inbox.
    Open = 0,
    /// Strangers land in a bounded request box until accepted. The default.
    #[default]
    Requests = 1,
    /// Only accounts already accepted.
    Closed = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmRelation {
    Accepted = 1,
    Blocked = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmLimits {
    pub max_items: u32,
    pub max_requests_per_sender: u32,
    pub max_request_senders: u32,
}

pub struct NewDm {
    pub sender: AccountRef,
    pub client_msg_id: [u8; 16],
    pub received_at: UtcMicros,
    /// The sender-signed envelope, opaque to the store.
    pub envelope: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmItem {
    /// Per-recipient, gapless in assignment, never reused.
    pub seq: u64,
    pub sender: AccountRef,
    pub client_msg_id: [u8; 16],
    pub received_at: UtcMicros,
    pub envelope: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmStored {
    Stored(u64),
    /// The same (sender, id) was already stored: a retry, acknowledged without storing twice.
    Duplicate,
    /// A limit was hit. The caller reports this; nothing is silently dropped.
    Full,
}

/// A message waiting to be relayed to another realm's Identity Server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundDm {
    pub id: u64,
    pub dest: IssuerId,
    pub envelope: Vec<u8>,
    pub attempts: u32,
}

/// A pointer left at an account's identity server: a guild it is in has moved (or been put somewhere new), and where to look. Only a hint: the account's computer checks it
/// against the guild's own signed log before it goes anywhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuildNote {
    pub guild: [u8; 16],
    /// The enrollment link of the server the guild is now on.
    pub link: String,
    /// When the note was left (Unix microseconds).
    pub at: UtcMicros,
}

/// Everything the Identity Server persists. It stores and serves Account Key Logs but cannot write
/// to them: appended events are verified against the ARK by the caller before they get here.
pub trait IdentityStore: Send + Sync {
    fn create_realm(&self, realm: &RealmRecord) -> Result<()>;
    fn realm(&self, issuer: &IssuerId) -> Result<Option<RealmRecord>>;
    /// The realm this database belongs to, if one was created. A database serves exactly one realm.
    fn only_realm(&self) -> Result<Option<RealmRecord>>;

    /// Creates an account with its genesis log event and the realm's binding. `Conflict` if the handle is taken.
    fn create_account(&self, issuer: &IssuerId, account: &AccountRecord, genesis_event: &[u8], binding: &[u8]) -> Result<()>;
    fn account(&self, issuer: &IssuerId, subject: &SubjectId) -> Result<Option<AccountRecord>>;
    fn account_by_handle(&self, issuer: &IssuerId, handle: &str) -> Result<Option<AccountRecord>>;
    fn set_status(&self, account: &AccountRef, status: AccountStatus) -> Result<()>;
    /// Accounts waiting for approval, oldest first.
    fn pending_accounts(&self, issuer: &IssuerId) -> Result<Vec<AccountRecord>>;
    /// How many accounts the server has, in any state.
    fn account_count(&self) -> Result<u64>;
    fn account_binding(&self, account: &AccountRef) -> Result<Option<Vec<u8>>>;
    /// A page of the server's accounts, the newest first, for the team's list of users: those whose handle contains `query` (any case; what is typed is text, never a pattern:
    /// `%` and `_` mean themselves) and, when `status` is given, only those in that state. Returns the page and how many accounts match in all.
    fn accounts_page(&self, issuer: &IssuerId, query: &str, status: Option<AccountStatus>, offset: u64, limit: u64) -> Result<(Vec<AccountRecord>, u64)>;
    /// Takes away everything an account holds that is not public, for good: its credentials, recovery kit and codes, vault, picture, direct-message inbox, relations and
    /// policy, and its places on the team. Its handle is freed (the account is renamed). The account's row, its key log and its binding stay: what it signed in guilds is
    /// checked against them for as long as anyone holds it.
    fn purge_account(&self, account: &AccountRef) -> Result<()>;

    /// Compare-and-swap on the log length: `Conflict` unless exactly `expected_seq` events exist.
    fn append_account_log(&self, account: &AccountRef, event: &[u8], expected_seq: u64) -> Result<()>;
    fn account_log(&self, account: &AccountRef) -> Result<Vec<Vec<u8>>>;

    fn add_credential(&self, account: &AccountRef, credential: &Credential) -> Result<()>;
    fn credentials(&self, account: &AccountRef) -> Result<Vec<Credential>>;
    /// The accounts of this realm that hold a passkey with this credential id (normally exactly one).
    fn accounts_by_passkey(&self, issuer: &IssuerId, credential_id: &[u8]) -> Result<Vec<AccountRef>>;
    /// Removes every credential of one kind (account recovery clears passkeys). Returns how many.
    fn remove_credentials_of_kind(&self, account: &AccountRef, kind: CredentialKind) -> Result<usize>;
    /// Compare-and-swap on a credential's data (a passkey's signature counter). False if `old` no longer matches.
    fn replace_credential_data(&self, account: &AccountRef, id: &[u8], old: &[u8], new: &[u8]) -> Result<bool>;

    /// Version-checked write; `expected` is the version the writer last saw.
    fn vault_put(&self, account: &AccountRef, entry: &VaultEntry, expected: Option<u64>, quota_bytes: usize) -> Result<()>;
    fn vault_entries(&self, account: &AccountRef) -> Result<Vec<VaultEntry>>;

    /// The picture an account shows others, held by its realm so other people can fetch it. `None` removes it.
    fn set_avatar(&self, account: &AccountRef, picture: Option<&[u8]>) -> Result<()>;
    fn avatar(&self, account: &AccountRef) -> Result<Option<Vec<u8>>>;

    /// Replaces the account's whole recovery kit: the sealed ASB and one verifier per code.
    fn put_recovery_kit(&self, account: &AccountRef, sealed_asb: &[u8], verifiers: &[Verifier]) -> Result<()>;
    fn sealed_asb(&self, account: &AccountRef) -> Result<Option<Vec<u8>>>;
    /// Looks a code up by its lookup tag. Returns the verifier and whether it was already used.
    fn find_recovery_code(&self, account: &AccountRef, lookup: &[u8; 16]) -> Result<Option<(Verifier, bool)>>;
    /// Marks a code used. Returns false if it was already used (single use).
    fn use_recovery_code(&self, account: &AccountRef, lookup: &[u8; 16]) -> Result<bool>;

    /// Commits a fully validated recovery as one durable transaction. Implementations must not
    /// leave log events, credentials, or the recovery kit changed if any part fails.
    fn complete_recovery(&self, account: &AccountRef, update: RecoveryUpdate) -> Result<()>;

    /// Realm registration invite codes, stored only as hashes.
    fn create_realm_invite(&self, issuer: &IssuerId, code_hash: &[u8; 32], expires_at: UtcMicros, uses: u32) -> Result<()>;
    /// Deletes every registration code (the first account's arrival retires whatever was made before it).
    fn clear_realm_invites(&self, issuer: &IssuerId) -> Result<()>;
    /// Consumes one use. False if unknown, expired, or exhausted. A code made with `u32::MAX` uses never runs out.
    fn consume_realm_invite(&self, issuer: &IssuerId, code_hash: &[u8; 32], now: UtcMicros) -> Result<bool>;

    /// The server's own settings that its admins change while it runs (how people may register, the application questions, what an
    /// applicant answered). `None` removes one.
    fn setting(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn set_setting(&self, key: &str, value: Option<&[u8]>) -> Result<()>;

    // ---- the team that runs this server ----

    /// Makes `account` the owner if the server has none yet (the first person to register). True if it was claimed now.
    fn team_claim_owner(&self, account: &AccountRef) -> Result<bool>;
    fn team_owner(&self, issuer: &IssuerId) -> Result<Option<AccountRef>>;
    /// Makes `to` the owner in place of `from`, if `from` is the owner now (one step, so there is never none and never two). False if `from` is not the owner.
    fn team_transfer_owner(&self, issuer: &IssuerId, from: &AccountRef, to: &AccountRef) -> Result<bool>;
    /// Adds a role, or changes the one with the same id.
    fn team_role_put(&self, role: &TeamRole) -> Result<()>;
    /// Removes a role and takes it from everyone who had it.
    fn team_role_delete(&self, id: &[u8; 16]) -> Result<()>;
    fn team_roles(&self) -> Result<Vec<TeamRole>>;
    fn team_assign(&self, account: &AccountRef, role: &[u8; 16], on: bool) -> Result<()>;
    /// Everyone who holds at least one role, with the roles they hold.
    fn team_members(&self, issuer: &IssuerId) -> Result<Vec<(AccountRef, Vec<[u8; 16]>)>>;

    // ---- notes about guilds that moved ----

    /// Leaves a note for an account: guild `guild` can be found at `link`. At most `per_guild` different links are kept for one guild (the oldest go) and `per_account`
    /// guilds for one account (the oldest guild goes); a note left again with the same link is only refreshed. Notes older than `keep_after` are swept as this runs.
    fn put_guild_note(&self, account: &AccountRef, guild: &[u8; 16], link: &str, at: UtcMicros, per_guild: usize, per_account: usize, keep_after: UtcMicros) -> Result<()>;
    /// What was left for an account, newest first.
    fn guild_notes(&self, account: &AccountRef) -> Result<Vec<GuildNote>>;
    /// Takes away every note about one guild (the account has found it).
    fn delete_guild_notes(&self, account: &AccountRef, guild: &[u8; 16]) -> Result<usize>;

    // ---- direct messages (amendment 21) ----

    fn dm_policy(&self, account: &AccountRef) -> Result<DmPolicy>;
    fn set_dm_policy(&self, account: &AccountRef, policy: DmPolicy) -> Result<()>;
    fn dm_relation(&self, owner: &AccountRef, peer: &AccountRef) -> Result<Option<DmRelation>>;
    /// `None` forgets the relation.
    fn set_dm_relation(&self, owner: &AccountRef, peer: &AccountRef, relation: Option<DmRelation>) -> Result<()>;
    fn dm_relations(&self, owner: &AccountRef, relation: DmRelation) -> Result<Vec<AccountRef>>;

    /// Stores into the recipient's inbox (`request == false`) or request box, enforcing `limits` atomically.
    fn dm_store(&self, recipient: &AccountRef, request: bool, dm: &NewDm, limits: &DmLimits) -> Result<DmStored>;
    fn dm_list(&self, account: &AccountRef, request: bool, after_seq: u64, limit: u32) -> Result<Vec<DmItem>>;
    /// Marks `sender` accepted and moves their requests to the inbox, keeping `seq`. Returns how many moved.
    fn dm_accept(&self, owner: &AccountRef, sender: &AccountRef) -> Result<u64>;
    /// Deletes `sender`'s pending requests. Returns how many.
    fn dm_decline(&self, owner: &AccountRef, sender: &AccountRef) -> Result<u64>;
    /// Deletes inbox items up to and including `up_to_seq`. Returns how many.
    fn dm_purge(&self, account: &AccountRef, up_to_seq: u64) -> Result<u64>;
    /// Deletes everything received before `before`, inbox and requests alike. Returns how many.
    fn dm_sweep(&self, before: UtcMicros) -> Result<u64>;

    fn dm_enqueue(&self, dest: &IssuerId, envelope: &[u8], now: UtcMicros) -> Result<u64>;
    fn dm_due(&self, now: UtcMicros, limit: u32) -> Result<Vec<OutboundDm>>;
    fn dm_delivered(&self, id: u64) -> Result<()>;
    fn dm_retry(&self, id: u64, next_attempt: UtcMicros) -> Result<()>;
    /// Parks the message for an operator. It is kept, never dropped.
    fn dm_dead(&self, id: u64) -> Result<()>;
    fn dm_dead_count(&self) -> Result<u64>;
}
