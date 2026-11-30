//! Server configuration and deployment profiles.
//!
//! RFC 0001 section 19.1. One TOML file configures an installation. The schema is strict
//! (`deny_unknown_fields`): there is no `email`, `smtp`, or `phone` setting to put in it, so a
//! config that tries is rejected rather than silently ignored (section 8.1: email and SMS MUST NOT
//! exist as code, configuration, or a hidden admin option).

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("config does not parse: {0}")]
    Parse(String),
    #[error("invalid configuration: {0}")]
    Invalid(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// One binary, bundled SQLite, local files, in-process everything.
    Personal,
    SmallCommunity,
    /// Separate servers, PostgreSQL, S3-compatible storage, distributed eventing.
    Organization,
    LargeScale,
}

impl Profile {
    /// Profiles that run more than one process need a shared database and shared rate-limit state.
    pub fn is_multi_process(self) -> bool {
        matches!(self, Self::Organization | Self::LargeScale)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Tls {
    /// The installation runs its own CA; clients pin its root (the default for a homelab).
    Private { hosts: Vec<String> },
    /// A publicly trusted certificate; clients also check the installation binding.
    Public { cert_file: PathBuf, key_file: PathBuf, #[serde(default)] hosts: Vec<String> }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "policy", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Registration {
    InviteOnly,
    Open { pow_bits: u32, per_prefix_per_day: u32 },
    /// Registrations wait in an admin queue (proof of work and the per-prefix cap still apply).
    Approval { pow_bits: u32, per_prefix_per_day: u32, #[serde(default = "default_max_pending")] max_pending: usize },
}

fn default_max_pending() -> usize {
    200
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedRealm {
    /// The realm's canonical address: the one its operator names it by (`chat.example.com:7443`).
    pub realm_address: String,
    /// 64 hex characters.
    pub public_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "policy", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RealmTrust {
    /// Only realms an admin enrolled.
    Allowlist { realms: Vec<TrustedRealm> },
    /// Every realm except the ones listed in `denied` (each by its canonical realm address). A realm is learned when a person from
    /// it first logs in, and its key must match its id.
    Open {
        #[serde(default)]
        denied: Vec<String>,
        /// Also learn realms on private networks (a LAN). Left out, it is on when every name in `tls.hosts` is a
        /// local one (private address, `.lan`, `.local`, `.home`, `.internal`, or a bare name), and off otherwise,
        /// so a server on the internet cannot be pointed at its own network by a stranger.
        #[serde(default)]
        allow_private_addresses: Option<bool>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySection {
    pub listen: SocketAddr,
    /// The one address this realm is known by, picked from the addresses it can be reached at (a DNS name is best,
    /// for example `chat.example.com:7443`). It is part of every account's identity and cannot change once accounts
    /// exist. Left out, it is the first name in `tls.hosts` with this server's port.
    #[serde(default)]
    pub realm_address: Option<String>,
    pub registration: Registration,
    /// Other realms' Identity Servers this one exchanges direct messages with, each pinned. Empty = no federation.
    #[serde(default)]
    pub peers: Vec<IdentitySource>,
    /// Enables WebAuthn passkeys (browser and native platform APIs). Omit for native challenge credentials only.
    #[serde(default)]
    pub passkeys: Option<PasskeySection>,
}

/// The relying party for passkeys.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeySection {
    /// The domain credentials are scoped to, e.g. `chat.example.com`. Changing it orphans every passkey.
    pub rp_id: String,
    /// Every accepted client-data origin: `https://chat.example.com`, and for native apps e.g.
    /// `android:apk-key-hash:<base64url SHA-256 of the app signing certificate>`.
    pub origins: Vec<String>,
}

/// Where a standalone Guild Server fetches a realm's account logs, pinned to that Identity Server.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySource {
    /// The realm this source serves, by its canonical realm address.
    pub realm_address: String,
    /// `host:port` of the Identity Server.
    pub address: String,
    /// The Identity Server's pinned root certificate (DER), written to its `data_dir/root.der`.
    pub root_cert_file: PathBuf,
    /// The Identity Server's installation public key: 64 hex characters.
    pub installation_public_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuildSection {
    pub listen: SocketAddr,
    pub realms: RealmTrust,
    #[serde(default)]
    pub identity_sources: Vec<IdentitySource>,
    /// Realms to learn when this server starts, each by the enrollment link its Identity Server prints
    /// (`cryptiom://server/...`, which carries every address, the key and the certificate). Retried until the realm
    /// answers, so the two servers can start in any order. This is how a guild on the same machine or network as its
    /// realm is set up: paste one link.
    #[serde(default)]
    pub realm_links: Vec<String>,
    /// The voice media relay this server sends callers to. Absent means voice channels work for
    /// presence and chat but cannot carry audio.
    #[serde(default)]
    pub media_relay: Option<MediaRelaySection>,
    /// Set this after restoring from a backup: for this many minutes the server accepts only events members signed
    /// before it started (sending back what the restore lost) and refuses new messages, so the history can be
    /// repaired before anything new is built on it. Remove it afterwards. 0 means no recovery window.
    #[serde(default)]
    pub recovery_minutes: u32,
}

/// Where a Guild Server's media relay is.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaRelaySection {
    /// `host:port` (UDP) that clients send media to; shown to them in each ticket.
    pub address: String,
    /// The relay's public key (64 hex characters), written to its `data_dir/relay.pub`.
    pub public_key: String,
}

/// The standalone voice relay (`voice-relay`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelaySection {
    /// UDP address to receive media on.
    pub listen: SocketAddr,
    /// Guild Servers whose tickets it honours: their installation public keys, 64 hex characters each.
    /// May be empty when this process also runs the Guild Server (it then serves that server's calls).
    #[serde(default)]
    pub trusted_guilds: Vec<String>,
    #[serde(default = "default_room_cap")]
    pub max_participants_per_room: usize,
    #[serde(default = "default_session_cap")]
    pub max_sessions: usize,
}

fn default_room_cap() -> usize {
    1000
}

fn default_session_cap() -> usize {
    100_000
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Logging {
    #[serde(default = "default_level")]
    pub level: String,
    /// Off by default. Turning it on logs truncated prefixes only, and must be disclosed in `/v1/policy` (section 14.3).
    #[serde(default)]
    pub log_ip_prefixes: bool,
}

fn default_level() -> String {
    "info".into()
}

impl Default for Logging {
    fn default() -> Self {
        Self { level: default_level(), log_ip_prefixes: false }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub profile: Profile,
    /// Where databases, keys, and blobs live. Identity and guild data use separate database files here.
    pub data_dir: PathBuf,
    pub tls: Tls,
    pub identity: Option<IdentitySection>,
    pub guild: Option<GuildSection>,
    pub relay: Option<RelaySection>,
    /// The operator's backup public key (64 hex characters). When set, `admin backup` writes files sealed
    /// to it, so the server can make backups but not read them (section 19.5).
    #[serde(default)]
    pub backup_public_key: Option<String>,
    #[serde(default)]
    pub logging: Logging,
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let cfg: Config = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.identity.is_none() && self.guild.is_none() && self.relay.is_none() {
            return Err(ConfigError::Invalid("configure at least one of [identity], [guild] and [relay]"));
        }
        if let Some(r) = &self.relay
            // A relay that shares a process with a Guild Server trusts that server automatically, so the list may be empty.
            && ((r.trusted_guilds.is_empty() && self.guild.is_none()) || r.trusted_guilds.iter().any(|k| !is_hex(k, 64)) || r.max_participants_per_room == 0 || r.max_sessions == 0)
        {
            return Err(ConfigError::Invalid("[relay] needs trusted_guilds (64-hex installation public keys) and non-zero limits"));
        }
        if let Some(k) = &self.backup_public_key
            && !is_hex(k, 64)
        {
            return Err(ConfigError::Invalid("backup_public_key must be 64 hex characters"));
        }
        if let Some(m) = self.guild.as_ref().and_then(|g| g.media_relay.as_ref())
            && (m.address.is_empty() || !is_hex(&m.public_key, 64))
        {
            return Err(ConfigError::Invalid("guild.media_relay needs an address and a 64-hex public_key"));
        }
        if self.profile.is_multi_process() {
            // PostgreSQL, S3 storage, and distributed eventing are not implemented yet; refuse
            // rather than quietly run a multi-node profile on process-local state (section 19.4).
            return Err(ConfigError::Invalid("multi-process profiles need the PostgreSQL adapter, which is not implemented yet"));
        }
        match &self.tls {
            Tls::Private { hosts } if hosts.is_empty() => return Err(ConfigError::Invalid("tls.hosts must list at least one name or IP")),
            Tls::Public { hosts, .. } if hosts.is_empty() => return Err(ConfigError::Invalid("public tls.hosts must list at least one certificate DNS name or IP")),
            _ => {}
        }
        if let Some(Registration::Open { pow_bits, per_prefix_per_day } | Registration::Approval { pow_bits, per_prefix_per_day, .. }) = self.identity.as_ref().map(|i| &i.registration)
            && (*pow_bits == 0 || *per_prefix_per_day == 0)
        {
            return Err(ConfigError::Invalid("open registration needs proof of work and a per-prefix cap"));
        }
        if let Some(g) = &self.guild
            && g.realm_links.iter().any(|l| !l.trim().starts_with("cryptiom://server/"))
        {
            return Err(ConfigError::Invalid("guild.realm_links entries must be enrollment links (cryptiom://server/...)"));
        }
        if let Some(GuildSection { realms: RealmTrust::Allowlist { realms }, .. }) = &self.guild {
            // An all-in-one install trusts its own co-located realm automatically; a standalone Guild Server must list one.
            if realms.is_empty() && self.identity.is_none() {
                return Err(ConfigError::Invalid("an allowlist with no realms trusts nobody; list a realm or use policy = \"open\""));
            }
            if realms.iter().any(|r| cryptiom_core::normalize_realm_address(&r.realm_address).is_err() || !is_hex(&r.public_key, 64)) {
                return Err(ConfigError::Invalid("a trusted realm needs a valid realm_address (host or host:port) and a 64-hex public_key"));
            }
        }
        if let Some(g) = &self.guild {
            if g.identity_sources.iter().any(|s| cryptiom_core::normalize_realm_address(&s.realm_address).is_err() || !is_hex(&s.installation_public_key, 64) || s.address.is_empty()) {
                return Err(ConfigError::Invalid("identity_sources need a valid realm_address, a 64-hex installation_public_key, and an address"));
            }
            // An open policy learns realms from the people who log in (and from `realm_links`), so it needs no list;
            // an allowlist has to be told where each realm is.
            let learns_realms = matches!(g.realms, RealmTrust::Open { .. }) || !g.realm_links.is_empty();
            if self.identity.is_none() && g.identity_sources.is_empty() && !learns_realms {
                return Err(ConfigError::Invalid("a standalone Guild Server needs at least one [[guild.identity_sources]] (or realm_links, or policy = \"open\") so it can verify logins"));
            }
        }
        if let Some(i) = &self.identity
            && i.peers.iter().any(|s| cryptiom_core::normalize_realm_address(&s.realm_address).is_err() || !is_hex(&s.installation_public_key, 64) || s.address.is_empty())
        {
            return Err(ConfigError::Invalid("identity peers need a valid realm_address, a 64-hex installation_public_key, and an address"));
        }
        if let Some(p) = self.identity.as_ref().and_then(|i| i.passkeys.as_ref())
            && (p.rp_id.is_empty() || p.origins.is_empty() || p.origins.iter().any(String::is_empty))
        {
            return Err(ConfigError::Invalid("passkeys need an rp_id and at least one origin"));
        }
        if !["error", "warn", "info", "debug", "trace"].contains(&self.logging.level.as_str()) {
            return Err(ConfigError::Invalid("logging.level must be error, warn, info, debug, or trace"));
        }
        Ok(())
    }

    pub fn identity_db(&self) -> PathBuf {
        self.data_dir.join("identity.db")
    }

    pub fn guild_db(&self) -> PathBuf {
        self.data_dir.join("guild.db")
    }

    /// The media relay's long-term secret (HPKE key seed), mode 0600; its public half is `relay_public_file`.
    pub fn relay_key_file(&self) -> PathBuf {
        self.data_dir.join("relay.key")
    }

    pub fn relay_public_file(&self) -> PathBuf {
        self.data_dir.join("relay.pub")
    }

    pub fn installation_key_file(&self) -> PathBuf {
        self.data_dir.join("installation.key")
    }

    /// The operator's local admin channel: a Unix socket whose file permissions are the authentication.
    pub fn admin_socket(&self) -> PathBuf {
        self.data_dir.join("admin.sock")
    }

    pub fn realm_key_file(&self) -> PathBuf {
        self.data_dir.join("realm.key")
    }
}

/// Long-term secrets kept in files under `data_dir`.
pub mod secrets {
    use std::fs;
    use std::io::{self, Write};
    use std::path::Path;

    /// Reads a 32-byte secret stored as 64 hex characters, creating it (mode 0600) on first run.
    /// The file is created exclusively, so two starts cannot race to different keys.
    pub fn load_or_create(path: &Path) -> io::Result<[u8; 32]> {
        match fs::read_to_string(path) {
            Ok(text) => {
                let t = text.trim();
                let bytes: Option<Vec<u8>> = t.as_bytes().chunks_exact(2).map(|pair| std::str::from_utf8(pair).ok().and_then(|s| u8::from_str_radix(s, 16).ok())).collect();
                bytes
                    .and_then(|v| <[u8; 32]>::try_from(v).ok())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("{} is not 64 hex characters (is the key file damaged? restore it from a backup, or delete it to make a new one, which changes this server's identity)", path.display())))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let secret: [u8; 32] = cryptiom_crypto_suite::random::array().map_err(|e| io::Error::other(e.to_string()))?;
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
                let mut f = opts.open(path)?;
                writeln!(f, "{}", secret.iter().map(|b| format!("{b:02x}")).collect::<String>())?;
                f.sync_all()?;
                Ok(secret)
            }
            Err(e) => Err(e),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn created_once_then_stable_and_private() {
            let dir = tempfile::tempdir().unwrap();
            let p = dir.path().join("k");
            let a = load_or_create(&p).unwrap();
            assert_eq!(a, load_or_create(&p).unwrap(), "the same key on every start");
            assert_ne!(a, [0; 32]);
            #[cfg(unix)]
            assert_eq!(std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&p).unwrap().permissions()) & 0o777, 0o600);
            fs::write(&p, "not hex").unwrap();
            assert!(load_or_create(&p).is_err(), "a corrupt key file is an error, never silently replaced");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOMELAB: &str = r#"
profile = "personal"
data_dir = "/var/lib/cryptiom"

[tls]
mode = "private"
hosts = ["chat.home.lan", "192.168.1.10"]

[identity]
listen = "0.0.0.0:7442"
registration = { policy = "invite-only" }

[guild]
listen = "0.0.0.0:7443"
realms = { policy = "allowlist", realms = [] }
"#;

    fn homelab_with_realm() -> String {
        HOMELAB.replace("realms = []", &format!("realms = [{{ realm_address = \"{}\", public_key = \"{}\" }}]", "realm.example:7443", "cd".repeat(32)))
    }

    #[test]
    fn a_homelab_config_parses_with_sensible_defaults() {
        let c = Config::parse(&homelab_with_realm()).unwrap();
        assert_eq!(c.profile, Profile::Personal);
        assert_eq!(c.guild_db(), PathBuf::from("/var/lib/cryptiom/guild.db"));
        assert_ne!(c.guild_db(), c.identity_db(), "identity and guild data are separate files");
        assert_eq!(c.logging, Logging { level: "info".into(), log_ip_prefixes: false }, "IP logging is off by default");
        assert!(matches!(c.tls, Tls::Private { ref hosts } if hosts.len() == 2));
    }

    #[test]
    fn email_sms_and_other_unknown_settings_are_rejected_not_ignored() {
        for extra in ["email = \"admin@example.com\"", "smtp_host = \"mail.example.com\"", "sms_gateway = \"x\"", "phone_verification = true"] {
            let text = format!("{extra}\n{}", homelab_with_realm());
            assert!(matches!(Config::parse(&text), Err(ConfigError::Parse(_))), "{extra}");
        }
        let nested = homelab_with_realm().replace("[identity]\n", "[identity]\nemail_recovery = true\n");
        assert!(matches!(Config::parse(&nested), Err(ConfigError::Parse(_))));
    }

    #[test]
    fn validation_catches_unsafe_or_unsupported_setups() {
        // A standalone Guild Server with an empty allowlist trusts nobody; all-in-one trusts its own realm.
        assert!(Config::parse(HOMELAB).is_ok(), "identity + guild together: the co-located realm is trusted automatically");
        let standalone = HOMELAB.replace("[identity]\nlisten = \"0.0.0.0:7442\"\nregistration = { policy = \"invite-only\" }\n", "");
        assert!(matches!(Config::parse(&standalone), Err(ConfigError::Invalid(m)) if m.contains("trusts nobody")));
        let with_realm = standalone.replace("realms = []", &format!("realms = [{{ realm_address = \"{}\", public_key = \"{}\" }}]", "realm.example:7443", "cd".repeat(32)));
        assert!(matches!(Config::parse(&with_realm), Err(ConfigError::Invalid(m)) if m.contains("identity_sources")), "a standalone guild must be told where to verify logins");
        let sourced = format!("{with_realm}\n[[guild.identity_sources]]\nrealm_address = \"{}\"\naddress = \"id.lan:7442\"\nroot_cert_file = \"/r.der\"\ninstallation_public_key = \"{}\"\n", "realm.example:7443", "ef".repeat(32));
        assert!(Config::parse(&sourced).is_ok(), "{:?}", Config::parse(&sourced));
        let ok = homelab_with_realm();
        assert!(matches!(Config::parse(&ok.replace("realm.example:7443", "not a realm")), Err(ConfigError::Invalid(_))), "bad realm address");
        assert!(matches!(Config::parse(&ok.replace("personal", "organization")), Err(ConfigError::Invalid(m)) if m.contains("PostgreSQL")), "multi-process needs shared state");
        assert!(matches!(Config::parse(&ok.replace("[\"chat.home.lan\", \"192.168.1.10\"]", "[]")), Err(ConfigError::Invalid(_))));
        assert!(matches!(Config::parse(&ok.replace("invite-only\" }", "open\", pow_bits = 0, per_prefix_per_day = 3 }")), Err(ConfigError::Invalid(_))));
        let neither = "profile = \"personal\"\ndata_dir = \"/x\"\n[tls]\nmode = \"private\"\nhosts = [\"a\"]\n";
        assert!(matches!(Config::parse(neither), Err(ConfigError::Invalid(_))));
        assert!(matches!(Config::parse(&ok.replace("data_dir", "data_directory")), Err(ConfigError::Parse(_))));
        let loud = format!("{ok}\n[logging]\nlevel = \"verbose\"\n");
        assert!(matches!(Config::parse(&loud), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn open_realm_policy_and_public_tls_are_accepted() {
        let t = r#"
profile = "small-community"
data_dir = "/d"
[tls]
mode = "public"
cert_file = "/c.pem"
key_file = "/k.pem"
hosts = ["chat.example.org"]
[guild]
listen = "127.0.0.1:7443"
realms = { policy = "open" }
[[guild.identity_sources]]
realm_address = "realm.example:7443"
address = "id.lan:7442"
root_cert_file = "/r.der"
installation_public_key = "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"
[logging]
level = "debug"
log_ip_prefixes = true
"#;
        let c = Config::parse(t).unwrap();
        assert!(c.logging.log_ip_prefixes && c.identity.is_none());
        assert!(!c.profile.is_multi_process());
    }

    #[test]
    fn the_example_configs_in_the_docs_are_valid() {
        for (name, text) in [("dev", include_str!("../../../../docs/examples/dev.toml")), ("home-lan", include_str!("../../../../docs/examples/home-lan.toml"))] {
            let c = Config::parse(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(c.validate().is_ok(), "{name}");
        }
        let home = Config::parse(include_str!("../../../../docs/examples/home-lan.toml")).unwrap();
        assert!(matches!(&home.tls, Tls::Private { hosts } if hosts.len() == 2), "a home server advertises its local and public names");
    }

    #[test]
    fn a_guild_can_learn_its_realm_from_a_link() {
        let base = "profile = \"personal\"\ndata_dir = \"/x\"\n[tls]\nmode = \"private\"\nhosts = [\"a\"]\n[guild]\nlisten = \"0.0.0.0:7443\"\n";
        let open = format!("{base}realms = {{ policy = \"open\", denied = [] }}\nrealm_links = [\"cryptiom://server/abc\"]\n");
        assert!(Config::parse(&open).is_ok(), "an open guild needs no list, and a link is accepted");
        let bad = format!("{base}realms = {{ policy = \"open\" }}\nrealm_links = [\"https://example.org\"]\n");
        assert!(Config::parse(&bad).is_err(), "only enrollment links are accepted");
        let allow_none = format!("{base}realms = {{ policy = \"allowlist\", realms = [] }}\n");
        assert!(Config::parse(&allow_none).is_err(), "an allowlist with nothing and no way to find a realm trusts nobody");
    }
}
