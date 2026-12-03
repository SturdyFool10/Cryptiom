//! Whether passkeys are on, and for which domain, which the team can change while the server runs.
//!
//! The configuration file says how a server starts (its `[identity.passkeys]` section, if it has one). The team can then switch passkeys on or off, and
//! change the relying-party id and the accepted origins, from Settings. What the team chose is kept with the server's other settings and wins over the
//! configuration file from then on; until the team has chosen, the file stands.
//!
//! Turning passkeys off does not delete anyone's passkeys: an account that has one is refused at sign-in (it never falls back to the password alone) until
//! they are turned on again with the same relying-party id. Changing the id orphans every passkey made under the old one.

use super::*;

pub use cryptiom_auth_passkey::RelyingParty;

pub use cryptiom_constants::backend::identity_service::passkeys::MAX_ORIGINS;
pub use cryptiom_constants::backend::identity_service::passkeys::MAX_NAME_CHARS;

use cryptiom_constants::backend::identity_service::passkeys::KEY;

/// What the team sees and sets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyPolicy {
    pub enabled: bool,
    pub rp_id: String,
    pub origins: Vec<String>,
}

/// Whether `id` can be a relying-party id: a host name (labels of letters, digits and hyphens joined by dots), or an address, with no scheme, port, path or spaces.
pub fn valid_rp_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= MAX_NAME_CHARS
        && !id.starts_with('.')
        && !id.ends_with('.')
        && id.split('.').all(|label| !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-') && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// The host of an `https://host[:port]` origin, or none if it is not a plain web origin.
fn https_host(origin: &str) -> Option<&str> {
    let rest = origin.strip_prefix("https://")?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) {
        return None;
    }
    Some(rest.rsplit_once(':').filter(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit())).map_or(rest, |(host, _)| host))
}

/// Whether `origin` is one a passkey can be made for under `rp_id`: a web origin on that domain (or a subdomain of it), or an app's own identity
/// (`android:apk-key-hash:...`, `ios:...`), which names no host.
fn origin_fits(rp_id: &str, origin: &str) -> bool {
    if origin.chars().count() > MAX_NAME_CHARS || origin.chars().any(|c| c.is_control() || c == ' ') {
        return false;
    }
    match https_host(origin) {
        Some(host) => host == rp_id || host.ends_with(&format!(".{rp_id}")),
        None => !origin.starts_with("http") && origin.contains(':') && !origin.starts_with("https://"),
    }
}

/// Checks what the team asked for. Switching passkeys on needs an id and at least one origin that fits it.
pub fn check(policy: &PasskeyPolicy) -> Result<(), &'static str> {
    if !policy.enabled {
        return Ok(());
    }
    if !valid_rp_id(&policy.rp_id) {
        return Err("the relying-party id is the domain people reach this server by, like chat.example.com: no https://, no port, no slashes");
    }
    if policy.origins.is_empty() || policy.origins.len() > MAX_ORIGINS {
        return Err("list between 1 and 8 accepted origins, like https://chat.example.com");
    }
    if !policy.origins.iter().all(|o| origin_fits(&policy.rp_id, o)) {
        return Err("every origin has to be https:// on the relying-party id's domain (or one of its subdomains), or an app's own identity like android:apk-key-hash:...");
    }
    Ok(())
}

fn encode(policy: &PasskeyPolicy) -> Vec<u8> {
    if policy.enabled {
        let mut lines = vec!["on".to_owned(), policy.rp_id.clone()];
        lines.extend(policy.origins.iter().cloned());
        lines.join("\n").into_bytes()
    } else {
        b"off".to_vec()
    }
}

fn decode(bytes: &[u8]) -> Option<PasskeyPolicy> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.lines();
    match lines.next()? {
        "off" => Some(PasskeyPolicy { enabled: false, rp_id: String::new(), origins: Vec::new() }),
        "on" => {
            let rp_id = lines.next()?.to_owned();
            Some(PasskeyPolicy { enabled: true, rp_id, origins: lines.map(str::to_owned).filter(|o| !o.is_empty()).collect() })
        }
        _ => None,
    }
}

impl<S: IdentityStore> IdentityService<S> {
    /// At start-up: what the team chose last time, if they ever chose, else what the configuration file says (`from_config`, none for passkeys off).
    pub fn init_passkeys(&self, from_config: Option<RelyingParty>) -> Result<(), ProtocolError> {
        let chosen = self.store.setting(KEY).map_err(store_err)?.and_then(|bytes| decode(&bytes));
        match chosen {
            Some(policy) if policy.enabled && check(&policy).is_ok() => self.enable_passkeys(RelyingParty { rp_id: policy.rp_id, origins: policy.origins }),
            Some(_) => {}
            None => {
                if let Some(rp) = from_config {
                    self.enable_passkeys(rp);
                }
            }
        }
        Ok(())
    }

    /// The domain and origin to suggest, from this realm's own address (`host:port`): the host, and `https://` and the host.
    pub fn suggested_passkey_names(&self) -> (String, String) {
        let host = self.realm_address().rsplit_once(':').map_or(self.realm_address(), |(host, _)| host).trim_matches(['[', ']']).to_owned();
        let origin = format!("https://{host}");
        (host, origin)
    }

    /// Whether passkeys are on, and for which id and origins. Needs the right to run the team.
    pub fn team_passkeys(&self, token: &Token) -> Result<PasskeyPolicy, ProtocolError> {
        self.team_caller(token, team::perm::MANAGE_TEAM)?;
        Ok(match self.passkey_relying_party() {
            Some(rp) => PasskeyPolicy { enabled: true, rp_id: rp.rp_id, origins: rp.origins },
            None => PasskeyPolicy { enabled: false, rp_id: String::new(), origins: Vec::new() },
        })
    }

    /// Turns passkeys on or off, or changes their id and origins, from now on (and after a restart). Needs the right to run the team. Origins are
    /// trimmed, and repeats and blanks dropped.
    pub fn team_set_passkeys(&self, token: &Token, policy: &PasskeyPolicy) -> Result<(), ProtocolError> {
        self.team_caller(token, team::perm::MANAGE_TEAM)?;
        let mut origins: Vec<String> = Vec::new();
        for origin in policy.origins.iter().map(|o| o.trim().trim_end_matches('/').to_owned()).filter(|o| !o.is_empty()) {
            if !origins.contains(&origin) {
                origins.push(origin);
            }
        }
        let policy = PasskeyPolicy { enabled: policy.enabled, rp_id: policy.rp_id.trim().to_ascii_lowercase(), origins };
        check(&policy).map_err(|why| perr(ErrorCode::Forbidden, why))?;
        self.store.set_setting(KEY, Some(&encode(&policy))).map_err(store_err)?;
        if policy.enabled {
            self.enable_passkeys(RelyingParty { rp_id: policy.rp_id, origins: policy.origins });
        } else {
            *self.passkeys.write().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(rp_id: &str, origins: &[&str]) -> PasskeyPolicy {
        PasskeyPolicy { enabled: true, rp_id: rp_id.into(), origins: origins.iter().map(|o| (*o).to_owned()).collect() }
    }

    #[test]
    fn an_id_is_a_host_name_and_nothing_else() {
        for good in ["chat.example.com", "example.com", "localhost", "127.0.0.1", "a-b.example.org"] {
            assert!(valid_rp_id(good), "{good}");
        }
        for bad in ["", "https://chat.example.com", "chat.example.com:7442", "chat.example.com/path", "-bad.example.com", "chat..example.com", ".example.com", "example.com.", "has space.com"] {
            assert!(!valid_rp_id(bad), "{bad}");
        }
    }

    #[test]
    fn origins_have_to_belong_to_the_id() {
        assert!(check(&on("chat.example.com", &["https://chat.example.com"])).is_ok());
        assert!(check(&on("example.com", &["https://chat.example.com", "https://example.com:8443"])).is_ok(), "a subdomain, and a port");
        assert!(check(&on("chat.example.com", &["https://chat.example.com", "android:apk-key-hash:abc123"])).is_ok(), "an app's own identity names no host");
        assert!(check(&on("chat.example.com", &["https://evil.example.org"])).is_err());
        assert!(check(&on("chat.example.com", &["https://notchat.example.com"])).is_err(), "a lookalike is not a subdomain");
        assert!(check(&on("chat.example.com", &["http://chat.example.com"])).is_err(), "not https");
        assert!(check(&on("chat.example.com", &[])).is_err(), "on needs an origin");
        assert!(check(&on("chat.example.com", &["https://chat.example.com/login"])).is_err(), "an origin has no path");
        assert!(check(&PasskeyPolicy { enabled: false, rp_id: String::new(), origins: vec![] }).is_ok(), "off needs nothing");
    }

    #[test]
    fn what_is_kept_comes_back() {
        let p = on("chat.example.com", &["https://chat.example.com", "android:apk-key-hash:abc"]);
        assert_eq!(decode(&encode(&p)), Some(p));
        let off = PasskeyPolicy { enabled: false, rp_id: String::new(), origins: vec![] };
        assert_eq!(decode(&encode(&off)), Some(off));
        assert_eq!(decode(b"nonsense"), None);
    }
}
