//! Reaching a server: picking an address that answers, the pinned connection, and signing in.

use super::*;

/// The address that last worked for each server (by installation key), tried first next time. A server on a home
/// network is usually listed twice: its local address and its public one; from outside only one of them works.
pub(super) static LAST_GOOD: std::sync::Mutex<std::collections::BTreeMap<[u8; 32], String>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

use cryptiom_constants::frontend::client::client::PROBE;

pub(super) fn candidates(e: &Enrollment) -> Vec<String> {
    let mut all: Vec<String> = e.addresses().into_iter().map(str::to_owned).collect();
    if let Some(good) = LAST_GOOD
        .lock()
        .ok()
        .and_then(|m| m.get(&e.installation_key).cloned())
        && let Some(i) = all.iter().position(|a| *a == good)
    {
        all.swap(0, i);
    }
    all
}

/// The host of the address that reached this server last (to pick the voice relay address that goes with it).
pub(super) fn reached_host(e: &Enrollment) -> Option<String> {
    LAST_GOOD
        .lock()
        .ok()?
        .get(&e.installation_key)
        .map(|a| a.rsplit_once(':').map_or(a.as_str(), |(h, _)| h).to_owned())
}

/// Picks the relay address (of a comma-separated list) that is on the same host the client used for the server, so a
/// person on the home network gets the local address and a person outside gets the public one.
pub(super) fn pick_relay(list: &str, host: Option<&str>) -> Option<std::net::SocketAddr> {
    let all: Vec<&str> = list
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .collect();
    let preferred = host.and_then(|h| {
        all.iter()
            .find(|a| a.rsplit_once(':').is_some_and(|(x, _)| x == h))
    });
    preferred
        .into_iter()
        .chain(all.iter())
        .find_map(|a| a.to_socket_addrs().ok().and_then(|mut r| r.next()))
}

pub(crate) fn transport(e: &Enrollment) -> Result<PinnedTls> {
    let mut last = String::from("no address");
    for a in candidates(e) {
        let Some(addr) = a.to_socket_addrs().ok().and_then(|mut r| r.next()) else {
            last = format!("cannot resolve {a}");
            continue;
        };
        match std::net::TcpStream::connect_timeout(&addr, PROBE) {
            Ok(_) => {
                if let Ok(mut m) = LAST_GOOD.lock() {
                    m.insert(e.installation_key, a.clone());
                }
                let name = Enrollment::server_name_for(&a).map_err(local)?;
                return if e.root_der.is_empty() {
                    // No certificate to check: the installation-key proof, which every caller checks against the key it holds, is what names the server.
                    PinnedTls::new_unrooted(addr, name, TIMEOUT)
                } else {
                    PinnedTls::new(addr, name, &e.root(), TIMEOUT)
                };
            }
            Err(err) => last = format!("{a}: {err}"),
        }
    }
    Err(ClientError::Network(format!(
        "could not reach the server ({last})"
    )))
}

/// Signs in with the saved password hash. An account with a passkey also needs the passkey, which the provider the app
/// set asks the person for.
pub(crate) fn sign_in(
    ident: &mut IdentityServer<PinnedTls>,
    me: &DeviceIdentity,
    verifier_hex: Option<&str>,
    passkeys: Option<&mut (dyn crate::passkeys::PasskeyProvider + 'static)>,
) -> Result<Tokens> {
    let verifier: [u8; 32] = unhex(verifier_hex.ok_or_else(|| local("this profile has no saved password, so it cannot sign in by itself; sign in again with your password"))?)?;
    sign_in_as(
        ident,
        &me.handle,
        &me.device_id(),
        &verifier,
        None,
        passkeys,
    )
}

pub(crate) fn sign_in_as(
    ident: &mut IdentityServer<PinnedTls>,
    handle: &str,
    device: &cryptiom_core::DeviceId,
    verifier: &[u8; 32],
    enroll: Option<&VerifyingKey>,
    passkeys: Option<&mut (dyn crate::passkeys::PasskeyProvider + 'static)>,
) -> Result<Tokens> {
    match ident.login_as(handle, device, verifier, enroll)? {
        crate::identity::LoginOutcome::Session(t) => Ok(t),
        crate::identity::LoginOutcome::Passkey(step) => {
            let provider = passkeys.ok_or_else(|| local("this account is protected by a passkey, but this app has no way to ask for it right now"))?;
            let (rp_id, origins) = ident.passkey_relying_party()?;
            let signed = provider
                .sign(&crate::passkeys::PasskeySign {
                    rp_id: &rp_id,
                    origins: &origins,
                    challenge: step.challenge,
                    credential_ids: &step.credential_ids,
                    require_user_verification: false,
                })
                .map_err(local)?;
            ident.complete_passkey(
                &step,
                &signed.credential_id,
                &signed.client_data_json,
                &signed.authenticator_data,
                &signed.signature,
            )
        }
    }
}

pub(crate) fn pinned(e: &Enrollment) -> Result<VerifyingKey> {
    VerifyingKey::from_bytes(&e.installation_key)
        .map_err(|_| local("the server link has an invalid key"))
}

impl ClientError {
    pub(super) fn needs_reconnect(&self) -> bool {
        matches!(
            self,
            Self::Network(_)
                | Self::Server {
                    code: ErrorCode::Unauthenticated | ErrorCode::InvalidSession,
                    ..
                }
        )
    }
}
