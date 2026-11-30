//! Passkeys on a phone, by QR code (the FIDO "hybrid" transport, formerly caBLE).
//!
//! The app shows a QR code; the phone's camera scans it and the phone announces itself over Bluetooth (which proves it is
//! near this computer); the two then talk through an end-to-end encrypted tunnel, and the phone's own passkey manager
//! (with its fingerprint or PIN) makes or uses the passkey. Nothing but the passkey's public half comes back.
//!
//! What it needs, and who else is involved:
//!
//! * A Bluetooth adapter on this computer, and permission to use it.
//! * The phone's operator relays the encrypted tunnel (Apple's or Google's well-known tunnel server, chosen by the phone).
//!   It sees that two devices connected and when, never what they say. This is the one place a third party appears, and
//!   only if someone chooses this method.
//! * Android and iOS phones with passkeys support it. The passkey lives in the phone's manager, so it follows the
//!   phone's own backup and sync, outside Cryptiom's control.
//!
//! The library that does the transport warns that its implementation is incomplete and not security reviewed; so is this
//! use of it. Hardware keys (`HardwareKeys`) remain the local option.

use std::sync::Mutex;
use std::sync::mpsc::{Sender, channel};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::json;
use webauthn_authenticator_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse, Url, WebauthnAuthenticator};
use webauthn_authenticator_rs::types::{CableRequestType, CableState, EnrollSampleStatus};
use webauthn_authenticator_rs::ui::UiCallback;
use webauthn_authenticator_rs::AuthenticatorBackend;

use crate::{Authenticator, Created, CreateRequest, GetRequest, PasskeyError, Prompt, Signed};

fn phone_error(e: impl std::fmt::Display) -> PasskeyError {
    PasskeyError::Phone(e.to_string())
}

/// The WebAuthn creation options for a request, in the JSON a browser would be given.
fn creation_options(req: &CreateRequest<'_>, timeout: Duration) -> Result<CreationChallengeResponse, PasskeyError> {
    let exclude: Vec<_> = req.exclude.iter().map(|id| json!({"type": "public-key", "id": B64.encode(id)})).collect();
    serde_json::from_value(json!({ "publicKey": {
        "rp": { "name": req.ceremony.rp.id, "id": req.ceremony.rp.id },
        "user": { "id": B64.encode(req.user_handle), "name": req.user_name, "displayName": req.user_name },
        "challenge": B64.encode(req.ceremony.challenge),
        // ES256 first (every authenticator does it), EdDSA as a courtesy; the realm accepts both.
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}],
        "timeout": u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
        "excludeCredentials": exclude,
        "authenticatorSelection": { "residentKey": "preferred", "requireResidentKey": false, "userVerification": "preferred" },
        // The realm must not be able to tell which phone or key made the passkey.
        "attestation": "none",
    }}))
    .map_err(|e| phone_error(format!("building the request: {e}")))
}

fn request_options(req: &GetRequest<'_>, timeout: Duration) -> Result<RequestChallengeResponse, PasskeyError> {
    let allow: Vec<_> = req.allow.iter().map(|id| json!({"type": "public-key", "id": B64.encode(id)})).collect();
    serde_json::from_value(json!({ "publicKey": {
        "challenge": B64.encode(req.ceremony.challenge),
        "timeout": u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
        "rpId": req.ceremony.rp.id,
        "allowCredentials": allow,
        "userVerification": if req.require_uv { "required" } else { "preferred" },
    }}))
    .map_err(|e| phone_error(format!("building the request: {e}")))
}

fn origin_url(origin: &str) -> Result<Url, PasskeyError> {
    if !origin.starts_with("https://") {
        return Err(phone_error(format!("the origin {origin:?} is not a https:// web address, so a phone cannot be asked on its behalf; the realm needs a https:// origin in its passkey settings")));
    }
    Url::parse(origin).map_err(|e| phone_error(format!("the origin {origin:?} is not a web address, so a phone cannot be asked on its behalf ({e}); the realm needs a https:// origin in its passkey settings")))
}

/// Makes a passkey on any authenticator the library can drive (a phone over hybrid, or a software one in tests).
pub fn create_with(backend: &mut dyn AuthenticatorBackend, req: &CreateRequest<'_>, timeout: Duration) -> Result<Created, PasskeyError> {
    let origin = origin_url(req.ceremony.origin)?;
    let made = backend.do_registration(origin, creation_options(req, timeout)?).map_err(phone_error)?;
    Ok(Created { client_data_json: made.response.client_data_json.to_vec(), attestation_object: made.response.attestation_object.to_vec() })
}

/// Signs a challenge with an existing passkey on any authenticator the library can drive.
pub fn get_with(backend: &mut dyn AuthenticatorBackend, req: &GetRequest<'_>, timeout: Duration) -> Result<Signed, PasskeyError> {
    let origin = origin_url(req.ceremony.origin)?;
    let got = backend.do_authentication(origin, request_options(req, timeout)?).map_err(phone_error)?;
    Ok(Signed { credential_id: got.raw_id.to_vec(), client_data_json: got.response.client_data_json.to_vec(), authenticator_data: got.response.authenticator_data.to_vec(), signature: got.response.signature.to_vec() })
}

/// Sends the transport's callbacks to the UI as [`Prompt`]s.
#[derive(Debug)]
struct PromptUi {
    prompts: Mutex<Sender<Prompt>>,
}

impl PromptUi {
    fn send(&self, p: Prompt) {
        if let Ok(tx) = self.prompts.lock() {
            let _ = tx.send(p);
        }
    }
}

impl UiCallback for PromptUi {
    fn request_pin(&self) -> Option<String> {
        let (tx, rx) = channel();
        self.send(Prompt::NeedPin { reply: tx });
        rx.recv_timeout(Duration::from_secs(120)).ok()
    }

    fn request_touch(&self) {
        self.send(Prompt::Touch);
    }

    fn processing(&self) {
        self.send(Prompt::Status("Working...".into()));
    }

    fn fingerprint_enrollment_feedback(&self, _remaining_samples: u32, _feedback: Option<EnrollSampleStatus>) {}

    fn cable_qr_code(&self, _request_type: CableRequestType, url: String) {
        self.send(Prompt::ShowQr { url });
    }

    fn dismiss_qr_code(&self) {
        self.send(Prompt::HideQr);
    }

    fn cable_status_update(&self, state: CableState) {
        self.send(Prompt::Status(
            match state {
                CableState::ConnectingToTunnelServer => "Connecting to your phone...",
                CableState::WaitingForInitiatorConnection | CableState::Handshaking => "Securing the connection to your phone...",
                CableState::WaitingForAuthenticatorResponse => "Approve it on your phone.",
                _ => "Working...",
            }
            .into(),
        ));
    }
}

/// A passkey kept on a phone, reached by QR code.
pub struct PhoneAuthenticator {
    pub timeout: Duration,
}

impl PhoneAuthenticator {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    /// Runs one ceremony: shows the QR code, waits for the phone, then does the request over the tunnel.
    fn run<T>(&self, kind: CableRequestType, prompts: &Sender<Prompt>, act: impl FnOnce(&mut dyn AuthenticatorBackend) -> Result<T, PasskeyError>) -> Result<T, PasskeyError> {
        let ui = PromptUi { prompts: Mutex::new(prompts.clone()) };
        // The tunnel's background tasks need a runtime that stays up for the whole ceremony.
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|e| phone_error(format!("starting the network runtime: {e}")))?;
        let _inside = runtime.enter();
        let connect = tokio::time::timeout(self.timeout, webauthn_authenticator_rs::cable::connect_cable_authenticator(kind, &ui));
        let mut phone = match runtime.block_on(connect) {
            Err(_) => return Err(PasskeyError::TimedOut),
            Ok(Err(webauthn_authenticator_rs::prelude::WebauthnCError::PermissionDenied)) => return Err(phone_error("Bluetooth access was refused; allow this app to use Bluetooth")),
            Ok(Err(e)) => return Err(phone_error(format!("{e:?} (is Bluetooth on, and is the phone close by?)"))),
            Ok(Ok(p)) => p,
        };
        act(&mut phone)
    }
}

impl Authenticator for PhoneAuthenticator {
    fn create(&self, req: &CreateRequest<'_>, prompts: &Sender<Prompt>) -> Result<Created, PasskeyError> {
        let timeout = self.timeout;
        self.run(CableRequestType::DiscoverableMakeCredential, prompts, |phone| create_with(phone, req, timeout))
    }

    fn get(&self, req: &GetRequest<'_>, prompts: &Sender<Prompt>) -> Result<Signed, PasskeyError> {
        let timeout = self.timeout;
        self.run(CableRequestType::GetAssertion, prompts, |phone| get_with(phone, req, timeout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Ceremony, RelyingParty};
    use cryptiom_auth_passkey::{RelyingParty as ServerRp, StoredPasskey, verify_assertion, verify_registration};
    use webauthn_authenticator_rs::softpasskey::SoftPasskey;

    const RP: &str = "chat.example";
    const ORIGIN: &str = "https://chat.example";

    fn rp() -> RelyingParty {
        RelyingParty { id: RP.into(), origins: vec![ORIGIN.into()] }
    }

    /// What the realm checks with.
    fn server() -> ServerRp {
        ServerRp { rp_id: RP.into(), origins: vec![ORIGIN.into()] }
    }

    #[test]
    fn a_passkey_made_through_the_bridge_is_accepted_by_the_realm_and_then_signs_in() {
        let (rp, mut phone) = (rp(), SoftPasskey::new(false));
        let t = Duration::from_secs(30);

        // Creating: the challenge is the realm's, the origin is a web address the realm lists.
        let challenge = [7u8; 32];
        let created = create_with(&mut phone, &CreateRequest { ceremony: Ceremony { rp: &rp, origin: ORIGIN, challenge }, user_handle: b"alice", user_name: "alice", exclude: &[] }, t).unwrap();
        let registered = verify_registration(&server(), &challenge, &created.client_data_json, &created.attestation_object).expect("the realm accepts the passkey");

        // Signing in later: the realm's new challenge, the credential it stored.
        let challenge = [9u8; 32];
        let signed = get_with(&mut phone, &GetRequest { ceremony: Ceremony { rp: &rp, origin: ORIGIN, challenge }, allow: std::slice::from_ref(&registered.credential_id), require_uv: false }, t).unwrap();
        assert_eq!(signed.credential_id, registered.credential_id);
        let stored = StoredPasskey { key: registered.passkey.key.clone(), sign_count: 0 };
        verify_assertion(&server(), &challenge, &stored, &signed.client_data_json, &signed.authenticator_data, &signed.signature).expect("the realm accepts the assertion");

        // A signature over another challenge is refused: the bridge really signs the realm's challenge.
        assert!(verify_assertion(&server(), &[1u8; 32], &stored, &signed.client_data_json, &signed.authenticator_data, &signed.signature).is_err());
    }

    #[test]
    fn an_origin_that_is_not_a_web_address_says_what_to_change() {
        let (rp, mut phone) = (rp(), SoftPasskey::new(false));
        let req = CreateRequest { ceremony: Ceremony { rp: &rp, origin: "android:apk-key-hash:abc", challenge: [0; 32] }, user_handle: b"a", user_name: "a", exclude: &[] };
        let e = create_with(&mut phone, &req, Duration::from_secs(5)).unwrap_err();
        assert!(e.to_string().contains("https://"), "{e}");
    }

    #[test]
    fn the_transports_callbacks_become_prompts() {
        let (tx, rx) = crate::prompts();
        let ui = PromptUi { prompts: Mutex::new(tx) };
        ui.cable_qr_code(CableRequestType::MakeCredential, "FIDO:/123".into());
        ui.cable_status_update(CableState::WaitingForAuthenticatorResponse);
        ui.dismiss_qr_code();
        assert!(matches!(rx.recv().unwrap(), Prompt::ShowQr { url } if url == "FIDO:/123"));
        assert!(matches!(rx.recv().unwrap(), Prompt::Status(s) if s.contains("phone")));
        assert!(matches!(rx.recv().unwrap(), Prompt::HideQr));
    }
}
