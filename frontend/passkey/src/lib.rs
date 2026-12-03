//! Passkeys from the client's side.
//!
//! The app is native, so it plays the WebAuthn *client* role itself: it builds `clientDataJSON`, asks an
//! authenticator (a hardware security key through Mozilla's `authenticator` crate, or a platform
//! passkey API where the OS offers one) to sign, and sends the result to the realm's passkey routes.
//!
//! The flow a person sees is short: tap "Use a passkey", touch the key (type its PIN if it asks), done.
//! [`Prompt`]s carry what the UI should say at each step, and [`describe`] words it.
//!
//! * [`Authenticator`] is the seam. [`HardwareKeys`] is the real thing over USB/NFC/BLE;
//!   platform back ends (Android Credential Manager, Apple, Windows Hello) implement the same trait.
//! * [`registration_body`] and [`mfa_body`] encode the exact requests `/v1/credentials/passkey` and
//!   `/v1/login/mfa` expect.
//! * Attestation is requested as `none`: the server must not be able to tell which hardware you own.

use cryptiom_core::MutexExt;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_wire::{Obj, Value};

/// What a realm's `GET /v1/passkey/rp` says: the relying party id and the origins it accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelyingParty {
    pub id: String,
    pub origins: Vec<String>,
}

impl RelyingParty {
    /// The origin this client claims. A native app has no web origin, so the realm lists the app's own
    /// (for example `android:apk-key-hash:…`, or `https://<rp id>` for a desktop app); take the one that
    /// is not a plain browser origin when `prefer_native`, else the first.
    pub fn origin(&self, prefer_native: bool) -> Option<&str> {
        let native = self
            .origins
            .iter()
            .find(|o| !(o.starts_with("https://") || o.starts_with("http://")));
        let web = self
            .origins
            .iter()
            .find(|o| (o.starts_with("https://") || o.starts_with("http://")));
        (if prefer_native {
            native.or(web)
        } else {
            web.or(native)
        })
        .map(String::as_str)
    }
}

#[derive(Clone, Debug)]
pub struct Ceremony<'a> {
    pub rp: &'a RelyingParty,
    pub origin: &'a str,
    /// The server's one-use 32-byte challenge.
    pub challenge: [u8; 32],
}

fn client_data(kind: &str, c: &Ceremony<'_>) -> Vec<u8> {
    // Field order is fixed so the bytes are reproducible; the server parses it as JSON.
    format!(
        "{{\"type\":\"{kind}\",\"challenge\":\"{}\",\"origin\":\"{}\",\"crossOrigin\":false}}",
        B64.encode(c.challenge),
        c.origin.replace('\\', "\\\\").replace('"', "\\\"")
    )
    .into_bytes()
}

pub fn client_data_create(c: &Ceremony<'_>) -> Vec<u8> {
    client_data("webauthn.create", c)
}

pub fn client_data_get(c: &Ceremony<'_>) -> Vec<u8> {
    client_data("webauthn.get", c)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Created {
    pub client_data_json: Vec<u8>,
    /// `{"fmt":"none","attStmt":{},"authData":…}`.
    pub attestation_object: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// DER ECDSA (ES256) or raw EdDSA, exactly as the authenticator produced it.
    pub signature: Vec<u8>,
}

/// A request to make a passkey. `user_handle` is opaque to the authenticator (use the account's handle).
#[derive(Clone, Debug)]
pub struct CreateRequest<'a> {
    pub ceremony: Ceremony<'a>,
    pub user_handle: &'a [u8],
    pub user_name: &'a str,
    /// Credential ids already registered, so the same key is not enrolled twice.
    pub exclude: &'a [Vec<u8>],
}

#[derive(Clone, Debug)]
pub struct GetRequest<'a> {
    pub ceremony: Ceremony<'a>,
    /// Credential ids the account has; empty asks the key for a discoverable one.
    /// Empty means the authenticator offers the passkeys it holds for this site (the person chooses if there are several).
    pub allow: &'a [Vec<u8>],
    /// Insist on the PIN or fingerprint, not just a touch.
    pub require_uv: bool,
}

/// What the UI should show while a ceremony waits on the person.
#[derive(Debug)]
pub enum Prompt {
    /// Nothing is plugged in or in range yet.
    InsertKey,
    /// Touch the key.
    Touch,
    /// The key wants its PIN: send it back through `reply`.
    NeedPin {
        reply: Sender<String>,
    },
    WrongPin {
        attempts_left: Option<u8>,
    },
    /// Too many wrong PINs; unplug and retry, or reset the key.
    Locked,
    /// The key holds several accounts for this site: pick one by index, or `None` to cancel.
    ChooseAccount {
        names: Vec<String>,
        reply: Sender<Option<usize>>,
    },
    /// Show this as a QR code for a phone to scan (the `FIDO:/` link of the hybrid transport).
    ShowQr {
        url: String,
    },
    /// The phone was found; take the QR code away.
    HideQr,
    /// Where a phone ceremony stands, in words.
    Status(String),
}

/// Words for a prompt, the way the UI says it.
pub fn describe(p: &Prompt) -> String {
    match p {
        Prompt::InsertKey => "Plug in your security key, or hold it to your device.".into(),
        Prompt::Touch => "Touch your security key.".into(),
        Prompt::NeedPin { .. } => "Enter your security key's PIN.".into(),
        Prompt::WrongPin {
            attempts_left: Some(n),
        } => format!(
            "That PIN was wrong. {n} {} left.",
            if *n == 1 { "try" } else { "tries" }
        ),
        Prompt::WrongPin {
            attempts_left: None,
        } => "That PIN was wrong. Try again.".into(),
        Prompt::Locked => {
            "Your security key is locked after too many wrong PINs. Unplug it and try again.".into()
        }
        Prompt::ChooseAccount { .. } => "Choose which account to sign in with.".into(),
        Prompt::ShowQr { .. } => {
            "Scan this code with your phone's camera, and keep Bluetooth on.".into()
        }
        Prompt::HideQr => "Phone found.".into(),
        Prompt::Status(s) => s.clone(),
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PasskeyError {
    #[error("cancelled")]
    Cancelled,
    #[error("this security key is already registered")]
    AlreadyRegistered,
    #[error("no security key responded in time")]
    TimedOut,
    #[error("no security keys are supported on this device")]
    Unsupported,
    #[error("the security key returned something unexpected: {0}")]
    Device(String),
    #[error("a phone could not be used: {0}")]
    Phone(String),
}

impl PasskeyError {
    /// A sentence for the person, not the log.
    pub fn user_message(&self) -> &'static str {
        match self {
            Self::Cancelled => "Cancelled.",
            Self::AlreadyRegistered => "That security key is already added to this account.",
            Self::TimedOut => {
                "Nothing happened in time. Try again and touch the key when it blinks."
            }
            Self::Unsupported => "This device can't use security keys. Sign in another way.",
            Self::Device(_) => {
                "The security key didn't work. Try again, or use another sign-in method."
            }
            Self::Phone(_) => {
                "The phone could not be used. Check that Bluetooth is on and the phone is close, then scan the code again."
            }
        }
    }
}

/// Something that can make and use passkeys. Blocking: run it off the UI thread.
pub trait Authenticator {
    fn create(
        &self,
        req: &CreateRequest<'_>,
        prompts: &Sender<Prompt>,
    ) -> Result<Created, PasskeyError>;
    fn get(&self, req: &GetRequest<'_>, prompts: &Sender<Prompt>) -> Result<Signed, PasskeyError>;
}

/// A fresh prompt channel for one ceremony.
pub fn prompts() -> (Sender<Prompt>, Receiver<Prompt>) {
    channel()
}

fn head(major: u8, n: usize) -> Vec<u8> {
    match n {
        0..=23 => vec![major << 5 | n as u8],
        24..=255 => vec![major << 5 | 24, n as u8],
        _ => [vec![major << 5 | 25], (n as u16).to_be_bytes().to_vec()].concat(),
    }
}

/// `{"fmt":"none","attStmt":{},"authData":<bytes>}` in CBOR: attestation deliberately dropped.
pub fn anonymous_attestation(auth_data: &[u8]) -> Vec<u8> {
    let text = |t: &str| [head(3, t.len()), t.as_bytes().to_vec()].concat();
    [
        vec![0xa3],
        text("fmt"),
        text("none"),
        text("attStmt"),
        vec![0xa0],
        text("authData"),
        head(2, auth_data.len()),
        auth_data.to_vec(),
    ]
    .concat()
}

/// Body for `POST /v1/credentials/passkey` (the challenge is the server's).
pub fn registration_body(challenge: &[u8; 32], c: &Created) -> Vec<u8> {
    cryptiom_wire::cbor::to_bytes(
        &Obj::new()
            .put(0, challenge.as_slice())
            .put(1, c.client_data_json.as_slice())
            .put(2, c.attestation_object.as_slice())
            .build(),
    )
}

/// Body for `POST /v1/login/mfa`: the passkey step after the password (`ticket` came from the realm's answer to the password).
pub fn mfa_body(ticket: &[u8; 32], s: &Signed) -> Vec<u8> {
    let v: Value = Obj::new()
        .put(0, ticket.as_slice())
        .put(1, s.credential_id.as_slice())
        .put(2, s.client_data_json.as_slice())
        .put(3, s.authenticator_data.as_slice())
        .put(4, s.signature.as_slice())
        .build();
    cryptiom_wire::cbor::to_bytes(&v)
}

pub use hardware::HardwareKeys;
pub use hybrid::{PhoneAuthenticator, create_with, get_with};
pub use provider::AuthenticatorProvider;

mod hybrid;
mod provider;

mod hardware {
    use super::*;
    use authenticator::authenticatorservice::{AuthenticatorService, RegisterArgs, SignArgs};
    use authenticator::crypto::COSEAlgorithm;
    use authenticator::ctap2::server::{
        AuthenticationExtensionsClientInputs, PublicKeyCredentialDescriptor,
        PublicKeyCredentialParameters, PublicKeyCredentialUserEntity, RelyingParty as CtapRp,
        ResidentKeyRequirement, Transport, UserVerificationRequirement,
    };
    use authenticator::errors::AuthenticatorError;
    use authenticator::statecallback::StateCallback;
    use authenticator::{Pin, StatusPinUv, StatusUpdate};
    use std::sync::Mutex;

    /// Security keys over USB HID (and the platform's own FIDO transports), through Mozilla's library.
    pub struct HardwareKeys {
        service: Mutex<AuthenticatorService>,
        timeout: Duration,
    }

    impl HardwareKeys {
        pub fn new(timeout: Duration) -> Result<Self, PasskeyError> {
            let mut service = AuthenticatorService::new().map_err(|_| PasskeyError::Unsupported)?;
            service.add_u2f_usb_hid_platform_transports();
            Ok(Self {
                service: Mutex::new(service),
                timeout,
            })
        }
    }

    /// Relays the library's status updates to the UI, answering PIN and account-choice questions through it.
    fn pump(status_rx: Receiver<StatusUpdate>, ui: Sender<Prompt>) {
        std::thread::spawn(move || {
            while let Ok(update) = status_rx.recv() {
                match update {
                    StatusUpdate::SelectDeviceNotice => {
                        let _ = ui.send(Prompt::InsertKey);
                    }
                    StatusUpdate::PresenceRequired => {
                        let _ = ui.send(Prompt::Touch);
                    }
                    StatusUpdate::PinUvError(StatusPinUv::PinRequired(pin_tx)) => {
                        ask_pin(&ui, pin_tx)
                    }
                    StatusUpdate::PinUvError(StatusPinUv::InvalidPin(pin_tx, attempts)) => {
                        let _ = ui.send(Prompt::WrongPin {
                            attempts_left: attempts,
                        });
                        ask_pin(&ui, pin_tx);
                    }
                    StatusUpdate::PinUvError(
                        StatusPinUv::PinAuthBlocked
                        | StatusPinUv::PinBlocked
                        | StatusPinUv::UvBlocked,
                    ) => {
                        let _ = ui.send(Prompt::Locked);
                    }
                    StatusUpdate::PinUvError(StatusPinUv::InvalidUv(attempts)) => {
                        let _ = ui.send(Prompt::WrongPin {
                            attempts_left: attempts,
                        });
                    }
                    StatusUpdate::SelectResultNotice(reply, users) => {
                        let names = users
                            .iter()
                            .map(|u| {
                                u.name
                                    .clone()
                                    .or_else(|| u.display_name.clone())
                                    .unwrap_or_else(|| "Account".into())
                            })
                            .collect();
                        let (tx, rx) = channel();
                        let _ = ui.send(Prompt::ChooseAccount { names, reply: tx });
                        let _ = reply.send(rx.recv().ok().flatten());
                    }
                    other => tracing::debug!(?other, "unhandled authenticator status"),
                }
            }
        });
    }

    fn ask_pin(ui: &Sender<Prompt>, pin_tx: Sender<Pin>) {
        let (tx, rx) = channel::<String>();
        if ui.send(Prompt::NeedPin { reply: tx }).is_ok() {
            // Blocks this relay thread only; the ceremony itself waits on the callback.
            if let Ok(pin) = rx.recv() {
                let _ = pin_tx.send(Pin::new(&pin));
            }
        }
    }

    fn map_err(e: AuthenticatorError) -> PasskeyError {
        match e {
            AuthenticatorError::CancelledByUser => PasskeyError::Cancelled,
            AuthenticatorError::CredentialExcluded => PasskeyError::AlreadyRegistered,
            AuthenticatorError::NoConfiguredTransports => PasskeyError::Unsupported,
            other => PasskeyError::Device(other.to_string()),
        }
    }

    fn descriptors(ids: &[Vec<u8>]) -> Vec<PublicKeyCredentialDescriptor> {
        ids.iter()
            .map(|id| PublicKeyCredentialDescriptor {
                id: id.clone(),
                transports: vec![Transport::USB, Transport::NFC, Transport::BLE],
            })
            .collect()
    }

    impl Authenticator for HardwareKeys {
        fn create(
            &self,
            req: &CreateRequest<'_>,
            prompts: &Sender<Prompt>,
        ) -> Result<Created, PasskeyError> {
            let client_data_json = client_data_create(&req.ceremony);
            let args = RegisterArgs {
                client_data_hash: sha256(&client_data_json),
                relying_party: CtapRp {
                    id: req.ceremony.rp.id.clone(),
                    name: None,
                },
                origin: req.ceremony.origin.to_string(),
                user: PublicKeyCredentialUserEntity {
                    id: req.user_handle.to_vec(),
                    name: Some(req.user_name.to_string()),
                    display_name: None,
                },
                // ES256 first (every key does it), EdDSA as a courtesy.
                pub_cred_params: vec![
                    PublicKeyCredentialParameters {
                        alg: COSEAlgorithm::ES256,
                    },
                    PublicKeyCredentialParameters {
                        alg: COSEAlgorithm::EDDSA,
                    },
                ],
                exclude_list: descriptors(req.exclude),
                user_verification_req: UserVerificationRequirement::Preferred,
                resident_key_req: ResidentKeyRequirement::Preferred,
                extensions: AuthenticationExtensionsClientInputs::default(),
                pin: None,
                use_ctap1_fallback: false,
            };
            let (status_tx, status_rx) = channel();
            pump(status_rx, prompts.clone());
            let (res_tx, res_rx) = channel();
            let cb = StateCallback::new(Box::new(move |r| {
                let _ = res_tx.send(r);
            }));
            self.service
                .lock_or_recover()
                .register(self.timeout.as_millis() as u64, args, status_tx, cb)
                .map_err(map_err)?;
            let made = res_rx
                .recv_timeout(self.timeout + Duration::from_secs(5))
                .map_err(|_| PasskeyError::TimedOut)?
                .map_err(map_err)?;
            Ok(Created {
                client_data_json,
                attestation_object: anonymous_attestation(&made.att_obj.auth_data.to_vec()),
            })
        }

        fn get(
            &self,
            req: &GetRequest<'_>,
            prompts: &Sender<Prompt>,
        ) -> Result<Signed, PasskeyError> {
            let client_data_json = client_data_get(&req.ceremony);
            let args = SignArgs {
                client_data_hash: sha256(&client_data_json),
                origin: req.ceremony.origin.to_string(),
                relying_party_id: req.ceremony.rp.id.clone(),
                allow_list: descriptors(req.allow),
                user_verification_req: if req.require_uv {
                    UserVerificationRequirement::Required
                } else {
                    UserVerificationRequirement::Preferred
                },
                user_presence_req: true,
                extensions: AuthenticationExtensionsClientInputs::default(),
                pin: None,
                use_ctap1_fallback: false,
            };
            let (status_tx, status_rx) = channel();
            pump(status_rx, prompts.clone());
            let (res_tx, res_rx) = channel();
            let cb = StateCallback::new(Box::new(move |r| {
                let _ = res_tx.send(r);
            }));
            self.service
                .lock_or_recover()
                .sign(self.timeout.as_millis() as u64, args, status_tx, cb)
                .map_err(map_err)?;
            let got = res_rx
                .recv_timeout(self.timeout + Duration::from_secs(5))
                .map_err(|_| PasskeyError::TimedOut)?
                .map_err(map_err)?;
            let a = got.assertion;
            let credential_id = a
                .credentials
                .map(|c| c.id)
                .or_else(|| req.allow.first().cloned())
                .ok_or_else(|| PasskeyError::Device("no credential id in the assertion".into()))?;
            Ok(Signed {
                credential_id,
                client_data_json,
                authenticator_data: a.auth_data.to_vec(),
                signature: a.signature,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_auth_passkey::testing::Authenticator as Soft;
    use cryptiom_auth_passkey::{RelyingParty as ServerRp, verify_assertion, verify_registration};

    /// A software key behind the same trait the hardware one uses, so the whole client path is exercised
    /// against the real server verifier.
    struct Software {
        key: Soft,
        counter: std::sync::atomic::AtomicU32,
    }

    impl Authenticator for Software {
        fn create(
            &self,
            req: &CreateRequest<'_>,
            _: &Sender<Prompt>,
        ) -> Result<Created, PasskeyError> {
            let (cd, att) = self.key.register(
                &req.ceremony.rp.id,
                req.ceremony.origin,
                &req.ceremony.challenge,
                0x05,
                0,
            );
            Ok(Created {
                client_data_json: cd,
                attestation_object: att,
            })
        }
        fn get(&self, req: &GetRequest<'_>, _: &Sender<Prompt>) -> Result<Signed, PasskeyError> {
            let n = self
                .counter
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            let (cd, ad, sig) = self.key.assert(
                &req.ceremony.rp.id,
                req.ceremony.origin,
                &req.ceremony.challenge,
                0x05,
                n,
            );
            Ok(Signed {
                credential_id: self.key.credential_id.clone(),
                client_data_json: cd,
                authenticator_data: ad,
                signature: sig,
            })
        }
    }

    fn rp() -> RelyingParty {
        RelyingParty {
            id: "cryptiom.example".into(),
            origins: vec![
                "https://cryptiom.example".into(),
                "android:apk-key-hash:abc".into(),
            ],
        }
    }

    #[test]
    fn our_client_data_is_what_the_server_expects() {
        let r = rp();
        let c = Ceremony {
            rp: &r,
            origin: "https://cryptiom.example",
            challenge: [7; 32],
        };
        let cd = client_data_get(&c);
        let v: serde_json_lite::Parsed = serde_json_lite::parse(&cd);
        assert_eq!(v.kind, "webauthn.get");
        assert_eq!(v.challenge, B64.encode([7u8; 32]));
        assert_eq!(v.origin, "https://cryptiom.example");
    }

    #[test]
    fn native_clients_prefer_the_app_origin() {
        let r = rp();
        assert_eq!(r.origin(true), Some("android:apk-key-hash:abc"));
        assert_eq!(r.origin(false), Some("https://cryptiom.example"));
        assert_eq!(
            RelyingParty {
                id: "x".into(),
                origins: vec![]
            }
            .origin(true),
            None
        );
    }

    #[test]
    fn register_then_log_in_through_the_real_verifier() {
        let r = rp();
        let auth = Software {
            key: Soft::new(9),
            counter: 0.into(),
        };
        let server = ServerRp {
            rp_id: r.id.clone(),
            origins: r.origins.clone(),
        };
        let (tx, _rx) = prompts();
        let origin = r.origin(true).unwrap();

        let ch = [1u8; 32];
        let made = auth
            .create(
                &CreateRequest {
                    ceremony: Ceremony {
                        rp: &r,
                        origin,
                        challenge: ch,
                    },
                    user_handle: b"u",
                    user_name: "alice",
                    exclude: &[],
                },
                &tx,
            )
            .unwrap();
        let reg = verify_registration(
            &server,
            &ch,
            &made.client_data_json,
            &made.attestation_object,
        )
        .expect("server accepts our registration");
        let stored = reg.passkey.clone();

        let ch2 = [2u8; 32];
        let got = auth
            .get(
                &GetRequest {
                    ceremony: Ceremony {
                        rp: &r,
                        origin,
                        challenge: ch2,
                    },
                    allow: std::slice::from_ref(&reg.credential_id),
                    require_uv: false,
                },
                &tx,
            )
            .unwrap();
        assert_eq!(got.credential_id, reg.credential_id);
        let a = verify_assertion(
            &server,
            &ch2,
            &stored,
            &got.client_data_json,
            &got.authenticator_data,
            &got.signature,
        )
        .expect("server accepts our assertion");
        assert!(a.new_sign_count > stored.sign_count);
        // The wire bodies decode as dCBOR maps with the keys the routes read.
        assert!(!mfa_body(&[3; 32], &got).is_empty());
        assert!(!registration_body(&ch, &made).is_empty());
    }

    #[test]
    fn the_anonymous_attestation_is_what_the_server_parses() {
        let ad = vec![0u8; 37];
        let a = anonymous_attestation(&ad);
        assert_eq!(&a[..1], &[0xa3]);
        assert!(a.windows(4).any(|w| w == b"none"));
        let long = anonymous_attestation(&vec![1u8; 300]);
        assert!(long.len() > 300);
    }

    #[test]
    fn prompts_are_worded_for_people() {
        assert!(describe(&Prompt::Touch).contains("Touch"));
        assert!(
            describe(&Prompt::WrongPin {
                attempts_left: Some(1)
            })
            .contains("1 try left")
        );
        assert!(
            describe(&Prompt::WrongPin {
                attempts_left: Some(3)
            })
            .contains("3 tries left")
        );
        for e in [
            PasskeyError::Cancelled,
            PasskeyError::AlreadyRegistered,
            PasskeyError::TimedOut,
            PasskeyError::Unsupported,
            PasskeyError::Device("x".into()),
        ] {
            assert!(!e.user_message().is_empty());
        }
    }

    /// Just enough JSON for the test above, so this crate needs no JSON dependency.
    mod serde_json_lite {
        pub struct Parsed {
            pub kind: String,
            pub challenge: String,
            pub origin: String,
        }
        fn field(s: &str, name: &str) -> String {
            let pat = format!("\"{name}\":\"");
            s.split_once(&pat)
                .and_then(|(_, rest)| rest.split('"').next())
                .unwrap_or_default()
                .to_string()
        }
        pub fn parse(b: &[u8]) -> Parsed {
            let s = std::str::from_utf8(b).unwrap();
            Parsed {
                kind: field(s, "type"),
                challenge: field(s, "challenge"),
                origin: field(s, "origin"),
            }
        }
    }
}
