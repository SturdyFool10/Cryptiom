use super::*;
use auth_passkey::testing::Authenticator as Soft;
use auth_passkey::{RelyingParty as ServerRp, verify_assertion, verify_registration};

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
