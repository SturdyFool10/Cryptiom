use p256::ecdsa::signature::Signer;

use super::*;

const RP: &str = "chat.example";

fn rp() -> RelyingParty {
    RelyingParty { rp_id: RP.into(), origins: vec![format!("https://{RP}"), "android:apk-key-hash:abc123".into()] }
}

// ---- a tiny authenticator ----

fn cbor_uint(major: u8, n: u64) -> Vec<u8> {
    match n {
        0..=23 => vec![major << 5 | n as u8],
        24..=255 => vec![major << 5 | 24, n as u8],
        _ => [vec![major << 5 | 25], (n as u16).to_be_bytes().to_vec()].concat(),
    }
}
fn int(n: i64) -> Vec<u8> {
    if n >= 0 { cbor_uint(0, n as u64) } else { cbor_uint(1, (-1 - n) as u64) }
}
fn bytes(b: &[u8]) -> Vec<u8> {
    [cbor_uint(2, b.len() as u64), b.to_vec()].concat()
}
fn text(t: &str) -> Vec<u8> {
    [cbor_uint(3, t.len() as u64), t.as_bytes().to_vec()].concat()
}
fn map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = cbor_uint(5, pairs.len() as u64);
    for (k, v) in pairs {
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    out
}

struct Authn {
    es: p256::ecdsa::SigningKey,
    ed: ed25519_dalek::SigningKey,
    cred_id: Vec<u8>,
}

impl Authn {
    fn new() -> Self {
        Self { es: p256::ecdsa::SigningKey::from_bytes(&[7u8; 32].into()).unwrap(), ed: ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]), cred_id: vec![5; 32] }
    }

    fn cose_es(&self) -> Vec<u8> {
        let p = self.es.verifying_key().to_encoded_point(false);
        map(&[(int(1), int(2)), (int(3), int(-7)), (int(-1), int(1)), (int(-2), bytes(p.x().unwrap())), (int(-3), bytes(p.y().unwrap()))])
    }

    fn cose_ed(&self) -> Vec<u8> {
        map(&[(int(1), int(1)), (int(3), int(-8)), (int(-1), int(6)), (int(-2), bytes(self.ed.verifying_key().as_bytes()))])
    }

    fn client_data(ceremony: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
        format!(r#"{{"type":"{ceremony}","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#, B64.encode(challenge)).into_bytes()
    }

    fn auth_data(rp: &str, flags: u8, count: u32, attested: Option<Vec<u8>>) -> Vec<u8> {
        let mut ad = [sha256(rp.as_bytes()).to_vec(), vec![flags], count.to_be_bytes().to_vec()].concat();
        if let Some(a) = attested {
            ad.extend_from_slice(&[0u8; 16]);
            ad.extend_from_slice(&(32u16).to_be_bytes());
            ad.extend_from_slice(&[5u8; 32]);
            ad.extend_from_slice(&a);
        }
        ad
    }

    fn attestation(&self, cose: Vec<u8>, flags: u8, count: u32) -> Vec<u8> {
        map(&[(text("fmt"), text("none")), (text("attStmt"), map(&[])), (text("authData"), bytes(&Self::auth_data(RP, flags, count, Some(cose))))])
    }

    fn sign_es(&self, ad: &[u8], cd: &[u8]) -> Vec<u8> {
        let sig: p256::ecdsa::Signature = self.es.sign(&[ad, &sha256(cd)].concat());
        sig.to_der().as_bytes().to_vec()
    }

    fn sign_ed(&self, ad: &[u8], cd: &[u8]) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        self.ed.sign(&[ad, &sha256(cd)].concat()).to_bytes().to_vec()
    }
}

#[test]
fn registers_es256_and_eddsa_passkeys_and_reports_what_the_authenticator_said() {
    let a = Authn::new();
    let ch = [3u8; 32];
    let cd = Authn::client_data("webauthn.create", &ch, &format!("https://{RP}"));
    let r = verify_registration(&rp(), &ch, &cd, &a.attestation(a.cose_es(), 0x45, 0)).unwrap();
    assert_eq!(r.credential_id, a.cred_id);
    assert!(matches!(r.passkey.key, PublicKey::Es256(_)));
    assert!(r.user_verified && !r.backup_eligible);
    let r = verify_registration(&rp(), &ch, &cd, &a.attestation(a.cose_ed(), 0x4d, 0)).unwrap();
    assert!(matches!(r.passkey.key, PublicKey::EdDsa(_)));
    assert!(r.backup_eligible, "synced passkeys are flagged");
    // Storage round trip.
    assert_eq!(StoredPasskey::decode(&r.passkey.encode()).unwrap(), r.passkey);
    assert!(StoredPasskey::decode(&[1, 2, 3]).is_err());
}

#[test]
fn a_native_app_origin_is_accepted_only_when_listed() {
    let a = Authn::new();
    let ch = [4u8; 32];
    let app = Authn::client_data("webauthn.create", &ch, "android:apk-key-hash:abc123");
    assert!(verify_registration(&rp(), &ch, &app, &a.attestation(a.cose_es(), 0x45, 0)).is_ok());
    let other = Authn::client_data("webauthn.create", &ch, "android:apk-key-hash:evil");
    assert_eq!(verify_registration(&rp(), &ch, &other, &a.attestation(a.cose_es(), 0x45, 0)).err(), Some(PasskeyError::WrongOrigin));
    let phish = Authn::client_data("webauthn.create", &ch, "https://chat.example.evil.com");
    assert_eq!(verify_registration(&rp(), &ch, &phish, &a.attestation(a.cose_es(), 0x45, 0)).err(), Some(PasskeyError::WrongOrigin));
}

#[test]
fn registration_refuses_every_malformed_or_mismatched_ceremony() {
    let a = Authn::new();
    let ch = [3u8; 32];
    let good = Authn::client_data("webauthn.create", &ch, &format!("https://{RP}"));
    let att = a.attestation(a.cose_es(), 0x45, 0);
    assert_eq!(verify_registration(&rp(), &[4; 32], &good, &att).err(), Some(PasskeyError::WrongChallenge));
    assert_eq!(verify_registration(&rp(), &ch, &Authn::client_data("webauthn.get", &ch, &format!("https://{RP}")), &att).err(), Some(PasskeyError::WrongType));
    assert_eq!(verify_registration(&rp(), &ch, b"not json", &att).err(), Some(PasskeyError::Malformed));
    let cross = format!(r#"{{"type":"webauthn.create","challenge":"{}","origin":"https://{RP}","crossOrigin":true}}"#, B64.encode(ch));
    assert_eq!(verify_registration(&rp(), &ch, cross.as_bytes(), &att).err(), Some(PasskeyError::CrossOrigin));
    // Wrong relying party, no user presence, no attested credential data, trailing junk, an unsupported algorithm.
    let wrong_rp = map(&[(text("authData"), bytes(&Authn::auth_data("other.example", 0x45, 0, Some(a.cose_es()))))]);
    assert_eq!(verify_registration(&rp(), &ch, &good, &wrong_rp).err(), Some(PasskeyError::WrongRelyingParty));
    assert_eq!(verify_registration(&rp(), &ch, &good, &a.attestation(a.cose_es(), 0x44, 0)).err(), Some(PasskeyError::NotPresent));
    assert_eq!(verify_registration(&rp(), &ch, &good, &map(&[(text("authData"), bytes(&Authn::auth_data(RP, 0x01, 0, None)))])).err(), Some(PasskeyError::NoCredentialData));
    assert_eq!(verify_registration(&rp(), &ch, &good, &[att.clone(), vec![0]].concat()).err(), Some(PasskeyError::Malformed));
    let rs256 = map(&[(int(1), int(3)), (int(3), int(-257)), (int(-1), bytes(&[1]))]);
    assert_eq!(verify_registration(&rp(), &ch, &good, &a.attestation(rs256, 0x45, 0)).err(), Some(PasskeyError::UnsupportedKey));
    for cut in 0..att.len() {
        assert!(verify_registration(&rp(), &ch, &good, &att[..cut]).is_err(), "truncation at {cut}");
    }
}

fn stored(a: &Authn, ed: bool, count: u32) -> StoredPasskey {
    let key = if ed { PublicKey::EdDsa(*a.ed.verifying_key().as_bytes()) } else { PublicKey::Es256(a.es.verifying_key().to_encoded_point(false).as_bytes().try_into().unwrap()) };
    StoredPasskey { key, sign_count: count }
}

#[test]
fn assertions_verify_with_both_algorithms_and_check_the_counter() {
    let a = Authn::new();
    let ch = [8u8; 32];
    let cd = Authn::client_data("webauthn.get", &ch, &format!("https://{RP}"));
    for ed in [false, true] {
        let ad = Authn::auth_data(RP, 0x05, 5, None);
        let sig = if ed { a.sign_ed(&ad, &cd) } else { a.sign_es(&ad, &cd) };
        let r = verify_assertion(&rp(), &ch, &stored(&a, ed, 4), &cd, &ad, &sig).unwrap();
        assert_eq!((r.new_sign_count, r.user_verified), (5, true));
        // A counter that does not climb means the credential was cloned.
        assert_eq!(verify_assertion(&rp(), &ch, &stored(&a, ed, 5), &cd, &ad, &sig).err(), Some(PasskeyError::CounterRegression));
        assert_eq!(verify_assertion(&rp(), &ch, &stored(&a, ed, 9), &cd, &ad, &sig).err(), Some(PasskeyError::CounterRegression));
    }
    // Authenticators that never count are fine.
    let ad = Authn::auth_data(RP, 0x01, 0, None);
    let r = verify_assertion(&rp(), &ch, &stored(&a, false, 0), &cd, &ad, &a.sign_es(&ad, &cd)).unwrap();
    assert!(!r.user_verified);
}

#[test]
fn assertions_bind_challenge_origin_relying_party_key_and_data() {
    let a = Authn::new();
    let ch = [8u8; 32];
    let cd = Authn::client_data("webauthn.get", &ch, &format!("https://{RP}"));
    let ad = Authn::auth_data(RP, 0x05, 5, None);
    let sig = a.sign_es(&ad, &cd);
    let st = stored(&a, false, 0);
    assert!(verify_assertion(&rp(), &ch, &st, &cd, &ad, &sig).is_ok());
    assert_eq!(verify_assertion(&rp(), &[1; 32], &st, &cd, &ad, &sig).err(), Some(PasskeyError::WrongChallenge));
    assert_eq!(verify_assertion(&rp(), &ch, &st, &Authn::client_data("webauthn.get", &ch, "https://evil.example"), &ad, &sig).err(), Some(PasskeyError::WrongOrigin));
    assert_eq!(verify_assertion(&rp(), &ch, &st, &Authn::client_data("webauthn.create", &ch, &format!("https://{RP}")), &ad, &sig).err(), Some(PasskeyError::WrongType));
    let other_rp = Authn::auth_data("other.example", 0x05, 5, None);
    assert_eq!(verify_assertion(&rp(), &ch, &st, &cd, &other_rp, &a.sign_es(&other_rp, &cd)).err(), Some(PasskeyError::WrongRelyingParty));
    let no_up = Authn::auth_data(RP, 0x04, 5, None);
    assert_eq!(verify_assertion(&rp(), &ch, &st, &cd, &no_up, &a.sign_es(&no_up, &cd)).err(), Some(PasskeyError::NotPresent));
    // A signature over different client data, a flipped bit, another key, an Ed25519 signature on an ES256 key.
    let cd2 = Authn::client_data("webauthn.get", &ch, "android:apk-key-hash:abc123");
    assert_eq!(verify_assertion(&rp(), &ch, &st, &cd2, &ad, &sig).err(), Some(PasskeyError::BadSignature));
    let mut bad = sig.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(verify_assertion(&rp(), &ch, &st, &cd, &ad, &bad).err(), Some(PasskeyError::BadSignature));
    assert_eq!(verify_assertion(&rp(), &ch, &st, &cd, &ad, &a.sign_ed(&ad, &cd)).err(), Some(PasskeyError::BadSignature));
    let stranger = StoredPasskey { key: PublicKey::Es256(p256::ecdsa::SigningKey::from_bytes(&[3u8; 32].into()).unwrap().verifying_key().to_encoded_point(false).as_bytes().try_into().unwrap()), sign_count: 0 };
    assert_eq!(verify_assertion(&rp(), &ch, &stranger, &cd, &ad, &sig).err(), Some(PasskeyError::BadSignature));
}

#[test]
fn the_cbor_reader_survives_garbage() {
    for n in 0..4000u32 {
        let junk: Vec<u8> = (0..(n % 40)).map(|i| (n.wrapping_mul(2654435761).rotate_left(i) >> (i % 24)) as u8).collect();
        let _ = cbor::parse(&junk);
        let _ = verify_registration(&rp(), &[0; 32], b"{}", &junk);
    }
    // Deeply nested arrays hit the depth limit instead of the stack.
    assert!(cbor::parse(&vec![0x81; 1000]).is_err());
}
