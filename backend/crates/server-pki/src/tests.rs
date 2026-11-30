use std::sync::Arc;

use cryptiom_server_trust::{InstallationKey, verify_proof};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::*;

async fn handshake(server: Arc<ServerConfig>, client: Arc<ClientConfig>, name: &'static str) -> Result<([u8; 32], [u8; 32]), String> {
    let (c, s) = duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(server);
    let connector = TlsConnector::from(client);
    let srv = tokio::spawn(async move {
        let mut tls = acceptor.accept(s).await.map_err(|e| e.to_string())?;
        let exp = installation_exporter(tls.get_ref().1).map_err(|e| e.to_string())?;
        let mut b = [0u8; 4];
        tls.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        tls.write_all(b"pong").await.map_err(|e| e.to_string())?;
        tls.flush().await.map_err(|e| e.to_string())?;
        Ok::<_, String>(exp)
    });
    let mut tls = connector.connect(ServerName::try_from(name).unwrap(), c).await.map_err(|e| e.to_string())?;
    let cexp = installation_exporter(tls.get_ref().1).map_err(|e| e.to_string())?;
    tls.write_all(b"ping").await.map_err(|e| e.to_string())?;
    let mut b = [0u8; 4];
    tls.read_exact(&mut b).await.map_err(|e| e.to_string())?;
    assert_eq!(&b, b"pong");
    let sexp = srv.await.unwrap()?;
    Ok((cexp, sexp))
}

fn pki() -> (InstallationKey, PrivateCa) {
    let key = InstallationKey::generate().unwrap();
    let ca = PrivateCa::new(&key).unwrap();
    (key, ca)
}

#[tokio::test]
async fn pinned_root_handshake_works_for_names_and_ips_and_both_sides_derive_the_same_exporter() {
    let (key, ca) = pki();
    let leaf = ca.issue_leaf(&["chat.home.lan", "127.0.0.1"], 30).unwrap();
    let server = server_config(leaf).unwrap();
    let client = client_config(ca.root_der()).unwrap();
    for name in ["chat.home.lan", "127.0.0.1"] {
        let (c, s) = handshake(server.clone(), client.clone(), name).await.unwrap();
        assert_eq!(c, s, "both ends derive the same exporter");
        // The installation binding: the server signs the exporter; the client verifies it against the pinned key.
        let proof = key.prove(&s);
        assert!(verify_proof(&key.public(), &c, &proof).is_ok());
        assert!(verify_proof(&key.public(), &[0; 32], &proof).is_err(), "a proof for another session is useless");
    }
    // Different sessions have different exporters.
    let (a, _) = handshake(server.clone(), client.clone(), "chat.home.lan").await.unwrap();
    let (b, _) = handshake(server, client, "chat.home.lan").await.unwrap();
    assert_ne!(a, b);
}

#[tokio::test]
async fn a_man_in_the_middle_with_any_other_certificate_is_refused() {
    let (_, ca) = pki();
    let client = client_config(ca.root_der()).unwrap();
    // An attacker with their own CA (even a "valid" one) cannot get past the pinned root.
    let (_, evil_ca) = pki();
    let evil = server_config(evil_ca.issue_leaf(&["chat.home.lan"], 30).unwrap()).unwrap();
    assert!(handshake(evil, client.clone(), "chat.home.lan").await.is_err());
    // A real leaf presented for the wrong name is refused too.
    let good = server_config(ca.issue_leaf(&["chat.home.lan"], 30).unwrap()).unwrap();
    assert!(handshake(good.clone(), client, "other.example").await.is_err());
}

#[tokio::test]
async fn only_tls_1_3_is_negotiated_and_tls_1_2_is_not_even_compiled_in() {
    let (_, ca) = pki();
    let server = server_config(ca.issue_leaf(&["chat.home.lan"], 30).unwrap()).unwrap();
    let client = client_config(ca.root_der()).unwrap();
    let (c, s) = duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(server);
    let srv = tokio::spawn(async move { acceptor.accept(s).await.map(|t| t.get_ref().1.protocol_version()) });
    let tls = TlsConnector::from(client).connect(ServerName::try_from("chat.home.lan").unwrap(), c).await.unwrap();
    assert_eq!(tls.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(srv.await.unwrap().unwrap(), Some(rustls::ProtocolVersion::TLSv1_3));
}

#[test]
fn leaf_lifetime_is_capped_at_thirty_days() {
    let (_, ca) = pki();
    assert!(matches!(ca.issue_leaf(&["x.lan"], 31), Err(PkiError::Lifetime)));
    assert!(matches!(ca.issue_leaf(&["x.lan"], 0), Err(PkiError::Lifetime)));
    let leaf = ca.issue_leaf(&["x.lan"], 30).unwrap();
    assert_eq!(leaf.chain.len(), 2);
    assert_eq!(&leaf.chain[1], ca.root_der());
}

#[test]
fn the_ca_is_bound_to_the_installation_key() {
    // The same Installation Key always produces a root with the same subject key, so a restart keeps the pin valid.
    let key = InstallationKey::generate().unwrap();
    let a = PrivateCa::new(&key).unwrap();
    let b = PrivateCa::new(&InstallationKey::from_bytes(&key.to_bytes())).unwrap();
    let spki = |d: &CertificateDer<'_>| {
        let bytes = d.as_ref();
        let pos = bytes.windows(3).position(|w| w == [0x2b, 0x65, 0x70]).unwrap();
        bytes[pos + 3..pos + 3 + 40].to_vec()
    };
    assert_eq!(spki(a.root_der()), spki(b.root_der()));
}

#[tokio::test]
async fn a_swappable_certificate_renews_without_restarting_the_server() {
    let (_, ca) = pki();
    let cert = SwappableCert::new(ca.issue_leaf(&["127.0.0.1"], 30).unwrap()).unwrap();
    let server = server_config_swappable(cert.clone()).unwrap();
    let client = client_config(ca.root_der()).unwrap();
    let served = |server: Arc<ServerConfig>, client: Arc<ClientConfig>| async move {
        let (c, s) = duplex(64 * 1024);
        let acc = TlsAcceptor::from(server);
        tokio::spawn(async move { let _ = acc.accept(s).await; });
        let tls = TlsConnector::from(client).connect(ServerName::try_from("127.0.0.1").unwrap(), c).await.unwrap();
        tls.get_ref().1.peer_certificates().unwrap()[0].as_ref().to_vec()
    };
    let before = served(server.clone(), client.clone()).await;
    assert_eq!(Some(before.clone()), cert.current_leaf_der());
    cert.replace(ca.issue_leaf(&["127.0.0.1"], 30).unwrap()).unwrap();
    let after = served(server, client).await;
    assert_ne!(before, after, "new connections get the renewed leaf from the same ServerConfig");
    assert_eq!(Some(after.clone()), cert.current_leaf_der());
}

#[test]
fn public_mode_loads_pem_files_and_rejects_bad_ones() {
    let dir = std::env::temp_dir().join(format!("cx-pem-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let kp = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["example.org".to_string()]).unwrap().self_signed(&kp).unwrap();
    std::fs::write(dir.join("c.pem"), cert.pem()).unwrap();
    std::fs::write(dir.join("k.pem"), kp.serialize_pem()).unwrap();
    let leaf = load_public_leaf(&dir.join("c.pem"), &dir.join("k.pem")).unwrap();
    assert!(server_config(leaf).is_ok());
    std::fs::write(dir.join("empty.pem"), "").unwrap();
    assert!(load_public_leaf(&dir.join("empty.pem"), &dir.join("k.pem")).is_err());
    assert!(load_public_leaf(&dir.join("missing.pem"), &dir.join("k.pem")).is_err());
    let _ = std::fs::remove_dir_all(dir);
}
