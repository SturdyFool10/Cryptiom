//! The client half of the pinned-TLS transport (RFC 0001 section 6.3), shared by the native client and
//! the servers' own outbound connections (federation, log fetching).
//!
//! A server is identified by its Installation Key, not by a public CA. The client trusts exactly one root
//! (the installation's private CA, learned from an invite or QR code), speaks TLS 1.3 only, and checks a
//! signature over the TLS exporter value to bind the connection to the installation.

pub mod enroll;

use std::sync::Arc;

use cryptiom_server_trust::{EXPORTER_LABEL, EXPORTER_LEN};
use rustls::crypto::ring::default_provider;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("TLS configuration failed: {0}")]
    Tls(#[from] rustls::Error),
    #[error("TLS exporter failed")]
    Exporter,
    #[error("the operating system has no usable TLS trust roots")]
    NoNativeRoots,
}

fn client_config_with_roots(roots: RootCertStore) -> Result<Arc<ClientConfig>, TlsError> {
    let cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut cfg = cfg;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Client TLS: TLS 1.3 only, trusting exactly the pinned installation root.
pub fn client_config(pinned_root: &CertificateDer<'static>) -> Result<Arc<ClientConfig>, TlsError> {
    let mut roots = RootCertStore::empty();
    roots.add(pinned_root.clone())?;
    client_config_with_roots(roots)
}

/// Client TLS for an explicitly public-certificate enrollment: TLS 1.3 only, using the operating
/// system's CA store. The installation-key exporter proof must still be checked by the caller.
pub fn public_client_config() -> Result<Arc<ClientConfig>, TlsError> {
    let native = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err(TlsError::NoNativeRoots);
    }
    client_config_with_roots(roots)
}

/// Takes whatever certificate the server shows and checks nothing about it except that the server holds its key (the handshake signature). Used only where the caller
/// then checks the installation-key proof over this connection's exporter value against a key it already trusts: that proof is what names the server, and a
/// party that terminated TLS in between has a different exporter value, so it cannot make one that verifies. The certificate adds nothing the proof does not.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(&self, _end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp: &[u8], _now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Client TLS for a server known only by its installation key (a short invite link gives a host name and a code, not a certificate): TLS 1.3 only, any
/// certificate accepted. **The caller must check the installation-key proof** (see [`installation_exporter`]) before sending or trusting anything: without it this
/// connects to anyone.
pub fn unrooted_client_config() -> Result<Arc<ClientConfig>, TlsError> {
    let provider = Arc::new(default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// A TLS connection that can export keying material (server or client side).
pub trait Exporter {
    fn export(&self, out: &mut [u8], label: &[u8]) -> Result<(), rustls::Error>;
}

impl Exporter for rustls::ServerConnection {
    fn export(&self, out: &mut [u8], label: &[u8]) -> Result<(), rustls::Error> {
        self.export_keying_material(out, label, None).map(|_| ())
    }
}

impl Exporter for rustls::ClientConnection {
    fn export(&self, out: &mut [u8], label: &[u8]) -> Result<(), rustls::Error> {
        self.export_keying_material(out, label, None).map(|_| ())
    }
}

/// The 32-byte TLS exporter value both ends derive for the installation binding (RFC 8446 section 7.5).
pub fn installation_exporter(conn: &impl Exporter) -> Result<[u8; EXPORTER_LEN], TlsError> {
    let mut out = [0u8; EXPORTER_LEN];
    conn.export(&mut out, EXPORTER_LABEL.as_bytes()).map_err(|_| TlsError::Exporter)?;
    Ok(out)
}
