//! Private-mode certificate authority and TLS 1.3 configuration.
//!
//! RFC 0001 section 6.3. A homelab installation needs no public DNS, CA, or internet: it runs its
//! own CA whose key *is* the Installation Key, issues leaf certificates of 30 days or less, and
//! clients accept only chains ending at the root they pinned. TLS 1.3 is the only version offered.
//! On top of the certificate check, the server proves possession of the Installation Key over the
//! live session (see `server-trust`), which defeats a man in the middle even if a CA is compromised.

use cryptiom_core::RwLockExt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};

use cryptiom_server_trust::InstallationKey;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::pki_types::pem::PemObject;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use thiserror::Error;
use time::{Duration, OffsetDateTime};

/// Leaf certificates live at most this long and are renewed automatically.
pub const MAX_LEAF_DAYS: u32 = 30;

#[derive(Debug, Error)]
pub enum PkiError {
    #[error("certificate generation failed: {0}")]
    Cert(#[from] rcgen::Error),
    #[error("TLS configuration failed: {0}")]
    Tls(#[from] rustls::Error),
    #[error("leaf lifetime must be 1 to {MAX_LEAF_DAYS} days")]
    Lifetime,
    #[error("TLS exporter failed")]
    Exporter,
    #[error("could not read certificate or key: {0}")]
    Pem(String),
}

/// PKCS#8 wrapper around a raw Ed25519 seed (RFC 8410), so `rcgen` can sign with the Installation Key.
fn ed25519_pkcs8(seed: &[u8; 32]) -> Vec<u8> {
    let mut der = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    der.extend_from_slice(seed);
    der
}

pub struct PrivateCa {
    root_params: CertificateParams,
    root_der: CertificateDer<'static>,
    key_pkcs8: Vec<u8>,
}

pub struct Leaf {
    /// Leaf first, then the root.
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl PrivateCa {
    /// A self-signed root whose key is the Installation Key.
    pub fn new(installation: &InstallationKey) -> Result<Self, PkiError> {
        let key_pkcs8 = ed25519_pkcs8(&installation.to_bytes());
        let key = KeyPair::try_from(key_pkcs8.as_slice())?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("Cryptiom installation {}", installation.installation_id()));
        params.distinguished_name = dn;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(3650);
        let root_der = params.self_signed(&key)?.der().clone();
        Ok(Self { root_params: params, root_der, key_pkcs8 })
    }

    /// What a client pins (it learned the installation id out of band and checks it matches).
    pub fn root_der(&self) -> &CertificateDer<'static> {
        &self.root_der
    }

    /// Issues a leaf for `hosts` (DNS names or IP addresses) valid for `days` (at most 30).
    pub fn issue_leaf(&self, hosts: &[&str], days: u32) -> Result<Leaf, PkiError> {
        if days == 0 || days > MAX_LEAF_DAYS {
            return Err(PkiError::Lifetime);
        }
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        for h in hosts {
            params.subject_alt_names.push(match h.parse::<IpAddr>() {
                Ok(ip) => SanType::IpAddress(ip),
                Err(_) => SanType::DnsName((*h).try_into()?),
            });
        }
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(days as i64);
        let leaf_key = KeyPair::generate()?;
        let issuer = Issuer::new(self.root_params.clone(), KeyPair::try_from(self.key_pkcs8.as_slice())?);
        let leaf = params.signed_by(&leaf_key, &issuer)?;
        Ok(Leaf { chain: vec![leaf.der().clone(), self.root_der.clone()], key: PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into() })
    }
}

fn certified(leaf: Leaf) -> Result<Arc<CertifiedKey>, PkiError> {
    let key = rustls::crypto::ring::sign::any_supported_type(&leaf.key)?;
    Ok(Arc::new(CertifiedKey::new(leaf.chain, key)))
}

/// A certificate that can be replaced while the server keeps running: new connections get the new
/// leaf, existing ones are unaffected. This is how 30-day private-mode leaves are renewed
/// automatically, and how a public certificate is reloaded after the operator renews it.
#[derive(Debug)]
pub struct SwappableCert(RwLock<Arc<CertifiedKey>>);

impl SwappableCert {
    pub fn new(leaf: Leaf) -> Result<Arc<Self>, PkiError> {
        Ok(Arc::new(Self(RwLock::new(certified(leaf)?))))
    }

    pub fn replace(&self, leaf: Leaf) -> Result<(), PkiError> {
        *self.0.write_or_recover() = certified(leaf)?;
        Ok(())
    }

    /// DER of the leaf currently served (first certificate in the chain).
    pub fn current_leaf_der(&self) -> Option<Vec<u8>> {
        self.0.read_or_recover().cert.first().map(|c| c.as_ref().to_vec())
    }
}

impl ResolvesServerCert for SwappableCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.read_or_recover().clone())
    }
}

/// Server TLS (TLS 1.3 only) that serves whatever certificate `cert` currently holds.
pub fn server_config_swappable(cert: Arc<SwappableCert>) -> Result<Arc<ServerConfig>, PkiError> {
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(cert);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Public mode (RFC 0001 section 6.3): a publicly trusted certificate from PEM files. Clients verify
/// it with WebPKI rules and still check the installation binding.
pub fn load_public_leaf(cert_pem: &Path, key_pem: &Path) -> Result<Leaf, PkiError> {
    let chain = CertificateDer::pem_file_iter(cert_pem)
        .map_err(|e| PkiError::Pem(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| PkiError::Pem(e.to_string()))?;
    if chain.is_empty() {
        return Err(PkiError::Pem("no certificate in the file".into()));
    }
    let key = PrivateKeyDer::from_pem_file(key_pem).map_err(|e| PkiError::Pem(e.to_string()))?;
    Ok(Leaf { chain, key })
}

/// Server TLS: TLS 1.3 only, no client certificates, no resumption secrets shared across processes.
pub fn server_config(leaf: Leaf) -> Result<Arc<ServerConfig>, PkiError> {
    let cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(leaf.chain, leaf.key)?;
    let mut cfg = cfg;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

pub use cryptiom_pinned_tls::{Exporter, TlsError, client_config, installation_exporter, public_client_config};

#[cfg(test)]
mod tests;
