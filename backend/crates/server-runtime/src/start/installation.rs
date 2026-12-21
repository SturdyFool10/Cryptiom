//! What every part of the server shares: its one installation key, the certificate authority and certificate made from it, and the names it is reached by.

use std::sync::Arc;

use configuration::{Config, Tls, secrets};
use server_pki::{PrivateCa, SwappableCert, load_public_leaf, server_config_swappable};
use server_trust::{InstallationKey, fingerprint};

pub(crate) struct Installation {
    pub(crate) tls_cfg: Tls,
    pub(crate) key_bytes: [u8; 32],
    pub(crate) installation: InstallationKey,
    pub(crate) ca: Arc<PrivateCa>,
    pub(crate) cert: Arc<SwappableCert>,
    pub(crate) tls: Arc<rustls::ServerConfig>,
    pub(crate) ip_secret: [u8; 32],
    /// Every name the certificate covers, in the order listed.
    pub(crate) enroll_hosts: Vec<String>,
}

impl Installation {
    /// Loads (or makes) the installation key and everything made from it, and says who this installation is.
    pub(crate) fn prepare(cfg: &Config) -> anyhow::Result<Self> {
        let tls_cfg = cfg.tls.clone();
        // One Installation Key per installation; the CA root is derived from it, so a restart keeps every pin valid.
        let key_bytes = secrets::load_or_create(&cfg.installation_key_file())?;
        let installation = InstallationKey::from_bytes(&key_bytes);
        let ca = Arc::new(PrivateCa::new(&installation)?);
        // One certificate for both servers, swapped in place on renewal so nothing restarts.
        let cert = match &tls_cfg {
            Tls::Private { hosts } => {
                let refs: Vec<&str> = hosts.iter().map(String::as_str).collect();
                SwappableCert::new(ca.issue_leaf(&refs, 30)?)?
            }
            Tls::Public { cert_file, key_file, .. } => SwappableCert::new(load_public_leaf(cert_file, key_file)?)?,
        };
        let tls = server_config_swappable(cert.clone())?;
        let ip_secret: [u8; 32] = crypto_suite::random::array()?;
        if matches!(&cfg.tls, Tls::Private { .. }) {
            std::fs::write(cfg.data_dir.join("root.der"), ca.root_der().as_ref())?;
        }
        println!("installation id : {}", installation.installation_id());
        println!("fingerprint     : {}", fingerprint(&installation.public()));
        match &cfg.tls {
            Tls::Private { .. } => println!("pin this root   : {}", cfg.data_dir.join("root.der").display()),
            Tls::Public { .. } => println!("TLS trust       : public certificate and operating-system trust roots"),
        }
        // Every name the certificate covers is advertised, in the order listed: put the local address first and the public
        // one after it, and a person on the home network and a person outside both get in with the same link.
        let enroll_hosts: Vec<String> = match &cfg.tls {
            Tls::Private { hosts } | Tls::Public { hosts, .. } if !hosts.is_empty() => hosts.clone(),
            _ => vec!["localhost".into()],
        };
        Ok(Self { tls_cfg, key_bytes, installation, ca, cert, tls, ip_secret, enroll_hosts })
    }

    /// The installation key, for the parts that take it by value.
    pub(crate) fn key(&self) -> InstallationKey {
        InstallationKey::from_bytes(&self.key_bytes)
    }

    /// The address a part is reached at, once for each name the certificate covers.
    pub(crate) fn with_port(&self, port: u16) -> String {
        self.enroll_hosts.iter().map(|h| if h.contains(':') && !h.starts_with('[') { format!("[{h}]:{port}") } else { format!("{h}:{port}") }).collect::<Vec<_>>().join(",")
    }

    /// The link that enrolls a client with the part listening on `addr`.
    pub(crate) fn enroll(&self, addr: std::net::SocketAddr) -> String {
        pinned_tls::enroll::Enrollment {
            address: self.with_port(addr.port()),
            installation_key: self.installation.public().to_bytes(),
            root_der: if matches!(&self.tls_cfg, Tls::Public { .. }) { vec![] } else { self.ca.root_der().as_ref().to_vec() },
        }
        .to_link()
    }
}
