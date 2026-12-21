//! The jobs that run beside the servers until the server stops.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use configuration::Tls;
use server_pki::{PrivateCa, SwappableCert, load_public_leaf};
use tokio::sync::watch;

use super::Installation;

/// The tasks a running server is made of: when one ends, the server ends.
pub(crate) type Tasks = tokio::task::JoinSet<std::io::Result<()>>;

/// Runs `tick` every `period` until the server stops.
pub(crate) fn every<F, Fut>(tasks: &mut Tasks, mut stop: watch::Receiver<bool>, period: Duration, mut tick: F)
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = stop.changed() => return Ok(()),
                _ = tokio::time::sleep(period) => tick().await,
            }
        }
    });
}

/// Certificate renewal: private leaves are reissued daily (they live 30 days); public certificates are re-read hourly.
pub(crate) fn renew_certificate(tasks: &mut Tasks, stop: &watch::Receiver<bool>, inst: &Installation) {
    let (cert, tls_cfg, ca) = (inst.cert.clone(), inst.tls_cfg.clone(), inst.ca.clone());
    let period = if matches!(tls_cfg, Tls::Private { .. }) { Duration::from_secs(24 * 3600) } else { Duration::from_secs(3600) };
    every(tasks, stop.clone(), period, move || {
        let (cert, tls_cfg, ca) = (cert.clone(), tls_cfg.clone(), ca.clone());
        async move { renew(&ca, &tls_cfg, &cert) }
    });
}

fn renew(ca: &PrivateCa, tls_cfg: &Tls, cert: &Arc<SwappableCert>) {
    let leaf = match tls_cfg {
        Tls::Private { hosts } => ca.issue_leaf(&hosts.iter().map(String::as_str).collect::<Vec<_>>(), 30),
        Tls::Public { cert_file, key_file, .. } => load_public_leaf(cert_file, key_file),
    };
    match leaf.and_then(|l| cert.replace(l)) {
        Ok(()) => tracing::info!("TLS certificate renewed"),
        Err(e) => tracing::error!(error = %e, "TLS certificate renewal failed; keeping the current one"),
    }
}
