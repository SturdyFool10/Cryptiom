use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use cryptiom_observability::ip_prefix_key;
use cryptiom_server_pki::installation_exporter;
use cryptiom_server_trust::InstallationKey;
use cryptiom_storage::GuildBackend;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::api::{ConnInfo, GatewayState, router};

static CONN_IDS: AtomicU64 = AtomicU64::new(1);

/// Runs any request API behind TLS 1.3 until `shutdown` flips to true. A connection whose handshake
/// fails is dropped; there is no plaintext fallback. Every request carries a [`ConnInfo`] extension
/// with the installation proof for its connection. `ip_secret` is a per-boot random key for the
/// IP-prefix hashes; `on_close` lets the API forget per-connection state.
pub async fn serve_router(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    app: Router,
    installation: Arc<InstallationKey>,
    ip_secret: [u8; 32],
    on_close: Arc<dyn Fn(u64) + Send + Sync>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let acceptor = TlsAcceptor::from(tls);
    loop {
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            accepted = listener.accept() => {
                let (tcp, peer) = accepted?;
                let (acceptor, app, installation, on_close) = (acceptor.clone(), app.clone(), installation.clone(), on_close.clone());
                let mut closing = shutdown.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    // The installation binding: sign this session's exporter with the Installation Key.
                    let Ok(exporter) = installation_exporter(tls.get_ref().1) else { return };
                    let info = ConnInfo {
                        id: CONN_IDS.fetch_add(1, Ordering::Relaxed),
                        proof: installation.prove(&exporter).to_bytes(),
                        ip_prefix_key: ip_prefix_key(&ip_secret, peer.ip()),
                    };
                    let id = info.id;
                    let svc = service_fn(move |mut req: hyper::Request<Incoming>| {
                        let app = app.clone();
                        let info = info.clone();
                        async move {
                            req.extensions_mut().insert(info);
                            app.oneshot(req.map(axum::body::Body::new)).await
                        }
                    });
                    // A server that is shut down ends the connections it has open too, not only the accepting of new ones.
                    let builder = Builder::new(TokioExecutor::new());
                    let connection = builder.serve_connection_with_upgrades(TokioIo::new(tls), svc);
                    tokio::select! {
                        _ = connection => {}
                        _ = closing.changed() => {}
                    }
                    on_close(id);
                });
            }
        }
    }
}

/// The Guild Server's request API.
pub async fn serve<S: GuildBackend + 'static>(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    state: Arc<GatewayState<S>>,
    installation: Arc<InstallationKey>,
    ip_secret: [u8; 32],
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let st = state.clone();
    serve_router(listener, tls, router(state), installation, ip_secret, Arc::new(move |id| st.forget_connection(id)), shutdown).await
}
