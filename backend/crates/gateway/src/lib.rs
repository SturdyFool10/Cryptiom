//! The Guild Server's network edge: dCBOR frames, the HTTP/2 request API, and the TLS accept loop.
//!
//! RFC 0001 section 6. Every connection is TLS 1.3 only. Immediately after the handshake the server
//! derives the TLS exporter value, signs it with the Installation Key, and offers that proof at
//! `GET /v1/hello`; a client verifies it against the key it pinned *before* sending any credential.
//! There is no plaintext listener and no way to continue after a failed handshake.
//!
//! Login follows section 8.3: the client presents a realm-signed, audience-less access assertion
//! bound to a per-connection nonce, plus its device signature over (nonce, this installation, the
//! assertion). The WebSocket gateway (HELLO/IDENTIFY/DISPATCH) uses the frame codec in [`frames`];
//! its transport is not wired up yet.

mod api;
mod http_client;
pub mod frames;
mod identity_api;
mod server;
mod ws;

pub use api::{ConnInfo, GatewayState, PolicyInfo, RegistrationInfo, default_policy, policy_document, router};
pub use http_client::{ClientError, HttpFederation, HttpLogSource, PinnedPeer};
pub use identity_api::{IdentityState, identity_router};
pub use server::{serve, serve_router};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod system;
#[cfg(test)]
mod ws_tests;
#[cfg(test)]
mod files_tests;
