//! The media relay's protocol and its sans-IO core (RFC 0001 sections 16.1 and 19.1).
//!
//! The relay forwards *opaque* SFrame packets between the people in one call; it can read none of them.
//! On top of that end-to-end layer, each client-to-relay hop has its own authenticated encryption, so an
//! observer on the path learns neither who is talking nor can inject or replay packets:
//!
//! 1. The guild server decides who may join a call (it has checked the MLS call group and the guild
//!    state). It mints a [`MediaTicket`]: room, participant number, a fresh session key and a join
//!    deadline, signed with its installation key and HPKE-sealed to the relay, so only that relay can
//!    open it and the guild server is the only party that can have made it.
//! 2. The client sends the sealed ticket in a HELLO datagram. The relay opens it, checks the signature
//!    against its trusted guild servers, and answers HELLO_OK. The client holds the same session key
//!    (the guild server gave it over the authenticated control channel).
//! 3. Every later datagram carries a counter and ChaCha20-Poly1305 under a key derived per direction.
//!    The relay re-encrypts each forwarded packet for each receiver, with that receiver's own counter.
//!
//! [`Relay`] does no I/O: feed it datagrams and a clock, it returns datagrams to send. The
//! `voice-relay` binary wraps it in a UDP socket.

use std::collections::HashMap;

use std::net::SocketAddr;

use cryptiom_core::UtcMicros;

use cryptiom_crypto_suite::aead::{self, AeadKey};

use cryptiom_crypto_suite::hpke::{self, HpkePublicKey, HpkeSecretKey, Sealed};

use cryptiom_crypto_suite::kdf;

use cryptiom_crypto_suite::random;

use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};

use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, WireError, cbor};

use thiserror::Error;

pub use cryptiom_constants::shared::voice::relay::WIRE_VERSION;

pub use cryptiom_constants::shared::voice::relay::MAX_DATAGRAM;

use cryptiom_constants::shared::voice::relay::HEADER;

use cryptiom_constants::shared::voice::relay::MAX_TICKET;

use cryptiom_constants::shared::voice::relay::HPKE_INFO;

use cryptiom_constants::shared::voice::relay::MAX_REPORT_ENTRIES;

mod client;
mod packet;
mod report;
mod server;
mod ticket;

#[allow(unused_imports)]
pub use self::client::*;
#[allow(unused_imports)]
pub use self::packet::*;
#[allow(unused_imports)]
pub use self::report::*;
#[allow(unused_imports)]
pub use self::server::*;
#[allow(unused_imports)]
pub use self::ticket::*;

#[cfg(test)]
mod tests;
