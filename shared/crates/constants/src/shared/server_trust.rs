//! Constants of `cryptiom-server-trust` (shared/crates/server-trust), by the module they were in.

/// TLS exporter label (RFC 8446 section 7.5) with an empty context.
pub const EXPORTER_LABEL: &str = "EXPORTER-RFC0001-installation";
pub const EXPORTER_LEN: usize = 32;
pub const MAX_CERT_LEN: usize = 512;
