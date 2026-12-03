//! Constants of `cryptiom-eventing` (backend/crates/eventing), by the module they were in.

/// Nodes treat a channel as closed to a member until they confirm cache invalidation, so a missed
/// event fails closed. This is the bound within which an event must be delivered.
pub const AUTH_INVALIDATION_BOUND_SECS: u64 = 2;
