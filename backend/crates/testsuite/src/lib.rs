//! Cross-crate test suites: mutation fuzzing of every wire decoder.
//!
//! RFC 0001 section 22 (Phase 1 exit gate): "fuzzing of every decoder". This is the deterministic,
//! always-on part: each decoder is fed thousands of mutations of a valid object plus raw random
//! bytes. Two properties must hold for every input:
//!
//! 1. the decoder never panics, and
//! 2. if it accepts an input, re-encoding the result reproduces the input exactly. A decoder that
//!    accepted a non-canonical alias of a signed object would let one signature cover two byte
//!    strings, which is the classic way canonicalization bugs become forgeries.
//!
//! A coverage-guided `cargo fuzz` run belongs in CI on top of this; these tests are the floor.

#[cfg(test)]
mod fuzz;
