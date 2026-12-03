//! Log and chain heads (RFC 0001 sections 7.4, 9.1, 11.1).

/// `[seq, hash]`: the position and hash of the latest entry of a hash-chained log or channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Head {
    pub seq: u64,
    pub hash: [u8; 32],
}

impl Head {
    pub const fn new(seq: u64, hash: [u8; 32]) -> Self {
        Self { seq, hash }
    }
}
