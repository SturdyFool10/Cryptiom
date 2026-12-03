//! Constants of `cryptiom-adapter-sqlite` (backend/adapters/sqlite), by the module they were in.

pub mod blobs {
    /// The largest piece read from an upload at a time.
    pub const PIECE: usize = 64 * 1024;
}
