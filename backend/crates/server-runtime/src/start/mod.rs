//! Starting a server: what every part needs (`Installation`), each part (`identity`, `guild`), and the jobs that run beside them.

pub(crate) mod guild;
pub(crate) mod identity;
mod installation;
mod jobs;

pub(crate) use installation::Installation;
pub(crate) use jobs::{Tasks, every, renew_certificate};

/// The databases that can be backed up, by name.
pub(crate) type Backups = Vec<(&'static str, std::sync::Arc<dyn storage::Backup>)>;
