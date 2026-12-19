//! Small helpers shared by every part of the client.

use super::*;

pub(super) fn local(e: impl std::fmt::Display) -> ClientError {
    ClientError::Local(e.to_string())
}

pub(super) fn hex(b: &[u8]) -> String {
    cryptiom_core::hex::encode(b)
}

pub(super) fn unhex_vec(s: &str) -> Option<Vec<u8>> {
    cryptiom_core::hex::decode(s)
}

pub(super) fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
    cryptiom_core::hex::decode_array(s).ok_or_else(|| local("a saved id is damaged"))
}

/// Whether `sender` may write in `thread`, going by what this channel's history says about it and what they may do in the channel.
pub(super) fn thread_allows(history: &[StoredMessage], thread: &str, sender: &str, held: Permissions) -> bool {
    let info = history.iter().find(|h| h.system.as_ref().is_some_and(|s| s.kind == "thread" && s.subject == thread));
    match info.and_then(|h| h.system.as_ref().map(|s| (h, s))) {
        Some((row, s)) => {
            let owner = row.sender == sender;
            let member = !s.private || owner || s.members.iter().any(|m| m == sender);
            member && held.contains(Permissions::SEND_IN_THREADS) && (!s.archived || owner || held.contains(Permissions::MANAGE_THREADS))
        }
        // A thread nobody has named: hangs from a message. Its first reply starts it.
        None => held.contains(Permissions::SEND_IN_THREADS) && (history.iter().any(|h| h.thread == thread) || held.contains(Permissions::CREATE_PUBLIC_THREADS)),
    }
}

/// Whether two rosters have the same people in the same state. How long the call has lasted is left out: it is worked out afresh from every roster.
pub(super) fn same_people(a: &[Participant], b: &[Participant]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| Participant { call_started_local_micros: 0, ..x.clone() } == Participant { call_started_local_micros: 0, ..y.clone() })
}

/// The log position that admitted `account` to the guild, which a new device of that account cites to join the channels
/// by external commit. The person who created the guild was never admitted by an invite: their place is the guild's
/// first event (position 0).
pub(super) fn admission_of(state: &GuildState, account: &AccountRef) -> Option<u64> {
    state
        .admissions()
        .iter()
        .rev()
        .find(|a| a.account == *account)
        .map(|a| a.seq)
        .or_else(|| (state.owner() == account && state.is_member(account)).then_some(0))
}

/// The key log points this profile pinned (see `Profile::peer_pins`), as the cache takes them; anything damaged is dropped, which only means that account is seen afresh.
pub(super) fn pins_of(profile: &Profile) -> Vec<(AccountRef, u64, [u8; 32])> {
    profile.peer_pins.iter().filter_map(|(who, seq, hash)| Some((Client::peer_from_hex(who).ok()?, *seq, unhex::<32>(hash).ok()?))).collect()
}
