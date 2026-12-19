//! What the relay tells a participant about how the connection is doing.

use super::*;

/// What the relay tells everyone in a call every couple of seconds: whether it can keep up, and who is losing packets on the way up to it. A client works out its own
/// losses on the way down from the counters of what it receives.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The relay is too busy to forward everything on time.
    pub overloaded: bool,
    /// How busy the relay is, in thousandths of its time.
    pub load_permille: u16,
    /// Participants that lost packets on the way up to the relay since the last report, with the share lost in thousandths.
    pub losses: Vec<(u32, u16)>,
}

impl Report {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = vec![u8::from(self.overloaded)];
        out.extend_from_slice(&self.load_permille.to_be_bytes());
        let n = self.losses.len().min(MAX_REPORT_ENTRIES);
        out.push(n as u8);
        for (participant, permille) in self.losses.iter().take(n) {
            out.extend_from_slice(&participant.to_be_bytes());
            out.extend_from_slice(&permille.to_be_bytes());
        }
        out
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        let (overloaded, load, n) = (*bytes.first()? != 0, u16::from_be_bytes([*bytes.get(1)?, *bytes.get(2)?]), usize::from(*bytes.get(3)?));
        let losses = bytes.get(4..)?.chunks_exact(6).take(n).map(|c| Some((u32::from_be_bytes([*c.first()?, *c.get(1)?, *c.get(2)?, *c.get(3)?]), u16::from_be_bytes([*c.get(4)?, *c.get(5)?])))).collect::<Option<Vec<_>>>()?;
        (losses.len() == n).then_some(Self { overloaded, load_permille: load, losses })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayStats {
    pub sessions: usize,
    pub forwarded: u64,
    pub dropped_auth: u64,
    pub dropped_rate: u64,
    /// Packets not sent because a session's send counter ran out (it must renew its ticket).
    pub dropped_exhausted: u64,
}
