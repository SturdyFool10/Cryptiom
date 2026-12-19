//! Small helpers for talking to a guild server.

use super::*;

pub(super) fn local(e: impl std::fmt::Display) -> ClientError {
    ClientError::Local(e.to_string())
}

pub(super) fn dec(body: &[u8]) -> Result<Value> {
    cbor::decode(body, cbor::Limits::new(16 * 1024 * 1024)).map_err(|e| ClientError::BadReply(e.to_string()))
}

pub(super) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Compares a server's log with the one this device already saw (the older log is never trusted over the newer
/// one by position alone: every event is compared by hash).
pub fn compare_logs(known: &[GuildEvent], server: &[GuildEvent]) -> LogCheck {
    let common = known.iter().zip(server).take_while(|(a, b)| a.hash() == b.hash()).count();
    if common < known.len().min(server.len()) {
        return LogCheck::Fork { at: common as u64 };
    }
    if server.len() < known.len() { LogCheck::Behind { missing: known.len() - server.len() } } else { LogCheck::Consistent }
}

pub fn mls_device(me: &DeviceIdentity) -> Result<MlsDevice> {
    let cert = me.log.devices().find(|d| d.cert.device_id == me.device_id()).map(|d| d.cert.clone()).ok_or_else(|| local("this device has no certificate in the account log"))?;
    MlsDevice::new(&me.device, &cert).map_err(local)
}
