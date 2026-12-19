//! The account vault's pins: the newest version and head of each entry this device has seen, so a server cannot roll an entry back.

use super::*;

pub(super) type VaultPin = (u64, [u8; 32]);

pub(super) fn vault_pin_key(entry_id: &[u8; 16]) -> String {
    format!("{VAULT_PIN_PREFIX}{}", hex(entry_id))
}

pub(super) fn vault_entry_head(entry: &cryptiom_account_vault::VaultEntry) -> [u8; 32] {
    sha256(&entry.encode())
}

pub(super) fn vault_pin(profile: &Profile, entry_id: &[u8; 16]) -> Result<Option<VaultPin>> {
    let key = vault_pin_key(entry_id);
    let mut pins = profile.verified.iter().filter(|(name, _)| name == &key);
    let Some((_, value)) = pins.next() else {
        return Ok(None);
    };
    if pins.next().is_some() {
        return Err(local(
            "the local vault rollback record is duplicated; restore this profile from a trusted backup",
        ));
    }
    let (version, head) = value.split_once(':').ok_or_else(|| local("the local vault rollback record is damaged; restore this profile from a trusted backup"))?;
    let version = version.parse().map_err(|_| local("the local vault rollback record is damaged; restore this profile from a trusted backup"))?;
    let head = cryptiom_core::hex::decode_array(head).ok_or_else(|| local("the local vault rollback record is damaged; restore this profile from a trusted backup"))?;
    Ok(Some((version, head)))
}

pub(super) fn check_vault_pin(profile: &Profile, entry: &cryptiom_account_vault::VaultEntry) -> Result<Option<VaultPin>> {
    let pin = vault_pin(profile, &entry.entry_id)?;
    if let Some((version, head)) = pin {
        if entry.version < version {
            return Err(local(format!(
                "the server returned vault entry {} at version {}, older than the authenticated version {version}",
                hex(&entry.entry_id),
                entry.version
            )));
        }
        if entry.version == version && vault_entry_head(entry) != head {
            return Err(local(format!(
                "the server returned a different vault entry {} at authenticated version {version}",
                hex(&entry.entry_id)
            )));
        }
    }
    Ok(pin)
}

/// Records an authenticated vault entry. The same version must always have the same signed head.
/// Returns whether the encrypted profile needs saving.
pub(super) fn pin_vault_entry(profile: &mut Profile, entry: &cryptiom_account_vault::VaultEntry) -> Result<bool> {
    let key = vault_pin_key(&entry.entry_id);
    let next = (entry.version, vault_entry_head(entry));
    if check_vault_pin(profile, entry)?.is_some_and(|(version, _)| entry.version == version) {
        return Ok(false);
    }
    profile.verified.retain(|(name, _)| name != &key);
    profile.verified.push((key, format!("{}:{}", next.0, hex(&next.1))));
    Ok(true)
}
