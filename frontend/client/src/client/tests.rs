//! Tests of address choice and of the vault pins.

use super::*;
use cryptiom_crypto_suite::sign::SigningKey;

fn entry(version: u64, content: &str) -> cryptiom_account_vault::VaultEntry {
    cryptiom_account_vault::VaultEntry::seal(
        &[7; 32],
        &SigningKey::generate().unwrap(),
        GUILD_LIST_ENTRY,
        version,
        &Value::Text(content.into()),
    )
    .unwrap()
}

#[test]
fn vault_pins_migrate_from_profiles_without_them_and_advance() {
    let mut profile = Profile::default();
    let first = entry(1, "first");
    assert!(pin_vault_entry(&mut profile, &first).unwrap());
    assert_eq!(
        vault_pin(&profile, &GUILD_LIST_ENTRY).unwrap(),
        Some((1, vault_entry_head(&first)))
    );

    let next = entry(2, "next");
    assert!(pin_vault_entry(&mut profile, &next).unwrap());
    assert_eq!(
        vault_pin(&profile, &GUILD_LIST_ENTRY).unwrap(),
        Some((2, vault_entry_head(&next)))
    );
}

#[test]
fn vault_pins_reject_rollback_and_same_version_equivocation() {
    let mut profile = Profile::default();
    let current = entry(2, "current");
    pin_vault_entry(&mut profile, &current).unwrap();

    assert!(
        pin_vault_entry(&mut profile, &entry(1, "old"))
            .unwrap_err()
            .to_string()
            .contains("older")
    );
    assert!(
        pin_vault_entry(&mut profile, &entry(2, "different"))
            .unwrap_err()
            .to_string()
            .contains("different")
    );
}

#[test]
fn damaged_vault_pins_fail_closed_without_affecting_safety_records() {
    let mut profile = Profile {
        verified: vec![("a-real-safety-record".into(), "number".into())],
        ..Default::default()
    };
    profile
        .verified
        .push((vault_pin_key(&GUILD_LIST_ENTRY), "not-a-pin".into()));
    assert!(vault_pin(&profile, &GUILD_LIST_ENTRY).is_err());
    assert_eq!(
        profile.verified[0],
        ("a-real-safety-record".into(), "number".into())
    );
}

#[test]
fn the_relay_address_follows_the_host_that_was_reached() {
    let list = "192.168.1.10:7500,127.0.0.1:7500";
    assert_eq!(
        pick_relay(list, Some("127.0.0.1")).unwrap().to_string(),
        "127.0.0.1:7500"
    );
    assert_eq!(
        pick_relay(list, Some("192.168.1.10")).unwrap().to_string(),
        "192.168.1.10:7500"
    );
    assert_eq!(
        pick_relay(list, None).unwrap().to_string(),
        "192.168.1.10:7500",
        "no preference: the first"
    );
    assert_eq!(
        pick_relay(list, Some("elsewhere")).unwrap().to_string(),
        "192.168.1.10:7500"
    );
    assert!(pick_relay("", None).is_none());
}
