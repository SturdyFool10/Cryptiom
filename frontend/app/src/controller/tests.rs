//! Tests of the worker.

use super::*;

/// The controller on a thread of its own (the engine is not running in a test, so `exec::spawn` falls back to one).
fn start_for_test(profile: PathBuf) -> (CommandSender<Command>, EventReceiver<Event>) {
    let (tx, rx, work) = start(profile);
    exec::spawn(work);
    (tx, rx)
}

#[test]
fn a_fresh_install_says_so_and_refuses_commands_before_sign_in() {
    let dir = std::env::temp_dir().join(format!("cryptiom-controller-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (tx, rx) = start_for_test(dir.join("nothing.profile"));
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Start { profile_exists: false });
    assert!(matches!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Accounts { list, .. } if list.len() == 1));
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::DuressSet(false));
    tx.send(Command::Send { guild: "00".repeat(16), channel: "00".repeat(16), text: "hi".into(), reply_to: None, reply_ping: true, mode: Default::default() }).unwrap();
    assert!(matches!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Error(m) if m.contains("sign in")));
    tx.send(Command::Unlock { passphrase: "x".into() }).unwrap();
    assert!(matches!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Busy(_)));
    assert!(matches!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Error(_)), "there is no profile to unlock");
    drop(tx);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_duress_password_wipes_every_account_without_a_word_and_a_wrong_one_does_not() {
    let dir = std::env::temp_dir().join(format!("cryptiom-duress-controller-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let first = dir.join("profile.bin");
    // Two accounts' worth of files (their contents are not read before the duress check).
    for name in ["profile.bin", "profile-2.bin"] {
        std::fs::write(dir.join(name), b"encrypted profile").unwrap();
        std::fs::write(dir.join(name).with_extension("label"), "someone").unwrap();
    }
    crate::security::set(&first, Some("panic word")).unwrap();
    let (tx, rx) = start_for_test(first.clone());
    let next = || rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(next(), Event::Start { profile_exists: true });
    assert!(matches!(next(), Event::Accounts { list, .. } if list.len() == 2));
    assert_eq!(next(), Event::DuressSet(true));

    // A wrong passphrase is only wrong: nothing is deleted.
    tx.send(Command::Unlock { passphrase: "not it".into() }).unwrap();
    assert!(matches!(next(), Event::Busy(_)));
    assert!(matches!(next(), Event::Error(_)));
    assert!(first.exists() && dir.join("profile-2.bin").exists());

    // The duress password says nothing and takes everything.
    tx.send(Command::Unlock { passphrase: "panic word".into() }).unwrap();
    assert_eq!(next(), Event::Wiped);
    assert_eq!(next(), Event::Start { profile_exists: false });
    assert!(matches!(next(), Event::Accounts { list, .. } if list.len() == 1 && !list[0].named));
    assert_eq!(next(), Event::DuressSet(false));
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name()).collect();
    assert!(left.is_empty(), "nothing is left on disk: {left:?}");
    drop(tx);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn locking_returns_to_the_passphrase_and_deletes_nothing() {
    let dir = std::env::temp_dir().join(format!("cryptiom-lock-controller-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let first = dir.join("profile.bin");
    std::fs::write(&first, b"encrypted profile").unwrap();
    let (tx, rx) = start_for_test(first.clone());
    let next = || rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(next(), Event::Start { profile_exists: true });
    let _accounts = next();
    assert_eq!(next(), Event::DuressSet(false));
    tx.send(Command::Lock).unwrap();
    assert_eq!(next(), Event::Start { profile_exists: true }, "back to the unlock screen");
    assert!(first.exists());
    drop(tx);
    std::fs::remove_dir_all(&dir).ok();
}
