//! `cargo clean-engine [--dry-run] [--target-dir DIR]`: removes every SturdyEngine cache that does not belong to the revision the workspace pins.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut dry_run = false;
    let mut target = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).or_else(|| Some(PathBuf::from("target")));
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dry-run" | "-n" => dry_run = true,
            "--target-dir" => target = args.next().map(PathBuf::from),
            other => {
                eprintln!("unknown argument {other}; use --dry-run and --target-dir DIR");
                return ExitCode::from(2);
            }
        }
    }
    let manifest = match std::fs::read_to_string("Cargo.toml") {
        Ok(text) => text,
        Err(e) => {
            eprintln!("run this from the workspace root (no Cargo.toml here: {e})");
            return ExitCode::from(2);
        }
    };
    let Some(pin) = cryptiom_engine_cache::pinned_revision(&manifest) else {
        eprintln!("the workspace Cargo.toml pins no engine revision, so nothing can be told apart from it");
        return ExitCode::from(2);
    };
    // Both the debug and release folders of the target directory.
    let mut roots = cryptiom_engine_cache::Roots::usual(None);
    let mut found = Vec::new();
    for profile in ["debug", "release"] {
        roots.target_build = target.as_ref().map(|t| t.join(profile).join("build"));
        let for_profile = cryptiom_engine_cache::stale(&roots, &pin);
        // The checkouts and the store are the same for both: listed once.
        for item in for_profile {
            if !found.iter().any(|f: &cryptiom_engine_cache::Stale| f.path == item.path) {
                found.push(item);
            }
        }
    }
    println!("pinned engine revision {}", pin.get(..7).unwrap_or(&pin));
    if found.is_empty() {
        println!("no engine caches from other revisions");
        return ExitCode::SUCCESS;
    }
    for item in &found {
        println!("{} {}  ({})", if dry_run { "would remove" } else { "removing" }, item.path.display(), item.why);
    }
    if dry_run {
        return ExitCode::SUCCESS;
    }
    let (gone, failed) = cryptiom_engine_cache::remove(&found);
    println!("removed {}", gone.len());
    for f in &failed {
        eprintln!("could not remove {f}");
    }
    if failed.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
