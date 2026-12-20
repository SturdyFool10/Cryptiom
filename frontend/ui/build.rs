//! Before this crate is built, the SturdyEngine caches of revisions other than the pinned one are removed (see `cryptiom-engine-cache`). It runs after the engine itself is
//! built, so what it removes is only ever what the current build does not use. It runs when the workspace `Cargo.toml` changes, which is when the pin does. A failure here never
//! fails the build: it is a warning. Set `CRYPTIOM_KEEP_ENGINE_CACHES` to keep everything.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=../../Cargo.toml");
    println!("cargo:rerun-if-env-changed=CRYPTIOM_KEEP_ENGINE_CACHES");
    if std::env::var_os("CRYPTIOM_KEEP_ENGINE_CACHES").is_some() {
        return;
    }
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from).and_then(|d| std::fs::read_to_string(d.join("..").join("..").join("Cargo.toml")).ok());
    let Some(pin) = manifest.as_deref().and_then(cryptiom_engine_cache::pinned_revision) else { return };
    // `OUT_DIR` is `<target>/<profile>/build/<crate>-<hash>/out`: its grandparent is the folder of every build script's output.
    let build_dir = std::env::var_os("OUT_DIR").map(PathBuf::from).and_then(|out| out.parent().and_then(|p| p.parent()).map(PathBuf::from));
    let found = cryptiom_engine_cache::stale(&cryptiom_engine_cache::Roots::usual(build_dir), &pin);
    if found.is_empty() {
        return;
    }
    let (gone, failed) = cryptiom_engine_cache::remove(&found);
    for path in &gone {
        println!("cargo:warning=removed a SturdyEngine cache that is not revision {}: {}", pin.get(..7).unwrap_or(&pin), path.display());
    }
    for f in &failed {
        println!("cargo:warning=could not remove a stale SturdyEngine cache: {f}");
    }
}
