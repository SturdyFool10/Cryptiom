//! The SturdyEngine caches that do not belong to the revision the workspace pins.
//!
//! Every revision of the engine that was ever built leaves three things behind: its checkout under Cargo's `git/checkouts`, the engine's own build tree in the SturdyEngine
//! store (configured from that checkout), and the build script's output in the target directory. They are large, and an old one can be picked up by a new build and fail in
//! ways that have nothing to do with the code. This finds the ones whose revision is not the pin (the `rev` of the `sturdy` dependency in the workspace `Cargo.toml`) and
//! removes them. What is shared by every revision, the downloaded sources of the engine's dependencies and the compiler cache, is left alone.
//!
//! Used by `frontend/ui`'s build script, so a build after the pin changes cleans up after itself, and by the `clean-engine` command for doing it by hand.

use std::fs;
use std::path::{Path, PathBuf};

/// The name of the engine's repository as Cargo names its checkouts (`sturdyengine5-<hash>`).
const REPOSITORY: &str = "sturdyengine5";

/// The `rev` of the engine dependency in the text of a workspace `Cargo.toml`: the one on a line that names the engine's repository.
pub fn pinned_revision(manifest: &str) -> Option<String> {
    let line = manifest.lines().find(|l| l.contains(REPOSITORY) && l.contains("rev"))?;
    let after = line.split_once("rev")?.1;
    let quoted = after.split_once('"')?.1;
    let rev = quoted.split_once('"')?.0;
    (!rev.is_empty() && rev.chars().all(|c| c.is_ascii_hexdigit())).then(|| rev.to_owned())
}

/// Whether a checkout's folder name (Cargo shortens the revision to seven characters or so) is the pin.
pub fn is_pin(name: &str, pin: &str) -> bool {
    !name.is_empty() && (pin.starts_with(name) || name.starts_with(pin))
}

/// The revisions of the engine that a text names as checkouts (`checkouts/sturdyengine5-<hash>/<revision>`), in order.
pub fn revisions_in(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let marker = format!("checkouts/{REPOSITORY}-");
    let mut rest = text;
    while let Some((_, after)) = rest.split_once(&marker) {
        // After the marker: the hash, a slash, then the revision.
        let mut parts = after.splitn(3, ['/', '\\']);
        let (_hash, revision) = (parts.next(), parts.next());
        if let Some(revision) = revision {
            let revision: String = revision.chars().take_while(char::is_ascii_alphanumeric).collect();
            if !revision.is_empty() {
                found.push(revision);
            }
        }
        rest = after;
    }
    found
}

/// Whether text that names checkouts names only ones that are not the pin (and names at least one): a build tree or output that something older made.
pub fn names_only_other_revisions(text: &str, pin: &str) -> bool {
    let revisions = revisions_in(text);
    !revisions.is_empty() && revisions.iter().all(|r| !is_pin(r, pin))
}

/// Something that belongs to another revision, and why it is thought to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stale {
    pub path: PathBuf,
    pub why: String,
}

/// Where the caches are. A `None` is a place that is not looked in.
#[derive(Clone, Debug, Default)]
pub struct Roots {
    /// Cargo's home (it holds `git/checkouts`).
    pub cargo_home: Option<PathBuf>,
    /// The SturdyEngine store (it holds a folder for each version of the engine, and in it one for each configuration).
    pub store: Option<PathBuf>,
    /// The target directory's `build` folder (it holds a folder for the output of each build script).
    pub target_build: Option<PathBuf>,
}

impl Roots {
    /// The usual places: `CARGO_HOME` or `~/.cargo`, the store as the engine finds it (`STURDY_ENGINE_HOME`, else the per-user data directory), and the given target `build` folder.
    pub fn usual(target_build: Option<PathBuf>) -> Self {
        let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from);
        let cargo_home = std::env::var_os("CARGO_HOME").map(PathBuf::from).or_else(|| home.as_ref().map(|h| h.join(".cargo")));
        let store = std::env::var_os("STURDY_ENGINE_HOME").map(PathBuf::from).or_else(|| {
            if let Some(data) = std::env::var_os("XDG_DATA_HOME") {
                return Some(PathBuf::from(data).join("SturdyEngine"));
            }
            if let Some(local) = std::env::var_os("LOCALAPPDATA") {
                return Some(PathBuf::from(local).join("SturdyEngine"));
            }
            let home = home.as_ref()?;
            let mac = home.join("Library").join("Application Support").join("SturdyEngine");
            Some(if mac.is_dir() { mac } else { home.join(".local").join("share").join("SturdyEngine") })
        });
        Self { cargo_home, store, target_build }
    }
}

fn dirs_in(path: &Path) -> Vec<PathBuf> {
    fs::read_dir(path).map(|entries| entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect()).unwrap_or_default()
}

fn name_of(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Everything under `roots` that belongs to a revision of the engine other than `pin`.
pub fn stale(roots: &Roots, pin: &str) -> Vec<Stale> {
    let mut out = Vec::new();
    // Checkouts: `git/checkouts/sturdyengine5-<hash>/<revision>`, one folder for each revision that was built.
    if let Some(cargo_home) = &roots.cargo_home {
        for repository in dirs_in(&cargo_home.join("git").join("checkouts")).into_iter().filter(|p| name_of(p).starts_with(&format!("{REPOSITORY}-"))) {
            for revision in dirs_in(&repository) {
                if !is_pin(&name_of(&revision), pin) {
                    out.push(Stale { why: format!("a checkout of revision {}, not {}", name_of(&revision), short(pin)), path: revision });
                }
            }
        }
    }
    // Build trees: `<store>/<version>/<configuration>/rust-build`, configured from a checkout (CMake remembers which in its cache).
    if let Some(store) = &roots.store {
        for version in dirs_in(store).into_iter().filter(|p| name_of(p) != "sources" && name_of(p) != "ccache") {
            for configuration in dirs_in(&version) {
                let build = configuration.join("rust-build");
                let Ok(cache) = fs::read_to_string(build.join("CMakeCache.txt")) else { continue };
                let home = cache.lines().find(|l| l.starts_with("CMAKE_HOME_DIRECTORY")).unwrap_or_default();
                if names_only_other_revisions(&home.replace('\\', "/"), pin) {
                    out.push(Stale { why: format!("an engine build tree configured from another revision ({})", home.split_once('=').map_or(home, |(_, v)| v)), path: build });
                }
            }
        }
    }
    // The engine's build script outputs in the target directory: its own log says which checkout it was made from.
    if let Some(build) = &roots.target_build {
        for script in dirs_in(build).into_iter().filter(|p| name_of(p).starts_with("sturdy-sys-")) {
            let Ok(log) = fs::read_to_string(script.join("output")) else { continue };
            if names_only_other_revisions(&log.replace('\\', "/"), pin) {
                out.push(Stale { why: "a build of the engine from another revision".to_owned(), path: script });
            }
        }
    }
    out
}

fn short(rev: &str) -> &str {
    rev.get(..7).unwrap_or(rev)
}

/// Removes what [`stale`] found. Returns what is gone and what could not be removed (with the reason).
pub fn remove(found: &[Stale]) -> (Vec<PathBuf>, Vec<String>) {
    let (mut gone, mut failed) = (Vec::new(), Vec::new());
    for item in found {
        match fs::remove_dir_all(&item.path) {
            Ok(()) => gone.push(item.path.clone()),
            Err(e) => failed.push(format!("{}: {e}", item.path.display())),
        }
    }
    (gone, failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "613164273265d72d4f662460596c14db160b86ef";

    #[test]
    fn the_pin_is_read_from_the_line_that_names_the_engine() {
        let manifest = format!("[workspace.dependencies]\nserde = {{ version = \"1\" }}\nsturdy = {{ git = \"https://github.com/sturdyfool10/sturdyengine5\", rev = \"{PIN}\" }}\n");
        assert_eq!(pinned_revision(&manifest).as_deref(), Some(PIN));
        assert_eq!(pinned_revision("deep_filter = { git = \"https://github.com/x/y\", rev = \"7b14b895\" }"), None, "another repository's rev is not the pin");
        assert_eq!(pinned_revision("sturdy = { git = \"https://github.com/a/sturdyengine5\", rev = \"not hex\" }"), None);
    }

    #[test]
    fn a_checkout_is_the_pin_by_the_start_of_its_revision() {
        assert!(is_pin("6131642", PIN) && is_pin(PIN, PIN));
        assert!(!is_pin("2e7d85d", PIN) && !is_pin("", PIN));
    }

    #[test]
    fn revisions_are_read_from_the_paths_in_a_text() {
        let text = "cmake -S /h/.cargo/git/checkouts/sturdyengine5-1b81/6131642/Rust/x and /h/.cargo/git/checkouts/sturdyengine5-1b81/2e7d85d/Rust";
        assert_eq!(revisions_in(text), ["6131642", "2e7d85d"]);
        assert!(!names_only_other_revisions(text, PIN), "one of them is the pin");
        assert!(names_only_other_revisions("/x/checkouts/sturdyengine5-1b81/2e7d85d/y", PIN));
        assert!(!names_only_other_revisions("/mnt/E/Projects/SturdyEngine5/Rust", PIN), "a local checkout is not a cached revision");
    }

    #[test]
    fn only_what_belongs_to_other_revisions_is_found_and_removed() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (cargo, store, build) = (root.join("cargo"), root.join("store"), root.join("target").join("build"));
        // Two checkouts (one the pin), another repository's checkout.
        for rev in ["6131642", "2e7d85d", "1866b60"] {
            fs::create_dir_all(cargo.join("git/checkouts/sturdyengine5-1b81").join(rev))?;
        }
        fs::create_dir_all(cargo.join("git/checkouts/colorlab-20fb/abc1234"))?;
        // Two build trees, one configured from the pin; the shared folders are never looked in.
        let tree = |name: &str, rev: &str| -> std::io::Result<()> {
            let path = store.join("0.0.1").join(name).join("rust-build");
            fs::create_dir_all(&path)?;
            fs::write(path.join("CMakeCache.txt"), format!("CMAKE_HOME_DIRECTORY:INTERNAL=/h/.cargo/git/checkouts/sturdyengine5-1b81/{rev}\n"))
        };
        tree("old", "2e7d85d")?;
        tree("current", "6131642")?;
        fs::create_dir_all(store.join("0.0.1").join("sources").join("boost"))?;
        // Two build script outputs.
        for (name, rev) in [("sturdy-sys-aaa", "1866b60"), ("sturdy-sys-bbb", "6131642")] {
            fs::create_dir_all(build.join(name))?;
            fs::write(build.join(name).join("output"), format!("warning: configured from /h/.cargo/git/checkouts/sturdyengine5-1b81/{rev}/Rust\n"))?;
        }
        fs::create_dir_all(build.join("cryptiom-ui-ccc"))?;

        let roots = Roots { cargo_home: Some(cargo.clone()), store: Some(store.clone()), target_build: Some(build.clone()) };
        let found = stale(&roots, PIN);
        let mut names: Vec<String> = found.iter().map(|s| s.path.strip_prefix(root).map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_default()).collect();
        names.sort();
        assert_eq!(names, ["cargo/git/checkouts/sturdyengine5-1b81/1866b60", "cargo/git/checkouts/sturdyengine5-1b81/2e7d85d", "store/0.0.1/old/rust-build", "target/build/sturdy-sys-aaa"]);

        let (gone, failed) = remove(&found);
        assert_eq!((gone.len(), failed.len()), (4, 0));
        assert!(cargo.join("git/checkouts/sturdyengine5-1b81/6131642").is_dir() && cargo.join("git/checkouts/colorlab-20fb/abc1234").is_dir());
        assert!(store.join("0.0.1/current/rust-build").is_dir() && store.join("0.0.1/sources/boost").is_dir());
        assert!(build.join("sturdy-sys-bbb").is_dir() && build.join("cryptiom-ui-ccc").is_dir());
        assert!(stale(&roots, PIN).is_empty(), "nothing is left to find");
        Ok(())
    }
}
