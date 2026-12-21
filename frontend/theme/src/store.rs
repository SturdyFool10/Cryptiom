//! The theme in use, shared by everything that draws.

use super::*;

/// The theme in use, shared by every thread. Reading gives a whole theme (an `Arc` cloned in a moment); switching is one atomic swap, so no
/// reader ever sees half of one theme and half of another, and a reader that already holds a theme keeps drawing with it until it looks again.
pub struct ThemeStore {
    pub(super) current: RwLock<Arc<Theme>>,
    /// Counts switches, so a thread can tell cheaply that it should look again.
    pub(super) generation: AtomicU64,
}

impl ThemeStore {
    pub fn new(theme: Theme) -> Self {
        Self { current: RwLock::new(Arc::new(theme)), generation: AtomicU64::new(0) }
    }

    pub fn get(&self) -> Arc<Theme> {
        self.current.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Switches to `theme` for everyone, and returns the one it replaced.
    pub fn set(&self, theme: Theme) -> Arc<Theme> {
        let next = Arc::new(theme);
        let previous = std::mem::replace(&mut *self.current.write().unwrap_or_else(std::sync::PoisonError::into_inner), next);
        self.generation.fetch_add(1, Ordering::Release);
        previous
    }

    /// Switches to the built-in theme with this name. False (and nothing changes) when there is none.
    pub fn set_named(&self, name: &str) -> bool {
        match builtin().into_iter().find(|t| t.name == name) {
            Some(t) => {
                self.set(t);
                true
            }
            None => false,
        }
    }

    /// Changes the theme from what it is now, as one step: two threads doing this at once both get their change.
    pub fn update(&self, change: impl FnOnce(&Theme) -> Theme) {
        let mut guard = self.current.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Arc::new(change(&guard));
        self.generation.fetch_add(1, Ordering::Release);
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

/// The one store the whole app shares. It starts as the dark theme.
pub fn store() -> &'static ThemeStore {
    static STORE: OnceLock<ThemeStore> = OnceLock::new();
    STORE.get_or_init(|| ThemeStore::new(Theme::dark()))
}
