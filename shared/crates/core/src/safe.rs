//! Small helpers that replace the usual ways a program stops itself: unwrapping a poisoned lock, or converting a
//! slice to an array that "must" fit.

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Locks that keep working after another thread panicked while holding them.
///
/// `std` marks a lock "poisoned" when a holder panics, and `unwrap()` on it would stop this thread too, spreading one
/// failure everywhere. Nothing in this repository panics on its own account, so a poisoned lock means a dependency
/// or the system failed mid-update. The guarded data was only ever left between two complete states by code that
/// does not panic, so continuing with it is safer than taking the whole server or app down.
pub trait MutexExt<T: ?Sized> {
    fn lock_or_recover(&self) -> MutexGuard<'_, T>;
}

impl<T: ?Sized> MutexExt<T> for Mutex<T> {
    fn lock_or_recover(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The same for read-write locks.
pub trait RwLockExt<T: ?Sized> {
    fn read_or_recover(&self) -> RwLockReadGuard<'_, T>;
    fn write_or_recover(&self) -> RwLockWriteGuard<'_, T>;
}

impl<T: ?Sized> RwLockExt<T> for RwLock<T> {
    fn read_or_recover(&self) -> RwLockReadGuard<'_, T> {
        self.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_or_recover(&self) -> RwLockWriteGuard<'_, T> {
        self.write().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The first `N` bytes of a fixed-size array, as a new array. If `N` is larger than the source the rest is zero.
/// Cannot fail: for taking a prefix of a hash or other fixed-length value.
pub fn prefix<const N: usize, const M: usize>(source: &[u8; M]) -> [u8; N] {
    std::array::from_fn(|i| source.get(i).copied().unwrap_or(0))
}

/// The last `N` bytes of a fixed-size array, as a new array. If `N` is larger than the source the front is zero.
pub fn suffix<const N: usize, const M: usize>(source: &[u8; M]) -> [u8; N] {
    let skip = M.saturating_sub(N);
    std::array::from_fn(|i| source.get(skip + i).copied().unwrap_or(0))
}

/// `bytes` as an `N`-byte array, or `None` if it is not exactly `N` bytes.
pub fn array_of<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.try_into().ok()
}

/// A big-endian number from up to eight bytes (more are ignored from the front: only the last eight count).
pub fn be_u64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_lock_whose_holder_panicked_still_opens() {
        let m = Arc::new(Mutex::new(5));
        let m2 = m.clone();
        let _ = std::thread::spawn(move || {
            let _g = m2.lock_or_recover();
            panic!("a holder dies");
        })
        .join();
        assert!(m.is_poisoned());
        assert_eq!(*m.lock_or_recover(), 5);
        let rw = RwLock::new(1);
        *rw.write_or_recover() += 1;
        assert_eq!(*rw.read_or_recover(), 2);
    }

    #[test]
    fn array_helpers_never_fail() {
        assert_eq!(prefix::<2, 4>(&[1, 2, 3, 4]), [1, 2]);
        assert_eq!(prefix::<5, 2>(&[1, 2]), [1, 2, 0, 0, 0]);
        assert_eq!(suffix::<2, 4>(&[1, 2, 3, 4]), [3, 4]);
        assert_eq!(array_of::<2>(&[1, 2]), Some([1, 2]));
        assert_eq!(array_of::<2>(&[1]), None);
        assert_eq!(be_u64(&[1, 0]), 256);
        assert_eq!(be_u64(&[]), 0);
    }
}
