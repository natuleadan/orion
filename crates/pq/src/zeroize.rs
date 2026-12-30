//! Small zeroize-on-drop guards for secret stack buffers.
//!
//! Wipes fixed-size byte, word and polynomial buffers on every exit path,
//! including early returns and rejected retries. The write is followed by a
//! `black_box` read barrier and a compiler fence so an optimizer cannot
//! discard it; no `unsafe` is required under `unsafe_code = forbid`.

use core::hint::black_box;
#[cfg(any(test, feature = "ml-kem", feature = "ml-dsa", feature = "slh-dsa", feature = "ed25519"))]
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{Ordering, compiler_fence};

/// Portable zeroization contract for secret material.
pub trait Zeroize {
    /// Overwrites all secret bytes through an optimizer barrier.
    fn zeroize(&mut self);
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        wipe_bytes(self);
    }
}

/// Overwrites a byte buffer with zero through an optimizer barrier.
pub fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    let _ = black_box(&*buf);
    compiler_fence(Ordering::SeqCst);
}

/// Fixed-size buffer that is overwritten with zero on drop.
#[cfg(any(test, feature = "ml-kem", feature = "ml-dsa", feature = "slh-dsa", feature = "ed25519"))]
pub(crate) struct Zeroing<T: Wipe>(pub T);

/// Internal contract for the arrays the guard can wipe.
#[cfg(any(test, feature = "ml-kem", feature = "ml-dsa", feature = "slh-dsa", feature = "ed25519"))]
pub(crate) trait Wipe {
    /// Overwrites the whole buffer with zero through an optimizer barrier.
    fn wipe(&mut self);
}

#[cfg(any(test, feature = "ml-kem", feature = "ml-dsa", feature = "slh-dsa", feature = "ed25519"))]
impl<const N: usize> Wipe for [u8; N] {
    fn wipe(&mut self) {
        self.fill(0);
        let _ = black_box(&*self);
        compiler_fence(Ordering::SeqCst);
    }
}

#[cfg(any(test, feature = "ml-kem", feature = "ml-dsa", feature = "slh-dsa", feature = "ed25519"))]
impl<const N: usize> Wipe for [i32; N] {
    fn wipe(&mut self) {
        self.fill(0);
        let _ = black_box(&*self);
        compiler_fence(Ordering::SeqCst);
    }
}

#[cfg(feature = "ed25519")]
impl<const N: usize> Wipe for [u64; N] {
    fn wipe(&mut self) {
        self.fill(0);
        let _ = black_box(&*self);
        compiler_fence(Ordering::SeqCst);
    }
}

#[cfg(feature = "ml-dsa")]
impl Wipe for crate::dsa_poly::DsaPoly {
    fn wipe(&mut self) {
        *self = crate::dsa_poly::DsaPoly::zero();
        let _ = black_box(&*self);
        compiler_fence(Ordering::SeqCst);
    }
}

#[cfg(feature = "ml-dsa")]
impl Wipe for crate::dsa_poly::NttDsaPoly {
    fn wipe(&mut self) {
        *self = crate::dsa_poly::NttDsaPoly::zero();
        let _ = black_box(&*self);
        compiler_fence(Ordering::SeqCst);
    }
}

#[cfg(any(test, feature = "ml-kem", feature = "ml-dsa", feature = "slh-dsa", feature = "ed25519"))]
impl<T: Wipe, const N: usize> Wipe for [T; N] {
    fn wipe(&mut self) {
        for slot in self.iter_mut() {
            slot.wipe();
        }
    }
}

#[cfg(any(test, feature = "ml-kem", feature = "ml-dsa", feature = "slh-dsa", feature = "ed25519"))]
impl<T: Wipe> Drop for Zeroing<T> {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

#[cfg(any(test, feature = "ml-kem", feature = "ml-dsa", feature = "slh-dsa", feature = "ed25519"))]
impl<T: Wipe> Deref for Zeroing<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(any(test, feature = "ml-kem", feature = "ml-dsa", feature = "slh-dsa", feature = "ed25519"))]
impl<T: Wipe> DerefMut for Zeroing<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[cfg(test)]
mod tests {
    use super::Wipe;
    use super::Zeroing;

    #[test]
    fn wipe_clears_the_whole_buffer() {
        let mut guarded = Zeroing([0xa5_u8; 64]);
        guarded.wipe();
        assert!(guarded.iter().all(|byte| *byte == 0), "all bytes cleared");
    }
}
