//! Constant-time primitives and portable zeroizing secret containers.

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
use core::fmt;
use core::hint::black_box;
#[cfg(target_has_atomic = "8")]
use core::sync::atomic::{AtomicU8, Ordering, compiler_fence};

use crate::error::CryptoError;

/// Compares two byte slices in constant time with respect to their contents.
///
/// Returns `false` immediately if lengths differ, otherwise XOR-accumulates
/// every byte without early exit.
///
/// # Examples
///
/// ```
/// use orion_crypto::ct_eq;
///
/// assert!(ct_eq(b"secret", b"secret"));
/// assert!(!ct_eq(b"secret", b"secreT"));
/// assert!(!ct_eq(b"secret", b"short"));
/// ```
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

/// Zeroizes a mutable byte slice portably without `unsafe`.
pub(crate) fn zeroize_slice(buf: &mut [u8]) {
    buf.fill(0);
    let _ = black_box(buf);
}

/// Fixed-size secret byte array with redacted `Debug` and zeroizing `Drop`.
///
/// On targets with 8-bit atomics (`#[cfg(target_has_atomic = "8")]`), bytes are
/// stored in `[AtomicU8; N]` and cleared with `Ordering::SeqCst` followed by a
/// `compiler_fence(Ordering::SeqCst)`. On targets without 8-bit atomics (such
/// as `riscv32imc`), bytes are cleared with `fill(0)` + `core::hint::black_box`.
///
/// # Examples
///
/// ```
/// use orion_crypto::SecretBytes;
///
/// let secret = SecretBytes::new([0x42_u8; 32]);
/// assert_eq!(format!("{secret:?}"), "[REDACTED]");
/// secret.with_exposed(|bytes| assert_eq!(bytes[0], 0x42));
/// ```
pub struct SecretBytes<const N: usize> {
    #[cfg(target_has_atomic = "8")]
    inner: [AtomicU8; N],
    #[cfg(not(target_has_atomic = "8"))]
    inner: [u8; N],
}

impl<const N: usize> SecretBytes<N> {
    /// Wraps a fixed-size byte array as a zeroizing secret.
    pub fn new(mut bytes: [u8; N]) -> Self {
        #[cfg(target_has_atomic = "8")]
        let out = {
            let inner = core::array::from_fn(|i| AtomicU8::new(bytes[i]));
            zeroize_slice(&mut bytes);
            Self { inner }
        };
        #[cfg(not(target_has_atomic = "8"))]
        let out = {
            let inner = bytes;
            zeroize_slice(&mut bytes);
            Self { inner }
        };
        out
    }

    /// Creates a `SecretBytes<N>` from a slice of exact length `N`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKeyLength`] if `slice.len() != N`.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; N] = slice.try_into().map_err(|_len_err| CryptoError::InvalidKeyLength)?;
        Ok(Self::new(arr))
    }

    /// Temporarily exposes the secret bytes to a closure, zeroizing any stack copy.
    pub fn with_exposed<R>(&self, f: impl FnOnce(&[u8; N]) -> R) -> R {
        #[cfg(target_has_atomic = "8")]
        {
            let mut copy = core::array::from_fn(|i| self.inner[i].load(Ordering::Relaxed));
            let res = f(&copy);
            zeroize_slice(&mut copy);
            res
        }
        #[cfg(not(target_has_atomic = "8"))]
        {
            f(&self.inner)
        }
    }

    /// Copies the secret bytes into a caller-provided array.
    pub fn copy_into(&self, out: &mut [u8; N]) {
        #[cfg(target_has_atomic = "8")]
        for (dst, src) in out.iter_mut().zip(self.inner.iter()) {
            *dst = src.load(Ordering::Relaxed);
        }
        #[cfg(not(target_has_atomic = "8"))]
        out.copy_from_slice(&self.inner);
    }

    /// Explicitly overwrites all secret bytes with zeros.
    pub fn zeroize(&mut self) {
        #[cfg(target_has_atomic = "8")]
        {
            for byte in &self.inner {
                byte.store(0, Ordering::SeqCst);
            }
            compiler_fence(Ordering::SeqCst);
        }
        #[cfg(not(target_has_atomic = "8"))]
        zeroize_slice(&mut self.inner);
    }
}

impl<const N: usize> Clone for SecretBytes<N> {
    fn clone(&self) -> Self {
        let mut buf = [0_u8; N];
        self.copy_into(&mut buf);
        Self::new(buf)
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Heap-allocated secret byte buffer with redacted `Debug` and zeroizing `Drop`.
///
/// # Examples
///
/// ```
/// use orion_crypto::SecretBox;
///
/// let secret = SecretBox::from_slice(b"top-secret");
/// assert_eq!(format!("{secret:?}"), "[REDACTED]");
/// assert_eq!(secret.len(), 10);
/// ```
#[cfg(feature = "alloc")]
pub struct SecretBox {
    #[cfg(target_has_atomic = "8")]
    inner: Box<[AtomicU8]>,
    #[cfg(not(target_has_atomic = "8"))]
    inner: Box<[u8]>,
}

#[cfg(feature = "alloc")]
impl SecretBox {
    /// Creates a `SecretBox` by copying bytes from `slice`.
    pub fn from_slice(slice: &[u8]) -> Self {
        #[cfg(target_has_atomic = "8")]
        let inner: Box<[AtomicU8]> = slice.iter().map(|&b| AtomicU8::new(b)).collect();
        #[cfg(not(target_has_atomic = "8"))]
        let inner: Box<[u8]> = slice.to_vec().into_boxed_slice();
        Self { inner }
    }

    /// Returns the number of secret bytes stored.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the secret buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Temporarily exposes the secret slice to a closure, zeroizing any copy.
    pub fn with_exposed<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        #[cfg(target_has_atomic = "8")]
        {
            let mut copy: alloc::vec::Vec<u8> =
                self.inner.iter().map(|b| b.load(Ordering::Relaxed)).collect();
            let res = f(&copy);
            zeroize_slice(&mut copy);
            res
        }
        #[cfg(not(target_has_atomic = "8"))]
        {
            f(&self.inner)
        }
    }

    /// Explicitly overwrites all secret bytes with zeros.
    pub fn zeroize(&mut self) {
        #[cfg(target_has_atomic = "8")]
        {
            for byte in &self.inner {
                byte.store(0, Ordering::SeqCst);
            }
            compiler_fence(Ordering::SeqCst);
        }
        #[cfg(not(target_has_atomic = "8"))]
        zeroize_slice(&mut self.inner);
    }
}

#[cfg(feature = "alloc")]
impl fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(feature = "alloc")]
impl Drop for SecretBox {
    fn drop(&mut self) {
        self.zeroize();
    }
}
