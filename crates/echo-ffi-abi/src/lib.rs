//! Zero-dependency C-ABI contract shared across all ECHO v2 dynamic libraries
//! (`libecho_crypto`, `libecho_storage`, `libecho_net`, `libecho_av`, `libecho_wasm_runtime`)
//! and the `echo-core` host loader.
//!
//! # Safety Invariants
//! 1. Never pass Rust standard-library heap types (`String`, `Vec<T>`, `Result`, `Box<dyn Trait>`)
//!    across `extern "C"` boundaries.
//! 2. All heap allocations returned across FFI must use [`EchoOwnedBytes`] and be released via
//!    their embedded `free_fn` (allocator symmetry).
//! 3. Every `extern "C"` entry point must be wrapped in [`echo_ffi_guard!`] so Rust panics never
//!    unwind across FFI.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

use core::ffi::c_void;
use core::fmt;
use core::ptr;
use core::slice;

/// Current C-ABI contract version. Loaders must verify exact major compatibility
/// before invoking any symbol on a dynamically loaded library.
pub const ECHO_ABI_VERSION: u32 = 2;

/// Standardized C-ABI status codes returned by all ECHO dynamic library entry points.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EchoStatus {
    /// Operation succeeded.
    Ok = 0,
    /// One or more arguments were null, out of range, or malformed.
    ErrInvalidArg = -1,
    /// Provided [`EchoHandle`] is invalid, expired, or has a mismatched generation.
    ErrInvalidHandle = -2,
    /// Library ABI version does not match host expectation.
    ErrAbiMismatch = -3,
    /// Feature or algorithm is not supported in this build.
    ErrUnsupported = -4,
    /// Output buffer or resource quota exceeded.
    ErrQuotaExceeded = -5,
    /// Cryptographic verification (signature, AEAD tag, MAC, or KEM combiner) failed.
    ErrCryptoVerifyFailed = -10,
    /// Replayed or already-consumed message/ratchet key detected.
    ErrReplayDetected = -11,
    /// Policy downgrade rejected by anti-downgrade guard.
    ErrPolicyDowngrade = -12,
    /// Storage I/O or SQLCipher vault error.
    ErrStorageIo = -20,
    /// Requested storage record or chunk was not found.
    ErrNotFound = -21,
    /// Network transport unreachable or timed out.
    ErrNetworkUnreachable = -30,
    /// Overlay routing layer could not find any reachable path (v2.1).
    ErrNoRoute = -31,
    /// Multi-hop packet exceeded its `hop_limit` (v2.1).
    ErrHopLimitExceeded = -32,
    /// Operation denied by capability sandbox or permission policy.
    ErrPermissionDenied = -40,
    /// An internal Rust panic was caught at the FFI boundary.
    ErrInternalPanic = -99,
}

impl EchoStatus {
    /// Returns `true` if the status represents success (`EchoStatus::Ok`).
    #[inline]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }

    /// Converts a raw `i32` status code into [`EchoStatus`], returning `None` if unknown.
    #[inline]
    pub const fn from_i32(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::Ok),
            -1 => Some(Self::ErrInvalidArg),
            -2 => Some(Self::ErrInvalidHandle),
            -3 => Some(Self::ErrAbiMismatch),
            -4 => Some(Self::ErrUnsupported),
            -5 => Some(Self::ErrQuotaExceeded),
            -10 => Some(Self::ErrCryptoVerifyFailed),
            -11 => Some(Self::ErrReplayDetected),
            -12 => Some(Self::ErrPolicyDowngrade),
            -20 => Some(Self::ErrStorageIo),
            -21 => Some(Self::ErrNotFound),
            -30 => Some(Self::ErrNetworkUnreachable),
            -31 => Some(Self::ErrNoRoute),
            -32 => Some(Self::ErrHopLimitExceeded),
            -40 => Some(Self::ErrPermissionDenied),
            -99 => Some(Self::ErrInternalPanic),
            _ => None,
        }
    }
}

/// Generational opaque handle preventing ABA and Use-After-Free across dynamic libraries.
///
/// Bit layout:
/// - Upper 32 bits: monotonic `generation` (non-zero for live handles)
/// - Lower 32 bits: `slot` index inside the owning dynamic library's enclave table
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct EchoHandle(pub u64);

impl EchoHandle {
    /// Sentinel invalid handle (`0`).
    pub const INVALID: Self = Self(0);

    /// Constructs a generational handle from a `generation` and `slot` index.
    #[inline]
    pub const fn new(generation: u32, slot: u32) -> Self {
        Self(((generation as u64) << 32) | (slot as u64))
    }

    /// Returns `true` if this handle is invalid (zero sentinel or zero generation).
    #[inline]
    pub const fn is_invalid(self) -> bool {
        self.0 == 0 || self.generation() == 0
    }

    /// Extracts the upper 32-bit generation counter.
    #[inline]
    pub const fn generation(self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// Extracts the lower 32-bit slot index.
    #[inline]
    pub const fn slot(self) -> u32 {
        self.0 as u32
    }
}

/// Borrowed read-only byte slice passed into an FFI function or callback.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EchoByteView {
    /// Pointer to the first byte (may be null only when `len == 0`).
    pub ptr: *const u8,
    /// Length in bytes.
    pub len: usize,
}

impl fmt::Debug for EchoByteView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EchoByteView")
            .field("len", &self.len)
            .finish()
    }
}

impl EchoByteView {
    /// Empty byte view.
    pub const EMPTY: Self = Self {
        ptr: ptr::null(),
        len: 0,
    };

    /// Creates a borrowed view from a Rust byte slice.
    #[inline]
    pub const fn from_slice(bytes: &[u8]) -> Self {
        Self {
            ptr: bytes.as_ptr(),
            len: bytes.len(),
        }
    }

    /// Converts this view back into a Rust slice.
    ///
    /// # Safety
    /// - `self.ptr` must be valid for reads of `self.len` bytes for the returned lifetime `'a`
    ///   (or `self.len == 0`).
    /// - The underlying memory must not be mutated for the duration of `'a`.
    #[inline]
    pub unsafe fn as_slice<'a>(self) -> Result<&'a [u8], EchoStatus> {
        if self.len == 0 {
            return Ok(&[]);
        }
        if self.ptr.is_null() || self.len > (isize::MAX as usize) {
            return Err(EchoStatus::ErrInvalidArg);
        }
        // SAFETY: Caller guarantees `self.ptr` is valid for `self.len` immutable bytes for `'a`.
        Ok(unsafe { slice::from_raw_parts(self.ptr, self.len) })
    }
}

/// Deallocator function pointer provided by the dynamic library that allocated an [`EchoOwnedBytes`].
pub type EchoFreeFn = unsafe extern "C" fn(ptr: *mut u8, len: usize, cap: usize);

/// Self-describing heap-allocated buffer transferred across dynamic library boundaries.
///
/// The allocating library fills `free_fn` so the receiver always returns memory to the
/// originating allocator (preventing cross-CRT heap corruption on Windows).
#[repr(C)]
pub struct EchoOwnedBytes {
    /// Pointer to heap-allocated buffer, or null if empty.
    pub ptr: *mut u8,
    /// Valid byte length.
    pub len: usize,
    /// Allocated capacity in bytes.
    pub cap: usize,
    /// Deallocator exported by the allocating dynamic library.
    pub free_fn: Option<EchoFreeFn>,
}

impl fmt::Debug for EchoOwnedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EchoOwnedBytes")
            .field("len", &self.len)
            .field("cap", &self.cap)
            .field("has_free_fn", &self.free_fn.is_some())
            .finish()
    }
}

impl EchoOwnedBytes {
    /// Empty owned buffer requiring no deallocation.
    pub const EMPTY: Self = Self {
        ptr: ptr::null_mut(),
        len: 0,
        cap: 0,
        free_fn: None,
    };

    /// Wraps a `Vec<u8>` allocated by the current dynamic library along with its matching
    /// `free_fn` deallocator.
    #[inline]
    pub fn from_vec(mut buf: Vec<u8>, free_fn: EchoFreeFn) -> Self {
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        let cap = buf.capacity();
        core::mem::forget(buf);
        Self {
            ptr,
            len,
            cap,
            free_fn: Some(free_fn),
        }
    }

    /// Borrows the valid bytes in this buffer.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        if self.len == 0 || self.ptr.is_null() {
            return &[];
        }
        // SAFETY: `EchoOwnedBytes` owns `(ptr, len, cap)` until dropped.
        unsafe { slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for EchoOwnedBytes {
    fn drop(&mut self) {
        if let Some(free) = self.free_fn.take() {
            if !self.ptr.is_null() && self.cap > 0 {
                // SAFETY: `free` was supplied by the allocator that created `(ptr, len, cap)`.
                unsafe { free(self.ptr, self.len, self.cap) };
            }
        }
        self.ptr = ptr::null_mut();
        self.len = 0;
        self.cap = 0;
    }
}

/// Standard deallocator helper that dynamic libraries can re-export as their `free_fn`.
///
/// # Safety
/// `(ptr, len, cap)` must have originated from `Vec<u8>` in the same allocator instance
/// and must not be freed more than once.
pub unsafe extern "C" fn echo_default_vec_free(ptr: *mut u8, len: usize, cap: usize) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !ptr.is_null() && cap > 0 && len <= cap {
            // Wipe the entire allocated capacity (including spare bytes) before deallocating.
            for i in 0..cap {
                // SAFETY: `ptr` owns `cap` writable bytes from the originating `Vec<u8>`.
                unsafe { ptr::write_volatile(ptr.add(i), 0) };
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            // SAFETY: Caller guarantees `(ptr, len, cap)` came from `Vec<u8>` in this allocator.
            let vec = unsafe { Vec::from_raw_parts(ptr, len, cap) };
            drop(vec);
        }
    }));
}

/// Releases an [`EchoOwnedBytes`] buffer across C-ABI for non-Rust consumers (Dart/C/Swift).
///
/// # Safety
/// `owned` must be null or a valid writable pointer to an [`EchoOwnedBytes`] struct.
#[no_mangle]
pub unsafe extern "C" fn echo_owned_bytes_free(owned: *mut EchoOwnedBytes) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !owned.is_null() {
            // SAFETY: Caller guarantees `owned` points to a valid `EchoOwnedBytes`; taking and
            // replacing with `EMPTY` makes repeated calls idempotent and invokes `Drop`.
            let taken = unsafe { ptr::replace(owned, EchoOwnedBytes::EMPTY) };
            drop(taken);
        }
    }));
}

/// Lock-free asynchronous event callback registered by `echo-core` with dynamic libraries.
///
/// Implementations MUST NOT hold internal mutexes while invoking this callback.
pub type EchoEventCallback =
    unsafe extern "C" fn(user_ctx: *mut c_void, event_type: u32, payload: EchoByteView);

/// Metadata header exported by every ECHO dynamic library via `echo_<module>_abi_version`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EchoLibInfo {
    /// Must equal [`ECHO_ABI_VERSION`].
    pub abi_version: u32,
    /// Capability bitmask specific to the library.
    pub capabilities: u64,
}

/// Wraps an `extern "C"` FFI body with `std::panic::catch_unwind`, converting any panic into
/// [`EchoStatus::ErrInternalPanic`] so stack unwinding never crosses the C-ABI boundary.
#[macro_export]
macro_rules! echo_ffi_guard {
    ($body:block) => {
        match ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(move || $body)) {
            Ok(status) => status,
            Err(_) => $crate::EchoStatus::ErrInternalPanic,
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_generation_and_slot_roundtrip() {
        let h = EchoHandle::new(42, 7);
        assert!(!h.is_invalid());
        assert_eq!(h.generation(), 42);
        assert_eq!(h.slot(), 7);
        assert!(EchoHandle::INVALID.is_invalid());
    }

    #[test]
    fn owned_bytes_roundtrip_and_drop() {
        let data = b"echo-v2-ffi".to_vec();
        let owned = EchoOwnedBytes::from_vec(data, echo_default_vec_free);
        assert_eq!(owned.as_slice(), b"echo-v2-ffi");
        drop(owned);
    }

    #[test]
    #[allow(clippy::panic)]
    fn ffi_guard_catches_panic() {
        let status = echo_ffi_guard!({
            let _x: i32 = 1;
            if _x == 1 {
                // Simulate unexpected internal panic
                std::panic::panic_any("simulated panic");
            }
            EchoStatus::Ok
        });
        assert_eq!(status, EchoStatus::ErrInternalPanic);
    }

    #[test]
    fn byte_view_rejects_null_with_nonzero_len() {
        let bad = EchoByteView {
            ptr: ptr::null(),
            len: 16,
        };
        // SAFETY: Testing null pointer rejection before dereference.
        let res = unsafe { bad.as_slice() };
        assert_eq!(res, Err(EchoStatus::ErrInvalidArg));
    }
}
