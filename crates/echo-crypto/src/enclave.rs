//! Isolated private key memory enclave:
//! - Disables core dumps via `prctl(PR_SET_DUMPABLE, 0)` on Linux/Android.
//! - Locks sensitive key material pages with `mlock` (best-effort under rlimit) and zeroes on drop.
//! - Issues generational [`EchoHandle`]s so raw key bytes never leave `libecho_crypto`.

use std::fmt;
use std::sync::Mutex;

use echo_ffi_abi::EchoHandle;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;

/// Fills `dest` with cryptographically secure random bytes from the OS CSPRNG.
pub fn csprng_fill(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(dest).map_err(|e| CryptoError::RngFailed(e.to_string()))
}

/// Returns a fresh 32-byte secret key from the OS CSPRNG.
pub fn csprng_bytes_32() -> Result<SecretBytes32, CryptoError> {
    let mut raw = [0u8; 32];
    csprng_fill(&mut raw)?;
    Ok(SecretBytes32(raw))
}

/// 32-byte secret key wrapper that zeroes on drop and redacts all `Debug` output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes32(pub [u8; 32]);

impl fmt::Debug for SecretBytes32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED-32B]")
    }
}

impl SecretBytes32 {
    /// Borrows the underlying 32 bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Variable-length secret buffer that allocates page-aligned anonymous memory locked with
/// `mlock` + `MADV_DONTDUMP` on Unix (preventing shared-page `munlock` leaks and swap exposure),
/// volatile-zeroes on drop before `munlock`/`munmap`, and redacts `Debug`.
pub struct LockedSecretBuf {
    #[cfg(unix)]
    ptr: *mut u8,
    #[cfg(unix)]
    len: usize,
    #[cfg(unix)]
    mapped_len: usize,
    #[cfg(unix)]
    locked: bool,
    #[cfg(not(unix))]
    data: Vec<u8>,
}

// SAFETY: `LockedSecretBuf` exclusively owns its anonymous mapping and never aliases it across
// threads without standard Rust borrowing rules (`&self` / `&mut self`).
#[cfg(unix)]
unsafe impl Send for LockedSecretBuf {}
// SAFETY: Shared references only allow read-only slice access (`as_slice`), with no interior mutability.
#[cfg(unix)]
unsafe impl Sync for LockedSecretBuf {}

impl fmt::Debug for LockedSecretBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED-{}B]", self.as_slice().len())
    }
}

impl LockedSecretBuf {
    /// Creates a new locked secret buffer from `bytes`, zeroizing the caller's temporary `Vec`.
    pub fn new(mut bytes: Vec<u8>) -> Self {
        #[cfg(unix)]
        {
            let len = bytes.len();
            if len == 0 {
                return Self {
                    ptr: std::ptr::NonNull::dangling().as_ptr(),
                    len: 0,
                    mapped_len: 0,
                    locked: false,
                };
            }

            // SAFETY: `sysconf(_SC_PAGESIZE)` is a read-only POSIX query.
            let raw_page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            let page_size = if raw_page > 0 { raw_page as usize } else { 4096 };
            let mapped_len = len
                .checked_add(page_size.saturating_sub(1))
                .map(|n| (n / page_size) * page_size)
                .unwrap_or(len);

            // SAFETY: Anonymous private read/write mapping with no fd; checked against `MAP_FAILED`.
            let mapped = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    mapped_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };

            if mapped == libc::MAP_FAILED || mapped.is_null() {
                // Fallback: allocate an isolated Vec on rare mmap failure (never panic).
                let boxed = bytes.into_boxed_slice();
                let raw_ptr = Box::into_raw(boxed) as *mut u8;
                return Self {
                    ptr: raw_ptr,
                    len,
                    mapped_len: 0, // 0 signals boxed-slice fallback rather than mmap
                    locked: false,
                };
            }

            let dst = mapped.cast::<u8>();
            // SAFETY: `dst` is valid for `mapped_len >= len` bytes and does not overlap `bytes`.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, len);
            }
            bytes.zeroize();

            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                // SAFETY: `mapped` is page-aligned for `mapped_len` bytes; best-effort core-dump exclusion.
                unsafe {
                    let _ = libc::madvise(mapped, mapped_len, libc::MADV_DONTDUMP);
                }
            }

            // SAFETY: `mapped` is an exclusive page-aligned region of `mapped_len` bytes; best-effort mlock.
            let locked = unsafe { libc::mlock(mapped, mapped_len) == 0 };

            Self {
                ptr: dst,
                len,
                mapped_len,
                locked,
            }
        }

        #[cfg(not(unix))]
        {
            Self { data: bytes }
        }
    }

    /// Borrows the secret bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        #[cfg(unix)]
        {
            if self.len == 0 {
                return &[];
            }
            // SAFETY: `self.ptr` is valid for `self.len` initialized bytes for the lifetime of `self`.
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }

        #[cfg(not(unix))]
        {
            &self.data
        }
    }
}

impl Drop for LockedSecretBuf {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if self.len == 0 {
                return;
            }
            // Capture exact pointer & lengths BEFORE wiping so `munlock`/`munmap` always run!
            let ptr = self.ptr;
            let len = self.len;
            let mapped_len = self.mapped_len;
            let locked = self.locked;

            // SAFETY: `ptr` is valid for `len` writable bytes. Volatile wipe prevents dead-store elimination.
            unsafe {
                for i in 0..len {
                    std::ptr::write_volatile(ptr.add(i), 0);
                }
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);

            if mapped_len > 0 {
                if locked {
                    // SAFETY: Matches the exact page-aligned `mlock(mapped, mapped_len)` in `new`.
                    unsafe {
                        let _ = libc::munlock(ptr.cast(), mapped_len);
                    }
                }
                // SAFETY: Matches the exact `mmap(..., mapped_len, ...)` in `new`.
                unsafe {
                    let _ = libc::munmap(ptr.cast(), mapped_len);
                }
            } else {
                // Fallback path allocated via `Box::into_raw(Box<[u8]>)`.
                // SAFETY: Reconstructs the exact boxed slice created in the fallback branch of `new`.
                unsafe {
                    let slice_ptr = std::ptr::slice_from_raw_parts_mut(ptr, len);
                    let _ = Box::from_raw(slice_ptr);
                }
            }
            self.len = 0;
            self.mapped_len = 0;
            self.locked = false;
        }

        #[cfg(not(unix))]
        {
            self.data.zeroize();
        }
    }
}

/// Hardens process memory against core dumps on Linux/Android (`PR_SET_DUMPABLE = 0`).
pub fn harden_process_memory() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` is a safe process-level security hardening syscall.
        unsafe {
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
    }
}

struct Slot<T> {
    generation: u32,
    value: Option<T>,
}

/// Thread-safe generational handle table preventing ABA and Use-After-Free across C-ABI.
pub struct EnclaveTable<T> {
    slots: Mutex<Vec<Slot<T>>>,
}

impl<T> fmt::Debug for EnclaveTable<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnclaveTable([REDACTED])")
    }
}

impl<T> Default for EnclaveTable<T> {
    fn default() -> Self {
        Self {
            slots: Mutex::new(Vec::new()),
        }
    }
}

impl<T> EnclaveTable<T> {
    /// Inserts `value` and returns a unique generational [`EchoHandle`].
    pub fn insert(&self, value: T) -> Result<EchoHandle, CryptoError> {
        let mut guard = self
            .slots
            .lock()
            .map_err(|_| CryptoError::InvalidHandle)?;

        for (idx, slot) in guard.iter_mut().enumerate() {
            if slot.value.is_none() {
                slot.generation = slot.generation.wrapping_add(1).max(1);
                slot.value = Some(value);
                return Ok(EchoHandle::new(slot.generation, idx as u32));
            }
        }

        let idx = guard.len() as u32;
        guard.push(Slot {
            generation: 1,
            value: Some(value),
        });
        Ok(EchoHandle::new(1, idx))
    }

    /// Executes `f` with a shared reference to the item at `handle`.
    pub fn with_ref<R>(&self, handle: EchoHandle, f: impl FnOnce(&T) -> Result<R, CryptoError>) -> Result<R, CryptoError> {
        if handle.is_invalid() {
            return Err(CryptoError::InvalidHandle);
        }
        let guard = self
            .slots
            .lock()
            .map_err(|_| CryptoError::InvalidHandle)?;
        let slot = guard
            .get(handle.slot() as usize)
            .ok_or(CryptoError::InvalidHandle)?;
        if slot.generation != handle.generation() {
            return Err(CryptoError::InvalidHandle);
        }
        let val = slot.value.as_ref().ok_or(CryptoError::InvalidHandle)?;
        f(val)
    }

    /// Executes `f` with a mutable reference to the item at `handle`.
    pub fn with_mut<R>(
        &self,
        handle: EchoHandle,
        f: impl FnOnce(&mut T) -> Result<R, CryptoError>,
    ) -> Result<R, CryptoError> {
        if handle.is_invalid() {
            return Err(CryptoError::InvalidHandle);
        }
        let mut guard = self
            .slots
            .lock()
            .map_err(|_| CryptoError::InvalidHandle)?;
        let slot = guard
            .get_mut(handle.slot() as usize)
            .ok_or(CryptoError::InvalidHandle)?;
        if slot.generation != handle.generation() {
            return Err(CryptoError::InvalidHandle);
        }
        let val = slot.value.as_mut().ok_or(CryptoError::InvalidHandle)?;
        f(val)
    }

    /// Removes and drops (zeroizing) the item at `handle`, bumping its generation.
    pub fn remove(&self, handle: EchoHandle) -> Result<(), CryptoError> {
        if handle.is_invalid() {
            return Err(CryptoError::InvalidHandle);
        }
        let mut guard = self
            .slots
            .lock()
            .map_err(|_| CryptoError::InvalidHandle)?;
        let slot = guard
            .get_mut(handle.slot() as usize)
            .ok_or(CryptoError::InvalidHandle)?;
        if slot.generation != handle.generation() || slot.value.is_none() {
            return Err(CryptoError::InvalidHandle);
        }
        slot.value = None;
        slot.generation = slot.generation.wrapping_add(1).max(1);
        Ok(())
    }

    /// Wipes all items in the enclave (used on logout or remote device revocation).
    pub fn clear_all(&self) {
        if let Ok(mut guard) = self.slots.lock() {
            for slot in guard.iter_mut() {
                slot.value = None;
                slot.generation = slot.generation.wrapping_add(1).max(1);
            }
        }
    }
}
