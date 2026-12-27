//! C-ABI exports for `libecho_storage` (guarded by [`echo_ffi_guard!`], generational handles).

use std::sync::{Arc, Mutex, OnceLock};

use echo_ffi_abi::{
    echo_default_vec_free, echo_ffi_guard, EchoByteView, EchoHandle, EchoLibInfo, EchoOwnedBytes,
    EchoStatus, ECHO_ABI_VERSION,
};
use zeroize::Zeroize;

use crate::vault::{SqlCipherVault, StoredMessage};

/// Capability bitmask exported by `libecho_storage`:
/// - bit 0: Hidden-symbol SQLCipher 1W+NR WAL pool
/// - bit 1: Group commit batch writer + cross-path dedup
/// - bit 2: `seen_msg_tombstones` anti-resurrection
/// - bit 3: FTS5 local encrypted full-text search
/// - bit 4: `EncryptedChunkStore`
pub const STORAGE_CAPABILITIES: u64 = 0b1_1111;

struct VaultSlot {
    generation: u32,
    vault: Option<Arc<SqlCipherVault>>,
}

static VAULTS: OnceLock<Mutex<Vec<VaultSlot>>> = OnceLock::new();

fn vaults() -> &'static Mutex<Vec<VaultSlot>> {
    VAULTS.get_or_init(|| Mutex::new(Vec::new()))
}

fn clone_vault_handle(handle: EchoHandle) -> Result<Arc<SqlCipherVault>, EchoStatus> {
    if handle.is_invalid() {
        return Err(EchoStatus::ErrInvalidHandle);
    }
    let Ok(guard) = vaults().lock() else {
        return Err(EchoStatus::ErrInternalPanic);
    };
    let Some(slot) = guard.get(handle.slot() as usize) else {
        return Err(EchoStatus::ErrInvalidHandle);
    };
    if slot.generation != handle.generation() {
        return Err(EchoStatus::ErrInvalidHandle);
    }
    slot.vault.as_ref().cloned().ok_or(EchoStatus::ErrInvalidHandle)
}

/// Returns ABI metadata for `libecho_storage`.
///
/// # Safety
/// `out_info` must be a valid, aligned, writable pointer to [`EchoLibInfo`].
#[no_mangle]
pub unsafe extern "C" fn echo_storage_abi_version(out_info: *mut EchoLibInfo) -> EchoStatus {
    echo_ffi_guard!({
        if out_info.is_null() {
            return EchoStatus::ErrInvalidArg;
        }
        // SAFETY: Caller guarantees `out_info` is valid for writes of `EchoLibInfo`.
        unsafe {
            out_info.write(EchoLibInfo {
                abi_version: ECHO_ABI_VERSION,
                capabilities: STORAGE_CAPABILITIES,
            });
        }
        EchoStatus::Ok
    })
}

/// Opens a SQLCipher vault at `db_path_utf8` with a 32-byte key and `reader_count` WAL readers.
///
/// # Safety
/// `db_path_utf8` and `key_32` must be valid readable views; `out_handle` must be writable.
#[no_mangle]
pub unsafe extern "C" fn echo_storage_open_vault(
    db_path_utf8: EchoByteView,
    key_32: EchoByteView,
    reader_count: u32,
    out_handle: *mut EchoHandle,
) -> EchoStatus {
    echo_ffi_guard!({
        if out_handle.is_null() {
            return EchoStatus::ErrInvalidArg;
        }
        // SAFETY: Caller guarantees valid views.
        let (Ok(path_b), Ok(key_b)) = (unsafe { db_path_utf8.as_slice() }, unsafe { key_32.as_slice() }) else {
            return EchoStatus::ErrInvalidArg;
        };
        let Ok(path_str) = core::str::from_utf8(path_b) else {
            return EchoStatus::ErrInvalidArg;
        };
        let Ok(mut key_arr): Result<[u8; 32], _> = key_b.try_into() else {
            return EchoStatus::ErrInvalidArg;
        };

        let open_res = SqlCipherVault::open(path_str, &key_arr, reader_count as usize);
        key_arr.zeroize();
        let vault = match open_res {
            Ok(v) => Arc::new(v),
            Err(e) => return EchoStatus::from(&e),
        };

        let Ok(mut guard) = vaults().lock() else {
            return EchoStatus::ErrInternalPanic;
        };
        for (idx, slot) in guard.iter_mut().enumerate() {
            if slot.vault.is_none() {
                slot.generation = slot.generation.wrapping_add(1).max(1);
                slot.vault = Some(vault);
                let h = EchoHandle::new(slot.generation, idx as u32);
                // SAFETY: Caller guarantees `out_handle` is valid and writable.
                unsafe { out_handle.write(h) };
                return EchoStatus::Ok;
            }
        }
        let idx = guard.len() as u32;
        guard.push(VaultSlot {
            generation: 1,
            vault: Some(vault),
        });
        // SAFETY: Caller guarantees `out_handle` is valid and writable.
        unsafe { out_handle.write(EchoHandle::new(1, idx)) };
        EchoStatus::Ok
    })
}

/// Inserts a JSON-encoded [`StoredMessage`] into the vault at `handle` without holding the global
/// handle-table lock across SQLite I/O.
///
/// # Safety
/// `msg_json` must be a valid readable view.
#[no_mangle]
pub unsafe extern "C" fn echo_storage_insert_message(
    handle: EchoHandle,
    msg_json: EchoByteView,
) -> EchoStatus {
    echo_ffi_guard!({
        // SAFETY: Caller guarantees valid view.
        let Ok(raw) = (unsafe { msg_json.as_slice() }) else {
            return EchoStatus::ErrInvalidArg;
        };
        let Ok(msg) = serde_json::from_slice::<StoredMessage>(raw) else {
            return EchoStatus::ErrInvalidArg;
        };
        let vault = match clone_vault_handle(handle) {
            Ok(v) => v,
            Err(st) => return st,
        };
        match vault.insert_message(msg) {
            Ok(_) => EchoStatus::Ok,
            Err(e) => EchoStatus::from(&e),
        }
    })
}

/// Runs FTS5 full-text search on `handle` using the WAL reader pool concurrently and returns JSON `Vec<SearchHit>`.
///
/// # Safety
/// `query_utf8` must be readable; `out_hits_json` must be writable.
#[no_mangle]
pub unsafe extern "C" fn echo_storage_search_fts(
    handle: EchoHandle,
    query_utf8: EchoByteView,
    limit: u32,
    out_hits_json: *mut EchoOwnedBytes,
) -> EchoStatus {
    echo_ffi_guard!({
        if out_hits_json.is_null() {
            return EchoStatus::ErrInvalidArg;
        }
        // SAFETY: Caller guarantees valid view.
        let Ok(q_bytes) = (unsafe { query_utf8.as_slice() }) else {
            return EchoStatus::ErrInvalidArg;
        };
        let Ok(q_str) = core::str::from_utf8(q_bytes) else {
            return EchoStatus::ErrInvalidArg;
        };
        let vault = match clone_vault_handle(handle) {
            Ok(v) => v,
            Err(st) => return st,
        };
        let hits = match vault.search_fts(q_str, limit as usize) {
            Ok(h) => h,
            Err(e) => return EchoStatus::from(&e),
        };
        let Ok(json) = serde_json::to_vec(&hits) else {
            return EchoStatus::ErrInternalPanic;
        };
        // SAFETY: Caller guarantees `out_hits_json` is writable.
        unsafe {
            out_hits_json.write(EchoOwnedBytes::from_vec(json, echo_default_vec_free));
        }
        EchoStatus::Ok
    })
}

/// Closes and drops the SQLCipher vault at `handle`.
#[no_mangle]
pub extern "C" fn echo_storage_close_vault(handle: EchoHandle) -> EchoStatus {
    echo_ffi_guard!({
        if handle.is_invalid() {
            return EchoStatus::ErrInvalidHandle;
        }
        let dropped = {
            let Ok(mut guard) = vaults().lock() else {
                return EchoStatus::ErrInternalPanic;
            };
            let Some(slot) = guard.get_mut(handle.slot() as usize) else {
                return EchoStatus::ErrInvalidHandle;
            };
            if slot.generation != handle.generation() || slot.vault.is_none() {
                return EchoStatus::ErrInvalidHandle;
            }
            slot.generation = slot.generation.wrapping_add(1).max(1);
            slot.vault.take()
        };
        drop(dropped);
        EchoStatus::Ok
    })
}
