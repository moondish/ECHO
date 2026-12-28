//! C-ABI entry points exported by `libecho_bridge` for direct `dart:ffi` & FRB v2 invocation.
//!
//! Enforces all 5 ECHO FFI iron laws:
//! - Pure C-ABI types (`c_char`, raw pointers, `EchoStatus`).
//! - Allocator symmetry with volatile memory zeroization on free (`echo_bridge_free_string` /
//!   `echo_bridge_free_bytes`).
//! - Zero panics across `extern "C"` via [`echo_ffi_guard!`].
//! - Zero private-key or vault-key bytes ever cross this boundary.

use core::ffi::{c_char, CStr};
use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};
use std::ffi::CString;
use std::sync::{Mutex, OnceLock};

use echo_ffi_abi::{echo_ffi_guard, EchoLibInfo, EchoStatus, ECHO_ABI_VERSION};
use zeroize::Zeroizing;

use crate::api::BridgeError;
use crate::production::ProductionEngine;

/// Maximum FFI input buffer allocation size (`128 MiB`) to prevent OOM abort across `extern "C"`.
const MAX_FFI_ALLOC_BYTES: usize = 128 * 1024 * 1024;

/// Capability bitmask exported by `libecho_bridge`:
/// - bit 0: Native `dart:ffi` / FRB v2 multi-account & SQLCipher production runtime
/// - bit 1: v2.1 four-dimensional multi-select crypto policy & cost meter
/// - bit 2: v2.1 adaptive overlay routing state & topology controls
/// - bit 3: `127.0.0.1` 256-bit single-use-token HTTP Range media loopback server
/// - bit 4: Rust-side `.echotheme.json` & WASM card whitelist validator
pub const BRIDGE_CAPABILITIES: u64 = 0b1_1111;

static ENGINE: OnceLock<Mutex<ProductionEngine>> = OnceLock::new();

/// Returns ABI metadata for `libecho_bridge`.
///
/// # Safety
/// `out_info` must be a valid, aligned, writable pointer to [`EchoLibInfo`].
#[no_mangle]
pub unsafe extern "C" fn echo_bridge_abi_version(out_info: *mut EchoLibInfo) -> EchoStatus {
    echo_ffi_guard!({
        if out_info.is_null() {
            return EchoStatus::ErrInvalidArg;
        }
        // SAFETY: Caller guarantees `out_info` is valid for writes of `EchoLibInfo`.
        unsafe {
            out_info.write(EchoLibInfo {
                abi_version: ECHO_ABI_VERSION,
                capabilities: BRIDGE_CAPABILITIES,
            });
        }
        EchoStatus::Ok
    })
}

/// Initializes the production bridge engine with persistent encrypted storage under `data_root_utf8`.
/// Safe to call multiple times (subsequent calls return `EchoStatus::Ok`).
///
/// # Safety
/// `data_root_utf8` must be a valid NUL-terminated UTF-8 C string pointer.
#[no_mangle]
pub unsafe extern "C" fn echo_bridge_init(data_root_utf8: *const c_char) -> EchoStatus {
    echo_ffi_guard!({
        if data_root_utf8.is_null() {
            return EchoStatus::ErrInvalidArg;
        }
        // SAFETY: Caller guarantees `data_root_utf8` is a valid NUL-terminated C string.
        let Ok(root_str) = (unsafe { CStr::from_ptr(data_root_utf8) }).to_str() else {
            return EchoStatus::ErrInvalidArg;
        };
        if ENGINE.get().is_some() {
            return EchoStatus::Ok;
        }
        match ProductionEngine::open(root_str) {
            Ok(engine) => {
                let _ = ENGINE.set(Mutex::new(engine));
                EchoStatus::Ok
            }
            Err(_) => EchoStatus::ErrStorageIo,
        }
    })
}

#[derive(serde::Deserialize)]
struct WaitSyncProbe {
    op: String,
    #[serde(default)]
    account_id: String,
    #[serde(default)]
    timeout_ms: u64,
}

fn invoke_engine_json(
    engine_lock: &Mutex<ProductionEngine>,
    req_str: &str,
) -> Result<String, BridgeError> {
    // Fast-path: execute `wait_sync_messages` network long-poll WITHOUT holding `engine_lock`
    // so interactive UI requests (`send_text`, `list_messages`, `read_chunk`) never stall (`WP-13A`).
    if req_str.contains("wait_sync_messages") {
        if let Ok(probe) = serde_json::from_str::<WaitSyncProbe>(req_str) {
            if probe.op == "wait_sync_messages" && !probe.account_id.is_empty() {
                let ticket = {
                    let mut engine = engine_lock
                        .lock()
                        .map_err(|_| BridgeError::Internal("engine lock poisoned".into()))?;
                    engine.prepare_wait_sync(&probe.account_id, probe.timeout_ms)?
                };
                let rpc_resp = ProductionEngine::execute_wait_sync_rpc(&ticket);
                let new_messages = {
                    let mut engine = engine_lock
                        .lock()
                        .map_err(|_| BridgeError::Internal("engine lock poisoned".into()))?;
                    engine.complete_wait_sync(ticket, rpc_resp)?
                };
                return Ok(serde_json::json!({ "new_messages": new_messages }).to_string());
            }
        }
    }

    let mut engine = engine_lock
        .lock()
        .map_err(|_| BridgeError::Internal("engine lock poisoned".into()))?;
    engine.handle_json(req_str)
}

/// Dispatches a JSON-encoded [`crate::production::BridgeRequest`] and writes a NUL-terminated
/// JSON envelope `{"ok": true, "data": ...}` or `{"ok": false, "error": "..."}` into
/// `*out_resp_json`. Caller MUST release `*out_resp_json` via [`echo_bridge_free_string`].
///
/// # Safety
/// - `req_json_utf8` must be a valid NUL-terminated UTF-8 C string.
/// - `out_resp_json` must be a valid writable pointer to `*mut c_char`.
#[no_mangle]
pub unsafe extern "C" fn echo_bridge_invoke(
    req_json_utf8: *const c_char,
    out_resp_json: *mut *mut c_char,
) -> EchoStatus {
    echo_ffi_guard!({
        if req_json_utf8.is_null() || out_resp_json.is_null() {
            return EchoStatus::ErrInvalidArg;
        }
        // SAFETY: Caller guarantees valid pointer.
        unsafe { out_resp_json.write(ptr::null_mut()) };

        let Some(engine_lock) = ENGINE.get() else {
            write_json_out(
                out_resp_json,
                r#"{"ok":false,"error":"bridge engine not initialized"}"#,
            );
            return EchoStatus::ErrInvalidHandle;
        };
        // SAFETY: Caller guarantees valid NUL-terminated C string.
        let Ok(req_str) = (unsafe { CStr::from_ptr(req_json_utf8) }).to_str() else {
            write_json_out(out_resp_json, r#"{"ok":false,"error":"invalid UTF-8 request"}"#);
            return EchoStatus::ErrInvalidArg;
        };

        match invoke_engine_json(engine_lock, req_str) {
            Ok(data_json) => {
                let data_z = Zeroizing::new(data_json);
                let wrapped = Zeroizing::new(format!(r#"{{"ok":true,"data":{}}}"#, *data_z));
                write_json_out(out_resp_json, &wrapped);
                EchoStatus::Ok
            }
            Err(e) => {
                let status = map_bridge_error_status(&e);
                let err_val = serde_json::json!({ "ok": false, "error": e.to_string() });
                let err_str = err_val.to_string();
                write_json_out(out_resp_json, &err_str);
                status
            }
        }
    })
}

/// Reads raw decrypted bytes of a local media chunk (zero Base64) for `EchoChunkImageProvider`.
/// Caller MUST free `*out_ptr` with [`echo_bridge_free_bytes`].
///
/// # Safety
/// All pointers must be valid and non-null.
#[no_mangle]
pub unsafe extern "C" fn echo_bridge_read_chunk(
    account_id_utf8: *const c_char,
    chunk_ref_utf8: *const c_char,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> EchoStatus {
    echo_ffi_guard!({
        if account_id_utf8.is_null()
            || chunk_ref_utf8.is_null()
            || out_ptr.is_null()
            || out_len.is_null()
        {
            return EchoStatus::ErrInvalidArg;
        }
        // SAFETY: Caller guarantees writable output pointers.
        unsafe {
            out_ptr.write(ptr::null_mut());
            out_len.write(0);
        }
        let Some(engine_lock) = ENGINE.get() else {
            return EchoStatus::ErrInvalidHandle;
        };
        // SAFETY: Caller guarantees valid C strings.
        let (Ok(acc_id), Ok(chunk_ref)) = (
            unsafe { CStr::from_ptr(account_id_utf8) }.to_str(),
            unsafe { CStr::from_ptr(chunk_ref_utf8) }.to_str(),
        ) else {
            return EchoStatus::ErrInvalidArg;
        };
        let Ok(engine) = engine_lock.lock() else {
            return EchoStatus::ErrInternalPanic;
        };
        match engine.read_decrypted_chunk(acc_id, chunk_ref) {
            Ok(bytes) => {
                let mut boxed = bytes.into_boxed_slice();
                let len = boxed.len();
                let raw = boxed.as_mut_ptr();
                core::mem::forget(boxed);
                // SAFETY: Caller guarantees valid output pointers.
                unsafe {
                    out_ptr.write(raw);
                    out_len.write(len);
                }
                EchoStatus::Ok
            }
            Err(_) => EchoStatus::ErrNotFound,
        }
    })
}

/// Releases and volatile-zeroes a C string allocated by [`echo_bridge_invoke`].
///
/// # Safety
/// `ptr` must be null or previously returned by [`echo_bridge_invoke`] and freed at most once.
#[no_mangle]
pub unsafe extern "C" fn echo_bridge_free_string(ptr: *mut c_char) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !ptr.is_null() {
            // SAFETY: `ptr` originated from `CString::into_raw` in this dynamic library.
            let cstr = unsafe { CString::from_raw(ptr) };
            let mut bytes = cstr.into_bytes_with_nul();
            for b in &mut bytes {
                // SAFETY: Volatile write prevents dead-store elimination.
                unsafe { ptr::write_volatile(b, 0) };
            }
            compiler_fence(Ordering::SeqCst);
            drop(bytes);
        }
    }));
}

/// Releases and volatile-zeroes a byte buffer allocated by [`echo_bridge_read_chunk`] or
/// [`echo_bridge_alloc`].
///
/// # Safety
/// `(ptr, len)` must originate from this library and be freed at most once.
#[no_mangle]
pub unsafe extern "C" fn echo_bridge_free_bytes(ptr: *mut u8, len: usize) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !ptr.is_null() && len > 0 {
            // SAFETY: Reconstructs the boxed slice allocated by this dynamic library.
            let mut boxed =
                unsafe { Box::from_raw(core::ptr::slice_from_raw_parts_mut(ptr, len)) };
            for b in boxed.iter_mut() {
                // SAFETY: Volatile write prevents dead-store elimination.
                unsafe { ptr::write_volatile(b, 0) };
            }
            compiler_fence(Ordering::SeqCst);
            drop(boxed);
        }
    }));
}

/// Allocates a zeroed `len`-byte buffer owned by `libecho_bridge` for zero-dependency `dart:ffi`
/// input marshaling. Caller MUST release via [`echo_bridge_free_bytes`].
#[no_mangle]
pub extern "C" fn echo_bridge_alloc(len: usize) -> *mut u8 {
    std::panic::catch_unwind(|| {
        if len == 0 || len > MAX_FFI_ALLOC_BYTES {
            return ptr::null_mut();
        }
        let mut boxed = vec![0u8; len].into_boxed_slice();
        let raw = boxed.as_mut_ptr();
        core::mem::forget(boxed);
        raw
    })
    .unwrap_or(ptr::null_mut())
}

/// Initializes the production bridge engine from a UTF-8 byte slice `(path_ptr, path_len)`.
///
/// # Safety
/// `path_ptr` must be valid for reads of `path_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn echo_bridge_init_bytes(path_ptr: *const u8, path_len: usize) -> EchoStatus {
    echo_ffi_guard!({
        if path_ptr.is_null() || path_len == 0 {
            return EchoStatus::ErrInvalidArg;
        }
        // SAFETY: Caller guarantees valid byte slice.
        let slice = unsafe { core::slice::from_raw_parts(path_ptr, path_len) };
        let Ok(root_str) = core::str::from_utf8(slice) else {
            return EchoStatus::ErrInvalidArg;
        };
        if ENGINE.get().is_some() {
            return EchoStatus::Ok;
        }
        match ProductionEngine::open(root_str) {
            Ok(engine) => {
                let _ = ENGINE.set(Mutex::new(engine));
                EchoStatus::Ok
            }
            Err(_) => EchoStatus::ErrStorageIo,
        }
    })
}

/// Dispatches a JSON request byte slice and returns a length-prefixed (`4-byte LE u32 + utf8`)
/// Rust-allocated response buffer. Caller MUST free with `echo_bridge_free_bytes(ptr, 4 + len)`.
///
/// # Safety
/// `req_ptr` must be valid for reads of `req_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn echo_bridge_invoke_bytes(req_ptr: *const u8, req_len: usize) -> *mut u8 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if req_ptr.is_null() || req_len == 0 {
            return Zeroizing::new(r#"{"ok":false,"error":"empty request"}"#.to_owned());
        }
        let Some(engine_lock) = ENGINE.get() else {
            return Zeroizing::new(
                r#"{"ok":false,"error":"bridge engine not initialized"}"#.to_owned(),
            );
        };
        // SAFETY: Caller guarantees valid readable slice.
        let slice = unsafe { core::slice::from_raw_parts(req_ptr, req_len) };
        let Ok(req_str) = core::str::from_utf8(slice) else {
            return Zeroizing::new(r#"{"ok":false,"error":"invalid UTF-8 request"}"#.to_owned());
        };
        match invoke_engine_json(engine_lock, req_str) {
            Ok(data_json) => {
                let data_z = Zeroizing::new(data_json);
                Zeroizing::new(format!(r#"{{"ok":true,"data":{}}}"#, *data_z))
            }
            Err(e) => Zeroizing::new(
                serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            ),
        }
    }));

    let resp_str = result.unwrap_or_else(|_| {
        Zeroizing::new(
            r#"{"ok":false,"error":"internal bridge panic caught at FFI boundary"}"#.to_owned(),
        )
    });
    alloc_len_prefixed_bytes(resp_str.as_bytes())
}

/// Reads raw decrypted chunk bytes and returns a length-prefixed (`4-byte LE u32 + bytes`) buffer,
/// or null if unavailable. Caller MUST free with `echo_bridge_free_bytes(ptr, 4 + len)`.
///
/// # Safety
/// Both input slices must be valid for their declared lengths.
#[no_mangle]
pub unsafe extern "C" fn echo_bridge_read_chunk_bytes(
    acc_ptr: *const u8,
    acc_len: usize,
    chunk_ptr: *const u8,
    chunk_len: usize,
) -> *mut u8 {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if acc_ptr.is_null() || acc_len == 0 || chunk_ptr.is_null() || chunk_len == 0 {
            return None;
        }
        let engine_lock = ENGINE.get()?;
        // SAFETY: Caller guarantees valid readable slices.
        let acc = core::str::from_utf8(unsafe { core::slice::from_raw_parts(acc_ptr, acc_len) }).ok()?;
        // SAFETY: Caller guarantees valid readable slices.
        let chunk = core::str::from_utf8(unsafe { core::slice::from_raw_parts(chunk_ptr, chunk_len) }).ok()?;
        let engine = engine_lock.lock().ok()?;
        engine.read_decrypted_chunk(acc, chunk).ok().map(Zeroizing::new)
    }));
    match res {
        Ok(Some(bytes)) => alloc_len_prefixed_bytes(&bytes),
        _ => ptr::null_mut(),
    }
}

fn alloc_len_prefixed_bytes(payload: &[u8]) -> *mut u8 {
    let Ok(len_u32) = u32::try_from(payload.len()) else {
        return ptr::null_mut();
    };
    let Some(total_cap) = payload.len().checked_add(4) else {
        return ptr::null_mut();
    };
    let mut buf = Vec::with_capacity(total_cap);
    buf.extend_from_slice(&len_u32.to_le_bytes());
    buf.extend_from_slice(payload);
    let mut boxed = buf.into_boxed_slice();
    let raw = boxed.as_mut_ptr();
    core::mem::forget(boxed);
    raw
}

fn map_bridge_error_status(err: &BridgeError) -> EchoStatus {
    match err {
        BridgeError::InvalidArg(_) | BridgeError::Core(_) => EchoStatus::ErrInvalidArg,
        BridgeError::Crypto(echo_crypto::CryptoError::PolicyDowngrade(_)) => {
            EchoStatus::ErrPolicyDowngrade
        }
        BridgeError::Crypto(_) => EchoStatus::ErrCryptoVerifyFailed,
        BridgeError::Io(_) => EchoStatus::ErrStorageIo,
        BridgeError::Internal(_) => EchoStatus::ErrInternalPanic,
    }
}

fn write_json_out(out_ptr: *mut *mut c_char, json: &str) {
    if let Ok(cstr) = CString::new(json) {
        // SAFETY: Caller validated `out_ptr` is non-null and writable.
        unsafe { out_ptr.write(cstr.into_raw()) };
    }
}
