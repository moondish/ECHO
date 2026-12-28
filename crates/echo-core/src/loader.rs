//! Anti-hijacking dynamic library integrity verifier & lifecycle manager (`DynamicLibLoader`).
//!
//! Enforces `PLAN_v2.1.md` §6.1 & §6.3:
//! - Only loads dynamic libraries from a canonicalized application directory (anti-DLL-hijacking).
//! - Verifies exact `BLAKE3` digest against the build manifest before marking a library ready.
//! - Loads ONLY the 3 startup-required libraries (`Crypto`, `Storage`, `Net`) at boot;
//!   `Av` (`libecho_av`) and `WasmRuntime` (`libecho_wasm_runtime`) remain unloaded until
//!   explicitly requested on first call / mod enable.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use echo_ffi_abi::{EchoLibInfo, EchoStatus, ECHO_ABI_VERSION};
use libloading::Library;
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::DynamicLibKind;

type AbiVersionFn = unsafe extern "C" fn(*mut EchoLibInfo) -> EchoStatus;

/// Build-time manifest entry binding a dynamic library to its expected `BLAKE3` hex digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibManifestEntry {
    /// Expected filename (e.g. `libecho_crypto.so` or `echo_crypto.dll`).
    pub filename: String,
    /// Expected 64-char hex BLAKE3 digest of the library binary.
    pub blake3_hex: String,
}

/// Verified dynamic library loader tracking startup vs. lazy-loaded library states.
pub struct DynamicLibLoader {
    app_lib_dir: PathBuf,
    manifest: HashMap<DynamicLibKind, LibManifestEntry>,
    loaded: HashSet<DynamicLibKind>,
    loaded_handles: HashMap<DynamicLibKind, Library>,
}

impl std::fmt::Debug for DynamicLibLoader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicLibLoader")
            .field("app_lib_dir", &self.app_lib_dir)
            .field("loaded", &self.loaded)
            .field("dlopen_handles", &self.loaded_handles.len())
            .finish()
    }
}

impl DynamicLibLoader {
    /// Creates a new loader anchored strictly to `app_lib_dir` (must exist and be canonicalizable).
    pub fn new(
        app_lib_dir: impl AsRef<Path>,
        manifest: HashMap<DynamicLibKind, LibManifestEntry>,
    ) -> Result<Self, CoreError> {
        let canonical = fs::canonicalize(app_lib_dir.as_ref())?;
        Ok(Self {
            app_lib_dir: canonical,
            manifest,
            loaded: HashSet::new(),
            loaded_handles: HashMap::new(),
        })
    }

    /// Computes the BLAKE3 hex digest of a file on disk.
    pub fn hash_file_blake3(path: impl AsRef<Path>) -> Result<String, CoreError> {
        let bytes = fs::read(path.as_ref())?;
        Ok(blake3::hash(&bytes).to_hex().to_string())
    }

    /// Verifies and loads ONLY the 3 startup-required libraries (`Crypto`, `Storage`, `Net`).
    /// Lazy libraries (`Av`, `WasmRuntime`) are intentionally NOT loaded here.
    pub fn load_startup_libs(&mut self) -> Result<(), CoreError> {
        for kind in [
            DynamicLibKind::Crypto,
            DynamicLibKind::Storage,
            DynamicLibKind::Net,
        ] {
            self.verify_and_load(kind)?;
        }
        Ok(())
    }

    /// Verifies integrity (canonical path inside `app_lib_dir` + exact BLAKE3 manifest digest)
    /// and marks `kind` ready.
    pub fn verify_and_load(&mut self, kind: DynamicLibKind) -> Result<PathBuf, CoreError> {
        let canonical = self.verify_path_and_digest(kind)?;
        self.loaded.insert(kind);
        Ok(canonical)
    }

    /// Verifies path canonicalization + BLAKE3 digest, performs a real OS `dlopen` /
    /// `LoadLibrary` via `libloading`, and checks the library's `echo_<module>_abi_version`
    /// symbol equals [`ECHO_ABI_VERSION`] before caching the handle (`WP-13D`).
    #[allow(unsafe_code)]
    pub fn verify_and_dlopen(&mut self, kind: DynamicLibKind) -> Result<&Library, CoreError> {
        if !self.loaded_handles.contains_key(&kind) {
            let canonical = self.verify_path_and_digest(kind)?;
            let abi_sym = abi_version_symbol_name(kind);
            // SAFETY: `canonical` is strictly inside `app_lib_dir` and matched the manifest's
            // exact BLAKE3 digest immediately prior to loading.
            let lib = unsafe { Library::new(&canonical) }.map_err(|e| {
                CoreError::IntegrityFailed(format!("dlopen {} failed: {e}", canonical.display()))
            })?;
            let mut info = EchoLibInfo {
                abi_version: 0,
                capabilities: 0,
            };
            // SAFETY: Every ECHO cdylib exports `echo_<module>_abi_version(*mut EchoLibInfo) -> EchoStatus`.
            let status = unsafe {
                let sym = lib.get::<AbiVersionFn>(abi_sym).map_err(|e| {
                    CoreError::IntegrityFailed(format!(
                        "missing ABI symbol in {}: {e}",
                        canonical.display()
                    ))
                })?;
                sym(&mut info)
            };
            if status != EchoStatus::Ok || info.abi_version != ECHO_ABI_VERSION {
                return Err(CoreError::IntegrityFailed(format!(
                    "ABI mismatch in {}: status={status:?}, version={} (expected {ECHO_ABI_VERSION})",
                    canonical.display(),
                    info.abi_version
                )));
            }
            self.loaded.insert(kind);
            self.loaded_handles.insert(kind, lib);
        }
        self.loaded_handles
            .get(&kind)
            .ok_or_else(|| CoreError::NotFound(format!("library handle missing for {kind:?}")))
    }

    fn verify_path_and_digest(&self, kind: DynamicLibKind) -> Result<PathBuf, CoreError> {
        let entry = self
            .manifest
            .get(&kind)
            .ok_or_else(|| CoreError::NotFound(format!("manifest missing entry for {kind:?}")))?;

        // Anti-hijacking: reject any path separators or parent directory components.
        if entry.filename.contains('/')
            || entry.filename.contains('\\')
            || entry.filename.contains("..")
        {
            return Err(CoreError::IntegrityFailed(format!(
                "unsafe library filename rejected: {}",
                entry.filename
            )));
        }

        let candidate = self.app_lib_dir.join(&entry.filename);
        let canonical = fs::canonicalize(&candidate).map_err(|_| {
            CoreError::NotFound(format!("dynamic library not found: {}", candidate.display()))
        })?;
        if !canonical.starts_with(&self.app_lib_dir) {
            return Err(CoreError::IntegrityFailed(
                "symlink escape outside application library directory rejected".into(),
            ));
        }

        let actual_hex = Self::hash_file_blake3(&canonical)?;
        if actual_hex != entry.blake3_hex {
            return Err(CoreError::IntegrityFailed(format!(
                "BLAKE3 mismatch for {}: expected {}, got {}",
                entry.filename, entry.blake3_hex, actual_hex
            )));
        }
        Ok(canonical)
    }

    /// Returns `true` if `kind` has been verified and loaded.
    #[inline]
    pub fn is_loaded(&self, kind: DynamicLibKind) -> bool {
        self.loaded.contains(&kind)
    }

    /// Returns `true` if `kind` currently holds a live `dlopen` handle in memory.
    #[inline]
    pub fn is_dlopened(&self, kind: DynamicLibKind) -> bool {
        self.loaded_handles.contains_key(&kind)
    }
}

const fn abi_version_symbol_name(kind: DynamicLibKind) -> &'static [u8] {
    match kind {
        DynamicLibKind::Crypto => b"echo_crypto_abi_version\0",
        DynamicLibKind::Storage => b"echo_storage_abi_version\0",
        DynamicLibKind::Net => b"echo_net_abi_version\0",
        DynamicLibKind::Av => b"echo_av_abi_version\0",
        DynamicLibKind::WasmRuntime => b"echo_wasm_abi_version\0",
    }
}
