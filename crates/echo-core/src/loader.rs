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

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::DynamicLibKind;

/// Build-time manifest entry binding a dynamic library to its expected `BLAKE3` hex digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibManifestEntry {
    /// Expected filename (e.g. `libecho_crypto.so` or `echo_crypto.dll`).
    pub filename: String,
    /// Expected 64-char hex BLAKE3 digest of the library binary.
    pub blake3_hex: String,
}

/// Verified dynamic library loader tracking startup vs. lazy-loaded library states.
#[derive(Debug)]
pub struct DynamicLibLoader {
    app_lib_dir: PathBuf,
    manifest: HashMap<DynamicLibKind, LibManifestEntry>,
    loaded: HashSet<DynamicLibKind>,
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

    /// Lazily verifies and loads a dynamic library on demand (e.g. `Av` on first call).
    pub fn verify_and_load(&mut self, kind: DynamicLibKind) -> Result<PathBuf, CoreError> {
        let entry = self
            .manifest
            .get(&kind)
            .ok_or_else(|| CoreError::NotFound(format!("manifest missing entry for {kind:?}")))?;

        // Anti-hijacking: reject any path separators or parent directory components.
        if entry.filename.contains('/') || entry.filename.contains('\\') || entry.filename.contains("..") {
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

        self.loaded.insert(kind);
        Ok(canonical)
    }

    /// Returns `true` if `kind` has been verified and loaded.
    #[inline]
    pub fn is_loaded(&self, kind: DynamicLibKind) -> bool {
        self.loaded.contains(&kind)
    }
}
