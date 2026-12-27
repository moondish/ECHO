//! `EncryptedChunkStore` — On-disk AEAD-encrypted (`XChaCha20-Poly1305`) media/file chunk store
//! outside SQLite BLOBs, keyed by keyed-BLAKE3 chunk ID with 2-char directory sharding, atomic
//! temp-file + `fsync` + `rename` durability, Range-slice support for `echo-media://`, and strict
//! filename sanitization against path traversal, Windows reserved names, NTFS ADS, and Unicode RLO.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use chacha20poly1305::{aead::Aead, aead::Payload, KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::StorageError;

/// Standard chunk size cap (1 MiB per `PLAN_v2.1.md` §4.6).
pub const MAX_CHUNK_PLAIN_BYTES: usize = 1024 * 1024;

/// Encrypted on-disk media chunk store.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EncryptedChunkStore {
    #[zeroize(skip)]
    root_dir: PathBuf,
    master_key: [u8; 32],
}

impl std::fmt::Debug for EncryptedChunkStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedChunkStore")
            .field("root_dir", &self.root_dir)
            .field("master_key", &"[REDACTED]")
            .finish()
    }
}

impl EncryptedChunkStore {
    /// Opens or creates an encrypted chunk directory.
    pub fn open(root_dir: impl AsRef<Path>, master_key: [u8; 32]) -> Result<Self, StorageError> {
        let dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            root_dir: dir,
            master_key,
        })
    }

    fn compute_keyed_chunk_id(&self, plain_chunk: &[u8]) -> String {
        let mut h = blake3::Hasher::new_keyed(&self.master_key);
        h.update(b"ECHO-v2.2-CHUNK-ID|");
        h.update(plain_chunk);
        h.finalize().to_hex().to_string()
    }

    /// Encrypts `plain_chunk` (`<= 1 MiB`) and atomically writes it to disk under a keyed-BLAKE3
    /// hex chunk ID (preventing local known-file confirmation attacks and partial-write corruption).
    pub fn put_chunk(&self, plain_chunk: &[u8]) -> Result<String, StorageError> {
        if plain_chunk.len() > MAX_CHUNK_PLAIN_BYTES {
            return Err(StorageError::InvalidArg(format!(
                "chunk size {} exceeds 1 MiB limit",
                plain_chunk.len()
            )));
        }

        let chunk_id = self.compute_keyed_chunk_id(plain_chunk);
        let path = self.sharded_chunk_path(&chunk_id)?;
        if path.exists() {
            // Keyed content-addressed deduplication within this vault.
            return Ok(chunk_id);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut nonce_bytes = [0u8; 24];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|e| StorageError::InvalidArg(format!("csprng failed: {e}")))?;

        let cipher = XChaCha20Poly1305::new_from_slice(&self.master_key)
            .map_err(|_| StorageError::InvalidArg("invalid chunk master key".into()))?;
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plain_chunk,
                    aad: chunk_id.as_bytes(),
                },
            )
            .map_err(|_| StorageError::IntegrityFailed("chunk seal failed".into()))?;

        let mut blob = Vec::with_capacity(24 + ct.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ct);

        // Atomic write: temp file with unique nonce suffix -> fsync -> atomic rename.
        let mut tmp_tag = [0u8; 8];
        getrandom::getrandom(&mut tmp_tag)
            .map_err(|e| StorageError::InvalidArg(format!("csprng failed: {e}")))?;
        let tmp_hex: String = tmp_tag.iter().map(|b| format!("{b:02x}")).collect();
        let tmp_path = path.with_extension(format!("echk.{tmp_hex}.tmp"));
        {
            let mut f = File::create(&tmp_path)?;
            if let Err(e) = f.write_all(&blob).and_then(|()| f.sync_all()) {
                let _ = fs::remove_file(&tmp_path);
                return Err(StorageError::Io(e));
            }
        }
        if let Err(e) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(StorageError::Io(e));
        }
        Ok(chunk_id)
    }

    /// Reads, decrypts, and verifies a stored chunk by its hex `chunk_id` (supports both v2.2
    /// sharded keyed-BLAKE3 chunks and legacy v2.1 unsharded unkeyed-BLAKE3 chunks).
    pub fn get_chunk(&self, chunk_id: &str) -> Result<Vec<u8>, StorageError> {
        let path = self.resolve_existing_chunk_path(chunk_id)?;
        let blob = fs::read(&path)?;
        if blob.len() < 24 + 16 {
            return Err(StorageError::IntegrityFailed("truncated chunk file".into()));
        }
        let nonce = XNonce::from_slice(&blob[..24]);
        let ct = &blob[24..];

        let cipher = XChaCha20Poly1305::new_from_slice(&self.master_key)
            .map_err(|_| StorageError::InvalidArg("invalid chunk master key".into()))?;
        let pt = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ct,
                    aad: chunk_id.as_bytes(),
                },
            )
            .map_err(|_| StorageError::IntegrityFailed("chunk AEAD tag mismatch".into()))?;

        let keyed_id = self.compute_keyed_chunk_id(&pt);
        if keyed_id != chunk_id {
            let legacy_id = blake3::hash(&pt).to_hex().to_string();
            if legacy_id != chunk_id {
                return Err(StorageError::IntegrityFailed(
                    "chunk BLAKE3 hash mismatch".into(),
                ));
            }
        }
        Ok(pt)
    }

    /// Reads an inclusive-start, exclusive-end byte range from a decrypted chunk, zeroizing the
    /// full decrypted intermediate buffer immediately after slicing.
    pub fn get_chunk_range(
        &self,
        chunk_id: &str,
        start: usize,
        end: usize,
    ) -> Result<Vec<u8>, StorageError> {
        let pt = Zeroizing::new(self.get_chunk(chunk_id)?);
        if start > end || end > pt.len() {
            return Err(StorageError::InvalidArg(format!(
                "invalid byte range {start}..{end} for chunk len {}",
                pt.len()
            )));
        }
        Ok(pt[start..end].to_vec())
    }

    /// Securely wipes and removes an encrypted chunk file from disk (garbage collection).
    pub fn delete_chunk(&self, chunk_id: &str) -> Result<bool, StorageError> {
        let path = match self.resolve_existing_chunk_path(chunk_id) {
            Ok(p) => p,
            Err(StorageError::NotFound(_)) => return Ok(false),
            Err(e) => return Err(e),
        };
        if let Ok(meta) = fs::metadata(&path) {
            let len = usize::try_from(meta.len()).unwrap_or(0).min(MAX_CHUNK_PLAIN_BYTES + 64);
            if len > 0 {
                if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&path) {
                    let zeros = vec![0u8; len];
                    let _ = f.write_all(&zeros).and_then(|()| f.sync_all());
                }
            }
        }
        fs::remove_file(&path)?;
        Ok(true)
    }

    fn validate_chunk_id(chunk_id: &str) -> Result<(), StorageError> {
        if chunk_id.len() != 64 || !chunk_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StorageError::InvalidArg("invalid BLAKE3 hex chunk_id".into()));
        }
        Ok(())
    }

    fn sharded_chunk_path(&self, chunk_id: &str) -> Result<PathBuf, StorageError> {
        Self::validate_chunk_id(chunk_id)?;
        let shard = &chunk_id[..2];
        Ok(self.root_dir.join(shard).join(format!("{chunk_id}.echk")))
    }

    fn resolve_existing_chunk_path(&self, chunk_id: &str) -> Result<PathBuf, StorageError> {
        let sharded = self.sharded_chunk_path(chunk_id)?;
        if sharded.exists() {
            return Ok(sharded);
        }
        let legacy = self.root_dir.join(format!("{chunk_id}.echk"));
        if legacy.exists() {
            return Ok(legacy);
        }
        Err(StorageError::NotFound(chunk_id.to_owned()))
    }
}

/// Sanitizes an untrusted received filename per `PLAN_v2.1.md` §8.1:
/// rejects path traversal (`..`, `.`, `/`, `\`), NTFS ADS/illegal chars (`:*?"<>|`),
/// trailing dots/spaces, control chars, zero-width spoofing chars, Unicode BiDi RLO (`\u{202E}`),
/// and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`).
pub fn sanitize_received_filename(raw: &str) -> Result<String, StorageError> {
    let trimmed = raw.trim().trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed.len() > 255 {
        return Err(StorageError::InvalidArg("empty, dot, or oversized filename".into()));
    }
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains([':', '*', '?', '"', '<', '>', '|'])
    {
        return Err(StorageError::InvalidArg(
            "path traversal or illegal filesystem character rejected".into(),
        ));
    }
    for ch in trimmed.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{200B}'..='\u{200D}'
                    | '\u{FEFF}'
            )
        {
            return Err(StorageError::InvalidArg(
                "control, zero-width, or BiDi override character rejected".into(),
            ));
        }
    }

    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_ascii_uppercase();
    let is_windows_reserved = matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_windows_reserved {
        return Err(StorageError::InvalidArg(
            "Windows reserved device filename rejected".into(),
        ));
    }

    Ok(trimmed.to_owned())
}
