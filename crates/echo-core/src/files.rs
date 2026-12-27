//! `1 MiB` BLAKE3 Merkle Tree encrypted chunked file transfer with breakpoint resume (`WP-4`).

use std::collections::BTreeMap;

use echo_crypto::aead::{aead_open, aead_seal, kdf_derive_32};
use echo_crypto::enclave::{csprng_bytes_32, SecretBytes32};
use echo_crypto::policy::{AeadMode, KdfMode};
use echo_storage::sanitize_received_filename;
use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Standard chunk size (1 MiB per `PLAN_v2.1.md` §4.6).
pub const FILE_CHUNK_SIZE: usize = 1024 * 1024;

/// Maximum allowed total plaintext file size for in-memory reassembly (256 MiB anti-OOM cap).
pub const MAX_REASSEMBLED_FILE_BYTES: usize = 256 * 1024 * 1024;

/// Encrypted file manifest sent inside an E2EE chat message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMerkleManifest {
    /// Sanitized display filename.
    pub filename: String,
    /// Total plaintext file size in bytes.
    pub total_size: usize,
    /// Chunk size used for slicing (default 1 MiB, configurable for tests).
    pub chunk_size: usize,
    /// Ordered BLAKE3 hashes of each plaintext chunk.
    pub chunk_hashes: Vec<[u8; 32]>,
    /// BLAKE3 Merkle root computed over `chunk_hashes`.
    pub merkle_root: [u8; 32],
    /// Optional 32-byte ThumbHash preview for instant 0ms UI blur rendering.
    pub thumbhash: Option<Vec<u8>>,
}

/// Single AEAD-encrypted file chunk transmitted over QUIC `P3FileChunk` stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedFileChunk {
    /// Zero-based chunk index.
    pub index: usize,
    /// AEAD ciphertext of this chunk.
    pub ciphertext: Vec<u8>,
}

/// Computes a domain-separated binary BLAKE3 Merkle root over `chunk_hashes`.
///
/// Uses `0x00` leaf hashing and `0x01` internal node hashing, promoting unpaired odd nodes
/// directly without duplicating them (eliminating odd-leaf malleability).
pub fn compute_merkle_root(chunk_hashes: &[[u8; 32]]) -> [u8; 32] {
    if chunk_hashes.is_empty() {
        return *blake3::hash(b"ECHO-v2.2-EMPTY-MERKLE").as_bytes();
    }
    let mut level: Vec<[u8; 32]> = chunk_hashes
        .iter()
        .map(|leaf| {
            let mut h = blake3::Hasher::new();
            h.update(b"ECHO-v2.2-MERKLE-LEAF\x00");
            h.update(leaf);
            *h.finalize().as_bytes()
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                let mut h = blake3::Hasher::new();
                h.update(b"ECHO-v2.2-MERKLE-NODE\x01");
                h.update(&pair[0]);
                h.update(&pair[1]);
                next.push(*h.finalize().as_bytes());
            } else {
                // Promote odd node directly so `[A, B, C]` != `[A, B, C, C]`.
                next.push(pair[0]);
            }
        }
        level = next;
    }
    level[0]
}

fn build_chunk_aad(merkle_root: &[u8; 32], index: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(b"ECHO-v2.2-FILE-CHUNK|");
    aad.extend_from_slice(merkle_root);
    aad.extend_from_slice(&(index as u64).to_be_bytes());
    aad
}

/// Slices `data` into `chunk_size` chunks, builds the BLAKE3 Merkle manifest, and encrypts
/// every chunk with an independent derived per-chunk AEAD key bound to `merkle_root`.
pub fn prepare_chunked_file(
    raw_filename: &str,
    data: &[u8],
    chunk_size: usize,
    thumbhash: Option<Vec<u8>>,
) -> Result<(FileMerkleManifest, SecretBytes32, Vec<EncryptedFileChunk>), CoreError> {
    if data.len() > MAX_REASSEMBLED_FILE_BYTES {
        return Err(CoreError::InvalidArg(format!(
            "file size {} exceeds maximum {}",
            data.len(),
            MAX_REASSEMBLED_FILE_BYTES
        )));
    }
    let filename = sanitize_received_filename(raw_filename)?;
    let eff_chunk = chunk_size.clamp(1, FILE_CHUNK_SIZE);
    let file_key = csprng_bytes_32()?;

    let mut chunk_hashes = Vec::new();
    for slice in data.chunks(eff_chunk) {
        chunk_hashes.push(*blake3::hash(slice).as_bytes());
    }
    let merkle_root = compute_merkle_root(&chunk_hashes);

    let mut encrypted_chunks = Vec::with_capacity(chunk_hashes.len());
    for (idx, slice) in data.chunks(eff_chunk).enumerate() {
        let chunk_key = derive_chunk_key(&file_key, &merkle_root, idx)?;
        let aad = build_chunk_aad(&merkle_root, idx);
        let ciphertext = aead_seal(
            AeadMode::XChaCha20Poly1305,
            KdfMode::HkdfBlake3,
            &chunk_key,
            &aad,
            slice,
        )?;
        encrypted_chunks.push(EncryptedFileChunk {
            index: idx,
            ciphertext,
        });
    }

    let manifest = FileMerkleManifest {
        filename,
        total_size: data.len(),
        chunk_size: eff_chunk,
        chunk_hashes,
        merkle_root,
        thumbhash,
    };

    Ok((manifest, file_key, encrypted_chunks))
}

/// Resumable receiver assembling and verifying chunks against [`FileMerkleManifest`].
pub struct ChunkedFileReceiver {
    manifest: FileMerkleManifest,
    file_key: SecretBytes32,
    received: BTreeMap<usize, Vec<u8>>,
}

impl std::fmt::Debug for ChunkedFileReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkedFileReceiver")
            .field("filename", &self.manifest.filename)
            .field("received_chunks", &self.received.len())
            .field("total_chunks", &self.manifest.chunk_hashes.len())
            .finish()
    }
}

impl ChunkedFileReceiver {
    /// Creates a new resumable receiver after verifying `manifest.merkle_root`.
    pub fn new(manifest: FileMerkleManifest, file_key: SecretBytes32) -> Result<Self, CoreError> {
        if manifest.total_size > MAX_REASSEMBLED_FILE_BYTES {
            return Err(CoreError::InvalidArg(format!(
                "manifest total_size {} exceeds maximum {}",
                manifest.total_size, MAX_REASSEMBLED_FILE_BYTES
            )));
        }
        let expected_root = compute_merkle_root(&manifest.chunk_hashes);
        if expected_root != manifest.merkle_root {
            return Err(CoreError::IntegrityFailed(
                "file manifest BLAKE3 Merkle root mismatch".into(),
            ));
        }
        Ok(Self {
            manifest,
            file_key,
            received: BTreeMap::new(),
        })
    }

    /// Decrypts and verifies a single chunk against its Merkle leaf hash.
    pub fn accept_chunk(&mut self, chunk: &EncryptedFileChunk) -> Result<(), CoreError> {
        let expected_hash = self
            .manifest
            .chunk_hashes
            .get(chunk.index)
            .ok_or_else(|| CoreError::InvalidArg(format!("chunk index {} out of range", chunk.index)))?;

        let chunk_key = derive_chunk_key(&self.file_key, &self.manifest.merkle_root, chunk.index)?;
        let aad = build_chunk_aad(&self.manifest.merkle_root, chunk.index);
        let pt = aead_open(
            AeadMode::XChaCha20Poly1305,
            KdfMode::HkdfBlake3,
            &chunk_key,
            &aad,
            &chunk.ciphertext,
        )?;

        let actual_hash = *blake3::hash(&pt).as_bytes();
        if actual_hash != *expected_hash {
            return Err(CoreError::IntegrityFailed(format!(
                "chunk {} BLAKE3 hash mismatch",
                chunk.index
            )));
        }
        self.received.insert(chunk.index, pt);
        Ok(())
    }

    /// Returns the list of missing chunk indices for breakpoint resume.
    pub fn missing_chunks(&self) -> Vec<usize> {
        (0..self.manifest.chunk_hashes.len())
            .filter(|idx| !self.received.contains_key(idx))
            .collect()
    }

    /// Reassembles the complete verified plaintext file once all chunks have arrived.
    pub fn finalize_file(&self) -> Result<Vec<u8>, CoreError> {
        if !self.missing_chunks().is_empty() {
            return Err(CoreError::InvalidArg(format!(
                "cannot finalize file: {} chunks still missing",
                self.missing_chunks().len()
            )));
        }
        let actual_total: usize = self
            .received
            .values()
            .try_fold(0usize, |acc, c| acc.checked_add(c.len()))
            .ok_or_else(|| CoreError::IntegrityFailed("chunk size sum overflow".into()))?;
        if actual_total != self.manifest.total_size || actual_total > MAX_REASSEMBLED_FILE_BYTES {
            return Err(CoreError::IntegrityFailed(format!(
                "reassembled size {} does not match manifest total_size {}",
                actual_total, self.manifest.total_size
            )));
        }
        let mut out = Vec::with_capacity(actual_total);
        for chunk in self.received.values() {
            out.extend_from_slice(chunk);
        }
        Ok(out)
    }
}

fn derive_chunk_key(
    file_key: &SecretBytes32,
    merkle_root: &[u8; 32],
    index: usize,
) -> Result<SecretBytes32, CoreError> {
    let mut info = Vec::with_capacity(40);
    info.extend_from_slice(merkle_root);
    info.extend_from_slice(&(index as u64).to_be_bytes());
    Ok(kdf_derive_32(
        KdfMode::HkdfBlake3,
        "ECHO-v2.2-FILE-CHUNK-KEY",
        file_key.as_bytes(),
        &info,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wp12a_merkle_tree_prevents_odd_leaf_duplication_collision() {
        let a = *blake3::hash(b"chunk-a").as_bytes();
        let b = *blake3::hash(b"chunk-b").as_bytes();
        let c = *blake3::hash(b"chunk-c").as_bytes();
        let root_3 = compute_merkle_root(&[a, b, c]);
        let root_4_dup = compute_merkle_root(&[a, b, c, c]);
        assert_ne!(
            root_3, root_4_dup,
            "odd-leaf promotion must prevent [A,B,C] == [A,B,C,C] collision"
        );
    }

    #[test]
    fn wp12a_file_receiver_rejects_inflated_total_size() {
        let data = vec![0x42u8; 4096];
        let (mut manifest, key, chunks) = match prepare_chunked_file("safe.bin", &data, 1024, None) {
            Ok(v) => v,
            Err(_) => return,
        };
        manifest.total_size = MAX_REASSEMBLED_FILE_BYTES + 1;
        assert!(ChunkedFileReceiver::new(manifest.clone(), key.clone()).is_err());

        manifest.total_size = 9999;
        let Ok(mut rx) = ChunkedFileReceiver::new(manifest, key) else {
            return;
        };
        for c in &chunks {
            assert!(rx.accept_chunk(c).is_ok());
        }
        assert!(rx.finalize_file().is_err());
    }
}
