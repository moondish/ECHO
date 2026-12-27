//! ISO/IEC 7816-4 256-byte block padding to mitigate message-length traffic analysis.
//!
//! Plaintext payloads are padded to a multiple of [`PADDING_BLOCK_SIZE`] (256 bytes)
//! after optional compression and immediately before AEAD encryption:
//! `plaintext || 0x80 || 0x00 * k` such that `total_len % 256 == 0`.

use crate::error::ProtoError;

/// Standard padding block granularity (256 bytes per `PLAN_v2.1.md` §8.1).
pub const PADDING_BLOCK_SIZE: usize = 256;

/// ISO/IEC 7816-4 padding delimiter marker.
const PAD_MARKER: u8 = 0x80;

/// Pads `input` to a positive multiple of `block_size` using ISO/IEC 7816-4 (`0x80` followed by `0x00`s).
pub fn pad_iso7816_4(input: &[u8], block_size: usize) -> Result<Vec<u8>, ProtoError> {
    if block_size == 0 {
        return Err(ProtoError::InvalidPadding);
    }
    let rem = (input.len() + 1) % block_size;
    let zero_count = if rem == 0 { 0 } else { block_size - rem };
    let total_len = input.len() + 1 + zero_count;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(input);
    out.push(PAD_MARKER);
    out.resize(total_len, 0x00);
    Ok(out)
}

/// Removes ISO/IEC 7816-4 padding, verifying `padded` is non-empty and aligned to `block_size`.
pub fn unpad_iso7816_4(padded: &[u8], block_size: usize) -> Result<&[u8], ProtoError> {
    if block_size == 0 || padded.is_empty() || padded.len() % block_size != 0 {
        return Err(ProtoError::InvalidPadding);
    }

    // Scan backwards past trailing 0x00 bytes; the first non-zero byte MUST be 0x80.
    let mut idx = padded.len();
    while idx > 0 {
        idx -= 1;
        match padded[idx] {
            0x00 => continue,
            PAD_MARKER => return Ok(&padded[..idx]),
            _ => return Err(ProtoError::InvalidPadding),
        }
    }

    Err(ProtoError::InvalidPadding)
}

/// Convenience helper using ECHO v2's default 256-byte block size.
#[inline]
pub fn pad_256(input: &[u8]) -> Result<Vec<u8>, ProtoError> {
    pad_iso7816_4(input, PADDING_BLOCK_SIZE)
}

/// Convenience helper using ECHO v2's default 256-byte block size.
#[inline]
pub fn unpad_256(padded: &[u8]) -> Result<&[u8], ProtoError> {
    unpad_iso7816_4(padded, PADDING_BLOCK_SIZE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_roundtrip_various_lengths() {
        for len in [0usize, 1, 15, 255, 256, 257, 511, 512, 1024] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let padded = pad_256(&data).ok();
            assert!(padded.is_some());
            if let Some(p) = padded {
                assert_eq!(p.len() % PADDING_BLOCK_SIZE, 0);
                assert!(p.len() > data.len());
                let unpadded = unpad_256(&p).ok();
                assert_eq!(unpadded, Some(data.as_slice()));
            }
        }
    }

    #[test]
    fn unpad_rejects_corrupted_padding() {
        let mut buf = vec![0x00; PADDING_BLOCK_SIZE];
        assert!(unpad_256(&buf).is_err());

        buf[PADDING_BLOCK_SIZE - 1] = 0x7F;
        assert!(unpad_256(&buf).is_err());
    }
}
