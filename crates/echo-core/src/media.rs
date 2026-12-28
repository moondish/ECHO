//! `echo-media://chunk/<id>` streaming Range protocol backed by [`EncryptedChunkStore`]
//! (eliminates Base64 JSON IPC overhead for images, audio, and video).

use echo_storage::EncryptedChunkStore;

use crate::error::CoreError;

/// Decoded `echo-media://` Range response ready for Tauri custom protocol responder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRangeResponse {
    /// HTTP status code (`200` for full chunk, `206` for partial range).
    pub status_code: u16,
    /// Decrypted byte payload for the requested range.
    pub body: Vec<u8>,
    /// Inclusive start byte offset.
    pub start: usize,
    /// Exclusive end byte offset.
    pub end: usize,
    /// Total plaintext byte length of the chunk.
    pub total_len: usize,
}

/// Parses an `echo-media://chunk/<blake3_hex>` URI and serves either the full decrypted chunk
/// or an HTTP `Range: bytes=<start>-<end>` slice.
pub fn serve_media_uri(
    store: &EncryptedChunkStore,
    uri: &str,
    range_header: Option<&str>,
) -> Result<MediaRangeResponse, CoreError> {
    let chunk_id = uri
        .strip_prefix("echo-media://chunk/")
        .ok_or_else(|| CoreError::InvalidArg(format!("invalid echo-media URI: {uri}")))?;

    let full = store.get_chunk(chunk_id)?;
    let total_len = full.len();

    let Some(range_str) = range_header else {
        return Ok(MediaRangeResponse {
            status_code: 200,
            body: full,
            start: 0,
            end: total_len,
            total_len,
        });
    };

    let spec = range_str
        .trim()
        .strip_prefix("bytes=")
        .ok_or_else(|| CoreError::InvalidArg(format!("invalid Range header: {range_str}")))?;
    let (start_s, end_s) = spec
        .split_once('-')
        .ok_or_else(|| CoreError::InvalidArg(format!("malformed Range spec: {spec}")))?;

    let start: usize = start_s
        .parse()
        .map_err(|_| CoreError::InvalidArg(format!("invalid range start: {start_s}")))?;
    if total_len == 0 {
        return Err(CoreError::InvalidArg("cannot serve byte range on empty chunk".into()));
    }
    let end_inclusive: usize = if end_s.is_empty() {
        total_len.saturating_sub(1)
    } else {
        end_s
            .parse::<usize>()
            .map_err(|_| CoreError::InvalidArg(format!("invalid range end: {end_s}")))?
            .min(total_len.saturating_sub(1))
    };

    if start > end_inclusive || start >= total_len {
        return Err(CoreError::InvalidArg(format!(
            "range {start}..={end_inclusive} out of bounds for len {total_len}"
        )));
    }

    let end_exclusive = end_inclusive + 1;
    // Slice the already-decrypted chunk directly (eliminates double decryption per Range request).
    let slice = full[start..end_exclusive].to_vec();
    Ok(MediaRangeResponse {
        status_code: 206,
        body: slice,
        start,
        end: end_exclusive,
        total_len,
    })
}
