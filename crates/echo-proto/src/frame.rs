//! `EchoFrameV2` binary wire framing with strict anti-bomb limits and bounded Zstd/LZ4 compression.
//!
//! Wire layout (9-byte fixed header + variable payload):
//! ```text
//! | Magic (2B: 0xEC 0x4F) | Version (1B: 0x02) | Flags (1B) | StreamType (1B) | PayloadLen (4B BE) | Payload |
//! ```

use std::collections::HashMap;
use std::io::Read;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::ProtoError;

/// ECHO v2 wire frame magic bytes (`0xEC 0x4F` = "EC" + "O").
pub const FRAME_MAGIC: [u8; 2] = [0xEC, 0x4F];

/// Protocol version 2.
pub const FRAME_VERSION_V2: u8 = 0x02;

/// Fixed frame header size in bytes.
pub const FRAME_HEADER_LEN: usize = 9;

/// Minimum payload size eligible for automatic compression (shorter payloads skip compression).
pub const COMPRESSION_MIN_BYTES: usize = 192;

/// Hard frame size limit for control, chat, sync, and call signaling streams (64 KiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;

/// Hard frame size limit for 1 MiB encrypted file chunks plus framing overhead (1.1 MiB).
pub const MAX_FILE_CHUNK_FRAME_BYTES: usize = 1_153_434;

/// Hard frame size limit for v2.1 overlay routing control frames (`StreamType::Route`, 16 KiB).
pub const MAX_ROUTE_FRAME_BYTES: usize = 16 * 1024;

/// Hard frame size limit for v2.1 multi-hop onion-wrapped payloads (`StreamType::Routed`, 1.2 MiB).
pub const MAX_ROUTED_FRAME_BYTES: usize = 1_258_291;

/// Bitmask for reserved `Flags` bits `[7:3]` which MUST be zero.
pub const FLAG_RESERVED_MASK: u8 = 0b1111_1000;

/// Compression algorithm encoded in the lower 2 bits of `Flags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CompressionAlgo {
    /// No compression applied.
    None = 0b00,
    /// Zstandard compression.
    Zstd = 0b01,
    /// LZ4 block compression.
    Lz4 = 0b10,
}

impl CompressionAlgo {
    /// Decodes compression bits from the `Flags` byte.
    pub fn from_flags(flags: u8) -> Result<Self, ProtoError> {
        match flags & 0b0000_0011 {
            0b00 => Ok(Self::None),
            0b01 => Ok(Self::Zstd),
            0b10 => Ok(Self::Lz4),
            other => Err(ProtoError::UnknownCompression(other)),
        }
    }
}

/// Bitmask for the fragmentation flag in `Flags`.
pub const FLAG_FRAGMENTED: u8 = 0b0000_0100;

/// Logical stream channel identifier within a multiplexed QUIC or fallback TLS connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamType {
    /// Control plane, NAT hole-punching, heartbeats, and session negotiation.
    Control = 0x01,
    /// End-to-end encrypted 1v1 and group chat envelopes.
    Chat = 0x02,
    /// Multi-device encrypted OpLog sync and Saved Messages.
    Sync = 0x03,
    /// 1 MiB BLAKE3 Merkle-verified encrypted file chunks.
    FileChunk = 0x04,
    /// Real-time audio/video call signaling and SFrame key updates.
    CallSignaling = 0x05,
    /// Adaptive overlay routing control messages (HELLO, RouteUpdate, TreeAdvert, ClusterElect).
    Route = 0x06,
    /// Multi-hop onion-routed payload (`RoutedEnvelope`).
    Routed = 0x07,
}

impl StreamType {
    /// Parses a wire byte into [`StreamType`].
    pub fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            0x01 => Ok(Self::Control),
            0x02 => Ok(Self::Chat),
            0x03 => Ok(Self::Sync),
            0x04 => Ok(Self::FileChunk),
            0x05 => Ok(Self::CallSignaling),
            0x06 => Ok(Self::Route),
            0x07 => Ok(Self::Routed),
            other => Err(ProtoError::UnknownStreamType(other)),
        }
    }

    /// Returns the strict maximum wire/decompressed payload size permitted for this stream type.
    #[inline]
    pub const fn max_payload_bytes(self) -> usize {
        match self {
            Self::FileChunk => MAX_FILE_CHUNK_FRAME_BYTES,
            Self::Route => MAX_ROUTE_FRAME_BYTES,
            Self::Routed => MAX_ROUTED_FRAME_BYTES,
            Self::Control | Self::Chat | Self::Sync | Self::CallSignaling => MAX_CONTROL_FRAME_BYTES,
        }
    }
}

/// Decoded `EchoFrameV2` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchoFrameV2 {
    /// Stream classification.
    pub stream_type: StreamType,
    /// Compression algorithm used on the wire.
    pub compression: CompressionAlgo,
    /// Whether this frame is a fragment of a larger logical message (e.g., McEliece PQ-Ratchet).
    pub fragmented: bool,
    /// Uncompressed payload bytes.
    pub payload: Bytes,
}

impl EchoFrameV2 {
    /// Encodes this frame into wire bytes, enforcing payload size limits and skipping compression
    /// when the payload is shorter than [`COMPRESSION_MIN_BYTES`] or compression does not shrink it.
    pub fn encode(&self) -> Result<Bytes, ProtoError> {
        let limit = self.stream_type.max_payload_bytes();
        if self.payload.len() > limit {
            return Err(ProtoError::FrameTooLarge {
                actual: self.payload.len(),
                limit,
            });
        }

        let (actual_algo, wire_payload): (CompressionAlgo, Bytes) =
            if self.payload.len() < COMPRESSION_MIN_BYTES
                || self.compression == CompressionAlgo::None
            {
                (CompressionAlgo::None, self.payload.clone())
            } else {
                match self.compression {
                    CompressionAlgo::None => (CompressionAlgo::None, self.payload.clone()),
                    CompressionAlgo::Zstd => {
                        let compressed = zstd::bulk::compress(&self.payload, 3)
                            .map_err(|e| ProtoError::Codec(e.to_string()))?;
                        if compressed.len() < self.payload.len() {
                            (CompressionAlgo::Zstd, Bytes::from(compressed))
                        } else {
                            (CompressionAlgo::None, self.payload.clone())
                        }
                    }
                    CompressionAlgo::Lz4 => {
                        let compressed = lz4_flex::compress_prepend_size(&self.payload);
                        if compressed.len() < self.payload.len() {
                            (CompressionAlgo::Lz4, Bytes::from(compressed))
                        } else {
                            (CompressionAlgo::None, self.payload.clone())
                        }
                    }
                }
            };

        if wire_payload.len() > limit {
            return Err(ProtoError::FrameTooLarge {
                actual: wire_payload.len(),
                limit,
            });
        }

        let mut flags = actual_algo as u8;
        if self.fragmented {
            flags |= FLAG_FRAGMENTED;
        }

        let mut out = BytesMut::with_capacity(FRAME_HEADER_LEN + wire_payload.len());
        out.put_slice(&FRAME_MAGIC);
        out.put_u8(FRAME_VERSION_V2);
        out.put_u8(flags);
        out.put_u8(self.stream_type as u8);
        out.put_u32(wire_payload.len() as u32);
        out.put_slice(&wire_payload);

        Ok(out.freeze())
    }

    /// Decodes a single `EchoFrameV2` from `buf`, enforcing frame length bounds BEFORE allocating
    /// decompression buffers (zip-bomb defense).
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), ProtoError> {
        if buf.len() < FRAME_HEADER_LEN {
            return Err(ProtoError::IncompleteHeader {
                expected: FRAME_HEADER_LEN,
                actual: buf.len(),
            });
        }

        if buf[0] != FRAME_MAGIC[0] || buf[1] != FRAME_MAGIC[1] {
            return Err(ProtoError::InvalidMagic(buf[0], buf[1]));
        }

        let version = buf[2];
        if version != FRAME_VERSION_V2 {
            return Err(ProtoError::UnsupportedVersion(version));
        }

        let flags = buf[3];
        if (flags & FLAG_RESERVED_MASK) != 0 {
            return Err(ProtoError::InvalidReservedFlags(flags & FLAG_RESERVED_MASK));
        }
        let compression = CompressionAlgo::from_flags(flags)?;
        let fragmented = (flags & FLAG_FRAGMENTED) != 0;
        let stream_type = StreamType::from_u8(buf[4])?;

        let payload_len = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) as usize;
        let limit = stream_type.max_payload_bytes();
        if payload_len > limit {
            return Err(ProtoError::FrameTooLarge {
                actual: payload_len,
                limit,
            });
        }

        let total_len = FRAME_HEADER_LEN + payload_len;
        if buf.len() < total_len {
            return Err(ProtoError::IncompletePayload {
                expected: payload_len,
                actual: buf.len() - FRAME_HEADER_LEN,
            });
        }

        let wire_slice = &buf[FRAME_HEADER_LEN..total_len];
        let payload = decompress_bounded(wire_slice, compression, limit)?;

        Ok((
            Self {
                stream_type,
                compression,
                fragmented,
                payload,
            },
            total_len,
        ))
    }
}

/// Wire header size inside a fragmented frame payload (`msg_id: 4B || frag_idx: 2B || total_frags: 2B`).
pub const FRAGMENT_SUBHEADER_LEN: usize = 8;

/// Hard maximum fragment count for a single logical fragmented message.
pub const MAX_FRAGMENTS_PER_MESSAGE: usize = 256;

/// Splits a logical payload into `EchoFrameV2` fragments with `FLAG_FRAGMENTED` set (`WP-14`).
///
/// Each fragment's payload carries an 8-byte header:
/// `msg_id (4B BE) || frag_idx (2B BE) || total_frags (2B BE) || chunk_bytes`.
pub fn fragment_payload(
    stream_type: StreamType,
    compression: CompressionAlgo,
    msg_id: u32,
    payload: &[u8],
    max_fragment_payload: usize,
) -> Result<Vec<EchoFrameV2>, ProtoError> {
    let stream_limit = stream_type.max_payload_bytes();
    let eff_limit = max_fragment_payload.min(stream_limit);
    if eff_limit <= FRAGMENT_SUBHEADER_LEN {
        return Err(ProtoError::Codec(
            "max_fragment_payload must exceed 8-byte fragment subheader".into(),
        ));
    }
    let chunk_cap = eff_limit - FRAGMENT_SUBHEADER_LEN;
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(chunk_cap).collect()
    };
    if chunks.len() > MAX_FRAGMENTS_PER_MESSAGE {
        return Err(ProtoError::FrameTooLarge {
            actual: payload.len(),
            limit: chunk_cap * MAX_FRAGMENTS_PER_MESSAGE,
        });
    }
    let total_frags = chunks.len() as u16;
    let mut frames = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let mut buf = BytesMut::with_capacity(FRAGMENT_SUBHEADER_LEN + chunk.len());
        buf.put_u32(msg_id);
        buf.put_u16(idx as u16);
        buf.put_u16(total_frags);
        buf.put_slice(chunk);
        frames.push(EchoFrameV2 {
            stream_type,
            compression,
            fragmented: true,
            payload: buf.freeze(),
        });
    }
    Ok(frames)
}

#[derive(Debug)]
struct PendingFragmentedMsg {
    stream_type: StreamType,
    total_frags: u16,
    received: usize,
    total_bytes: usize,
    chunks: Vec<Option<Bytes>>,
    created_at: Instant,
}

/// Bounded in-memory reassembler for `FLAG_FRAGMENTED` `EchoFrameV2` frames (`WP-14`).
#[derive(Debug)]
pub struct FrameReassembler {
    pending: HashMap<u32, PendingFragmentedMsg>,
    buffered_bytes: usize,
    max_pending_messages: usize,
    max_total_bytes: usize,
    ttl: Duration,
}

impl Default for FrameReassembler {
    fn default() -> Self {
        Self::new(64, 4 * 1024 * 1024, Duration::from_secs(30))
    }
}

impl FrameReassembler {
    /// Creates a reassembler with explicit memory & TTL limits.
    pub fn new(max_pending_messages: usize, max_total_bytes: usize, ttl: Duration) -> Self {
        Self {
            pending: HashMap::new(),
            buffered_bytes: 0,
            max_pending_messages: max_pending_messages.max(1),
            max_total_bytes: max_total_bytes.max(1024),
            ttl,
        }
    }

    /// Evicts expired incomplete fragmented messages.
    pub fn purge_expired(&mut self) {
        let now = Instant::now();
        let ttl = self.ttl;
        let mut freed = 0usize;
        self.pending.retain(|_, msg| {
            let keep = now.duration_since(msg.created_at) <= ttl;
            if !keep {
                freed = freed.saturating_add(msg.total_bytes);
            }
            keep
        });
        self.buffered_bytes = self.buffered_bytes.saturating_sub(freed);
    }

    /// Feeds a decoded frame. Non-fragmented frames are returned immediately; fragmented frames
    /// return `Ok(Some(reassembled_payload))` once all fragments arrive.
    pub fn push(&mut self, frame: EchoFrameV2) -> Result<Option<Bytes>, ProtoError> {
        if !frame.fragmented {
            return Ok(Some(frame.payload));
        }
        self.purge_expired();
        if frame.payload.len() < FRAGMENT_SUBHEADER_LEN {
            return Err(ProtoError::Codec(
                "fragmented frame shorter than 8-byte subheader".into(),
            ));
        }
        let b = &frame.payload;
        let msg_id = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let frag_idx = u16::from_be_bytes([b[4], b[5]]) as usize;
        let total_frags = u16::from_be_bytes([b[6], b[7]]) as usize;
        if total_frags == 0 || total_frags > MAX_FRAGMENTS_PER_MESSAGE || frag_idx >= total_frags {
            return Err(ProtoError::Codec(format!(
                "invalid fragment coordinates {frag_idx}/{total_frags}"
            )));
        }
        let chunk = frame.payload.slice(FRAGMENT_SUBHEADER_LEN..);
        if self.buffered_bytes.saturating_add(chunk.len()) > self.max_total_bytes {
            return Err(ProtoError::FrameTooLarge {
                actual: self.buffered_bytes.saturating_add(chunk.len()),
                limit: self.max_total_bytes,
            });
        }

        if !self.pending.contains_key(&msg_id) {
            if self.pending.len() >= self.max_pending_messages {
                return Err(ProtoError::Codec("too many concurrent fragmented messages".into()));
            }
            self.pending.insert(
                msg_id,
                PendingFragmentedMsg {
                    stream_type: frame.stream_type,
                    total_frags: total_frags as u16,
                    received: 0,
                    total_bytes: 0,
                    chunks: vec![None; total_frags],
                    created_at: Instant::now(),
                },
            );
        }

        let Some(entry) = self.pending.get_mut(&msg_id) else {
            return Err(ProtoError::Codec("fragment entry vanished".into()));
        };
        if entry.stream_type != frame.stream_type || entry.total_frags as usize != total_frags {
            return Err(ProtoError::Codec(
                "fragment stream_type or total_frags mismatch".into(),
            ));
        }
        if entry.chunks[frag_idx].is_some() {
            return Err(ProtoError::Codec(format!(
                "duplicate fragment {frag_idx} for msg_id={msg_id}"
            )));
        }
        self.buffered_bytes = self.buffered_bytes.saturating_add(chunk.len());
        entry.total_bytes = entry.total_bytes.saturating_add(chunk.len());
        entry.chunks[frag_idx] = Some(chunk);
        entry.received += 1;

        if entry.received < total_frags {
            return Ok(None);
        }

        let Some(done) = self.pending.remove(&msg_id) else {
            return Err(ProtoError::Codec("completed fragment entry missing".into()));
        };
        self.buffered_bytes = self.buffered_bytes.saturating_sub(done.total_bytes);
        let mut assembled = BytesMut::with_capacity(done.total_bytes);
        for part in done.chunks.into_iter().flatten() {
            assembled.put_slice(&part);
        }
        Ok(Some(assembled.freeze()))
    }
}

/// Maximum Zstd decoder window log (`2^21 = 2 MiB`) to prevent 128 MiB window-allocation bombs.
const ZSTD_MAX_WINDOW_LOG: u32 = 21;

/// Decompresses `input` while strictly bounding output to `max_decompressed_size` bytes.
fn decompress_bounded(
    input: &[u8],
    algo: CompressionAlgo,
    max_decompressed_size: usize,
) -> Result<Bytes, ProtoError> {
    match algo {
        CompressionAlgo::None => Ok(Bytes::copy_from_slice(input)),
        CompressionAlgo::Zstd => {
            let mut decoder = zstd::stream::read::Decoder::new(input)
                .map_err(|e| ProtoError::Codec(e.to_string()))?;
            decoder
                .window_log_max(ZSTD_MAX_WINDOW_LOG)
                .map_err(|e| ProtoError::Codec(e.to_string()))?;
            let mut limited = decoder.take((max_decompressed_size as u64) + 1);
            let mut out = Vec::new();
            limited
                .read_to_end(&mut out)
                .map_err(|e| ProtoError::Codec(e.to_string()))?;
            if out.len() > max_decompressed_size {
                return Err(ProtoError::DecompressionBomb {
                    limit: max_decompressed_size,
                });
            }
            Ok(Bytes::from(out))
        }
        CompressionAlgo::Lz4 => {
            if input.len() < 4 {
                return Err(ProtoError::Codec("lz4 payload missing 4-byte size prefix".into()));
            }
            let declared_len = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
            if declared_len > max_decompressed_size {
                return Err(ProtoError::DecompressionBomb {
                    limit: max_decompressed_size,
                });
            }
            // Guard against pre-allocation amplification on tiny bogus frames (`lz4` max theoretical
            // expansion ratio per byte is ~255x).
            let max_plausible = input.len().saturating_sub(4).saturating_mul(256).max(4096);
            if declared_len > max_plausible {
                return Err(ProtoError::DecompressionBomb {
                    limit: max_decompressed_size,
                });
            }
            let out = lz4_flex::decompress_size_prepended(input)
                .map_err(|e| ProtoError::Codec(e.to_string()))?;
            if out.len() > max_decompressed_size {
                return Err(ProtoError::DecompressionBomb {
                    limit: max_decompressed_size,
                });
            }
            Ok(Bytes::from(out))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_uncompressed_and_zstd_and_lz4() {
        let big_text = Bytes::from(vec![b'A'; 1024]);
        for algo in [CompressionAlgo::None, CompressionAlgo::Zstd, CompressionAlgo::Lz4] {
            let frame = EchoFrameV2 {
                stream_type: StreamType::Chat,
                compression: algo,
                fragmented: false,
                payload: big_text.clone(),
            };
            let encoded = frame.encode().ok();
            assert!(encoded.is_some());
            if let Some(wire) = encoded {
                let decoded = EchoFrameV2::decode(&wire).ok();
                assert!(decoded.is_some());
                if let Some((out, consumed)) = decoded {
                    assert_eq!(consumed, wire.len());
                    assert_eq!(out.payload, big_text);
                    assert_eq!(out.stream_type, StreamType::Chat);
                }
            }
        }
    }

    #[test]
    fn short_payload_skips_compression() {
        let short = Bytes::from_static(b"hello echo v2");
        let frame = EchoFrameV2 {
            stream_type: StreamType::Control,
            compression: CompressionAlgo::Zstd,
            fragmented: false,
            payload: short.clone(),
        };
        if let Ok(wire) = frame.encode() {
            if let Ok((decoded, _)) = EchoFrameV2::decode(&wire) {
                assert_eq!(decoded.compression, CompressionAlgo::None);
                assert_eq!(decoded.payload, short);
            }
        }
    }

    #[test]
    fn oversized_control_frame_rejected_before_allocation() {
        let mut fake_header = [0u8; FRAME_HEADER_LEN];
        fake_header[0] = FRAME_MAGIC[0];
        fake_header[1] = FRAME_MAGIC[1];
        fake_header[2] = FRAME_VERSION_V2;
        fake_header[3] = CompressionAlgo::None as u8;
        fake_header[4] = StreamType::Control as u8;
        let too_big = (MAX_CONTROL_FRAME_BYTES as u32) + 1;
        fake_header[5..9].copy_from_slice(&too_big.to_be_bytes());

        let err = EchoFrameV2::decode(&fake_header);
        assert!(matches!(err, Err(ProtoError::FrameTooLarge { .. })));
    }

    #[test]
    fn route_and_routed_frames_and_reserved_flags_enforced() {
        let route_frame = EchoFrameV2 {
            stream_type: StreamType::Route,
            compression: CompressionAlgo::None,
            fragmented: false,
            payload: Bytes::from_static(b"route-hello"),
        };
        let wire = route_frame.encode().ok();
        assert!(wire.is_some());
        if let Some(w) = wire {
            let decoded = EchoFrameV2::decode(&w).ok();
            assert_eq!(decoded.map(|(f, _)| f.stream_type), Some(StreamType::Route));
        }

        // Route frame > 16 KiB MUST be rejected
        let big_route = EchoFrameV2 {
            stream_type: StreamType::Route,
            compression: CompressionAlgo::None,
            fragmented: false,
            payload: Bytes::from(vec![0u8; MAX_ROUTE_FRAME_BYTES + 1]),
        };
        assert!(matches!(big_route.encode(), Err(ProtoError::FrameTooLarge { .. })));

        // Non-zero reserved flag bit (bit 3) MUST be rejected
        let mut bad_flags = [0u8; FRAME_HEADER_LEN];
        bad_flags[0] = FRAME_MAGIC[0];
        bad_flags[1] = FRAME_MAGIC[1];
        bad_flags[2] = FRAME_VERSION_V2;
        bad_flags[3] = 0b0000_1000;
        bad_flags[4] = StreamType::Routed as u8;
        assert!(matches!(
            EchoFrameV2::decode(&bad_flags),
            Err(ProtoError::InvalidReservedFlags(0x08))
        ));
    }

    #[test]
    fn wp14_fragmented_frames_reassemble_out_of_order_and_reject_duplicates() {
        let big = vec![0x5Au8; 25_000];
        let frags = fragment_payload(StreamType::Chat, CompressionAlgo::None, 42, &big, 8192).ok();
        assert!(frags.is_some());
        let Some(frags) = frags else { return };
        assert_eq!(frags.len(), 4);
        assert!(frags.iter().all(|f| f.fragmented));

        // Reassemble out of order (last, first, third, second).
        let mut reassembler = FrameReassembler::default();
        assert_eq!(reassembler.push(frags[3].clone()).ok(), Some(None));
        // Duplicate fragment rejected.
        assert!(reassembler.push(frags[3].clone()).is_err());
        assert_eq!(reassembler.push(frags[0].clone()).ok(), Some(None));
        assert_eq!(reassembler.push(frags[2].clone()).ok(), Some(None));
        let done = reassembler.push(frags[1].clone()).ok().flatten();
        assert_eq!(done.as_deref(), Some(big.as_slice()));
    }
}
