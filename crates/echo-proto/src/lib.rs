//! ECHO v2 Wire Protocol (`EchoFrameV2`), ISO/IEC 7816-4 256-byte traffic padding,
//! bounded Zstd/LZ4 compression, and Protobuf v3 message schemas.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod frame;
#[allow(missing_docs)]
pub mod models;
pub mod padding;

pub use error::ProtoError;
pub use frame::{
    fragment_payload, CompressionAlgo, EchoFrameV2, FrameReassembler, StreamType,
    COMPRESSION_MIN_BYTES, FLAG_FRAGMENTED, FLAG_RESERVED_MASK, FRAGMENT_SUBHEADER_LEN,
    FRAME_HEADER_LEN, FRAME_MAGIC, FRAME_VERSION_V2, MAX_CONTROL_FRAME_BYTES,
    MAX_FILE_CHUNK_FRAME_BYTES, MAX_FRAGMENTS_PER_MESSAGE, MAX_ROUTED_FRAME_BYTES,
    MAX_ROUTE_FRAME_BYTES,
};
pub use padding::{pad_256, pad_iso7816_4, unpad_256, unpad_iso7816_4, PADDING_BLOCK_SIZE};
