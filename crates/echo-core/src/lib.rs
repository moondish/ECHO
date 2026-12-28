//! `echo-core` — Client state machine, multi-account manager, Sesame multi-device sync,
//! QR pairing & history migration, `echo-media://` Range protocol, and anti-hijacking
//! `DynamicLibLoader` (WP-2B/3A).
//!
//! Business logic strictly denies `unsafe` code (`#![deny(unsafe_code)]`), permitting it
//! ONLY inside the audited `libloading` `dlopen` boundary in [`loader`].

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod accounts;
pub mod error;
pub mod files;
pub mod loader;
pub mod media;
pub mod pairing;

use echo_ffi_abi::ECHO_ABI_VERSION;

pub use accounts::{AccountSession, DeviceAddress, MultiAccountManager, OutboundDeviceEnvelope, PlainChatMessage};
pub use error::CoreError;
pub use loader::{DynamicLibLoader, LibManifestEntry};
pub use media::{serve_media_uri, MediaRangeResponse};
pub use pairing::{
    approve_qr_pairing, complete_qr_pairing, compute_sas_emojis, create_qr_pairing_offer,
    QrPairingOffer, QrPairingTransfer,
};

/// Expected C-ABI contract version required by `echo-core`.
pub const REQUIRED_ABI_VERSION: u32 = ECHO_ABI_VERSION;

/// Identifies one of the 5 ECHO v2 native dynamic libraries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DynamicLibKind {
    /// Startup-required isolated hybrid PQC & private key enclave (`libecho_crypto`).
    Crypto,
    /// Startup-required hidden-symbol SQLCipher vault (`libecho_storage`).
    Storage,
    /// Startup-required QUIC P2P / Mesh / GossipSub transport (`libecho_net`).
    Net,
    /// Lazy-loaded real-time audio/video & SFrame engine (`libecho_av`).
    Av,
    /// Lazy-loaded Wasmtime mod sandbox (`libecho_wasm_runtime`).
    WasmRuntime,
}

impl DynamicLibKind {
    /// Returns whether this library must be loaded at startup (`true`) or lazily on demand (`false`).
    #[inline]
    pub const fn is_startup_required(self) -> bool {
        matches!(self, Self::Crypto | Self::Storage | Self::Net)
    }

    /// Returns the base stem of the compiled dynamic library.
    #[inline]
    pub const fn lib_stem(self) -> &'static str {
        match self {
            Self::Crypto => "echo_crypto",
            Self::Storage => "echo_storage",
            Self::Net => "echo_net",
            Self::Av => "echo_av",
            Self::WasmRuntime => "echo_wasm_runtime",
        }
    }
}
