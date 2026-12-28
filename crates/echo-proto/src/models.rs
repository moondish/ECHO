//! Protobuf v3 wire models matching `proto/echo_v2.proto` 1:1 without requiring system `protoc`.

use prost::{Enumeration, Message, Oneof};
use serde::{Deserialize, Serialize};

/// Preset cryptographic suite identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration, Serialize, Deserialize)]
#[repr(i32)]
pub enum CryptoPreset {
    Unspecified = 0,
    EchoBalanced = 1,
    EchoFortress = 2,
    EchoHeterogeneous = 3,
    EchoCompact = 4,
    CustomMix = 99,
}

/// Advanced user-defined hybrid PQC algorithm mix specification.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct CustomMixSpec {
    #[prost(string, tag = "1")]
    pub classical_kem: String,
    #[prost(string, repeated, tag = "2")]
    pub pq_kems: Vec<String>,
    #[prost(string, tag = "3")]
    pub classical_sig: String,
    #[prost(string, tag = "4")]
    pub pq_sig: String,
    #[prost(string, repeated, tag = "5")]
    pub aead_chain: Vec<String>,
    #[prost(string, tag = "6")]
    pub kdf: String,
}

/// Serializable, versioned cryptographic suite policy negotiated per session or globally.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct CryptoSuitePolicy {
    #[prost(uint32, tag = "1")]
    pub policy_version: u32,
    #[prost(enumeration = "CryptoPreset", tag = "2")]
    pub preset: i32,
    #[prost(message, optional, tag = "3")]
    pub custom_mix: Option<CustomMixSpec>,
    #[prost(bytes = "vec", tag = "4")]
    pub policy_hash: Vec<u8>,
}

// ============================================================================
// v2.1 Four-Dimensional Multi-Select Cryptographic Policy (CPHelp v2.1 §2)
// ============================================================================

/// Wire algorithm identifiers for KEM dimension (`MultiSelectCryptoPolicy.kem_algs`).
pub mod kem_alg_id {
    /// Curve25519 ECDH (RFC 7748, classical).
    pub const X25519: u32 = 0x0101;
    /// Curve448 ECDH (RFC 7748, classical high-strength).
    pub const X448: u32 = 0x0102;
    /// NIST FIPS 203 ML-KEM-512 (Level 1 lattice).
    pub const ML_KEM_512: u32 = 0x0201;
    /// NIST FIPS 203 ML-KEM-768 (Level 3 lattice).
    pub const ML_KEM_768: u32 = 0x0202;
    /// NIST FIPS 203 ML-KEM-1024 (Level 5 lattice).
    pub const ML_KEM_1024: u32 = 0x0203;
    /// HQC-192 (code-based PQC).
    pub const HQC_192: u32 = 0x0301;
    /// HQC-256 (code-based PQC).
    pub const HQC_256: u32 = 0x0302;
    /// FrodoKEM-976 (conservative unstructured lattice).
    pub const FRODOKEM_976: u32 = 0x0401;
    /// Classic McEliece (conservative code-based large PK).
    pub const CLASSIC_MCELIECE: u32 = 0x0501;
}

/// Wire algorithm identifiers for Digital Signature dimension (`MultiSelectCryptoPolicy.sig_algs`).
pub mod sig_alg_id {
    /// Ed25519 (RFC 8032, classical).
    pub const ED25519: u32 = 0x1101;
    /// Ed448 (RFC 8032, classical high-strength).
    pub const ED448: u32 = 0x1102;
    /// NIST FIPS 204 ML-DSA-44 (Level 2 lattice).
    pub const ML_DSA_44: u32 = 0x1201;
    /// NIST FIPS 204 ML-DSA-65 (Level 3 lattice).
    pub const ML_DSA_65: u32 = 0x1202;
    /// NIST FIPS 204 ML-DSA-87 (Level 5 lattice).
    pub const ML_DSA_87: u32 = 0x1203;
    /// NIST FIPS 205 SLH-DSA-SHAKE-128f (stateless hash-based).
    pub const SLH_DSA_SHAKE_128F: u32 = 0x1301;
    /// NIST FIPS 205 SLH-DSA-SHAKE-192f (stateless hash-based).
    pub const SLH_DSA_SHAKE_192F: u32 = 0x1302;
    /// NIST FIPS 205 SLH-DSA-SHAKE-256s (stateless hash-based).
    pub const SLH_DSA_SHAKE_256S: u32 = 0x1303;
}

/// Wire algorithm identifiers for Symmetric AEAD dimension (`MultiSelectCryptoPolicy.aead_algs`).
pub mod aead_alg_id {
    /// XChaCha20-Poly1305 (extended-nonce stream AEAD).
    pub const XCHACHA20_POLY1305: u32 = 0x2101;
    /// AES-256-GCM (block cipher AEAD).
    pub const AES_256_GCM: u32 = 0x2102;
    /// ChaCha20-Poly1305 (96-bit nonce stream AEAD).
    pub const CHACHA20_POLY1305: u32 = 0x2103;
    /// AEGIS-256 (AES-round high-speed AEAD).
    pub const AEGIS_256: u32 = 0x2104;
    /// AES-256-GCM-SIV (nonce-misuse resistant AEAD).
    pub const AES_256_GCM_SIV: u32 = 0x2105;
}

/// Wire algorithm identifiers for KDF dimension (`MultiSelectCryptoPolicy.kdf_algs`).
pub mod kdf_alg_id {
    /// HKDF-BLAKE3 / BLAKE3 derive_key XOF.
    pub const HKDF_BLAKE3: u32 = 0x3101;
    /// HKDF-SHA3-512.
    pub const HKDF_SHA3_512: u32 = 0x3102;
    /// SHAKE256 XOF KDF.
    pub const SHAKE256: u32 = 0x3103;
}

/// Four-dimensional multi-select cryptographic policy (`1..=4` algorithms per dimension).
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct MultiSelectCryptoPolicy {
    /// Ascending unique KEM algorithm IDs (`1..=4`).
    #[prost(uint32, repeated, tag = "1")]
    pub kem_algs: Vec<u32>,
    /// Ascending unique signature algorithm IDs (`1..=4`).
    #[prost(uint32, repeated, tag = "2")]
    pub sig_algs: Vec<u32>,
    /// Ordered unique AEAD algorithm IDs (`1..=4`; index 0 is innermost layer).
    #[prost(uint32, repeated, tag = "3")]
    pub aead_algs: Vec<u32>,
    /// Ordered unique KDF algorithm IDs (`1..=4`; chained in order).
    #[prost(uint32, repeated, tag = "4")]
    pub kdf_algs: Vec<u32>,
}

/// Single algorithm-tagged signature entry inside [`MultiSignature`].
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct AlgSignatureEntry {
    #[prost(uint32, tag = "1")]
    pub alg_id: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub signature: Vec<u8>,
}

/// All-must-pass (`m-of-m`) multi-signature bundle per CPHelp v2.1 §2.3.
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct MultiSignature {
    #[prost(bytes = "vec", tag = "1")]
    pub policy_hash: Vec<u8>,
    #[prost(message, repeated, tag = "2")]
    pub entries: Vec<AlgSignatureEntry>,
}

/// Initiator multi-select handshake greeting (`Control: MultiHello`).
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct MultiHello {
    #[prost(message, optional, tag = "1")]
    pub preferred_policy: Option<MultiSelectCryptoPolicy>,
    #[prost(uint32, repeated, tag = "2")]
    pub supported_kems: Vec<u32>,
    #[prost(uint32, repeated, tag = "3")]
    pub supported_sigs: Vec<u32>,
    #[prost(uint32, repeated, tag = "4")]
    pub supported_aeads: Vec<u32>,
    #[prost(uint32, repeated, tag = "5")]
    pub supported_kdfs: Vec<u32>,
    #[prost(bool, tag = "6")]
    pub require_pqc_floor: bool,
}

/// Componentized public key item keyed by `alg_id`.
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct ComponentKeyEntry {
    #[prost(uint32, tag = "1")]
    pub alg_id: u32,
    #[prost(uint32, tag = "2")]
    pub key_id: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub pubkey: Vec<u8>,
}

/// Responder multi-select handshake acknowledgment (`Control: MultiHelloAck`).
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct MultiHelloAck {
    #[prost(message, optional, tag = "1")]
    pub locked_policy: Option<MultiSelectCryptoPolicy>,
    #[prost(bytes = "vec", tag = "2")]
    pub policy_hash: Vec<u8>,
    #[prost(message, repeated, tag = "3")]
    pub component_pubkeys: Vec<ComponentKeyEntry>,
    #[prost(message, optional, tag = "4")]
    pub signature: Option<MultiSignature>,
}

// ============================================================================
// v2.1 Adaptive Overlay Routing Wire Models (CPHelp v2.1 §5)
// ============================================================================

/// Neighbor presence and link quality announcement piggybacked on heartbeats.
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct NeighborHello {
    #[prost(string, tag = "1")]
    pub sender_device_id: String,
    #[prost(uint32, tag = "2")]
    pub capability_score: u32,
    #[prost(uint32, tag = "3")]
    pub rtt_ms: u32,
    #[prost(uint32, tag = "4")]
    pub loss_ppm: u32,
    #[prost(uint64, tag = "5")]
    pub timestamp_ms: u64,
    #[prost(bytes = "vec", tag = "6")]
    pub auth_tag: Vec<u8>,
}

/// Single destination metric entry in a Babel-style distance-vector [`RouteUpdate`].
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct RouteUpdateEntry {
    #[prost(string, tag = "1")]
    pub dest_id: String,
    #[prost(uint32, tag = "2")]
    pub seqno: u32,
    #[prost(uint32, tag = "3")]
    pub metric: u32,
    #[prost(string, tag = "4")]
    pub router_id: String,
    #[prost(uint32, tag = "5")]
    pub hop_count: u32,
}

/// Signed distance-vector routing table update (`StreamType::Route`).
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct RouteUpdate {
    #[prost(string, tag = "1")]
    pub sender_device_id: String,
    #[prost(message, repeated, tag = "2")]
    pub entries: Vec<RouteUpdateEntry>,
    #[prost(bytes = "vec", tag = "3")]
    pub signature: Vec<u8>,
}

/// On-demand route discovery request for an unknown destination.
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct RouteRequest {
    #[prost(string, tag = "1")]
    pub sender_device_id: String,
    #[prost(string, tag = "2")]
    pub target_dest_id: String,
    #[prost(uint32, tag = "3")]
    pub hop_limit: u32,
    #[prost(bytes = "vec", tag = "4")]
    pub signature: Vec<u8>,
}

/// On-demand route discovery reply.
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct RouteReply {
    #[prost(string, tag = "1")]
    pub sender_device_id: String,
    #[prost(message, optional, tag = "2")]
    pub entry: Option<RouteUpdateEntry>,
    #[prost(bytes = "vec", tag = "3")]
    pub signature: Vec<u8>,
}

/// Babel sequence-number refresh request to clear route starvation.
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct SeqnoRequest {
    #[prost(string, tag = "1")]
    pub sender_device_id: String,
    #[prost(string, tag = "2")]
    pub dest_id: String,
    #[prost(uint32, tag = "3")]
    pub min_seqno: u32,
    #[prost(uint32, tag = "4")]
    pub hop_limit: u32,
    #[prost(bytes = "vec", tag = "5")]
    pub signature: Vec<u8>,
}

/// RSTP-inspired tree root advertisement (`TreeFabric`).
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct TreeAdvert {
    #[prost(string, tag = "1")]
    pub group_id: String,
    #[prost(string, tag = "2")]
    pub sender_device_id: String,
    #[prost(string, tag = "3")]
    pub root_device_id: String,
    #[prost(uint32, tag = "4")]
    pub root_score: u32,
    #[prost(uint32, tag = "5")]
    pub cost_to_root: u32,
    #[prost(uint64, tag = "6")]
    pub tree_epoch: u64,
    #[prost(bytes = "vec", tag = "7")]
    pub signature: Vec<u8>,
}

/// Request to attach as a child of a tree node.
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct TreeJoin {
    #[prost(string, tag = "1")]
    pub group_id: String,
    #[prost(string, tag = "2")]
    pub child_device_id: String,
    #[prost(string, tag = "3")]
    pub parent_device_id: String,
    #[prost(uint64, tag = "4")]
    pub tree_epoch: u64,
    #[prost(bytes = "vec", tag = "5")]
    pub signature: Vec<u8>,
}

/// Notification of leaving a parent tree node.
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct TreeLeave {
    #[prost(string, tag = "1")]
    pub group_id: String,
    #[prost(string, tag = "2")]
    pub child_device_id: String,
    #[prost(string, tag = "3")]
    pub parent_device_id: String,
    #[prost(bytes = "vec", tag = "4")]
    pub signature: Vec<u8>,
}

/// Cluster gateway & backup gateway election message (`ClusterManager`).
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct ClusterElect {
    #[prost(string, tag = "1")]
    pub cluster_id: String,
    #[prost(string, tag = "2")]
    pub candidate_device_id: String,
    #[prost(uint32, tag = "3")]
    pub capability_score: u32,
    #[prost(uint64, tag = "4")]
    pub term: u64,
    #[prost(bytes = "vec", tag = "5")]
    pub signature: Vec<u8>,
}

/// Explicit relay refusal (power/quota/unreachable next hop).
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct RelayRefuse {
    #[prost(bytes = "vec", tag = "1")]
    pub circuit_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub reason: String,
    #[prost(bytes = "vec", tag = "3")]
    pub mac: Vec<u8>,
}

/// Graceful route withdrawal broadcast prior to sleep or shutdown.
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct RouteWithdraw {
    #[prost(string, tag = "1")]
    pub sender_device_id: String,
    #[prost(uint64, tag = "2")]
    pub drain_ms: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub signature: Vec<u8>,
}

/// Hole-punching introduction request (`DCUtR`).
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct PunchRequest {
    #[prost(string, tag = "1")]
    pub target_device_id: String,
    #[prost(bytes = "vec", tag = "2")]
    pub encrypted_candidates: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub mac: Vec<u8>,
}

/// Hole-punching introduction reply with synchronized countdown.
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct PunchReply {
    #[prost(string, tag = "1")]
    pub responder_device_id: String,
    #[prost(bytes = "vec", tag = "2")]
    pub encrypted_candidates: Vec<u8>,
    #[prost(uint32, tag = "3")]
    pub sync_countdown_ms: u32,
    #[prost(bytes = "vec", tag = "4")]
    pub mac: Vec<u8>,
}

/// Routing control message variants carried on `StreamType::Route` (`0x06`).
#[derive(Clone, PartialEq, Eq, Oneof, Serialize, Deserialize)]
pub enum RouteControlBody {
    #[prost(message, tag = "1")]
    NeighborHello(NeighborHello),
    #[prost(message, tag = "2")]
    RouteUpdate(RouteUpdate),
    #[prost(message, tag = "3")]
    RouteRequest(RouteRequest),
    #[prost(message, tag = "4")]
    RouteReply(RouteReply),
    #[prost(message, tag = "5")]
    SeqnoRequest(SeqnoRequest),
    #[prost(message, tag = "6")]
    TreeAdvert(TreeAdvert),
    #[prost(message, tag = "7")]
    TreeJoin(TreeJoin),
    #[prost(message, tag = "8")]
    TreeLeave(TreeLeave),
    #[prost(message, tag = "9")]
    ClusterElect(ClusterElect),
    #[prost(message, tag = "10")]
    RelayRefuse(RelayRefuse),
    #[prost(message, tag = "11")]
    Withdraw(RouteWithdraw),
    #[prost(message, tag = "12")]
    PunchRequest(PunchRequest),
    #[prost(message, tag = "13")]
    PunchReply(PunchReply),
}

/// Envelope for `StreamType::Route` (`0x06`) control plane frames.
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct RouteControlMessage {
    #[prost(oneof = "RouteControlBody", tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13")]
    pub body: Option<RouteControlBody>,
}

/// Multi-hop onion-routed data envelope carried on `StreamType::Routed` (`0x07`).
#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
pub struct RoutedEnvelope {
    /// 16-byte blinded per-hop circuit identifier.
    #[prost(bytes = "vec", tag = "1")]
    pub circuit_id: Vec<u8>,
    /// Remaining hop limit (decremented per hop; dropped when 0).
    #[prost(uint32, tag = "2")]
    pub hop_limit: u32,
    /// Inherited inner stream priority (`0 = P0` .. `3 = P3`).
    #[prost(uint32, tag = "3")]
    pub priority: u32,
    /// Onion-encrypted layer (padded to 256B boundary so relays cannot infer remaining hops).
    #[prost(bytes = "vec", tag = "4")]
    pub layer: Vec<u8>,
}

/// Dual classical + post-quantum signature pair (both must verify).
#[derive(Clone, PartialEq, Message)]
pub struct HybridSignature {
    #[prost(bytes = "vec", tag = "1")]
    pub classical_sig: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub pq_sig: Vec<u8>,
}

/// Per-device certificate signed by the account's `AccountRootKey`.
#[derive(Clone, PartialEq, Message)]
pub struct DeviceCertificate {
    #[prost(string, tag = "1")]
    pub account_id: String,
    #[prost(string, tag = "2")]
    pub device_id: String,
    #[prost(string, tag = "3")]
    pub device_name: String,
    #[prost(string, tag = "4")]
    pub platform: String,
    #[prost(bytes = "vec", tag = "5")]
    pub device_classical_pk: Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    pub device_pq_pk: Vec<u8>,
    #[prost(uint64, tag = "7")]
    pub issued_at_ms: u64,
    #[prost(uint64, tag = "8")]
    pub expires_at_ms: u64,
    #[prost(message, optional, tag = "9")]
    pub policy: Option<CryptoSuitePolicy>,
    #[prost(message, optional, tag = "10")]
    pub root_signature: Option<HybridSignature>,
}

/// Signed revocation certificate instructing peers and groups to stop encrypting to a revoked device.
#[derive(Clone, PartialEq, Message)]
pub struct DeviceRevocationCert {
    #[prost(string, tag = "1")]
    pub account_id: String,
    #[prost(string, tag = "2")]
    pub revoked_device_id: String,
    #[prost(uint64, tag = "3")]
    pub revoked_at_ms: u64,
    #[prost(string, tag = "4")]
    pub reason: String,
    #[prost(message, optional, tag = "5")]
    pub root_signature: Option<HybridSignature>,
}

/// Sealed-sender offline mailbox envelope with blinded delivery capability and content-addressed ID.
#[derive(Clone, PartialEq, Message)]
pub struct SealedEnvelope {
    #[prost(bytes = "vec", tag = "1")]
    pub queue_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub delivery_capability: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub envelope_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub outer_ciphertext: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub client_timestamp_ms: u64,
}

/// Authenticated cursor acknowledgment allowing the offline mailbox server to purge delivered envelopes.
#[derive(Clone, PartialEq, Message)]
pub struct MailboxBatchAck {
    #[prost(bytes = "vec", tag = "1")]
    pub queue_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub up_to_mailbox_seq: u64,
}

/// Inner E2EE message classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum MessageKind {
    Unspecified = 0,
    Text = 1,
    MediaChunkRef = 2,
    Reaction = 3,
    Edit = 4,
    RecallTombstone = 5,
    ReadReceipt = 6,
    SyncOpLog = 7,
    PolicyNegotiation = 8,
}

/// Inner decrypted message payload carrying global logical UUIDv7 `msg_id` bound to AEAD AAD.
#[derive(Clone, PartialEq, Message)]
pub struct InnerMessagePayload {
    #[prost(string, tag = "1")]
    pub msg_id: String,
    #[prost(string, tag = "2")]
    pub conversation_id: String,
    #[prost(string, tag = "3")]
    pub sender_uid: String,
    #[prost(string, tag = "4")]
    pub sender_device_id: String,
    #[prost(uint64, tag = "5")]
    pub sent_at_ms: u64,
    #[prost(enumeration = "MessageKind", tag = "6")]
    pub kind: i32,
    #[prost(bytes = "vec", tag = "7")]
    pub body: Vec<u8>,
    #[prost(string, tag = "8")]
    pub reply_to_msg_id: String,
    #[prost(uint32, tag = "9")]
    pub disappear_after_secs: u32,
}

/// Payload variants carried inside [`WireEnvelope`].
#[derive(Clone, PartialEq, Oneof)]
pub enum WirePayload {
    #[prost(message, tag = "10")]
    SealedEnvelope(SealedEnvelope),
    #[prost(message, tag = "11")]
    MailboxAck(MailboxBatchAck),
    #[prost(message, tag = "12")]
    DeviceCert(Box<DeviceCertificate>),
    #[prost(message, tag = "13")]
    DeviceRevocation(DeviceRevocationCert),
    #[prost(bytes, tag = "14")]
    RawRatchetPacket(Vec<u8>),
    #[prost(bytes, tag = "15")]
    GossipFrame(Vec<u8>),
    #[prost(bytes, tag = "16")]
    FileChunkFrame(Vec<u8>),
    #[prost(bytes, tag = "17")]
    CallSignal(Vec<u8>),
    #[prost(message, tag = "18")]
    RouteControl(RouteControlMessage),
    #[prost(message, tag = "19")]
    RoutedEnvelope(RoutedEnvelope),
    #[prost(message, tag = "20")]
    MultiHello(MultiHello),
    #[prost(message, tag = "21")]
    MultiHelloAck(MultiHelloAck),
}

/// Top-level Protobuf envelope carried inside `EchoFrameV2::payload`.
#[derive(Clone, PartialEq, Message)]
pub struct WireEnvelope {
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    #[prost(uint32, tag = "2")]
    pub stream_priority: u32,
    #[prost(oneof = "WirePayload", tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21")]
    pub payload: Option<WirePayload>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_envelope_protobuf_roundtrip() {
        let env = WireEnvelope {
            seq: 42,
            stream_priority: 1,
            payload: Some(WirePayload::MailboxAck(MailboxBatchAck {
                queue_id: vec![1, 2, 3, 4],
                up_to_mailbox_seq: 99,
            })),
        };
        let encoded = env.encode_to_vec();
        let decoded = WireEnvelope::decode(encoded.as_slice()).ok();
        assert_eq!(decoded, Some(env));
    }
}
