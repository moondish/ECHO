//! Production `EchoFrameV2` TCP RPC client for communicating with `echo-server` nodes.
//!
//! Speaks the exact wire framing (`EchoFrameV2` with Zstd compression) and JSON RPC schema
//! implemented in `crates/echo-server/src/server.rs`, enforcing bounded timeouts and zero
//! plaintext leakage (all message payloads are E2EE sealed before leaving `libecho_bridge`).

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use bytes::Bytes;
use echo_crypto::opaque::{OpaqueLoginChallenge, OpaqueLoginFinish};
use echo_proto::{
    CompressionAlgo, EchoFrameV2, FrameReassembler, StreamType, FRAME_HEADER_LEN,
    MAX_CONTROL_FRAME_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::api::BridgeError;

/// Default `echo-server` port when `node_host` does not explicitly include `:port`.
pub const DEFAULT_NODE_PORT: u16 = 7443;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Computes the deterministic 32-byte blinded mailbox queue ID for `uid`.
pub fn mailbox_queue_id(uid: &str) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.1-MAILBOX-Q|");
    h.update(uid.as_bytes());
    h.finalize().as_bytes().to_vec()
}

/// Computes the domain-separated 32-byte BLAKE3 hash of a raw session token matching `echo-server`.
pub fn hash_wire_session_token(raw_token: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.1-SESSION-TOKEN");
    h.update(raw_token);
    *h.finalize().as_bytes()
}

/// Computes the deterministic 32-byte delivery capability token bound to `(uid, root_pubkey)`.
///
/// Only senders who resolved the recipient's authentic `AccountRecord` (with `root_pubkey`)
/// from the recipient's node can derive this capability token to pass `echo-server`'s
/// constant-time delivery authorization check.
pub fn delivery_capability_token(uid: &str, root_pubkey: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.1-DELIV-CAP|");
    h.update(uid.as_bytes());
    h.update(b"|");
    h.update(root_pubkey);
    *h.finalize().as_bytes()
}

/// Validates and extracts `(local_part, node_host)` from a federated identifier `user@node_host`.
pub fn split_federated_id(id: &str) -> Result<(&str, &str), BridgeError> {
    let trimmed = id.trim();
    let Some((user, host)) = trimmed.split_once('@') else {
        return Err(BridgeError::InvalidArg(format!(
            "无效的通用账号格式 '{trimmed}'，应为 user@host 或 user@127.0.0.1:7443"
        )));
    };
    if user.is_empty() || host.is_empty() || host.contains('@') {
        return Err(BridgeError::InvalidArg(format!(
            "无效的通用账号格式 '{trimmed}'"
        )));
    }
    Ok((user, host))
}

/// Formats `node_host` into a `host:port` socket address string, defaulting to port `7443`.
pub fn normalize_node_endpoint(node_host: &str) -> Result<String, BridgeError> {
    let trimmed = node_host.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) || trimmed.contains('/') {
        return Err(BridgeError::InvalidArg(format!(
            "无效的节点地址 '{node_host}'"
        )));
    }
    let has_port = if trimmed.starts_with('[') {
        trimmed.contains("]:")
    } else {
        trimmed.matches(':').count() == 1
    };
    if has_port {
        Ok(trimmed.to_owned())
    } else if trimmed.contains(':') {
        // Bare IPv6 literal without brackets
        Ok(format!("[{trimmed}]:{DEFAULT_NODE_PORT}"))
    } else {
        Ok(format!("{trimmed}:{DEFAULT_NODE_PORT}"))
    }
}

/// Resolves a `node_host` (with optional `:port`) into concrete socket addresses.
pub fn resolve_node_addrs(node_host: &str) -> Result<Vec<SocketAddr>, BridgeError> {
    let endpoint = normalize_node_endpoint(node_host)?;
    let addrs: Vec<SocketAddr> = endpoint
        .to_socket_addrs()
        .map_err(|e| BridgeError::Io(format!("解析节点地址 '{endpoint}' 失败: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(BridgeError::Io(format!("节点地址 '{endpoint}' 未解析到任何 IP")));
    }
    Ok(addrs)
}

/// Wire account status matching `echo_server::store::AccountStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireAccountStatus {
    /// Active account.
    Active,
    /// Frozen account.
    Frozen,
    /// Deleted account.
    Deleted,
}

/// Wire account record matching `echo_server::store::AccountRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireAccountRecord {
    /// Global federated user ID (`uid@node_host`).
    pub uid: String,
    /// Published root / identity public key bytes.
    pub root_pubkey: Vec<u8>,
    /// Lifecycle status.
    pub status: WireAccountStatus,
    /// Creation timestamp (Unix ms).
    pub created_at: u64,
    /// Last update timestamp (Unix ms).
    pub updated_at: u64,
}

/// Wire OPAQUE verifier record matching `echo_server::store::OpaqueRecordRow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireOpaqueRecordRow {
    /// Account UID.
    pub uid: String,
    /// Serialized OPAQUE registration verifier bytes.
    pub registration_record: Vec<u8>,
    /// OPAQUE suite version.
    pub opaque_suite_version: u32,
    /// Last update timestamp (Unix ms).
    pub updated_at: u64,
}

/// Wire encrypted root key backup matching `echo_server::store::RootKeyBackupRow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireRootKeyBackupRow {
    /// Account UID.
    pub uid: String,
    /// Client-encrypted backup ciphertext.
    pub ciphertext: Vec<u8>,
    /// Monotonic backup version.
    pub version: u32,
    /// Last update timestamp (Unix ms).
    pub updated_at: u64,
}

/// Wire device record matching `echo_server::store::DeviceRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireDeviceRecord {
    /// Device unique identifier.
    pub device_id: String,
    /// Owning account UID.
    pub uid: String,
    /// Device certificate bytes.
    pub certificate: Vec<u8>,
    /// Platform tag.
    pub platform: String,
    /// Last seen timestamp (Unix ms).
    pub last_seen_at: u64,
    /// Last update timestamp (Unix ms).
    pub updated_at: u64,
}

/// Wire componentized PreKey entry matching `echo_server::store::PreKeyRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePreKeyRecord {
    /// Owning device ID.
    pub device_id: String,
    /// Algorithm identifier (`alg_id`).
    pub alg_id: u32,
    /// Per-(device, alg_id) key ID.
    pub key_id: u32,
    /// Public key bytes.
    pub pubkey_bundle: Vec<u8>,
    /// Whether single-use (`true`) or reusable bundle key (`false`).
    pub one_time: bool,
    /// Creation timestamp (Unix ms).
    pub created_at: u64,
}

/// Wire Proof-of-Work action matching `echo_server::pow::PowAction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WirePowAction {
    /// Account registration (`AccountBootstrap`).
    Register,
    /// Account login (`VerifyLoginPow`).
    Login,
}

impl WirePowAction {
    fn as_tag(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Login => "login",
        }
    }
}

/// Wire Proof-of-Work challenge matching `echo_server::pow::PowChallenge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePowChallenge {
    /// Whether the node operator requires PoW for this action.
    pub required: bool,
    /// Protected action.
    pub action: WirePowAction,
    /// Single-use 16-byte challenge identifier.
    pub challenge_id: [u8; 16],
    /// 32-byte server CSPRNG seed.
    pub seed: [u8; 32],
    /// Required BLAKE3 leading-zero bits (`0` when `required == false`).
    pub difficulty_bits: u8,
    /// Expiration timestamp in Unix milliseconds.
    pub expires_at_ms: u64,
}

/// Wire Proof-of-Work solution matching `echo_server::pow::PowSolution`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePowSolution {
    /// Challenge identifier issued by the node.
    pub challenge_id: [u8; 16],
    /// Solved 64-bit nonce.
    pub nonce: u64,
}

/// Computes the BLAKE3 PoW digest matching `echo_server::pow::compute_pow_digest` 1:1.
pub fn compute_wire_pow_digest(
    action: WirePowAction,
    uid: &str,
    challenge_id: &[u8; 16],
    seed: &[u8; 32],
    nonce: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.1-POW-V1|");
    h.update(action.as_tag().as_bytes());
    h.update(b"|");
    h.update(uid.as_bytes());
    h.update(b"|");
    h.update(challenge_id);
    h.update(b"|");
    h.update(seed);
    h.update(b"|");
    h.update(&nonce.to_be_bytes());
    *h.finalize().as_bytes()
}

fn leading_zero_bits(digest: &[u8; 32]) -> u8 {
    let mut total: u8 = 0;
    for &byte in digest {
        if byte == 0 {
            total = total.saturating_add(8);
        } else {
            total = total.saturating_add(byte.leading_zeros() as u8);
            break;
        }
    }
    total
}

/// Maximum client-side PoW difficulty bits solved synchronously (protects against rogue server CPU DoS).
pub const CLIENT_MAX_POW_BITS: u8 = 28;

/// Solves a server-issued [`WirePowChallenge`] for exact case-sensitive `uid`.
///
/// Rejects unreasonable server difficulty (`> 28` bits) to protect clients from CPU DoS.
pub fn solve_wire_pow_challenge(
    uid: &str,
    challenge: &WirePowChallenge,
) -> Result<Option<WirePowSolution>, BridgeError> {
    if !challenge.required || challenge.difficulty_bits == 0 {
        return Ok(None);
    }
    if challenge.difficulty_bits > CLIENT_MAX_POW_BITS {
        return Err(BridgeError::InvalidArg(format!(
            "节点要求的工作量证明难度过高（{} bit，客户端安全上限 {} bit）",
            challenge.difficulty_bits, CLIENT_MAX_POW_BITS
        )));
    }
    let mut nonce: u64 = 0;
    loop {
        let digest = compute_wire_pow_digest(
            challenge.action,
            uid,
            &challenge.challenge_id,
            &challenge.seed,
            nonce,
        );
        if leading_zero_bits(&digest) >= challenge.difficulty_bits {
            return Ok(Some(WirePowSolution {
                challenge_id: challenge.challenge_id,
                nonce,
            }));
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Requests a PoW challenge from `node_host` for `(action, exact_uid)` and solves it if required.
///
/// Returns `(solution, verified_difficulty_bits)` where `None` means the node operator disabled PoW.
pub fn request_and_solve_pow(
    node_host: &str,
    action: WirePowAction,
    uid: &str,
) -> Result<(Option<WirePowSolution>, Option<u8>), BridgeError> {
    let resp = NodeRpcClient::call(
        node_host,
        &WireNodeRpcRequest::RequestPowChallenge {
            action,
            uid: uid.to_owned(),
        },
    )?;
    match resp {
        WireNodeRpcResponse::PowChallengeIssued(challenge) => {
            if !challenge.required || challenge.difficulty_bits == 0 {
                return Ok((None, None));
            }
            let bits = challenge.difficulty_bits;
            let sol = solve_wire_pow_challenge(uid, &challenge)?;
            Ok((sol, Some(bits)))
        }
        other => Err(BridgeError::Io(format!(
            "节点 '{node_host}' 返回意外的工作量证明挑战响应: {other:?}"
        ))),
    }
}

/// Wire permanent device revocation record matching `echo_server::store::DeviceRevocationRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireDeviceRevocationRecord {
    /// Revoked device ID.
    pub device_id: String,
    /// Owning account UID.
    pub uid: String,
    /// Root-signed revocation certificate bytes.
    pub revocation_cert: Vec<u8>,
    /// Revocation timestamp in Unix ms.
    pub revoked_at: u64,
}

/// Wire registration bootstrap request matching `echo_server::store::AccountBootstrapRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireAccountBootstrapRequest {
    /// Account identity row.
    pub account: WireAccountRecord,
    /// OPAQUE verifier row.
    pub opaque: WireOpaqueRecordRow,
    /// Initial device row.
    pub initial_device: WireDeviceRecord,
    /// Initial componentized PreKeys.
    pub initial_prekeys: Vec<WirePreKeyRecord>,
    /// Optional client-encrypted recovery backup.
    pub root_key_backup: Option<WireRootKeyBackupRow>,
}

/// Mirror of `echo_server::store::StrangerRequestRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireStrangerRequestRecord {
    /// Unique request ID.
    pub request_id: String,
    /// Target recipient UID.
    pub recipient_uid: String,
    /// Sender UID.
    pub sender_uid: String,
    /// Encrypted introduction bytes.
    pub encrypted_intro: Vec<u8>,
    /// Created timestamp in ms.
    pub created_at: u64,
    /// Expiration timestamp in ms.
    pub expires_at: u64,
}

/// Mirror of `echo_server::store::WellKnownNodeDescriptor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireWellKnownNodeDescriptor {
    /// Canonical node host.
    pub node_host: String,
    /// Protocol version (`"2.2"`).
    pub protocol_version: String,
    /// Whether S2S federation is enabled.
    pub federation_enabled: bool,
    /// Whether registration requires an operator invite code.
    pub require_invite_code: bool,
    /// Registration PoW difficulty bits if enabled.
    pub registration_pow_bits: Option<u8>,
}

/// Wire RPC request matching `echo_server::server::NodeRpcRequest` 1:1.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WireNodeRpcRequest {
    /// Keepalive ping.
    Ping {
        /// Client timestamp in ms.
        ts_ms: u64,
    },
    /// Authorize a blinded delivery capability token for `queue_id`.
    MailboxAuthorize {
        /// Recipient queue identifier.
        queue_id: Vec<u8>,
        /// 32-byte delivery capability token.
        capability_token: [u8; 32],
        /// Raw session token proving queue ownership.
        #[serde(default)]
        session_token: Option<Vec<u8>>,
    },
    /// Deliver an E2EE sealed envelope to `queue_id`.
    MailboxDeliver {
        /// Recipient queue identifier.
        queue_id: Vec<u8>,
        /// 32-byte delivery capability token.
        capability_token: [u8; 32],
        /// Opaque E2EE ciphertext bytes.
        outer_ciphertext: Vec<u8>,
    },
    /// Fetch envelopes with `mailbox_seq > after_seq`.
    MailboxFetch {
        /// Recipient queue identifier.
        queue_id: Vec<u8>,
        /// Last processed monotonic sequence cursor.
        after_seq: u64,
        /// Raw session token proving queue ownership.
        #[serde(default)]
        session_token: Option<Vec<u8>>,
    },
    /// Long-poll / real-time push wait for envelopes with `mailbox_seq > after_seq`.
    MailboxWait {
        /// Recipient queue identifier.
        queue_id: Vec<u8>,
        /// Last processed monotonic sequence cursor.
        after_seq: u64,
        /// Server wait timeout in ms.
        timeout_ms: u64,
        /// Raw session token proving queue ownership.
        #[serde(default)]
        session_token: Option<Vec<u8>>,
    },
    /// Permanently purge envelopes with `mailbox_seq <= up_to_seq`.
    MailboxBatchAck {
        /// Recipient queue identifier.
        queue_id: Vec<u8>,
        /// Highest processed sequence cursor.
        up_to_seq: u64,
        /// Raw session token proving queue ownership.
        #[serde(default)]
        session_token: Option<Vec<u8>>,
    },
    /// Post an encrypted rendezvous coordinate packet (`--public-rendezvous`).
    RendezvousPost {
        /// Ephemeral rendezvous pair token.
        pair_token: [u8; 32],
        /// Encrypted coordinate payload.
        encrypted_coord: Vec<u8>,
    },
    /// Take and immediately destroy ephemeral rendezvous coordinates.
    RendezvousTake {
        /// Ephemeral rendezvous pair token.
        pair_token: [u8; 32],
    },
    /// Request a single-use Proof-of-Work challenge for registration or login.
    RequestPowChallenge {
        /// Protected action (`Register` or `Login`).
        action: WirePowAction,
        /// Exact case-sensitive federated UID.
        uid: String,
    },
    /// Atomically bootstrap account, OPAQUE verifier, device, and component PreKeys.
    AccountBootstrap {
        /// Registration payload.
        req: Box<WireAccountBootstrapRequest>,
        /// Optional initial session token hash.
        initial_session_token_hash: Option<[u8; 32]>,
        /// Optional session expiration timestamp.
        session_expires_at: Option<u64>,
        /// Proof-of-Work solution when required by the node.
        #[serde(default)]
        pow_solution: Option<WirePowSolution>,
    },
    /// Submit login Proof-of-Work and verify exact case-sensitive account existence on the node.
    VerifyLoginPow {
        /// Exact case-sensitive federated UID.
        uid: String,
        /// Proof-of-Work solution when required by the node.
        #[serde(default)]
        pow_solution: Option<WirePowSolution>,
        /// Optional active device ID requesting a refreshed session token.
        #[serde(default)]
        device_id: Option<String>,
        /// Optional `BLAKE3` session token hash to bind to `device_id`.
        #[serde(default)]
        session_token_hash: Option<[u8; 32]>,
    },
    /// Fetch account identity, OPAQUE record, and active devices.
    FetchAccount {
        /// Global federated UID.
        uid: String,
    },
    /// Fetch componentized PreKeys for a device by algorithm IDs.
    FetchComponentPreKeys {
        /// Target device ID.
        device_id: String,
        /// Requested algorithm IDs.
        alg_ids: Vec<u32>,
    },
    /// Atomically revoke a device on the node.
    RevokeDevice {
        /// Revocation record.
        revocation: WireDeviceRevocationRecord,
        /// Raw session token belonging to an active device of `revocation.uid`.
        #[serde(default)]
        session_token: Option<Vec<u8>>,
    },
    /// Step 1 of two-step server OPAQUE login (`WP-14`).
    OpaqueLoginStart {
        /// Account UID.
        uid: String,
        /// Client ephemeral X25519 public key.
        client_eph_pk: [u8; 32],
    },
    /// Step 2 of two-step server OPAQUE login (`WP-14`).
    OpaqueLoginFinish {
        /// Ephemeral KE state ID.
        ke_id: String,
        /// Client MAC proof.
        finish: OpaqueLoginFinish,
        /// Device ID to refresh session token for.
        #[serde(default)]
        device_id: Option<String>,
        /// New session token hash.
        #[serde(default)]
        session_token_hash: Option<[u8; 32]>,
    },
    /// Redeem an operator registration invite code before `AccountBootstrap` (`WP-15`).
    RedeemInviteCode {
        /// Raw invite code string.
        raw_code: String,
        /// Target UID.
        uid: String,
    },
    /// Send an opaque encrypted stranger introduction (`WP-15`).
    StrangerRequestSend {
        /// Recipient UID.
        recipient_uid: String,
        /// Sender UID.
        sender_uid: String,
        /// Opaque encrypted introduction payload.
        encrypted_intro: Vec<u8>,
    },
    /// Fetch pending stranger requests (`WP-15`).
    StrangerRequestFetch {
        /// Recipient UID.
        recipient_uid: String,
        /// Raw session token proving ownership.
        session_token: Vec<u8>,
    },
    /// Accept or reject a pending stranger request (`WP-15`).
    StrangerRequestDecision {
        /// Recipient UID.
        recipient_uid: String,
        /// Target request ID.
        request_id: String,
        /// Whether accepted.
        accept: bool,
        /// Raw session token proving ownership.
        session_token: Vec<u8>,
    },
    /// Upload an encrypted QR pairing transfer bundle into ephemeral `HotStore` (`pair:*`, 120s TTL, `WP-18`).
    QrPairingPost {
        /// Ephemeral pairing token.
        pair_token: [u8; 32],
        /// Encrypted transfer bundle bytes.
        payload: Vec<u8>,
    },
    /// Take and immediately destroy an ephemeral QR pairing transfer bundle (`WP-18`).
    QrPairingTake {
        /// Ephemeral pairing token.
        pair_token: [u8; 32],
    },
    /// Fetch `.well-known/echo-node` discovery descriptor (`WP-17`).
    FetchWellKnownNode,
    /// S2S federated account directory lookup (`WP-17`).
    FederatedFetchAccount {
        /// Calling origin domain.
        origin_domain: String,
        /// Target UID hosted on remote node.
        target_uid: String,
    },
    /// S2S federated componentized PreKeys fetch (`WP-17`).
    FederatedFetchComponentPreKeys {
        /// Calling origin domain.
        origin_domain: String,
        /// Target device ID.
        device_id: String,
        /// Multi-select algorithm IDs.
        alg_ids: Vec<u32>,
    },
    /// S2S federated mailbox delivery (`WP-17`).
    FederatedMailboxDeliver {
        /// Calling origin domain.
        origin_domain: String,
        /// Recipient queue ID.
        queue_id: Vec<u8>,
        /// Delivery capability token.
        capability_token: [u8; 32],
        /// Opaque E2EE outer ciphertext.
        outer_ciphertext: Vec<u8>,
    },
}

/// Wire RPC response matching `echo_server::server::NodeRpcResponse` 1:1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireNodeRpcResponse {
    /// Keepalive pong.
    Pong {
        /// Echoed timestamp.
        ts_ms: u64,
    },
    /// Generic success.
    Ok,
    /// Sealed delivery accepted with monotonic sequence number.
    Delivered {
        /// Server-assigned monotonic sequence cursor.
        mailbox_seq: u64,
    },
    /// Fetched offline envelopes `(mailbox_seq, outer_ciphertext)`.
    Envelopes {
        /// Ordered envelopes awaiting `MailboxBatchAck`.
        items: Vec<(u64, Vec<u8>)>,
    },
    /// Purged envelope count.
    Acked {
        /// Number of deleted envelopes.
        purged: usize,
    },
    /// Consumed rendezvous coordinates.
    Coordinates {
        /// Encrypted coordinate packets.
        coords: Vec<Vec<u8>>,
    },
    /// Issued single-use Proof-of-Work challenge.
    PowChallengeIssued(WirePowChallenge),
    /// Registration bootstrap completed.
    AccountBootstrapped {
        /// Registered account UID.
        uid: String,
    },
    /// Login Proof-of-Work and strict case-sensitive account verification succeeded.
    LoginAuthorized {
        /// Canonical UID on the node.
        uid: String,
        /// Verified PoW difficulty bits (`None` if disabled by operator).
        pow_bits: Option<u8>,
    },
    /// Account info snapshot.
    AccountInfo {
        /// Account record if registered.
        account: Option<WireAccountRecord>,
        /// OPAQUE verifier record if registered.
        opaque_record: Option<WireOpaqueRecordRow>,
        /// Active devices.
        devices: Vec<WireDeviceRecord>,
    },
    /// Componentized PreKeys snapshot.
    ComponentPreKeys {
        /// Returned PreKey rows.
        prekeys: Vec<WirePreKeyRecord>,
    },
    /// Device revoked on the node.
    DeviceRevoked {
        /// Revoked device ID.
        device_id: String,
    },
    /// Step 1 OPAQUE login challenge response (`WP-14`).
    OpaqueChallengeIssued {
        /// Ephemeral KE handle.
        ke_id: String,
        /// Server challenge.
        challenge: OpaqueLoginChallenge,
    },
    /// Step 2 OPAQUE login success (`WP-14`).
    OpaqueLoginAuthenticated {
        /// Canonical authenticated UID.
        uid: String,
    },
    /// Pending stranger contact requests (`WP-15`).
    StrangerRequests {
        /// Pending records.
        items: Vec<WireStrangerRequestRecord>,
    },
    /// Consumed ephemeral QR pairing transfer bundle (`WP-18`).
    QrPairingBundle {
        /// Encrypted transfer payload if available.
        payload: Option<Vec<u8>>,
    },
    /// Public `.well-known/echo-node` discovery descriptor (`WP-17`).
    WellKnownNode(WireWellKnownNodeDescriptor),
    /// Server-side error response.
    Error {
        /// Human-readable error message.
        message: String,
    },
}

/// Synchronous `EchoFrameV2` client for issuing production RPCs against an `echo-server` node.
#[derive(Debug, Default)]
pub struct NodeRpcClient;

impl NodeRpcClient {
    /// Executes a single `EchoFrameV2` RPC round-trip against `node_host` using default timeout.
    pub fn call(
        node_host: &str,
        req: &WireNodeRpcRequest,
    ) -> Result<WireNodeRpcResponse, BridgeError> {
        Self::call_with_timeout(node_host, req, IO_TIMEOUT)
    }

    /// Executes a single `EchoFrameV2` RPC round-trip against `node_host` with custom read/write timeout.
    pub fn call_with_timeout(
        node_host: &str,
        req: &WireNodeRpcRequest,
        io_timeout: Duration,
    ) -> Result<WireNodeRpcResponse, BridgeError> {
        let addrs = resolve_node_addrs(node_host)?;
        let mut last_err: Option<std::io::Error> = None;
        let mut connected: Option<TcpStream> = None;
        for addr in &addrs {
            match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
                Ok(stream) => {
                    connected = Some(stream);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let mut stream = connected.ok_or_else(|| {
            let err_desc = last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_owned());
            BridgeError::Io(format!(
                "无法连接 ECHO 节点 '{node_host}'（请确认 echo-server 已运行且端口可达）: {err_desc}"
            ))
        })?;

        let _ = stream.set_read_timeout(Some(io_timeout));
        let _ = stream.set_write_timeout(Some(io_timeout));
        let _ = stream.set_nodelay(true);

        let payload = serde_json::to_vec(req)
            .map_err(|e| BridgeError::Internal(format!("encode node rpc failed: {e}")))?;
        let req_stream_type = if payload.len() > MAX_CONTROL_FRAME_BYTES {
            StreamType::FileChunk
        } else {
            StreamType::Control
        };
        let out_frame = EchoFrameV2 {
            stream_type: req_stream_type,
            compression: CompressionAlgo::Zstd,
            fragmented: false,
            payload: Bytes::from(payload),
        }
        .encode()
        .map_err(|e| BridgeError::Internal(format!("encode EchoFrameV2 failed: {e}")))?;

        stream
            .write_all(&out_frame)
            .map_err(|e| BridgeError::Io(format!("发送帧到节点 '{node_host}' 失败: {e}")))?;
        stream
            .flush()
            .map_err(|e| BridgeError::Io(format!("刷新节点 '{node_host}' 缓冲失败: {e}")))?;

        let mut reassembler = FrameReassembler::default();
        let resp_payload = loop {
            let mut header = [0u8; FRAME_HEADER_LEN];
            stream
                .read_exact(&mut header)
                .map_err(|e| BridgeError::Io(format!("读取节点 '{node_host}' 响应头失败: {e}")))?;

            let resp_stream_type = StreamType::from_u8(header[4])
                .map_err(|e| BridgeError::Io(format!("无效响应流类型: {e}")))?;
            let max_resp_bytes = resp_stream_type.max_payload_bytes();
            let payload_len =
                u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
            if payload_len > max_resp_bytes {
                return Err(BridgeError::Io(format!(
                    "节点响应帧大小 {payload_len} 超出安全上限 {max_resp_bytes}"
                )));
            }

            let mut frame_buf = vec![0u8; FRAME_HEADER_LEN + payload_len];
            frame_buf[..FRAME_HEADER_LEN].copy_from_slice(&header);
            stream
                .read_exact(&mut frame_buf[FRAME_HEADER_LEN..])
                .map_err(|e| BridgeError::Io(format!("读取节点 '{node_host}' 响应体失败: {e}")))?;

            let (frame, _) = EchoFrameV2::decode(&frame_buf)
                .map_err(|e| BridgeError::Io(format!("解码节点响应帧失败: {e}")))?;
            if let Some(full) = reassembler
                .push(frame)
                .map_err(|e| BridgeError::Io(format!("重组节点分片响应失败: {e}")))?
            {
                break full;
            }
        };
        let resp: WireNodeRpcResponse = serde_json::from_slice(&resp_payload)
            .map_err(|e| BridgeError::Io(format!("解析节点 RPC 响应失败: {e}")))?;

        if let WireNodeRpcResponse::Error { message } = resp {
            return Err(BridgeError::Io(format!("节点 '{node_host}' 返回错误: {message}")));
        }
        Ok(resp)
    }
}
