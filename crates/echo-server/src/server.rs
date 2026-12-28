//! Real async `EchoFrameV2` network listener serving persisted accounts, OPAQUE records,
//! componentized PreKeys, device revocations, Sealed-Sender offline mailbox, and
//! `--public-rendezvous` stateless hole-punching over TCP and QUIC (TLS 1.3).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use echo_crypto::enclave::{csprng_bytes_32, SecretBytes32};
use echo_crypto::opaque::{
    opaque_server_challenge, opaque_server_fake_challenge, opaque_server_verify,
    OpaqueLoginChallenge, OpaqueLoginFinish, OpaqueLoginStart, OpaqueRegistrationRecord,
    OpaqueServerState,
};
use echo_proto::{
    CompressionAlgo, EchoFrameV2, StreamType, FRAME_HEADER_LEN, MAX_CONTROL_FRAME_BYTES,
};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, RecvStream, SendStream, ServerConfig, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, Semaphore};
use tracing::{info, warn};

use crate::auth::ServerError;
use crate::pow::{PowAction, PowChallenge, PowChallengeEngine, PowSolution};
use crate::rendezvous::PublicRendezvousRelay;
use crate::store::memory_hot::MemoryHotStore;
use crate::store::sqlite::SqliteStore;
use crate::store::{
    current_unix_ms, encode_hex, extract_uid_local_part, hash_invite_code, hash_session_token,
    AccountBootstrapRequest, AccountRecord, AuthStoreConfig, DeviceRecord, DeviceRevocationRecord,
    FederationConfig, HotStore, InviteCodeRecord, OpaqueRecordRow, PreKeyRecord, ServerStore,
    SessionTokenRecord, StrangerRequestRecord, WellKnownNodeDescriptor,
};

/// ALPN protocol identifier for ECHO QUIC TLS 1.3 RPC streams.
pub const ECHO_NODE_QUIC_ALPN: &[u8] = b"echo-v2";

/// Default offline mailbox envelope TTL (30 days in milliseconds).
const DEFAULT_MAILBOX_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Session token cache TTL in `HotStore` (`PLAN_v2.1.md` §6.5: 10 minutes).
const SESSION_CACHE_TTL_SECS: u64 = 600;

/// Maximum concurrent client connections accepted per node instance (anti-fd-exhaustion).
const MAX_CONCURRENT_CONNECTIONS: usize = 4096;

/// Per-frame socket read/write timeout (exceeds 25s max `MailboxWait` long-poll window).
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(35);

/// Background sweep interval for expired mailbox envelopes and session tokens.
const EXPIRY_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Maximum PreKeys accepted in a single `AccountBootstrap` request.
const MAX_BOOTSTRAP_PREKEYS: usize = 256;

/// Maximum `root_pubkey` / `certificate` byte length accepted during bootstrap.
const MAX_PUBKEY_CERT_BYTES: usize = 16_384;

/// Computes the canonical 32-byte blinded mailbox queue ID for `uid`.
pub fn compute_mailbox_queue_id(uid: &str) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.1-MAILBOX-Q|");
    h.update(uid.as_bytes());
    h.finalize().as_bytes().to_vec()
}

/// Wire RPC request carried inside `EchoFrameV2::payload`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NodeRpcRequest {
    /// Keepalive ping carrying client monotonic timestamp.
    Ping {
        /// Client timestamp in ms.
        ts_ms: u64,
    },
    /// Authorize a blinded `DeliveryCapability` token for `queue_id` (requires owner `session_token`).
    MailboxAuthorize {
        /// Recipient sub-queue identifier.
        queue_id: Vec<u8>,
        /// 32-byte blinded capability token.
        capability_token: [u8; 32],
        /// Raw session token proving queue ownership.
        #[serde(default)]
        session_token: Option<Vec<u8>>,
    },
    /// Deliver a sealed-sender encrypted envelope.
    MailboxDeliver {
        /// Recipient sub-queue identifier.
        queue_id: Vec<u8>,
        /// 32-byte blinded capability token.
        capability_token: [u8; 32],
        /// Opaque E2EE ciphertext.
        outer_ciphertext: Vec<u8>,
    },
    /// Fetch envelopes with `mailbox_seq > after_seq` (requires owner `session_token`).
    MailboxFetch {
        /// Recipient sub-queue identifier.
        queue_id: Vec<u8>,
        /// Last acknowledged cursor.
        after_seq: u64,
        /// Raw session token proving queue ownership.
        #[serde(default)]
        session_token: Option<Vec<u8>>,
    },
    /// Long-poll / real-time push wait for envelopes with `mailbox_seq > after_seq` (requires owner `session_token`).
    MailboxWait {
        /// Recipient sub-queue identifier.
        queue_id: Vec<u8>,
        /// Last acknowledged cursor.
        after_seq: u64,
        /// Maximum server wait duration in milliseconds (clamped to 25_000 ms).
        timeout_ms: u64,
        /// Raw session token proving queue ownership.
        #[serde(default)]
        session_token: Option<Vec<u8>>,
    },
    /// Permanently purge envelopes with `mailbox_seq <= up_to_seq` (requires owner `session_token`).
    MailboxBatchAck {
        /// Recipient sub-queue identifier.
        queue_id: Vec<u8>,
        /// Highest delivered sequence number.
        up_to_seq: u64,
        /// Raw session token proving queue ownership.
        #[serde(default)]
        session_token: Option<Vec<u8>>,
    },
    /// Post an encrypted hole-punching coordinate packet (`--public-rendezvous`).
    RendezvousPost {
        /// Ephemeral rendezvous pair token.
        pair_token: [u8; 32],
        /// Encrypted coordinate payload (`<= 2 KiB`).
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
        action: PowAction,
        /// Exact case-sensitive federated UID being registered or authenticated.
        uid: String,
    },
    /// Atomically bootstrap an account, OPAQUE record, initial device, PreKeys, and optional backup.
    AccountBootstrap {
        /// Atomic registration payload.
        req: Box<AccountBootstrapRequest>,
        /// Optional initial hashed session token (`BLAKE3(raw_token)`).
        initial_session_token_hash: Option<[u8; 32]>,
        /// Optional expiration timestamp in Unix ms for the initial session token.
        session_expires_at: Option<u64>,
        /// Proof-of-Work solution required when the node enables `registration_pow`.
        #[serde(default)]
        pow_solution: Option<PowSolution>,
    },
    /// Submit login Proof-of-Work, verify exact case-sensitive account existence, and optionally rotate session token.
    VerifyLoginPow {
        /// Exact case-sensitive federated UID being logged in.
        uid: String,
        /// Proof-of-Work solution required when the node enables `login_pow`.
        #[serde(default)]
        pow_solution: Option<PowSolution>,
        /// Optional active device ID requesting a refreshed session token.
        #[serde(default)]
        device_id: Option<String>,
        /// Optional `BLAKE3(raw_token)` session token hash to bind to `device_id`.
        #[serde(default)]
        session_token_hash: Option<[u8; 32]>,
    },
    /// Fetch persisted public account identity and active devices (never exposes `opaque_record`).
    FetchAccount {
        /// Global federated UID (`uid@node_host`).
        uid: String,
    },
    /// Atomically fetch/pop componentized PreKeys for a device by algorithm ID list.
    FetchComponentPreKeys {
        /// Target device ID.
        device_id: String,
        /// Multi-select algorithm IDs to fetch.
        alg_ids: Vec<u32>,
    },
    /// Atomically revoke a device in cold storage, invalidate caches, and broadcast Pub/Sub.
    RevokeDevice {
        /// Root-signed revocation record.
        revocation: DeviceRevocationRecord,
        /// Raw session token belonging to an active device of `revocation.uid`.
        #[serde(default)]
        session_token: Option<Vec<u8>>,
    },
    /// Verify a hashed session token via `HotStore` cache-aside with cold `ServerStore` fallback.
    VerifySessionToken {
        /// 32-byte `BLAKE3` hash of the presented session token.
        token_hash: [u8; 32],
        /// Deprecated client timestamp (ignored if behind server clock; server enforces `current_unix_ms()`).
        #[serde(default)]
        now_ms: u64,
    },
    /// Step 1 of two-step zero-knowledge OPAQUE login (`WP-14`): returns a challenge (or blinded
    /// anti-enumeration fake challenge for unknown accounts) and stores sealed KE state in `HotStore` (60s TTL).
    OpaqueLoginStart {
        /// Account identifier (`uid@node_host`).
        uid: String,
        /// Client ephemeral X25519 public key.
        client_eph_pk: [u8; 32],
    },
    /// Step 2 of two-step zero-knowledge OPAQUE login (`WP-14`): verifies client MAC in constant time,
    /// burns the ephemeral KE state, and optionally issues a fresh session token for `device_id`.
    OpaqueLoginFinish {
        /// Ephemeral key-exchange handle returned by `OpaqueLoginStart`.
        ke_id: String,
        /// Client zero-knowledge proof.
        finish: OpaqueLoginFinish,
        /// Optional device ID to bind `session_token_hash` upon authentication success.
        #[serde(default)]
        device_id: Option<String>,
        /// Optional `BLAKE3(raw_token)` to persist upon authentication success.
        #[serde(default)]
        session_token_hash: Option<[u8; 32]>,
    },
    /// Redeem an operator-issued registration invite code before `AccountBootstrap` (`WP-15`).
    RedeemInviteCode {
        /// Raw invite code provided out-of-band by the node operator.
        raw_code: String,
        /// Target UID that will call `AccountBootstrap` within 5 minutes.
        uid: String,
    },
    /// Send an opaque encrypted stranger contact introduction into recipient's `StrangerRequestBox` (`WP-15`).
    StrangerRequestSend {
        /// Target recipient UID.
        recipient_uid: String,
        /// Sender UID.
        sender_uid: String,
        /// Opaque E2EE encrypted intro payload (<= 4 KiB).
        encrypted_intro: Vec<u8>,
    },
    /// Fetch pending stranger requests for the authenticated account owner (`WP-15`).
    StrangerRequestFetch {
        /// Recipient UID (must match `session_token` owner).
        recipient_uid: String,
        /// Raw session token proving account ownership.
        session_token: Vec<u8>,
    },
    /// Accept or reject (delete) a pending stranger request (`WP-15`).
    StrangerRequestDecision {
        /// Recipient UID (must match `session_token` owner).
        recipient_uid: String,
        /// Target request ID.
        request_id: String,
        /// `true` = accepted, `false` = rejected (either deletes pending box entry).
        accept: bool,
        /// Raw session token proving account ownership.
        session_token: Vec<u8>,
    },
    /// Upload an encrypted QR pairing transfer bundle into ephemeral `HotStore` (`pair:*`, 120s TTL, <= 512 KiB, `WP-18`).
    QrPairingPost {
        /// Ephemeral pairing token (`BLAKE3("ECHO-v2.2-PAIR|" || pair_id)`).
        pair_token: [u8; 32],
        /// Encrypted `QrPairingTransfer` envelope bytes.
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
        /// Calling node's canonical domain name.
        origin_domain: String,
        /// Target user ID hosted on this node.
        target_uid: String,
    },
    /// S2S federated componentized PreKey fetch (`WP-17`).
    FederatedFetchComponentPreKeys {
        /// Calling node's canonical domain name.
        origin_domain: String,
        /// Target device ID hosted on this node.
        device_id: String,
        /// Multi-select algorithm IDs to fetch.
        alg_ids: Vec<u32>,
    },
    /// S2S federated sealed-sender offline mailbox delivery (`WP-17`).
    FederatedMailboxDeliver {
        /// Calling node's canonical domain name.
        origin_domain: String,
        /// Recipient sub-queue identifier.
        queue_id: Vec<u8>,
        /// 32-byte blinded capability token.
        capability_token: [u8; 32],
        /// Opaque E2EE ciphertext.
        outer_ciphertext: Vec<u8>,
    },
}

/// Wire RPC response carried inside `EchoFrameV2::payload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeRpcResponse {
    /// Keepalive pong.
    Pong {
        /// Echoed client timestamp in ms.
        ts_ms: u64,
    },
    /// Generic success.
    Ok,
    /// Sealed delivery accepted with monotonic `mailbox_seq`.
    Delivered {
        /// Assigned monotonic sequence cursor.
        mailbox_seq: u64,
    },
    /// Fetched offline envelopes `(mailbox_seq, outer_ciphertext)`.
    Envelopes {
        /// Ordered envelopes awaiting `BatchAck`.
        items: Vec<(u64, Vec<u8>)>,
    },
    /// Number of envelopes purged by `BatchAck`.
    Acked {
        /// Purged envelope count.
        purged: usize,
    },
    /// Consumed rendezvous coordinates.
    Coordinates {
        /// Encrypted coordinate packets.
        coords: Vec<Vec<u8>>,
    },
    /// Issued single-use Proof-of-Work challenge (or `required: false` if disabled by operator).
    PowChallengeIssued(PowChallenge),
    /// Account bootstrap completed in a single cold-store transaction.
    AccountBootstrapped {
        /// Registered account UID.
        uid: String,
    },
    /// Login Proof-of-Work and exact case-sensitive node account verification succeeded.
    LoginAuthorized {
        /// Canonical registered UID on this node.
        uid: String,
        /// Verified PoW difficulty bits (`None` if disabled by node operator).
        pow_bits: Option<u8>,
    },
    /// Persisted public account and active devices snapshot (`opaque_record` is strictly redacted).
    AccountInfo {
        /// Account record if registered.
        account: Option<AccountRecord>,
        /// Always `None` on unauthenticated public directory fetches to protect OPAQUE verifiers.
        opaque_record: Option<OpaqueRecordRow>,
        /// Active (non-revoked) devices for the account.
        devices: Vec<DeviceRecord>,
    },
    /// Componentized PreKeys assembled for the requested `alg_ids`.
    ComponentPreKeys {
        /// Popped one-time or fallback reusable PreKeys.
        prekeys: Vec<PreKeyRecord>,
    },
    /// Device revoked atomically and broadcast via `chan:revocation`.
    DeviceRevoked {
        /// Revoked device ID.
        device_id: String,
    },
    /// Session token verification result.
    SessionValid {
        /// Whether the session token is valid, unexpired, and belongs to a non-revoked device.
        valid: bool,
        /// Owning device ID if valid.
        device_id: Option<String>,
    },
    /// Step 1 OPAQUE login challenge response (`WP-14`).
    OpaqueChallengeIssued {
        /// Single-use ephemeral KE state handle (60s TTL in `HotStore`).
        ke_id: String,
        /// Real or blinded anti-enumeration challenge.
        challenge: OpaqueLoginChallenge,
    },
    /// Step 2 OPAQUE login authenticated response (`WP-14`).
    OpaqueLoginAuthenticated {
        /// Canonical authenticated account UID.
        uid: String,
    },
    /// Pending opaque stranger contact requests (`WP-15`).
    StrangerRequests {
        /// Queued stranger introductions awaiting owner decision.
        items: Vec<StrangerRequestRecord>,
    },
    /// Consumed ephemeral QR pairing transfer bundle (`WP-18`).
    QrPairingBundle {
        /// Encrypted transfer payload if available (`None` if not yet uploaded or already consumed).
        payload: Option<Vec<u8>>,
    },
    /// Public `.well-known/echo-node` discovery descriptor (`WP-17`).
    WellKnownNode(WellKnownNodeDescriptor),
    /// Error response.
    Error {
        /// Human-readable error detail.
        message: String,
    },
}

/// Shared runtime state for `echo-server` wiring cold [`ServerStore`] and hot [`HotStore`].
#[derive(Debug)]
pub struct NodeServerState {
    /// Whether running in stateless `--public-rendezvous` mode only.
    pub public_rendezvous_only: bool,
    /// Cold persistent store (`SQLite` or `MariaDB`).
    pub store: Arc<dyn ServerStore>,
    /// Hot TTL / rate-limit / revocation Pub/Sub store (`MemoryHotStore` or `RedisHotStore`).
    pub hot: Arc<dyn HotStore>,
    /// Stateless hole-punching coordinate relay.
    pub rendezvous: Mutex<PublicRendezvousRelay>,
    /// Per-queue async notifiers waking only `MailboxWait` callers on the target `queue_id`.
    pub queue_notifiers: std::sync::Mutex<HashMap<Vec<u8>, Arc<Notify>>>,
    /// Operator-configurable Proof-of-Work challenge issuer & single-use verifier.
    pub pow: PowChallengeEngine,
    /// Auth policy snapshot (e.g. `require_invite_code`).
    pub auth_config: AuthStoreConfig,
    /// Cross-node S2S federation policy (`WP-17`).
    pub federation: FederationConfig,
    /// Per-node ephemeral 32-byte key sealing OPAQUE KE state into `HotStore` (`WP-14`).
    pub opaque_ke_key: SecretBytes32,
    /// Operator invite codes keyed by `hash_invite_code(raw)` (`WP-15`).
    pub invite_codes: std::sync::Mutex<HashMap<[u8; 32], InviteCodeRecord>>,
    /// Persistent-style `StrangerRequestBox` keyed by `recipient_uid` (`WP-15`).
    pub stranger_box: std::sync::Mutex<HashMap<String, Vec<StrangerRequestRecord>>>,
}

impl NodeServerState {
    /// Creates a new shared server state backed by an in-memory SQLite store and in-memory `HotStore`.
    pub fn new(public_rendezvous_only: bool) -> Result<Arc<Self>, ServerError> {
        let store: Arc<dyn ServerStore> = Arc::new(SqliteStore::open_in_memory()?);
        let hot: Arc<dyn HotStore> = Arc::new(MemoryHotStore::new());
        Ok(Self::with_stores(public_rendezvous_only, store, hot))
    }

    /// Creates a new shared server state with explicit cold [`ServerStore`] and hot [`HotStore`],
    /// using default [`AuthStoreConfig`] (`registration_pow = "auto"`, `login_pow = "auto"`).
    pub fn with_stores(
        public_rendezvous_only: bool,
        store: Arc<dyn ServerStore>,
        hot: Arc<dyn HotStore>,
    ) -> Arc<Self> {
        Self::with_stores_and_auth(public_rendezvous_only, store, hot, AuthStoreConfig::default())
    }

    /// Creates a new shared server state with explicit cold [`ServerStore`], hot [`HotStore`],
    /// and operator-configured [`AuthStoreConfig`].
    pub fn with_stores_and_auth(
        public_rendezvous_only: bool,
        store: Arc<dyn ServerStore>,
        hot: Arc<dyn HotStore>,
        auth_config: AuthStoreConfig,
    ) -> Arc<Self> {
        Self::with_full_config(
            public_rendezvous_only,
            store,
            hot,
            auth_config,
            FederationConfig::default(),
        )
    }

    /// Creates a new shared server state with explicit cold/hot stores, auth config, and S2S
    /// [`FederationConfig`] (`WP-17`).
    pub fn with_full_config(
        public_rendezvous_only: bool,
        store: Arc<dyn ServerStore>,
        hot: Arc<dyn HotStore>,
        auth_config: AuthStoreConfig,
        federation: FederationConfig,
    ) -> Arc<Self> {
        let opaque_ke_key = csprng_bytes_32().unwrap_or_else(|_| SecretBytes32([0x5Au8; 32]));
        Arc::new(Self {
            public_rendezvous_only,
            store,
            hot,
            rendezvous: Mutex::new(PublicRendezvousRelay::default()),
            queue_notifiers: std::sync::Mutex::new(HashMap::new()),
            pow: PowChallengeEngine::new(auth_config.clone()),
            auth_config,
            federation,
            opaque_ke_key,
            invite_codes: std::sync::Mutex::new(HashMap::new()),
            stranger_box: std::sync::Mutex::new(HashMap::new()),
        })
    }

    /// Issues an operator registration invite code (returns raw code string; stores ONLY its BLAKE3 hash).
    pub fn create_invite_code(
        &self,
        label: impl Into<String>,
        max_uses: u32,
        ttl_ms: Option<u64>,
    ) -> Result<String, ServerError> {
        let raw_bytes = csprng_bytes_32()?;
        let raw_code = format!("ECHO-INV-{}", &encode_hex(raw_bytes.as_bytes())[..24]);
        let now = current_unix_ms();
        let rec = InviteCodeRecord {
            code_hash: hash_invite_code(&raw_code),
            label: label.into(),
            max_uses: max_uses.max(1),
            uses: 0,
            revoked: false,
            created_at: now,
            expires_at: ttl_ms.map(|d| now.saturating_add(d)),
        };
        let Ok(mut map) = self.invite_codes.lock() else {
            return Err(ServerError::Storage("invite_codes lock poisoned".into()));
        };
        map.insert(rec.code_hash, rec);
        Ok(raw_code)
    }

    /// Revokes an existing invite code by its raw code string.
    pub fn revoke_invite_code(&self, raw_code: &str) -> Result<bool, ServerError> {
        let h = hash_invite_code(raw_code);
        let Ok(mut map) = self.invite_codes.lock() else {
            return Err(ServerError::Storage("invite_codes lock poisoned".into()));
        };
        if let Some(rec) = map.get_mut(&h) {
            rec.revoked = true;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn notifier_for_queue(&self, queue_id: &[u8]) -> Arc<Notify> {
        let Ok(mut map) = self.queue_notifiers.lock() else {
            return Arc::new(Notify::new());
        };
        if map.len() >= 16_384 {
            map.retain(|_, n| Arc::strong_count(n) > 1);
        }
        Arc::clone(
            map.entry(queue_id.to_vec())
                .or_insert_with(|| Arc::new(Notify::new())),
        )
    }

    fn notify_queue(&self, queue_id: &[u8]) {
        if let Ok(map) = self.queue_notifiers.lock() {
            if let Some(n) = map.get(queue_id) {
                n.notify_waiters();
            }
        }
    }
}

fn spawn_expiry_sweeper(state: Arc<NodeServerState>) {
    if state.public_rendezvous_only {
        return;
    }
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(EXPIRY_SWEEP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let st = Arc::clone(&state);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = st.store.purge_expired(current_unix_ms());
            })
            .await;
        }
    });
}

/// Binds a real async `TcpListener` on `addr` using default in-memory persistence.
pub async fn bind_node_server(
    addr: SocketAddr,
    public_rendezvous_only: bool,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), ServerError> {
    let state = NodeServerState::new(public_rendezvous_only)?;
    bind_node_server_with_state(addr, state).await
}

/// Binds a real async `TcpListener` on `addr` using an explicitly configured [`NodeServerState`].
pub async fn bind_node_server_with_state(
    addr: SocketAddr,
    state: Arc<NodeServerState>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), ServerError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| ServerError::InvalidRequest(format!("bind {addr} failed: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| ServerError::InvalidRequest(format!("local_addr failed: {e}")))?;

    info!(
        "echo-server listening on {local_addr} (public_rendezvous_only={}, store={}, registration_pow={}({}b), login_pow={}({}b))",
        state.public_rendezvous_only,
        state.store.backend_name(),
        state.pow.config().registration_pow,
        state.pow.config().effective_registration_pow_bits(),
        state.pow.config().login_pow,
        state.pow.config().effective_login_pow_bits(),
    );

    spawn_expiry_sweeper(Arc::clone(&state));
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                        warn!("rejecting connection {peer}: max concurrent connections reached");
                        continue;
                    };
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(e) = handle_connection(stream, st).await {
                            warn!("connection {peer} closed: {e}");
                        }
                    });
                }
                Err(e) => {
                    warn!("accept error: {e}");
                    break;
                }
            }
        }
    });

    Ok((local_addr, handle))
}

/// Binds a real `quinn` QUIC (TLS 1.3) node listener on `addr` serving `EchoFrameV2` RPCs.
pub async fn bind_node_quic_server_with_state(
    addr: SocketAddr,
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
    state: Arc<NodeServerState>,
) -> Result<(SocketAddr, Endpoint, tokio::task::JoinHandle<()>), ServerError> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ServerError::InvalidRequest(format!("tls13 server builder: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| ServerError::InvalidRequest(format!("invalid server cert/key: {e}")))?;
    tls_cfg.alpn_protocols = vec![ECHO_NODE_QUIC_ALPN.to_vec()];

    let quic_crypto = QuicServerConfig::try_from(tls_cfg)
        .map_err(|e| ServerError::InvalidRequest(format!("quinn server config: {e}")))?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    server_cfg.transport_config(Arc::new(transport));

    let endpoint = Endpoint::server(server_cfg, addr)
        .map_err(|e| ServerError::InvalidRequest(format!("bind quic {addr} failed: {e}")))?;
    let local_addr = endpoint
        .local_addr()
        .map_err(|e| ServerError::InvalidRequest(format!("quic local_addr failed: {e}")))?;

    spawn_expiry_sweeper(Arc::clone(&state));
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let ep_clone = endpoint.clone();

    let handle = tokio::spawn(async move {
        while let Some(incoming) = ep_clone.accept().await {
            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                continue;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(conn) = incoming.await {
                    while let Ok((send, recv)) = conn.accept_bi().await {
                        let st_bi = Arc::clone(&st);
                        tokio::spawn(async move {
                            let _ = handle_quic_bi_stream(send, recv, st_bi).await;
                        });
                    }
                }
            });
        }
    });

    Ok((local_addr, endpoint, handle))
}

async fn handle_quic_bi_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    state: Arc<NodeServerState>,
) -> Result<(), ServerError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match tokio::time::timeout(CONNECTION_IO_TIMEOUT, recv.read_exact(&mut header)).await {
        Ok(Ok(())) => {}
        _ => return Ok(()),
    }
    let stream_type = StreamType::from_u8(header[4])
        .map_err(|e| ServerError::InvalidRequest(format!("invalid stream type: {e}")))?;
    let max_frame_bytes = stream_type.max_payload_bytes();
    let payload_len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if payload_len > max_frame_bytes {
        return Err(ServerError::QuotaExceeded(format!(
            "frame payload {payload_len} exceeds {max_frame_bytes}"
        )));
    }
    let mut frame_buf = vec![0u8; FRAME_HEADER_LEN + payload_len];
    frame_buf[..FRAME_HEADER_LEN].copy_from_slice(&header);
    tokio::time::timeout(
        CONNECTION_IO_TIMEOUT,
        recv.read_exact(&mut frame_buf[FRAME_HEADER_LEN..]),
    )
    .await
    .map_err(|_| ServerError::InvalidRequest("quic read payload timeout".into()))?
    .map_err(|e| ServerError::InvalidRequest(format!("quic read payload: {e}")))?;

    let out_frame = process_raw_frame(&frame_buf, Arc::clone(&state)).await?;
    tokio::time::timeout(CONNECTION_IO_TIMEOUT, send.write_all(&out_frame))
        .await
        .map_err(|_| ServerError::InvalidRequest("quic write timeout".into()))?
        .map_err(|e| ServerError::InvalidRequest(format!("quic write frame: {e}")))?;
    let _ = send.finish();
    Ok(())
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<NodeServerState>,
) -> Result<(), ServerError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    loop {
        match tokio::time::timeout(CONNECTION_IO_TIMEOUT, stream.read_exact(&mut header)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => return Err(ServerError::InvalidRequest(format!("read header: {e}"))),
            Err(_) => return Ok(()),
        }

        let stream_type = StreamType::from_u8(header[4])
            .map_err(|e| ServerError::InvalidRequest(format!("invalid stream type: {e}")))?;
        let max_frame_bytes = stream_type.max_payload_bytes();
        let payload_len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
        if payload_len > max_frame_bytes {
            return Err(ServerError::QuotaExceeded(format!(
                "frame payload {payload_len} exceeds {max_frame_bytes}"
            )));
        }

        let mut frame_buf = vec![0u8; FRAME_HEADER_LEN + payload_len];
        frame_buf[..FRAME_HEADER_LEN].copy_from_slice(&header);
        tokio::time::timeout(
            CONNECTION_IO_TIMEOUT,
            stream.read_exact(&mut frame_buf[FRAME_HEADER_LEN..]),
        )
        .await
        .map_err(|_| ServerError::InvalidRequest("read payload timeout".into()))?
        .map_err(|e| ServerError::InvalidRequest(format!("read payload: {e}")))?;

        let out_frame = process_raw_frame(&frame_buf, Arc::clone(&state)).await?;
        tokio::time::timeout(CONNECTION_IO_TIMEOUT, stream.write_all(&out_frame))
            .await
            .map_err(|_| ServerError::InvalidRequest("write frame timeout".into()))?
            .map_err(|e| ServerError::InvalidRequest(format!("write frame: {e}")))?;
    }
}

async fn process_raw_frame(
    frame_buf: &[u8],
    state: Arc<NodeServerState>,
) -> Result<Bytes, ServerError> {
    let (frame, _) = EchoFrameV2::decode(frame_buf)
        .map_err(|e| ServerError::InvalidRequest(format!("decode frame: {e}")))?;
    let req: NodeRpcRequest = serde_json::from_slice(&frame.payload)
        .map_err(|e| ServerError::InvalidRequest(format!("decode rpc: {e}")))?;

    let resp = dispatch_rpc_shared(req, state).await;
    let resp_bytes = serde_json::to_vec(&resp)
        .map_err(|e| ServerError::InvalidRequest(format!("encode rpc: {e}")))?;
    let resp_stream_type = if resp_bytes.len() > MAX_CONTROL_FRAME_BYTES {
        StreamType::FileChunk
    } else {
        StreamType::Control
    };
    EchoFrameV2 {
        stream_type: resp_stream_type,
        compression: CompressionAlgo::Zstd,
        fragmented: false,
        payload: Bytes::from(resp_bytes),
    }
    .encode()
    .map_err(|e| ServerError::InvalidRequest(format!("encode frame: {e}")))
}

/// Caps a single `MailboxFetch`/`MailboxWait` response batch so JSON-encoded `EchoFrameV2`
/// `FileChunk` frames stay strictly below `1 MiB` even for multi-chunk large file transfers.
fn cap_envelope_batch(envs: Vec<crate::store::MailboxEnvelopeRecord>) -> Vec<(u64, Vec<u8>)> {
    const MAX_RAW_BATCH_BYTES: usize = 200 * 1024;
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    for env in envs {
        let len = env.outer_ciphertext.len();
        if !out.is_empty() && total_bytes.saturating_add(len) > MAX_RAW_BATCH_BYTES {
            break;
        }
        total_bytes = total_bytes.saturating_add(len);
        out.push((env.mailbox_seq, env.outer_ciphertext));
    }
    out
}

fn check_rpc_rate_limit(
    state: &NodeServerState,
    scope: &str,
    key: &str,
    max_requests: u32,
    window_secs: u64,
) -> Result<(), ServerError> {
    // Graceful degradation if cache Redis is temporarily offline, enforce strictly when available.
    match state.hot.check_rate_limit(scope, key, max_requests, window_secs) {
        Ok(true) | Err(_) => Ok(()),
        Ok(false) => Err(ServerError::QuotaExceeded(format!(
            "rate limit exceeded for '{scope}'"
        ))),
    }
}

fn authenticate_session_owner(
    state: &NodeServerState,
    session_token: Option<Vec<u8>>,
) -> Result<(String, String), ServerError> {
    let raw_token = session_token.ok_or_else(|| {
        ServerError::Unauthorized("missing session_token for protected RPC".into())
    })?;
    if raw_token.is_empty() || raw_token.len() > 256 {
        return Err(ServerError::Unauthorized("invalid session_token length".into()));
    }
    let token_hash = hash_session_token(&raw_token);
    let now = current_unix_ms();
    let device_id = match verify_session_token_cache_aside(state, &token_hash, now) {
        NodeRpcResponse::SessionValid {
            valid: true,
            device_id: Some(dev),
        } => dev,
        _ => {
            return Err(ServerError::Unauthorized(
                "invalid, expired, or revoked session_token".into(),
            ));
        }
    };
    let owner_uid = state.store.get_device_uid(&device_id)?.ok_or_else(|| {
        ServerError::Unauthorized("session device not found or already revoked".into())
    })?;
    Ok((owner_uid, device_id))
}

fn authorize_mailbox_queue_owner(
    state: &NodeServerState,
    queue_id: &[u8],
    session_token: Option<Vec<u8>>,
) -> Result<String, ServerError> {
    let (owner_uid, _) = authenticate_session_owner(state, session_token)?;
    let expected_full = compute_mailbox_queue_id(&owner_uid);
    let local_part = extract_uid_local_part(&owner_uid).unwrap_or(owner_uid.as_str());
    let expected_local = compute_mailbox_queue_id(local_part);
    if queue_id != expected_full.as_slice() && queue_id != expected_local.as_slice() {
        return Err(ServerError::Unauthorized(
            "session_token account does not own target mailbox queue".into(),
        ));
    }
    Ok(owner_uid)
}

async fn dispatch_rpc_shared(req: NodeRpcRequest, state: Arc<NodeServerState>) -> NodeRpcResponse {
    if matches!(req, NodeRpcRequest::MailboxWait { .. }) {
        return dispatch_rpc(req, &state).await;
    }
    if matches!(
        req,
        NodeRpcRequest::Ping { .. }
            | NodeRpcRequest::RendezvousPost { .. }
            | NodeRpcRequest::RendezvousTake { .. }
    ) {
        return dispatch_rpc(req, &state).await;
    }
    // Offload synchronous store/crypto work onto Tokio's blocking pool so async I/O never stalls.
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || handle.block_on(dispatch_rpc(req, &state)))
        .await
        .unwrap_or_else(|e| NodeRpcResponse::Error {
            message: format!("rpc worker task failed: {e}"),
        })
}

/// Dispatches a single [`NodeRpcRequest`] against the configured [`NodeServerState`].
pub async fn dispatch_rpc(req: NodeRpcRequest, state: &NodeServerState) -> NodeRpcResponse {
    match req {
        NodeRpcRequest::Ping { ts_ms } => NodeRpcResponse::Pong { ts_ms },
        NodeRpcRequest::RendezvousPost {
            pair_token,
            encrypted_coord,
        } => {
            if let Err(e) = check_rpc_rate_limit(
                state,
                "rdv_post",
                &encode_hex(&pair_token),
                30,
                60,
            ) {
                return NodeRpcResponse::Error {
                    message: e.to_string(),
                };
            }
            let mut r = state.rendezvous.lock().await;
            match r.post_coordinate(pair_token, encrypted_coord) {
                Ok(()) => NodeRpcResponse::Ok,
                Err(e) => NodeRpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        NodeRpcRequest::RendezvousTake { pair_token } => {
            let mut r = state.rendezvous.lock().await;
            NodeRpcResponse::Coordinates {
                coords: r.take_coordinates(&pair_token),
            }
        }
        other => {
            if state.public_rendezvous_only {
                return NodeRpcResponse::Error {
                    message: "node is running in --public-rendezvous stateless mode only".into(),
                };
            }
            match other {
                NodeRpcRequest::MailboxAuthorize {
                    queue_id,
                    capability_token,
                    session_token,
                } => {
                    let owner_uid =
                        match authorize_mailbox_queue_owner(state, &queue_id, session_token) {
                            Ok(uid) => uid,
                            Err(e) => {
                                return NodeRpcResponse::Error {
                                    message: e.to_string(),
                                };
                            }
                        };
                    match state
                        .store
                        .mailbox_authorize_cap(&queue_id, &owner_uid, capability_token)
                    {
                        Ok(()) => NodeRpcResponse::Ok,
                        Err(e) => NodeRpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                NodeRpcRequest::MailboxDeliver {
                    queue_id,
                    capability_token,
                    outer_ciphertext,
                } => {
                    if let Err(e) = check_rpc_rate_limit(
                        state,
                        "mailbox_deliver",
                        &encode_hex(&queue_id),
                        600,
                        60,
                    ) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    let expire_at = current_unix_ms().saturating_add(DEFAULT_MAILBOX_TTL_MS);
                    match state.store.mailbox_deliver_idempotent(
                        &queue_id,
                        &capability_token,
                        outer_ciphertext,
                        expire_at,
                    ) {
                        Ok(mailbox_seq) => {
                            state.notify_queue(&queue_id);
                            NodeRpcResponse::Delivered { mailbox_seq }
                        }
                        Err(e) => NodeRpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                NodeRpcRequest::MailboxFetch {
                    queue_id,
                    after_seq,
                    session_token,
                } => {
                    if let Err(e) = authorize_mailbox_queue_owner(state, &queue_id, session_token) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    match state.store.mailbox_fetch_since(&queue_id, after_seq) {
                        Ok(envs) => NodeRpcResponse::Envelopes {
                            items: cap_envelope_batch(envs),
                        },
                        Err(e) => NodeRpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                NodeRpcRequest::MailboxWait {
                    queue_id,
                    after_seq,
                    timeout_ms,
                    session_token,
                } => {
                    if let Err(e) = authorize_mailbox_queue_owner(state, &queue_id, session_token) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    let notify = state.notifier_for_queue(&queue_id);
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();

                    match state.store.mailbox_fetch_since(&queue_id, after_seq) {
                        Ok(envs) if !envs.is_empty() => {
                            return NodeRpcResponse::Envelopes {
                                items: cap_envelope_batch(envs),
                            };
                        }
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                        Ok(_) => {}
                    }
                    let wait_dur = Duration::from_millis(timeout_ms.clamp(200, 25_000));
                    let _ = tokio::time::timeout(wait_dur, notified).await;

                    match state.store.mailbox_fetch_since(&queue_id, after_seq) {
                        Ok(envs) => NodeRpcResponse::Envelopes {
                            items: cap_envelope_batch(envs),
                        },
                        Err(e) => NodeRpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                NodeRpcRequest::MailboxBatchAck {
                    queue_id,
                    up_to_seq,
                    session_token,
                } => {
                    if let Err(e) = authorize_mailbox_queue_owner(state, &queue_id, session_token) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    match state.store.mailbox_batch_ack(&queue_id, up_to_seq) {
                        Ok(purged) => NodeRpcResponse::Acked { purged },
                        Err(e) => NodeRpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                NodeRpcRequest::RequestPowChallenge { action, uid } => {
                    if let Err(e) = check_rpc_rate_limit(state, "pow_req", &uid, 60, 60) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    match state
                        .pow
                        .issue_challenge_in_hot(state.hot.as_ref(), action, &uid)
                    {
                        Ok(challenge) => NodeRpcResponse::PowChallengeIssued(challenge),
                        Err(e) => NodeRpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                NodeRpcRequest::AccountBootstrap {
                    req,
                    initial_session_token_hash,
                    session_expires_at,
                    pow_solution,
                } => {
                    let uid = req.account.uid.clone();
                    if let Err(e) = check_rpc_rate_limit(state, "register", &uid, 20, 60) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    if req.account.root_pubkey.is_empty()
                        || req.account.root_pubkey.len() > MAX_PUBKEY_CERT_BYTES
                        || req.initial_device.certificate.is_empty()
                        || req.initial_device.certificate.len() > MAX_PUBKEY_CERT_BYTES
                        || req.initial_device.uid != uid
                        || req.initial_prekeys.len() > MAX_BOOTSTRAP_PREKEYS
                    {
                        return NodeRpcResponse::Error {
                            message: ServerError::InvalidRequest(
                                "invalid AccountBootstrap device certificate, pubkey size, or prekey count"
                                    .into(),
                            )
                            .to_string(),
                        };
                    }
                    let device_id = req.initial_device.device_id.clone();
                    let created_at = req.account.created_at;
                    let pow_res = state
                        .pow
                        .verify_and_consume_in_hot(
                            state.hot.as_ref(),
                            PowAction::Register,
                            &uid,
                            pow_solution.as_ref(),
                        )
                        .or_else(|_| {
                            state.pow.verify_and_consume(
                                PowAction::Register,
                                &uid,
                                pow_solution.as_ref(),
                            )
                        });
                    if let Err(e) = pow_res {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    if state.auth_config.require_invite_code {
                        let ticket_key = format!("invticket:{uid}");
                        match state.hot.take_ephemeral(&ticket_key) {
                            Ok(Some(_)) => {}
                            _ => {
                                return NodeRpcResponse::Error {
                                    message: ServerError::Unauthorized(
                                        "registration requires redeeming a valid operator invite code first"
                                            .into(),
                                    )
                                    .to_string(),
                                };
                            }
                        }
                    }
                    if let Err(e) = state.store.register_account_bootstrap(*req) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    if let Some(token_hash) = initial_session_token_hash {
                        let max_exp = current_unix_ms().saturating_add(DEFAULT_MAILBOX_TTL_MS);
                        let expires_at = session_expires_at
                            .map(|exp| exp.min(max_exp))
                            .unwrap_or(max_exp);
                        if let Err(e) = state.store.store_session_token_hash(SessionTokenRecord {
                            token_hash,
                            device_id,
                            expires_at,
                        }) {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    }
                    let _ = state
                        .store
                        .append_audit_event(&uid, "account_registered", None, created_at);
                    NodeRpcResponse::AccountBootstrapped { uid }
                }
                NodeRpcRequest::VerifyLoginPow {
                    uid,
                    pow_solution,
                    device_id,
                    session_token_hash,
                } => {
                    if let Err(e) = check_rpc_rate_limit(state, "login", &uid, 30, 60) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    let pow_bits = match state
                        .pow
                        .verify_and_consume_in_hot(
                            state.hot.as_ref(),
                            PowAction::Login,
                            &uid,
                            pow_solution.as_ref(),
                        )
                        .or_else(|_| {
                            state
                                .pow
                                .verify_and_consume(PowAction::Login, &uid, pow_solution.as_ref())
                        }) {
                        Ok(bits) => bits,
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    let account = match resolve_account_strict_case(state, &uid) {
                        Ok(Some(acc)) => acc,
                        Ok(None) => {
                            return NodeRpcResponse::Error {
                                message: ServerError::Unauthorized(format!(
                                    "account '{uid}' is not registered on this node (case-sensitive)"
                                ))
                                .to_string(),
                            };
                        }
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    if let (Some(dev_id), Some(token_hash)) = (device_id, session_token_hash) {
                        match state.store.get_device_uid(&dev_id) {
                            Ok(Some(dev_owner)) if dev_owner == account.uid => {
                                let expires_at =
                                    current_unix_ms().saturating_add(DEFAULT_MAILBOX_TTL_MS);
                                if let Err(e) =
                                    state.store.store_session_token_hash(SessionTokenRecord {
                                        token_hash,
                                        device_id: dev_id,
                                        expires_at,
                                    })
                                {
                                    return NodeRpcResponse::Error {
                                        message: e.to_string(),
                                    };
                                }
                            }
                            _ => {
                                return NodeRpcResponse::Error {
                                    message: ServerError::Unauthorized(
                                        "device does not belong to account or is revoked".into(),
                                    )
                                    .to_string(),
                                };
                            }
                        }
                    }
                    let _ = state.store.append_audit_event(
                        &account.uid,
                        "login_pow_verified",
                        None,
                        current_unix_ms(),
                    );
                    NodeRpcResponse::LoginAuthorized {
                        uid: account.uid,
                        pow_bits,
                    }
                }
                NodeRpcRequest::FetchAccount { uid } => {
                    let account = match resolve_account_strict_case(state, &uid) {
                        Ok(v) => v,
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    let canonical_uid = account
                        .as_ref()
                        .map(|a| a.uid.as_str())
                        .unwrap_or(uid.as_str());
                    let devices = match state.store.list_devices(canonical_uid) {
                        Ok(v) => v,
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    // NEVER expose `opaque_record` on unauthenticated directory lookups!
                    NodeRpcResponse::AccountInfo {
                        account,
                        opaque_record: None,
                        devices,
                    }
                }
                NodeRpcRequest::FetchComponentPreKeys { device_id, alg_ids } => {
                    if alg_ids.len() > 32 {
                        return NodeRpcResponse::Error {
                            message: ServerError::InvalidRequest("too many alg_ids".into())
                                .to_string(),
                        };
                    }
                    if let Err(e) = check_rpc_rate_limit(state, "prekeys", &device_id, 120, 60) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    match state.store.fetch_component_prekeys(&device_id, &alg_ids) {
                        Ok(prekeys) => NodeRpcResponse::ComponentPreKeys { prekeys },
                        Err(e) => NodeRpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                NodeRpcRequest::RevokeDevice {
                    revocation,
                    session_token,
                } => {
                    if revocation.revocation_cert.is_empty()
                        || revocation.revocation_cert.len() > MAX_PUBKEY_CERT_BYTES
                    {
                        return NodeRpcResponse::Error {
                            message: ServerError::InvalidRequest(
                                "missing or oversized revocation_cert".into(),
                            )
                            .to_string(),
                        };
                    }
                    let (owner_uid, _) = match authenticate_session_owner(state, session_token) {
                        Ok(pair) => pair,
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    if owner_uid != revocation.uid {
                        return NodeRpcResponse::Error {
                            message: ServerError::Unauthorized(
                                "cannot revoke a device belonging to another account".into(),
                            )
                            .to_string(),
                        };
                    }
                    let device_id = revocation.device_id.clone();
                    let uid = revocation.uid.clone();
                    let revoked_at = revocation.revoked_at;

                    // 1. Commit cold DB revocation first (PLAN_v2.1.md §6.6 write-first-then-invalidate).
                    if let Err(e) = state.store.revoke_device(revocation) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    let _ = state
                        .store
                        .append_audit_event(&uid, "device_revoked", None, revoked_at);

                    // 2. Targeted device revocation cache marker + Pub/Sub broadcast (never wipes other users!).
                    let _ = state.hot.set_cache(
                        &format!("revoked_dev:{device_id}"),
                        vec![1],
                        SESSION_CACHE_TTL_SECS,
                    );
                    let _ = state.hot.delete_cache(&format!("presence:{device_id}"));
                    let _ = state.hot.publish_revocation(&device_id);

                    NodeRpcResponse::DeviceRevoked { device_id }
                }
                NodeRpcRequest::VerifySessionToken { token_hash, now_ms } => {
                    // Enforce server clock floor so `now_ms: 0` can NEVER bypass token expiration.
                    let effective_now_ms = now_ms.max(current_unix_ms());
                    verify_session_token_cache_aside(state, &token_hash, effective_now_ms)
                }
                NodeRpcRequest::OpaqueLoginStart { uid, client_eph_pk } => {
                    if let Err(e) = check_rpc_rate_limit(state, "opaque_start", &uid, 20, 60) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    let start = OpaqueLoginStart {
                        account_id: uid.clone(),
                        client_eph_pk,
                    };
                    let resolved = resolve_account_strict_case(state, &uid).ok().flatten();
                    let ke_pair = if let Some(acc) = resolved {
                        let opaque_row = state.store.get_opaque_record(&acc.uid).ok().flatten();
                        if let Some(row) = opaque_row {
                            match serde_json::from_slice::<OpaqueRegistrationRecord>(&row.registration_record) {
                                Ok(rec) => opaque_server_challenge(&rec, &OpaqueLoginStart {
                                    account_id: acc.uid.clone(),
                                    client_eph_pk,
                                }),
                                Err(_) => opaque_server_fake_challenge(&state.opaque_ke_key, &start),
                            }
                        } else {
                            opaque_server_fake_challenge(&state.opaque_ke_key, &start)
                        }
                    } else {
                        opaque_server_fake_challenge(&state.opaque_ke_key, &start)
                    };
                    let (server_state, challenge) = match ke_pair {
                        Ok(p) => p,
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    let Ok(ke_rand) = csprng_bytes_32() else {
                        return NodeRpcResponse::Error {
                            message: "CSPRNG failure generating OPAQUE ke_id".into(),
                        };
                    };
                    let ke_id = encode_hex(ke_rand.as_bytes());
                    let sealed = match server_state.seal_for_hot_store(&state.opaque_ke_key) {
                        Ok(b) => b,
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    // Store sealed KE state in ephemeral HotStore with strict 60s TTL.
                    if let Err(e) = state
                        .hot
                        .set_ephemeral(&format!("opaque_ke:{ke_id}"), sealed, 60)
                    {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    NodeRpcResponse::OpaqueChallengeIssued { ke_id, challenge }
                }
                NodeRpcRequest::OpaqueLoginFinish {
                    ke_id,
                    finish,
                    device_id,
                    session_token_hash,
                } => {
                    if let Err(e) = check_rpc_rate_limit(state, "opaque_finish", &ke_id, 10, 60) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    let sealed = match state.hot.take_ephemeral(&format!("opaque_ke:{ke_id}")) {
                        Ok(Some(b)) => b,
                        Ok(None) => {
                            return NodeRpcResponse::Error {
                                message: ServerError::Unauthorized(
                                    "OPAQUE login challenge expired or already used".into(),
                                )
                                .to_string(),
                            };
                        }
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    let server_state =
                        match OpaqueServerState::open_from_hot_store(&state.opaque_ke_key, &sealed) {
                            Ok(s) => s,
                            Err(e) => {
                                return NodeRpcResponse::Error {
                                    message: e.to_string(),
                                };
                            }
                        };
                    let verified_uid = server_state.account_id().to_owned();
                    if let Err(e) = opaque_server_verify(server_state, &finish) {
                        return NodeRpcResponse::Error {
                            message: ServerError::Unauthorized(e.to_string()).to_string(),
                        };
                    }
                    if let (Some(dev_id), Some(tok_hash)) = (device_id, session_token_hash) {
                        let devices = state.store.list_devices(&verified_uid).unwrap_or_default();
                        if devices.iter().any(|d| d.device_id == dev_id) {
                            let _ = state.store.store_session_token_hash(SessionTokenRecord {
                                token_hash: tok_hash,
                                device_id: dev_id,
                                expires_at: current_unix_ms().saturating_add(DEFAULT_MAILBOX_TTL_MS),
                            });
                        }
                    }
                    NodeRpcResponse::OpaqueLoginAuthenticated { uid: verified_uid }
                }
                NodeRpcRequest::RedeemInviteCode { raw_code, uid } => {
                    if let Err(e) = check_rpc_rate_limit(state, "invite_redeem", &uid, 10, 60) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    let code_hash = hash_invite_code(&raw_code);
                    let now = current_unix_ms();
                    let redeemed = {
                        let Ok(mut map) = state.invite_codes.lock() else {
                            return NodeRpcResponse::Error {
                                message: "invite store unavailable".into(),
                            };
                        };
                        match map.get_mut(&code_hash) {
                            Some(rec)
                                if !rec.revoked
                                    && rec.uses < rec.max_uses
                                    && rec.expires_at.is_none_or(|exp| exp >= now) =>
                            {
                                rec.uses = rec.uses.saturating_add(1);
                                Ok(())
                            }
                            _ => Err(ServerError::Unauthorized(
                                "invite code is invalid, revoked, expired, or exhausted".into(),
                            )),
                        }
                    };
                    if let Err(e) = redeemed {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    if let Err(e) = state
                        .hot
                        .set_ephemeral(&format!("invticket:{uid}"), vec![1], 300)
                    {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    NodeRpcResponse::Ok
                }
                NodeRpcRequest::StrangerRequestSend {
                    recipient_uid,
                    sender_uid,
                    encrypted_intro,
                } => {
                    if encrypted_intro.is_empty() || encrypted_intro.len() > 4096 {
                        return NodeRpcResponse::Error {
                            message: ServerError::InvalidRequest(
                                "stranger intro must be 1..=4096 bytes".into(),
                            )
                            .to_string(),
                        };
                    }
                    if let Err(e) = check_rpc_rate_limit(state, "stranger_send", &sender_uid, 10, 60) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    let now = current_unix_ms();
                    let Ok(id_bytes) = csprng_bytes_32() else {
                        return NodeRpcResponse::Error {
                            message: "CSPRNG failure".into(),
                        };
                    };
                    let rec = StrangerRequestRecord {
                        request_id: encode_hex(&id_bytes.as_bytes()[..16]),
                        recipient_uid: recipient_uid.clone(),
                        sender_uid,
                        encrypted_intro,
                        created_at: now,
                        expires_at: now.saturating_add(7 * 24 * 60 * 60 * 1000),
                    };
                    let Ok(mut box_map) = state.stranger_box.lock() else {
                        return NodeRpcResponse::Error {
                            message: "stranger box lock poisoned".into(),
                        };
                    };
                    let list = box_map.entry(recipient_uid).or_default();
                    list.retain(|r| r.expires_at >= now);
                    if list.len() >= 100 {
                        return NodeRpcResponse::Error {
                            message: ServerError::QuotaExceeded(
                                "recipient stranger request box is full".into(),
                            )
                            .to_string(),
                        };
                    }
                    list.push(rec);
                    NodeRpcResponse::Ok
                }
                NodeRpcRequest::StrangerRequestFetch {
                    recipient_uid,
                    session_token,
                } => {
                    let (owner_uid, _) = match authenticate_session_owner(state, Some(session_token)) {
                        Ok(p) => p,
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    if owner_uid != recipient_uid {
                        return NodeRpcResponse::Error {
                            message: ServerError::Unauthorized(
                                "cannot read another account's stranger requests".into(),
                            )
                            .to_string(),
                        };
                    }
                    let now = current_unix_ms();
                    let Ok(mut box_map) = state.stranger_box.lock() else {
                        return NodeRpcResponse::Error {
                            message: "stranger box lock poisoned".into(),
                        };
                    };
                    let items = box_map
                        .get_mut(&recipient_uid)
                        .map(|list| {
                            list.retain(|r| r.expires_at >= now);
                            list.clone()
                        })
                        .unwrap_or_default();
                    NodeRpcResponse::StrangerRequests { items }
                }
                NodeRpcRequest::StrangerRequestDecision {
                    recipient_uid,
                    request_id,
                    accept: _,
                    session_token,
                } => {
                    let (owner_uid, _) = match authenticate_session_owner(state, Some(session_token)) {
                        Ok(p) => p,
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    if owner_uid != recipient_uid {
                        return NodeRpcResponse::Error {
                            message: ServerError::Unauthorized(
                                "cannot modify another account's stranger requests".into(),
                            )
                            .to_string(),
                        };
                    }
                    if let Ok(mut box_map) = state.stranger_box.lock() {
                        if let Some(list) = box_map.get_mut(&recipient_uid) {
                            list.retain(|r| r.request_id != request_id);
                        }
                    }
                    NodeRpcResponse::Ok
                }
                NodeRpcRequest::QrPairingPost {
                    pair_token,
                    payload,
                } => {
                    if payload.is_empty() || payload.len() > 512 * 1024 {
                        return NodeRpcResponse::Error {
                            message: ServerError::InvalidRequest(
                                "QR pairing bundle must be 1..=524288 bytes".into(),
                            )
                            .to_string(),
                        };
                    }
                    let key = format!("pair:{}", encode_hex(&pair_token));
                    if let Err(e) = state.hot.set_ephemeral(&key, payload, 120) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    NodeRpcResponse::Ok
                }
                NodeRpcRequest::QrPairingTake { pair_token } => {
                    let key = format!("pair:{}", encode_hex(&pair_token));
                    match state.hot.take_ephemeral(&key) {
                        Ok(payload) => NodeRpcResponse::QrPairingBundle { payload },
                        Err(e) => NodeRpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                NodeRpcRequest::FetchWellKnownNode => {
                    NodeRpcResponse::WellKnownNode(WellKnownNodeDescriptor {
                        node_host: state.federation.node_host.clone(),
                        protocol_version: "2.2".to_owned(),
                        federation_enabled: state.federation.enabled,
                        require_invite_code: state.auth_config.require_invite_code,
                        registration_pow_bits: if state.auth_config.registration_pow == "off" {
                            None
                        } else {
                            Some(state.auth_config.effective_registration_pow_bits())
                        },
                    })
                }
                NodeRpcRequest::FederatedFetchAccount {
                    origin_domain,
                    target_uid,
                } => {
                    if let Err(e) = state.federation.check_domain_allowed(&origin_domain) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    if let Err(e) = check_rpc_rate_limit(
                        state,
                        "s2s_acct",
                        &origin_domain,
                        state.federation.max_s2s_rps.max(1),
                        1,
                    ) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    let account = match resolve_account_strict_case(state, &target_uid) {
                        Ok(a) => a,
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    let canonical = account.as_ref().map(|a| a.uid.as_str()).unwrap_or(&target_uid);
                    let devices = state.store.list_devices(canonical).unwrap_or_default();
                    NodeRpcResponse::AccountInfo {
                        account,
                        opaque_record: None,
                        devices,
                    }
                }
                NodeRpcRequest::FederatedFetchComponentPreKeys {
                    origin_domain,
                    device_id,
                    alg_ids,
                } => {
                    if let Err(e) = state.federation.check_domain_allowed(&origin_domain) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    if alg_ids.len() > 32 {
                        return NodeRpcResponse::Error {
                            message: ServerError::InvalidRequest("too many alg_ids".into())
                                .to_string(),
                        };
                    }
                    if let Err(e) = check_rpc_rate_limit(
                        state,
                        "s2s_pk",
                        &origin_domain,
                        state.federation.max_s2s_rps.max(1),
                        1,
                    ) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    match state.store.fetch_component_prekeys(&device_id, &alg_ids) {
                        Ok(prekeys) => NodeRpcResponse::ComponentPreKeys { prekeys },
                        Err(e) => NodeRpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                NodeRpcRequest::FederatedMailboxDeliver {
                    origin_domain,
                    queue_id,
                    capability_token,
                    outer_ciphertext,
                } => {
                    if let Err(e) = state.federation.check_domain_allowed(&origin_domain) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    if let Err(e) = check_rpc_rate_limit(
                        state,
                        "s2s_deliver",
                        &origin_domain,
                        state.federation.max_s2s_rps.max(1),
                        1,
                    ) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    let expire_at = current_unix_ms().saturating_add(DEFAULT_MAILBOX_TTL_MS);
                    match state.store.mailbox_deliver_idempotent(
                        &queue_id,
                        &capability_token,
                        outer_ciphertext,
                        expire_at,
                    ) {
                        Ok(mailbox_seq) => {
                            state.notify_queue(&queue_id);
                            NodeRpcResponse::Delivered { mailbox_seq }
                        }
                        Err(e) => NodeRpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                NodeRpcRequest::Ping { .. }
                | NodeRpcRequest::RendezvousPost { .. }
                | NodeRpcRequest::RendezvousTake { .. } => NodeRpcResponse::Ok,
            }
        }
    }
}

/// Resolves an account strictly case-sensitively: tries exact `uid` first, then falls back to
/// exact case-sensitive local username (`<user>` before `@`) on this node so host/port aliases
/// (`Alice@127.0.0.1` vs `Alice@127.0.0.1:7443`) resolve cleanly while `alice` never matches `Alice`.
fn resolve_account_strict_case(
    state: &NodeServerState,
    uid: &str,
) -> Result<Option<AccountRecord>, ServerError> {
    if let Some(acc) = state.store.get_account(uid)? {
        return Ok(Some(acc));
    }
    let local_part = extract_uid_local_part(uid)?;
    state.store.get_account_by_local_part(local_part)
}

/// Cache-aside session verification (`PLAN_v2.1.md` §6.6) with graceful degradation
/// to cold `ServerStore` whenever `HotStore` (e.g. Redis cache) is unavailable.
fn verify_session_token_cache_aside(
    state: &NodeServerState,
    token_hash: &[u8; 32],
    now_ms: u64,
) -> NodeRpcResponse {
    let cache_key = format!("sess:{}", encode_hex(token_hash));

    // 1. Probe HotStore cache first; ignore transient cache outage and degrade to cold DB.
    if let Ok(Some(cached_bytes)) = state.hot.get_cache(&cache_key) {
        if let Ok(cached) = serde_json::from_slice::<SessionTokenRecord>(&cached_bytes) {
            let fast_revoked = state
                .hot
                .get_cache(&format!("revoked_dev:{}", cached.device_id))
                .ok()
                .flatten()
                .is_some();
            let revoked = fast_revoked
                || state
                    .store
                    .is_device_revoked(&cached.device_id)
                    .unwrap_or(true);
            if revoked || cached.expires_at <= now_ms {
                let _ = state.hot.delete_cache(&cache_key);
                return NodeRpcResponse::SessionValid {
                    valid: false,
                    device_id: None,
                };
            }
            return NodeRpcResponse::SessionValid {
                valid: true,
                device_id: Some(cached.device_id),
            };
        }
    }

    // 2. Cache miss or HotStore outage -> authoritative cold ServerStore lookup (constant-time).
    match state.store.verify_session_token_hash(token_hash, now_ms) {
        Ok(Some(rec)) => {
            if let Ok(encoded) = serde_json::to_vec(&rec) {
                let _ = state
                    .hot
                    .set_cache(&cache_key, encoded, SESSION_CACHE_TTL_SECS);
            }
            NodeRpcResponse::SessionValid {
                valid: true,
                device_id: Some(rec.device_id),
            }
        }
        Ok(None) => NodeRpcResponse::SessionValid {
            valid: false,
            device_id: None,
        },
        Err(e) => NodeRpcResponse::Error {
            message: e.to_string(),
        },
    }
}
