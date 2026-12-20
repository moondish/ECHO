//! Real async `EchoFrameV2` network listener serving persisted accounts, OPAQUE records,
//! componentized PreKeys, device revocations, Sealed-Sender offline mailbox, and
//! `--public-rendezvous` stateless hole-punching over `tokio::net::TcpListener`.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use echo_proto::{
    CompressionAlgo, EchoFrameV2, StreamType, FRAME_HEADER_LEN, MAX_CONTROL_FRAME_BYTES,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::auth::ServerError;
use crate::pow::{PowAction, PowChallenge, PowChallengeEngine, PowSolution};
use crate::rendezvous::PublicRendezvousRelay;
use crate::store::memory_hot::MemoryHotStore;
use crate::store::sqlite::SqliteStore;
use crate::store::{
    current_unix_ms, encode_hex, extract_uid_local_part, AccountBootstrapRequest, AccountRecord,
    AuthStoreConfig, DeviceRecord, DeviceRevocationRecord, HotStore, OpaqueRecordRow,
    PreKeyRecord, ServerStore, SessionTokenRecord,
};

/// Default offline mailbox envelope TTL (30 days in milliseconds).
const DEFAULT_MAILBOX_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Session token cache TTL in `HotStore` (`PLAN.md` §6.5: 10 minutes).
const SESSION_CACHE_TTL_SECS: u64 = 600;

/// Wire RPC request carried inside `EchoFrameV2::payload`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NodeRpcRequest {
    /// Keepalive ping carrying client monotonic timestamp.
    Ping {
        /// Client timestamp in ms.
        ts_ms: u64,
    },
    /// Authorize a blinded `DeliveryCapability` token for `queue_id`.
    MailboxAuthorize {
        /// Recipient sub-queue identifier.
        queue_id: Vec<u8>,
        /// 32-byte blinded capability token.
        capability_token: [u8; 32],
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
    /// Fetch envelopes with `mailbox_seq > after_seq`.
    MailboxFetch {
        /// Recipient sub-queue identifier.
        queue_id: Vec<u8>,
        /// Last acknowledged cursor.
        after_seq: u64,
    },
    /// Long-poll / real-time push wait for envelopes with `mailbox_seq > after_seq`.
    MailboxWait {
        /// Recipient sub-queue identifier.
        queue_id: Vec<u8>,
        /// Last acknowledged cursor.
        after_seq: u64,
        /// Maximum server wait duration in milliseconds (clamped to 25_000 ms).
        timeout_ms: u64,
    },
    /// Permanently purge envelopes with `mailbox_seq <= up_to_seq`.
    MailboxBatchAck {
        /// Recipient sub-queue identifier.
        queue_id: Vec<u8>,
        /// Highest delivered sequence number.
        up_to_seq: u64,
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
    /// v2.1: Request a single-use Proof-of-Work challenge for registration or login.
    RequestPowChallenge {
        /// Protected action (`Register` or `Login`).
        action: PowAction,
        /// Exact case-sensitive federated UID being registered or authenticated.
        uid: String,
    },
    /// v2.1: Atomically bootstrap an account, OPAQUE record, initial device, PreKeys, and optional backup.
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
    /// v2.1: Submit login Proof-of-Work and verify exact case-sensitive account existence on the node.
    VerifyLoginPow {
        /// Exact case-sensitive federated UID being logged in.
        uid: String,
        /// Proof-of-Work solution required when the node enables `login_pow`.
        #[serde(default)]
        pow_solution: Option<PowSolution>,
    },
    /// v2.1: Fetch persisted account identity, OPAQUE verifier, and active devices.
    FetchAccount {
        /// Global federated UID (`uid@node_host`).
        uid: String,
    },
    /// v2.1: Atomically fetch/pop componentized PreKeys for a device by algorithm ID list.
    FetchComponentPreKeys {
        /// Target device ID.
        device_id: String,
        /// Multi-select algorithm IDs to fetch.
        alg_ids: Vec<u32>,
    },
    /// v2.1: Atomically revoke a device in cold storage, invalidate caches, and broadcast Pub/Sub.
    RevokeDevice {
        /// Root-signed revocation record.
        revocation: DeviceRevocationRecord,
    },
    /// v2.1: Verify a hashed session token via `HotStore` cache-aside with cold `ServerStore` fallback.
    VerifySessionToken {
        /// 32-byte `BLAKE3` hash of the presented session token.
        token_hash: [u8; 32],
        /// Current verification timestamp in Unix milliseconds.
        now_ms: u64,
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
    /// v2.1: Issued single-use Proof-of-Work challenge (or `required: false` if disabled by operator).
    PowChallengeIssued(PowChallenge),
    /// v2.1: Account bootstrap completed in a single cold-store transaction.
    AccountBootstrapped {
        /// Registered account UID.
        uid: String,
    },
    /// v2.1: Login Proof-of-Work and exact case-sensitive node account verification succeeded.
    LoginAuthorized {
        /// Canonical registered UID on this node.
        uid: String,
        /// Verified PoW difficulty bits (`None` if disabled by node operator).
        pow_bits: Option<u8>,
    },
    /// v2.1: Persisted account, OPAQUE record, and active devices snapshot.
    AccountInfo {
        /// Account record if registered.
        account: Option<AccountRecord>,
        /// OPAQUE verifier record if registered.
        opaque_record: Option<OpaqueRecordRow>,
        /// Active (non-revoked) devices for the account.
        devices: Vec<DeviceRecord>,
    },
    /// v2.1: Componentized PreKeys assembled for the requested `alg_ids`.
    ComponentPreKeys {
        /// Popped one-time or fallback reusable PreKeys.
        prekeys: Vec<PreKeyRecord>,
    },
    /// v2.1: Device revoked atomically and broadcast via `chan:revocation`.
    DeviceRevoked {
        /// Revoked device ID.
        device_id: String,
    },
    /// v2.1: Session token verification result.
    SessionValid {
        /// Whether the session token is valid, unexpired, and belongs to a non-revoked device.
        valid: bool,
        /// Owning device ID if valid.
        device_id: Option<String>,
    },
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
    /// Broadcast notifier triggered on every `MailboxDeliver` for sub-ms `MailboxWait` wakeups.
    pub mailbox_notify: tokio::sync::broadcast::Sender<Vec<u8>>,
    /// Operator-configurable Proof-of-Work challenge issuer & single-use verifier.
    pub pow: PowChallengeEngine,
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
        let (mailbox_notify, _) = tokio::sync::broadcast::channel(1024);
        Arc::new(Self {
            public_rendezvous_only,
            store,
            hot,
            rendezvous: Mutex::new(PublicRendezvousRelay::default()),
            mailbox_notify,
            pow: PowChallengeEngine::new(auth_config),
        })
    }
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

    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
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

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<NodeServerState>,
) -> Result<(), ServerError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    loop {
        match stream.read_exact(&mut header).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(ServerError::InvalidRequest(format!("read header: {e}"))),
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
        stream
            .read_exact(&mut frame_buf[FRAME_HEADER_LEN..])
            .await
            .map_err(|e| ServerError::InvalidRequest(format!("read payload: {e}")))?;

        let (frame, _) = EchoFrameV2::decode(&frame_buf)
            .map_err(|e| ServerError::InvalidRequest(format!("decode frame: {e}")))?;
        let req: NodeRpcRequest = serde_json::from_slice(&frame.payload)
            .map_err(|e| ServerError::InvalidRequest(format!("decode rpc: {e}")))?;

        let resp = dispatch_rpc(req, &state).await;
        let resp_bytes = serde_json::to_vec(&resp)
            .map_err(|e| ServerError::InvalidRequest(format!("encode rpc: {e}")))?;
        let resp_stream_type = if resp_bytes.len() > MAX_CONTROL_FRAME_BYTES {
            StreamType::FileChunk
        } else {
            StreamType::Control
        };
        let out_frame = EchoFrameV2 {
            stream_type: resp_stream_type,
            compression: CompressionAlgo::Zstd,
            fragmented: false,
            payload: Bytes::from(resp_bytes),
        }
        .encode()
        .map_err(|e| ServerError::InvalidRequest(format!("encode frame: {e}")))?;

        stream
            .write_all(&out_frame)
            .await
            .map_err(|e| ServerError::InvalidRequest(format!("write frame: {e}")))?;
    }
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

/// Dispatches a single [`NodeRpcRequest`] against the configured [`NodeServerState`].
pub async fn dispatch_rpc(req: NodeRpcRequest, state: &NodeServerState) -> NodeRpcResponse {
    match req {
        NodeRpcRequest::Ping { ts_ms } => NodeRpcResponse::Pong { ts_ms },
        NodeRpcRequest::RendezvousPost {
            pair_token,
            encrypted_coord,
        } => {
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
                } => match state.store.mailbox_authorize_cap(&queue_id, "", capability_token) {
                    Ok(()) => NodeRpcResponse::Ok,
                    Err(e) => NodeRpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                NodeRpcRequest::MailboxDeliver {
                    queue_id,
                    capability_token,
                    outer_ciphertext,
                } => {
                    let expire_at = current_unix_ms().saturating_add(DEFAULT_MAILBOX_TTL_MS);
                    match state.store.mailbox_deliver_idempotent(
                        &queue_id,
                        &capability_token,
                        outer_ciphertext,
                        expire_at,
                    ) {
                        Ok(mailbox_seq) => {
                            let _ = state.mailbox_notify.send(queue_id);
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
                } => match state.store.mailbox_fetch_since(&queue_id, after_seq) {
                    Ok(envs) => NodeRpcResponse::Envelopes {
                        items: cap_envelope_batch(envs),
                    },
                    Err(e) => NodeRpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                NodeRpcRequest::MailboxWait {
                    queue_id,
                    after_seq,
                    timeout_ms,
                } => {
                    // Subscribe BEFORE checking store so no concurrent delivery can slip through.
                    let mut rx = state.mailbox_notify.subscribe();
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
                    let wait_dur =
                        std::time::Duration::from_millis(timeout_ms.clamp(200, 25_000));
                    let deadline = tokio::time::Instant::now() + wait_dur;
                    loop {
                        let now = tokio::time::Instant::now();
                        if now >= deadline {
                            break;
                        }
                        match tokio::time::timeout(deadline - now, rx.recv()).await {
                            Ok(Ok(notified_qid)) if notified_qid == queue_id => break,
                            Ok(Ok(_)) => continue,
                            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => break,
                            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                            Err(_) => break,
                        }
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
                NodeRpcRequest::MailboxBatchAck {
                    queue_id,
                    up_to_seq,
                } => match state.store.mailbox_batch_ack(&queue_id, up_to_seq) {
                    Ok(purged) => NodeRpcResponse::Acked { purged },
                    Err(e) => NodeRpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                NodeRpcRequest::RequestPowChallenge { action, uid } => {
                    match state.pow.issue_challenge(action, &uid) {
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
                    let device_id = req.initial_device.device_id.clone();
                    let created_at = req.account.created_at;
                    if let Err(e) =
                        state
                            .pow
                            .verify_and_consume(PowAction::Register, &uid, pow_solution.as_ref())
                    {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    if let Err(e) = state.store.register_account_bootstrap(*req) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    if let Some(token_hash) = initial_session_token_hash {
                        let expires_at = session_expires_at
                            .unwrap_or_else(|| created_at.saturating_add(DEFAULT_MAILBOX_TTL_MS));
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
                NodeRpcRequest::VerifyLoginPow { uid, pow_solution } => {
                    let pow_bits = match state.pow.verify_and_consume(
                        PowAction::Login,
                        &uid,
                        pow_solution.as_ref(),
                    ) {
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
                    let opaque_record = match state.store.get_opaque_record(canonical_uid) {
                        Ok(v) => v,
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    let devices = match state.store.list_devices(canonical_uid) {
                        Ok(v) => v,
                        Err(e) => {
                            return NodeRpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    NodeRpcResponse::AccountInfo {
                        account,
                        opaque_record,
                        devices,
                    }
                }
                NodeRpcRequest::FetchComponentPreKeys { device_id, alg_ids } => {
                    match state.store.fetch_component_prekeys(&device_id, &alg_ids) {
                        Ok(prekeys) => NodeRpcResponse::ComponentPreKeys { prekeys },
                        Err(e) => NodeRpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                NodeRpcRequest::RevokeDevice { revocation } => {
                    let device_id = revocation.device_id.clone();
                    let uid = revocation.uid.clone();
                    let revoked_at = revocation.revoked_at;

                    // 1. Commit cold DB revocation first (PLAN.md §6.6 write-first-then-invalidate).
                    if let Err(e) = state.store.revoke_device(revocation) {
                        return NodeRpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    let _ = state
                        .store
                        .append_audit_event(&uid, "device_revoked", None, revoked_at);

                    // 2. Best-effort cache invalidation + Pub/Sub revocation broadcast.
                    let _ = state.hot.delete_cache_prefix("sess:");
                    let _ = state.hot.delete_cache(&format!("presence:{device_id}"));
                    let _ = state.hot.publish_revocation(&device_id);

                    NodeRpcResponse::DeviceRevoked { device_id }
                }
                NodeRpcRequest::VerifySessionToken { token_hash, now_ms } => {
                    verify_session_token_cache_aside(state, &token_hash, now_ms)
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

/// Cache-aside session verification (`PLAN.md` §6.6) with graceful degradation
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
            let revoked = state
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
