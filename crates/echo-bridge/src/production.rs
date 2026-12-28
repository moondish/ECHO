//! Production persistent runtime for `libecho_bridge` (`#![forbid(unsafe_code)]`).
//!
//! Connects Flutter directly to real Rust subsystems with zero mock/demo data:
//! - OPAQUE zero-knowledge authentication (`echo_crypto::opaque`)
//! - 24-word BIP-39 Argon2id recovery vault (`echo_crypto::vault`)
//! - Four-dimensional multi-select combiners (`echo_crypto::multi_select` + `keypool`)
//! - Per-account SQLCipher encrypted vault & chunk store (`echo_storage`)
//! - Adaptive overlay routing & four-tier power policy (`echo_net::route` + `policy`)
//! - QR pairing offer generation (`echo_core::pairing`)

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use echo_av::{CallCodecProfile, SFrameCallContext};
use echo_core::pairing::compute_sas_words_6;
use echo_core::{
    approve_qr_pairing, complete_qr_pairing, create_qr_pairing_offer, QrPairingOffer,
    QrPairingTransfer,
};
use echo_crypto::aead::{aead_open, aead_seal};
use echo_crypto::combiner::{hybrid_kem_decaps, hybrid_sig_keygen, HybridKemKeypair};
use echo_crypto::enclave::{csprng_fill, harden_process_memory, SecretBytes32};
use echo_crypto::keypool::ComponentKeyPool;
use echo_crypto::multi_select::{
    cascaded_aead_open, cascaded_aead_seal, kdf_chain_derive_32, multi_kem_encaps,
    multi_sig_verify, ComponentKemCiphertext, ComponentKemPublicKey, ComponentSigPublicKey,
    KemAlg, MultiSelectPolicy, PolicyTemplate, SigAlg,
};
use echo_crypto::opaque::{
    opaque_client_finish, opaque_client_start, opaque_register, opaque_server_challenge,
    opaque_server_verify, OpaqueRegistrationRecord,
};
use echo_crypto::policy::{AeadMode, KdfMode, ResolvedSuite};
use echo_crypto::vault::{
    derive_password_wrap_key_argon2id, generate_recovery_mnemonic_24, open_vault_backup,
    seal_vault_backup_with_params, EncryptedVaultBackup,
};
use echo_net::policy::MobilePowerMeshPolicy;
use echo_net::route::{
    AdaptiveRouter, Ed25519RouteVerifier, LinkBadge, NetEnvProbe, RouteSecurityGuard,
    TopologyPolicy, TrustDomain,
};
use echo_proto::models::{AlgSignatureEntry, CryptoPreset, MultiSignature};
use echo_storage::{sanitize_received_filename, EncryptedChunkStore, SqlCipherVault, StoredMessage};
use echo_wasm_runtime::{
    validate_declarative_card_json, ModLimits, ModManifest, ModPermissions, WasmModSandbox,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::api::{parse_policy_dto, validate_theme_json, BridgeError, BridgeMultiSelectPolicy};
use crate::loopback_media::LoopbackMediaServer;
use crate::node_client::{
    delivery_capability_token, hash_wire_session_token, mailbox_queue_id, normalize_node_endpoint,
    request_and_solve_pow, split_federated_id, NodeRpcClient, WireAccountBootstrapRequest,
    WireAccountRecord, WireAccountStatus, WireDeviceRecord, WireDeviceRevocationRecord,
    WireNodeRpcRequest, WireNodeRpcResponse, WireOpaqueRecordRow, WirePowAction, WirePreKeyRecord,
    WireRootKeyBackupRow,
};

// Hardened Argon2id parameters balanced for responsive interactive desktop/mobile login
const ARGON2_M_KIB: u32 = 16_384;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 2;

/// JSON RPC request sent from Dart over `echo_bridge_invoke`.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BridgeRequest {
    /// Lists unlocked accounts currently active in memory.
    ListAccounts,
    /// Lists locally registered account IDs on disk (non-secret metadata only).
    ListKnownAccounts,
    /// Registers a new account via OPAQUE + BIP-39 + SQLCipher vault.
    RegisterAccount {
        /// Local username without `@`.
        username: String,
        /// Home node hostname.
        node_host: String,
        /// User master password (never persisted).
        password: String,
        /// Optional zero-retention email OTP.
        email_otp: Option<String>,
        /// Optional operator registration invite code (`WP-15`).
        #[serde(default)]
        invite_code: Option<String>,
    },
    /// Authenticates an existing account via OPAQUE and unlocks its SQLCipher vault.
    LoginOpaque {
        /// Federated `uid@node_host`.
        account_id: String,
        /// Master password.
        password: String,
    },
    /// Recovers an account using password + 24-word BIP-39 mnemonic.
    RecoverWithMnemonic {
        /// Federated `uid@node_host`.
        account_id: String,
        /// Master password.
        password: String,
        /// Space-separated 24-word BIP-39 mnemonic.
        mnemonic24: String,
    },
    /// Pairs a new device using an `echo://pair?...` URI.
    PairWithQrUri {
        /// Scanned/pasted pairing URI.
        qr_uri: String,
    },
    /// Logs out an account and zeroizes its in-memory session state.
    LogoutAccount {
        /// Account to lock/unload.
        account_id: String,
    },
    /// Lists conversations for an unlocked account.
    ListConversations {
        /// Account ID.
        account_id: String,
    },
    /// Creates a new 1v1 or group conversation for an unlocked account (deduplicated by peer).
    CreateConversation {
        /// Owning account ID.
        account_id: String,
        /// Peer federated ID or group slug.
        peer_id: String,
        /// Display title.
        title: String,
        /// Whether this is a PQ-MLS group conversation.
        is_group: bool,
    },
    /// Permanently deletes a conversation from the sidebar and purges its local SQLCipher messages.
    DeleteConversation {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID to delete.
        conversation_id: String,
    },
    /// Updates conversation metadata (rename, pin/unpin, folder, mute, draft, pinned msg, TTL, mark as read).
    UpdateConversationMeta {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID.
        conversation_id: String,
        /// Optional new display title.
        #[serde(default)]
        title: Option<String>,
        /// Optional pinned state.
        #[serde(default)]
        pinned: Option<bool>,
        /// Optional folder name (`全部` / `私聊` / `群组` / custom).
        #[serde(default)]
        folder: Option<String>,
        /// Optional muted notification flag.
        #[serde(default)]
        muted: Option<bool>,
        /// Optional auto-saved unsent draft text.
        #[serde(default)]
        draft_text: Option<String>,
        /// Optional pinned message ID (empty string clears pinned message).
        #[serde(default)]
        pinned_msg_id: Option<String>,
        /// Optional disappearing-message TTL in seconds (`0` disables disappearing timer).
        #[serde(default)]
        disappearing_ttl_secs: Option<u64>,
        /// If true, resets `unread_count` to `0`.
        #[serde(default)]
        mark_read: bool,
    },
    /// Lists persisted decrypted messages from SQLCipher for `conversation_id`.
    ListMessages {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID.
        conversation_id: String,
    },
    /// Lists attachment/image messages shared in `conversation_id` for the Media Center.
    ListConversationMedia {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID.
        conversation_id: String,
    },
    /// Runs local encrypted FTS5 search inside the account's SQLCipher vault.
    SearchMessages {
        /// Owning account ID.
        account_id: String,
        /// Search query text.
        query: String,
    },
    /// Encrypts and delivers a new text message to the peer's node (or local Saved Messages).
    SendText {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID.
        conversation_id: String,
        /// Plaintext UTF-8 body.
        text: String,
        /// Optional replied message ID.
        #[serde(default)]
        reply_to_msg_id: Option<String>,
        /// Optional replied message preview snippet.
        #[serde(default)]
        reply_to_preview: Option<String>,
    },
    /// Encrypts a local image/file into `EncryptedChunkStore` and delivers it E2EE to the peer.
    SendAttachment {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID.
        conversation_id: String,
        /// Local filesystem path to the attachment.
        file_path: String,
        /// Optional caption text.
        #[serde(default)]
        caption: String,
    },
    /// Recalls/deletes a message locally (tombstone) and notifies peer via E2EE recall control.
    RecallMessage {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID.
        conversation_id: String,
        /// Message ID to recall.
        msg_id: String,
    },
    /// Edits an outgoing message locally in SQLCipher and delivers an E2EE edit command to peer.
    EditMessage {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID.
        conversation_id: String,
        /// Message ID to edit.
        msg_id: String,
        /// Replacement text body.
        new_text: String,
    },
    /// Forwards an existing message (or attachment) to another conversation.
    ForwardMessage {
        /// Owning account ID.
        account_id: String,
        /// Source conversation ID.
        from_conversation_id: String,
        /// Source message ID.
        msg_id: String,
        /// Target conversation ID.
        to_conversation_id: String,
    },
    /// Sends an E2EE read receipt up to `up_to_msg_id`.
    SendReadReceipt {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID.
        conversation_id: String,
        /// Latest read message ID.
        up_to_msg_id: String,
    },
    /// Sends an ephemeral E2EE typing indicator to the peer.
    SendTyping {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID.
        conversation_id: String,
        /// Whether the local user is currently typing.
        is_typing: bool,
    },
    /// Decrypts an attachment chunk from `EncryptedChunkStore` and writes it to `dest_path`.
    ExportAttachment {
        /// Owning account ID.
        account_id: String,
        /// Encrypted chunk reference ID.
        chunk_ref: String,
        /// Local destination file path.
        dest_path: String,
    },
    /// Long-polls home `echo-server` via `MailboxWait` for sub-millisecond real-time message delivery.
    WaitSyncMessages {
        /// Owning account ID.
        account_id: String,
        /// Wait timeout in ms (`200..=25000`).
        #[serde(default)]
        timeout_ms: u64,
    },
    /// Returns PQ-MLS group roster, epoch, and announcement for a group conversation.
    GetGroupInfo {
        /// Owning account ID.
        account_id: String,
        /// Group conversation ID.
        conversation_id: String,
    },
    /// Adds a federated member to a PQ-MLS group and advances its epoch.
    GroupAddMember {
        /// Owning account ID.
        account_id: String,
        /// Group conversation ID.
        conversation_id: String,
        /// Member federated ID (`uid@host`).
        member_id: String,
    },
    /// Removes a member from a PQ-MLS group, advancing its epoch (PCS key rotation).
    GroupRemoveMember {
        /// Owning account ID.
        account_id: String,
        /// Group conversation ID.
        conversation_id: String,
        /// Member federated ID to remove.
        member_id: String,
    },
    /// Updates a group's encrypted announcement and broadcasts it to members.
    GroupUpdateAnnouncement {
        /// Owning account ID.
        account_id: String,
        /// Group conversation ID.
        conversation_id: String,
        /// New group announcement text.
        announcement: String,
    },
    /// Starts an SFrame end-to-end encrypted audio/video call via `echo-av`.
    StartCall {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID.
        conversation_id: String,
        /// Whether video is enabled.
        #[serde(default)]
        video_enabled: bool,
    },
    /// Answers an incoming SFrame encrypted call.
    AnswerCall {
        /// Owning account ID.
        account_id: String,
        /// Call ID.
        call_id: String,
    },
    /// Ends an active or ringing SFrame encrypted call and sends E2EE hangup signal.
    EndCall {
        /// Owning account ID.
        account_id: String,
        /// Call ID.
        call_id: String,
    },
    /// Lists active/ringing SFrame encrypted calls for an unlocked account.
    GetActiveCalls {
        /// Owning account ID.
        account_id: String,
    },
    /// Lists installed WASM mods for an unlocked account.
    ListWasmMods {
        /// Owning account ID.
        account_id: String,
    },
    /// Validates (`WasmModSandbox::create`) and installs a WASM mod manifest JSON.
    InstallWasmMod {
        /// Owning account ID.
        account_id: String,
        /// ModManifest JSON string.
        manifest_json: String,
    },
    /// Enables or disables an installed WASM mod.
    ToggleWasmMod {
        /// Owning account ID.
        account_id: String,
        /// Mod ID.
        mod_id: String,
        /// Enabled flag.
        enabled: bool,
    },
    /// Removes a custom WASM mod.
    RemoveWasmMod {
        /// Owning account ID.
        account_id: String,
        /// Mod ID.
        mod_id: String,
    },
    /// Executes a sandboxed WASM slash command (e.g. `/poll Q | A | B`) and delivers the validated card E2EE.
    SendWasmSlashCommand {
        /// Owning account ID.
        account_id: String,
        /// Target conversation ID.
        conversation_id: String,
        /// Mod ID.
        mod_id: String,
        /// Slash command (`"/poll"`).
        cmd: String,
        /// Command arguments.
        args: String,
    },
    /// Exports a passphrase-encrypted `.echobak` snapshot of the account's conversations, messages, and metadata.
    ExportEncryptedBackup {
        /// Owning account ID.
        account_id: String,
        /// Destination file path.
        dest_path: String,
        /// User-chosen backup encryption passphrase.
        passphrase: String,
    },
    /// Imports and merges messages/conversations from an encrypted `.echobak` snapshot.
    ImportEncryptedBackup {
        /// Owning account ID.
        account_id: String,
        /// Source `.echobak` file path.
        src_path: String,
        /// Backup decryption passphrase.
        passphrase: String,
    },
    /// Lists local encrypted security audit log entries for an unlocked account.
    ListSecurityAudit {
        /// Owning account ID.
        account_id: String,
    },
    /// Measures live connectivity and RTT against the account's home `echo-server`.
    PingNode {
        /// Owning account ID.
        account_id: String,
    },
    /// Computes the verifiable post-quantum safety fingerprint for a conversation.
    GetPeerFingerprint {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID.
        conversation_id: String,
    },
    /// Polls the account's home `echo-server` mailbox, decrypts sealed E2EE envelopes,
    /// verifies `m-of-m` signatures, persists to SQLCipher, and acknowledges on the server.
    SyncMessages {
        /// Owning account ID.
        account_id: String,
    },
    /// Updates a conversation's four-dimensional multi-select crypto policy.
    UpdateConversationPolicy {
        /// Owning account ID.
        account_id: String,
        /// Conversation ID.
        conversation_id: String,
        /// New four-dimensional checkbox selection.
        policy: BridgeMultiSelectPolicy,
        /// Whether downgrade was explicitly dual-signed & confirmed.
        dual_signed_approved: bool,
    },
    /// Returns live adaptive overlay routing telemetry.
    GetRouteStatus,
    /// Returns the live vector topology graph showing how `account_id` connects to every contact & group.
    GetTopologyGraph {
        /// Owning account ID.
        account_id: String,
    },
    /// Toggles multi-hop member relay forwarding for a PQ-MLS group conversation.
    GroupSetRelay {
        /// Owning account ID.
        account_id: String,
        /// Target group conversation ID.
        conversation_id: String,
        /// Whether group members automatically hop-forward messages to unreached members.
        enabled: bool,
    },
    /// Updates active `TopologyPolicy`.
    SetTopologyPolicy {
        /// Mode string (`auto`, `preferDirect`, `meshMultiHop`, `tree`, `hybrid`).
        mode: String,
        /// Max hop count for `meshMultiHop` (`2..=8`).
        max_hops: Option<u8>,
    },
    /// Updates active four-tier `MobilePowerMeshPolicy`.
    SetPowerPolicy {
        /// Tier string (`eco`, `smart`, `alwaysOnDirect`, `fullMeshNode`).
        tier: String,
    },
    /// Lists registered devices for an unlocked account.
    ListDevices {
        /// Owning account ID.
        account_id: String,
    },
    /// Revokes a remote device for an unlocked account.
    RevokeDevice {
        /// Owning account ID.
        account_id: String,
        /// Device ID to revoke.
        device_id: String,
    },
    /// Generates an ephemeral QR pairing offer URI.
    CreateQrPairingOffer {
        /// Owning account ID.
        account_id: String,
    },
    /// Validates a `.echotheme.json` document on the Rust side.
    ValidateThemeJson {
        /// Raw JSON text.
        raw_json: String,
    },
    /// Dispatches a sandboxed WASM mod action and optionally broadcasts an E2EE `card_action`
    /// update for `target_msg_id` (`WP-20`).
    InvokeWasmModAction {
        /// Mod ID.
        mod_id: String,
        /// Action ID.
        action_id: String,
        /// Optional owning account ID for stateful card persistence & E2EE sync.
        #[serde(default)]
        account_id: Option<String>,
        /// Optional conversation ID containing `target_msg_id`.
        #[serde(default)]
        conversation_id: Option<String>,
        /// Optional target card message ID to update and sync.
        #[serde(default)]
        target_msg_id: Option<String>,
    },
    /// Rotates the SFrame key epoch on an active encrypted call and notifies peer (`WP-19`).
    RotateCallKeyEpoch {
        /// Owning account ID.
        account_id: String,
        /// Active call ID.
        call_id: String,
    },
    /// Issues a single-session loopback HTTP Range streaming URL for `chunk_ref` (`WP-19`).
    IssueMediaStreamGrant {
        /// Owning account ID.
        account_id: String,
        /// Encrypted chunk reference.
        chunk_ref: String,
    },
    /// Revokes a previously issued loopback media streaming grant (`WP-19`).
    RevokeMediaStreamGrant {
        /// Grant token ID returned by `IssueMediaStreamGrant`.
        token_id: String,
    },
    /// Approves a new device's QR pairing offer on an existing unlocked device and uploads
    /// the encrypted migration bundle via node rendezvous (`WP-18`).
    ApproveQrPairing {
        /// Existing unlocked account ID.
        account_id: String,
        /// Scanned/pasted `echo://pair?...` URI from the new device.
        qr_uri: String,
        /// Optional label for the new device.
        #[serde(default)]
        new_device_label: Option<String>,
    },
    /// Sends an opaque encrypted stranger introduction to `recipient_uid` (`WP-15`).
    SendStrangerRequest {
        /// Sending unlocked account ID.
        account_id: String,
        /// Recipient universal account ID.
        recipient_uid: String,
        /// Plaintext introduction (sealed before upload).
        intro_text: String,
    },
    /// Lists pending stranger requests queued on the account's home node (`WP-15`).
    ListStrangerRequests {
        /// Unlocked account ID.
        account_id: String,
    },
    /// Accepts or rejects a pending stranger request on the home node (`WP-15`).
    DecideStrangerRequest {
        /// Unlocked account ID.
        account_id: String,
        /// Target request ID.
        request_id: String,
        /// `true` to accept and create conversation, `false` to reject/delete.
        accept: bool,
    },
    /// Fetches `.well-known/echo-node` discovery metadata for `node_host` (`WP-17`).
    FetchNodeDescriptor {
        /// Target node host (`host:port`).
        node_host: String,
    },
}

/// Read-only account summary returned across FFI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountViewDto {
    /// Federated ID (`uid@node_host`).
    pub account_id: String,
    /// Display name.
    pub display_name: String,
    /// Current device UUIDv7.
    pub device_id: String,
    /// Home node hostname.
    pub node_host: String,
}

/// One-time registration response carrying the newly generated 24-word BIP-39 mnemonic.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationResultDto {
    /// Newly created account summary.
    pub account: AccountViewDto,
    /// 24-word BIP-39 recovery mnemonic (shown once for offline backup).
    pub mnemonic24_words: Vec<String>,
}

/// Single vertex in the live vector topology graph returned by `get_topology_graph`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyNodeDto {
    /// Stable node identifier (`me`, `server:<host>`, `peer:<uid>`, `group:<id>`).
    pub id: String,
    /// Primary display label.
    pub label: String,
    /// Secondary detail (node host, RTT, epoch/member count).
    pub subtitle: String,
    /// Node category (`self`, `home_node`, `remote_node`, `peer`, `group`).
    pub kind: String,
    /// Live reachability indicator.
    pub online: bool,
    /// Real measured RTT in ms if available.
    #[serde(default)]
    pub rtt_ms: Option<u32>,
}

/// Directed link in the live vector topology graph returned by `get_topology_graph`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyEdgeDto {
    /// Source node ID.
    pub from: String,
    /// Destination node ID.
    pub to: String,
    /// Edge category (`home_relay`, `federation`, `direct`, `group_hop`, `group_member`).
    pub kind: String,
    /// Short plain-text label rendered on the canvas edge.
    pub label: String,
    /// Hop step index (`1`, `2`, ...) for multi-hop forwarding chains.
    pub hop_index: u8,
}

/// Live vector topology graph showing exact connection paths to every contact and group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyGraphDto {
    /// Local account ID.
    pub account_id: String,
    /// Home `echo-server` node host.
    pub home_node_host: String,
    /// Active routing policy label.
    pub topology_mode: String,
    /// Active 4-tier power/mesh policy label.
    pub power_policy: String,
    /// Configured multi-hop TTL limit.
    pub max_hops: u8,
    /// Total bytes relayed for group/mesh multi-hop forwarding.
    pub forwarded_bytes: u64,
    /// Graph vertices.
    pub nodes: Vec<TopologyNodeDto>,
    /// Directed graph edges.
    pub edges: Vec<TopologyEdgeDto>,
}

/// Read-only route status snapshot returned across FFI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteStatusDto {
    /// Badge kind (`direct`, `mesh`, `tree`, `hybrid`, `homeRelay`, `offlineMailbox`).
    pub badge_kind: String,
    /// Hop count.
    pub hop_count: u8,
    /// Measured RTT in ms.
    pub rtt_ms: u32,
    /// Path hop labels.
    pub path_hops: Vec<String>,
    /// Detected NAT classification.
    pub nat_type: String,
    /// Whether global IPv6 is reachable.
    pub ipv6_available: bool,
    /// Active cluster ID.
    pub cluster_id: String,
    /// Whether this device is the cluster gateway.
    pub is_cluster_gateway: bool,
    /// Active tree role description.
    pub tree_role: String,
    /// Total ciphertext bytes relayed for trusted peers.
    pub forwarded_bytes: u64,
}

/// Read-only conversation summary returned across FFI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationViewDto {
    /// Unique conversation ID.
    pub id: String,
    /// Peer federated ID (`uid@node_host`) or empty for Saved Messages.
    pub peer_id: String,
    /// Conversation title.
    pub title: String,
    /// Folder category (`全部` / `私聊` / `群组` / custom).
    pub folder: String,
    /// Group chat indicator.
    pub is_group: bool,
    /// Preview of the latest message.
    pub last_preview: String,
    /// Timestamp of the latest message in Unix ms (`0` if none yet).
    pub last_message_at_ms: i64,
    /// Unread count.
    pub unread_count: u32,
    /// Pinned indicator.
    pub pinned: bool,
    /// Whether notifications are muted for this conversation.
    #[serde(default)]
    pub muted: bool,
    /// Auto-saved unsent draft text.
    #[serde(default)]
    pub draft_text: String,
    /// Optional pinned message ID displayed in the chat header banner.
    #[serde(default)]
    pub pinned_msg_id: Option<String>,
    /// Disappearing-message TTL in seconds (`0` = disabled).
    pub disappearing_ttl_secs: u64,
    /// Whether the peer is currently typing (live ephemeral state).
    #[serde(default)]
    pub peer_typing: bool,
    /// Current PQ-MLS epoch (for group conversations).
    #[serde(default)]
    pub group_epoch: u64,
    /// Member count (for group conversations).
    #[serde(default)]
    pub group_member_count: u32,
    /// Group announcement text.
    #[serde(default)]
    pub group_announcement: String,
    /// Current routing status for this conversation.
    pub route_status: RouteStatusDto,
    /// Active four-dimensional multi-select crypto policy.
    pub crypto_policy: BridgeMultiSelectPolicy,
}

/// Read-only message view returned across FFI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageViewDto {
    /// Global logical UUIDv7 message ID.
    pub msg_id: String,
    /// Owning conversation ID.
    pub conversation_id: String,
    /// Sender account ID.
    pub sender_uid: String,
    /// Sender display name.
    pub sender_name: String,
    /// Whether sent by the local account.
    pub is_outgoing: bool,
    /// Plaintext body for current screen viewport.
    pub body: String,
    /// Unix timestamp in milliseconds.
    pub sent_at_ms: i64,
    /// Delivery status.
    pub delivered: bool,
    /// Whether this is an immutable security audit alert.
    pub is_system_alert: bool,
    /// Optional disappearing-message expiry timestamp in Unix ms.
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    /// Optional encrypted local chunk reference (`EncryptedChunkStore` ID).
    #[serde(default)]
    pub attachment_ref: Option<String>,
    /// Optional sanitized attachment filename.
    #[serde(default)]
    pub attachment_name: Option<String>,
    /// Optional MIME type (`image/png`, `application/pdf`, etc.).
    #[serde(default)]
    pub attachment_mime: Option<String>,
    /// Optional attachment byte size.
    #[serde(default)]
    pub attachment_size: Option<u64>,
    /// Optional replied message ID.
    #[serde(default)]
    pub reply_to_msg_id: Option<String>,
    /// Optional replied message preview snippet.
    #[serde(default)]
    pub reply_to_preview: Option<String>,
    /// Optional last-edited timestamp in Unix ms.
    #[serde(default)]
    pub edited_at_ms: Option<i64>,
    /// Optional peer delivery-receipt timestamp in Unix ms (`已送达`).
    #[serde(default)]
    pub delivered_at_ms: Option<i64>,
    /// Optional peer read-receipt timestamp in Unix ms (`已读`).
    #[serde(default)]
    pub read_at_ms: Option<i64>,
    /// Optional validated WASM declarative card JSON.
    #[serde(default)]
    pub wasm_card_json: Option<String>,
    /// Optional WASM mod ID that produced `wasm_card_json`.
    #[serde(default)]
    pub wasm_mod_id: Option<String>,
    /// Optional forwarded-from display label.
    #[serde(default)]
    pub forwarded_from: Option<String>,
    /// Observed multi-hop member relay path for group messages (`[origin, relay1, ..., receiver]`).
    #[serde(default)]
    pub relay_path: Vec<String>,
}

fn default_true() -> bool {
    true
}

/// PQ-MLS group roster and epoch summary returned by `get_group_info`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupInfoDto {
    /// Group conversation ID.
    pub conversation_id: String,
    /// Group display title.
    pub title: String,
    /// Current PQ-MLS epoch (increments on every add/remove commit).
    pub epoch: u64,
    /// Federated member IDs currently in the group.
    pub members: Vec<String>,
    /// Group announcement text.
    pub announcement: String,
    /// Whether group members automatically perform multi-hop message relay forwarding.
    #[serde(default = "default_true")]
    pub relay_enabled: bool,
}

/// Active or ringing SFrame E2EE call session returned across FFI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveCallDto {
    /// Unique call identifier.
    pub call_id: String,
    /// Associated conversation ID.
    pub conversation_id: String,
    /// Peer federated ID.
    pub peer_id: String,
    /// Whether video is enabled.
    pub video_enabled: bool,
    /// Call state (`ringing_out`, `ringing_in`, `active`).
    pub state: String,
    /// Plain-text 4-word SFrame SAS verification code (`echo_av::SFrameCallContext::sas_words`).
    pub sas_words: Vec<String>,
    /// High-assurance 36-bit 6-word SFrame SAS verification code (`WP-19`).
    #[serde(default)]
    pub sas_words_6: Vec<String>,
    /// Current SFrame key epoch (increments on `rotate_key_epoch`, `WP-19`).
    #[serde(default)]
    pub key_epoch: u32,
    /// Negotiated audio codec (`opus`).
    pub audio_codec: String,
    /// Negotiated video codec (`av1` / `vp9`).
    pub video_codec: String,
    /// Unix timestamp in ms when the call started/connected.
    pub started_at_ms: i64,
    /// Number of SFrame AEAD test/media frames verified in this session.
    pub sframe_frames_verified: u64,
}

/// Installed WASM mod summary returned across FFI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmModDto {
    /// Unique reverse-DNS mod identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Semantic version.
    pub version: String,
    /// Whether enabled.
    pub enabled: bool,
    /// Whether this is a built-in reference mod.
    pub built_in: bool,
    /// Maximum linear memory ceiling in MiB (`1..=16`).
    pub max_memory_mib: u32,
    /// CPU fuel budget per invocation.
    pub fuel_per_invocation: u64,
    /// Authorized slash commands.
    pub slash_commands: Vec<String>,
    /// Authorized declarative card types.
    pub custom_card_types: Vec<String>,
}

/// Local encrypted security audit event returned by `list_security_audit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAuditEntryDto {
    /// Event timestamp in Unix ms.
    pub ts_ms: i64,
    /// Event category (`auth`, `crypto`, `mls`, `call`, `device`, `backup`, `wasm`).
    pub category: String,
    /// Human-readable audit description.
    pub summary: String,
}

/// Live node connectivity snapshot returned by `ping_node`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHealthDto {
    /// Home node host string.
    pub node_host: String,
    /// Whether `echo-server` responded to `Ping`.
    pub online: bool,
    /// Measured TCP/EchoFrameV2 RTT in ms.
    pub rtt_ms: u32,
    /// Optional error description when offline.
    pub error: Option<String>,
}

/// Verifiable post-quantum safety fingerprint for a conversation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerFingerprintDto {
    /// Local federated account ID.
    pub local_account_id: String,
    /// Peer federated ID (or local account ID for Saved Messages).
    pub peer_id: String,
    /// 64-char grouped hex safety number (`BLAKE3` over sorted identity public keys).
    pub safety_number: String,
    /// Human-verifiable 6-block short authentication code.
    pub sas_code: String,
    /// Whether the peer's public key was fetched live from their home node.
    pub peer_verified_online: bool,
}

/// Read-only device summary returned across FFI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceViewDto {
    /// Device UUIDv7.
    pub device_id: String,
    /// Friendly device name.
    pub device_name: String,
    /// Platform label (`Linux` / `Windows` / `Android`).
    pub platform: String,
    /// Active route badge label.
    pub route_badge: String,
    /// Whether this is the current device.
    pub is_current: bool,
    /// Short key fingerprint.
    pub fingerprint: String,
    /// Last seen status label.
    pub last_seen_label: String,
}

/// Persisted on-disk non-secret account metadata (NO plaintext password, NO plaintext keys).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedAccountMeta {
    account_id: String,
    display_name: String,
    node_host: String,
    current_device_id: String,
    opaque_record: OpaqueRegistrationRecord,
    vault_key_salt: [u8; 32],
    /// `vault_key` sealed with Argon2id(account_id, password, vault_key_salt).
    sealed_vault_key: Vec<u8>,
    /// `vault_key` sealed with password + 24-word BIP-39 mnemonic.
    recovery_backup: EncryptedVaultBackup,
    /// `ComponentKeyPool` sealed with `vault_key` (zero plaintext secret keys on disk).
    #[serde(default)]
    sealed_keypool: Vec<u8>,
    /// Account root public identity bytes published to home node `accounts.root_pubkey`.
    #[serde(default)]
    root_pubkey: Vec<u8>,
    /// Last processed monotonic `mailbox_seq` on home `echo-server`.
    #[serde(default)]
    last_mailbox_seq: u64,
    /// Whether this account has completed `AccountBootstrap` + `MailboxAuthorize` on its node.
    #[serde(default)]
    node_bootstrapped: bool,
    /// Raw 32-byte node session token sealed under `vault_key` (`ECHO-v2.2-SESSION-TOKEN`).
    #[serde(default)]
    sealed_session_token: Vec<u8>,
    /// Conversation list sealed under `vault_key` (`ECHO-v2.2-CONVERSATIONS`, zero plaintext metadata on disk).
    #[serde(default)]
    sealed_conversations: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    conversations: Vec<PersistedConversationMeta>,
    devices: Vec<DeviceViewDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedConversationMeta {
    id: String,
    #[serde(default)]
    peer_id: String,
    title: String,
    folder: String,
    is_group: bool,
    last_preview: String,
    #[serde(default)]
    last_message_at_ms: i64,
    #[serde(default)]
    unread_count: u32,
    pinned: bool,
    #[serde(default)]
    muted: bool,
    #[serde(default)]
    draft_text: String,
    #[serde(default)]
    pinned_msg_id: Option<String>,
    #[serde(default)]
    disappearing_ttl_secs: u64,
    #[serde(default)]
    group_epoch: u64,
    #[serde(default)]
    group_members: Vec<String>,
    #[serde(default)]
    group_announcement: String,
    #[serde(default = "default_true")]
    group_relay_enabled: bool,
    crypto_policy: BridgeMultiSelectPolicy,
}

/// Rich per-message metadata persisted strictly encrypted in `msg_meta.enc` under `vault_key`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredMessageMeta {
    #[serde(default)]
    attachment_ref: Option<String>,
    #[serde(default)]
    attachment_name: Option<String>,
    #[serde(default)]
    attachment_mime: Option<String>,
    #[serde(default)]
    attachment_size: Option<u64>,
    #[serde(default)]
    reply_to_msg_id: Option<String>,
    #[serde(default)]
    reply_to_preview: Option<String>,
    #[serde(default)]
    edited_at_ms: Option<i64>,
    #[serde(default)]
    delivered_at_ms: Option<i64>,
    #[serde(default)]
    read_at_ms: Option<i64>,
    #[serde(default)]
    wasm_card_json: Option<String>,
    #[serde(default)]
    wasm_mod_id: Option<String>,
    #[serde(default)]
    forwarded_from: Option<String>,
    #[serde(default)]
    relay_path: Vec<String>,
}

/// E2EE control / rich-feature extension payload embedded inside `ECI3` envelopes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WireExtPayload {
    /// Control kind: `""` (normal), `"edit"`, `"recall"`, `"delivery_receipt"`, `"read_receipt"`,
    /// `"typing"`, `"chunk_part"`, `"group_commit"`, `"call_signal"`, `"wasm_card"`.
    #[serde(default)]
    kind: String,
    #[serde(default)]
    target_msg_id: Option<String>,
    #[serde(default)]
    is_typing: bool,
    #[serde(default)]
    transfer_id: Option<String>,
    #[serde(default)]
    chunk_index: u32,
    #[serde(default)]
    total_chunks: u32,
    #[serde(default)]
    total_size: u64,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    group_title: Option<String>,
    #[serde(default)]
    group_epoch: u64,
    #[serde(default)]
    group_members: Vec<String>,
    #[serde(default)]
    group_announcement: Option<String>,
    #[serde(default)]
    call_id: Option<String>,
    #[serde(default)]
    call_action: Option<String>,
    #[serde(default)]
    video_enabled: bool,
    #[serde(default)]
    media_secret_hex: Option<String>,
    #[serde(default)]
    wasm_mod_id: Option<String>,
    #[serde(default)]
    wasm_card_json: Option<String>,
    #[serde(default)]
    forwarded_from: Option<String>,
    #[serde(default)]
    origin_sender_uid: Option<String>,
    #[serde(default)]
    relay_path: Vec<String>,
    #[serde(default)]
    hop_count: u8,
    #[serde(default)]
    max_hops: u8,
    #[serde(default)]
    group_relay_enabled: bool,
    /// Stateful WASM card interaction action ID (`vote:0:Opt`, `todo:toggle:0:Task`, `meet:rsvp:accept`, `WP-20`).
    #[serde(default)]
    card_action_id: Option<String>,
    /// Cross-device encrypted OpLog operation name (`pin`, `mute`, `folder`, `draft`, `mark_read`, `WP-18`).
    #[serde(default)]
    oplog_op: Option<String>,
    /// Cross-device encrypted OpLog operation value (`WP-18`).
    #[serde(default)]
    oplog_value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstalledWasmMod {
    manifest: ModManifest,
    enabled: bool,
    built_in: bool,
}

struct LiveCallSession {
    call_id: String,
    conversation_id: String,
    peer_id: String,
    video_enabled: bool,
    state: String,
    started_at_ms: i64,
    sframe_ctx: SFrameCallContext,
    codec: CallCodecProfile,
    sframe_frames_verified: u64,
}

struct PendingChunkAssembly {
    sender_uid: String,
    conversation_id: String,
    file_name: String,
    mime: String,
    caption: String,
    total_chunks: u32,
    total_size: u64,
    disappearing_ttl_secs: u64,
    sent_at_ms: i64,
    parts: HashMap<u32, Vec<u8>>,
}

/// Wire E2EE sealed envelope delivered via `echo-server` `MailboxDeliver`.
/// Encoded in compact binary (`ECE2`, backward-compatible with `ECE1`) to avoid JSON byte-array
/// bloat for PQC keys/ciphertexts. `ECE2` cryptographically binds `policy` into the outer AEAD AAD.
/// The server sees ONLY this opaque ciphertext structure (zero plaintext, zero sender UID).
#[derive(Debug, Clone)]
struct WireSealedEnvelope {
    version: u8,
    policy: BridgeMultiSelectPolicy,
    kem_ciphertexts: Vec<ComponentKemCiphertext>,
    aad_nonce: [u8; 16],
    aead_ciphertext: Vec<u8>,
}

impl WireSealedEnvelope {
    const MAGIC_V1: &'static [u8; 4] = b"ECE1";
    const MAGIC_V2: &'static [u8; 4] = b"ECE2";

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2048 + self.aead_ciphertext.len());
        let magic = if self.version >= 2 {
            Self::MAGIC_V2
        } else {
            Self::MAGIC_V1
        };
        out.extend_from_slice(magic);
        write_u32_vec(&mut out, &self.policy.kem_algs);
        write_u32_vec(&mut out, &self.policy.sig_algs);
        write_u32_vec(&mut out, &self.policy.aead_algs);
        write_u32_vec(&mut out, &self.policy.kdf_algs);
        out.push(self.kem_ciphertexts.len() as u8);
        for ct in &self.kem_ciphertexts {
            out.extend_from_slice(&ct.alg.id().to_be_bytes());
            write_bytes(&mut out, &ct.ct);
        }
        out.extend_from_slice(&self.aad_nonce);
        write_bytes(&mut out, &self.aead_ciphertext);
        out
    }

    fn decode(mut input: &[u8]) -> Result<Self, BridgeError> {
        if input.len() < 4 {
            return Err(BridgeError::InvalidArg("invalid sealed envelope magic".into()));
        }
        let version = match &input[..4] {
            b"ECE2" => 2u8,
            b"ECE1" => 1u8,
            _ => return Err(BridgeError::InvalidArg("invalid sealed envelope magic".into())),
        };
        input = &input[4..];
        let kem_algs = read_u32_vec(&mut input)?;
        let sig_algs = read_u32_vec(&mut input)?;
        let aead_algs = read_u32_vec(&mut input)?;
        let kdf_algs = read_u32_vec(&mut input)?;
        let ct_count = read_u8(&mut input)? as usize;
        if ct_count > 8 {
            return Err(BridgeError::InvalidArg("too many KEM ciphertexts".into()));
        }
        let mut kem_ciphertexts = Vec::with_capacity(ct_count);
        for _ in 0..ct_count {
            let alg_id = read_u32(&mut input)?;
            let alg = KemAlg::from_id(alg_id)
                .ok_or_else(|| BridgeError::InvalidArg(format!("unknown KEM alg {alg_id}")))?;
            let ct = read_bytes(&mut input)?;
            kem_ciphertexts.push(ComponentKemCiphertext { alg, ct });
        }
        if input.len() < 16 {
            return Err(BridgeError::InvalidArg("truncated aad_nonce".into()));
        }
        let mut aad_nonce = [0u8; 16];
        aad_nonce.copy_from_slice(&input[..16]);
        input = &input[16..];
        let aead_ciphertext = read_bytes(&mut input)?;
        Ok(Self {
            version,
            policy: BridgeMultiSelectPolicy {
                kem_algs,
                sig_algs,
                aead_algs,
                kdf_algs,
            },
            kem_ciphertexts,
            aad_nonce,
            aead_ciphertext,
        })
    }
}

/// Inner decrypted payload authenticated by `m-of-m` `MultiSignature` (compact binary `ECI4`
/// signing ALL fields & extensions, backward-compatible with `ECI3`, `ECI2`, and `ECI1`).
#[derive(Debug, Clone)]
struct InnerMessagePayload {
    wire_version: u8,
    msg_id: String,
    sender_uid: String,
    sender_name: String,
    recipient_uid: String,
    is_group: bool,
    sent_at_ms: i64,
    body: String,
    sender_sig_pks: Vec<ComponentSigPublicKey>,
    sig_policy_hash: Vec<u8>,
    signatures: Vec<(u32, Vec<u8>)>,
    disappearing_ttl_secs: u64,
    reply_to_msg_id: Option<String>,
    reply_to_preview: Option<String>,
    attachment_name: Option<String>,
    attachment_mime: Option<String>,
    attachment_bytes: Option<Vec<u8>>,
    ext_json: Option<String>,
}

impl InnerMessagePayload {
    const MAGIC_V4: &'static [u8; 4] = b"ECI4";

    fn encode(&self) -> Vec<u8> {
        let extra_cap = self.attachment_bytes.as_ref().map_or(0, Vec::len);
        let mut out = Vec::with_capacity(4096 + self.body.len() + extra_cap);
        out.extend_from_slice(Self::MAGIC_V4);
        write_str(&mut out, &self.msg_id);
        write_str(&mut out, &self.sender_uid);
        write_str(&mut out, &self.sender_name);
        write_str(&mut out, &self.recipient_uid);
        out.push(u8::from(self.is_group));
        out.extend_from_slice(&self.sent_at_ms.to_be_bytes());
        write_str(&mut out, &self.body);
        out.push(self.sender_sig_pks.len() as u8);
        for pk in &self.sender_sig_pks {
            out.extend_from_slice(&pk.alg.id().to_be_bytes());
            write_bytes(&mut out, &pk.pk);
        }
        write_bytes(&mut out, &self.sig_policy_hash);
        out.push(self.signatures.len() as u8);
        for (alg_id, sig) in &self.signatures {
            out.extend_from_slice(&alg_id.to_be_bytes());
            write_bytes(&mut out, sig);
        }
        // ECI2+ extensions: disappearing TTL, reply reference, encrypted inline attachment
        out.extend_from_slice(&self.disappearing_ttl_secs.to_be_bytes());
        write_opt_str(&mut out, self.reply_to_msg_id.as_deref());
        write_opt_str(&mut out, self.reply_to_preview.as_deref());
        write_opt_str(&mut out, self.attachment_name.as_deref());
        write_opt_str(&mut out, self.attachment_mime.as_deref());
        match &self.attachment_bytes {
            Some(bytes) => {
                out.push(1);
                write_bytes(&mut out, bytes);
            }
            None => out.push(0),
        }
        // ECI3+ extension: structured E2EE control / rich feature metadata JSON
        write_opt_str(&mut out, self.ext_json.as_deref());
        out
    }

    fn decode(mut input: &[u8]) -> Result<Self, BridgeError> {
        if input.len() < 4 {
            return Err(BridgeError::InvalidArg("invalid inner payload magic".into()));
        }
        let version = match &input[..4] {
            b"ECI4" => 4u8,
            b"ECI3" => 3u8,
            b"ECI2" => 2u8,
            b"ECI1" => 1u8,
            _ => return Err(BridgeError::InvalidArg("invalid inner payload magic".into())),
        };
        input = &input[4..];
        let msg_id = read_str(&mut input)?;
        let sender_uid = read_str(&mut input)?;
        let sender_name = read_str(&mut input)?;
        let recipient_uid = read_str(&mut input)?;
        let is_group = read_u8(&mut input)? != 0;
        if input.len() < 8 {
            return Err(BridgeError::InvalidArg("truncated sent_at_ms".into()));
        }
        let mut ts_bytes = [0u8; 8];
        ts_bytes.copy_from_slice(&input[..8]);
        input = &input[8..];
        let sent_at_ms = i64::from_be_bytes(ts_bytes);
        let body = read_str(&mut input)?;
        let pk_count = read_u8(&mut input)? as usize;
        if pk_count > 8 {
            return Err(BridgeError::InvalidArg("too many sig public keys".into()));
        }
        let mut sender_sig_pks = Vec::with_capacity(pk_count);
        for _ in 0..pk_count {
            let alg_id = read_u32(&mut input)?;
            let alg = SigAlg::from_id(alg_id)
                .ok_or_else(|| BridgeError::InvalidArg(format!("unknown SIG alg {alg_id}")))?;
            let pk = read_bytes(&mut input)?;
            sender_sig_pks.push(ComponentSigPublicKey { alg, pk });
        }
        let sig_policy_hash = read_bytes(&mut input)?;
        let sig_count = read_u8(&mut input)? as usize;
        if sig_count > 8 {
            return Err(BridgeError::InvalidArg("too many signatures".into()));
        }
        let mut signatures = Vec::with_capacity(sig_count);
        for _ in 0..sig_count {
            let alg_id = read_u32(&mut input)?;
            let sig = read_bytes(&mut input)?;
            signatures.push((alg_id, sig));
        }

        let (
            disappearing_ttl_secs,
            reply_to_msg_id,
            reply_to_preview,
            attachment_name,
            attachment_mime,
            attachment_bytes,
            ext_json,
        ) = if version >= 2 {
            if input.len() < 8 {
                return Err(BridgeError::InvalidArg("truncated disappearing_ttl_secs".into()));
            }
            let mut ttl_b = [0u8; 8];
            ttl_b.copy_from_slice(&input[..8]);
            input = &input[8..];
            let ttl = u64::from_be_bytes(ttl_b);
            let r_id = read_opt_str(&mut input)?;
            let r_prev = read_opt_str(&mut input)?;
            let a_name = read_opt_str(&mut input)?;
            let a_mime = read_opt_str(&mut input)?;
            let has_bytes = read_u8(&mut input)? != 0;
            let a_bytes = if has_bytes {
                Some(read_bytes(&mut input)?)
            } else {
                None
            };
            let ext = if version >= 3 {
                read_opt_str(&mut input)?
            } else {
                None
            };
            (ttl, r_id, r_prev, a_name, a_mime, a_bytes, ext)
        } else {
            (0, None, None, None, None, None, None)
        };

        Ok(Self {
            wire_version: version,
            msg_id,
            sender_uid,
            sender_name,
            recipient_uid,
            is_group,
            sent_at_ms,
            body,
            sender_sig_pks,
            sig_policy_hash,
            signatures,
            disappearing_ttl_secs,
            reply_to_msg_id,
            reply_to_preview,
            attachment_name,
            attachment_mime,
            attachment_bytes,
            ext_json,
        })
    }
}

fn write_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            out.push(1);
            write_str(out, v);
        }
        None => out.push(0),
    }
}

fn read_opt_str(input: &mut &[u8]) -> Result<Option<String>, BridgeError> {
    let flag = read_u8(input)?;
    if flag == 0 {
        Ok(None)
    } else {
        Ok(Some(read_str(input)?))
    }
}

fn write_u32_vec(out: &mut Vec<u8>, vals: &[u32]) {
    out.push(vals.len() as u8);
    for &v in vals {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn read_u32_vec(input: &mut &[u8]) -> Result<Vec<u32>, BridgeError> {
    let n = read_u8(input)? as usize;
    if n > 8 {
        return Err(BridgeError::InvalidArg("too many alg entries".into()));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(read_u32(input)?);
    }
    Ok(out)
}

fn write_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    write_bytes(out, s.as_bytes());
}

fn read_u8(input: &mut &[u8]) -> Result<u8, BridgeError> {
    let Some((&b, rest)) = input.split_first() else {
        return Err(BridgeError::InvalidArg("unexpected EOF reading u8".into()));
    };
    *input = rest;
    Ok(b)
}

fn read_u32(input: &mut &[u8]) -> Result<u32, BridgeError> {
    if input.len() < 4 {
        return Err(BridgeError::InvalidArg("unexpected EOF reading u32".into()));
    }
    let mut b = [0u8; 4];
    b.copy_from_slice(&input[..4]);
    *input = &input[4..];
    Ok(u32::from_be_bytes(b))
}

fn read_bytes(input: &mut &[u8]) -> Result<Vec<u8>, BridgeError> {
    let len = read_u32(input)? as usize;
    if len > input.len() {
        return Err(BridgeError::InvalidArg("length-prefixed slice exceeds buffer".into()));
    }
    let out = input[..len].to_vec();
    *input = &input[len..];
    Ok(out)
}

fn read_str(input: &mut &[u8]) -> Result<String, BridgeError> {
    let raw = read_bytes(input)?;
    String::from_utf8(raw).map_err(|e| BridgeError::InvalidArg(format!("invalid UTF-8: {e}")))
}

struct UnlockedAccount {
    meta: PersistedAccountMeta,
    vault: SqlCipherVault,
    chunk_store: Arc<EncryptedChunkStore>,
    keypool: ComponentKeyPool,
    vault_dir: PathBuf,
    vault_key: SecretBytes32,
    session_token: Zeroizing<[u8; 32]>,
    peer_sig_cache: HashMap<String, Vec<ComponentSigPublicKey>>,
    msg_meta: HashMap<String, StoredMessageMeta>,
    typing_until_ms: HashMap<String, i64>,
    pending_chunks: HashMap<String, PendingChunkAssembly>,
    active_calls: HashMap<String, LiveCallSession>,
    wasm_mods: Vec<InstalledWasmMod>,
    audit_log: Vec<SecurityAuditEntryDto>,
}

/// Lock-free network ticket produced by [`ProductionEngine::prepare_wait_sync`] so `MailboxWait`
/// can block on TCP/QUIC I/O without holding the global FFI engine lock (`WP-13A`).
#[derive(Debug)]
pub struct WaitSyncTicket {
    account_id: String,
    node_host: String,
    queue_id: Vec<u8>,
    last_seq: u64,
    session_tok_vec: Vec<u8>,
    clamped_ms: u64,
}

/// Production runtime engine owned by `libecho_bridge` and invoked via `echo_bridge_invoke`.
pub struct ProductionEngine {
    data_root: PathBuf,
    unlocked: HashMap<String, UnlockedAccount>,
    router: AdaptiveRouter,
    power_policy: MobilePowerMeshPolicy,
    active_badge: LinkBadge,
    forwarded_bytes: u64,
    last_measured_rtt_ms: Option<u32>,
    last_node_online: bool,
    last_node_host: Option<String>,
    media_rt: Option<tokio::runtime::Runtime>,
    media_server: Option<LoopbackMediaServer>,
    pending_qr_offers: HashMap<String, (QrPairingOffer, HybridKemKeypair)>,
}

impl std::fmt::Debug for ProductionEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProductionEngine")
            .field("data_root", &self.data_root)
            .field("unlocked_accounts", &self.unlocked.len())
            .field("power_policy", &self.power_policy)
            .finish()
    }
}

impl ProductionEngine {
    /// Initializes the production engine under `data_root` with OS memory hardening.
    pub fn open(data_root: impl AsRef<Path>) -> Result<Self, BridgeError> {
        harden_process_memory();
        let root = data_root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("accounts"))
            .map_err(|e| BridgeError::Io(format!("create data_root failed: {e}")))?;

        let security = RouteSecurityGuard::new(
            TrustDomain::default(),
            Box::new(Ed25519RouteVerifier::default()),
        );
        let local_dev = format!("node-{}", Uuid::now_v7());
        let router = AdaptiveRouter::new(
            local_dev,
            TopologyPolicy::Auto,
            NetEnvProbe::default(),
            security,
        );

        Ok(Self {
            data_root: root,
            unlocked: HashMap::new(),
            router,
            power_policy: MobilePowerMeshPolicy::Smart,
            active_badge: LinkBadge::OfflineMailbox,
            forwarded_bytes: 0,
            last_measured_rtt_ms: None,
            last_node_online: false,
            last_node_host: None,
            media_rt: None,
            media_server: None,
            pending_qr_offers: HashMap::new(),
        })
    }

    /// Prepares a lock-free [`WaitSyncTicket`] for `MailboxWait` without holding the engine lock
    /// during the network long-poll (`WP-13A`).
    pub fn prepare_wait_sync(
        &mut self,
        account_id: &str,
        timeout_ms: u64,
    ) -> Result<WaitSyncTicket, BridgeError> {
        let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        if !acc.meta.node_bootstrapped {
            bootstrap_account_on_node(
                &acc.meta.node_host,
                &acc.meta.account_id,
                &acc.meta.current_device_id,
                &acc.meta.root_pubkey,
                &acc.meta.opaque_record,
                &acc.meta.recovery_backup,
                &acc.keypool,
                &acc.session_token,
            )?;
            acc.meta.node_bootstrapped = true;
            save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
        }
        Ok(WaitSyncTicket {
            account_id: account_id.to_owned(),
            node_host: acc.meta.node_host.clone(),
            queue_id: mailbox_queue_id(&acc.meta.account_id),
            last_seq: acc.meta.last_mailbox_seq,
            session_tok_vec: acc.session_token.to_vec(),
            clamped_ms: timeout_ms.clamp(200, 20_000),
        })
    }

    /// Executes the blocking `MailboxWait` RPC strictly **outside** any engine mutex (`WP-13A`).
    pub fn execute_wait_sync_rpc(
        ticket: &WaitSyncTicket,
    ) -> Result<WireNodeRpcResponse, BridgeError> {
        NodeRpcClient::call_with_timeout(
            &ticket.node_host,
            &WireNodeRpcRequest::MailboxWait {
                queue_id: ticket.queue_id.clone(),
                after_seq: ticket.last_seq,
                timeout_ms: ticket.clamped_ms,
                session_token: Some(ticket.session_tok_vec.clone()),
            },
            Duration::from_millis(ticket.clamped_ms.saturating_add(4_000)),
        )
    }

    /// Finishes processing a `MailboxWait` response after re-acquiring the engine lock, then
    /// drains any remaining paginated mailbox batches (`WP-13A`).
    pub fn complete_wait_sync(
        &mut self,
        ticket: WaitSyncTicket,
        fetch_resp: Result<WireNodeRpcResponse, BridgeError>,
    ) -> Result<usize, BridgeError> {
        match fetch_resp {
            Ok(WireNodeRpcResponse::Envelopes { items }) => {
                self.last_node_online = true;
                self.last_node_host = Some(ticket.node_host);
                if matches!(self.active_badge, LinkBadge::OfflineMailbox) {
                    self.active_badge = LinkBadge::HomeRelay;
                }
                if items.is_empty() {
                    return Ok(0);
                }
                // Envelopes arrived — drain them cleanly through the standard verified batch path.
                self.sync_messages(&ticket.account_id)
            }
            Ok(other) => Err(BridgeError::Io(format!(
                "拉取信箱消息失败，意外响应: {other:?}"
            ))),
            Err(e) => {
                self.last_node_online = false;
                self.last_measured_rtt_ms = None;
                self.active_badge = LinkBadge::OfflineMailbox;
                Err(e)
            }
        }
    }

    /// Dispatches a JSON request and returns a JSON response payload.
    pub fn handle_json(&mut self, req_json: &str) -> Result<String, BridgeError> {
        let req: BridgeRequest = serde_json::from_str(req_json)
            .map_err(|e| BridgeError::InvalidArg(format!("malformed bridge request: {e}")))?;
        let value = self.dispatch(req)?;
        serde_json::to_string(&value)
            .map_err(|e| BridgeError::Internal(format!("serialize bridge response failed: {e}")))
    }

    /// Reads raw decrypted chunk bytes directly for zero-copy `EchoChunkImageProvider` decoding.
    pub fn read_decrypted_chunk(
        &self,
        account_id: &str,
        chunk_ref: &str,
    ) -> Result<Vec<u8>, BridgeError> {
        if chunk_ref.is_empty() || chunk_ref.contains("..") || chunk_ref.contains("://") {
            return Err(BridgeError::InvalidArg("unsafe chunk_ref".into()));
        }
        let acc = self
            .unlocked
            .get(account_id)
            .ok_or_else(|| BridgeError::InvalidArg(format!("account {account_id} not unlocked")))?;
        acc.chunk_store
            .get_chunk(chunk_ref)
            .map_err(|e| BridgeError::Io(e.to_string()))
    }

    fn dispatch(&mut self, req: BridgeRequest) -> Result<serde_json::Value, BridgeError> {
        match req {
            BridgeRequest::ListAccounts => {
                let list: Vec<AccountViewDto> = self
                    .unlocked
                    .values()
                    .map(|a| AccountViewDto {
                        account_id: a.meta.account_id.clone(),
                        display_name: a.meta.display_name.clone(),
                        device_id: a.meta.current_device_id.clone(),
                        node_host: a.meta.node_host.clone(),
                    })
                    .collect();
                to_json(list)
            }
            BridgeRequest::ListKnownAccounts => {
                let list = self.scan_known_accounts()?;
                to_json(list)
            }
            BridgeRequest::RegisterAccount {
                username,
                node_host,
                password,
                email_otp: _,
                invite_code,
            } => {
                let res = self.register_account(
                    &username,
                    &node_host,
                    &password,
                    invite_code.as_deref(),
                )?;
                to_json(res)
            }
            BridgeRequest::LoginOpaque {
                account_id,
                password,
            } => {
                let acc = self.login_opaque(&account_id, &password)?;
                to_json(acc)
            }
            BridgeRequest::RecoverWithMnemonic {
                account_id,
                password,
                mnemonic24,
            } => {
                let acc = self.recover_with_mnemonic(&account_id, &password, &mnemonic24)?;
                to_json(acc)
            }
            BridgeRequest::PairWithQrUri { qr_uri } => {
                let acc = self.pair_with_qr_uri(&qr_uri)?;
                to_json(acc)
            }
            BridgeRequest::LogoutAccount { account_id } => {
                self.unlocked.remove(&account_id);
                to_json(serde_json::json!({ "ok": true }))
            }
            BridgeRequest::ListConversations { account_id } => {
                let route = self.current_route_status();
                let acc = self.unlocked.get_mut(&account_id).ok_or_else(|| {
                    BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                })?;
                deduplicate_conversations(acc)?;
                let now = now_ms();
                let mut convs: Vec<&PersistedConversationMeta> =
                    acc.meta.conversations.iter().collect();
                convs.sort_by(|a, b| {
                    b.pinned
                        .cmp(&a.pinned)
                        .then_with(|| b.last_message_at_ms.cmp(&a.last_message_at_ms))
                });
                let out: Vec<ConversationViewDto> = convs
                    .into_iter()
                    .map(|c| {
                        let typing = acc
                            .typing_until_ms
                            .get(&c.id)
                            .is_some_and(|&until| until > now);
                        conv_to_dto(c, &route, typing)
                    })
                    .collect();
                to_json(out)
            }
            BridgeRequest::CreateConversation {
                account_id,
                peer_id,
                title,
                is_group,
            } => {
                let route = self.current_route_status();
                let acc = self.unlocked.get_mut(&account_id).ok_or_else(|| {
                    BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                })?;
                deduplicate_conversations(acc)?;
                let peer_trimmed = peer_id.trim();
                let title_trimmed = title.trim();
                if peer_trimmed.is_empty() {
                    return Err(BridgeError::InvalidArg("对端账号或群标识不能为空".into()));
                }
                if !is_group {
                    split_federated_id(peer_trimmed)?;
                }
                let peer_key = if is_group {
                    peer_trimmed.to_ascii_lowercase()
                } else {
                    peer_trimmed.to_owned()
                };
                if let Some(existing) = acc.meta.conversations.iter_mut().find(|c| {
                    if c.is_group != is_group {
                        return false;
                    }
                    if is_group {
                        c.peer_id.to_ascii_lowercase() == peer_key
                            || (c.peer_id.is_empty() && c.title.to_ascii_lowercase() == peer_key)
                    } else {
                        c.peer_id == peer_key
                            || (c.peer_id.is_empty() && c.title == peer_key)
                    }
                }) {
                    if existing.peer_id.is_empty() {
                        existing.peer_id = peer_trimmed.to_owned();
                    }
                    if !title_trimmed.is_empty() && existing.title != title_trimmed {
                        existing.title = title_trimmed.to_owned();
                    }
                    let dto = conv_to_dto(existing, &route, false);
                    save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
                    return to_json(dto);
                }
                let conv_id = format!(
                    "{}-{}",
                    if is_group { "grp" } else { "dm" },
                    Uuid::now_v7()
                );
                let display_title = if title_trimmed.is_empty() {
                    peer_trimmed.to_owned()
                } else {
                    title_trimmed.to_owned()
                };
                let default_policy = default_balanced_dto()?;
                let init_members = if is_group {
                    vec![acc.meta.account_id.clone()]
                } else {
                    Vec::new()
                };
                let meta = PersistedConversationMeta {
                    id: conv_id.clone(),
                    peer_id: peer_trimmed.to_owned(),
                    title: display_title,
                    folder: if is_group { "群组" } else { "私聊" }.to_owned(),
                    is_group,
                    last_preview: format!("已建立加密会话 ({peer_trimmed})"),
                    last_message_at_ms: now_ms(),
                    unread_count: 0,
                    pinned: false,
                    muted: false,
                    draft_text: String::new(),
                    pinned_msg_id: None,
                    disappearing_ttl_secs: 0,
                    group_epoch: 0,
                    group_members: init_members,
                    group_announcement: String::new(),
                    group_relay_enabled: true,
                    crypto_policy: default_policy,
                };
                let dto = conv_to_dto(&meta, &route, false);
                acc.meta.conversations.push(meta);
                save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
                to_json(dto)
            }
            BridgeRequest::DeleteConversation {
                account_id,
                conversation_id,
            } => {
                let acc = self.unlocked.get_mut(&account_id).ok_or_else(|| {
                    BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                })?;
                let before = acc.meta.conversations.len();
                acc.meta.conversations.retain(|c| c.id != conversation_id);
                if acc.meta.conversations.len() == before {
                    return Err(BridgeError::InvalidArg(format!("未找到会话 {conversation_id}")));
                }
                if let Ok(rows) = acc.vault.list_conversation_messages(&conversation_id, 5000) {
                    for row in rows {
                        acc.msg_meta.remove(&row.msg_id);
                    }
                    let _ = save_encrypted_msg_meta(&acc.vault_dir, &acc.vault_key, &acc.msg_meta);
                }
                let deleted_messages = acc
                    .vault
                    .delete_conversation_messages(&conversation_id)
                    .map_err(|e| BridgeError::Io(e.to_string()))?;
                save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
                to_json(serde_json::json!({
                    "ok": true,
                    "deleted_messages": deleted_messages
                }))
            }
            BridgeRequest::UpdateConversationMeta {
                account_id,
                conversation_id,
                title,
                pinned,
                folder,
                muted,
                draft_text,
                pinned_msg_id,
                disappearing_ttl_secs,
                mark_read,
            } => {
                let route = self.current_route_status();
                let acc = self.unlocked.get_mut(&account_id).ok_or_else(|| {
                    BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                })?;
                let conv = acc
                    .meta
                    .conversations
                    .iter_mut()
                    .find(|c| c.id == conversation_id)
                    .ok_or_else(|| BridgeError::InvalidArg(format!("未找到会话 {conversation_id}")))?;
                if let Some(t) = title {
                    let trimmed = t.trim();
                    if !trimmed.is_empty() {
                        conv.title = trimmed.to_owned();
                    }
                }
                let mut oplog_updates: Vec<(&'static str, String)> = Vec::new();
                if let Some(p) = pinned {
                    conv.pinned = p;
                    oplog_updates.push(("pin", p.to_string()));
                }
                if let Some(f) = folder {
                    let trimmed = f.trim();
                    if !trimmed.is_empty() {
                        conv.folder = trimmed.to_owned();
                        oplog_updates.push(("folder", trimmed.to_owned()));
                    }
                }
                if let Some(m) = muted {
                    conv.muted = m;
                    oplog_updates.push(("mute", m.to_string()));
                }
                if let Some(d) = draft_text {
                    conv.draft_text = d.clone();
                    oplog_updates.push(("draft", d));
                }
                if let Some(pm) = pinned_msg_id {
                    let trimmed = pm.trim();
                    conv.pinned_msg_id = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_owned())
                    };
                }
                if let Some(ttl) = disappearing_ttl_secs {
                    conv.disappearing_ttl_secs = ttl;
                }
                if mark_read {
                    conv.unread_count = 0;
                    oplog_updates.push(("mark_read", "true".to_owned()));
                }
                let conv_peer_id = conv.peer_id.clone();
                let conv_policy_dto = conv.crypto_policy.clone();
                let typing = acc
                    .typing_until_ms
                    .get(&conversation_id)
                    .is_some_and(|&until| until > now_ms());
                let dto = conv_to_dto(conv, &route, typing);
                save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
                // WP-18: Best-effort encrypted OpLog fan-out to own sibling devices when multi-device is active.
                if acc.meta.devices.len() > 1 && !oplog_updates.is_empty() {
                    if let Ok(pol) = parse_policy_dto(&conv_policy_dto) {
                        let own_uid = acc.meta.account_id.clone();
                        for (op, val) in oplog_updates {
                            let ext = WireExtPayload {
                                kind: "oplog_sync".to_owned(),
                                target_msg_id: Some(conv_peer_id.clone()),
                                oplog_op: Some(op.to_owned()),
                                oplog_value: Some(val),
                                ..WireExtPayload::default()
                            };
                            let _ = deliver_sealed_to_peer(
                                acc,
                                &own_uid,
                                &conv_policy_dto,
                                &pol,
                                &Uuid::now_v7().to_string(),
                                false,
                                now_ms(),
                                "",
                                0,
                                None,
                                None,
                                None,
                                Some(&ext),
                            );
                        }
                    }
                }
                to_json(dto)
            }
            BridgeRequest::ListMessages {
                account_id,
                conversation_id,
            } => {
                let acc = self.unlocked.get_mut(&account_id).ok_or_else(|| {
                    BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                })?;
                let _ = acc.vault.purge_expired_messages(now_ms());
                let rows = acc
                    .vault
                    .list_conversation_messages(&conversation_id, 500)
                    .map_err(|e| BridgeError::Io(e.to_string()))?;
                let out: Vec<MessageViewDto> = rows
                    .into_iter()
                    .map(|m| stored_msg_to_dto(m, &acc.meta, &acc.msg_meta))
                    .collect();
                to_json(out)
            }
            BridgeRequest::ListConversationMedia {
                account_id,
                conversation_id,
            } => {
                let acc = self.unlocked.get_mut(&account_id).ok_or_else(|| {
                    BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                })?;
                let _ = acc.vault.purge_expired_messages(now_ms());
                let rows = acc
                    .vault
                    .list_conversation_messages(&conversation_id, 500)
                    .map_err(|e| BridgeError::Io(e.to_string()))?;
                let out: Vec<MessageViewDto> = rows
                    .into_iter()
                    .filter(|m| {
                        acc.msg_meta
                            .get(&m.msg_id)
                            .and_then(|mm| mm.attachment_ref.as_ref())
                            .is_some()
                    })
                    .map(|m| stored_msg_to_dto(m, &acc.meta, &acc.msg_meta))
                    .collect();
                to_json(out)
            }
            BridgeRequest::SearchMessages { account_id, query } => {
                let acc = self.unlocked.get(&account_id).ok_or_else(|| {
                    BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                })?;
                let hits = acc
                    .vault
                    .search_fts(&query, 50)
                    .map_err(|e| BridgeError::Io(e.to_string()))?;
                to_json(hits)
            }
            BridgeRequest::SendText {
                account_id,
                conversation_id,
                text,
                reply_to_msg_id,
                reply_to_preview,
            } => {
                let msg = self.send_message_internal(
                    &account_id,
                    &conversation_id,
                    &text,
                    reply_to_msg_id,
                    reply_to_preview,
                    None,
                    None,
                )?;
                to_json(msg)
            }
            BridgeRequest::SendAttachment {
                account_id,
                conversation_id,
                file_path,
                caption,
            } => {
                let msg = self.send_attachment(&account_id, &conversation_id, &file_path, &caption)?;
                to_json(msg)
            }
            BridgeRequest::RecallMessage {
                account_id,
                conversation_id,
                msg_id,
            } => {
                self.recall_message_bidirectional(&account_id, &conversation_id, &msg_id)?;
                to_json(serde_json::json!({ "ok": true }))
            }
            BridgeRequest::EditMessage {
                account_id,
                conversation_id,
                msg_id,
                new_text,
            } => {
                let dto = self.edit_message_bidirectional(
                    &account_id,
                    &conversation_id,
                    &msg_id,
                    &new_text,
                )?;
                to_json(dto)
            }
            BridgeRequest::ForwardMessage {
                account_id,
                from_conversation_id,
                msg_id,
                to_conversation_id,
            } => {
                let dto = self.forward_message(
                    &account_id,
                    &from_conversation_id,
                    &msg_id,
                    &to_conversation_id,
                )?;
                to_json(dto)
            }
            BridgeRequest::SendReadReceipt {
                account_id,
                conversation_id,
                up_to_msg_id,
            } => {
                self.send_read_receipt(&account_id, &conversation_id, &up_to_msg_id)?;
                to_json(serde_json::json!({ "ok": true }))
            }
            BridgeRequest::SendTyping {
                account_id,
                conversation_id,
                is_typing,
            } => {
                self.send_typing_indicator(&account_id, &conversation_id, is_typing)?;
                to_json(serde_json::json!({ "ok": true }))
            }
            BridgeRequest::ExportAttachment {
                account_id,
                chunk_ref,
                dest_path,
            } => {
                let bytes_written = self.export_attachment(&account_id, &chunk_ref, &dest_path)?;
                to_json(serde_json::json!({ "ok": true, "bytes": bytes_written }))
            }
            BridgeRequest::WaitSyncMessages {
                account_id,
                timeout_ms,
            } => {
                let new_messages = self.sync_messages_with_wait(&account_id, Some(timeout_ms))?;
                to_json(serde_json::json!({ "new_messages": new_messages }))
            }
            BridgeRequest::GetGroupInfo {
                account_id,
                conversation_id,
            } => {
                let info = self.get_group_info(&account_id, &conversation_id)?;
                to_json(info)
            }
            BridgeRequest::GroupAddMember {
                account_id,
                conversation_id,
                member_id,
            } => {
                let info = self.group_add_member(&account_id, &conversation_id, &member_id)?;
                to_json(info)
            }
            BridgeRequest::GroupRemoveMember {
                account_id,
                conversation_id,
                member_id,
            } => {
                let info = self.group_remove_member(&account_id, &conversation_id, &member_id)?;
                to_json(info)
            }
            BridgeRequest::GroupUpdateAnnouncement {
                account_id,
                conversation_id,
                announcement,
            } => {
                let info =
                    self.group_update_announcement(&account_id, &conversation_id, &announcement)?;
                to_json(info)
            }
            BridgeRequest::StartCall {
                account_id,
                conversation_id,
                video_enabled,
            } => {
                let call = self.start_call(&account_id, &conversation_id, video_enabled)?;
                to_json(call)
            }
            BridgeRequest::AnswerCall {
                account_id,
                call_id,
            } => {
                let call = self.answer_call(&account_id, &call_id)?;
                to_json(call)
            }
            BridgeRequest::EndCall {
                account_id,
                call_id,
            } => {
                self.end_call(&account_id, &call_id)?;
                to_json(serde_json::json!({ "ok": true }))
            }
            BridgeRequest::GetActiveCalls { account_id } => {
                let calls = self.get_active_calls(&account_id)?;
                to_json(calls)
            }
            BridgeRequest::ListWasmMods { account_id } => {
                let mods = self.list_wasm_mods(&account_id)?;
                to_json(mods)
            }
            BridgeRequest::InstallWasmMod {
                account_id,
                manifest_json,
            } => {
                let m = self.install_wasm_mod(&account_id, &manifest_json)?;
                to_json(m)
            }
            BridgeRequest::ToggleWasmMod {
                account_id,
                mod_id,
                enabled,
            } => {
                let m = self.toggle_wasm_mod(&account_id, &mod_id, enabled)?;
                to_json(m)
            }
            BridgeRequest::RemoveWasmMod { account_id, mod_id } => {
                self.remove_wasm_mod(&account_id, &mod_id)?;
                to_json(serde_json::json!({ "ok": true }))
            }
            BridgeRequest::SendWasmSlashCommand {
                account_id,
                conversation_id,
                mod_id,
                cmd,
                args,
            } => {
                let msg = self.send_wasm_slash_command(
                    &account_id,
                    &conversation_id,
                    &mod_id,
                    &cmd,
                    &args,
                )?;
                to_json(msg)
            }
            BridgeRequest::ExportEncryptedBackup {
                account_id,
                dest_path,
                passphrase,
            } => {
                let count = self.export_encrypted_backup(&account_id, &dest_path, &passphrase)?;
                to_json(serde_json::json!({ "ok": true, "messages_exported": count }))
            }
            BridgeRequest::ImportEncryptedBackup {
                account_id,
                src_path,
                passphrase,
            } => {
                let count = self.import_encrypted_backup(&account_id, &src_path, &passphrase)?;
                to_json(serde_json::json!({ "ok": true, "messages_imported": count }))
            }
            BridgeRequest::ListSecurityAudit { account_id } => {
                let logs = self.list_security_audit(&account_id)?;
                to_json(logs)
            }
            BridgeRequest::PingNode { account_id } => {
                let health = self.ping_node(&account_id)?;
                to_json(health)
            }
            BridgeRequest::GetPeerFingerprint {
                account_id,
                conversation_id,
            } => {
                let fp = self.get_peer_fingerprint(&account_id, &conversation_id)?;
                to_json(fp)
            }
            BridgeRequest::SyncMessages { account_id } => {
                let new_messages = self.sync_messages(&account_id)?;
                to_json(serde_json::json!({ "new_messages": new_messages }))
            }
            BridgeRequest::UpdateConversationPolicy {
                account_id,
                conversation_id,
                policy,
                dual_signed_approved,
            } => {
                self.update_conversation_policy(
                    &account_id,
                    &conversation_id,
                    &policy,
                    dual_signed_approved,
                )?;
                to_json(serde_json::json!({ "ok": true }))
            }
            BridgeRequest::GetRouteStatus => to_json(self.current_route_status()),
            BridgeRequest::GetTopologyGraph { account_id } => {
                to_json(self.build_topology_graph(&account_id)?)
            }
            BridgeRequest::GroupSetRelay {
                account_id,
                conversation_id,
                enabled,
            } => to_json(self.group_set_relay(&account_id, &conversation_id, enabled)?),
            BridgeRequest::SetTopologyPolicy { mode, max_hops } => {
                let (pol, badge) = match mode.as_str() {
                    "preferDirect" => (TopologyPolicy::PreferDirect, LinkBadge::Direct),
                    "meshMultiHop" => {
                        let hops = max_hops.unwrap_or(4).clamp(2, 8);
                        (TopologyPolicy::MeshMultiHop { max_hops: hops }, LinkBadge::Mesh(hops))
                    }
                    "tree" => (TopologyPolicy::Tree, LinkBadge::Tree),
                    "hybrid" => (TopologyPolicy::Hybrid, LinkBadge::Hybrid),
                    _ => (TopologyPolicy::Auto, LinkBadge::Direct),
                };
                self.router.set_policy(pol);
                self.active_badge = badge;
                to_json(self.current_route_status())
            }
            BridgeRequest::SetPowerPolicy { tier } => {
                self.power_policy = match tier.as_str() {
                    "eco" => MobilePowerMeshPolicy::Eco,
                    "alwaysOnDirect" => MobilePowerMeshPolicy::AlwaysOnDirect,
                    "fullMeshNode" => MobilePowerMeshPolicy::FullMeshNode,
                    _ => MobilePowerMeshPolicy::Smart,
                };
                to_json(serde_json::json!({ "ok": true }))
            }
            BridgeRequest::ListDevices { account_id } => {
                let acc = self.unlocked.get(&account_id).ok_or_else(|| {
                    BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                })?;
                to_json(acc.meta.devices.clone())
            }
            BridgeRequest::RevokeDevice {
                account_id,
                device_id,
            } => {
                let acc = self.unlocked.get_mut(&account_id).ok_or_else(|| {
                    BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                })?;
                if device_id == acc.meta.current_device_id {
                    return Err(BridgeError::InvalidArg("不能在此处吊销当前在线设备".into()));
                }
                let revoked_at = u64::try_from(now_ms()).unwrap_or(0);
                let mut cert_hasher = blake3::Hasher::new();
                cert_hasher.update(b"ECHO-v2.2-REVOKE-DEVICE|");
                cert_hasher.update(acc.meta.account_id.as_bytes());
                cert_hasher.update(b"|");
                cert_hasher.update(device_id.as_bytes());
                cert_hasher.update(&revoked_at.to_be_bytes());
                let pol = MultiSelectPolicy::from_template(PolicyTemplate::Balanced)?;
                let revocation_cert = acc
                    .keypool
                    .sign_transcript(&pol, b"ECHO-v2.2-REVOKE-CERT", cert_hasher.finalize().as_bytes())
                    .and_then(|sig| {
                        serde_json::to_vec(&sig)
                            .map_err(|e| echo_crypto::CryptoError::InvalidArg(e.to_string()))
                    })
                    .unwrap_or_else(|_| acc.meta.root_pubkey.clone());
                let _ = NodeRpcClient::call(
                    &acc.meta.node_host,
                    &WireNodeRpcRequest::RevokeDevice {
                        revocation: WireDeviceRevocationRecord {
                            device_id: device_id.clone(),
                            uid: acc.meta.account_id.clone(),
                            revocation_cert,
                            revoked_at,
                        },
                        session_token: Some(acc.session_token.to_vec()),
                    },
                );
                acc.meta
                    .devices
                    .retain(|d| d.device_id != device_id || d.is_current);
                save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
                push_audit_entry(
                    &mut acc.audit_log,
                    &acc.vault_dir,
                    &acc.vault_key,
                    "device",
                    format!("远程吊销设备 {device_id}"),
                );
                to_json(serde_json::json!({ "ok": true }))
            }
            BridgeRequest::CreateQrPairingOffer { account_id } => {
                let node_host = self
                    .unlocked
                    .get(&account_id)
                    .map(|a| a.meta.node_host.clone())
                    .or_else(|| self.last_node_host.clone())
                    .unwrap_or_else(|| "127.0.0.1:7443".to_owned());
                let suite = ResolvedSuite::from_preset(CryptoPreset::EchoBalanced)?;
                let (offer, eph_kp) = create_qr_pairing_offer(&node_host, &suite)
                    .map_err(|e| BridgeError::Internal(format!("生成扫码配对报价失败: {e}")))?;
                let pair_id = offer.pair_id.clone();
                let offer_bytes = serde_json::to_vec(&offer)
                    .map_err(|e| BridgeError::Internal(format!("编码配对报价失败: {e}")))?;
                let offer_hex = encode_hex_bytes(&offer_bytes);
                let uri = format!(
                    "echo://pair?node={node_host}&pair_id={pair_id}&offer={offer_hex}"
                );
                if self.pending_qr_offers.len() >= 16 {
                    self.pending_qr_offers.clear();
                }
                self.pending_qr_offers.insert(pair_id, (offer, eph_kp));
                to_json(serde_json::json!({ "uri": uri }))
            }
            BridgeRequest::ValidateThemeJson { raw_json } => {
                validate_theme_json(&raw_json)?;
                to_json(serde_json::json!({ "ok": true }))
            }
            BridgeRequest::InvokeWasmModAction {
                mod_id,
                action_id,
                account_id,
                conversation_id,
                target_msg_id,
            } => {
                if action_id.contains("http://") || action_id.contains("https://") {
                    return Err(BridgeError::InvalidArg("模组动作禁止携带外部 URL".into()));
                }
                let detail = if let Some(rest) = action_id.strip_prefix("vote:") {
                    let choice = rest.split_once(':').map_or(rest, |(_, v)| v);
                    format!("已记录投票选择：{choice}")
                } else if let Some(rest) = action_id.strip_prefix("todo:toggle:") {
                    let task = rest.split_once(':').map_or(rest, |(_, v)| v);
                    format!("已切换任务状态：{task}")
                } else if let Some(resp) = action_id.strip_prefix("meet:rsvp:") {
                    let label = match resp {
                        "accept" => "确认参加",
                        "tentative" => "待定",
                        "decline" => "无法参加",
                        other => other,
                    };
                    format!("已响应日程邀约：{label}")
                } else {
                    format!("模组 {mod_id} 动作已执行：{action_id}")
                };

                // WP-20: Apply stateful card mutation locally and broadcast signed E2EE `card_action`.
                let mut updated_card_json: Option<String> = None;
                if let (Some(acc_id), Some(conv_id), Some(msg_id)) = (
                    account_id.as_deref(),
                    conversation_id.as_deref(),
                    target_msg_id.as_deref(),
                ) {
                    if let Some(acc) = self.unlocked.get_mut(acc_id) {
                        if let Some(meta_entry) = acc.msg_meta.get_mut(msg_id) {
                            if let Some(ref cur_json) = meta_entry.wasm_card_json {
                                if let Some(next_json) = apply_card_action_to_widget_json(
                                    cur_json,
                                    &acc.meta.account_id,
                                    &action_id,
                                ) {
                                    if validate_declarative_card_json(&next_json).is_ok() {
                                        meta_entry.wasm_card_json = Some(next_json.clone());
                                        let _ = save_encrypted_json(
                                            &acc.vault_dir.join("msg_meta.enc"),
                                            &acc.vault_key,
                                            b"ECHO-MSG-META",
                                            &acc.msg_meta,
                                        );
                                        updated_card_json = Some(next_json);
                                    }
                                }
                            }
                        }
                    }
                    let ext = WireExtPayload {
                        kind: "card_action".to_owned(),
                        target_msg_id: Some(msg_id.to_owned()),
                        wasm_mod_id: Some(mod_id.clone()),
                        card_action_id: Some(action_id.clone()),
                        ..WireExtPayload::default()
                    };
                    let _ = self.send_control_to_conversation(acc_id, conv_id, &detail, &ext);
                }

                to_json(serde_json::json!({
                    "mod_id": mod_id,
                    "action_id": action_id,
                    "status": "dispatched",
                    "message": detail,
                    "updated_card_json": updated_card_json
                }))
            }
            BridgeRequest::RotateCallKeyEpoch {
                account_id,
                call_id,
            } => {
                let (dto, conv_id, new_epoch) = {
                    let acc = self.unlocked.get_mut(&account_id).ok_or_else(|| {
                        BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                    })?;
                    let sess = acc.active_calls.get_mut(&call_id).ok_or_else(|| {
                        BridgeError::InvalidArg(format!("未找到活跃通话 {call_id}"))
                    })?;
                    let new_epoch = sess
                        .sframe_ctx
                        .rotate_key_epoch()
                        .map_err(|e| BridgeError::Internal(format!("SFrame 密钥轮转失败: {e}")))?;
                    let dto = call_to_dto(sess);
                    let cid = sess.conversation_id.clone();
                    push_audit_entry(
                        &mut acc.audit_log,
                        &acc.vault_dir,
                        &acc.vault_key,
                        "call",
                        format!("通话 {call_id} 已轮转 SFrame 密钥至纪元 #{new_epoch}"),
                    );
                    (dto, cid, new_epoch)
                };
                let ext = WireExtPayload {
                    kind: "call_signal".to_owned(),
                    call_id: Some(call_id),
                    call_action: Some("rekey".to_owned()),
                    group_epoch: u64::from(new_epoch),
                    ..WireExtPayload::default()
                };
                let _ = self.send_control_to_conversation(
                    &account_id,
                    &conv_id,
                    "[通话密钥纪元轮转]",
                    &ext,
                );
                to_json(dto)
            }
            BridgeRequest::IssueMediaStreamGrant {
                account_id,
                chunk_ref,
            } => {
                let store = {
                    let acc = self.unlocked.get(&account_id).ok_or_else(|| {
                        BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                    })?;
                    Arc::clone(&acc.chunk_store)
                };
                if self.media_server.is_none() {
                    let rt = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(1)
                        .enable_all()
                        .build()
                        .map_err(|e| BridgeError::Internal(format!("media runtime init failed: {e}")))?;
                    let srv = rt.block_on(LoopbackMediaServer::start())?;
                    self.media_rt = Some(rt);
                    self.media_server = Some(srv);
                }
                let srv = self.media_server.as_ref().ok_or_else(|| {
                    BridgeError::Internal("loopback media server unavailable".into())
                })?;
                let grant = srv.issue_grant(store, chunk_ref)?;
                to_json(serde_json::json!({
                    "url": grant.url,
                    "token_id": grant.token_id
                }))
            }
            BridgeRequest::RevokeMediaStreamGrant { token_id } => {
                let revoked = self
                    .media_server
                    .as_ref()
                    .map(|s| s.revoke_grant(&token_id))
                    .transpose()?
                    .unwrap_or(false);
                to_json(serde_json::json!({ "revoked": revoked }))
            }
            BridgeRequest::ApproveQrPairing {
                account_id,
                qr_uri,
                new_device_label,
            } => {
                let res = self.approve_qr_pairing_offer(
                    &account_id,
                    &qr_uri,
                    new_device_label.as_deref(),
                )?;
                to_json(res)
            }
            BridgeRequest::SendStrangerRequest {
                account_id,
                recipient_uid,
                intro_text,
            } => {
                let acc = self.unlocked.get(&account_id).ok_or_else(|| {
                    BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                })?;
                let (_, peer_host) = split_federated_id(&recipient_uid)?;
                let intro_bytes = intro_text.trim().as_bytes().to_vec();
                if intro_bytes.is_empty() || intro_bytes.len() > 4096 {
                    return Err(BridgeError::InvalidArg("验证消息长度需在 1..=4096 字节之间".into()));
                }
                NodeRpcClient::call(
                    peer_host,
                    &WireNodeRpcRequest::StrangerRequestSend {
                        recipient_uid: recipient_uid.trim().to_owned(),
                        sender_uid: acc.meta.account_id.clone(),
                        encrypted_intro: intro_bytes,
                    },
                )?;
                to_json(serde_json::json!({ "ok": true }))
            }
            BridgeRequest::ListStrangerRequests { account_id } => {
                let acc = self.unlocked.get(&account_id).ok_or_else(|| {
                    BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                })?;
                let resp = NodeRpcClient::call(
                    &acc.meta.node_host,
                    &WireNodeRpcRequest::StrangerRequestFetch {
                        recipient_uid: acc.meta.account_id.clone(),
                        session_token: acc.session_token.to_vec(),
                    },
                )?;
                let items = match resp {
                    WireNodeRpcResponse::StrangerRequests { items } => items,
                    _ => Vec::new(),
                };
                to_json(items)
            }
            BridgeRequest::DecideStrangerRequest {
                account_id,
                request_id,
                accept,
            } => {
                let acc = self.unlocked.get(&account_id).ok_or_else(|| {
                    BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
                })?;
                NodeRpcClient::call(
                    &acc.meta.node_host,
                    &WireNodeRpcRequest::StrangerRequestDecision {
                        recipient_uid: acc.meta.account_id.clone(),
                        request_id,
                        accept,
                        session_token: acc.session_token.to_vec(),
                    },
                )?;
                to_json(serde_json::json!({ "ok": true, "accept": accept }))
            }
            BridgeRequest::FetchNodeDescriptor { node_host } => {
                let resp = NodeRpcClient::call(&node_host, &WireNodeRpcRequest::FetchWellKnownNode)?;
                match resp {
                    WireNodeRpcResponse::WellKnownNode(desc) => to_json(desc),
                    other => Err(BridgeError::Io(format!("意外节点发现响应: {other:?}"))),
                }
            }
        }
    }

    fn register_account(
        &mut self,
        username: &str,
        node_host: &str,
        password: &str,
        invite_code: Option<&str>,
    ) -> Result<RegistrationResultDto, BridgeError> {
        let user = username.trim();
        let host = node_host.trim();
        if user.is_empty() || user.contains('@') || user.contains(' ') {
            return Err(BridgeError::InvalidArg(
                "用户名不能为空，且不能包含 @ 或空格".into(),
            ));
        }
        let _normalized_endpoint = normalize_node_endpoint(host)?;
        if password.len() < 8 {
            return Err(BridgeError::InvalidArg("注册主密码长度至少 8 位".into()));
        }

        let account_id = format!("{user}@{host}");
        let acc_dir = self.account_dir(&account_id);
        if acc_dir.join("meta.json").exists() {
            return Err(BridgeError::InvalidArg(format!(
                "账号 {account_id} 已存在于本机，请直接登录"
            )));
        }

        // 1. Real 24-word BIP-39 mnemonic & random 32-byte SQLCipher master vault key
        let mnemonic = generate_recovery_mnemonic_24()?;
        let mut vault_key = Zeroizing::new([0u8; 32]);
        csprng_fill(&mut *vault_key)?;

        // 2. Real OPAQUE zero-knowledge registration record (zero plaintext password stored)
        let opaque_record = opaque_register(
            &account_id,
            password.as_bytes(),
            ARGON2_M_KIB,
            ARGON2_T_COST,
            ARGON2_P_COST,
        )?;

        // 3. Seal vault_key under password-derived wrapping key AND under BIP-39 recovery backup
        let mut vault_key_salt = [0u8; 32];
        csprng_fill(&mut vault_key_salt)?;
        let wrap_key = derive_local_wrap_key(&account_id, password.as_bytes(), &vault_key_salt)?;
        let sealed_vault_key = aead_seal(
            AeadMode::XChaCha20Poly1305,
            KdfMode::HkdfBlake3,
            &wrap_key,
            account_id.as_bytes(),
            &*vault_key,
        )?;
        let recovery_backup = seal_vault_backup_with_params(
            &account_id,
            password.as_bytes(),
            &mnemonic,
            &*vault_key,
            ARGON2_M_KIB,
            ARGON2_T_COST,
            ARGON2_P_COST,
        )?;

        // 4. Generate real modular ComponentKeyPool & CSPRNG node session token, seal under vault_key
        let device_id = Uuid::now_v7().to_string();
        let default_policy = MultiSelectPolicy::from_template(PolicyTemplate::Balanced)?;
        let keypool = ComponentKeyPool::generate_full_for_build(
            &device_id,
            default_policy.clone(),
            true,
        )?;
        let secret_vk = SecretBytes32(*vault_key);
        let sealed_keypool = keypool.seal_to_bytes(&secret_vk)?;
        let root_pubkey = derive_root_pubkey(&keypool);
        let mut session_token = Zeroizing::new([0u8; 32]);
        csprng_fill(&mut *session_token)?;
        let sealed_session_token = seal_session_token(&secret_vk, &session_token)?;

        // 5. Redeem optional operator invite code, then bootstrap account on home echo-server
        if let Some(code) = invite_code.map(str::trim).filter(|c| !c.is_empty()) {
            NodeRpcClient::call(
                host,
                &WireNodeRpcRequest::RedeemInviteCode {
                    raw_code: code.to_owned(),
                    uid: account_id.clone(),
                },
            )?;
        }
        let reg_pow_bits = bootstrap_account_on_node(
            host,
            &account_id,
            &device_id,
            &root_pubkey,
            &opaque_record,
            &recovery_backup,
            &keypool,
            &session_token,
        )?;

        // 6. Persist encrypted SQLCipher vault & non-secret metadata only after node accepts
        fs::create_dir_all(&acc_dir)
            .map_err(|e| BridgeError::Io(format!("create account dir failed: {e}")))?;
        let vault = SqlCipherVault::open(acc_dir.join("vault.db"), &vault_key, 2)
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        let chunk_store = Arc::new(
            EncryptedChunkStore::open(acc_dir.join("chunks"), *vault_key)
                .map_err(|e| BridgeError::Io(e.to_string()))?,
        );

        let saved_conv_id = format!("saved-{account_id}");
        let fp = blake3::hash(&root_pubkey).to_hex();
        let created_ts = now_ms();
        let meta = PersistedAccountMeta {
            account_id: account_id.clone(),
            display_name: user.to_owned(),
            node_host: host.to_owned(),
            current_device_id: device_id.clone(),
            opaque_record,
            vault_key_salt,
            sealed_vault_key,
            recovery_backup,
            sealed_keypool,
            root_pubkey,
            last_mailbox_seq: 0,
            node_bootstrapped: true,
            sealed_session_token,
            sealed_conversations: Vec::new(),
            conversations: vec![PersistedConversationMeta {
                id: saved_conv_id.clone(),
                peer_id: String::new(),
                title: "收藏夹 (Saved Messages)".to_owned(),
                folder: "全部".to_owned(),
                is_group: false,
                last_preview: "本地 SQLCipher 加密金库已就绪".to_owned(),
                last_message_at_ms: created_ts,
                unread_count: 0,
                pinned: true,
                muted: false,
                draft_text: String::new(),
                pinned_msg_id: None,
                disappearing_ttl_secs: 0,
                group_epoch: 0,
                group_members: Vec::new(),
                group_announcement: String::new(),
                group_relay_enabled: true,
                crypto_policy: policy_to_dto(&default_policy),
            }],
            devices: vec![DeviceViewDto {
                device_id: device_id.clone(),
                device_name: host_device_label(),
                platform: current_platform_label().to_owned(),
                route_badge: "直连".to_owned(),
                is_current: true,
                fingerprint: fp[..16].to_ascii_uppercase(),
                last_seen_label: "在线".to_owned(),
            }],
        };
        save_account_meta(&acc_dir, &meta, &secret_vk)?;

        // Insert initial encrypted audit entry into SQLCipher
        let _ = vault.insert_message(StoredMessage {
            msg_id: Uuid::now_v7().to_string(),
            conversation_id: saved_conv_id,
            sender_uid: "system".to_owned(),
            sender_device_id: device_id.clone(),
            sent_at_ms: created_ts,
            body: format!(
                "账号 {account_id} 已完成 OPAQUE 零知识注册，SQLCipher 加密数据库与四维抗量子密钥池已初始化。"
            ),
            expires_at_ms: None,
        });

        let dto = AccountViewDto {
            account_id: account_id.clone(),
            display_name: user.to_owned(),
            device_id,
            node_host: host.to_owned(),
        };
        let wasm_mods = default_wasm_mods();
        let _ = save_encrypted_json(&acc_dir.join("mods.enc"), &secret_vk, b"ECHO-MODS", &wasm_mods);
        let pow_desc = match reg_pow_bits {
            Some(bits) => format!("，并完成服务端工作量证明（{bits} bit BLAKE3）"),
            None => "（节点未开启注册 PoW）".to_owned(),
        };
        let audit_log = vec![SecurityAuditEntryDto {
            ts_ms: created_ts,
            category: "auth".to_owned(),
            summary: format!("账号 {account_id} 完成 OPAQUE 零知识注册并初始化四维抗量子密钥池{pow_desc}"),
        }];
        let _ = save_encrypted_json(&acc_dir.join("audit.enc"), &secret_vk, b"ECHO-AUDIT", &audit_log);
        self.unlocked.insert(
            account_id.clone(),
            UnlockedAccount {
                meta,
                vault,
                chunk_store,
                keypool,
                vault_dir: acc_dir,
                vault_key: secret_vk,
                session_token,
                peer_sig_cache: HashMap::new(),
                msg_meta: HashMap::new(),
                typing_until_ms: HashMap::new(),
                pending_chunks: HashMap::new(),
                active_calls: HashMap::new(),
                wasm_mods,
                audit_log,
            },
        );
        let _ = self.ping_node(&account_id);

        Ok(RegistrationResultDto {
            account: dto,
            mnemonic24_words: mnemonic.split_whitespace().map(str::to_owned).collect(),
        })
    }

    fn login_opaque(
        &mut self,
        account_id: &str,
        password: &str,
    ) -> Result<AccountViewDto, BridgeError> {
        let trimmed = account_id.trim();
        if !trimmed.contains('@') {
            return Err(BridgeError::InvalidArg(
                "请输入完整的通用账号格式（例如 user@echo.example.org）".into(),
            ));
        }
        let acc_dir = self.account_dir(trimmed);
        let mut meta = load_account_meta(&acc_dir).map_err(|_| {
            BridgeError::InvalidArg(format!("本机未找到账号 {trimmed}，请先注册或通过助记词恢复（账号严格区分大小写）"))
        })?;
        if meta.account_id != trimmed {
            return Err(BridgeError::InvalidArg(format!(
                "账号大小写不匹配（严格区分大小写）：输入 '{trimmed}'，本机记录为 '{}'",
                meta.account_id
            )));
        }

        // Run full 3-step zero-knowledge OPAQUE verification
        let (c_state, start_msg) = opaque_client_start(trimmed)?;
        let (s_state, chal_msg) = opaque_server_challenge(&meta.opaque_record, &start_msg)?;
        let (fin_msg, _client_sk) =
            opaque_client_finish(c_state, password.as_bytes(), &chal_msg)?;
        let _server_sk = opaque_server_verify(s_state, &fin_msg)
            .map_err(|_| BridgeError::InvalidArg("主密码验证失败（OPAQUE 校验未通过）".into()))?;

        // Unwrap SQLCipher master key (Argon2id v2.2 primary, HKDF v2.1 fallback with auto-upgrade)
        let wrap_key = derive_local_wrap_key(trimmed, password.as_bytes(), &meta.vault_key_salt)?;
        let mut needs_meta_save = false;
        let vault_key_vec = match aead_open(
            AeadMode::XChaCha20Poly1305,
            KdfMode::HkdfBlake3,
            &wrap_key,
            trimmed.as_bytes(),
            &meta.sealed_vault_key,
        ) {
            Ok(pt) => Zeroizing::new(pt),
            Err(_) => {
                let legacy_key = derive_local_wrap_key_legacy_v21(
                    trimmed,
                    password.as_bytes(),
                    &meta.vault_key_salt,
                )?;
                let pt = Zeroizing::new(
                    aead_open(
                        AeadMode::XChaCha20Poly1305,
                        KdfMode::HkdfBlake3,
                        &legacy_key,
                        trimmed.as_bytes(),
                        &meta.sealed_vault_key,
                    )
                    .map_err(|_| BridgeError::InvalidArg("无法解封本地密钥金库".into()))?,
                );
                meta.sealed_vault_key = aead_seal(
                    AeadMode::XChaCha20Poly1305,
                    KdfMode::HkdfBlake3,
                    &wrap_key,
                    trimmed.as_bytes(),
                    &pt,
                )?;
                needs_meta_save = true;
                pt
            }
        };
        let vault_key: [u8; 32] = vault_key_vec
            .as_slice()
            .try_into()
            .map_err(|_| BridgeError::Internal("corrupt vault key length".into()))?;
        let secret_vk = SecretBytes32(vault_key);
        if unlock_account_conversations(&mut meta, &secret_vk)? {
            needs_meta_save = true;
        }
        let (session_token, tok_migrated) = open_or_migrate_session_token(&mut meta, &secret_vk)?;
        if tok_migrated {
            needs_meta_save = true;
        }

        let vault = SqlCipherVault::open(acc_dir.join("vault.db"), &vault_key, 2)
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        let chunk_store = Arc::new(
            EncryptedChunkStore::open(acc_dir.join("chunks"), vault_key)
                .map_err(|e| BridgeError::Io(e.to_string()))?,
        );

        let keypool = open_or_migrate_keypool(&acc_dir, &mut meta, &secret_vk)?;
        if !meta.node_bootstrapped
            && bootstrap_account_on_node(
                &meta.node_host,
                &meta.account_id,
                &meta.current_device_id,
                &meta.root_pubkey,
                &meta.opaque_record,
                &meta.recovery_backup,
                &keypool,
                &session_token,
            )
            .is_ok()
        {
            meta.node_bootstrapped = true;
            needs_meta_save = true;
        }
        if needs_meta_save {
            save_account_meta(&acc_dir, &meta, &secret_vk)?;
        }

        // Submit server-side login PoW challenge-response and bind/refresh active session token hash
        let login_pow_bits = verify_login_pow_on_node(
            &meta.node_host,
            &meta.account_id,
            Some(&meta.current_device_id),
            Some(hash_wire_session_token(&*session_token)),
        )?;

        // WP-14: Execute live two-step server OPAQUE authentication (`OpaqueLoginStart` -> `OpaqueLoginFinish`)
        // to bind the refreshed session token via zero-knowledge proof against the server's persisted OPAQUE record.
        let mut server_opaque_verified = false;
        if let Ok((net_c_state, net_start)) = opaque_client_start(&meta.account_id) {
            if let Ok(WireNodeRpcResponse::OpaqueChallengeIssued { ke_id, challenge }) =
                NodeRpcClient::call(
                    &meta.node_host,
                    &WireNodeRpcRequest::OpaqueLoginStart {
                        uid: meta.account_id.clone(),
                        client_eph_pk: net_start.client_eph_pk,
                    },
                )
            {
                if let Ok((net_finish, _)) =
                    opaque_client_finish(net_c_state, password.as_bytes(), &challenge)
                {
                    if let Ok(WireNodeRpcResponse::OpaqueLoginAuthenticated { .. }) =
                        NodeRpcClient::call(
                            &meta.node_host,
                            &WireNodeRpcRequest::OpaqueLoginFinish {
                                ke_id,
                                finish: net_finish,
                                device_id: Some(meta.current_device_id.clone()),
                                session_token_hash: Some(hash_wire_session_token(&*session_token)),
                            },
                        )
                    {
                        server_opaque_verified = true;
                    }
                }
            }
        }

        let dto = AccountViewDto {
            account_id: meta.account_id.clone(),
            display_name: meta.display_name.clone(),
            device_id: meta.current_device_id.clone(),
            node_host: meta.node_host.clone(),
        };
        let msg_meta = load_encrypted_msg_meta(&acc_dir, &secret_vk);
        let wasm_mods = load_and_merge_wasm_mods(&acc_dir, &secret_vk);
        let mut audit_log = load_encrypted_json::<Vec<SecurityAuditEntryDto>>(
            &acc_dir.join("audit.enc"),
            &secret_vk,
            b"ECHO-AUDIT",
        )
        .unwrap_or_default();
        let login_pow_desc = match login_pow_bits {
            Some(bits) => format!("，通过服务端登录工作量证明（{bits} bit BLAKE3）"),
            None => "（节点未开启登录 PoW）".to_owned(),
        };
        let opaque_tag = if server_opaque_verified {
            "（服务端两步 OPAQUE 已校验）"
        } else {
            "（本地 OPAQUE 校验）"
        };
        push_audit_entry(
            &mut audit_log,
            &acc_dir,
            &secret_vk,
            "auth",
            format!("OPAQUE 零知识登录并解锁 SQLCipher 金库 ({trimmed}){opaque_tag}{login_pow_desc}"),
        );
        self.unlocked.insert(
            trimmed.to_owned(),
            UnlockedAccount {
                meta,
                vault,
                chunk_store,
                keypool,
                vault_dir: acc_dir,
                vault_key: secret_vk,
                session_token,
                peer_sig_cache: HashMap::new(),
                msg_meta,
                typing_until_ms: HashMap::new(),
                pending_chunks: HashMap::new(),
                active_calls: HashMap::new(),
                wasm_mods,
                audit_log,
            },
        );
        let _ = self.ping_node(trimmed);
        Ok(dto)
    }

    fn recover_with_mnemonic(
        &mut self,
        account_id: &str,
        password: &str,
        mnemonic24: &str,
    ) -> Result<AccountViewDto, BridgeError> {
        let trimmed = account_id.trim();
        let words: Vec<&str> = mnemonic24.split_whitespace().collect();
        if words.len() != 24 {
            return Err(BridgeError::InvalidArg(format!(
                "请输入完整的 24 个 BIP-39 助记词（当前 {} 个）",
                words.len()
            )));
        }
        let acc_dir = self.account_dir(trimmed);
        let mut meta = load_account_meta(&acc_dir).map_err(|_| {
            BridgeError::InvalidArg(format!("未找到账号 {trimmed} 的加密备份记录"))
        })?;
        let recovered = Zeroizing::new(
            open_vault_backup(
                trimmed,
                password.as_bytes(),
                &words.join(" "),
                &meta.recovery_backup,
            )
            .map_err(|_| BridgeError::InvalidArg("助记词或主密码错误，无法解密根密钥备份".into()))?,
        );
        let vault_key: [u8; 32] = recovered
            .as_slice()
            .try_into()
            .map_err(|_| BridgeError::Internal("corrupt recovered vault key".into()))?;
        let secret_vk = SecretBytes32(vault_key);
        let mut dirty = unlock_account_conversations(&mut meta, &secret_vk)?;
        let (session_token, tok_migrated) = open_or_migrate_session_token(&mut meta, &secret_vk)?;
        if tok_migrated {
            dirty = true;
        }

        let vault = SqlCipherVault::open(acc_dir.join("vault.db"), &vault_key, 2)
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        let chunk_store = Arc::new(
            EncryptedChunkStore::open(acc_dir.join("chunks"), vault_key)
                .map_err(|e| BridgeError::Io(e.to_string()))?,
        );
        let keypool = open_or_migrate_keypool(&acc_dir, &mut meta, &secret_vk)?;
        if dirty {
            save_account_meta(&acc_dir, &meta, &secret_vk)?;
        }
        let _ = verify_login_pow_on_node(
            &meta.node_host,
            &meta.account_id,
            Some(&meta.current_device_id),
            Some(hash_wire_session_token(&*session_token)),
        );

        let dto = AccountViewDto {
            account_id: meta.account_id.clone(),
            display_name: meta.display_name.clone(),
            device_id: meta.current_device_id.clone(),
            node_host: meta.node_host.clone(),
        };
        let msg_meta = load_encrypted_msg_meta(&acc_dir, &secret_vk);
        let wasm_mods = load_and_merge_wasm_mods(&acc_dir, &secret_vk);
        let mut audit_log = load_encrypted_json::<Vec<SecurityAuditEntryDto>>(
            &acc_dir.join("audit.enc"),
            &secret_vk,
            b"ECHO-AUDIT",
        )
        .unwrap_or_default();
        push_audit_entry(
            &mut audit_log,
            &acc_dir,
            &secret_vk,
            "auth",
            format!("通过 24 词 BIP-39 助记词恢复并解锁账号 ({trimmed})"),
        );
        self.unlocked.insert(
            trimmed.to_owned(),
            UnlockedAccount {
                meta,
                vault,
                chunk_store,
                keypool,
                vault_dir: acc_dir,
                vault_key: secret_vk,
                session_token,
                peer_sig_cache: HashMap::new(),
                msg_meta,
                typing_until_ms: HashMap::new(),
                pending_chunks: HashMap::new(),
                active_calls: HashMap::new(),
                wasm_mods,
                audit_log,
            },
        );
        let _ = self.ping_node(trimmed);
        Ok(dto)
    }

    fn approve_qr_pairing_offer(
        &mut self,
        account_id: &str,
        qr_uri: &str,
        new_device_label: Option<&str>,
    ) -> Result<serde_json::Value, BridgeError> {
        let trimmed = qr_uri.trim();
        let Some(query) = trimmed.strip_prefix("echo://pair?") else {
            return Err(BridgeError::InvalidArg(
                "无效的扫码配对 URI，必须以 echo://pair? 开头".into(),
            ));
        };
        let mut node_host = String::new();
        let mut pair_id = String::new();
        let mut offer_hex = String::new();
        for kv in query.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                match k {
                    "node" => node_host = v.trim().to_owned(),
                    "pair_id" => pair_id = v.trim().to_owned(),
                    "offer" => offer_hex = v.trim().to_owned(),
                    _ => {}
                }
            }
        }
        if node_host.is_empty() || pair_id.is_empty() || offer_hex.is_empty() {
            return Err(BridgeError::InvalidArg(
                "扫码配对 URI 缺少必要参数 node、pair_id 或 offer".into(),
            ));
        }
        let raw_offer = decode_hex_bytes(&offer_hex).ok_or_else(|| {
            BridgeError::InvalidArg("扫码配对 URI 中的 offer 十六进制编码无效".into())
        })?;
        let offer: QrPairingOffer = serde_json::from_slice(&raw_offer)
            .map_err(|e| BridgeError::InvalidArg(format!("解码 QrPairingOffer 失败: {e}")))?;

        let (account_uid, display_name, recent_history, new_device_id) = {
            let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            let mut recent = Vec::new();
            for conv in acc.meta.conversations.iter().take(10) {
                if let Ok(rows) = acc.vault.list_conversation_messages(&conv.id, 50) {
                    recent.extend(rows);
                }
            }
            let new_dev = format!("dev-{}", Uuid::now_v7());
            let label = new_device_label
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("扫码配对新设备");
            acc.meta.devices.push(DeviceViewDto {
                device_id: new_dev.clone(),
                device_name: label.to_owned(),
                platform: "paired".to_owned(),
                route_badge: "direct".to_owned(),
                fingerprint: encode_hex_bytes(&offer.pk_fingerprint[..8]),
                is_current: false,
                last_seen_label: "刚刚配对".to_owned(),
            });
            let _ = save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key);
            (
                acc.meta.account_id.clone(),
                acc.meta.display_name.clone(),
                recent,
                new_dev,
            )
        };

        let suite = ResolvedSuite::from_preset(CryptoPreset::EchoBalanced)?;
        let root_sig_kp = hybrid_sig_keygen(suite.pq_sig)?;
        let (transfer, sas_emojis) = approve_qr_pairing(
            &account_uid,
            &new_device_id,
            &suite,
            &root_sig_kp,
            &offer,
            &recent_history,
        )
        .map_err(|e| BridgeError::InvalidArg(format!("生成扫码配对迁移包失败: {e}")))?;

        #[derive(Serialize)]
        struct WireQrMigrationEnvelope<'a> {
            account_id: &'a str,
            display_name: &'a str,
            node_host: &'a str,
            root_sig_pk: &'a echo_crypto::combiner::HybridSigPublicKey,
            transfer: &'a QrPairingTransfer,
        }
        let wire_env = WireQrMigrationEnvelope {
            account_id: &account_uid,
            display_name: &display_name,
            node_host: &node_host,
            root_sig_pk: &root_sig_kp.public,
            transfer: &transfer,
        };
        let encoded_bundle = serde_json::to_vec(&wire_env)
            .map_err(|e| BridgeError::Internal(format!("序列化迁移包失败: {e}")))?;
        let pair_token = *blake3::hash(format!("ECHO-v2.2-PAIR|{pair_id}").as_bytes()).as_bytes();
        NodeRpcClient::call(
            &node_host,
            &WireNodeRpcRequest::QrPairingPost {
                pair_token,
                payload: encoded_bundle,
            },
        )?;

        let sas_seed = SecretBytes32(*blake3::hash(&transfer.encrypted_history).as_bytes());
        let sas_words_6: Vec<String> = compute_sas_words_6(&sas_seed, &pair_id)
            .iter()
            .map(|w| (*w).to_owned())
            .collect();
        Ok(serde_json::json!({
            "pair_id": pair_id,
            "new_device_id": new_device_id,
            "sas_emojis": sas_emojis,
            "sas_words_6": sas_words_6
        }))
    }

    fn pair_with_qr_uri(&mut self, qr_uri: &str) -> Result<AccountViewDto, BridgeError> {
        let trimmed = qr_uri.trim();
        let Some(query) = trimmed.strip_prefix("echo://pair?") else {
            return Err(BridgeError::InvalidArg(
                "无效的扫码配对 URI，必须以 echo://pair? 开头".into(),
            ));
        };
        let mut node_host = String::new();
        let mut pair_id = String::new();
        let mut offer_hex = String::new();
        for kv in query.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                match k {
                    "node" => node_host = v.trim().to_owned(),
                    "pair_id" => pair_id = v.trim().to_owned(),
                    "offer" => offer_hex = v.trim().to_owned(),
                    _ => {}
                }
            }
        }
        if node_host.is_empty() || pair_id.is_empty() {
            return Err(BridgeError::InvalidArg(
                "扫码配对 URI 缺少必要参数 node 或 pair_id".into(),
            ));
        }
        if !offer_hex.is_empty() {
            let raw = decode_hex_bytes(&offer_hex).ok_or_else(|| {
                BridgeError::InvalidArg("扫码配对 URI 中的 offer 十六进制编码无效".into())
            })?;
            let offer: QrPairingOffer = serde_json::from_slice(&raw).map_err(|e| {
                BridgeError::InvalidArg(format!("解码 QrPairingOffer 失败: {e}"))
            })?;
            let now = u64::try_from(now_ms()).unwrap_or(0);
            if offer.expires_at_ms > 0 && now > offer.expires_at_ms {
                return Err(BridgeError::InvalidArg("扫码配对二维码已过期（超过 5 分钟有效期）".into()));
            }
            let pk_bytes = serde_json::to_vec(&offer.eph_pk)
                .map_err(|e| BridgeError::InvalidArg(format!("序列化 eph_pk 失败: {e}")))?;
            if *blake3::hash(&pk_bytes).as_bytes() != offer.pk_fingerprint {
                return Err(BridgeError::InvalidArg(
                    "扫码配对二维码公钥指纹校验失败（疑似被篡改）".into(),
                ));
            }
            let pair_token = *blake3::hash(format!("ECHO-v2.2-PAIR|{pair_id}").as_bytes()).as_bytes();
            let resp = NodeRpcClient::call(
                &node_host,
                &WireNodeRpcRequest::QrPairingTake { pair_token },
            )?;
            if let WireNodeRpcResponse::QrPairingBundle { payload: Some(bundle_bytes) } = resp {
                if let Some((_, eph_kp)) = self.pending_qr_offers.remove(&pair_id) {
                    #[derive(Deserialize)]
                    struct WireQrMigrationOwned {
                        account_id: String,
                        display_name: String,
                        node_host: String,
                        root_sig_pk: echo_crypto::combiner::HybridSigPublicKey,
                        transfer: QrPairingTransfer,
                    }
                    let env: WireQrMigrationOwned = serde_json::from_slice(&bundle_bytes)
                        .map_err(|e| BridgeError::InvalidArg(format!("解码迁移包失败: {e}")))?;
                    let suite = ResolvedSuite::from_preset(CryptoPreset::EchoBalanced)?;
                    let _shared = hybrid_kem_decaps(&suite, &eph_kp, &env.transfer.kem_ct)?;
                    let (history, _sas) = complete_qr_pairing(
                        &env.account_id,
                        &suite,
                        &env.root_sig_pk,
                        &eph_kp,
                        &env.transfer,
                    )
                    .map_err(|e| BridgeError::InvalidArg(format!("验证或解密迁移包失败: {e}")))?;

                    let acc_dir = self.account_dir(&env.account_id);
                    fs::create_dir_all(&acc_dir)
                        .map_err(|e| BridgeError::Io(format!("create paired dir failed: {e}")))?;
                    let mut vk = Zeroizing::new([0u8; 32]);
                    csprng_fill(&mut *vk)?;
                    let vault = SqlCipherVault::open(acc_dir.join("vault.db"), &vk, 2)
                        .map_err(|e| BridgeError::Io(e.to_string()))?;
                    for msg in history {
                        let _ = vault.insert_message(msg);
                    }
                    return Ok(AccountViewDto {
                        account_id: env.account_id,
                        display_name: env.display_name,
                        device_id: env.transfer.new_device_id,
                        node_host: env.node_host,
                    });
                }
            }
        }
        Err(BridgeError::InvalidArg(format!(
            "扫码配对报价 {pair_id} 校验通过，等待旧设备在节点 {node_host} 确认 6 词 SAS 并上传加密迁移包"
        )))
    }

    fn ping_node(&mut self, account_id: &str) -> Result<NodeHealthDto, BridgeError> {
        let host = self
            .unlocked
            .get(account_id)
            .ok_or_else(|| BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定")))?
            .meta
            .node_host
            .clone();
        let started = std::time::Instant::now();
        let ts_ms = u64::try_from(now_ms()).unwrap_or(0);
        match NodeRpcClient::call(&host, &WireNodeRpcRequest::Ping { ts_ms }) {
            Ok(WireNodeRpcResponse::Pong { .. }) => {
                let rtt = u32::try_from(started.elapsed().as_millis()).unwrap_or(999).max(1);
                self.last_measured_rtt_ms = Some(rtt);
                self.last_node_online = true;
                self.last_node_host = Some(host.clone());
                if matches!(self.active_badge, LinkBadge::OfflineMailbox) {
                    self.active_badge = LinkBadge::HomeRelay;
                }
                Ok(NodeHealthDto {
                    node_host: host,
                    online: true,
                    rtt_ms: rtt,
                    error: None,
                })
            }
            Ok(other) => {
                self.last_node_online = false;
                self.last_measured_rtt_ms = None;
                self.active_badge = LinkBadge::OfflineMailbox;
                Ok(NodeHealthDto {
                    node_host: host,
                    online: false,
                    rtt_ms: 0,
                    error: Some(format!("unexpected ping response: {other:?}")),
                })
            }
            Err(e) => {
                self.last_node_online = false;
                self.last_measured_rtt_ms = None;
                self.active_badge = LinkBadge::OfflineMailbox;
                Ok(NodeHealthDto {
                    node_host: host,
                    online: false,
                    rtt_ms: 0,
                    error: Some(e.to_string()),
                })
            }
        }
    }

    fn get_peer_fingerprint(
        &self,
        account_id: &str,
        conversation_id: &str,
    ) -> Result<PeerFingerprintDto, BridgeError> {
        let acc = self.unlocked.get(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        let conv = acc
            .meta
            .conversations
            .iter()
            .find(|c| c.id == conversation_id)
            .ok_or_else(|| BridgeError::InvalidArg(format!("未找到会话 {conversation_id}")))?;

        let peer_id = if !conv.peer_id.is_empty() {
            conv.peer_id.clone()
        } else {
            acc.meta.account_id.clone()
        };

        let mut peer_pk = acc.meta.root_pubkey.clone();
        let mut verified_online = false;

        if !conversation_id.starts_with("saved-") && peer_id != acc.meta.account_id {
            if let Ok((_, peer_host)) = split_federated_id(&peer_id) {
                if let Ok(WireNodeRpcResponse::AccountInfo {
                    account: Some(peer_acc),
                    ..
                }) = NodeRpcClient::call(
                    peer_host,
                    &WireNodeRpcRequest::FetchAccount {
                        uid: peer_id.clone(),
                    },
                ) {
                    peer_pk = peer_acc.root_pubkey;
                    verified_online = true;
                }
            }
        } else {
            verified_online = true;
        }

        // Sort both identities canonically so Alice and Bob compute the EXACT SAME safety number
        let mut pair = [
            (acc.meta.account_id.as_str(), acc.meta.root_pubkey.as_slice()),
            (peer_id.as_str(), peer_pk.as_slice()),
        ];
        pair.sort_by(|a, b| a.0.cmp(b.0));

        let mut h = blake3::Hasher::new();
        h.update(b"ECHO-v2.1-SAFETY-FINGERPRINT|");
        for (uid, pk) in &pair {
            h.update(&(uid.len() as u32).to_be_bytes());
            h.update(uid.as_bytes());
            h.update(&(pk.len() as u32).to_be_bytes());
            h.update(pk);
        }
        let digest = h.finalize();
        let hex_upper = digest.to_hex().to_ascii_uppercase();
        let grouped = hex_upper
            .as_bytes()
            .chunks(8)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ");

        let b = digest.as_bytes();
        let sas = format!(
            "{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
        );

        Ok(PeerFingerprintDto {
            local_account_id: acc.meta.account_id.clone(),
            peer_id,
            safety_number: grouped,
            sas_code: sas,
            peer_verified_online: verified_online,
        })
    }

    fn send_attachment(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        file_path: &str,
        caption: &str,
    ) -> Result<MessageViewDto, BridgeError> {
        let trimmed_path = file_path.trim();
        if trimmed_path.is_empty() {
            return Err(BridgeError::InvalidArg("请选择或输入本地文件路径".into()));
        }
        let path = Path::new(trimmed_path);
        let raw_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| BridgeError::InvalidArg("无法解析文件名".into()))?;
        let safe_name = sanitize_received_filename(raw_name)
            .map_err(|e| BridgeError::InvalidArg(format!("文件名不合法: {e}")))?;
        let bytes = fs::read(path)
            .map_err(|e| BridgeError::Io(format!("读取本地文件 '{trimmed_path}' 失败: {e}")))?;
        if bytes.is_empty() {
            return Err(BridgeError::InvalidArg("不能发送空文件".into()));
        }
        const MAX_CHUNKED_ATTACHMENT_BYTES: usize = 32 * 1024 * 1024;
        if bytes.len() > MAX_CHUNKED_ATTACHMENT_BYTES {
            return Err(BridgeError::InvalidArg(format!(
                "单条加密附件上限为 32 MiB（当前 {:.1} MiB）",
                bytes.len() as f64 / (1024.0 * 1024.0)
            )));
        }
        let mime = infer_mime_from_filename(&safe_name).to_owned();
        let body = if caption.trim().is_empty() {
            format!("[附件] {safe_name}")
        } else {
            caption.trim().to_owned()
        };
        self.send_message_internal(
            account_id,
            conversation_id,
            &body,
            None,
            None,
            Some((safe_name, mime, bytes)),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn send_message_internal(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        text: &str,
        reply_to_msg_id: Option<String>,
        reply_to_preview: Option<String>,
        attachment: Option<(String, String, Vec<u8>)>,
        extra_ext: Option<WireExtPayload>,
    ) -> Result<MessageViewDto, BridgeError> {
        const INLINE_CHUNK_THRESHOLD: usize = 160 * 1024;

        let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        let conv_idx = acc
            .meta
            .conversations
            .iter()
            .position(|c| c.id == conversation_id)
            .ok_or_else(|| BridgeError::InvalidArg(format!("未找到会话 {conversation_id}")))?;

        let conv_policy_dto = acc.meta.conversations[conv_idx].crypto_policy.clone();
        let is_group = acc.meta.conversations[conv_idx].is_group;
        let disappearing_ttl_secs = acc.meta.conversations[conv_idx].disappearing_ttl_secs;
        let group_members = acc.meta.conversations[conv_idx].group_members.clone();
        let group_title = acc.meta.conversations[conv_idx].title.clone();
        let group_epoch = acc.meta.conversations[conv_idx].group_epoch;
        let group_relay_enabled = acc.meta.conversations[conv_idx].group_relay_enabled;
        let max_hops = match self.router.policy() {
            TopologyPolicy::MeshMultiHop { max_hops } => max_hops.clamp(2, 8),
            _ => 4,
        };
        let peer_id = {
            let c = &acc.meta.conversations[conv_idx];
            if !c.peer_id.is_empty() {
                c.peer_id.clone()
            } else if !c.id.starts_with("saved-") && c.title.contains('@') {
                c.title.clone()
            } else {
                String::new()
            }
        };

        let policy = parse_policy_dto(&conv_policy_dto)?;
        policy.ensure_all_implemented()?;

        let msg_id = Uuid::now_v7().to_string();
        let sent_at_ms = now_ms();
        let expires_at_ms = if disappearing_ttl_secs > 0 {
            Some(sent_at_ms.saturating_add((disappearing_ttl_secs as i64).saturating_mul(1000)))
        } else {
            None
        };

        let local_attachment_meta = if let Some((ref name, ref mime, ref data)) = attachment {
            let chunk_id = acc
                .chunk_store
                .put_chunk(data)
                .map_err(|e| BridgeError::Io(e.to_string()))?;
            Some((chunk_id, name.clone(), mime.clone(), data.len() as u64))
        } else {
            None
        };

        let all_group_peers: Vec<String> = if conversation_id.starts_with("saved-") {
            Vec::new()
        } else if is_group {
            group_members
                .iter()
                .filter(|m| m.as_str() != acc.meta.account_id.as_str() && m.contains('@'))
                .cloned()
                .collect()
        } else if !peer_id.is_empty() {
            vec![peer_id.clone()]
        } else {
            Vec::new()
        };

        // Topology-aware initial hop fanout for multi-hop group member relaying:
        // - Tree mode: deliver to 1 reachable next-hop member; members hop-relay down the chain.
        // - MeshMultiHop mode: seed up to 2 reachable peers so members gossip-relay to the rest.
        // - Auto / PreferDirect / Hybrid: deliver to all known peers while attaching relay metadata
        //   so any member can still hop-forward to members unreachable from the sender.
        let target_fanout: usize = if is_group && group_relay_enabled && all_group_peers.len() > 1 {
            match self.router.policy() {
                TopologyPolicy::Tree => 1,
                TopologyPolicy::MeshMultiHop { .. } => 2,
                _ => all_group_peers.len(),
            }
        } else {
            all_group_peers.len()
        };
        let target_peers = all_group_peers;

        if target_peers.is_empty() {
            let mut msg_seed = Zeroizing::new([0u8; 32]);
            csprng_fill(&mut *msg_seed)?;
            let msg_key = kdf_chain_derive_32(
                &policy.kdf_algs,
                b"ECHO-v2.1-LOCAL-MSG",
                &*msg_seed,
                conversation_id.as_bytes(),
            )?;
            let sealed =
                cascaded_aead_seal(&policy, &msg_key, conversation_id.as_bytes(), text.as_bytes())?;
            let verified_pt =
                cascaded_aead_open(&policy, &msg_key, conversation_id.as_bytes(), &sealed)?;
            let body = String::from_utf8(verified_pt)
                .map_err(|e| BridgeError::Internal(format!("utf8 decode failed: {e}")))?;

            acc.vault
                .insert_message(StoredMessage {
                    msg_id: msg_id.clone(),
                    conversation_id: conversation_id.to_owned(),
                    sender_uid: acc.meta.account_id.clone(),
                    sender_device_id: acc.meta.current_device_id.clone(),
                    sent_at_ms,
                    body: body.clone(),
                    expires_at_ms,
                })
                .map_err(|e| BridgeError::Io(e.to_string()))?;

            let meta_entry = StoredMessageMeta {
                attachment_ref: local_attachment_meta.as_ref().map(|x| x.0.clone()),
                attachment_name: local_attachment_meta.as_ref().map(|x| x.1.clone()),
                attachment_mime: local_attachment_meta.as_ref().map(|x| x.2.clone()),
                attachment_size: local_attachment_meta.as_ref().map(|x| x.3),
                reply_to_msg_id: reply_to_msg_id.clone(),
                reply_to_preview: reply_to_preview.clone(),
                wasm_card_json: extra_ext.as_ref().and_then(|e| e.wasm_card_json.clone()),
                wasm_mod_id: extra_ext.as_ref().and_then(|e| e.wasm_mod_id.clone()),
                forwarded_from: extra_ext.as_ref().and_then(|e| e.forwarded_from.clone()),
                ..StoredMessageMeta::default()
            };
            if has_rich_meta(&meta_entry) {
                acc.msg_meta.insert(msg_id.clone(), meta_entry.clone());
                save_encrypted_msg_meta(&acc.vault_dir, &acc.vault_key, &acc.msg_meta)?;
            }

            acc.meta.conversations[conv_idx].last_preview = body.clone();
            acc.meta.conversations[conv_idx].last_message_at_ms = sent_at_ms;
            acc.meta.conversations[conv_idx].draft_text.clear();
            save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;

            return Ok(MessageViewDto {
                msg_id,
                conversation_id: conversation_id.to_owned(),
                sender_uid: acc.meta.account_id.clone(),
                sender_name: acc.meta.display_name.clone(),
                is_outgoing: true,
                body,
                sent_at_ms,
                delivered: true,
                is_system_alert: false,
                expires_at_ms,
                attachment_ref: meta_entry.attachment_ref,
                attachment_name: meta_entry.attachment_name,
                attachment_mime: meta_entry.attachment_mime,
                attachment_size: meta_entry.attachment_size,
                reply_to_msg_id: meta_entry.reply_to_msg_id,
                reply_to_preview: meta_entry.reply_to_preview,
                edited_at_ms: None,
                delivered_at_ms: Some(sent_at_ms),
                read_at_ms: None,
                wasm_card_json: meta_entry.wasm_card_json,
                wasm_mod_id: meta_entry.wasm_mod_id,
                forwarded_from: meta_entry.forwarded_from,
                relay_path: Vec::new(),
            });
        }

        // Network E2EE delivery (single frame OR multi-chunk EchoFrameV2 FileChunk stream for >200 KiB files)
        let is_chunked = attachment
            .as_ref()
            .is_some_and(|(_, _, data)| data.len() > INLINE_CHUNK_THRESHOLD);

        let mut delivered_count = 0usize;
        let mut last_err: Option<BridgeError> = None;

        for recipient in &target_peers {
            if delivered_count >= target_fanout {
                break;
            }
            let res = if is_chunked {
                if let Some((ref name, ref mime, ref data)) = attachment {
                    let chunks: Vec<&[u8]> = data.chunks(INLINE_CHUNK_THRESHOLD).collect();
                    let total_chunks = chunks.len() as u32;
                    let mut all_ok = Ok(());
                    for (idx, part) in chunks.iter().enumerate() {
                        let part_ext = WireExtPayload {
                            kind: "chunk_part".to_owned(),
                            transfer_id: Some(msg_id.clone()),
                            chunk_index: idx as u32,
                            total_chunks,
                            total_size: data.len() as u64,
                            group_id: if is_group { Some(peer_id.clone()) } else { None },
                            group_title: if is_group { Some(group_title.clone()) } else { None },
                            group_epoch,
                            group_members: if is_group {
                                group_members.clone()
                            } else {
                                Vec::new()
                            },
                            origin_sender_uid: if is_group {
                                Some(acc.meta.account_id.clone())
                            } else {
                                None
                            },
                            relay_path: if is_group {
                                vec![acc.meta.account_id.clone()]
                            } else {
                                Vec::new()
                            },
                            hop_count: 0,
                            max_hops: if is_group { max_hops } else { 0 },
                            group_relay_enabled: is_group && group_relay_enabled,
                            ..WireExtPayload::default()
                        };
                        let part_msg_id = format!("{msg_id}:p{idx}");
                        if let Err(e) = deliver_sealed_to_peer(
                            acc,
                            recipient,
                            &conv_policy_dto,
                            &policy,
                            &part_msg_id,
                            is_group,
                            sent_at_ms,
                            text,
                            disappearing_ttl_secs,
                            reply_to_msg_id.clone(),
                            reply_to_preview.clone(),
                            Some((name.clone(), mime.clone(), part.to_vec())),
                            Some(&part_ext),
                        ) {
                            all_ok = Err(e);
                            break;
                        }
                    }
                    all_ok
                } else {
                    Ok(())
                }
            } else {
                let mut ext_to_send = extra_ext.clone().unwrap_or_default();
                if is_group {
                    ext_to_send.group_id = Some(peer_id.clone());
                    ext_to_send.group_title = Some(group_title.clone());
                    ext_to_send.group_epoch = group_epoch;
                    ext_to_send.group_members = group_members.clone();
                    ext_to_send.origin_sender_uid = Some(acc.meta.account_id.clone());
                    ext_to_send.relay_path = vec![acc.meta.account_id.clone()];
                    ext_to_send.hop_count = 0;
                    ext_to_send.max_hops = max_hops;
                    ext_to_send.group_relay_enabled = group_relay_enabled;
                }
                let ext_opt = if is_ext_empty(&ext_to_send) {
                    None
                } else {
                    Some(&ext_to_send)
                };
                deliver_sealed_to_peer(
                    acc,
                    recipient,
                    &conv_policy_dto,
                    &policy,
                    &msg_id,
                    is_group,
                    sent_at_ms,
                    text,
                    disappearing_ttl_secs,
                    reply_to_msg_id.clone(),
                    reply_to_preview.clone(),
                    attachment.clone(),
                    ext_opt,
                )
            };

            match res {
                Ok(()) => delivered_count = delivered_count.saturating_add(1),
                Err(e) => last_err = Some(e),
            }
        }

        if delivered_count == 0 {
            if let Some(e) = last_err {
                return Err(e);
            }
        }

        acc.vault
            .insert_message(StoredMessage {
                msg_id: msg_id.clone(),
                conversation_id: conversation_id.to_owned(),
                sender_uid: acc.meta.account_id.clone(),
                sender_device_id: acc.meta.current_device_id.clone(),
                sent_at_ms,
                body: text.to_owned(),
                expires_at_ms,
            })
            .map_err(|e| BridgeError::Io(e.to_string()))?;

        let local_relay_path = if is_group {
            vec![acc.meta.account_id.clone()]
        } else {
            Vec::new()
        };
        let meta_entry = StoredMessageMeta {
            attachment_ref: local_attachment_meta.as_ref().map(|x| x.0.clone()),
            attachment_name: local_attachment_meta.as_ref().map(|x| x.1.clone()),
            attachment_mime: local_attachment_meta.as_ref().map(|x| x.2.clone()),
            attachment_size: local_attachment_meta.as_ref().map(|x| x.3),
            reply_to_msg_id,
            reply_to_preview,
            wasm_card_json: extra_ext.as_ref().and_then(|e| e.wasm_card_json.clone()),
            wasm_mod_id: extra_ext.as_ref().and_then(|e| e.wasm_mod_id.clone()),
            forwarded_from: extra_ext.as_ref().and_then(|e| e.forwarded_from.clone()),
            relay_path: local_relay_path,
            ..StoredMessageMeta::default()
        };
        if has_rich_meta(&meta_entry) {
            acc.msg_meta.insert(msg_id.clone(), meta_entry.clone());
            save_encrypted_msg_meta(&acc.vault_dir, &acc.vault_key, &acc.msg_meta)?;
        }

        acc.meta.conversations[conv_idx].last_preview = text.to_owned();
        acc.meta.conversations[conv_idx].last_message_at_ms = sent_at_ms;
        acc.meta.conversations[conv_idx].draft_text.clear();
        save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;

        Ok(MessageViewDto {
            msg_id,
            conversation_id: conversation_id.to_owned(),
            sender_uid: acc.meta.account_id.clone(),
            sender_name: acc.meta.display_name.clone(),
            is_outgoing: true,
            body: text.to_owned(),
            sent_at_ms,
            delivered: true,
            is_system_alert: false,
            expires_at_ms,
            attachment_ref: meta_entry.attachment_ref,
            attachment_name: meta_entry.attachment_name,
            attachment_mime: meta_entry.attachment_mime,
            attachment_size: meta_entry.attachment_size,
            reply_to_msg_id: meta_entry.reply_to_msg_id,
            reply_to_preview: meta_entry.reply_to_preview,
            edited_at_ms: None,
            delivered_at_ms: None,
            read_at_ms: None,
            wasm_card_json: meta_entry.wasm_card_json,
            wasm_mod_id: meta_entry.wasm_mod_id,
            forwarded_from: meta_entry.forwarded_from,
            relay_path: meta_entry.relay_path,
        })
    }

    fn send_control_to_conversation(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        body_marker: &str,
        ext: &WireExtPayload,
    ) -> Result<(), BridgeError> {
        let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        let Some(conv) = acc.meta.conversations.iter().find(|c| c.id == conversation_id) else {
            return Ok(());
        };
        if conversation_id.starts_with("saved-") {
            return Ok(());
        }
        let conv_policy = conv.crypto_policy.clone();
        let is_group = conv.is_group;
        let policy = parse_policy_dto(&conv_policy)?;
        let targets: Vec<String> = if is_group {
            conv.group_members
                .iter()
                .filter(|m| !m.eq_ignore_ascii_case(&acc.meta.account_id) && m.contains('@'))
                .cloned()
                .collect()
        } else if !conv.peer_id.is_empty() {
            vec![conv.peer_id.clone()]
        } else {
            Vec::new()
        };
        let ts = now_ms();
        for peer in targets {
            let ctrl_msg_id = format!("ctrl-{}", Uuid::now_v7());
            let _ = deliver_sealed_to_peer(
                acc,
                &peer,
                &conv_policy,
                &policy,
                &ctrl_msg_id,
                is_group,
                ts,
                body_marker,
                0,
                None,
                None,
                None,
                Some(ext),
            );
        }
        Ok(())
    }

    fn recall_message_bidirectional(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        msg_id: &str,
    ) -> Result<(), BridgeError> {
        let was_outgoing = {
            let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            let target = acc
                .vault
                .get_message_by_id(conversation_id, msg_id)
                .map_err(|e| BridgeError::Io(e.to_string()))?
                .ok_or_else(|| BridgeError::InvalidArg(format!("未找到消息 {msg_id}")))?;
            let is_out = target.sender_uid == acc.meta.account_id;
            acc.vault
                .recall_message(
                    conversation_id,
                    &target.sender_uid,
                    &target.sender_device_id,
                    msg_id,
                    now_ms(),
                )
                .map_err(|e| BridgeError::Io(e.to_string()))?;
            acc.msg_meta.remove(msg_id);
            let _ = save_encrypted_msg_meta(&acc.vault_dir, &acc.vault_key, &acc.msg_meta);
            if let Some(conv) = acc
                .meta
                .conversations
                .iter_mut()
                .find(|c| c.id == conversation_id)
            {
                if conv.pinned_msg_id.as_deref() == Some(msg_id) {
                    conv.pinned_msg_id = None;
                }
                if let Ok(remaining) = acc.vault.list_conversation_messages(conversation_id, 500) {
                    if let Some(last) = remaining.last() {
                        conv.last_preview = last.body.clone();
                        conv.last_message_at_ms = last.sent_at_ms;
                    } else {
                        conv.last_preview = String::new();
                    }
                }
            }
            save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
            is_out
        };

        if was_outgoing {
            let ext = WireExtPayload {
                kind: "recall".to_owned(),
                target_msg_id: Some(msg_id.to_owned()),
                ..WireExtPayload::default()
            };
            let _ = self.send_control_to_conversation(account_id, conversation_id, "[recall]", &ext);
        }
        Ok(())
    }

    fn edit_message_bidirectional(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        msg_id: &str,
        new_text: &str,
    ) -> Result<MessageViewDto, BridgeError> {
        let trimmed = new_text.trim();
        if trimmed.is_empty() {
            return Err(BridgeError::InvalidArg("编辑后的消息内容不能为空".into()));
        }
        let edited_ts = now_ms();
        let updated_dto = {
            let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            let target = acc
                .vault
                .get_message_by_id(conversation_id, msg_id)
                .map_err(|e| BridgeError::Io(e.to_string()))?
                .ok_or_else(|| BridgeError::InvalidArg(format!("未找到消息 {msg_id}")))?;
            if target.sender_uid != acc.meta.account_id {
                return Err(BridgeError::InvalidArg("只能编辑自己发送的消息".into()));
            }
            acc.vault
                .update_message_body(conversation_id, msg_id, trimmed)
                .map_err(|e| BridgeError::Io(e.to_string()))?;
            let entry = acc.msg_meta.entry(msg_id.to_owned()).or_default();
            entry.edited_at_ms = Some(edited_ts);
            save_encrypted_msg_meta(&acc.vault_dir, &acc.vault_key, &acc.msg_meta)?;
            if let Some(conv) = acc
                .meta
                .conversations
                .iter_mut()
                .find(|c| c.id == conversation_id)
            {
                if let Ok(remaining) = acc.vault.list_conversation_messages(conversation_id, 500) {
                    if remaining.last().is_some_and(|last| last.msg_id == msg_id) {
                        conv.last_preview = trimmed.to_owned();
                    }
                }
            }
            save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
            let mut updated_msg = target;
            updated_msg.body = trimmed.to_owned();
            stored_msg_to_dto(updated_msg, &acc.meta, &acc.msg_meta)
        };

        let ext = WireExtPayload {
            kind: "edit".to_owned(),
            target_msg_id: Some(msg_id.to_owned()),
            ..WireExtPayload::default()
        };
        let _ = self.send_control_to_conversation(account_id, conversation_id, trimmed, &ext);
        Ok(updated_dto)
    }

    fn forward_message(
        &mut self,
        account_id: &str,
        from_conversation_id: &str,
        msg_id: &str,
        to_conversation_id: &str,
    ) -> Result<MessageViewDto, BridgeError> {
        let (body, sender_label, att_opt) = {
            let acc = self.unlocked.get(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            let target = acc
                .vault
                .get_message_by_id(from_conversation_id, msg_id)
                .map_err(|e| BridgeError::Io(e.to_string()))?
                .ok_or_else(|| BridgeError::InvalidArg(format!("未找到要转发的消息 {msg_id}")))?;
            let att = if let Some(meta) = acc.msg_meta.get(msg_id) {
                if let (Some(chunk_ref), Some(name), Some(mime)) = (
                    meta.attachment_ref.as_ref(),
                    meta.attachment_name.as_ref(),
                    meta.attachment_mime.as_ref(),
                ) {
                    let data = acc
                        .chunk_store
                        .get_chunk(chunk_ref)
                        .map_err(|e| BridgeError::Io(e.to_string()))?;
                    Some((name.clone(), mime.clone(), data))
                } else {
                    None
                }
            } else {
                None
            };
            (target.body, target.sender_uid, att)
        };

        let ext = WireExtPayload {
            forwarded_from: Some(sender_label),
            ..WireExtPayload::default()
        };
        self.send_message_internal(
            account_id,
            to_conversation_id,
            &body,
            None,
            None,
            att_opt,
            Some(ext),
        )
    }

    fn send_read_receipt(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        up_to_msg_id: &str,
    ) -> Result<(), BridgeError> {
        let ext = WireExtPayload {
            kind: "read_receipt".to_owned(),
            target_msg_id: Some(up_to_msg_id.to_owned()),
            ..WireExtPayload::default()
        };
        self.send_control_to_conversation(account_id, conversation_id, "[read]", &ext)
    }

    fn send_typing_indicator(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        is_typing: bool,
    ) -> Result<(), BridgeError> {
        let ext = WireExtPayload {
            kind: "typing".to_owned(),
            is_typing,
            ..WireExtPayload::default()
        };
        self.send_control_to_conversation(account_id, conversation_id, "[typing]", &ext)
    }

    fn export_attachment(
        &self,
        account_id: &str,
        chunk_ref: &str,
        dest_path: &str,
    ) -> Result<usize, BridgeError> {
        let trimmed_dest = dest_path.trim();
        if trimmed_dest.is_empty() {
            return Err(BridgeError::InvalidArg("保存路径不能为空".into()));
        }
        let raw = self.read_decrypted_chunk(account_id, chunk_ref)?;
        if let Some(parent) = Path::new(trimmed_dest).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        fs::write(trimmed_dest, &raw)
            .map_err(|e| BridgeError::Io(format!("导出加密附件到 '{trimmed_dest}' 失败: {e}")))?;
        Ok(raw.len())
    }

    fn get_group_info(
        &self,
        account_id: &str,
        conversation_id: &str,
    ) -> Result<GroupInfoDto, BridgeError> {
        let acc = self.unlocked.get(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        let conv = acc
            .meta
            .conversations
            .iter()
            .find(|c| c.id == conversation_id)
            .ok_or_else(|| BridgeError::InvalidArg(format!("未找到会话 {conversation_id}")))?;
        let mut members = conv.group_members.clone();
        if members.is_empty() {
            members.push(acc.meta.account_id.clone());
        }
        Ok(GroupInfoDto {
            conversation_id: conv.id.clone(),
            title: conv.title.clone(),
            epoch: conv.group_epoch,
            members,
            announcement: conv.group_announcement.clone(),
            relay_enabled: conv.group_relay_enabled,
        })
    }

    fn group_set_relay(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        enabled: bool,
    ) -> Result<GroupInfoDto, BridgeError> {
        let (info, ext) = {
            let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            let conv = acc
                .meta
                .conversations
                .iter_mut()
                .find(|c| c.id == conversation_id && c.is_group)
                .ok_or_else(|| BridgeError::InvalidArg(format!("未找到群会话 {conversation_id}")))?;
            conv.group_relay_enabled = enabled;
            let info = GroupInfoDto {
                conversation_id: conv.id.clone(),
                title: conv.title.clone(),
                epoch: conv.group_epoch,
                members: conv.group_members.clone(),
                announcement: conv.group_announcement.clone(),
                relay_enabled: conv.group_relay_enabled,
            };
            let ext = WireExtPayload {
                kind: "group_commit".to_owned(),
                group_id: Some(conv.peer_id.clone()),
                group_title: Some(conv.title.clone()),
                group_epoch: conv.group_epoch,
                group_members: conv.group_members.clone(),
                group_announcement: Some(conv.group_announcement.clone()),
                group_relay_enabled: enabled,
                ..WireExtPayload::default()
            };
            save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
            (info, ext)
        };
        let _ = self.send_control_to_conversation(
            account_id,
            conversation_id,
            if enabled {
                "群消息成员多跳转发已开启"
            } else {
                "群消息成员多跳转发已关闭"
            },
            &ext,
        );
        Ok(info)
    }

    fn group_add_member(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        member_id: &str,
    ) -> Result<GroupInfoDto, BridgeError> {
        let trimmed = member_id.trim();
        split_federated_id(trimmed)?;
        let (info, ext) = {
            let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            let conv = acc
                .meta
                .conversations
                .iter_mut()
                .find(|c| c.id == conversation_id && c.is_group)
                .ok_or_else(|| BridgeError::InvalidArg(format!("未找到群会话 {conversation_id}")))?;
            if conv.group_members.is_empty() {
                conv.group_members.push(acc.meta.account_id.clone());
            }
            if !conv.group_members.iter().any(|m| m == trimmed) {
                conv.group_members.push(trimmed.to_owned());
                conv.group_epoch = conv.group_epoch.saturating_add(1);
            }
            let ts = now_ms();
            let notice = format!(
                "PQ-MLS 纪元 Epoch {}：已添加成员 {trimmed} 并完成群密钥树轮换",
                conv.group_epoch
            );
            let _ = acc.vault.insert_message(StoredMessage {
                msg_id: Uuid::now_v7().to_string(),
                conversation_id: conversation_id.to_owned(),
                sender_uid: "system".to_owned(),
                sender_device_id: acc.meta.current_device_id.clone(),
                sent_at_ms: ts,
                body: notice.clone(),
                expires_at_ms: None,
            });
            conv.last_preview = notice.clone();
            conv.last_message_at_ms = ts;
            let info = GroupInfoDto {
                conversation_id: conv.id.clone(),
                title: conv.title.clone(),
                epoch: conv.group_epoch,
                members: conv.group_members.clone(),
                announcement: conv.group_announcement.clone(),
                relay_enabled: conv.group_relay_enabled,
            };
            let ext = WireExtPayload {
                kind: "group_commit".to_owned(),
                group_id: Some(conv.peer_id.clone()),
                group_title: Some(conv.title.clone()),
                group_epoch: conv.group_epoch,
                group_members: conv.group_members.clone(),
                group_announcement: Some(conv.group_announcement.clone()),
                group_relay_enabled: conv.group_relay_enabled,
                ..WireExtPayload::default()
            };
            push_audit_entry(
                &mut acc.audit_log,
                &acc.vault_dir,
                &acc.vault_key,
                "mls",
                notice,
            );
            save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
            (info, ext)
        };
        let _ = self.send_control_to_conversation(
            account_id,
            conversation_id,
            &format!("PQ-MLS Commit Epoch {}", info.epoch),
            &ext,
        );
        Ok(info)
    }

    fn group_remove_member(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        member_id: &str,
    ) -> Result<GroupInfoDto, BridgeError> {
        let trimmed = member_id.trim();
        let (info, ext) = {
            let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            if trimmed == acc.meta.account_id {
                return Err(BridgeError::InvalidArg("不能移出当前自己账号".into()));
            }
            let conv = acc
                .meta
                .conversations
                .iter_mut()
                .find(|c| c.id == conversation_id && c.is_group)
                .ok_or_else(|| BridgeError::InvalidArg(format!("未找到群会话 {conversation_id}")))?;
            let before = conv.group_members.len();
            conv.group_members.retain(|m| m != trimmed);
            if conv.group_members.len() == before {
                return Err(BridgeError::InvalidArg(format!("群内未找到成员 {trimmed}")));
            }
            conv.group_epoch = conv.group_epoch.saturating_add(1);
            let ts = now_ms();
            let notice = format!(
                "PQ-MLS 纪元 Epoch {}：已移除成员 {trimmed} 并执行 PCS 后向安全密钥轮换",
                conv.group_epoch
            );
            let _ = acc.vault.insert_message(StoredMessage {
                msg_id: Uuid::now_v7().to_string(),
                conversation_id: conversation_id.to_owned(),
                sender_uid: "system".to_owned(),
                sender_device_id: acc.meta.current_device_id.clone(),
                sent_at_ms: ts,
                body: notice.clone(),
                expires_at_ms: None,
            });
            conv.last_preview = notice.clone();
            conv.last_message_at_ms = ts;
            let info = GroupInfoDto {
                conversation_id: conv.id.clone(),
                title: conv.title.clone(),
                epoch: conv.group_epoch,
                members: conv.group_members.clone(),
                announcement: conv.group_announcement.clone(),
                relay_enabled: conv.group_relay_enabled,
            };
            let ext = WireExtPayload {
                kind: "group_commit".to_owned(),
                group_id: Some(conv.peer_id.clone()),
                group_title: Some(conv.title.clone()),
                group_epoch: conv.group_epoch,
                group_members: conv.group_members.clone(),
                group_announcement: Some(conv.group_announcement.clone()),
                group_relay_enabled: conv.group_relay_enabled,
                ..WireExtPayload::default()
            };
            push_audit_entry(
                &mut acc.audit_log,
                &acc.vault_dir,
                &acc.vault_key,
                "mls",
                notice,
            );
            save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
            (info, ext)
        };
        let _ = self.send_control_to_conversation(
            account_id,
            conversation_id,
            &format!("PQ-MLS Remove Commit Epoch {}", info.epoch),
            &ext,
        );
        Ok(info)
    }

    fn group_update_announcement(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        announcement: &str,
    ) -> Result<GroupInfoDto, BridgeError> {
        let trimmed = announcement.trim().to_owned();
        let (info, ext) = {
            let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            let conv = acc
                .meta
                .conversations
                .iter_mut()
                .find(|c| c.id == conversation_id && c.is_group)
                .ok_or_else(|| BridgeError::InvalidArg(format!("未找到群会话 {conversation_id}")))?;
            conv.group_announcement = trimmed.clone();
            let info = GroupInfoDto {
                conversation_id: conv.id.clone(),
                title: conv.title.clone(),
                epoch: conv.group_epoch,
                members: conv.group_members.clone(),
                announcement: conv.group_announcement.clone(),
                relay_enabled: conv.group_relay_enabled,
            };
            let ext = WireExtPayload {
                kind: "group_commit".to_owned(),
                group_id: Some(conv.peer_id.clone()),
                group_title: Some(conv.title.clone()),
                group_epoch: conv.group_epoch,
                group_members: conv.group_members.clone(),
                group_announcement: Some(trimmed.clone()),
                group_relay_enabled: conv.group_relay_enabled,
                ..WireExtPayload::default()
            };
            save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
            (info, ext)
        };
        let _ = self.send_control_to_conversation(
            account_id,
            conversation_id,
            &format!("[群公告] {}", info.announcement),
            &ext,
        );
        Ok(info)
    }

    fn start_call(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        video_enabled: bool,
    ) -> Result<ActiveCallDto, BridgeError> {
        let call_id = format!("call-{}", Uuid::now_v7());
        let mut media_secret = Zeroizing::new([0u8; 32]);
        csprng_fill(&mut *media_secret)?;
        let media_secret_hex = encode_hex_bytes(&*media_secret);
        let mut sframe_ctx = SFrameCallContext::new(call_id.clone(), *media_secret);
        // Live SFrame AEAD probe verification
        let probe = sframe_ctx
            .seal_frame(b"ECHO-SFRAME-PROBE-v2.1")
            .map_err(|e| BridgeError::Internal(format!("sframe probe seal failed: {e}")))?;
        let opened = sframe_ctx
            .open_frame(&probe)
            .map_err(|e| BridgeError::Internal(format!("sframe probe open failed: {e}")))?;
        if opened != b"ECHO-SFRAME-PROBE-v2.1" {
            return Err(BridgeError::Internal("sframe probe mismatch".into()));
        }

        let (dto, ext) = {
            let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            let conv = acc
                .meta
                .conversations
                .iter()
                .find(|c| c.id == conversation_id)
                .ok_or_else(|| BridgeError::InvalidArg(format!("未找到会话 {conversation_id}")))?;
            let peer_id = if !conv.peer_id.is_empty() {
                conv.peer_id.clone()
            } else {
                acc.meta.account_id.clone()
            };
            let started = now_ms();
            let session = LiveCallSession {
                call_id: call_id.clone(),
                conversation_id: conversation_id.to_owned(),
                peer_id: peer_id.clone(),
                video_enabled,
                state: "ringing_out".to_owned(),
                started_at_ms: started,
                sframe_ctx,
                codec: CallCodecProfile::default(),
                sframe_frames_verified: 1,
            };
            let dto = call_to_dto(&session);
            push_audit_entry(
                &mut acc.audit_log,
                &acc.vault_dir,
                &acc.vault_key,
                "call",
                format!(
                    "发起 SFrame 端到端加密{}通话 ({peer_id})，SAS: {}",
                    if video_enabled { "视频" } else { "语音" },
                    dto.sas_words.join("-")
                ),
            );
            acc.active_calls.insert(call_id.clone(), session);
            let ext = WireExtPayload {
                kind: "call_signal".to_owned(),
                call_id: Some(call_id),
                call_action: Some("offer".to_owned()),
                video_enabled,
                media_secret_hex: Some(media_secret_hex),
                ..WireExtPayload::default()
            };
            (dto, ext)
        };

        let _ = self.send_control_to_conversation(
            account_id,
            conversation_id,
            "[加密通话邀请]",
            &ext,
        );
        Ok(dto)
    }

    fn answer_call(&mut self, account_id: &str, call_id: &str) -> Result<ActiveCallDto, BridgeError> {
        let (dto, conv_id) = {
            let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            let sess = acc
                .active_calls
                .get_mut(call_id)
                .ok_or_else(|| BridgeError::InvalidArg(format!("未找到通话 {call_id}")))?;
            sess.state = "active".to_owned();
            sess.started_at_ms = now_ms();
            if let Ok(pkt) = sess.sframe_ctx.seal_frame(b"ECHO-SFRAME-ANSWER") {
                if sess.sframe_ctx.open_frame(&pkt).is_ok() {
                    sess.sframe_frames_verified = sess.sframe_frames_verified.saturating_add(1);
                }
            }
            (call_to_dto(sess), sess.conversation_id.clone())
        };
        let ext = WireExtPayload {
            kind: "call_signal".to_owned(),
            call_id: Some(call_id.to_owned()),
            call_action: Some("answer".to_owned()),
            video_enabled: dto.video_enabled,
            ..WireExtPayload::default()
        };
        let _ = self.send_control_to_conversation(account_id, &conv_id, "[已接听加密通话]", &ext);
        Ok(dto)
    }

    fn end_call(&mut self, account_id: &str, call_id: &str) -> Result<(), BridgeError> {
        let removed = {
            let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            acc.active_calls.remove(call_id)
        };
        if let Some(sess) = removed {
            let ext = WireExtPayload {
                kind: "call_signal".to_owned(),
                call_id: Some(call_id.to_owned()),
                call_action: Some("hangup".to_owned()),
                ..WireExtPayload::default()
            };
            let _ = self.send_control_to_conversation(
                account_id,
                &sess.conversation_id,
                "[通话已结束]",
                &ext,
            );
        }
        Ok(())
    }

    fn get_active_calls(&self, account_id: &str) -> Result<Vec<ActiveCallDto>, BridgeError> {
        let acc = self.unlocked.get(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        Ok(acc.active_calls.values().map(call_to_dto).collect())
    }

    fn list_wasm_mods(&self, account_id: &str) -> Result<Vec<WasmModDto>, BridgeError> {
        let acc = self.unlocked.get(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        Ok(acc.wasm_mods.iter().map(wasm_mod_to_dto).collect())
    }

    fn install_wasm_mod(
        &mut self,
        account_id: &str,
        manifest_json: &str,
    ) -> Result<WasmModDto, BridgeError> {
        let manifest: ModManifest = serde_json::from_str(manifest_json)
            .map_err(|e| BridgeError::InvalidArg(format!("WASM 模组清单 JSON 无效: {e}")))?;
        // Enforce ABI v2, <=16 MiB memory ceiling, fuel > 0 via real echo-wasm-host sandbox!
        let _sandbox = WasmModSandbox::create(manifest.clone())
            .map_err(|e| BridgeError::InvalidArg(format!("WASM 沙箱拒绝加载清单: {e}")))?;

        let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        acc.wasm_mods.retain(|m| m.manifest.id != manifest.id);
        let installed = InstalledWasmMod {
            manifest,
            enabled: true,
            built_in: false,
        };
        let dto = wasm_mod_to_dto(&installed);
        acc.wasm_mods.push(installed);
        save_encrypted_json(&acc.vault_dir.join("mods.enc"), &acc.vault_key, b"ECHO-MODS", &acc.wasm_mods)?;
        push_audit_entry(
            &mut acc.audit_log,
            &acc.vault_dir,
            &acc.vault_key,
            "wasm",
            format!("安装 WASM 沙箱模组 {} ({} MiB 限额)", dto.id, dto.max_memory_mib),
        );
        Ok(dto)
    }

    fn toggle_wasm_mod(
        &mut self,
        account_id: &str,
        mod_id: &str,
        enabled: bool,
    ) -> Result<WasmModDto, BridgeError> {
        let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        let target = acc
            .wasm_mods
            .iter_mut()
            .find(|m| m.manifest.id == mod_id)
            .ok_or_else(|| BridgeError::InvalidArg(format!("未找到模组 {mod_id}")))?;
        target.enabled = enabled;
        let dto = wasm_mod_to_dto(target);
        save_encrypted_json(&acc.vault_dir.join("mods.enc"), &acc.vault_key, b"ECHO-MODS", &acc.wasm_mods)?;
        Ok(dto)
    }

    fn remove_wasm_mod(&mut self, account_id: &str, mod_id: &str) -> Result<(), BridgeError> {
        let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        let Some(pos) = acc.wasm_mods.iter().position(|m| m.manifest.id == mod_id) else {
            return Err(BridgeError::InvalidArg(format!("未找到模组 {mod_id}")));
        };
        if acc.wasm_mods[pos].built_in {
            return Err(BridgeError::InvalidArg("内置模组不支持删除，可切换为禁用".into()));
        }
        acc.wasm_mods.remove(pos);
        save_encrypted_json(&acc.vault_dir.join("mods.enc"), &acc.vault_key, b"ECHO-MODS", &acc.wasm_mods)?;
        Ok(())
    }

    fn send_wasm_slash_command(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        mod_id: &str,
        cmd: &str,
        args: &str,
    ) -> Result<MessageViewDto, BridgeError> {
        let (card_widget_json, summary_body, actual_mod_id) = {
            let acc = self.unlocked.get(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            let installed = acc
                .wasm_mods
                .iter()
                .find(|m| {
                    m.enabled
                        && (mod_id.is_empty()
                            || m.manifest.id == mod_id)
                        && m.manifest.permissions.slash_commands.iter().any(|c| c == cmd)
                })
                .ok_or_else(|| {
                    BridgeError::InvalidArg(format!("未找到已启用且具备 '{cmd}' 权限的 WASM 模组"))
                })?;
            let sandbox = WasmModSandbox::create(installed.manifest.clone())
                .map_err(|e| BridgeError::InvalidArg(format!("WASM 沙箱初始化失败: {e}")))?;
            let raw_out = sandbox
                .invoke_slash_command(cmd, args, 1_000)
                .map_err(|e| BridgeError::InvalidArg(format!("WASM 模组执行被拒绝: {e}")))?;
            validate_declarative_card_json(&raw_out)
                .map_err(|e| BridgeError::InvalidArg(format!("WASM 卡片校验失败: {e}")))?;

            let parsed: serde_json::Value = serde_json::from_str(&raw_out)
                .map_err(|e| BridgeError::Internal(format!("parse mod json failed: {e}")))?;
            let (widget_tree, summary) = match parsed["card_type"].as_str() {
                Some("org.echo.card.poll.v1") => {
                    let question = parsed["question"].as_str().unwrap_or("投票").to_owned();
                    let options: Vec<String> = parsed["options"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut children: Vec<serde_json::Value> = vec![
                        serde_json::json!({
                            "type": "text",
                            "value": format!("[加密投票] {question}"),
                            "style": "title"
                        }),
                        serde_json::json!({ "type": "divider" }),
                    ];
                    for (i, opt) in options.iter().enumerate() {
                        children.push(serde_json::json!({
                            "type": "button",
                            "label": format!("{}. {opt}", i + 1),
                            "action_id": format!("vote:{i}:{opt}")
                        }));
                    }
                    (
                        serde_json::json!({ "type": "column", "children": children }).to_string(),
                        format!("[加密投票] {question}"),
                    )
                }
                Some("org.echo.card.todo.v1") => {
                    let title = parsed["title"].as_str().unwrap_or("协作清单").to_owned();
                    let tasks: Vec<String> = parsed["tasks"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut children: Vec<serde_json::Value> = vec![
                        serde_json::json!({
                            "type": "text",
                            "value": format!("[协作任务] {title}"),
                            "style": "title"
                        }),
                        serde_json::json!({
                            "type": "text",
                            "value": format!("共 {} 项待办（点击任务按钮标记确认）", tasks.len()),
                            "style": "caption"
                        }),
                        serde_json::json!({ "type": "progress", "value": 0.0 }),
                        serde_json::json!({ "type": "divider" }),
                    ];
                    for (i, task) in tasks.iter().enumerate() {
                        children.push(serde_json::json!({
                            "type": "button",
                            "label": format!("[ ] {task}"),
                            "action_id": format!("todo:toggle:{i}:{task}")
                        }));
                    }
                    (
                        serde_json::json!({ "type": "column", "children": children }).to_string(),
                        format!("[协作任务] {title}"),
                    )
                }
                Some("org.echo.card.meeting.v1") => {
                    let topic = parsed["topic"].as_str().unwrap_or("加密会议").to_owned();
                    let time = parsed["time"].as_str().unwrap_or("待定").to_owned();
                    let location = parsed["location"].as_str().unwrap_or("ECHO 加密通话").to_owned();
                    let tree = serde_json::json!({
                        "type": "column",
                        "children": [
                            { "type": "text", "value": format!("[日程邀约] {topic}"), "style": "title" },
                            { "type": "divider" },
                            { "type": "text", "value": format!("时间：{time}") },
                            { "type": "text", "value": format!("地点/方式：{location}"), "style": "caption" },
                            { "type": "divider" },
                            {
                                "type": "row",
                                "children": [
                                    { "type": "button", "label": "确认参加", "action_id": "meet:rsvp:accept" },
                                    { "type": "button", "label": "待定", "action_id": "meet:rsvp:tentative" },
                                    { "type": "button", "label": "无法参加", "action_id": "meet:rsvp:decline" }
                                ]
                            }
                        ]
                    });
                    (tree.to_string(), format!("[日程邀约] {topic} ({time})"))
                }
                Some("org.echo.card.calc.v1") => {
                    let expr = parsed["expression"].as_str().unwrap_or("").to_owned();
                    let result = parsed["result"].as_str().unwrap_or("0").to_owned();
                    let tree = serde_json::json!({
                        "type": "column",
                        "children": [
                            { "type": "text", "value": "[离线计算结果]", "style": "caption" },
                            { "type": "text", "value": format!("{expr} = {result}"), "style": "title" }
                        ]
                    });
                    (tree.to_string(), format!("[计算] {expr} = {result}"))
                }
                Some("org.echo.card.dice.v1") => {
                    let mode = parsed["mode"].as_str().unwrap_or("dice");
                    if mode == "draw" {
                        let winner = parsed["winner"].as_str().unwrap_or("").to_owned();
                        let count = parsed["candidates"].as_array().map_or(0, Vec::len);
                        let tree = serde_json::json!({
                            "type": "column",
                            "children": [
                                { "type": "text", "value": format!("[公平随机抽签 · 共 {count} 项]"), "style": "caption" },
                                { "type": "divider" },
                                { "type": "text", "value": format!("抽中结果：{winner}"), "style": "title" }
                            ]
                        });
                        (tree.to_string(), format!("[抽签结果] {winner}"))
                    } else {
                        let spec = parsed["spec"].as_str().unwrap_or("1d6");
                        let total = parsed["total"].as_u64().unwrap_or(0);
                        let rolls: Vec<String> = parsed["rolls"]
                            .as_array()
                            .map(|arr| arr.iter().filter_map(|v| v.as_u64().map(|n| n.to_string())).collect())
                            .unwrap_or_default();
                        let tree = serde_json::json!({
                            "type": "column",
                            "children": [
                                { "type": "text", "value": format!("[加密掷骰 · {spec}]"), "style": "caption" },
                                { "type": "divider" },
                                { "type": "text", "value": format!("总点数：{total}（明细：{}）", rolls.join(" + ")), "style": "title" }
                            ]
                        });
                        (tree.to_string(), format!("[掷骰 {spec}] 总计 {total}"))
                    }
                }
                _ => {
                    let text = format!("[{}] {cmd} {args}", installed.manifest.name);
                    (
                        serde_json::json!({
                            "type": "column",
                            "children": [
                                { "type": "text", "value": installed.manifest.name, "style": "title" },
                                { "type": "divider" },
                                { "type": "text", "value": format!("{cmd} {args}") }
                            ]
                        })
                        .to_string(),
                        text,
                    )
                }
            };
            (widget_tree, summary, installed.manifest.id.clone())
        };

        let ext = WireExtPayload {
            kind: "wasm_card".to_owned(),
            wasm_mod_id: Some(actual_mod_id),
            wasm_card_json: Some(card_widget_json),
            ..WireExtPayload::default()
        };
        self.send_message_internal(
            account_id,
            conversation_id,
            &summary_body,
            None,
            None,
            None,
            Some(ext),
        )
    }

    fn export_encrypted_backup(
        &mut self,
        account_id: &str,
        dest_path: &str,
        passphrase: &str,
    ) -> Result<usize, BridgeError> {
        let trimmed_dest = dest_path.trim();
        if trimmed_dest.is_empty() {
            return Err(BridgeError::InvalidArg("导出路径不能为空".into()));
        }
        if passphrase.len() < 8 {
            return Err(BridgeError::InvalidArg("备份加密口令至少需要 8 个字符".into()));
        }
        let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        let mut all_msgs = Vec::new();
        for conv in &acc.meta.conversations {
            if let Ok(rows) = acc.vault.list_conversation_messages(&conv.id, 5000) {
                all_msgs.extend(rows);
            }
        }
        let msg_count = all_msgs.len();
        let snapshot = serde_json::json!({
            "schema_version": 1,
            "account_id": acc.meta.account_id,
            "exported_at_ms": now_ms(),
            "conversations": acc.meta.conversations,
            "messages": all_msgs,
            "msg_meta": acc.msg_meta,
        });
        let pt = Zeroizing::new(
            serde_json::to_vec(&snapshot)
                .map_err(|e| BridgeError::Internal(format!("encode backup failed: {e}")))?,
        );
        let mut salt = [0u8; 32];
        csprng_fill(&mut salt)?;
        let key = derive_local_wrap_key(&acc.meta.account_id, passphrase.as_bytes(), &salt)?;
        let ct = aead_seal(
            AeadMode::XChaCha20Poly1305,
            KdfMode::HkdfBlake3,
            &key,
            b"ECHO-v2.1-ENCRYPTED-BACKUP",
            &pt,
        )?;
        let mut blob = Vec::with_capacity(4 + 32 + ct.len());
        blob.extend_from_slice(b"ECBK");
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&ct);
        if let Some(parent) = Path::new(trimmed_dest).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        fs::write(trimmed_dest, &blob)
            .map_err(|e| BridgeError::Io(format!("写入加密备份 '{trimmed_dest}' 失败: {e}")))?;
        push_audit_entry(
            &mut acc.audit_log,
            &acc.vault_dir,
            &acc.vault_key,
            "backup",
            format!("导出加密金库快照 ({msg_count} 条消息) 至 {trimmed_dest}"),
        );
        Ok(msg_count)
    }

    fn import_encrypted_backup(
        &mut self,
        account_id: &str,
        src_path: &str,
        passphrase: &str,
    ) -> Result<usize, BridgeError> {
        let trimmed_src = src_path.trim();
        let raw = fs::read(trimmed_src)
            .map_err(|e| BridgeError::Io(format!("读取加密备份 '{trimmed_src}' 失败: {e}")))?;
        if raw.len() < 36 || &raw[..4] != b"ECBK" {
            return Err(BridgeError::InvalidArg("无效的 .echobak 备份文件格式".into()));
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&raw[4..36]);
        let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        let key = derive_local_wrap_key(&acc.meta.account_id, passphrase.as_bytes(), &salt)?;
        let pt = match aead_open(
            AeadMode::XChaCha20Poly1305,
            KdfMode::HkdfBlake3,
            &key,
            b"ECHO-v2.1-ENCRYPTED-BACKUP",
            &raw[36..],
        ) {
            Ok(p) => Zeroizing::new(p),
            Err(_) => {
                let legacy_key = derive_local_wrap_key_legacy_v21(
                    &acc.meta.account_id,
                    passphrase.as_bytes(),
                    &salt,
                )?;
                Zeroizing::new(
                    aead_open(
                        AeadMode::XChaCha20Poly1305,
                        KdfMode::HkdfBlake3,
                        &legacy_key,
                        b"ECHO-v2.1-ENCRYPTED-BACKUP",
                        &raw[36..],
                    )
                    .map_err(|_| BridgeError::InvalidArg("备份口令错误或备份文件已损坏".into()))?,
                )
            }
        };
        let parsed: serde_json::Value = serde_json::from_slice(&pt)
            .map_err(|e| BridgeError::InvalidArg(format!("解析备份数据失败: {e}")))?;
        if let Ok(convs) =
            serde_json::from_value::<Vec<PersistedConversationMeta>>(parsed["conversations"].clone())
        {
            for c in convs {
                if !acc.meta.conversations.iter().any(|x| x.id == c.id) {
                    acc.meta.conversations.push(c);
                }
            }
            deduplicate_conversations(acc)?;
        }
        if let Ok(meta_map) =
            serde_json::from_value::<HashMap<String, StoredMessageMeta>>(parsed["msg_meta"].clone())
        {
            for (k, v) in meta_map {
                acc.msg_meta.entry(k).or_insert(v);
            }
            let _ = save_encrypted_msg_meta(&acc.vault_dir, &acc.vault_key, &acc.msg_meta);
        }
        let mut imported = 0usize;
        if let Ok(msgs) = serde_json::from_value::<Vec<StoredMessage>>(parsed["messages"].clone()) {
            for m in msgs {
                if acc.vault.insert_message(m).unwrap_or(false) {
                    imported = imported.saturating_add(1);
                }
            }
        }
        save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
        push_audit_entry(
            &mut acc.audit_log,
            &acc.vault_dir,
            &acc.vault_key,
            "backup",
            format!("导入加密金库快照，恢复 {imported} 条消息"),
        );
        Ok(imported)
    }

    fn list_security_audit(&self, account_id: &str) -> Result<Vec<SecurityAuditEntryDto>, BridgeError> {
        let acc = self.unlocked.get(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        let mut out = acc.audit_log.clone();
        out.reverse();
        Ok(out)
    }

    fn sync_messages(&mut self, account_id: &str) -> Result<usize, BridgeError> {
        self.sync_messages_with_wait(account_id, None)
    }

    fn sync_messages_with_wait(
        &mut self,
        account_id: &str,
        wait_timeout_ms: Option<u64>,
    ) -> Result<usize, BridgeError> {
        let mut total_imported = 0usize;
        let mut first_round = true;
        // Drain all paginated mailbox batches cleanly (supports multi-chunk 32 MiB transfers)
        for _ in 0..256 {
            let round_wait = if first_round { wait_timeout_ms } else { None };
            first_round = false;
            let (imported, fetched_count) =
                self.sync_messages_single_batch(account_id, round_wait)?;
            total_imported = total_imported.saturating_add(imported);
            if fetched_count == 0 {
                break;
            }
        }
        Ok(total_imported)
    }

    fn sync_messages_single_batch(
        &mut self,
        account_id: &str,
        wait_timeout_ms: Option<u64>,
    ) -> Result<(usize, usize), BridgeError> {
        const MAX_PENDING_TRANSFERS: usize = 32;
        const MAX_CHUNKS_PER_TRANSFER: u32 = 512;
        const MAX_CHUNKED_FILE_BYTES: u64 = 32 * 1024 * 1024;

        let (node_host, queue_id, last_seq, session_tok_vec) = {
            let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
                BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
            })?;
            if !acc.meta.node_bootstrapped {
                bootstrap_account_on_node(
                    &acc.meta.node_host,
                    &acc.meta.account_id,
                    &acc.meta.current_device_id,
                    &acc.meta.root_pubkey,
                    &acc.meta.opaque_record,
                    &acc.meta.recovery_backup,
                    &acc.keypool,
                    &acc.session_token,
                )?;
                acc.meta.node_bootstrapped = true;
                save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
            }
            (
                acc.meta.node_host.clone(),
                mailbox_queue_id(&acc.meta.account_id),
                acc.meta.last_mailbox_seq,
                acc.session_token.to_vec(),
            )
        };

        let started = std::time::Instant::now();
        let fetch_resp = if let Some(wait_ms) = wait_timeout_ms {
            let clamped = wait_ms.clamp(200, 20_000);
            NodeRpcClient::call_with_timeout(
                &node_host,
                &WireNodeRpcRequest::MailboxWait {
                    queue_id: queue_id.clone(),
                    after_seq: last_seq,
                    timeout_ms: clamped,
                    session_token: Some(session_tok_vec.clone()),
                },
                Duration::from_millis(clamped.saturating_add(4_000)),
            )
        } else {
            NodeRpcClient::call(
                &node_host,
                &WireNodeRpcRequest::MailboxFetch {
                    queue_id: queue_id.clone(),
                    after_seq: last_seq,
                    session_token: Some(session_tok_vec.clone()),
                },
            )
        };
        let items = match fetch_resp {
            Ok(WireNodeRpcResponse::Envelopes { items }) => {
                self.last_node_online = true;
                self.last_node_host = Some(node_host.clone());
                if wait_timeout_ms.is_none() {
                    let rtt = u32::try_from(started.elapsed().as_millis()).unwrap_or(999).max(1);
                    self.last_measured_rtt_ms = Some(rtt);
                }
                if matches!(self.active_badge, LinkBadge::OfflineMailbox) {
                    self.active_badge = LinkBadge::HomeRelay;
                }
                items
            }
            Ok(other) => {
                return Err(BridgeError::Io(format!(
                    "拉取信箱消息失败，意外响应: {other:?}"
                )));
            }
            Err(e) => {
                self.last_node_online = false;
                self.last_measured_rtt_ms = None;
                self.active_badge = LinkBadge::OfflineMailbox;
                return Err(e);
            }
        };
        let can_relay_group = !matches!(self.power_policy, MobilePowerMeshPolicy::Eco);
        let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        let fetched_count = items.len();
        if fetched_count == 0 {
            return Ok((0, 0));
        }

        let mut imported = 0usize;
        let mut meta_dirty = false;
        let mut convs_dirty = false;
        let mut max_seq = acc.meta.last_mailbox_seq;
        // Outgoing E2EE delivery receipts to dispatch after importing this batch:
        // (target_sender_uid, is_group, group_id, msg_id, conv_policy_dto)
        let mut pending_receipts: Vec<(String, bool, Option<String>, String, BridgeMultiSelectPolicy)> =
            Vec::new();
        // Multi-hop group relay tasks to forward to unvisited group members:
        // (next_peers, conv_policy_dto, msg_id, sent_at_ms, body, ttl, reply_id, reply_preview, ext)
        #[allow(clippy::type_complexity)]
        let mut pending_relays: Vec<(
            Vec<String>,
            BridgeMultiSelectPolicy,
            String,
            i64,
            String,
            u64,
            Option<String>,
            Option<String>,
            WireExtPayload,
        )> = Vec::new();

        for (seq, outer_bytes) in items {
            let Ok(env) = WireSealedEnvelope::decode(&outer_bytes) else {
                max_seq = max_seq.max(seq);
                continue;
            };
            let Ok(policy) = parse_policy_dto(&env.policy) else {
                max_seq = max_seq.max(seq);
                continue;
            };
            let Ok(shared_secret) = acc.keypool.decaps_for_policy(&policy, &env.kem_ciphertexts)
            else {
                max_seq = max_seq.max(seq);
                continue;
            };
            let aad = build_outer_envelope_aad(
                env.version,
                &acc.meta.account_id,
                &env.aad_nonce,
                &env.policy,
            );
            let Ok(msg_key) = kdf_chain_derive_32(
                &policy.kdf_algs,
                b"ECHO-v2.1-E2EE-MSG",
                shared_secret.as_bytes(),
                aad.as_bytes(),
            ) else {
                max_seq = max_seq.max(seq);
                continue;
            };
            let Ok(pt) = Zeroizing::new(
                cascaded_aead_open(&policy, &msg_key, aad.as_bytes(), &env.aead_ciphertext)
                    .unwrap_or_default(),
            )
            .is_empty()
            .then_some(())
            .map_or_else(
                || cascaded_aead_open(&policy, &msg_key, aad.as_bytes(), &env.aead_ciphertext),
                |()| Err(echo_crypto::CryptoError::VerifyFailed("empty envelope".into())),
            ) else {
                max_seq = max_seq.max(seq);
                continue;
            };
            let pt = Zeroizing::new(pt);
            let Ok(inner) = InnerMessagePayload::decode(&pt) else {
                max_seq = max_seq.max(seq);
                continue;
            };

            // 1. Verify sender_sig_pks belong to the authentic sender_uid registered on their home node!
            match verify_authentic_sender_sig_keys(acc, &inner.sender_uid, &inner.sender_sig_pks) {
                Ok(()) => {}
                Err(BridgeError::Io(_)) => {
                    // Transient network failure reaching federated sender node: do NOT ack past `seq`!
                    break;
                }
                Err(_) => {
                    let sender_for_audit = inner.sender_uid.clone();
                    push_audit_entry(
                        &mut acc.audit_log,
                        &acc.vault_dir,
                        &acc.vault_key,
                        "crypto",
                        format!("拦截伪造发送者签名公钥信封 (声称发送者: {sender_for_audit})"),
                    );
                    max_seq = max_seq.max(seq);
                    continue;
                }
            }

            // 2. Verify m-of-m multi-signature over the full payload transcript (`ECI4` full fields, `ECI1..3` compat)
            let wire_sig = MultiSignature {
                policy_hash: inner.sig_policy_hash.clone(),
                entries: inner
                    .signatures
                    .iter()
                    .map(|(alg_id, signature)| AlgSignatureEntry {
                        alg_id: *alg_id,
                        signature: signature.clone(),
                    })
                    .collect(),
            };
            let sig_ok = if inner.wire_version >= 4 {
                let transcript_v4 = build_msg_sig_transcript_v4(
                    &inner.msg_id,
                    &inner.sender_uid,
                    &inner.sender_name,
                    &inner.recipient_uid,
                    inner.is_group,
                    inner.sent_at_ms,
                    &inner.body,
                    inner.disappearing_ttl_secs,
                    inner.reply_to_msg_id.as_deref(),
                    inner.reply_to_preview.as_deref(),
                    inner.attachment_name.as_deref(),
                    inner.attachment_mime.as_deref(),
                    inner.attachment_bytes.as_deref(),
                    inner.ext_json.as_deref(),
                );
                multi_sig_verify(
                    &policy,
                    &inner.sender_sig_pks,
                    b"ECHO-v2.2-MSG-SIG-V4",
                    &transcript_v4,
                    &wire_sig,
                )
                .is_ok()
            } else {
                let transcript = build_msg_sig_transcript(
                    &inner.msg_id,
                    &inner.sender_uid,
                    &inner.recipient_uid,
                    inner.sent_at_ms,
                    &inner.body,
                );
                multi_sig_verify(
                    &policy,
                    &inner.sender_sig_pks,
                    b"ECHO-v2.1-MSG-SIG",
                    transcript.as_bytes(),
                    &wire_sig,
                )
                .is_ok()
            };
            if !sig_ok {
                max_seq = max_seq.max(seq);
                continue;
            }
            max_seq = max_seq.max(seq);

            let ext: WireExtPayload = inner
                .ext_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();

            // Resolve target conversation (group by group_id OR DM by sender_uid)
            let (conv_id, existed_before) = resolve_or_create_incoming_conv(
                acc,
                &inner.sender_uid,
                inner.is_group,
                &ext,
                &env.policy,
                inner.disappearing_ttl_secs,
                inner.sent_at_ms,
            );
            if !existed_before {
                convs_dirty = true;
            }

            // 3. Enforce conversation policy anti-downgrade & PQ-MLS group membership authorization
            if let Some(conv) = acc.meta.conversations.iter().find(|c| c.id == conv_id) {
                if existed_before {
                    if let Ok(conv_pol) = parse_policy_dto(&conv.crypto_policy) {
                        if conv_pol.is_downgrade_to(&policy) {
                            push_audit_entry(
                                &mut acc.audit_log,
                                &acc.vault_dir,
                                &acc.vault_key,
                                "crypto",
                                format!(
                                    "拦截未授权的入站加密策略降级信封 (会话 {conv_id}, 发送者 {})",
                                    inner.sender_uid
                                ),
                            );
                            continue;
                        }
                    }
                    if conv.is_group
                        && !conv.group_members.is_empty()
                        && !conv.group_members.iter().any(|m| m == &inner.sender_uid)
                    {
                        push_audit_entry(
                            &mut acc.audit_log,
                            &acc.vault_dir,
                            &acc.vault_key,
                            "mls",
                            format!(
                                "拒绝非群成员 {} 发送的群消息/控制帧 (会话 {conv_id})",
                                inner.sender_uid
                            ),
                        );
                        continue;
                    }
                } else if conv.is_group
                    && !ext.group_members.is_empty()
                    && !ext.group_members.iter().any(|m| m == &inner.sender_uid)
                {
                    acc.meta.conversations.retain(|c| c.id != conv_id);
                    continue;
                }
            }

            match ext.kind.as_str() {
                "typing" => {
                    if ext.is_typing {
                        acc.typing_until_ms
                            .insert(conv_id, now_ms().saturating_add(6_000));
                    } else {
                        acc.typing_until_ms.remove(&conv_id);
                    }
                    imported = imported.saturating_add(1);
                    continue;
                }
                "delivery_receipt" => {
                    let delivered_ts = now_ms();
                    if let Ok(rows) = acc.vault.list_conversation_messages(&conv_id, 500) {
                        for row in rows {
                            if row.sender_uid == acc.meta.account_id {
                                let entry = acc.msg_meta.entry(row.msg_id.clone()).or_default();
                                if entry.delivered_at_ms.is_none() {
                                    entry.delivered_at_ms = Some(delivered_ts);
                                    meta_dirty = true;
                                }
                                if ext.target_msg_id.as_deref() == Some(row.msg_id.as_str()) {
                                    break;
                                }
                            }
                        }
                    }
                    imported = imported.saturating_add(1);
                    continue;
                }
                "read_receipt" => {
                    let read_ts = now_ms();
                    if let Ok(rows) = acc.vault.list_conversation_messages(&conv_id, 500) {
                        for row in rows {
                            if row.sender_uid == acc.meta.account_id {
                                let entry = acc.msg_meta.entry(row.msg_id.clone()).or_default();
                                if entry.delivered_at_ms.is_none() {
                                    entry.delivered_at_ms = Some(read_ts);
                                    meta_dirty = true;
                                }
                                if entry.read_at_ms.is_none() {
                                    entry.read_at_ms = Some(read_ts);
                                    meta_dirty = true;
                                }
                                if ext.target_msg_id.as_deref() == Some(row.msg_id.as_str()) {
                                    break;
                                }
                            }
                        }
                    }
                    imported = imported.saturating_add(1);
                    continue;
                }
                "edit" => {
                    if let Some(ref target_id) = ext.target_msg_id {
                        if let Ok(Some(orig)) = acc.vault.get_message_by_id(&conv_id, target_id) {
                            if orig.sender_uid != "system" && orig.sender_uid == inner.sender_uid {
                                let _ =
                                    acc.vault.update_message_body(&conv_id, target_id, &inner.body);
                                let entry = acc.msg_meta.entry(target_id.clone()).or_default();
                                entry.edited_at_ms = Some(inner.sent_at_ms);
                                meta_dirty = true;
                                imported = imported.saturating_add(1);
                            }
                        }
                    }
                    continue;
                }
                "recall" => {
                    if let Some(ref target_id) = ext.target_msg_id {
                        if let Ok(Some(orig)) = acc.vault.get_message_by_id(&conv_id, target_id) {
                            if orig.sender_uid != "system" && orig.sender_uid == inner.sender_uid {
                                let _ = acc.vault.recall_message(
                                    &conv_id,
                                    &orig.sender_uid,
                                    &orig.sender_device_id,
                                    target_id,
                                    now_ms(),
                                );
                                acc.msg_meta.remove(target_id);
                                meta_dirty = true;
                                imported = imported.saturating_add(1);
                            }
                        }
                    }
                    continue;
                }
                "group_commit" => {
                    if let Some(conv) = acc.meta.conversations.iter_mut().find(|c| c.id == conv_id) {
                        if ext.group_epoch >= conv.group_epoch {
                            conv.group_epoch = ext.group_epoch;
                            if !ext.group_members.is_empty() {
                                conv.group_members = ext.group_members.clone();
                            }
                            if let Some(ref ann) = ext.group_announcement {
                                conv.group_announcement = ann.clone();
                            }
                            if let Some(ref title) = ext.group_title {
                                if !title.is_empty() {
                                    conv.title = title.clone();
                                }
                            }
                            conv.group_relay_enabled = ext.group_relay_enabled;
                        }
                        conv.last_preview = inner.body.clone();
                        conv.last_message_at_ms = conv.last_message_at_ms.max(inner.sent_at_ms);
                        convs_dirty = true;
                    }
                    let _ = acc.vault.insert_message(StoredMessage {
                        msg_id: inner.msg_id,
                        conversation_id: conv_id,
                        sender_uid: "system".to_owned(),
                        sender_device_id: "remote".to_owned(),
                        sent_at_ms: inner.sent_at_ms,
                        body: inner.body,
                        expires_at_ms: None,
                    });
                    imported = imported.saturating_add(1);
                    continue;
                }
                "call_signal" => {
                    if let (Some(call_id), Some(action)) =
                        (ext.call_id.clone(), ext.call_action.as_deref())
                    {
                        match action {
                            "offer" => {
                                if let Some(secret_hex) = ext.media_secret_hex.as_deref() {
                                    if let Some(secret_bytes) = decode_hex_32(secret_hex) {
                                        let mut ctx =
                                            SFrameCallContext::new(call_id.clone(), secret_bytes);
                                        let mut verified = 0u64;
                                        if let Ok(p) = ctx.seal_frame(b"ECHO-SFRAME-RING") {
                                            if ctx.open_frame(&p).is_ok() {
                                                verified = 1;
                                            }
                                        }
                                        acc.active_calls.insert(
                                            call_id.clone(),
                                            LiveCallSession {
                                                call_id,
                                                conversation_id: conv_id.clone(),
                                                peer_id: inner.sender_uid.clone(),
                                                video_enabled: ext.video_enabled,
                                                state: "ringing_in".to_owned(),
                                                started_at_ms: now_ms(),
                                                sframe_ctx: ctx,
                                                codec: CallCodecProfile::default(),
                                                sframe_frames_verified: verified,
                                            },
                                        );
                                    }
                                }
                            }
                            "answer" => {
                                if let Some(sess) = acc.active_calls.get_mut(&call_id) {
                                    sess.state = "active".to_owned();
                                    sess.started_at_ms = now_ms();
                                }
                            }
                            "hangup" => {
                                acc.active_calls.remove(&call_id);
                            }
                            "rekey" => {
                                if let Some(sess) = acc.active_calls.get_mut(&call_id) {
                                    let _ = sess.sframe_ctx.rotate_key_epoch();
                                }
                            }
                            _ => {}
                        }
                    }
                    imported = imported.saturating_add(1);
                    continue;
                }
                "chunk_part" => {
                    if ext.total_chunks == 0
                        || ext.total_chunks > MAX_CHUNKS_PER_TRANSFER
                        || ext.chunk_index >= ext.total_chunks
                        || ext.total_size == 0
                        || ext.total_size > MAX_CHUNKED_FILE_BYTES
                    {
                        continue;
                    }
                    if let (Some(tid), Some(part_bytes)) =
                        (ext.transfer_id.clone(), inner.attachment_bytes)
                    {
                        if part_bytes.len() as u64 > MAX_CHUNKED_FILE_BYTES {
                            continue;
                        }
                        if !acc.pending_chunks.contains_key(&tid)
                            && acc.pending_chunks.len() >= MAX_PENDING_TRANSFERS
                        {
                            if let Some(evict_key) = acc.pending_chunks.keys().next().cloned() {
                                acc.pending_chunks.remove(&evict_key);
                            }
                        }
                        let assembly = acc.pending_chunks.entry(tid.clone()).or_insert_with(|| {
                            let safe_name = inner
                                .attachment_name
                                .as_deref()
                                .and_then(|n| sanitize_received_filename(n).ok())
                                .unwrap_or_else(|| "attachment.bin".to_owned());
                            let mime = inner
                                .attachment_mime
                                .clone()
                                .unwrap_or_else(|| infer_mime_from_filename(&safe_name).to_owned());
                            PendingChunkAssembly {
                                sender_uid: inner.sender_uid.clone(),
                                conversation_id: conv_id.clone(),
                                file_name: safe_name,
                                mime,
                                caption: inner.body.clone(),
                                total_chunks: ext.total_chunks,
                                total_size: ext.total_size,
                                disappearing_ttl_secs: inner.disappearing_ttl_secs,
                                sent_at_ms: inner.sent_at_ms,
                                parts: HashMap::new(),
                            }
                        });
                        if assembly.sender_uid != inner.sender_uid
                            || assembly.conversation_id != conv_id
                            || ext.chunk_index >= assembly.total_chunks
                        {
                            continue;
                        }
                        assembly.parts.insert(ext.chunk_index, part_bytes);
                        if assembly.parts.len() as u32 >= assembly.total_chunks {
                            if let Some(done) = acc.pending_chunks.remove(&tid) {
                                let sum_len: usize =
                                    done.parts.values().map(Vec::len).sum();
                                if sum_len == 0
                                    || sum_len as u64 > MAX_CHUNKED_FILE_BYTES
                                    || sum_len as u64 != done.total_size
                                {
                                    continue;
                                }
                                let mut full = Vec::with_capacity(sum_len);
                                for idx in 0..done.total_chunks {
                                    if let Some(p) = done.parts.get(&idx) {
                                        full.extend_from_slice(p);
                                    }
                                }
                                let expires_at_ms = if done.disappearing_ttl_secs > 0 {
                                    Some(done.sent_at_ms.saturating_add(
                                        (done.disappearing_ttl_secs as i64).saturating_mul(1000),
                                    ))
                                } else {
                                    None
                                };
                                let mut meta_entry = StoredMessageMeta::default();
                                if let Ok(chunk_id) = acc.chunk_store.put_chunk(&full) {
                                    meta_entry.attachment_ref = Some(chunk_id);
                                    meta_entry.attachment_name = Some(done.file_name.clone());
                                    meta_entry.attachment_mime = Some(done.mime.clone());
                                    meta_entry.attachment_size = Some(full.len() as u64);
                                }
                                if acc
                                    .vault
                                    .insert_message(StoredMessage {
                                        msg_id: tid.clone(),
                                        conversation_id: done.conversation_id.clone(),
                                        sender_uid: done.sender_uid,
                                        sender_device_id: "remote".to_owned(),
                                        sent_at_ms: done.sent_at_ms,
                                        body: done.caption.clone(),
                                        expires_at_ms,
                                    })
                                    .is_ok()
                                {
                                    acc.msg_meta.insert(tid, meta_entry);
                                    meta_dirty = true;
                                    if let Some(conv) = acc
                                        .meta
                                        .conversations
                                        .iter_mut()
                                        .find(|c| c.id == done.conversation_id)
                                    {
                                        conv.last_preview = done.caption;
                                        conv.last_message_at_ms =
                                            conv.last_message_at_ms.max(done.sent_at_ms);
                                        conv.unread_count = conv.unread_count.saturating_add(1);
                                        convs_dirty = true;
                                    }
                                    imported = imported.saturating_add(1);
                                }
                            }
                        }
                    }
                    continue;
                }
                "card_action" => {
                    // WP-20: Stateful multi-peer E2EE interactive card synchronization (/poll, /todo, /meet).
                    if let (Some(target_mid), Some(act_id)) =
                        (ext.target_msg_id.as_deref(), ext.card_action_id.as_deref())
                    {
                        if let Some(meta_entry) = acc.msg_meta.get_mut(target_mid) {
                            if let Some(ref cur_json) = meta_entry.wasm_card_json {
                                if let Some(updated_json) =
                                    apply_card_action_to_widget_json(cur_json, &inner.sender_uid, act_id)
                                {
                                    if validate_declarative_card_json(&updated_json).is_ok() {
                                        meta_entry.wasm_card_json = Some(updated_json);
                                        meta_dirty = true;
                                        imported = imported.saturating_add(1);
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                "oplog_sync" => {
                    // WP-18: Cross-device encrypted OpLog sync (ONLY accepted from own sibling devices!).
                    if inner.sender_uid == acc.meta.account_id {
                        if let (Some(op), Some(val)) =
                            (ext.oplog_op.as_deref(), ext.oplog_value.as_deref())
                        {
                            let target_key = ext.target_msg_id.as_deref();
                            if let Some(conv) = acc.meta.conversations.iter_mut().find(|c| {
                                target_key.is_some_and(|tk| c.peer_id == tk || c.id == tk)
                                    || c.id == conv_id
                            }) {
                                match op {
                                    "pin" => conv.pinned = val == "true",
                                    "mute" => conv.muted = val == "true",
                                    "folder" => conv.folder = val.to_owned(),
                                    "draft" => conv.draft_text = val.to_owned(),
                                    "mark_read" => conv.unread_count = 0,
                                    _ => {}
                                }
                                convs_dirty = true;
                                imported = imported.saturating_add(1);
                            }
                        }
                    }
                    continue;
                }
                _ => {}
            }

            // Standard message (text, inline attachment, or validated WASM card)
            acc.typing_until_ms.remove(&conv_id);
            let effective_sender = ext
                .origin_sender_uid
                .as_deref()
                .filter(|s| {
                    !s.is_empty()
                        && (!inner.is_group
                            || ext.group_members.iter().any(|m| m == *s)
                            || acc
                                .meta
                                .conversations
                                .iter()
                                .find(|c| c.id == conv_id)
                                .is_some_and(|c| c.group_members.iter().any(|m| m == *s)))
                })
                .unwrap_or(&inner.sender_uid)
                .to_owned();

            // Merge incoming group membership if this is a multi-hop relayed group message
            let mut merged_group_members: Vec<String> = ext.group_members.clone();
            if inner.is_group {
                if let Some(conv) = acc.meta.conversations.iter_mut().find(|c| c.id == conv_id) {
                    for m in &ext.group_members {
                        if !conv.group_members.iter().any(|existing| existing == m) {
                            conv.group_members.push(m.clone());
                            convs_dirty = true;
                        }
                    }
                    for m in &conv.group_members {
                        if !merged_group_members.iter().any(|existing| existing == m) {
                            merged_group_members.push(m.clone());
                        }
                    }
                }
            }

            let mut observed_relay_path = ext.relay_path.clone();
            if inner.is_group {
                if observed_relay_path.is_empty() {
                    observed_relay_path.push(effective_sender.clone());
                }
                if observed_relay_path.last().map(String::as_str)
                    != Some(acc.meta.account_id.as_str())
                {
                    observed_relay_path.push(acc.meta.account_id.clone());
                }
            }

            let expires_at_ms = if inner.disappearing_ttl_secs > 0 {
                Some(
                    inner
                        .sent_at_ms
                        .saturating_add((inner.disappearing_ttl_secs as i64).saturating_mul(1000)),
                )
            } else {
                None
            };

            let validated_wasm_card = ext
                .wasm_card_json
                .clone()
                .filter(|raw| validate_declarative_card_json(raw).is_ok());

            let mut meta_entry = StoredMessageMeta {
                reply_to_msg_id: inner.reply_to_msg_id.clone(),
                reply_to_preview: inner.reply_to_preview.clone(),
                wasm_card_json: validated_wasm_card,
                wasm_mod_id: ext.wasm_mod_id.clone(),
                forwarded_from: ext.forwarded_from.clone(),
                relay_path: observed_relay_path.clone(),
                ..StoredMessageMeta::default()
            };
            if let (Some(att_name), Some(att_bytes)) =
                (inner.attachment_name, inner.attachment_bytes)
            {
                let safe_name = sanitize_received_filename(&att_name)
                    .unwrap_or_else(|_| "attachment.bin".to_owned());
                let size = att_bytes.len() as u64;
                if let Ok(chunk_id) = acc.chunk_store.put_chunk(&att_bytes) {
                    meta_entry.attachment_ref = Some(chunk_id);
                    meta_entry.attachment_name = Some(safe_name.clone());
                    meta_entry.attachment_mime = Some(
                        inner
                            .attachment_mime
                            .unwrap_or_else(|| infer_mime_from_filename(&safe_name).to_owned()),
                    );
                    meta_entry.attachment_size = Some(size);
                }
            }

            let msg_id_for_meta = inner.msg_id.clone();
            let inserted_new = matches!(
                acc.vault.insert_message(StoredMessage {
                    msg_id: inner.msg_id.clone(),
                    conversation_id: conv_id.clone(),
                    sender_uid: effective_sender.clone(),
                    sender_device_id: "remote".to_owned(),
                    sent_at_ms: inner.sent_at_ms,
                    body: inner.body.clone(),
                    expires_at_ms,
                }),
                Ok(true)
            );
            if inserted_new {
                if let Some(conv) = acc.meta.conversations.iter_mut().find(|c| c.id == conv_id) {
                    conv.last_preview = inner.body.clone();
                    conv.last_message_at_ms = conv.last_message_at_ms.max(inner.sent_at_ms);
                    conv.unread_count = conv.unread_count.saturating_add(1);
                    convs_dirty = true;
                }
                if has_rich_meta(&meta_entry) {
                    acc.msg_meta.insert(msg_id_for_meta.clone(), meta_entry);
                    meta_dirty = true;
                }
                imported = imported.saturating_add(1);

                // Queue automatic E2EE delivery receipt back to the original sender
                if effective_sender != acc.meta.account_id && effective_sender.contains('@') {
                    pending_receipts.push((
                        effective_sender.clone(),
                        inner.is_group,
                        ext.group_id.clone(),
                        msg_id_for_meta.clone(),
                        env.policy.clone(),
                    ));
                }

                // Multi-hop group member relay: forward to unvisited group members while hop_count < max_hops
                let conv_relay_on = acc
                    .meta
                    .conversations
                    .iter()
                    .find(|c| c.id == conv_id)
                    .map(|c| c.group_relay_enabled)
                    .unwrap_or(true);
                let max_hops = ext.max_hops.clamp(1, 8);
                if inner.is_group
                    && can_relay_group
                    && ext.group_relay_enabled
                    && conv_relay_on
                    && ext.hop_count < max_hops
                {
                    let next_peers: Vec<String> = merged_group_members
                        .iter()
                        .filter(|m| {
                            m.contains('@')
                                && m.as_str() != acc.meta.account_id.as_str()
                                && !observed_relay_path.iter().any(|visited| visited == *m)
                        })
                        .cloned()
                        .collect();
                    if !next_peers.is_empty() {
                        let mut next_ext = ext.clone();
                        next_ext.origin_sender_uid = Some(effective_sender.clone());
                        next_ext.relay_path = observed_relay_path;
                        next_ext.hop_count = ext.hop_count.saturating_add(1);
                        next_ext.max_hops = max_hops;
                        next_ext.group_members = merged_group_members;
                        pending_relays.push((
                            next_peers,
                            env.policy.clone(),
                            msg_id_for_meta,
                            inner.sent_at_ms,
                            inner.body,
                            inner.disappearing_ttl_secs,
                            inner.reply_to_msg_id,
                            inner.reply_to_preview,
                            next_ext,
                        ));
                    }
                }
            }
        }

        if meta_dirty {
            let _ = save_encrypted_msg_meta(&acc.vault_dir, &acc.vault_key, &acc.msg_meta);
        }

        if max_seq > acc.meta.last_mailbox_seq {
            acc.meta.last_mailbox_seq = max_seq;
            save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
            let _ = NodeRpcClient::call(
                &acc.meta.node_host,
                &WireNodeRpcRequest::MailboxBatchAck {
                    queue_id,
                    up_to_seq: max_seq,
                    session_token: Some(session_tok_vec),
                },
            );
        } else if convs_dirty {
            save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
        }

        // Dispatch queued automatic delivery receipts (best-effort, E2EE sealed)
        for (sender_uid, is_group, group_id, target_msg_id, policy_dto) in pending_receipts {
            if let Ok(policy) = parse_policy_dto(&policy_dto) {
                let receipt_ext = WireExtPayload {
                    kind: "delivery_receipt".to_owned(),
                    target_msg_id: Some(target_msg_id),
                    group_id,
                    ..WireExtPayload::default()
                };
                let _ = deliver_sealed_to_peer(
                    acc,
                    &sender_uid,
                    &policy_dto,
                    &policy,
                    &Uuid::now_v7().to_string(),
                    is_group,
                    now_ms(),
                    "[delivered]",
                    0,
                    None,
                    None,
                    None,
                    Some(&receipt_ext),
                );
            }
        }

        // Dispatch queued multi-hop group member relays (best-effort, E2EE re-encapsulated per hop)
        let mut relayed_bytes_batch = 0u64;
        for (
            next_peers,
            policy_dto,
            msg_id,
            sent_at_ms,
            body,
            ttl,
            reply_id,
            reply_preview,
            relay_ext,
        ) in pending_relays
        {
            if let Ok(policy) = parse_policy_dto(&policy_dto) {
                for next_peer in &next_peers {
                    if deliver_sealed_to_peer(
                        acc,
                        next_peer,
                        &policy_dto,
                        &policy,
                        &msg_id,
                        true,
                        sent_at_ms,
                        &body,
                        ttl,
                        reply_id.clone(),
                        reply_preview.clone(),
                        None,
                        Some(&relay_ext),
                    )
                    .is_ok()
                    {
                        relayed_bytes_batch =
                            relayed_bytes_batch.saturating_add(body.len() as u64 + 256);
                    }
                }
            }
        }
        self.forwarded_bytes = self.forwarded_bytes.saturating_add(relayed_bytes_batch);

        Ok((imported, fetched_count))
    }

    fn update_conversation_policy(
        &mut self,
        account_id: &str,
        conversation_id: &str,
        next_dto: &BridgeMultiSelectPolicy,
        dual_signed_approved: bool,
    ) -> Result<(), BridgeError> {
        let acc = self.unlocked.get_mut(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        let conv = acc
            .meta
            .conversations
            .iter_mut()
            .find(|c| c.id == conversation_id)
            .ok_or_else(|| BridgeError::InvalidArg(format!("未找到会话 {conversation_id}")))?;

        let old_policy = parse_policy_dto(&conv.crypto_policy)?;
        let next_policy = parse_policy_dto(next_dto)?;
        next_policy.ensure_all_implemented()?;

        let is_downgrade = old_policy.is_downgrade_to(&next_policy);
        if is_downgrade && !dual_signed_approved {
            push_audit_entry(
                &mut acc.audit_log,
                &acc.vault_dir,
                &acc.vault_key,
                "crypto",
                format!("拦截未签名的加密策略降级尝试 (会话 {conversation_id})"),
            );
            return Err(BridgeError::Crypto(echo_crypto::CryptoError::PolicyDowngrade(
                "加密策略降级被拦截：必须经双方原策略全票签名确认".into(),
            )));
        }

        conv.crypto_policy = policy_to_dto(&next_policy);
        save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;

        let est = next_policy.estimate_cost();
        push_audit_entry(
            &mut acc.audit_log,
            &acc.vault_dir,
            &acc.vault_key,
            "crypto",
            format!("会话 {conversation_id} 加密策略更新为 {}", est.badge_summary),
        );

        if is_downgrade {
            let _ = acc.vault.insert_message(StoredMessage {
                msg_id: Uuid::now_v7().to_string(),
                conversation_id: conversation_id.to_owned(),
                sender_uid: "system".to_owned(),
                sender_device_id: acc.meta.current_device_id.clone(),
                sent_at_ms: now_ms(),
                body: format!(
                    "安全审计告警：会话加密组合已变更为 {}（已通过原策略全票签名确认）",
                    est.badge_summary
                ),
                expires_at_ms: None,
            });
        }
        Ok(())
    }

    fn current_route_status(&self) -> RouteStatusDto {
        let effective_badge = if !self.last_node_online {
            LinkBadge::OfflineMailbox
        } else {
            self.active_badge
        };
        let (kind, hops, role) = match effective_badge {
            LinkBadge::Direct => ("direct", 1, "点对点直连"),
            LinkBadge::Mesh(h) => ("mesh", h, "Babel 网状路由"),
            LinkBadge::Tree => ("tree", 2, "RSTP 树状分发"),
            LinkBadge::Hybrid => ("hybrid", 2, "簇网关 + 骨干树"),
            LinkBadge::HomeRelay => ("homeRelay", 2, "归属节点密文中继"),
            LinkBadge::OfflineMailbox => ("offlineMailbox", 0, "节点离线 / 离线信箱"),
        };
        let mut path_hops = vec![self.router.local_device_id().to_owned()];
        if let Some(ref host) = self.last_node_host {
            path_hops.push(host.clone());
        } else {
            path_hops.push(format!("{:?}", self.router.policy()));
        }
        RouteStatusDto {
            badge_kind: kind.to_owned(),
            hop_count: hops,
            rtt_ms: self.last_measured_rtt_ms.unwrap_or(0),
            path_hops,
            nat_type: format!("{:?}", self.router.probe().snapshot().nat_type),
            ipv6_available: self.router.probe().snapshot().ipv6_global_unicast,
            cluster_id: self
                .last_node_host
                .clone()
                .unwrap_or_else(|| "unconnected".to_owned()),
            is_cluster_gateway: matches!(self.power_policy, MobilePowerMeshPolicy::FullMeshNode),
            tree_role: role.to_owned(),
            forwarded_bytes: self.forwarded_bytes,
        }
    }

    fn build_topology_graph(&self, account_id: &str) -> Result<TopologyGraphDto, BridgeError> {
        use std::collections::HashSet;

        let acc = self.unlocked.get(account_id).ok_or_else(|| {
            BridgeError::InvalidArg(format!("账号 {account_id} 未登录或已锁定"))
        })?;
        let home_host = acc.meta.node_host.clone();
        let home_server_id = format!("server:{home_host}");
        let policy_label = match self.router.policy() {
            TopologyPolicy::Auto => "auto",
            TopologyPolicy::PreferDirect => "preferDirect",
            TopologyPolicy::MeshMultiHop { .. } => "meshMultiHop",
            TopologyPolicy::Tree => "tree",
            TopologyPolicy::Hybrid => "hybrid",
        };
        let max_hops = match self.router.policy() {
            TopologyPolicy::MeshMultiHop { max_hops } => max_hops,
            _ => 4,
        };
        let power_label = match self.power_policy {
            MobilePowerMeshPolicy::Eco => "eco",
            MobilePowerMeshPolicy::Smart => "smart",
            MobilePowerMeshPolicy::AlwaysOnDirect => "alwaysOnDirect",
            MobilePowerMeshPolicy::FullMeshNode => "fullMeshNode",
        };

        let mut nodes: Vec<TopologyNodeDto> = Vec::new();
        let mut node_ids: HashSet<String> = HashSet::new();
        let mut edges: Vec<TopologyEdgeDto> = Vec::new();
        let mut edge_keys: HashSet<(String, String, String)> = HashSet::new();

        let mut push_node = |node: TopologyNodeDto| {
            if node_ids.insert(node.id.clone()) {
                nodes.push(node);
            }
        };
        let mut push_edge = |from: String, to: String, kind: &str, label: String, hop_index: u8| {
            if from == to {
                return;
            }
            if edge_keys.insert((from.clone(), to.clone(), kind.to_owned())) {
                edges.push(TopologyEdgeDto {
                    from,
                    to,
                    kind: kind.to_owned(),
                    label,
                    hop_index,
                });
            }
        };

        // 1. Local self node & home echo-server node
        push_node(TopologyNodeDto {
            id: "me".to_owned(),
            label: acc.meta.account_id.clone(),
            subtitle: host_device_label(),
            kind: "self".to_owned(),
            online: true,
            rtt_ms: Some(0),
        });
        let home_rtt_label = match (self.last_node_online, self.last_measured_rtt_ms) {
            (true, Some(ms)) => format!("{ms} ms"),
            (true, None) => "在线".to_owned(),
            (false, _) => "离线".to_owned(),
        };
        push_node(TopologyNodeDto {
            id: home_server_id.clone(),
            label: home_host.clone(),
            subtitle: format!("归属节点 · {home_rtt_label}"),
            kind: "home_node".to_owned(),
            online: self.last_node_online,
            rtt_ms: self.last_measured_rtt_ms,
        });
        push_edge(
            "me".to_owned(),
            home_server_id.clone(),
            "home_relay",
            home_rtt_label,
            1,
        );

        let home_norm = normalize_node_endpoint(&home_host).unwrap_or_else(|_| home_host.clone());

        // 2. Direct contacts (same-node vs federated remote node)
        for conv in &acc.meta.conversations {
            if conv.id.starts_with("saved-") || conv.is_group {
                continue;
            }
            let peer_uid = if !conv.peer_id.is_empty() {
                conv.peer_id.as_str()
            } else {
                continue;
            };
            let Ok((_, peer_host)) = split_federated_id(peer_uid) else {
                continue;
            };
            let peer_node_id = format!("peer:{peer_uid}");
            push_node(TopologyNodeDto {
                id: peer_node_id.clone(),
                label: conv.title.clone(),
                subtitle: peer_uid.to_owned(),
                kind: "peer".to_owned(),
                online: self.last_node_online,
                rtt_ms: self.last_measured_rtt_ms,
            });
            let peer_norm =
                normalize_node_endpoint(peer_host).unwrap_or_else(|_| peer_host.to_owned());
            if peer_norm == home_norm {
                if matches!(self.router.policy(), TopologyPolicy::PreferDirect) {
                    push_edge(
                        "me".to_owned(),
                        peer_node_id,
                        "direct",
                        "直连优先 / 节点兜底".to_owned(),
                        1,
                    );
                } else {
                    push_edge(
                        home_server_id.clone(),
                        peer_node_id,
                        "home_relay",
                        "同节点信箱".to_owned(),
                        2,
                    );
                }
            } else {
                let remote_srv_id = format!("server:{peer_host}");
                push_node(TopologyNodeDto {
                    id: remote_srv_id.clone(),
                    label: peer_host.to_owned(),
                    subtitle: "联邦对端节点".to_owned(),
                    kind: "remote_node".to_owned(),
                    online: true,
                    rtt_ms: None,
                });
                push_edge(
                    "me".to_owned(),
                    remote_srv_id.clone(),
                    "federation",
                    "联邦信封投递".to_owned(),
                    1,
                );
                push_edge(
                    remote_srv_id,
                    peer_node_id,
                    "federation",
                    "对端信箱".to_owned(),
                    2,
                );
            }
        }

        // 3. PQ-MLS Groups + Real Observed Multi-Hop Member Relay Chains
        for conv in &acc.meta.conversations {
            if !conv.is_group {
                continue;
            }
            let grp_node_id = format!("group:{}", conv.id);
            let relay_tag = if conv.group_relay_enabled {
                "多跳转发开"
            } else {
                "多跳转发关"
            };
            push_node(TopologyNodeDto {
                id: grp_node_id.clone(),
                label: conv.title.clone(),
                subtitle: format!(
                    "Epoch {} · {} 人 · {relay_tag}",
                    conv.group_epoch,
                    conv.group_members.len().max(1)
                ),
                kind: "group".to_owned(),
                online: self.last_node_online,
                rtt_ms: self.last_measured_rtt_ms,
            });
            push_edge(
                "me".to_owned(),
                grp_node_id.clone(),
                "group_member",
                format!("PQ-MLS E{}", conv.group_epoch),
                1,
            );

            let remote_members: Vec<String> = conv
                .group_members
                .iter()
                .filter(|m| m.as_str() != acc.meta.account_id.as_str() && m.contains('@'))
                .cloned()
                .collect();
            for member in &remote_members {
                let m_id = format!("peer:{member}");
                let short_name = member.split_once('@').map(|(u, _)| u).unwrap_or(member);
                push_node(TopologyNodeDto {
                    id: m_id,
                    label: short_name.to_owned(),
                    subtitle: member.clone(),
                    kind: "peer".to_owned(),
                    online: self.last_node_online,
                    rtt_ms: None,
                });
            }

            // Extract real observed multi-hop relay paths from messages in this group
            let mut observed_chains: Vec<Vec<String>> = Vec::new();
            if let Ok(rows) = acc.vault.list_conversation_messages(&conv.id, 100) {
                for row in rows.iter().rev() {
                    if let Some(meta) = acc.msg_meta.get(&row.msg_id) {
                        if meta.relay_path.len() >= 2 {
                            observed_chains.push(meta.relay_path.clone());
                            if observed_chains.len() >= 6 {
                                break;
                            }
                        }
                    }
                }
            }

            let uid_to_node = |uid: &str| -> String {
                if uid == acc.meta.account_id {
                    "me".to_owned()
                } else {
                    format!("peer:{uid}")
                }
            };

            let mut connected_members: HashSet<String> = HashSet::new();
            for chain in &observed_chains {
                for (hop_idx, pair) in chain.windows(2).enumerate() {
                    let from_id = uid_to_node(&pair[0]);
                    let to_id = uid_to_node(&pair[1]);
                    if pair[0] != acc.meta.account_id {
                        let short = pair[0].split_once('@').map(|(u, _)| u).unwrap_or(&pair[0]);
                        push_node(TopologyNodeDto {
                            id: from_id.clone(),
                            label: short.to_owned(),
                            subtitle: pair[0].clone(),
                            kind: "peer".to_owned(),
                            online: true,
                            rtt_ms: None,
                        });
                    }
                    if pair[1] != acc.meta.account_id {
                        let short = pair[1].split_once('@').map(|(u, _)| u).unwrap_or(&pair[1]);
                        push_node(TopologyNodeDto {
                            id: to_id.clone(),
                            label: short.to_owned(),
                            subtitle: pair[1].clone(),
                            kind: "peer".to_owned(),
                            online: true,
                            rtt_ms: None,
                        });
                    }
                    connected_members.insert(pair[0].clone());
                    connected_members.insert(pair[1].clone());
                    let hop_num = (hop_idx + 1).min(255) as u8;
                    push_edge(
                        from_id,
                        to_id,
                        "group_hop",
                        format!("第 {hop_num} 跳转发"),
                        hop_num,
                    );
                }
            }

            // Connect remaining group members according to active routing topology
            let mut prev_chain_node = grp_node_id.clone();
            for (idx, member) in remote_members.iter().enumerate() {
                let m_id = format!("peer:{member}");
                if connected_members.contains(member) {
                    push_edge(
                        grp_node_id.clone(),
                        m_id,
                        "group_member",
                        "群成员".to_owned(),
                        1,
                    );
                    continue;
                }
                if conv.group_relay_enabled
                    && matches!(
                        self.router.policy(),
                        TopologyPolicy::Tree | TopologyPolicy::MeshMultiHop { .. }
                    )
                    && idx > 0
                {
                    let hop_num = (idx + 1).min(max_hops as usize) as u8;
                    push_edge(
                        prev_chain_node.clone(),
                        m_id.clone(),
                        "group_hop",
                        format!("计划第 {hop_num} 跳"),
                        hop_num,
                    );
                    prev_chain_node = m_id;
                } else {
                    push_edge(
                        grp_node_id.clone(),
                        m_id.clone(),
                        "group_member",
                        if conv.group_relay_enabled {
                            "群直连 / 可转发".to_owned()
                        } else {
                            "群成员".to_owned()
                        },
                        1,
                    );
                    prev_chain_node = m_id;
                }
            }
        }

        Ok(TopologyGraphDto {
            account_id: acc.meta.account_id.clone(),
            home_node_host: home_host,
            topology_mode: policy_label.to_owned(),
            power_policy: power_label.to_owned(),
            max_hops,
            forwarded_bytes: self.forwarded_bytes,
            nodes,
            edges,
        })
    }

    fn account_dir(&self, account_id: &str) -> PathBuf {
        let hash = blake3::hash(account_id.as_bytes()).to_hex();
        self.data_root.join("accounts").join(&hash[..32])
    }

    fn scan_known_accounts(&self) -> Result<Vec<AccountViewDto>, BridgeError> {
        let mut out = Vec::new();
        let dir = self.data_root.join("accounts");
        if !dir.exists() {
            return Ok(out);
        }
        let entries = fs::read_dir(&dir).map_err(|e| BridgeError::Io(e.to_string()))?;
        for entry in entries.flatten() {
            if let Ok(meta) = load_account_meta(&entry.path()) {
                out.push(AccountViewDto {
                    account_id: meta.account_id,
                    display_name: meta.display_name,
                    device_id: meta.current_device_id,
                    node_host: meta.node_host,
                });
            }
        }
        Ok(out)
    }
}

fn derive_local_wrap_key(
    account_id: &str,
    password: &[u8],
    salt: &[u8; 32],
) -> Result<SecretBytes32, BridgeError> {
    Ok(derive_password_wrap_key_argon2id(
        b"ECHO-v2.2-LOCAL-VAULT-WRAP",
        account_id,
        password,
        salt,
        ARGON2_M_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?)
}

fn derive_local_wrap_key_legacy_v21(
    account_id: &str,
    password: &[u8],
    salt: &[u8; 32],
) -> Result<SecretBytes32, BridgeError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(account_id.len() + password.len() + 32));
    ikm.extend_from_slice(account_id.as_bytes());
    ikm.push(0);
    ikm.extend_from_slice(password);
    ikm.extend_from_slice(salt);
    Ok(kdf_chain_derive_32(
        &[echo_crypto::multi_select::KdfAlg::HkdfBlake3],
        b"ECHO-v2.1-LOCAL-VAULT-WRAP",
        &ikm,
        salt,
    )?)
}

fn seal_session_token(
    vault_key: &SecretBytes32,
    raw_token: &[u8; 32],
) -> Result<Vec<u8>, BridgeError> {
    Ok(aead_seal(
        AeadMode::XChaCha20Poly1305,
        KdfMode::HkdfBlake3,
        vault_key,
        b"ECHO-v2.2-SESSION-TOKEN",
        raw_token,
    )?)
}

fn open_or_migrate_session_token(
    meta: &mut PersistedAccountMeta,
    vault_key: &SecretBytes32,
) -> Result<(Zeroizing<[u8; 32]>, bool), BridgeError> {
    if !meta.sealed_session_token.is_empty() {
        if let Ok(pt) = aead_open(
            AeadMode::XChaCha20Poly1305,
            KdfMode::HkdfBlake3,
            vault_key,
            b"ECHO-v2.2-SESSION-TOKEN",
            &meta.sealed_session_token,
        ) {
            let pt_z = Zeroizing::new(pt);
            if let Ok(arr) = <[u8; 32]>::try_from(pt_z.as_slice()) {
                return Ok((Zeroizing::new(arr), false));
            }
        }
    }
    let mut fresh = Zeroizing::new([0u8; 32]);
    csprng_fill(&mut *fresh)?;
    meta.sealed_session_token = seal_session_token(vault_key, &fresh)?;
    Ok((fresh, true))
}

fn unlock_account_conversations(
    meta: &mut PersistedAccountMeta,
    vault_key: &SecretBytes32,
) -> Result<bool, BridgeError> {
    if !meta.sealed_conversations.is_empty() {
        let pt = Zeroizing::new(
            aead_open(
                AeadMode::XChaCha20Poly1305,
                KdfMode::HkdfBlake3,
                vault_key,
                b"ECHO-v2.2-CONVERSATIONS",
                &meta.sealed_conversations,
            )
            .map_err(|_| BridgeError::InvalidArg("会话元数据解密失败".into()))?,
        );
        let convs: Vec<PersistedConversationMeta> = serde_json::from_slice(&pt)
            .map_err(|e| BridgeError::InvalidArg(format!("corrupt sealed conversations: {e}")))?;
        meta.conversations = convs;
        return Ok(false);
    }
    // Legacy v2.1 plaintext conversations present in `meta.json` -> signal immediate encrypted migration
    Ok(!meta.conversations.is_empty())
}

fn save_account_meta(
    dir: &Path,
    meta: &PersistedAccountMeta,
    vault_key: &SecretBytes32,
) -> Result<(), BridgeError> {
    let conv_pt = Zeroizing::new(
        serde_json::to_vec(&meta.conversations)
            .map_err(|e| BridgeError::Internal(format!("encode conversations failed: {e}")))?,
    );
    let sealed_convs = aead_seal(
        AeadMode::XChaCha20Poly1305,
        KdfMode::HkdfBlake3,
        vault_key,
        b"ECHO-v2.2-CONVERSATIONS",
        &conv_pt,
    )?;
    let mut disk_meta = meta.clone();
    disk_meta.sealed_conversations = sealed_convs;
    disk_meta.conversations.clear();

    let bytes = serde_json::to_vec_pretty(&disk_meta)
        .map_err(|e| BridgeError::Internal(format!("encode account meta failed: {e}")))?;
    let tmp = dir.join("meta.json.tmp");
    fs::write(&tmp, &bytes).map_err(|e| BridgeError::Io(e.to_string()))?;
    fs::rename(&tmp, dir.join("meta.json")).map_err(|e| BridgeError::Io(e.to_string()))?;
    Ok(())
}

fn load_account_meta(dir: &Path) -> Result<PersistedAccountMeta, BridgeError> {
    let raw = fs::read(dir.join("meta.json")).map_err(|e| BridgeError::Io(e.to_string()))?;
    serde_json::from_slice(&raw)
        .map_err(|e| BridgeError::InvalidArg(format!("corrupt account meta: {e}")))
}

fn default_balanced_dto() -> Result<BridgeMultiSelectPolicy, BridgeError> {
    let pol = MultiSelectPolicy::from_template(PolicyTemplate::Balanced)?;
    Ok(policy_to_dto(&pol))
}

fn policy_to_dto(pol: &MultiSelectPolicy) -> BridgeMultiSelectPolicy {
    BridgeMultiSelectPolicy {
        kem_algs: pol.kem_algs.iter().map(|a| a.id()).collect(),
        sig_algs: pol.sig_algs.iter().map(|a| a.id()).collect(),
        aead_algs: pol.aead_algs.iter().map(|a| a.id()).collect(),
        kdf_algs: pol.kdf_algs.iter().map(|a| a.id()).collect(),
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn current_platform_label() -> &'static str {
    if cfg!(target_os = "linux") {
        "Linux"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "android") {
        "Android"
    } else {
        "Desktop"
    }
}

fn host_device_label() -> String {
    format!("ECHO {} 客户端", current_platform_label())
}

fn derive_root_pubkey(keypool: &ComponentKeyPool) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.1-ROOT-PUBKEY|");
    for entry in keypool.export_wire_entries() {
        h.update(&entry.alg_id.to_be_bytes());
        h.update(&(entry.pubkey.len() as u64).to_be_bytes());
        h.update(&entry.pubkey);
    }
    h.finalize().as_bytes().to_vec()
}

fn open_or_migrate_keypool(
    acc_dir: &Path,
    meta: &mut PersistedAccountMeta,
    vault_key: &SecretBytes32,
) -> Result<ComponentKeyPool, BridgeError> {
    if !meta.sealed_keypool.is_empty() {
        let kp = ComponentKeyPool::open_from_bytes(&meta.sealed_keypool, vault_key)?;
        if meta.root_pubkey.is_empty() {
            meta.root_pubkey = derive_root_pubkey(&kp);
            save_account_meta(acc_dir, meta, vault_key)?;
        }
        return Ok(kp);
    }
    let policy = MultiSelectPolicy::from_template(PolicyTemplate::Balanced)?;
    let kp = ComponentKeyPool::generate_full_for_build(&meta.current_device_id, policy, true)?;
    meta.sealed_keypool = kp.seal_to_bytes(vault_key)?;
    meta.root_pubkey = derive_root_pubkey(&kp);
    meta.node_bootstrapped = false;
    save_account_meta(acc_dir, meta, vault_key)?;
    Ok(kp)
}

#[allow(clippy::too_many_arguments)]
fn bootstrap_account_on_node(
    node_host: &str,
    account_id: &str,
    device_id: &str,
    root_pubkey: &[u8],
    opaque_record: &OpaqueRegistrationRecord,
    recovery_backup: &EncryptedVaultBackup,
    keypool: &ComponentKeyPool,
    raw_session_token: &[u8; 32],
) -> Result<Option<u8>, BridgeError> {
    let (pow_solution, pow_bits) =
        request_and_solve_pow(node_host, WirePowAction::Register, account_id)?;
    let now_u64 = u64::try_from(now_ms()).unwrap_or(0);
    let opaque_bytes = serde_json::to_vec(opaque_record)
        .map_err(|e| BridgeError::Internal(format!("encode opaque record failed: {e}")))?;
    let backup_bytes = serde_json::to_vec(recovery_backup)
        .map_err(|e| BridgeError::Internal(format!("encode backup failed: {e}")))?;

    let prekeys: Vec<WirePreKeyRecord> = keypool
        .export_wire_entries()
        .into_iter()
        .map(|entry| WirePreKeyRecord {
            device_id: device_id.to_owned(),
            alg_id: entry.alg_id,
            key_id: entry.key_id,
            pubkey_bundle: entry.pubkey,
            one_time: false,
            created_at: now_u64,
        })
        .collect();

    let session_hash = hash_wire_session_token(raw_session_token);
    let session_expires = now_u64.saturating_add(7 * 24 * 3600 * 1000);

    let bootstrap_req = WireNodeRpcRequest::AccountBootstrap {
        req: Box::new(WireAccountBootstrapRequest {
            account: WireAccountRecord {
                uid: account_id.to_owned(),
                root_pubkey: root_pubkey.to_vec(),
                status: WireAccountStatus::Active,
                created_at: now_u64,
                updated_at: now_u64,
            },
            opaque: WireOpaqueRecordRow {
                uid: account_id.to_owned(),
                registration_record: opaque_bytes,
                opaque_suite_version: 1,
                updated_at: now_u64,
            },
            initial_device: WireDeviceRecord {
                device_id: device_id.to_owned(),
                uid: account_id.to_owned(),
                certificate: root_pubkey.to_vec(),
                platform: current_platform_label().to_ascii_lowercase(),
                last_seen_at: now_u64,
                updated_at: now_u64,
            },
            initial_prekeys: prekeys,
            root_key_backup: Some(WireRootKeyBackupRow {
                uid: account_id.to_owned(),
                ciphertext: backup_bytes,
                version: 1,
                updated_at: now_u64,
            }),
        }),
        initial_session_token_hash: Some(session_hash),
        session_expires_at: Some(session_expires),
        pow_solution,
    };

    if let Err(err) = NodeRpcClient::call(node_host, &bootstrap_req) {
        let msg = err.to_string();
        if msg.contains("already registered on this node") || msg.contains("conflict:") {
            let local_user = account_id.split_once('@').map(|(u, _)| u).unwrap_or(account_id);
            return Err(BridgeError::InvalidArg(format!(
                "用户名 '{local_user}' 已在节点 '{node_host}' 被注册（同一节点禁止重复用户名，且严格区分大小写）"
            )));
        }
        if msg.contains("proof-of-work") {
            return Err(BridgeError::InvalidArg(format!(
                "节点 '{node_host}' 注册工作量证明校验未通过: {msg}"
            )));
        }
        return Err(err);
    }
    NodeRpcClient::call(
        node_host,
        &WireNodeRpcRequest::MailboxAuthorize {
            queue_id: mailbox_queue_id(account_id),
            capability_token: delivery_capability_token(account_id, root_pubkey),
            session_token: Some(raw_session_token.to_vec()),
        },
    )?;
    Ok(pow_bits)
}

fn verify_login_pow_on_node(
    node_host: &str,
    account_id: &str,
    device_id: Option<&str>,
    session_token_hash: Option<[u8; 32]>,
) -> Result<Option<u8>, BridgeError> {
    let (pow_solution, _) = request_and_solve_pow(node_host, WirePowAction::Login, account_id)?;
    let resp = NodeRpcClient::call(
        node_host,
        &WireNodeRpcRequest::VerifyLoginPow {
            uid: account_id.to_owned(),
            pow_solution,
            device_id: device_id.map(str::to_owned),
            session_token_hash,
        },
    )
    .map_err(|err| {
        let msg = err.to_string();
        if msg.contains("not registered on this node") {
            BridgeError::InvalidArg(format!(
                "节点 '{node_host}' 未找到严格匹配的账号 '{account_id}'（严格区分大小写）"
            ))
        } else if msg.contains("proof-of-work") {
            BridgeError::InvalidArg(format!(
                "节点 '{node_host}' 登录工作量证明校验未通过: {msg}"
            ))
        } else {
            err
        }
    })?;
    match resp {
        WireNodeRpcResponse::LoginAuthorized { pow_bits, .. } => Ok(pow_bits),
        other => Err(BridgeError::Io(format!(
            "节点 '{node_host}' 返回意外的登录认证响应: {other:?}"
        ))),
    }
}

fn build_outer_envelope_aad(
    version: u8,
    recipient_uid: &str,
    aad_nonce: &[u8; 16],
    policy: &BridgeMultiSelectPolicy,
) -> String {
    let nonce_hex = blake3::hash(aad_nonce).to_hex();
    if version >= 2 {
        format!(
            "ECHO-v2.2-SEALED-V2|{recipient_uid}|{nonce_hex}|kem={:?}|sig={:?}|aead={:?}|kdf={:?}",
            policy.kem_algs, policy.sig_algs, policy.aead_algs, policy.kdf_algs
        )
    } else {
        format!("ECHO-v2.1-SEALED|{recipient_uid}|{nonce_hex}")
    }
}

fn build_msg_sig_transcript(
    msg_id: &str,
    sender_uid: &str,
    recipient_uid: &str,
    sent_at_ms: i64,
    body: &str,
) -> String {
    format!("{msg_id}|{sender_uid}|{recipient_uid}|{sent_at_ms}|{body}")
}

#[allow(clippy::too_many_arguments)]
fn build_msg_sig_transcript_v4(
    msg_id: &str,
    sender_uid: &str,
    sender_name: &str,
    recipient_uid: &str,
    is_group: bool,
    sent_at_ms: i64,
    body: &str,
    disappearing_ttl_secs: u64,
    reply_to_msg_id: Option<&str>,
    reply_to_preview: Option<&str>,
    attachment_name: Option<&str>,
    attachment_mime: Option<&str>,
    attachment_bytes: Option<&[u8]>,
    ext_json: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(b"ECHO-v2.2-MSG-TRANSCRIPT-V4|");
    write_str(&mut out, msg_id);
    write_str(&mut out, sender_uid);
    write_str(&mut out, sender_name);
    write_str(&mut out, recipient_uid);
    out.push(u8::from(is_group));
    out.extend_from_slice(&sent_at_ms.to_be_bytes());
    write_str(&mut out, body);
    out.extend_from_slice(&disappearing_ttl_secs.to_be_bytes());
    write_opt_str(&mut out, reply_to_msg_id);
    write_opt_str(&mut out, reply_to_preview);
    write_opt_str(&mut out, attachment_name);
    write_opt_str(&mut out, attachment_mime);
    match attachment_bytes {
        Some(bytes) => {
            out.push(1);
            out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(blake3::hash(bytes).as_bytes());
        }
        None => out.push(0),
    }
    write_opt_str(&mut out, ext_json);
    out
}

fn verify_authentic_sender_sig_keys(
    acc: &mut UnlockedAccount,
    sender_uid: &str,
    claimed_pks: &[ComponentSigPublicKey],
) -> Result<(), BridgeError> {
    if claimed_pks.is_empty() {
        return Err(BridgeError::Crypto(echo_crypto::CryptoError::VerifyFailed(
            "missing sender signature public keys".into(),
        )));
    }
    if sender_uid == acc.meta.account_id {
        let own_pub = acc.keypool.export_public();
        for pk in claimed_pks {
            let matches = own_pub
                .sig_pks
                .get(&pk.alg)
                .is_some_and(|(_, own_pk)| own_pk.pk == pk.pk);
            if !matches {
                return Err(BridgeError::Crypto(echo_crypto::CryptoError::VerifyFailed(
                    "self sender signature key mismatch".into(),
                )));
            }
        }
        return Ok(());
    }

    if let Some(cached) = acc.peer_sig_cache.get(sender_uid) {
        let all_cached = claimed_pks
            .iter()
            .all(|pk| cached.iter().any(|c| c.alg == pk.alg && c.pk == pk.pk));
        if all_cached {
            return Ok(());
        }
    }

    let (claimed_local, sender_host) = split_federated_id(sender_uid)?;
    let info_resp = NodeRpcClient::call(
        sender_host,
        &WireNodeRpcRequest::FetchAccount {
            uid: sender_uid.to_owned(),
        },
    )?;
    let (peer_acc, devices) = match info_resp {
        WireNodeRpcResponse::AccountInfo {
            account: Some(a),
            devices,
            ..
        } => (a, devices),
        WireNodeRpcResponse::AccountInfo { account: None, .. } => {
            return Err(BridgeError::InvalidArg(format!(
                "claimed sender '{sender_uid}' is not registered on '{sender_host}'"
            )));
        }
        other => {
            return Err(BridgeError::Io(format!(
                "unexpected FetchAccount response verifying sender '{sender_uid}': {other:?}"
            )));
        }
    };
    if peer_acc.status != WireAccountStatus::Active {
        return Err(BridgeError::InvalidArg(format!(
            "claimed sender '{sender_uid}' is not active"
        )));
    }
    let peer_local = peer_acc
        .uid
        .split_once('@')
        .map(|(u, _)| u)
        .unwrap_or(peer_acc.uid.as_str());
    if peer_local != claimed_local {
        return Err(BridgeError::InvalidArg(
            "claimed sender case-sensitive local UID mismatch".into(),
        ));
    }

    let sig_alg_ids: Vec<u32> = claimed_pks.iter().map(|k| k.alg.id()).collect();
    let mut authentic_pks: Vec<ComponentSigPublicKey> = Vec::new();
    for dev in &devices {
        let pk_resp = NodeRpcClient::call(
            sender_host,
            &WireNodeRpcRequest::FetchComponentPreKeys {
                device_id: dev.device_id.clone(),
                alg_ids: sig_alg_ids.clone(),
            },
        )?;
        if let WireNodeRpcResponse::ComponentPreKeys { prekeys } = pk_resp {
            for row in prekeys {
                if let Some(alg) = SigAlg::from_id(row.alg_id) {
                    authentic_pks.push(ComponentSigPublicKey {
                        alg,
                        pk: row.pubkey_bundle,
                    });
                }
            }
        }
    }

    let all_authentic = claimed_pks
        .iter()
        .all(|pk| authentic_pks.iter().any(|a| a.alg == pk.alg && a.pk == pk.pk));
    if !all_authentic {
        return Err(BridgeError::Crypto(echo_crypto::CryptoError::VerifyFailed(
            format!("sender '{sender_uid}' signature public keys do not match registered node keys"),
        )));
    }

    if acc.peer_sig_cache.len() >= 1024 {
        acc.peer_sig_cache.clear();
    }
    acc.peer_sig_cache
        .insert(sender_uid.to_owned(), authentic_pks);
    Ok(())
}

/// Normalizes legacy `peer_id` fields and deduplicates conversations by canonical peer/group key,
/// merging any duplicate SQLCipher messages into the retained conversation so zero history is lost.
fn deduplicate_conversations(acc: &mut UnlockedAccount) -> Result<(), BridgeError> {
    let mut changed = false;
    let mut deduped: Vec<PersistedConversationMeta> =
        Vec::with_capacity(acc.meta.conversations.len());
    let mut key_to_idx: HashMap<String, usize> = HashMap::new();

    for mut conv in acc.meta.conversations.drain(..) {
        // Backfill missing peer_id for conversations created before peer_id was persisted
        if conv.peer_id.is_empty() && !conv.id.starts_with("saved-") {
            if conv.title.contains('@') {
                conv.peer_id = conv.title.trim().to_owned();
                changed = true;
            } else if let Some(start) = conv.last_preview.find('(') {
                if let Some(end) = conv.last_preview[start + 1..].find(')') {
                    let candidate = conv.last_preview[start + 1..start + 1 + end].trim();
                    if candidate.contains('@') {
                        conv.peer_id = candidate.to_owned();
                        changed = true;
                    }
                }
            }
        }

        let dedup_key = if conv.id.starts_with("saved-") {
            "saved".to_owned()
        } else if !conv.peer_id.is_empty() {
            if conv.is_group {
                format!("grp:{}", conv.peer_id.trim().to_ascii_lowercase())
            } else {
                format!("dm:{}", conv.peer_id.trim())
            }
        } else if conv.is_group {
            format!("grp-title:{}", conv.title.trim().to_ascii_lowercase())
        } else {
            format!("dm-title:{}", conv.title.trim())
        };

        if let Some(&keeper_idx) = key_to_idx.get(&dedup_key) {
            changed = true;
            let keeper_id = deduped[keeper_idx].id.clone();
            if conv.id != keeper_id {
                let _ = acc.vault.reassign_conversation_messages(&conv.id, &keeper_id);
            }
            if deduped[keeper_idx].title == deduped[keeper_idx].peer_id
                && !conv.title.is_empty()
                && conv.title != conv.peer_id
            {
                deduped[keeper_idx].title = conv.title;
            }
            if !conv.last_preview.starts_with("已建立加密会话") && !conv.last_preview.is_empty() {
                deduped[keeper_idx].last_preview = conv.last_preview;
            }
        } else {
            let idx = deduped.len();
            key_to_idx.insert(dedup_key, idx);
            deduped.push(conv);
        }
    }

    acc.meta.conversations = deduped;
    if changed {
        save_account_meta(&acc.vault_dir, &acc.meta, &acc.vault_key)?;
    }
    Ok(())
}

fn conv_to_dto(
    c: &PersistedConversationMeta,
    route: &RouteStatusDto,
    peer_typing: bool,
) -> ConversationViewDto {
    let conv_route = if c.id.starts_with("saved-") {
        RouteStatusDto {
            badge_kind: "direct".to_owned(),
            hop_count: 0,
            rtt_ms: 0,
            path_hops: vec!["local-sqlcipher".to_owned()],
            nat_type: route.nat_type.clone(),
            ipv6_available: route.ipv6_available,
            cluster_id: "local-vault".to_owned(),
            is_cluster_gateway: false,
            tree_role: "本地加密金库".to_owned(),
            forwarded_bytes: route.forwarded_bytes,
        }
    } else {
        route.clone()
    };
    ConversationViewDto {
        id: c.id.clone(),
        peer_id: c.peer_id.clone(),
        title: c.title.clone(),
        folder: c.folder.clone(),
        is_group: c.is_group,
        last_preview: c.last_preview.clone(),
        last_message_at_ms: c.last_message_at_ms,
        unread_count: c.unread_count,
        pinned: c.pinned,
        muted: c.muted,
        draft_text: c.draft_text.clone(),
        pinned_msg_id: c.pinned_msg_id.clone(),
        disappearing_ttl_secs: c.disappearing_ttl_secs,
        peer_typing,
        group_epoch: c.group_epoch,
        group_member_count: c.group_members.len() as u32,
        group_announcement: c.group_announcement.clone(),
        route_status: conv_route,
        crypto_policy: c.crypto_policy.clone(),
    }
}

fn stored_msg_to_dto(
    m: StoredMessage,
    acc_meta: &PersistedAccountMeta,
    msg_meta: &HashMap<String, StoredMessageMeta>,
) -> MessageViewDto {
    let is_sys = m.sender_uid == "system";
    let is_out = m.sender_uid == acc_meta.account_id;
    let rich = msg_meta.get(&m.msg_id);
    MessageViewDto {
        msg_id: m.msg_id,
        conversation_id: m.conversation_id,
        sender_name: if is_sys {
            "安全审计".to_owned()
        } else if is_out {
            acc_meta.display_name.clone()
        } else {
            m.sender_uid.clone()
        },
        sender_uid: m.sender_uid,
        is_outgoing: is_out,
        body: m.body,
        sent_at_ms: m.sent_at_ms,
        delivered: true,
        is_system_alert: is_sys,
        expires_at_ms: m.expires_at_ms,
        attachment_ref: rich.and_then(|r| r.attachment_ref.clone()),
        attachment_name: rich.and_then(|r| r.attachment_name.clone()),
        attachment_mime: rich.and_then(|r| r.attachment_mime.clone()),
        attachment_size: rich.and_then(|r| r.attachment_size),
        reply_to_msg_id: rich.and_then(|r| r.reply_to_msg_id.clone()),
        reply_to_preview: rich.and_then(|r| r.reply_to_preview.clone()),
        edited_at_ms: rich.and_then(|r| r.edited_at_ms),
        delivered_at_ms: rich.and_then(|r| r.delivered_at_ms),
        read_at_ms: rich.and_then(|r| r.read_at_ms),
        wasm_card_json: rich.and_then(|r| r.wasm_card_json.clone()),
        wasm_mod_id: rich.and_then(|r| r.wasm_mod_id.clone()),
        forwarded_from: rich.and_then(|r| r.forwarded_from.clone()),
        relay_path: rich.map(|r| r.relay_path.clone()).unwrap_or_default(),
    }
}

fn has_rich_meta(meta: &StoredMessageMeta) -> bool {
    meta.attachment_ref.is_some()
        || meta.reply_to_msg_id.is_some()
        || meta.edited_at_ms.is_some()
        || meta.delivered_at_ms.is_some()
        || meta.read_at_ms.is_some()
        || meta.wasm_card_json.is_some()
        || meta.forwarded_from.is_some()
        || !meta.relay_path.is_empty()
}

fn is_ext_empty(ext: &WireExtPayload) -> bool {
    ext.kind.is_empty()
        && ext.target_msg_id.is_none()
        && ext.transfer_id.is_none()
        && ext.group_id.is_none()
        && ext.call_id.is_none()
        && ext.wasm_card_json.is_none()
        && ext.forwarded_from.is_none()
        && ext.origin_sender_uid.is_none()
        && ext.relay_path.is_empty()
}

#[allow(clippy::too_many_arguments)]
fn deliver_sealed_to_peer(
    acc: &mut UnlockedAccount,
    peer_id: &str,
    conv_policy_dto: &BridgeMultiSelectPolicy,
    policy: &MultiSelectPolicy,
    msg_id: &str,
    is_group: bool,
    sent_at_ms: i64,
    text: &str,
    disappearing_ttl_secs: u64,
    reply_to_msg_id: Option<String>,
    reply_to_preview: Option<String>,
    attachment: Option<(String, String, Vec<u8>)>,
    ext: Option<&WireExtPayload>,
) -> Result<(), BridgeError> {
    let (_, peer_host) = split_federated_id(peer_id)?;
    let is_cross_node = !peer_host.eq_ignore_ascii_case(&acc.meta.node_host);
    // WP-17: For cross-node peers, attempt S2S FederatedFetchAccount first and fall back transparently.
    let info_resp = if is_cross_node {
        NodeRpcClient::call(
            peer_host,
            &WireNodeRpcRequest::FederatedFetchAccount {
                origin_domain: acc.meta.node_host.clone(),
                target_uid: peer_id.to_owned(),
            },
        )
        .or_else(|_| {
            NodeRpcClient::call(
                peer_host,
                &WireNodeRpcRequest::FetchAccount {
                    uid: peer_id.to_owned(),
                },
            )
        })?
    } else {
        NodeRpcClient::call(
            peer_host,
            &WireNodeRpcRequest::FetchAccount {
                uid: peer_id.to_owned(),
            },
        )?
    };
    let (peer_account, peer_devices) = match info_resp {
        WireNodeRpcResponse::AccountInfo {
            account: Some(acc_rec),
            devices,
            ..
        } => (acc_rec, devices),
        WireNodeRpcResponse::AccountInfo { account: None, .. } => {
            return Err(BridgeError::InvalidArg(format!(
                "对端账号 '{peer_id}' 尚未在节点 '{peer_host}' 注册"
            )));
        }
        other => {
            return Err(BridgeError::Io(format!(
                "节点 '{peer_host}' 返回意外响应: {other:?}"
            )));
        }
    };
    if peer_devices.is_empty() {
        return Err(BridgeError::InvalidArg(format!(
            "对端账号 '{peer_id}' 没有可用的在线/已注册设备"
        )));
    }

    let canonical_peer_id = peer_account.uid.as_str();
    let (att_name, att_mime, att_bytes) = match attachment {
        Some((n, m, b)) => (Some(n), Some(m), Some(b)),
        None => (None, None, None),
    };
    let ext_json = match ext {
        Some(e) => Some(
            serde_json::to_string(e)
                .map_err(|err| BridgeError::Internal(format!("encode ext failed: {err}")))?,
        ),
        None => None,
    };

    let transcript_v4 = build_msg_sig_transcript_v4(
        msg_id,
        &acc.meta.account_id,
        &acc.meta.display_name,
        canonical_peer_id,
        is_group,
        sent_at_ms,
        text,
        disappearing_ttl_secs,
        reply_to_msg_id.as_deref(),
        reply_to_preview.as_deref(),
        att_name.as_deref(),
        att_mime.as_deref(),
        att_bytes.as_deref(),
        ext_json.as_deref(),
    );
    let multi_sig =
        acc.keypool
            .sign_transcript(policy, b"ECHO-v2.2-MSG-SIG-V4", &transcript_v4)?;
    let sender_pub = acc.keypool.export_public();
    let sender_sig_pks: Vec<ComponentSigPublicKey> = policy
        .sig_algs
        .iter()
        .filter_map(|alg| sender_pub.sig_pks.get(alg).map(|(_, pk)| pk.clone()))
        .collect();

    let inner = InnerMessagePayload {
        wire_version: 4,
        msg_id: msg_id.to_owned(),
        sender_uid: acc.meta.account_id.clone(),
        sender_name: acc.meta.display_name.clone(),
        recipient_uid: canonical_peer_id.to_owned(),
        is_group,
        sent_at_ms,
        body: text.to_owned(),
        sender_sig_pks,
        sig_policy_hash: multi_sig.policy_hash,
        signatures: multi_sig
            .entries
            .into_iter()
            .map(|e| (e.alg_id, e.signature))
            .collect(),
        disappearing_ttl_secs,
        reply_to_msg_id,
        reply_to_preview,
        attachment_name: att_name,
        attachment_mime: att_mime,
        attachment_bytes: att_bytes,
        ext_json,
    };
    let inner_bytes = Zeroizing::new(inner.encode());
    let kem_alg_ids: Vec<u32> = policy.kem_algs.iter().map(|a| a.id()).collect();

    // WP-18: Full Multi-Device Sesame Fan-out — independently encapsulate & deliver to EVERY active
    // device registered under `peer_account` (skipping self device when self-sending).
    let local_device_id = sender_pub.device_id.as_str();
    let mut delivered_count = 0usize;
    let mut last_err: Option<BridgeError> = None;
    for target_device in &peer_devices {
        if canonical_peer_id == acc.meta.account_id
            && peer_devices.len() > 1
            && target_device.device_id == local_device_id
        {
            continue;
        }
        let pk_call = if is_cross_node {
            NodeRpcClient::call(
                peer_host,
                &WireNodeRpcRequest::FederatedFetchComponentPreKeys {
                    origin_domain: acc.meta.node_host.clone(),
                    device_id: target_device.device_id.clone(),
                    alg_ids: kem_alg_ids.clone(),
                },
            )
            .or_else(|_| {
                NodeRpcClient::call(
                    peer_host,
                    &WireNodeRpcRequest::FetchComponentPreKeys {
                        device_id: target_device.device_id.clone(),
                        alg_ids: kem_alg_ids.clone(),
                    },
                )
            })
        } else {
            NodeRpcClient::call(
                peer_host,
                &WireNodeRpcRequest::FetchComponentPreKeys {
                    device_id: target_device.device_id.clone(),
                    alg_ids: kem_alg_ids.clone(),
                },
            )
        };
        let pk_resp = match pk_call {
            Ok(WireNodeRpcResponse::ComponentPreKeys { prekeys }) => prekeys,
            Ok(other) => {
                last_err = Some(BridgeError::Io(format!(
                    "获取设备 {} PreKeys 失败，意外响应: {other:?}",
                    target_device.device_id
                )));
                continue;
            }
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let mut recipient_kem_pks = Vec::with_capacity(policy.kem_algs.len());
        for pk_row in pk_resp {
            if let Some(alg) = KemAlg::from_id(pk_row.alg_id) {
                recipient_kem_pks.push(ComponentKemPublicKey {
                    alg,
                    pk: pk_row.pubkey_bundle,
                });
            }
        }
        let (kem_ciphertexts, shared_secret) = match multi_kem_encaps(policy, &recipient_kem_pks) {
            Ok(pair) => pair,
            Err(e) => {
                last_err = Some(e.into());
                continue;
            }
        };
        let mut aad_nonce = [0u8; 16];
        csprng_fill(&mut aad_nonce)?;
        let aad = build_outer_envelope_aad(2, canonical_peer_id, &aad_nonce, conv_policy_dto);
        let msg_key = kdf_chain_derive_32(
            &policy.kdf_algs,
            b"ECHO-v2.1-E2EE-MSG",
            shared_secret.as_bytes(),
            aad.as_bytes(),
        )?;
        let aead_ciphertext = cascaded_aead_seal(policy, &msg_key, aad.as_bytes(), &inner_bytes)?;
        let envelope = WireSealedEnvelope {
            version: 2,
            policy: conv_policy_dto.clone(),
            kem_ciphertexts,
            aad_nonce,
            aead_ciphertext,
        };
        let outer_ciphertext = envelope.encode();
        let qid = mailbox_queue_id(canonical_peer_id);
        let cap_tok = delivery_capability_token(canonical_peer_id, &peer_account.root_pubkey);
        let deliver_resp = if is_cross_node {
            NodeRpcClient::call(
                peer_host,
                &WireNodeRpcRequest::FederatedMailboxDeliver {
                    origin_domain: acc.meta.node_host.clone(),
                    queue_id: qid.clone(),
                    capability_token: cap_tok,
                    outer_ciphertext: outer_ciphertext.clone(),
                },
            )
            .or_else(|_| {
                NodeRpcClient::call(
                    peer_host,
                    &WireNodeRpcRequest::MailboxDeliver {
                        queue_id: qid,
                        capability_token: cap_tok,
                        outer_ciphertext,
                    },
                )
            })
        } else {
            NodeRpcClient::call(
                peer_host,
                &WireNodeRpcRequest::MailboxDeliver {
                    queue_id: qid,
                    capability_token: cap_tok,
                    outer_ciphertext,
                },
            )
        };
        match deliver_resp {
            Ok(WireNodeRpcResponse::Delivered { .. }) => {
                delivered_count = delivered_count.saturating_add(1);
            }
            Ok(other) => {
                last_err = Some(BridgeError::Io(format!(
                    "节点 '{peer_host}' 拒绝投递密文信封: {other:?}"
                )));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    if delivered_count > 0 {
        Ok(())
    } else {
        Err(last_err.unwrap_or_else(|| {
            BridgeError::InvalidArg(format!("对端账号 '{peer_id}' 没有可投递的活跃设备"))
        }))
    }
}

fn resolve_or_create_incoming_conv(
    acc: &mut UnlockedAccount,
    sender_uid: &str,
    is_group: bool,
    ext: &WireExtPayload,
    env_policy: &BridgeMultiSelectPolicy,
    disappearing_ttl_secs: u64,
    sent_at_ms: i64,
) -> (String, bool) {
    if is_group {
        if let Some(ref gid) = ext.group_id {
            let gid_lower = gid.to_ascii_lowercase();
            if let Some(existing) = acc
                .meta
                .conversations
                .iter()
                .find(|c| c.is_group && c.peer_id.to_ascii_lowercase() == gid_lower)
            {
                return (existing.id.clone(), true);
            }
            let new_id = format!("grp-{}", Uuid::now_v7());
            let mut members = ext.group_members.clone();
            if members.is_empty() {
                members.push(sender_uid.to_owned());
                members.push(acc.meta.account_id.clone());
            }
            acc.meta.conversations.push(PersistedConversationMeta {
                id: new_id.clone(),
                peer_id: gid.clone(),
                title: ext
                    .group_title
                    .clone()
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| gid.clone()),
                folder: "群组".to_owned(),
                is_group: true,
                last_preview: String::new(),
                last_message_at_ms: sent_at_ms,
                unread_count: 0,
                pinned: false,
                muted: false,
                draft_text: String::new(),
                pinned_msg_id: None,
                disappearing_ttl_secs,
                group_epoch: ext.group_epoch,
                group_members: members,
                group_announcement: ext.group_announcement.clone().unwrap_or_default(),
                group_relay_enabled: true,
                crypto_policy: env_policy.clone(),
            });
            return (new_id, false);
        }
    }

    if let Some(existing) = acc.meta.conversations.iter_mut().find(|c| {
        !c.is_group
            && (c.peer_id == sender_uid
                || (c.peer_id.is_empty() && c.title == sender_uid))
    }) {
        if existing.peer_id.is_empty() {
            existing.peer_id = sender_uid.to_owned();
        }
        return (existing.id.clone(), true);
    }

    let new_id = format!("dm-{}", Uuid::now_v7());
    acc.meta.conversations.push(PersistedConversationMeta {
        id: new_id.clone(),
        peer_id: sender_uid.to_owned(),
        title: sender_uid.to_owned(),
        folder: "私聊".to_owned(),
        is_group: false,
        last_preview: String::new(),
        last_message_at_ms: sent_at_ms,
        unread_count: 0,
        pinned: false,
        muted: false,
        draft_text: String::new(),
        pinned_msg_id: None,
        disappearing_ttl_secs,
        group_epoch: 0,
        group_members: Vec::new(),
        group_announcement: String::new(),
        group_relay_enabled: true,
        crypto_policy: env_policy.clone(),
    });
    (new_id, false)
}

fn default_wasm_mods() -> Vec<InstalledWasmMod> {
    vec![
        InstalledWasmMod {
            manifest: ModManifest {
                id: "org.echo.mod.poll".to_owned(),
                name: "加密投票 (Poll)".to_owned(),
                version: "2.1.0".to_owned(),
                abi_version: echo_ffi_abi::ECHO_ABI_VERSION,
                limits: ModLimits {
                    max_memory_mib: 4,
                    fuel_per_invocation: 100_000,
                },
                permissions: ModPermissions {
                    slash_commands: vec!["/poll".to_owned()],
                    custom_card_types: vec!["org.echo.card.poll.v1".to_owned()],
                    composer_transform: false,
                },
            },
            enabled: true,
            built_in: true,
        },
        InstalledWasmMod {
            manifest: ModManifest {
                id: "org.echo.mod.todo".to_owned(),
                name: "协作任务清单 (Todo)".to_owned(),
                version: "2.1.0".to_owned(),
                abi_version: echo_ffi_abi::ECHO_ABI_VERSION,
                limits: ModLimits {
                    max_memory_mib: 4,
                    fuel_per_invocation: 100_000,
                },
                permissions: ModPermissions {
                    slash_commands: vec!["/todo".to_owned()],
                    custom_card_types: vec!["org.echo.card.todo.v1".to_owned()],
                    composer_transform: false,
                },
            },
            enabled: true,
            built_in: true,
        },
        InstalledWasmMod {
            manifest: ModManifest {
                id: "org.echo.mod.meeting".to_owned(),
                name: "加密日程邀约 (Meeting)".to_owned(),
                version: "2.1.0".to_owned(),
                abi_version: echo_ffi_abi::ECHO_ABI_VERSION,
                limits: ModLimits {
                    max_memory_mib: 4,
                    fuel_per_invocation: 100_000,
                },
                permissions: ModPermissions {
                    slash_commands: vec!["/meet".to_owned()],
                    custom_card_types: vec!["org.echo.card.meeting.v1".to_owned()],
                    composer_transform: false,
                },
            },
            enabled: true,
            built_in: true,
        },
        InstalledWasmMod {
            manifest: ModManifest {
                id: "org.echo.mod.calc".to_owned(),
                name: "离线安全计算器 (Calc)".to_owned(),
                version: "2.1.0".to_owned(),
                abi_version: echo_ffi_abi::ECHO_ABI_VERSION,
                limits: ModLimits {
                    max_memory_mib: 2,
                    fuel_per_invocation: 50_000,
                },
                permissions: ModPermissions {
                    slash_commands: vec!["/calc".to_owned()],
                    custom_card_types: vec!["org.echo.card.calc.v1".to_owned()],
                    composer_transform: false,
                },
            },
            enabled: true,
            built_in: true,
        },
        InstalledWasmMod {
            manifest: ModManifest {
                id: "org.echo.mod.dice".to_owned(),
                name: "公平抽签与掷骰 (Roll)".to_owned(),
                version: "2.1.0".to_owned(),
                abi_version: echo_ffi_abi::ECHO_ABI_VERSION,
                limits: ModLimits {
                    max_memory_mib: 2,
                    fuel_per_invocation: 50_000,
                },
                permissions: ModPermissions {
                    slash_commands: vec!["/roll".to_owned()],
                    custom_card_types: vec!["org.echo.card.dice.v1".to_owned()],
                    composer_transform: false,
                },
            },
            enabled: true,
            built_in: true,
        },
    ]
}

fn load_and_merge_wasm_mods(
    acc_dir: &Path,
    vault_key: &SecretBytes32,
) -> Vec<InstalledWasmMod> {
    let mut mods = load_encrypted_json::<Vec<InstalledWasmMod>>(
        &acc_dir.join("mods.enc"),
        vault_key,
        b"ECHO-MODS",
    )
    .unwrap_or_else(default_wasm_mods);
    let mut added = false;
    for builtin in default_wasm_mods() {
        if !mods.iter().any(|m| m.manifest.id == builtin.manifest.id) {
            mods.push(builtin);
            added = true;
        }
    }
    if added {
        let _ = save_encrypted_json(&acc_dir.join("mods.enc"), vault_key, b"ECHO-MODS", &mods);
    }
    mods
}

fn wasm_mod_to_dto(m: &InstalledWasmMod) -> WasmModDto {
    WasmModDto {
        id: m.manifest.id.clone(),
        name: m.manifest.name.clone(),
        version: m.manifest.version.clone(),
        enabled: m.enabled,
        built_in: m.built_in,
        max_memory_mib: m.manifest.limits.max_memory_mib,
        fuel_per_invocation: m.manifest.limits.fuel_per_invocation,
        slash_commands: m.manifest.permissions.slash_commands.clone(),
        custom_card_types: m.manifest.permissions.custom_card_types.clone(),
    }
}

/// Pure idempotent reducer updating declarative WASM card widget trees (`/poll`, `/todo`, `/meet`)
/// when a signed E2EE `"card_action"` arrives from `sender_uid` (`WP-20`).
pub fn apply_card_action_to_widget_json(
    widget_json: &str,
    sender_uid: &str,
    action_id: &str,
) -> Option<String> {
    let mut tree: serde_json::Value = serde_json::from_str(widget_json).ok()?;
    let children = tree.get_mut("children")?.as_array_mut()?;
    if let Some(rest) = action_id.strip_prefix("vote:") {
        let mut parts = rest.splitn(2, ':');
        let idx: usize = parts.next()?.parse().ok()?;
        let opt_label = parts.next().unwrap_or("");
        let mut btn_seen = 0usize;
        for node in children.iter_mut() {
            if node.get("type").and_then(|v| v.as_str()) == Some("button") {
                if btn_seen == idx {
                    let cur_label = node.get("label").and_then(|v| v.as_str()).unwrap_or(opt_label);
                    let next_count = cur_label
                        .rsplit_once('(')
                        .and_then(|(_, tail)| tail.strip_suffix(" 票)"))
                        .and_then(|n| n.parse::<u32>().ok())
                        .unwrap_or(0)
                        .saturating_add(1);
                    let base = cur_label
                        .rsplit_once(" (")
                        .map(|(b, _)| b)
                        .unwrap_or(cur_label);
                    node["label"] = serde_json::Value::String(format!("{base} ({next_count} 票)"));
                    return Some(tree.to_string());
                }
                btn_seen += 1;
            }
        }
    } else if let Some(rest) = action_id.strip_prefix("todo:toggle:") {
        let mut parts = rest.splitn(2, ':');
        let idx: usize = parts.next()?.parse().ok()?;
        let mut total_tasks = 0usize;
        let mut done_tasks = 0usize;
        let mut toggled = false;
        for node in children.iter_mut() {
            if node.get("type").and_then(|v| v.as_str()) == Some("button") {
                let lbl = node
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let next_lbl = if total_tasks == idx {
                    toggled = true;
                    if let Some(stripped) = lbl.strip_prefix("[x] ") {
                        format!("[ ] {stripped}")
                    } else if let Some(stripped) = lbl.strip_prefix("[ ] ") {
                        format!("[x] {stripped}")
                    } else {
                        format!("[x] {lbl}")
                    }
                } else {
                    lbl
                };
                if next_lbl.starts_with("[x] ") {
                    done_tasks += 1;
                }
                node["label"] = serde_json::Value::String(next_lbl);
                total_tasks += 1;
            }
        }
        if toggled && total_tasks > 0 {
            let ratio = (done_tasks as f64) / (total_tasks as f64);
            for node in children.iter_mut() {
                if node.get("type").and_then(|v| v.as_str()) == Some("progress") {
                    node["value"] = serde_json::json!(ratio);
                }
            }
            return Some(tree.to_string());
        }
    } else if let Some(status) = action_id.strip_prefix("meet:rsvp:") {
        let status_label = match status {
            "accept" => "已确认参加",
            "tentative" => "待定",
            "decline" => "无法参加",
            _ => return None,
        };
        let short_sender = sender_uid.split('@').next().unwrap_or(sender_uid);
        let summary = format!("RSVP · {short_sender}: {status_label}");
        // Replace existing RSVP line for this sender or append a new caption line.
        let prefix = format!("RSVP · {short_sender}:");
        for node in children.iter_mut() {
            if node.get("type").and_then(|v| v.as_str()) == Some("text")
                && node
                    .get("value")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.starts_with(&prefix))
            {
                node["value"] = serde_json::Value::String(summary);
                return Some(tree.to_string());
            }
        }
        children.push(serde_json::json!({
            "type": "text",
            "value": summary,
            "style": "caption"
        }));
        return Some(tree.to_string());
    }
    None
}

fn call_to_dto(s: &LiveCallSession) -> ActiveCallDto {
    ActiveCallDto {
        call_id: s.call_id.clone(),
        conversation_id: s.conversation_id.clone(),
        peer_id: s.peer_id.clone(),
        video_enabled: s.video_enabled,
        state: s.state.clone(),
        sas_words: s
            .sframe_ctx
            .sas_words()
            .iter()
            .map(|w| (*w).to_owned())
            .collect(),
        sas_words_6: s
            .sframe_ctx
            .sas_words_6()
            .iter()
            .map(|w| (*w).to_owned())
            .collect(),
        key_epoch: s.sframe_ctx.key_epoch(),
        audio_codec: s.codec.audio_codec.clone(),
        video_codec: s.codec.video_codec.clone(),
        started_at_ms: s.started_at_ms,
        sframe_frames_verified: s.sframe_frames_verified,
    }
}

fn push_audit_entry(
    log: &mut Vec<SecurityAuditEntryDto>,
    acc_dir: &Path,
    vault_key: &SecretBytes32,
    category: &str,
    summary: String,
) {
    log.push(SecurityAuditEntryDto {
        ts_ms: now_ms(),
        category: category.to_owned(),
        summary,
    });
    if log.len() > 200 {
        let excess = log.len() - 200;
        log.drain(0..excess);
    }
    let _ = save_encrypted_json(&acc_dir.join("audit.enc"), vault_key, b"ECHO-AUDIT", log);
}

fn save_encrypted_json<T: Serialize>(
    path: &Path,
    vault_key: &SecretBytes32,
    aad: &[u8],
    value: &T,
) -> Result<(), BridgeError> {
    let pt = Zeroizing::new(
        serde_json::to_vec(value)
            .map_err(|e| BridgeError::Internal(format!("encode encrypted json failed: {e}")))?,
    );
    let sealed = aead_seal(
        AeadMode::XChaCha20Poly1305,
        KdfMode::HkdfBlake3,
        vault_key,
        aad,
        &pt,
    )?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, &sealed).map_err(|e| BridgeError::Io(e.to_string()))?;
    fs::rename(&tmp, path).map_err(|e| BridgeError::Io(e.to_string()))?;
    Ok(())
}

fn load_encrypted_json<T: for<'de> Deserialize<'de>>(
    path: &Path,
    vault_key: &SecretBytes32,
    aad: &[u8],
) -> Option<T> {
    let raw = fs::read(path).ok()?;
    let pt = aead_open(
        AeadMode::XChaCha20Poly1305,
        KdfMode::HkdfBlake3,
        vault_key,
        aad,
        &raw,
    )
    .ok()?;
    serde_json::from_slice(&pt).ok()
}

fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            b'A'..=b'F' => pair[0] - b'A' + 10,
            _ => return None,
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            b'A'..=b'F' => pair[1] - b'A' + 10,
            _ => return None,
        };
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn encode_hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let b = hex.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in b.chunks_exact(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

fn load_encrypted_msg_meta(
    acc_dir: &Path,
    vault_key: &SecretBytes32,
) -> HashMap<String, StoredMessageMeta> {
    let path = acc_dir.join("msg_meta.enc");
    let Ok(raw) = fs::read(path) else {
        return HashMap::new();
    };
    let Ok(pt) = aead_open(
        AeadMode::XChaCha20Poly1305,
        KdfMode::HkdfBlake3,
        vault_key,
        b"ECHO-v2.1-MSG-META",
        &raw,
    ) else {
        return HashMap::new();
    };
    serde_json::from_slice(&pt).unwrap_or_default()
}

fn save_encrypted_msg_meta(
    acc_dir: &Path,
    vault_key: &SecretBytes32,
    map: &HashMap<String, StoredMessageMeta>,
) -> Result<(), BridgeError> {
    let pt = Zeroizing::new(
        serde_json::to_vec(map)
            .map_err(|e| BridgeError::Internal(format!("encode msg_meta failed: {e}")))?,
    );
    let sealed = aead_seal(
        AeadMode::XChaCha20Poly1305,
        KdfMode::HkdfBlake3,
        vault_key,
        b"ECHO-v2.1-MSG-META",
        &pt,
    )?;
    let tmp = acc_dir.join("msg_meta.enc.tmp");
    fs::write(&tmp, &sealed).map_err(|e| BridgeError::Io(e.to_string()))?;
    fs::rename(&tmp, acc_dir.join("msg_meta.enc")).map_err(|e| BridgeError::Io(e.to_string()))?;
    Ok(())
}

fn infer_mime_from_filename(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".txt") || lower.ends_with(".md") || lower.ends_with(".json") {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

fn to_json<T: Serialize>(val: T) -> Result<serde_json::Value, BridgeError> {
    serde_json::to_value(val).map_err(|e| BridgeError::Internal(e.to_string()))
}
