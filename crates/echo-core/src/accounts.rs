//! Multi-account state machine (`uid@node_host`) and Sesame multi-device fan-out engine.

use std::collections::HashMap;
use std::path::Path;

use echo_crypto::combiner::{hybrid_sig_keygen, HybridSigKeypair};
use echo_crypto::policy::ResolvedSuite;
use echo_crypto::ratchet::{
    generate_prekey_bundle, PqxdhInitMessage, PreKeyBundle, PreKeySecrets, RatchetPacket,
    SpqrSession,
};
use echo_storage::{EncryptedChunkStore, SqlCipherVault, StoredMessage};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::CoreError;

/// Target device endpoint key: `(account_id, device_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceAddress {
    /// Global federated account ID (`uid@node_host`).
    pub account_id: String,
    /// Per-device UUIDv7.
    pub device_id: String,
}

/// Outbound Sesame fan-out envelope produced for a single target device (peer or own sibling).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OutboundDeviceEnvelope {
    /// Initial PQXDH handshake + first encrypted message (for devices without an active session).
    PqxdhInit {
        /// Target device address.
        target: DeviceAddress,
        /// PQXDH init payload.
        init: PqxdhInitMessage,
    },
    /// Subsequent SPQR Triple Ratchet packet.
    Ratchet {
        /// Target device address.
        target: DeviceAddress,
        /// Ratchet packet.
        packet: RatchetPacket,
    },
}

/// Decrypted inner message envelope synchronized across devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlainChatMessage {
    /// Global logical UUIDv7 message ID.
    pub msg_id: String,
    /// Conversation identifier.
    pub conversation_id: String,
    /// Sender global account ID.
    pub sender_uid: String,
    /// Sender device ID.
    pub sender_device_id: String,
    /// Unix timestamp in milliseconds.
    pub sent_at_ms: i64,
    /// UTF-8 message body.
    pub body: String,
    /// Optional disappearing message expiry in Unix ms.
    pub expires_at_ms: Option<i64>,
}

/// Isolated runtime context for a single logged-in account on this device.
pub struct AccountSession {
    /// Global federated account ID (`uid@node_host`).
    pub account_id: String,
    /// This device's UUIDv7.
    pub device_id: String,
    /// Negotiated default cryptographic suite.
    pub suite: ResolvedSuite,
    /// Account root identity keypair (used for signing/revoking devices).
    pub root_sig_kp: HybridSigKeypair,
    /// Local PreKey bundle published to directory.
    pub prekey_bundle: PreKeyBundle,
    /// Local PreKey secrets for responding to inbound PQXDH.
    pub prekey_secrets: PreKeySecrets,
    /// Isolated per-account SQLCipher vault.
    pub vault: SqlCipherVault,
    /// Isolated per-account encrypted media chunk store.
    pub chunk_store: EncryptedChunkStore,
    /// Active SPQR ratchet sessions keyed by remote [`DeviceAddress`].
    sessions: HashMap<DeviceAddress, SpqrSession>,
    /// Known peer/sibling PreKey bundles for Sesame fan-out.
    known_bundles: HashMap<DeviceAddress, PreKeyBundle>,
}

impl std::fmt::Debug for AccountSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountSession")
            .field("account_id", &self.account_id)
            .field("device_id", &self.device_id)
            .field("active_sessions", &self.sessions.len())
            .finish()
    }
}

impl AccountSession {
    /// Initializes a new local account session with its own isolated SQLCipher vault & chunk store.
    pub fn open_new(
        account_id: impl Into<String>,
        suite: ResolvedSuite,
        data_dir: impl AsRef<Path>,
        vault_key: &[u8; 32],
    ) -> Result<Self, CoreError> {
        let account_id = account_id.into();
        let device_id = Uuid::now_v7().to_string();
        let root_sig_kp = hybrid_sig_keygen(suite.pq_sig)?;
        let (prekey_bundle, prekey_secrets) = generate_prekey_bundle(suite)?;

        let dir = data_dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let vault = SqlCipherVault::open(dir.join("vault.db"), vault_key, 2)?;
        let chunk_store = EncryptedChunkStore::open(dir.join("chunks"), *vault_key)?;

        Ok(Self {
            account_id,
            device_id,
            suite,
            root_sig_kp,
            prekey_bundle,
            prekey_secrets,
            vault,
            chunk_store,
            sessions: HashMap::new(),
            known_bundles: HashMap::new(),
        })
    }

    /// Returns this device's [`DeviceAddress`].
    pub fn local_address(&self) -> DeviceAddress {
        DeviceAddress {
            account_id: self.account_id.clone(),
            device_id: self.device_id.clone(),
        }
    }

    /// Registers a peer or own-sibling device's PreKey bundle for Sesame fan-out.
    pub fn register_target_bundle(&mut self, addr: DeviceAddress, bundle: PreKeyBundle) {
        self.known_bundles.insert(addr, bundle);
    }

    /// Sends a 1v1 message with **Sesame Multi-Device Fan-out**:
    /// encrypts independently to all target devices (recipient devices + own sibling devices)
    /// and stores the sent message in the local SQLCipher vault.
    pub fn send_sesame_message(
        &mut self,
        conversation_id: &str,
        targets: &[DeviceAddress],
        body: &str,
        sent_at_ms: i64,
        expires_at_ms: Option<i64>,
    ) -> Result<(PlainChatMessage, Vec<OutboundDeviceEnvelope>), CoreError> {
        let plain = PlainChatMessage {
            msg_id: Uuid::now_v7().to_string(),
            conversation_id: conversation_id.to_owned(),
            sender_uid: self.account_id.clone(),
            sender_device_id: self.device_id.clone(),
            sent_at_ms,
            body: body.to_owned(),
            expires_at_ms,
        };
        let payload_bytes = serde_json::to_vec(&plain)
            .map_err(|e| CoreError::InvalidArg(format!("serialize msg failed: {e}")))?;

        let mut envelopes = Vec::with_capacity(targets.len());
        for target in targets {
            if target.account_id == self.account_id && target.device_id == self.device_id {
                continue;
            }
            let aad = format!("ECHO-v2-SESAME|{}|{}", conversation_id, target.device_id);
            if let Some(sess) = self.sessions.get_mut(target) {
                let packet = sess.encrypt(&payload_bytes, aad.as_bytes())?;
                envelopes.push(OutboundDeviceEnvelope::Ratchet {
                    target: target.clone(),
                    packet,
                });
            } else {
                let bundle = self.known_bundles.get(target).ok_or_else(|| {
                    CoreError::NotFound(format!(
                        "missing PreKeyBundle for target {}@{}",
                        target.device_id, target.account_id
                    ))
                })?;
                let (sess, init) =
                    SpqrSession::initiate_pqxdh(bundle, &payload_bytes, aad.as_bytes())?;
                self.sessions.insert(target.clone(), sess);
                envelopes.push(OutboundDeviceEnvelope::PqxdhInit {
                    target: target.clone(),
                    init,
                });
            }
        }

        // Persist sent message locally (idempotent).
        self.vault.insert_message(StoredMessage {
            msg_id: plain.msg_id.clone(),
            conversation_id: plain.conversation_id.clone(),
            sender_uid: plain.sender_uid.clone(),
            sender_device_id: plain.sender_device_id.clone(),
            sent_at_ms: plain.sent_at_ms,
            body: plain.body.clone(),
            expires_at_ms: plain.expires_at_ms,
        })?;

        Ok((plain, envelopes))
    }

    /// Receives and decrypts an inbound [`OutboundDeviceEnvelope`] from `sender`,
    /// persisting it idempotently into the local SQLCipher vault.
    pub fn receive_sesame_envelope(
        &mut self,
        sender: &DeviceAddress,
        conversation_id: &str,
        envelope: &OutboundDeviceEnvelope,
    ) -> Result<PlainChatMessage, CoreError> {
        let aad = format!("ECHO-v2-SESAME|{}|{}", conversation_id, self.device_id);
        let pt = match envelope {
            OutboundDeviceEnvelope::PqxdhInit { init, .. } => {
                let (sess, pt) =
                    SpqrSession::respond_pqxdh(&self.prekey_secrets, init, aad.as_bytes())?;
                self.sessions.insert(sender.clone(), sess);
                pt
            }
            OutboundDeviceEnvelope::Ratchet { packet, .. } => {
                let sess = self.sessions.get_mut(sender).ok_or_else(|| {
                    CoreError::NotFound(format!("no active SPQR session for {}", sender.device_id))
                })?;
                sess.decrypt(packet, aad.as_bytes())?
            }
        };

        let plain: PlainChatMessage = serde_json::from_slice(&pt)
            .map_err(|e| CoreError::InvalidArg(format!("invalid decrypted payload: {e}")))?;
        if plain.sender_uid != sender.account_id
            || plain.sender_device_id != sender.device_id
            || plain.conversation_id != conversation_id
        {
            return Err(CoreError::InvalidArg(
                "decrypted Sesame message sender/conversation identity mismatch".into(),
            ));
        }

        self.vault.insert_message(StoredMessage {
            msg_id: plain.msg_id.clone(),
            conversation_id: plain.conversation_id.clone(),
            sender_uid: plain.sender_uid.clone(),
            sender_device_id: plain.sender_device_id.clone(),
            sent_at_ms: plain.sent_at_ms,
            body: plain.body.clone(),
            expires_at_ms: plain.expires_at_ms,
        })?;

        Ok(plain)
    }
}

/// Multi-account orchestrator allowing simultaneous online accounts and 1-click switching.
#[derive(Debug, Default)]
pub struct MultiAccountManager {
    accounts: HashMap<String, AccountSession>,
    active_account_id: Option<String>,
}

impl MultiAccountManager {
    /// Adds an initialized [`AccountSession`] and sets it active if none is active yet.
    pub fn add_account(&mut self, session: AccountSession) {
        let id = session.account_id.clone();
        self.accounts.insert(id.clone(), session);
        if self.active_account_id.is_none() {
            self.active_account_id = Some(id);
        }
    }

    /// Switches the active UI account by `account_id`.
    pub fn switch_active(&mut self, account_id: &str) -> Result<(), CoreError> {
        if !self.accounts.contains_key(account_id) {
            return Err(CoreError::NotFound(format!("account {account_id} not loaded")));
        }
        self.active_account_id = Some(account_id.to_owned());
        Ok(())
    }

    /// Returns the currently active account ID.
    pub fn active_account_id(&self) -> Option<&str> {
        self.active_account_id.as_deref()
    }

    /// Lists all loaded account IDs.
    pub fn list_accounts(&self) -> Vec<&str> {
        self.accounts.keys().map(String::as_str).collect()
    }

    /// Borrows an account session immutably.
    pub fn get(&self, account_id: &str) -> Option<&AccountSession> {
        self.accounts.get(account_id)
    }

    /// Borrows an account session mutably.
    pub fn get_mut(&mut self, account_id: &str) -> Option<&mut AccountSession> {
        self.accounts.get_mut(account_id)
    }
}
