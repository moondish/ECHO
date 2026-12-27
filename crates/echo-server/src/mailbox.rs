//! Sealed-Sender Idempotent Offline Mailbox (`PLAN_v2.1.md` §4.5):
//! - Blinded `DeliveryCapability` token verification in constant time (`subtle::ConstantTimeEq`)
//!   without revealing sender `uid@node` to the server.
//! - Content-addressed idempotent deduplication:
//!   `envelope_id = BLAKE3("ECHO-v2-ENV" || queue_id || outer_ciphertext)`.
//! - Strictly monotonic `mailbox_seq` cursor and permanent purge on authenticated `BatchAck`.
//! - Quota-isolated `StrangerRequestBox` for unauthenticated first-contact PQXDH handshakes.

use std::collections::{HashMap, HashSet};

use subtle::ConstantTimeEq;

use crate::auth::ServerError;

/// Stored encrypted offline envelope inside a recipient sub-queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedEnvelope {
    /// Strictly monotonic server-assigned sequence cursor for this queue.
    pub mailbox_seq: u64,
    /// Deterministic 32-byte content-addressed envelope ID.
    pub envelope_id: [u8; 32],
    /// Opaque end-to-end encrypted ciphertext (PQXDH / SPQR / PQ-MLS).
    pub outer_ciphertext: Vec<u8>,
}

#[derive(Debug)]
struct QueueState {
    next_seq: u64,
    /// Authorized blinded delivery capability hashes for this queue (individually revocable).
    allowed_capabilities: HashSet<[u8; 32]>,
    /// Index of `envelope_id -> mailbox_seq` for O(1) idempotent retry deduplication.
    seen_envelopes: HashMap<[u8; 32], u64>,
    /// Ordered queued envelopes awaiting recipient `BatchAck`.
    envelopes: Vec<QueuedEnvelope>,
}

impl Default for QueueState {
    fn default() -> Self {
        Self {
            next_seq: 1,
            allowed_capabilities: HashSet::new(),
            seen_envelopes: HashMap::new(),
            envelopes: Vec::new(),
        }
    }
}

/// Zero-knowledge Sealed-Sender offline mailbox service.
#[derive(Debug, Default)]
pub struct OfflineMailbox {
    queues: HashMap<Vec<u8>, QueueState>,
    /// Quota-isolated stranger first-contact box (`queue_id -> Vec<outer_ciphertext>`).
    stranger_box: HashMap<Vec<u8>, Vec<Vec<u8>>>,
    max_stranger_per_queue: usize,
}

impl OfflineMailbox {
    /// Creates a new offline mailbox with per-queue stranger request cap.
    pub fn new(max_stranger_per_queue: usize) -> Self {
        Self {
            queues: HashMap::new(),
            stranger_box: HashMap::new(),
            max_stranger_per_queue: max_stranger_per_queue.max(1),
        }
    }

    /// Computes the deterministic content-addressed `envelope_id`:
    /// `BLAKE3("ECHO-v2-ENV" || queue_id || outer_ciphertext)`.
    pub fn compute_envelope_id(queue_id: &[u8], outer_ciphertext: &[u8]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"ECHO-v2-ENV");
        h.update(&(queue_id.len() as u32).to_be_bytes());
        h.update(queue_id);
        h.update(outer_ciphertext);
        *h.finalize().as_bytes()
    }

    /// Registers a blinded `DeliveryCapability` token for `queue_id` (issued by recipient to a
    /// friend or group without revealing who holds it).
    pub fn authorize_capability(&mut self, queue_id: &[u8], capability_token: [u8; 32]) {
        let q = self.queues.entry(queue_id.to_vec()).or_default();
        q.allowed_capabilities.insert(capability_token);
    }

    /// Revokes a specific leaked `DeliveryCapability` token for `queue_id`.
    pub fn revoke_capability(&mut self, queue_id: &[u8], capability_token: &[u8; 32]) {
        if let Some(q) = self.queues.get_mut(queue_id) {
            q.allowed_capabilities.remove(capability_token);
        }
    }

    /// Delivers a sealed-sender envelope to `queue_id`.
    ///
    /// - Rejects missing or unauthorized `capability_token` in constant time.
    /// - Deduplicates identical retries idempotently, returning the original `mailbox_seq`.
    pub fn deliver_sealed(
        &mut self,
        queue_id: &[u8],
        capability_token: &[u8; 32],
        outer_ciphertext: Vec<u8>,
    ) -> Result<u64, ServerError> {
        let q = self
            .queues
            .get_mut(queue_id)
            .ok_or_else(|| ServerError::Unauthorized("unknown mailbox queue".into()))?;

        let mut authorized = false;
        for allowed in &q.allowed_capabilities {
            if bool::from(allowed.ct_eq(capability_token)) {
                authorized = true;
            }
        }
        if !authorized {
            return Err(ServerError::Unauthorized(
                "missing or invalid DeliveryCapability token".into(),
            ));
        }

        let envelope_id = Self::compute_envelope_id(queue_id, &outer_ciphertext);
        if let Some(&existing_seq) = q.seen_envelopes.get(&envelope_id) {
            // Idempotent retry: return existing cursor without duplicating storage!
            return Ok(existing_seq);
        }

        let seq = q.next_seq;
        q.next_seq = q.next_seq.saturating_add(1);
        q.seen_envelopes.insert(envelope_id, seq);
        q.envelopes.push(QueuedEnvelope {
            mailbox_seq: seq,
            envelope_id,
            outer_ciphertext,
        });
        Ok(seq)
    }

    /// Fetches all queued envelopes with `mailbox_seq > after_seq`.
    pub fn fetch_since(&self, queue_id: &[u8], after_seq: u64) -> Vec<QueuedEnvelope> {
        let Some(q) = self.queues.get(queue_id) else {
            return Vec::new();
        };
        q.envelopes
            .iter()
            .filter(|e| e.mailbox_seq > after_seq)
            .cloned()
            .collect()
    }

    /// Permanently destroys all envelopes with `mailbox_seq <= up_to_mailbox_seq` on `BatchAck`.
    pub fn batch_ack(&mut self, queue_id: &[u8], up_to_mailbox_seq: u64) -> usize {
        let Some(q) = self.queues.get_mut(queue_id) else {
            return 0;
        };
        let before = q.envelopes.len();
        q.envelopes.retain(|e| {
            if e.mailbox_seq <= up_to_mailbox_seq {
                q.seen_envelopes.remove(&e.envelope_id);
                false
            } else {
                true
            }
        });
        before - q.envelopes.len()
    }

    /// Delivers a first-contact stranger PQXDH request into the quota-isolated `StrangerRequestBox`.
    pub fn deliver_stranger_request(
        &mut self,
        queue_id: &[u8],
        pqxdh_init_ciphertext: Vec<u8>,
    ) -> Result<(), ServerError> {
        let box_list = self.stranger_box.entry(queue_id.to_vec()).or_default();
        if box_list.len() >= self.max_stranger_per_queue {
            return Err(ServerError::QuotaExceeded(
                "StrangerRequestBox quota reached".into(),
            ));
        }
        box_list.push(pqxdh_init_ciphertext);
        Ok(())
    }
}
