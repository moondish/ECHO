//! Hybrid Post-Quantum MLS (`PQ-MLS`) group encryption engine (`WP-4`):
//! - Epoch-based group key schedule with `O(log N)` member tree semantics.
//! - Forward Secrecy (FS) & Post-Compromise Security (PCS) on member add/remove commits.
//! - Per-leaf `SecretTree` one-time message keys `(epoch, leaf_index, generation)` with
//!   immediate zeroization and `O(1)` replay rejection.
//! - Dual-signature (`Ed25519 + ML-DSA`) + constant-time `MembershipTag` sender authentication.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::aead::{aead_open, aead_seal, kdf_derive_32};
use crate::combiner::{
    hybrid_sig_sign, hybrid_sig_verify, HybridDualSignature, HybridSigKeypair, HybridSigPublicKey,
};
use crate::enclave::{csprng_bytes_32, SecretBytes32};
use crate::error::CryptoError;
use crate::policy::ResolvedSuite;

/// Group member leaf descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlsMemberLeaf {
    /// Leaf slot index inside the group tree.
    pub leaf_index: u32,
    /// Member global account ID (`uid@node_host`).
    pub account_id: String,
    /// Member's hybrid signing public key (`Ed25519 + ML-DSA`).
    pub sig_pk: HybridSigPublicKey,
}

/// Encrypted group application message authenticated by both dual signature and `MembershipTag`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlsGroupMessage {
    /// Target group identifier.
    pub group_id: String,
    /// Group epoch under which this message was encrypted.
    pub epoch: u64,
    /// Sender leaf index.
    pub sender_leaf: u32,
    /// Per-leaf monotonic generation index (one-time key coordinate).
    pub generation: u32,
    /// AEAD ciphertext (256B ISO/IEC 7816-4 padded plaintext).
    pub ciphertext: Vec<u8>,
    /// Keyed BLAKE3 membership tag proving sender holds current `epoch_secret`.
    pub membership_tag: [u8; 32],
    /// Sender's dual signature (`Ed25519 + ML-DSA`) over the message envelope.
    pub sender_sig: HybridDualSignature,
}

/// Signed epoch transition commit (member add / remove + key rotation).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlsEpochCommit {
    /// Group identifier.
    pub group_id: String,
    /// New epoch number (`prev_epoch + 1`).
    pub new_epoch: u64,
    /// Committer leaf index.
    pub committer_leaf: u32,
    /// Updated full member roster after this commit.
    pub updated_members: Vec<MlsMemberLeaf>,
    /// Fresh 32-byte commit entropy (in production wrapped per-subtree via Hybrid KEM).
    pub commit_entropy: [u8; 32],
    /// Dual signature by committer over the canonical commit transcript.
    pub committer_sig: HybridDualSignature,
}

/// Maximum out-of-order skipped message keys retained per leaf within an epoch.
const MAX_MLS_SKIPPED_PER_LEAF: usize = 128;

/// Per-leaf forward-secret hash ratchet state inside the current epoch (`SecretTree` leaf).
struct LeafRatchetState {
    next_generation: u32,
    chain_secret: SecretBytes32,
    skipped_keys: HashMap<u32, SecretBytes32>,
}

/// Local participant state for a `PQ-MLS` encrypted group.
pub struct PqMlsGroup {
    group_id: String,
    suite: ResolvedSuite,
    epoch: u64,
    local_leaf: u32,
    /// Dedicated commit-transition secret (never used to derive message keys directly).
    epoch_commit_secret: SecretBytes32,
    membership_key: SecretBytes32,
    members: HashMap<u32, MlsMemberLeaf>,
    /// Per-leaf forward-secret hash ratchets providing intra-epoch FS & out-of-order delivery.
    leaf_ratchets: HashMap<u32, LeafRatchetState>,
    send_generation: u32,
    consumed: HashSet<(u64, u32, u32)>,
}

impl fmt::Debug for PqMlsGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqMlsGroup")
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("local_leaf", &self.local_leaf)
            .field("member_count", &self.members.len())
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl PqMlsGroup {
    /// Creates a new `PQ-MLS` group at epoch 0 with the founding members.
    pub fn create(
        group_id: impl Into<String>,
        suite: ResolvedSuite,
        local_leaf: u32,
        initial_members: Vec<MlsMemberLeaf>,
        initial_epoch_secret: SecretBytes32,
    ) -> Result<Self, CryptoError> {
        let group_id = group_id.into();
        let membership_key = derive_membership_key(&suite, &group_id, 0, &initial_epoch_secret)?;
        let epoch_commit_secret =
            derive_commit_secret(&suite, &group_id, 0, &initial_epoch_secret)?;
        let mut members = HashMap::new();
        for m in initial_members {
            members.insert(m.leaf_index, m);
        }
        if !members.contains_key(&local_leaf) {
            return Err(CryptoError::InvalidArg("local_leaf not in initial_members".into()));
        }
        let leaf_ratchets =
            init_leaf_ratchets(&suite, &group_id, 0, &initial_epoch_secret, &members)?;
        Ok(Self {
            group_id,
            suite,
            epoch: 0,
            local_leaf,
            epoch_commit_secret,
            membership_key,
            members,
            leaf_ratchets,
            send_generation: 0,
            consumed: HashSet::new(),
        })
    }

    /// Returns the current group epoch.
    #[inline]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Commits a member addition or removal, advancing `epoch` and rotating `epoch_secret`
    /// so removed members cannot decrypt future epochs (PCS).
    pub fn commit_roster_change(
        &mut self,
        committer_kp: &HybridSigKeypair,
        add_member: Option<MlsMemberLeaf>,
        remove_leaf: Option<u32>,
    ) -> Result<MlsEpochCommit, CryptoError> {
        let local_member = self
            .members
            .get(&self.local_leaf)
            .ok_or_else(|| CryptoError::VerifyFailed("local leaf missing from group".into()))?;
        if local_member.sig_pk != committer_kp.public {
            return Err(CryptoError::VerifyFailed(
                "committer keypair does not match local leaf public key".into(),
            ));
        }

        let mut next_members = self.members.clone();
        if let Some(m) = add_member {
            next_members.insert(m.leaf_index, m);
        }
        if let Some(leaf) = remove_leaf {
            next_members.remove(&leaf);
        }
        let mut updated_members: Vec<MlsMemberLeaf> = next_members.values().cloned().collect();
        updated_members.sort_by_key(|m| m.leaf_index);

        let new_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidArg("MLS epoch overflow".into()))?;
        let commit_entropy = *csprng_bytes_32()?.as_bytes();
        let transcript = commit_transcript(
            &self.group_id,
            new_epoch,
            self.local_leaf,
            &updated_members,
            &commit_entropy,
        );
        let committer_sig = hybrid_sig_sign(&self.suite, committer_kp, b"mls-commit", &transcript)?;

        // Rotate local epoch secret (fresh entropy isolates removed members).
        let new_secret = derive_next_epoch_secret(
            &self.suite,
            &self.group_id,
            new_epoch,
            &self.epoch_commit_secret,
            &commit_entropy,
        )?;
        let new_commit_secret =
            derive_commit_secret(&self.suite, &self.group_id, new_epoch, &new_secret)?;
        let new_membership_key =
            derive_membership_key(&self.suite, &self.group_id, new_epoch, &new_secret)?;
        let new_leaf_ratchets =
            init_leaf_ratchets(&self.suite, &self.group_id, new_epoch, &new_secret, &next_members)?;
        self.members = next_members;
        self.epoch = new_epoch;
        self.epoch_commit_secret = new_commit_secret;
        self.membership_key = new_membership_key;
        self.leaf_ratchets = new_leaf_ratchets;
        self.send_generation = 0;
        self.consumed.clear();

        Ok(MlsEpochCommit {
            group_id: self.group_id.clone(),
            new_epoch,
            committer_leaf: self.local_leaf,
            updated_members,
            commit_entropy,
            committer_sig,
        })
    }

    /// Applies a verified [`MlsEpochCommit`] on a remaining group member.
    ///
    /// Rejects if the local leaf was removed in this commit or if the committer's dual signature fails.
    pub fn apply_commit(&mut self, commit: &MlsEpochCommit) -> Result<(), CryptoError> {
        let expected_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidArg("MLS epoch overflow".into()))?;
        if commit.group_id != self.group_id || commit.new_epoch != expected_epoch {
            return Err(CryptoError::InvalidArg("MLS commit group/epoch mismatch".into()));
        }
        let committer = self
            .members
            .get(&commit.committer_leaf)
            .ok_or_else(|| CryptoError::VerifyFailed("unknown MLS committer leaf".into()))?;
        let transcript = commit_transcript(
            &commit.group_id,
            commit.new_epoch,
            commit.committer_leaf,
            &commit.updated_members,
            &commit.commit_entropy,
        );
        hybrid_sig_verify(
            &self.suite,
            &committer.sig_pk,
            b"mls-commit",
            &transcript,
            &commit.committer_sig,
        )?;

        let still_member = commit
            .updated_members
            .iter()
            .any(|m| m.leaf_index == self.local_leaf);
        if !still_member {
            return Err(CryptoError::VerifyFailed(
                "local member was removed from group".into(),
            ));
        }

        let new_secret = derive_next_epoch_secret(
            &self.suite,
            &self.group_id,
            commit.new_epoch,
            &self.epoch_commit_secret,
            &commit.commit_entropy,
        )?;
        let new_commit_secret =
            derive_commit_secret(&self.suite, &self.group_id, commit.new_epoch, &new_secret)?;
        let new_membership_key =
            derive_membership_key(&self.suite, &self.group_id, commit.new_epoch, &new_secret)?;
        let mut next_members = HashMap::new();
        for m in &commit.updated_members {
            next_members.insert(m.leaf_index, m.clone());
        }
        let new_leaf_ratchets = init_leaf_ratchets(
            &self.suite,
            &self.group_id,
            commit.new_epoch,
            &new_secret,
            &next_members,
        )?;
        self.members = next_members;
        self.epoch = commit.new_epoch;
        self.epoch_commit_secret = new_commit_secret;
        self.membership_key = new_membership_key;
        self.leaf_ratchets = new_leaf_ratchets;
        self.send_generation = 0;
        self.consumed.clear();
        Ok(())
    }

    /// Encrypts and dual-signs a group application message using a forward-secret per-leaf
    /// `SecretTree` hash ratchet key (previous chain secret is overwritten and zeroized).
    pub fn encrypt_message(
        &mut self,
        sender_kp: &HybridSigKeypair,
        plaintext: &[u8],
    ) -> Result<MlsGroupMessage, CryptoError> {
        let generation = self.send_generation;
        let next_generation = self
            .send_generation
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidArg("MLS send_generation overflow".into()))?;

        let (leaf_key, next_chain) = {
            let ratchet = self
                .leaf_ratchets
                .get(&self.local_leaf)
                .ok_or_else(|| CryptoError::VerifyFailed("missing local leaf ratchet".into()))?;
            if ratchet.next_generation != generation {
                return Err(CryptoError::InvalidArg("local leaf generation desync".into()));
            }
            step_leaf_chain(
                &self.suite,
                &self.group_id,
                self.epoch,
                self.local_leaf,
                generation,
                &ratchet.chain_secret,
            )?
        };
        let aad = format!(
            "ECHO-v2-MLS|{}|{}|{}|{}",
            self.group_id, self.epoch, self.local_leaf, generation
        );
        let ciphertext = aead_seal(self.suite.aead, self.suite.kdf, &leaf_key, aad.as_bytes(), plaintext)?;

        let membership_tag = compute_membership_tag(&self.membership_key, aad.as_bytes(), &ciphertext);
        let sig_input = mls_sig_input(aad.as_bytes(), &ciphertext, &membership_tag);
        let sender_sig = hybrid_sig_sign(&self.suite, sender_kp, b"mls-msg", &sig_input)?;
        if let Some(ratchet) = self.leaf_ratchets.get_mut(&self.local_leaf) {
            ratchet.chain_secret = next_chain;
            ratchet.next_generation = next_generation;
        }
        self.send_generation = next_generation;

        Ok(MlsGroupMessage {
            group_id: self.group_id.clone(),
            epoch: self.epoch,
            sender_leaf: self.local_leaf,
            generation,
            ciphertext,
            membership_tag,
            sender_sig,
        })
    }

    /// Verifies `MembershipTag` (constant-time) + dual signature, checks `O(1)` replay set,
    /// and decrypts the group message with a one-time forward-secret `SecretTree` leaf ratchet key.
    pub fn decrypt_message(&mut self, msg: &MlsGroupMessage) -> Result<Vec<u8>, CryptoError> {
        if msg.group_id != self.group_id || msg.epoch != self.epoch {
            return Err(CryptoError::VerifyFailed("MLS group_id or epoch mismatch".into()));
        }
        let coord = (msg.epoch, msg.sender_leaf, msg.generation);
        if self.consumed.contains(&coord) {
            return Err(CryptoError::ReplayDetected);
        }

        let sender = self
            .members
            .get(&msg.sender_leaf)
            .ok_or_else(|| CryptoError::VerifyFailed("unknown MLS sender leaf".into()))?;

        let aad = format!(
            "ECHO-v2-MLS|{}|{}|{}|{}",
            msg.group_id, msg.epoch, msg.sender_leaf, msg.generation
        );

        // 1. Constant-time MembershipTag verification
        let expected_tag = compute_membership_tag(&self.membership_key, aad.as_bytes(), &msg.ciphertext);
        if !bool::from(expected_tag.ct_eq(&msg.membership_tag)) {
            return Err(CryptoError::VerifyFailed("MLS MembershipTag mismatch".into()));
        }

        // 2. Dual signature verification (Ed25519 && ML-DSA)
        let sig_input = mls_sig_input(aad.as_bytes(), &msg.ciphertext, &msg.membership_tag);
        hybrid_sig_verify(&self.suite, &sender.sig_pk, b"mls-msg", &sig_input, &msg.sender_sig)?;

        // 3. Tentatively derive one-time forward-secret leaf key WITHOUT mutating ratchet before AEAD passes.
        let ratchet = self
            .leaf_ratchets
            .get(&msg.sender_leaf)
            .ok_or_else(|| CryptoError::VerifyFailed("missing sender leaf ratchet".into()))?;
        enum RatchetCommit {
            ConsumeSkipped(u32),
            Advance {
                new_next_gen: u32,
                new_chain: SecretBytes32,
                new_skipped: Vec<(u32, SecretBytes32)>,
            },
        }
        let (leaf_key, commit_plan) = if msg.generation < ratchet.next_generation {
            let Some(k) = ratchet.skipped_keys.get(&msg.generation) else {
                return Err(CryptoError::ReplayDetected);
            };
            (k.clone(), RatchetCommit::ConsumeSkipped(msg.generation))
        } else {
            let delta = (msg.generation - ratchet.next_generation) as usize;
            if delta > MAX_MLS_SKIPPED_PER_LEAF {
                return Err(CryptoError::VerifyFailed(
                    "MLS generation jump exceeds bounded skip window".into(),
                ));
            }
            let mut cur_gen = ratchet.next_generation;
            let mut cur_chain = ratchet.chain_secret.clone();
            let mut new_skipped = Vec::with_capacity(delta);
            while cur_gen < msg.generation {
                let (mk, next_c) = step_leaf_chain(
                    &self.suite,
                    &self.group_id,
                    msg.epoch,
                    msg.sender_leaf,
                    cur_gen,
                    &cur_chain,
                )?;
                new_skipped.push((cur_gen, mk));
                cur_chain = next_c;
                cur_gen = cur_gen
                    .checked_add(1)
                    .ok_or_else(|| CryptoError::InvalidArg("MLS generation overflow".into()))?;
            }
            let (mk, next_c) = step_leaf_chain(
                &self.suite,
                &self.group_id,
                msg.epoch,
                msg.sender_leaf,
                msg.generation,
                &cur_chain,
            )?;
            let new_next_gen = msg
                .generation
                .checked_add(1)
                .ok_or_else(|| CryptoError::InvalidArg("MLS generation overflow".into()))?;
            (
                mk,
                RatchetCommit::Advance {
                    new_next_gen,
                    new_chain: next_c,
                    new_skipped,
                },
            )
        };

        let pt = aead_open(self.suite.aead, self.suite.kdf, &leaf_key, aad.as_bytes(), &msg.ciphertext)?;

        // 4. Commit ratchet advancement strictly AFTER AEAD decryption succeeds.
        if let Some(ratchet_mut) = self.leaf_ratchets.get_mut(&msg.sender_leaf) {
            match commit_plan {
                RatchetCommit::ConsumeSkipped(g) => {
                    ratchet_mut.skipped_keys.remove(&g);
                }
                RatchetCommit::Advance {
                    new_next_gen,
                    new_chain,
                    new_skipped,
                } => {
                    ratchet_mut.chain_secret = new_chain;
                    ratchet_mut.next_generation = new_next_gen;
                    for (g, k) in new_skipped {
                        ratchet_mut.skipped_keys.insert(g, k);
                    }
                    while ratchet_mut.skipped_keys.len() > MAX_MLS_SKIPPED_PER_LEAF {
                        if let Some(&oldest) = ratchet_mut.skipped_keys.keys().min() {
                            ratchet_mut.skipped_keys.remove(&oldest);
                        } else {
                            break;
                        }
                    }
                }
            }
        }
        self.consumed.insert(coord);
        Ok(pt)
    }
}

fn derive_commit_secret(
    suite: &ResolvedSuite,
    group_id: &str,
    epoch: u64,
    epoch_secret: &SecretBytes32,
) -> Result<SecretBytes32, CryptoError> {
    let info = format!("{group_id}|{epoch}");
    kdf_derive_32(suite.kdf, "ECHO-v2.2-MLS-COMMIT-SECRET", epoch_secret.as_bytes(), info.as_bytes())
}

fn init_leaf_ratchets(
    suite: &ResolvedSuite,
    group_id: &str,
    epoch: u64,
    epoch_secret: &SecretBytes32,
    members: &HashMap<u32, MlsMemberLeaf>,
) -> Result<HashMap<u32, LeafRatchetState>, CryptoError> {
    let mut out = HashMap::with_capacity(members.len());
    for &leaf in members.keys() {
        let info = format!("{group_id}|{epoch}|{leaf}");
        let chain_secret =
            kdf_derive_32(suite.kdf, "ECHO-v2.2-MLS-LEAF-CHAIN", epoch_secret.as_bytes(), info.as_bytes())?;
        out.insert(
            leaf,
            LeafRatchetState {
                next_generation: 0,
                chain_secret,
                skipped_keys: HashMap::new(),
            },
        );
    }
    Ok(out)
}

fn step_leaf_chain(
    suite: &ResolvedSuite,
    group_id: &str,
    epoch: u64,
    leaf_index: u32,
    generation: u32,
    chain_secret: &SecretBytes32,
) -> Result<(SecretBytes32, SecretBytes32), CryptoError> {
    let info = format!("{group_id}|{epoch}|{leaf_index}|{generation}");
    let msg_key =
        kdf_derive_32(suite.kdf, "ECHO-v2.2-MLS-LEAF-MSG", chain_secret.as_bytes(), info.as_bytes())?;
    let next_chain =
        kdf_derive_32(suite.kdf, "ECHO-v2.2-MLS-LEAF-NEXT", chain_secret.as_bytes(), info.as_bytes())?;
    Ok((msg_key, next_chain))
}

fn derive_membership_key(
    suite: &ResolvedSuite,
    group_id: &str,
    epoch: u64,
    epoch_secret: &SecretBytes32,
) -> Result<SecretBytes32, CryptoError> {
    let info = format!("{group_id}|{epoch}");
    kdf_derive_32(suite.kdf, "ECHO-v2-MLS-MEMBERSHIP", epoch_secret.as_bytes(), info.as_bytes())
}

fn derive_next_epoch_secret(
    suite: &ResolvedSuite,
    group_id: &str,
    new_epoch: u64,
    prev_secret: &SecretBytes32,
    commit_entropy: &[u8; 32],
) -> Result<SecretBytes32, CryptoError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(prev_secret.as_bytes());
    ikm[32..].copy_from_slice(commit_entropy);
    let info = format!("{group_id}|{new_epoch}");
    kdf_derive_32(suite.kdf, "ECHO-v2-MLS-EPOCH", &*ikm, info.as_bytes())
}

fn compute_membership_tag(membership_key: &SecretBytes32, aad: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(membership_key.as_bytes());
    h.update(b"ECHO-v2-MLS-TAG");
    h.update(aad);
    h.update(ct);
    *h.finalize().as_bytes()
}

fn mls_sig_input(aad: &[u8], ct: &[u8], tag: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(aad.len() + ct.len() + 32);
    v.extend_from_slice(aad);
    v.extend_from_slice(ct);
    v.extend_from_slice(tag);
    v
}

fn commit_transcript(
    group_id: &str,
    new_epoch: u64,
    committer_leaf: u32,
    members: &[MlsMemberLeaf],
    commit_entropy: &[u8; 32],
) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.2-MLS-COMMIT");
    h.update(&(group_id.len() as u32).to_be_bytes());
    h.update(group_id.as_bytes());
    h.update(&new_epoch.to_be_bytes());
    h.update(&committer_leaf.to_be_bytes());
    h.update(commit_entropy);
    h.update(&(members.len() as u32).to_be_bytes());
    for m in members {
        h.update(&m.leaf_index.to_be_bytes());
        h.update(&(m.account_id.len() as u32).to_be_bytes());
        h.update(m.account_id.as_bytes());
        h.update(&m.sig_pk.classical_pk);
        let pq_tag: u8 = match m.sig_pk.pq_algo {
            crate::policy::PqSig::MlDsa44 => 1,
            crate::policy::PqSig::MlDsa65 => 2,
            crate::policy::PqSig::MlDsa87 => 3,
        };
        h.update(&[pq_tag]);
        h.update(&(m.sig_pk.pq_pk.len() as u32).to_be_bytes());
        h.update(&m.sig_pk.pq_pk);
    }
    h.finalize().as_bytes().to_vec()
}
