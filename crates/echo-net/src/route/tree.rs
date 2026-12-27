//! RSTP-inspired spanning tree broadcast fabric (`TreeFabric`) with capability-based root
//! election, port state machine, fast `Alternate` failover, fanout cap with branch splitting,
//! Bloom-filter Gossip repair, and virtual root mount/unmount (WP-9C, `PLAN_v2.1.md` §7.4.5, `CPHelp.md` §5.5).

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet, VecDeque};

use echo_proto::models::{TreeAdvert, TreeJoin, TreeLeave};
use serde::{Deserialize, Serialize};

use crate::error::NetError;
use crate::route::RouteSecurityGuard;

/// Default maximum direct children per tree trunk node (`PLAN_v2.1.md` §7.4.5, `CPHelp.md` §5.5).
pub const DEFAULT_TREE_FANOUT: usize = 16;

/// Default recent message ID cache capacity for deduplication and Gossip Bloom digests.
pub const DEFAULT_SEEN_MSG_CAPACITY: usize = 512;

/// Fixed Bloom filter byte length (256 bytes = 2048 bits, `k = 4` hashes).
pub const GOSSIP_BLOOM_BYTES: usize = 256;

/// Uplink bandwidth tier bonus used in tree capability scoring (`CPHelp.md` §5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
pub enum BandwidthTier {
    /// `< 10 Mbps` uplink (`+0`).
    Low,
    /// `10..50 Mbps` uplink (`+5`).
    #[default]
    Standard,
    /// `50..300 Mbps` uplink (`+10`).
    High,
    /// `>= 300 Mbps` / gigabit uplink (`+15`).
    Gigabit,
}

impl BandwidthTier {
    /// Derives a [`BandwidthTier`] from an estimated upload speed in Mbps.
    #[inline]
    pub const fn from_upload_mbps(mbps: u32) -> Self {
        match mbps {
            0..=9 => Self::Low,
            10..=49 => Self::Standard,
            50..=299 => Self::High,
            _ => Self::Gigabit,
        }
    }

    /// Returns the capability score contribution of this bandwidth tier.
    #[inline]
    pub const fn score_bonus(self) -> u32 {
        match self {
            Self::Low => 0,
            Self::Standard => 5,
            Self::High => 10,
            Self::Gigabit => 15,
        }
    }
}

/// Device attributes used to compute the `TreeFabric` root/trunk capability score (`CPHelp.md` §5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TreeCapabilityInput {
    /// Publicly reachable via public IPv4/IPv6 or UPnP (`+40`).
    pub publicly_reachable: bool,
    /// User opted into `FullMeshNode` policy (`+30`).
    pub is_full_mesh_node: bool,
    /// Desktop device plugged into external power (`+20`).
    pub desktop_plugged_in: bool,
    /// Continuous uptime in whole hours (`hours * 2`, capped at `+20`).
    pub uptime_hours: u32,
    /// Uplink bandwidth tier bonus.
    pub bandwidth_tier: BandwidthTier,
    /// Battery-powered mobile device (`true` forces score = `0`, leaf only).
    pub is_battery_mobile: bool,
    /// Metered network connection (`true` forces score = `0`, leaf only).
    pub is_metered: bool,
}

/// Computes the `TreeFabric` capability score per `PLAN_v2.1.md` §7.4.5 and `CPHelp.md` §5.5.
///
/// Battery-powered mobile devices and metered networks always score `0` (leaf-only).
pub const fn compute_capability_score(input: &TreeCapabilityInput) -> u32 {
    if input.is_battery_mobile || input.is_metered {
        return 0;
    }
    let mut score = 0u32;
    if input.publicly_reachable {
        score += 40;
    }
    if input.is_full_mesh_node {
        score += 30;
    }
    if input.desktop_plugged_in {
        score += 20;
    }
    let uptime_bonus = input.uptime_hours.saturating_mul(2);
    score += if uptime_bonus > 20 { 20 } else { uptime_bonus };
    score += input.bandwidth_tier.score_bonus();
    score
}

/// Deterministic root candidate comparison: higher `capability_score` wins; ties break in favor
/// of the lexicographically smaller `BLAKE3(device_id)` (`CPHelp.md` §5.5).
///
/// Returns `Ordering::Greater` when `a` is strictly preferred over `b`.
pub fn compare_root_candidate(
    a_score: u32,
    a_device_id: &str,
    b_score: u32,
    b_device_id: &str,
) -> Ordering {
    match a_score.cmp(&b_score) {
        Ordering::Equal => {
            let ha = blake3::hash(a_device_id.as_bytes());
            let hb = blake3::hash(b_device_id.as_bytes());
            // Smaller BLAKE3(device_id) wins -> reverse comparison so winner is Greater.
            hb.as_bytes().cmp(ha.as_bytes())
        }
        other => other,
    }
}

/// Canonical signing payload for [`TreeAdvert`].
pub fn canonical_tree_advert_bytes(adv: &TreeAdvert) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(b"ECHO-v2.1-TREE-ADVERT");
    buf.extend_from_slice(&(adv.group_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(adv.group_id.as_bytes());
    buf.extend_from_slice(&(adv.sender_device_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(adv.sender_device_id.as_bytes());
    buf.extend_from_slice(&(adv.root_device_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(adv.root_device_id.as_bytes());
    buf.extend_from_slice(&adv.root_score.to_be_bytes());
    buf.extend_from_slice(&adv.cost_to_root.to_be_bytes());
    buf.extend_from_slice(&adv.tree_epoch.to_be_bytes());
    buf
}

/// Canonical signing payload for [`TreeJoin`].
pub fn canonical_tree_join_bytes(join: &TreeJoin) -> Vec<u8> {
    let mut buf = Vec::with_capacity(80);
    buf.extend_from_slice(b"ECHO-v2.1-TREE-JOIN");
    buf.extend_from_slice(&(join.group_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(join.group_id.as_bytes());
    buf.extend_from_slice(&(join.child_device_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(join.child_device_id.as_bytes());
    buf.extend_from_slice(&(join.parent_device_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(join.parent_device_id.as_bytes());
    buf.extend_from_slice(&join.tree_epoch.to_be_bytes());
    buf
}

/// Canonical signing payload for [`TreeLeave`].
pub fn canonical_tree_leave_bytes(leave: &TreeLeave) -> Vec<u8> {
    let mut buf = Vec::with_capacity(80);
    buf.extend_from_slice(b"ECHO-v2.1-TREE-LEAVE");
    buf.extend_from_slice(&(leave.group_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(leave.group_id.as_bytes());
    buf.extend_from_slice(&(leave.child_device_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(leave.child_device_id.as_bytes());
    buf.extend_from_slice(&(leave.parent_device_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(leave.parent_device_id.as_bytes());
    buf
}

/// RSTP-inspired port state for each neighbor link in [`TreeFabric`] (`PLAN_v2.1.md` §7.4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TreePortState {
    /// Newly connected or failed link; does not forward broadcast messages.
    Discarding,
    /// Received valid `TreeAdvert`, evaluating role; does not forward yet.
    Learning,
    /// Selected optimal uplink toward the root; actively forwards broadcasts.
    ForwardingParent,
    /// Accepted downstream child; actively forwards broadcasts.
    ForwardingChild,
    /// Redundant path toward the root held in standby for sub-second parent failover.
    Alternate,
}

impl TreePortState {
    /// Returns `true` if broadcast traffic may be forwarded over a port in this state.
    #[inline]
    pub const fn is_forwarding(self) -> bool {
        matches!(self, Self::ForwardingParent | Self::ForwardingChild)
    }
}

/// Fanout limit configuration for direct tree children (`CPHelp.md` §5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FanoutLimit {
    /// Enforce a hard cap on direct children (default `16`), splitting excess joins onto branches.
    Bounded(usize),
    /// Power-user / server override disabling the software child cap.
    Uncapped,
}

impl Default for FanoutLimit {
    fn default() -> Self {
        Self::Bounded(DEFAULT_TREE_FANOUT)
    }
}

/// Virtual root status for pure-mobile groups lacking any eligible P2P trunk (`PLAN_v2.1.md` §7.4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum VirtualRootState {
    /// Normal P2P spanning tree mode.
    #[default]
    Inactive,
    /// Home node zero-knowledge broadcast fanout acting as virtual root.
    Mounted {
        /// Home server identifier serving as virtual root.
        home_node_id: String,
        /// Reduced mobile neighbor degree (`2..=3`).
        mobile_degree: u8,
    },
}

/// Per-neighbor port record maintained inside [`TreeFabric`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreePort {
    /// Neighbor device identifier.
    pub peer_id: String,
    /// Link cost to this neighbor.
    pub link_cost: u32,
    /// Current RSTP-inspired port state.
    pub state: TreePortState,
    /// Last root ID advertised by this neighbor, if any.
    pub advertised_root_id: Option<String>,
    /// Last root score advertised by this neighbor.
    pub advertised_root_score: u32,
    /// Cost from this neighbor to its advertised root (excluding `link_cost`).
    pub advertised_cost_to_root: u32,
    /// Tree epoch of the last received `TreeAdvert`.
    pub advertised_epoch: u64,
}

/// Outcome of handling an inbound [`TreeJoin`] request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeJoinOutcome {
    /// Child accepted and transitioned to `ForwardingChild`.
    Accepted,
    /// Fanout cap reached; joining node should attach to `suggested_parent_id` instead (branch split).
    DelegateToChild {
        /// Existing child chosen to host the split branch.
        suggested_parent_id: String,
    },
    /// Node is a leaf (`capability_score == 0`) or epoch mismatch; join rejected.
    Rejected(String),
}

/// Compact 2048-bit Bloom filter carrying recent `msg_id` digests for Gossip missing-message repair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsgIdBloomFilter {
    bits: [u8; GOSSIP_BLOOM_BYTES],
}

impl Default for MsgIdBloomFilter {
    fn default() -> Self {
        Self {
            bits: [0u8; GOSSIP_BLOOM_BYTES],
        }
    }
}

impl MsgIdBloomFilter {
    /// Inserts `msg_id` into the Bloom filter using 4 independent bit positions from BLAKE3.
    pub fn insert(&mut self, msg_id: &str) {
        for bit_idx in Self::bit_positions(msg_id) {
            self.bits[bit_idx / 8] |= 1u8 << (bit_idx % 8);
        }
    }

    /// Returns `true` if `msg_id` might be present in the filter (`false` guarantees absence).
    pub fn might_contain(&self, msg_id: &str) -> bool {
        Self::bit_positions(msg_id)
            .into_iter()
            .all(|bit_idx| (self.bits[bit_idx / 8] & (1u8 << (bit_idx % 8))) != 0)
    }

    /// Serializes the Bloom filter into a 256-byte wire buffer.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bits.to_vec()
    }

    /// Deserializes a 256-byte wire buffer into [`MsgIdBloomFilter`].
    pub fn from_bytes(raw: &[u8]) -> Result<Self, NetError> {
        let bits: [u8; GOSSIP_BLOOM_BYTES] = raw.try_into().map_err(|_| {
            NetError::InvalidArg(format!(
                "gossip bloom filter must be {GOSSIP_BLOOM_BYTES} bytes"
            ))
        })?;
        Ok(Self { bits })
    }

    fn bit_positions(msg_id: &str) -> [usize; 4] {
        let hash = blake3::hash(msg_id.as_bytes());
        let b = hash.as_bytes();
        let total_bits = GOSSIP_BLOOM_BYTES * 8;
        let h0 = u16::from_be_bytes([b[0], b[1]]) as usize % total_bits;
        let h1 = u16::from_be_bytes([b[2], b[3]]) as usize % total_bits;
        let h2 = u16::from_be_bytes([b[4], b[5]]) as usize % total_bits;
        let h3 = u16::from_be_bytes([b[6], b[7]]) as usize % total_bits;
        [h0, h1, h2, h3]
    }
}

/// RSTP-inspired spanning tree fabric for a group (`PLAN_v2.1.md` §7.4.5, `CPHelp.md` §5.5).
#[derive(Debug, Clone)]
pub struct TreeFabric {
    group_id: String,
    local_device_id: String,
    local_score: u32,
    fanout_limit: FanoutLimit,
    root_device_id: String,
    root_score: u32,
    cost_to_root: u32,
    tree_epoch: u64,
    ports: BTreeMap<String, TreePort>,
    virtual_root: VirtualRootState,
    delegation_cursor: usize,
    seen_order: VecDeque<String>,
    seen_set: HashSet<String>,
    seen_capacity: usize,
}

impl TreeFabric {
    /// Creates a new [`TreeFabric`] instance for `local_device_id` in `group_id`.
    pub fn new(
        group_id: impl Into<String>,
        local_device_id: impl Into<String>,
        capability: TreeCapabilityInput,
        fanout_limit: FanoutLimit,
    ) -> Self {
        let local_device_id = local_device_id.into();
        let local_score = compute_capability_score(&capability);
        Self {
            group_id: group_id.into(),
            root_device_id: local_device_id.clone(),
            local_device_id,
            local_score,
            root_score: local_score,
            cost_to_root: if local_score > 0 { 0 } else { u32::MAX },
            tree_epoch: 1,
            fanout_limit,
            ports: BTreeMap::new(),
            virtual_root: VirtualRootState::Inactive,
            delegation_cursor: 0,
            seen_order: VecDeque::new(),
            seen_set: HashSet::new(),
            seen_capacity: DEFAULT_SEEN_MSG_CAPACITY,
        }
    }

    /// Returns the group identifier.
    #[inline]
    pub fn group_id(&self) -> &str {
        &self.group_id
    }

    /// Returns this device's identifier.
    #[inline]
    pub fn local_device_id(&self) -> &str {
        &self.local_device_id
    }

    /// Returns this device's computed capability score (`0` = leaf only).
    #[inline]
    pub const fn local_score(&self) -> u32 {
        self.local_score
    }

    /// Returns the currently elected root device ID (or virtual root ID when mounted).
    #[inline]
    pub fn root_device_id(&self) -> &str {
        &self.root_device_id
    }

    /// Returns the currently elected root's capability score.
    #[inline]
    pub const fn root_score(&self) -> u32 {
        self.root_score
    }

    /// Returns this node's path cost to the current root (`0` if self is root).
    #[inline]
    pub const fn cost_to_root(&self) -> u32 {
        self.cost_to_root
    }

    /// Returns the current spanning tree epoch.
    #[inline]
    pub const fn tree_epoch(&self) -> u64 {
        self.tree_epoch
    }

    /// Returns `true` if this device currently believes itself to be the P2P root.
    #[inline]
    pub fn is_root(&self) -> bool {
        self.virtual_root == VirtualRootState::Inactive
            && self.local_score > 0
            && self.root_device_id == self.local_device_id
    }

    /// Returns the current [`VirtualRootState`].
    #[inline]
    pub fn virtual_root_state(&self) -> &VirtualRootState {
        &self.virtual_root
    }

    /// Returns the active parent device ID (`ForwardingParent`), if any.
    pub fn parent_id(&self) -> Option<&str> {
        self.ports
            .values()
            .find(|p| p.state == TreePortState::ForwardingParent)
            .map(|p| p.peer_id.as_str())
    }

    /// Returns all currently attached direct child device IDs (`ForwardingChild`).
    pub fn child_ids(&self) -> Vec<String> {
        self.ports
            .values()
            .filter(|p| p.state == TreePortState::ForwardingChild)
            .map(|p| p.peer_id.clone())
            .collect()
    }

    /// Returns all standby `Alternate` port peer IDs.
    pub fn alternate_ids(&self) -> Vec<String> {
        self.ports
            .values()
            .filter(|p| p.state == TreePortState::Alternate)
            .map(|p| p.peer_id.clone())
            .collect()
    }

    /// Returns the full port table for inspection.
    #[inline]
    pub fn ports(&self) -> &BTreeMap<String, TreePort> {
        &self.ports
    }

    /// Updates this node's capability score (e.g. plugged in / unplugged).
    pub fn update_capability(&mut self, capability: TreeCapabilityInput) {
        self.local_score = compute_capability_score(&capability);
        if self.local_score > 0
            && compare_root_candidate(
                self.local_score,
                &self.local_device_id,
                self.root_score,
                &self.root_device_id,
            ) == Ordering::Greater
        {
            self.become_root(self.tree_epoch);
        }
    }

    /// Registers a directly connected neighbor link initially in [`TreePortState::Discarding`].
    pub fn add_neighbor(&mut self, peer_id: impl Into<String>, link_cost: u32) {
        let peer_id = peer_id.into();
        if peer_id == self.local_device_id {
            return;
        }
        let cost = link_cost.max(1);
        self.ports
            .entry(peer_id.clone())
            .and_modify(|p| p.link_cost = cost)
            .or_insert(TreePort {
                peer_id,
                link_cost: cost,
                state: TreePortState::Discarding,
                advertised_root_id: None,
                advertised_root_score: 0,
                advertised_cost_to_root: u32::MAX,
                advertised_epoch: 0,
            });
    }

    /// Builds an unsigned [`TreeAdvert`] if this node has a valid path to a root (`cost_to_root < u32::MAX`).
    pub fn build_tree_advert(&self) -> Option<TreeAdvert> {
        if self.cost_to_root == u32::MAX {
            return None;
        }
        Some(TreeAdvert {
            group_id: self.group_id.clone(),
            sender_device_id: self.local_device_id.clone(),
            root_device_id: self.root_device_id.clone(),
            root_score: self.root_score,
            cost_to_root: self.cost_to_root,
            tree_epoch: self.tree_epoch,
            signature: Vec::new(),
        })
    }

    /// Processes a signed inbound [`TreeAdvert`], updating port states and optionally returning
    /// an unsigned [`TreeJoin`] to attach to a newly chosen parent.
    pub fn handle_tree_advert(
        &mut self,
        advert: &TreeAdvert,
        now_ms: u64,
        guard: &mut RouteSecurityGuard,
    ) -> Result<Option<TreeJoin>, NetError> {
        let canonical = canonical_tree_advert_bytes(advert);
        guard.verify_control_message(
            &advert.sender_device_id,
            &canonical,
            &advert.signature,
            now_ms,
        )?;

        if advert.group_id != self.group_id {
            return Err(NetError::InvalidArg(format!(
                "TreeAdvert group_id {} does not match {}",
                advert.group_id, self.group_id
            )));
        }
        if advert.sender_device_id == self.local_device_id {
            return Ok(None);
        }
        // Ignore stale epochs.
        if advert.tree_epoch < self.tree_epoch {
            return Ok(None);
        }

        // Automatically unmount virtual root as soon as a real P2P root (`root_score > 0`) appears.
        if advert.root_score > 0 && self.virtual_root != VirtualRootState::Inactive {
            self.virtual_root = VirtualRootState::Inactive;
            self.root_score = self.local_score;
            self.root_device_id = self.local_device_id.clone();
            self.cost_to_root = if self.local_score > 0 { 0 } else { u32::MAX };
        }

        // Ensure port exists and transition Discarding -> Learning.
        if !self.ports.contains_key(&advert.sender_device_id) {
            self.add_neighbor(advert.sender_device_id.clone(), 10);
        }
        let link_cost = self
            .ports
            .get(&advert.sender_device_id)
            .map_or(10, |p| p.link_cost);

        if let Some(port) = self.ports.get_mut(&advert.sender_device_id) {
            if port.state == TreePortState::Discarding {
                port.state = TreePortState::Learning;
            }
            port.advertised_root_id = Some(advert.root_device_id.clone());
            port.advertised_root_score = advert.root_score;
            port.advertised_cost_to_root = advert.cost_to_root;
            port.advertised_epoch = advert.tree_epoch;
        }

        // Reject advertisements whose root is ourselves (avoid loop back through descendant).
        if advert.root_device_id == self.local_device_id {
            return Ok(None);
        }

        let candidate_cost = advert.cost_to_root.saturating_add(link_cost);
        let newer_epoch = advert.tree_epoch > self.tree_epoch;

        if newer_epoch {
            // Advance epoch and reset prior parent/alternate roles.
            self.tree_epoch = advert.tree_epoch;
            for p in self.ports.values_mut() {
                if p.state == TreePortState::ForwardingParent || p.state == TreePortState::Alternate
                {
                    p.state = TreePortState::Learning;
                }
            }
            if self.local_score > 0
                && compare_root_candidate(
                    self.local_score,
                    &self.local_device_id,
                    advert.root_score,
                    &advert.root_device_id,
                ) == Ordering::Greater
            {
                self.become_root(self.tree_epoch);
                return Ok(None);
            }
            return Ok(Some(self.select_parent(
                &advert.sender_device_id,
                &advert.root_device_id,
                advert.root_score,
                candidate_cost,
            )));
        }

        let root_cmp = compare_root_candidate(
            advert.root_score,
            &advert.root_device_id,
            self.root_score,
            &self.root_device_id,
        );

        let should_switch_parent = match root_cmp {
            Ordering::Greater => true,
            Ordering::Equal if advert.root_device_id == self.root_device_id => {
                // Strictly better path to the same root.
                candidate_cost < self.cost_to_root
            }
            _ => false,
        };

        if should_switch_parent {
            return Ok(Some(self.select_parent(
                &advert.sender_device_id,
                &advert.root_device_id,
                advert.root_score,
                candidate_cost,
            )));
        }

        // Same root & non-child & neighbor is closer to root than us -> hold as Alternate for fast failover.
        if advert.root_device_id == self.root_device_id
            && advert.cost_to_root < self.cost_to_root
        {
            if let Some(port) = self.ports.get_mut(&advert.sender_device_id) {
                if port.state == TreePortState::Learning {
                    port.state = TreePortState::Alternate;
                }
            }
        }

        Ok(None)
    }

    /// Processes a signed inbound [`TreeJoin`] from a child requesting attachment.
    ///
    /// Enforces [`FanoutLimit`] (default 16); when full, delegates the child to an existing
    /// child branch (`TreeJoinOutcome::DelegateToChild`).
    pub fn handle_tree_join(
        &mut self,
        join: &TreeJoin,
        now_ms: u64,
        guard: &mut RouteSecurityGuard,
    ) -> Result<TreeJoinOutcome, NetError> {
        let canonical = canonical_tree_join_bytes(join);
        guard.verify_control_message(&join.child_device_id, &canonical, &join.signature, now_ms)?;

        if join.group_id != self.group_id || join.parent_device_id != self.local_device_id {
            return Ok(TreeJoinOutcome::Rejected("target mismatch".into()));
        }
        if join.tree_epoch < self.tree_epoch {
            return Ok(TreeJoinOutcome::Rejected("stale tree epoch".into()));
        }
        if self.local_score == 0 && self.virtual_root == VirtualRootState::Inactive {
            return Ok(TreeJoinOutcome::Rejected(
                "leaf-only device cannot accept tree children".into(),
            ));
        }

        // Prevent attaching our own current parent as our child (cycle guard).
        if self.parent_id() == Some(join.child_device_id.as_str()) {
            return Ok(TreeJoinOutcome::Rejected(
                "refusing cycle: child is currently our parent".into(),
            ));
        }

        if self
            .ports
            .get(&join.child_device_id)
            .is_some_and(|p| p.state == TreePortState::ForwardingChild)
        {
            return Ok(TreeJoinOutcome::Accepted);
        }

        let current_children = self.child_ids();
        let at_cap = match self.fanout_limit {
            FanoutLimit::Uncapped => false,
            FanoutLimit::Bounded(cap) => current_children.len() >= cap,
        };

        if at_cap {
            if let Some(suggested) = self.pick_delegation_child(&current_children, &join.child_device_id)
            {
                return Ok(TreeJoinOutcome::DelegateToChild {
                    suggested_parent_id: suggested,
                });
            }
            return Ok(TreeJoinOutcome::Rejected("fanout cap reached".into()));
        }

        if !self.ports.contains_key(&join.child_device_id) {
            self.add_neighbor(join.child_device_id.clone(), 10);
        }
        if let Some(port) = self.ports.get_mut(&join.child_device_id) {
            port.state = TreePortState::ForwardingChild;
        }
        Ok(TreeJoinOutcome::Accepted)
    }

    /// Processes a signed [`TreeLeave`], moving the child's port back to `Discarding`.
    pub fn handle_tree_leave(
        &mut self,
        leave: &TreeLeave,
        now_ms: u64,
        guard: &mut RouteSecurityGuard,
    ) -> Result<(), NetError> {
        let canonical = canonical_tree_leave_bytes(leave);
        guard.verify_control_message(&leave.child_device_id, &canonical, &leave.signature, now_ms)?;

        if leave.group_id == self.group_id && leave.parent_device_id == self.local_device_id {
            if let Some(port) = self.ports.get_mut(&leave.child_device_id) {
                if port.state == TreePortState::ForwardingChild {
                    port.state = TreePortState::Discarding;
                }
            }
        }
        Ok(())
    }

    /// Handles a branch delegation response by demoting `full_parent_id` to `Alternate`
    /// and issuing a [`TreeJoin`] toward `delegated_parent_id`.
    pub fn attach_to_delegated_parent(
        &mut self,
        full_parent_id: &str,
        delegated_parent_id: &str,
        link_cost: u32,
    ) -> TreeJoin {
        if let Some(port) = self.ports.get_mut(full_parent_id) {
            if port.state == TreePortState::ForwardingParent {
                port.state = TreePortState::Alternate;
            }
        }
        if !self.ports.contains_key(delegated_parent_id) {
            self.add_neighbor(delegated_parent_id.to_owned(), link_cost);
        }
        let delegated_cost = self.cost_to_root.saturating_add(link_cost.max(1));
        self.select_parent(
            delegated_parent_id,
            &self.root_device_id.clone(),
            self.root_score,
            delegated_cost,
        )
    }

    /// Handles loss of a directly connected neighbor.
    ///
    /// If the lost neighbor was our `ForwardingParent`, immediately promotes the lowest-cost
    /// `Alternate` port to `ForwardingParent` (sub-second RSTP fast failover) and returns an
    /// unsigned [`TreeJoin`] for the new parent.
    pub fn on_neighbor_lost(&mut self, peer_id: &str) -> Option<TreeJoin> {
        let was_parent = self
            .ports
            .get(peer_id)
            .is_some_and(|p| p.state == TreePortState::ForwardingParent);
        self.ports.remove(peer_id);

        if !was_parent {
            return None;
        }

        // Fast failover: promote the best Alternate port for the same live root.
        let best_alt = self
            .ports
            .values()
            .filter(|p| {
                p.state == TreePortState::Alternate
                    && p.advertised_root_id.as_deref() == Some(self.root_device_id.as_str())
                    && p.advertised_root_id.as_deref() != Some(peer_id)
            })
            .min_by_key(|p| p.advertised_cost_to_root.saturating_add(p.link_cost))
            .map(|p| {
                (
                    p.peer_id.clone(),
                    p.advertised_cost_to_root.saturating_add(p.link_cost),
                )
            });

        if let Some((alt_peer, new_cost)) = best_alt {
            let root_id = self.root_device_id.clone();
            let root_score = self.root_score;
            return Some(self.select_parent(&alt_peer, &root_id, root_score, new_cost));
        }

        // No alternate port left: start a new election epoch if eligible.
        self.on_root_failed(&self.root_device_id.clone());
        None
    }

    /// Triggers re-election when the current root is confirmed dead/unreachable.
    ///
    /// Advances `tree_epoch`, clears routes to `dead_root_id`, and nominates self if eligible.
    pub fn on_root_failed(&mut self, dead_root_id: &str) {
        self.ports.remove(dead_root_id);
        for p in self.ports.values_mut() {
            if p.advertised_root_id.as_deref() == Some(dead_root_id) {
                p.advertised_root_id = None;
                p.advertised_root_score = 0;
                p.advertised_cost_to_root = u32::MAX;
                if p.state != TreePortState::Discarding {
                    p.state = TreePortState::Learning;
                }
            }
        }
        if self.root_device_id == dead_root_id {
            let next_epoch = self.tree_epoch.saturating_add(1);
            self.tree_epoch = next_epoch;
            if self.local_score > 0 {
                self.become_root(next_epoch);
            } else {
                self.root_device_id = self.local_device_id.clone();
                self.root_score = 0;
                self.cost_to_root = u32::MAX;
            }
        }
    }

    /// Evaluates whether a pure-mobile group must mount or unmount a home-node virtual root
    /// (`PLAN_v2.1.md` §7.4.5, `CPHelp.md` §5.5).
    ///
    /// Mounts virtual root when all group members have `capability_score == 0`, and automatically
    /// unmounts and hands root ownership back to the highest-scoring P2P candidate once one joins.
    pub fn evaluate_virtual_root(
        &mut self,
        home_node_id: &str,
        group_member_scores: &[(String, u32)],
    ) {
        let best_p2p = group_member_scores
            .iter()
            .filter(|(_, score)| *score > 0)
            .max_by(|(id_a, sc_a), (id_b, sc_b)| {
                compare_root_candidate(*sc_a, id_a, *sc_b, id_b)
            });

        match best_p2p {
            None if self.local_score == 0 => {
                self.virtual_root = VirtualRootState::Mounted {
                    home_node_id: home_node_id.to_owned(),
                    mobile_degree: 2,
                };
                self.root_device_id = home_node_id.to_owned();
                self.root_score = 0;
                self.cost_to_root = 1;
            }
            Some((p2p_root_id, p2p_root_score)) => {
                if self.virtual_root != VirtualRootState::Inactive {
                    self.virtual_root = VirtualRootState::Inactive;
                    self.tree_epoch = self.tree_epoch.saturating_add(1);
                }
                if compare_root_candidate(
                    *p2p_root_score,
                    p2p_root_id,
                    self.root_score,
                    &self.root_device_id,
                ) == Ordering::Greater
                    || self.root_score == 0
                {
                    self.root_device_id = p2p_root_id.clone();
                    self.root_score = *p2p_root_score;
                    self.cost_to_root = if p2p_root_id == &self.local_device_id {
                        0
                    } else {
                        u32::MAX
                    };
                }
            }
            None => {
                // Local device itself is eligible (score > 0).
                if self.virtual_root != VirtualRootState::Inactive {
                    self.virtual_root = VirtualRootState::Inactive;
                    self.become_root(self.tree_epoch.saturating_add(1));
                }
            }
        }
    }

    /// Processes a broadcast message `msg_id` arriving from `incoming_from` (`None` if originated
    /// locally).
    ///
    /// Returns `(should_deliver_locally, forward_targets)`. Deduplicates by `msg_id` and forwards
    /// ONLY over `ForwardingParent` and `ForwardingChild` ports (excluding `incoming_from`).
    pub fn receive_broadcast(
        &mut self,
        msg_id: &str,
        incoming_from: Option<&str>,
    ) -> (bool, Vec<String>) {
        if self.seen_set.contains(msg_id) {
            return (false, Vec::new());
        }
        self.record_seen_msg(msg_id);

        let targets = self
            .ports
            .values()
            .filter(|p| {
                p.state.is_forwarding() && incoming_from.is_none_or(|src| src != p.peer_id)
            })
            .map(|p| p.peer_id.clone())
            .collect();

        (true, targets)
    }

    /// Returns `true` if `msg_id` has already been received/delivered on this node.
    #[inline]
    pub fn has_seen_msg(&self, msg_id: &str) -> bool {
        self.seen_set.contains(msg_id)
    }

    /// Builds a Gossip Bloom-filter digest summarizing all recently seen `msg_id`s.
    pub fn build_gossip_digest(&self) -> MsgIdBloomFilter {
        let mut filter = MsgIdBloomFilter::default();
        for id in &self.seen_order {
            filter.insert(id);
        }
        filter
    }

    /// Compares a peer's Gossip Bloom digest against our seen messages and returns all `msg_id`s
    /// that the peer is missing (to be pushed or pulled for Gossip repair).
    pub fn diff_missing_for_peer(&self, peer_digest: &MsgIdBloomFilter) -> Vec<String> {
        self.seen_order
            .iter()
            .filter(|id| !peer_digest.might_contain(id))
            .cloned()
            .collect()
    }

    /// Applies a repaired message received via Gossip pull, returning `true` if it was newly
    /// delivered (not previously seen).
    pub fn ingest_gossip_repair(&mut self, msg_id: &str) -> bool {
        if self.seen_set.contains(msg_id) {
            return false;
        }
        self.record_seen_msg(msg_id);
        true
    }

    /// Selects up to `max_peers` (typically `1..=2`) non-parent neighbors for periodic Gossip
    /// digest exchange (`CPHelp.md` §5.5).
    pub fn select_gossip_peers(&self, max_peers: usize) -> Vec<String> {
        let parent = self.parent_id();
        self.ports
            .values()
            .filter(|p| parent.is_none_or(|pid| pid != p.peer_id))
            .take(max_peers)
            .map(|p| p.peer_id.clone())
            .collect()
    }

    fn record_seen_msg(&mut self, msg_id: &str) {
        if self.seen_set.insert(msg_id.to_owned()) {
            self.seen_order.push_back(msg_id.to_owned());
            while self.seen_order.len() > self.seen_capacity {
                if let Some(evicted) = self.seen_order.pop_front() {
                    self.seen_set.remove(&evicted);
                }
            }
        }
    }

    fn become_root(&mut self, epoch: u64) {
        self.tree_epoch = epoch;
        self.root_device_id = self.local_device_id.clone();
        self.root_score = self.local_score;
        self.cost_to_root = 0;
        for port in self.ports.values_mut() {
            if port.state == TreePortState::ForwardingParent {
                port.state = TreePortState::Alternate;
            }
        }
    }

    fn select_parent(
        &mut self,
        parent_id: &str,
        root_id: &str,
        root_score: u32,
        new_cost: u32,
    ) -> TreeJoin {
        for port in self.ports.values_mut() {
            if port.state == TreePortState::ForwardingParent && port.peer_id != parent_id {
                port.state = TreePortState::Alternate;
            }
        }
        if let Some(port) = self.ports.get_mut(parent_id) {
            port.state = TreePortState::ForwardingParent;
        }
        self.root_device_id = root_id.to_owned();
        self.root_score = root_score;
        self.cost_to_root = new_cost;

        TreeJoin {
            group_id: self.group_id.clone(),
            child_device_id: self.local_device_id.clone(),
            parent_device_id: parent_id.to_owned(),
            tree_epoch: self.tree_epoch,
            signature: Vec::new(),
        }
    }

    fn pick_delegation_child(&mut self, children: &[String], joining_child: &str) -> Option<String> {
        let eligible: Vec<&String> = children
            .iter()
            .filter(|c| c.as_str() != joining_child)
            .collect();
        if eligible.is_empty() {
            return None;
        }
        let chosen = eligible[self.delegation_cursor % eligible.len()].clone();
        self.delegation_cursor = self.delegation_cursor.wrapping_add(1);
        Some(chosen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::{sign_announcement_blake3, KeyedBlake3Verifier, TrustDomain};
    use std::collections::HashMap;

    fn node_key(idx: usize) -> [u8; 32] {
        *blake3::hash(format!("tree-node-key-{idx}").as_bytes()).as_bytes()
    }

    #[test]
    fn capability_score_and_tiebreak_match_cphelp_5_5() {
        // Public (+40) + FullMesh (+30) + Desktop plugged (+20) + 12h uptime (min(24,20)=+20) + Gigabit (+15) = 125
        let high = TreeCapabilityInput {
            publicly_reachable: true,
            is_full_mesh_node: true,
            desktop_plugged_in: true,
            uptime_hours: 12,
            bandwidth_tier: BandwidthTier::Gigabit,
            is_battery_mobile: false,
            is_metered: false,
        };
        assert_eq!(compute_capability_score(&high), 125);

        // Battery mobile MUST score 0 regardless of other flags
        let mut battery = high;
        battery.is_battery_mobile = true;
        assert_eq!(compute_capability_score(&battery), 0);

        // Metered MUST score 0 regardless of other flags
        let mut metered = high;
        metered.is_metered = true;
        assert_eq!(compute_capability_score(&metered), 0);

        // Tie-break: smaller BLAKE3(device_id) wins
        let h_a = blake3::hash(b"dev-alpha");
        let h_b = blake3::hash(b"dev-beta");
        let expected = if h_a.as_bytes() < h_b.as_bytes() {
            Ordering::Greater
        } else {
            Ordering::Less
        };
        assert_eq!(
            compare_root_candidate(80, "dev-alpha", 80, "dev-beta"),
            expected
        );
    }

    /// Helper to converge a simulated spanning tree with signed `TreeAdvert` and `TreeJoin`
    /// (including automatic branch delegation when a trunk reaches fanout cap 16).
    fn converge_tree(
        alive: &[usize],
        nodes: &mut HashMap<String, TreeFabric>,
        guards: &mut HashMap<String, RouteSecurityGuard>,
        keys: &HashMap<String, [u8; 32]>,
        neighbors_of: &HashMap<String, Vec<String>>,
        now_ms: &mut u64,
    ) {
        for _round in 0..8 {
            *now_ms += 1_000;
            let mut adverts: Vec<(String, TreeAdvert)> = Vec::new();
            for &i in alive {
                let id = format!("node-{i:03}");
                if let (Some(n), Some(k)) = (nodes.get(&id), keys.get(&id)) {
                    if let Some(mut adv) = n.build_tree_advert() {
                        adv.signature =
                            sign_announcement_blake3(k, &canonical_tree_advert_bytes(&adv));
                        adverts.push((id, adv));
                    }
                }
            }

            let mut pending_joins: Vec<TreeJoin> = Vec::new();
            for (sender, adv) in adverts {
                let Some(peers) = neighbors_of.get(&sender) else {
                    continue;
                };
                for peer in peers {
                    if let (Some(n), Some(g)) = (nodes.get_mut(peer), guards.get_mut(peer)) {
                        if let Ok(Some(mut join)) = n.handle_tree_advert(&adv, *now_ms, g) {
                            if let Some(ck) = keys.get(&join.child_device_id) {
                                join.signature =
                                    sign_announcement_blake3(ck, &canonical_tree_join_bytes(&join));
                                pending_joins.push(join);
                            }
                        }
                    }
                }
            }

            // Deliver joins, following branch delegations until every join settles.
            let mut queue: VecDeque<TreeJoin> = pending_joins.into();
            let mut safety_budget = 2_000usize;
            while let Some(join) = queue.pop_front() {
                if safety_budget == 0 {
                    break;
                }
                safety_budget -= 1;
                let parent_id = join.parent_device_id.clone();
                let child_id = join.child_device_id.clone();
                let outcome = match (nodes.get_mut(&parent_id), guards.get_mut(&parent_id)) {
                    (Some(p), Some(g)) => p.handle_tree_join(&join, *now_ms, g).ok(),
                    _ => None,
                };
                if let Some(TreeJoinOutcome::DelegateToChild {
                    suggested_parent_id,
                }) = outcome
                {
                    if let Some(c) = nodes.get_mut(&child_id) {
                        let mut next_join =
                            c.attach_to_delegated_parent(&parent_id, &suggested_parent_id, 10);
                        if let Some(ck) = keys.get(&child_id) {
                            next_join.signature = sign_announcement_blake3(
                                ck,
                                &canonical_tree_join_bytes(&next_join),
                            );
                            queue.push_back(next_join);
                        }
                    }
                }
            }
        }
    }

    /// Simulates a broadcast originating at `origin` across the active tree links and returns
    /// per-node delivery counts.
    fn simulate_broadcast(
        nodes: &mut HashMap<String, TreeFabric>,
        origin: &str,
        msg_id: &str,
        drop_target: Option<&str>,
    ) -> HashMap<String, usize> {
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut queue: VecDeque<(String, Option<String>)> = VecDeque::new();
        queue.push_back((origin.to_owned(), None));

        while let Some((node_id, from)) = queue.pop_front() {
            if drop_target == Some(node_id.as_str()) {
                continue;
            }
            if let Some(node) = nodes.get_mut(&node_id) {
                let (delivered, next_hops) = node.receive_broadcast(msg_id, from.as_deref());
                if delivered {
                    *counts.entry(node_id.clone()).or_insert(0) += 1;
                }
                for nh in next_hops {
                    queue.push_back((nh, Some(node_id.clone())));
                }
            }
        }
        counts
    }

    #[test]
    fn hundred_node_tree_broadcast_fanout_failover_gossip_and_virtual_root() {
        const N: usize = 100;
        let mut nodes: HashMap<String, TreeFabric> = HashMap::new();
        let mut guards: HashMap<String, RouteSecurityGuard> = HashMap::new();
        let mut keys: HashMap<String, [u8; 32]> = HashMap::new();

        let mut base_domain = TrustDomain::default();
        let mut base_verifier = KeyedBlake3Verifier::default();
        for i in 0..N {
            let id = format!("node-{i:03}");
            let k = node_key(i);
            base_domain.trust_peer(&id);
            base_verifier.register_key(&id, k);
            keys.insert(id, k);
        }

        // Node 0: top root (score 125)
        // Node 1: runner-up root (score 115)
        // Nodes 2..20: trunk-capable desktops (score 60)
        // Nodes 20..100: battery-powered mobile leaves (score 0)
        for i in 0..N {
            let id = format!("node-{i:03}");
            let cap = match i {
                0 => TreeCapabilityInput {
                    publicly_reachable: true,
                    is_full_mesh_node: true,
                    desktop_plugged_in: true,
                    uptime_hours: 10,
                    bandwidth_tier: BandwidthTier::Gigabit,
                    is_battery_mobile: false,
                    is_metered: false,
                },
                1 => TreeCapabilityInput {
                    publicly_reachable: true,
                    is_full_mesh_node: true,
                    desktop_plugged_in: true,
                    uptime_hours: 5,
                    bandwidth_tier: BandwidthTier::Gigabit,
                    is_battery_mobile: false,
                    is_metered: false,
                },
                2..20 => TreeCapabilityInput {
                    publicly_reachable: false,
                    is_full_mesh_node: true,
                    desktop_plugged_in: true,
                    uptime_hours: 5,
                    bandwidth_tier: BandwidthTier::Standard,
                    is_battery_mobile: false,
                    is_metered: false,
                },
                _ => TreeCapabilityInput {
                    publicly_reachable: false,
                    is_full_mesh_node: false,
                    desktop_plugged_in: false,
                    uptime_hours: 1,
                    bandwidth_tier: BandwidthTier::Low,
                    is_battery_mobile: true,
                    is_metered: false,
                },
            };
            nodes.insert(
                id.clone(),
                TreeFabric::new("grp-100", id.clone(), cap, FanoutLimit::default()),
            );
            guards.insert(
                id,
                RouteSecurityGuard::new(base_domain.clone(), Box::new(base_verifier.clone())),
            );
        }

        // Connect topology:
        // - Trunks 0..20 form a well-connected backbone (ring + links to 0 and 1).
        // - Leaves 20..100 each connect to 2 trunks (primary + backup for Alternate ports).
        let mut adj: HashMap<String, Vec<String>> = HashMap::new();
        let mut add_edge = |u: usize, v: usize, cost: u32, nodes: &mut HashMap<String, TreeFabric>| {
            let uid = format!("node-{u:03}");
            let vid = format!("node-{v:03}");
            if let Some(nu) = nodes.get_mut(&uid) {
                nu.add_neighbor(vid.clone(), cost);
            }
            if let Some(nv) = nodes.get_mut(&vid) {
                nv.add_neighbor(uid.clone(), cost);
            }
            adj.entry(uid.clone()).or_default().push(vid.clone());
            adj.entry(vid).or_default().push(uid);
        };

        // Connect 0 to 1..17 (16 direct children of root, testing fanout cap 16!)
        // and 1..20 in a redundant mesh so every trunk has alternate paths.
        for t in 1..20 {
            add_edge(0, t, 5 + (t as u32 % 4), &mut nodes);
            if t > 1 {
                add_edge(1, t, 8 + (t as u32 % 4), &mut nodes);
                add_edge(t - 1, t, 6, &mut nodes);
            }
        }
        // Connect 80 mobile leaves to trunks 1..20 (each leaf gets 2 trunk neighbors -> parent + Alternate)
        for leaf in 20..N {
            let t1 = 1 + ((leaf - 20) % 19);
            let t2 = 1 + ((leaf - 20 + 5) % 19);
            add_edge(leaf, t1, 10, &mut nodes);
            add_edge(leaf, t2, 15, &mut nodes);
        }

        let all_alive: Vec<usize> = (0..N).collect();
        let mut now_ms = 1_000u64;
        converge_tree(&all_alive, &mut nodes, &mut guards, &keys, &adj, &mut now_ms);

        // 1. Verify root election: node-000 elected as root everywhere.
        for i in 0..N {
            let id = format!("node-{i:03}");
            assert_eq!(
                nodes.get(&id).map(TreeFabric::root_device_id),
                Some("node-000"),
                "{id} did not converge on node-000"
            );
        }

        // 2. Verify fanout limit (<= 16 direct children on every single node!).
        for i in 0..N {
            let id = format!("node-{i:03}");
            if let Some(n) = nodes.get(&id) {
                assert!(
                    n.child_ids().len() <= DEFAULT_TREE_FANOUT,
                    "{id} exceeded fanout cap: {}",
                    n.child_ids().len()
                );
            }
        }

        // 3. Broadcast from a leaf (node-055): EVERY SINGLE ONE of the 100 nodes receives it EXACTLY ONCE!
        let counts = simulate_broadcast(&mut nodes, "node-055", "msg-broadcast-001", None);
        assert_eq!(counts.len(), N, "all 100 nodes must receive the broadcast");
        for i in 0..N {
            let id = format!("node-{i:03}");
            assert_eq!(
                counts.get(&id).copied(),
                Some(1),
                "{id} did not receive msg-broadcast-001 exactly once"
            );
        }

        // 4. Gossip missing-message repair: simulate packet loss on leaf node-099
        let counts_loss =
            simulate_broadcast(&mut nodes, "node-000", "msg-broadcast-002", Some("node-099"));
        assert_eq!(counts_loss.len(), N - 1);
        assert!(!nodes.get("node-099").is_some_and(|n| n.has_seen_msg("msg-broadcast-002")));

        // Leaf node-099 exchanges Gossip Bloom digest with a non-parent neighbor
        let gossip_peer = nodes
            .get("node-099")
            .and_then(|n| n.select_gossip_peers(1).into_iter().next());
        assert!(gossip_peer.is_some());
        if let (Some(leaf_digest), Some(peer_id)) = (
            nodes.get("node-099").map(TreeFabric::build_gossip_digest),
            gossip_peer,
        ) {
            // Wire roundtrip check of Bloom filter
            let wire = leaf_digest.to_bytes();
            let decoded = MsgIdBloomFilter::from_bytes(&wire).ok();
            assert_eq!(decoded.as_ref(), Some(&leaf_digest));

            let missing = nodes
                .get(&peer_id)
                .map(|p| p.diff_missing_for_peer(&leaf_digest))
                .unwrap_or_default();
            assert!(
                missing.contains(&"msg-broadcast-002".to_owned()),
                "gossip bloom diff must identify missing msg-broadcast-002"
            );
            if let Some(leaf) = nodes.get_mut("node-099") {
                for m in missing {
                    let _ = leaf.ingest_gossip_repair(&m);
                }
                assert!(leaf.has_seen_msg("msg-broadcast-002"));
            }
        }

        // 5. Fast Alternate failover on a leaf when its parent disconnects:
        if let Some(leaf) = nodes.get_mut("node-040") {
            let old_parent = leaf.parent_id().map(str::to_owned);
            let has_alt = !leaf.alternate_ids().is_empty();
            assert!(old_parent.is_some() && has_alt);
            if let Some(old_p) = old_parent {
                let failover_join = leaf.on_neighbor_lost(&old_p);
                assert!(
                    failover_join.is_some(),
                    "losing parent must immediately promote Alternate port"
                );
                assert_ne!(leaf.parent_id(), Some(old_p.as_str()));
            }
        }

        // 6. Root failover convergence: kill node-000 -> node-001 MUST take over as new root!
        nodes.remove("node-000");
        let survivors: Vec<usize> = (1..N).collect();
        for &i in &survivors {
            let id = format!("node-{i:03}");
            if let Some(n) = nodes.get_mut(&id) {
                n.on_root_failed("node-000");
            }
        }
        // Re-link node-040's test disconnect isn't an issue because it has its alternate parent.
        converge_tree(&survivors, &mut nodes, &mut guards, &keys, &adj, &mut now_ms);

        for &i in &survivors {
            let id = format!("node-{i:03}");
            assert_eq!(
                nodes.get(&id).map(TreeFabric::root_device_id),
                Some("node-001"),
                "{id} did not converge on backup root node-001"
            );
        }

        let after_failover =
            simulate_broadcast(&mut nodes, "node-001", "msg-after-root-failover", None);
        assert_eq!(after_failover.len(), N - 1);
        for &i in &survivors {
            let id = format!("node-{i:03}");
            assert_eq!(after_failover.get(&id).copied(), Some(1));
        }

        // 7. Virtual root mount for pure-mobile group and automatic handback when desktop joins
        let mobile_cap = TreeCapabilityInput {
            is_battery_mobile: true,
            ..Default::default()
        };
        let mut mobile_tree = TreeFabric::new("grp-mobile", "phone-1", mobile_cap, FanoutLimit::default());
        let pure_mobile_scores = vec![
            ("phone-1".to_owned(), 0),
            ("phone-2".to_owned(), 0),
            ("phone-3".to_owned(), 0),
        ];
        mobile_tree.evaluate_virtual_root("home.echo.example", &pure_mobile_scores);
        assert_eq!(
            mobile_tree.virtual_root_state(),
            &VirtualRootState::Mounted {
                home_node_id: "home.echo.example".into(),
                mobile_degree: 2,
            }
        );
        assert_eq!(mobile_tree.root_device_id(), "home.echo.example");

        // An eligible plugged-in desktop joins -> virtual root automatically unmounts & hands back!
        let with_desktop = vec![
            ("phone-1".to_owned(), 0),
            ("phone-2".to_owned(), 0),
            ("desktop-1".to_owned(), 80),
        ];
        mobile_tree.evaluate_virtual_root("home.echo.example", &with_desktop);
        assert_eq!(mobile_tree.virtual_root_state(), &VirtualRootState::Inactive);
        assert_eq!(mobile_tree.root_device_id(), "desktop-1");
        assert_eq!(mobile_tree.root_score(), 80);
    }
}
