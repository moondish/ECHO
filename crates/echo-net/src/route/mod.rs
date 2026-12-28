//! ECHO v2.1 Adaptive Overlay Routing Layer (`PLAN_v2.1.md` §7.4, `CPHelp.md` §5).
//!
//! Organizes the overlay network into five cooperating modules:
//! - [`probe`]: Network environment probing (`NetEnvProbe`, `NetEnv`)
//! - [`policy`]: Automatic and manual topology decision engine (`TopologyPolicy`)
//! - [`mesh`]: Babel-style loop-free distance-vector mesh routing and onion blind circuits (`MeshRouter`)
//! - [`tree`]: RSTP-inspired spanning tree fanout, Gossip repair, and virtual root (`TreeFabric`)
//! - [`cluster`]: Cluster discovery, GW/BGW election, and hybrid backbone management (`ClusterManager`)

pub mod cluster;
pub mod mesh;
pub mod policy;
pub mod probe;
pub mod tree;

use std::collections::{HashMap, HashSet};
use std::fmt;

use echo_proto::models::{RouteControlBody, RouteControlMessage, RoutedEnvelope};
use ed25519_dalek::{Signature as EdSignature, Signer as EdSigner, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::error::NetError;

pub use cluster::{
    ClusterInfo, ClusterManager, ClusterPeerInfo, HybridRoutePlan, InterClusterBackbone,
    IntraClusterTopology, CLUSTER_RTT_THRESHOLD_MS,
};
pub use mesh::{
    build_onion_envelope, compute_link_cost, peel_layer, FeasibilityDistance, LinkCostInput,
    MeshNeighborState, MeshRouter, OnionHopSpec, PeeledLayer, RouteCandidate, RouteUpdateOutcome,
    RoutingEntry, CIRCUIT_ID_LEN, DEFAULT_HOP_LIMIT, MAX_HOP_LIMIT, METRIC_INFINITY,
    REALTIME_AV_MAX_HOPS,
};
pub use policy::{
    decide_group_topology, decide_unicast_route, effective_max_hops, GroupRouteContext,
    GroupRouteDecision, TopologyPolicy, UnicastRouteContext, UnicastRouteDecision,
};
pub use probe::{
    extract_global_ipv6_prefix_64, LanPeer, NeighborLinkMetric, NetEnv, NetEnvProbe,
};
pub use tree::{
    compare_root_candidate, compute_capability_score, BandwidthTier, FanoutLimit,
    MsgIdBloomFilter, TreeCapabilityInput, TreeFabric, TreeJoinOutcome, TreePort, TreePortState,
    VirtualRootState, DEFAULT_TREE_FANOUT,
};

/// Default per-neighbor routing control frame rate limit (`CPHelp.md` §5.2: `<= 20 msg/s`).
pub const DEFAULT_ROUTE_CTRL_RATE_LIMIT_PER_SEC: u32 = 20;

/// User-facing link status badge displayed in the chat header (`PLAN_v2.1.md` §3.6, `CPHelp.md` §5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LinkBadge {
    /// Direct 1-hop QUIC link (`⚡ 直连`).
    Direct,
    /// Multi-hop mesh path with hop count `N` (`🕸 多跳 ×N`).
    Mesh(u8),
    /// Tree broadcast overlay (`🌳 树状`).
    Tree,
    /// Hybrid intra-cluster + inter-cluster backbone (`Hybrid`).
    Hybrid,
    /// Blind relay through home `echo-server` node (`🏠 节点中继`).
    HomeRelay,
    /// Target offline; queued in encrypted offline mailbox (`📮 离线`).
    OfflineMailbox,
}

/// Abstract link layer enabling deterministic simulation testing without real OS sockets.
pub trait LinkLayer: fmt::Debug {
    /// Sends a routing control plane message (`StreamType::Route`) to a connected neighbor.
    fn send_route_control(
        &mut self,
        next_hop: &str,
        msg: RouteControlMessage,
    ) -> Result<(), NetError>;

    /// Sends an onion-wrapped multi-hop data envelope (`StreamType::Routed`) to a connected neighbor.
    fn send_routed(&mut self, next_hop: &str, envelope: RoutedEnvelope) -> Result<(), NetError>;

    /// Lists all directly connected neighbor device IDs.
    fn connected_neighbors(&self) -> Vec<String>;

    /// Returns `true` if `peer_id` is currently connected over this link layer.
    fn is_connected(&self, peer_id: &str) -> bool {
        self.connected_neighbors().iter().any(|p| p == peer_id)
    }
}

/// Deterministic in-memory [`LinkLayer`] recording outbound control and routed packets for tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryLinkLayer {
    connected: HashSet<String>,
    /// Outbound `(next_hop, RouteControlMessage)` transmissions.
    pub sent_controls: Vec<(String, RouteControlMessage)>,
    /// Outbound `(next_hop, RoutedEnvelope)` transmissions.
    pub sent_routed: Vec<(String, RoutedEnvelope)>,
}

impl InMemoryLinkLayer {
    /// Connects a simulated direct neighbor.
    pub fn connect(&mut self, peer_id: impl Into<String>) {
        self.connected.insert(peer_id.into());
    }

    /// Disconnects a simulated direct neighbor.
    pub fn disconnect(&mut self, peer_id: &str) {
        self.connected.remove(peer_id);
    }
}

impl LinkLayer for InMemoryLinkLayer {
    fn send_route_control(
        &mut self,
        next_hop: &str,
        msg: RouteControlMessage,
    ) -> Result<(), NetError> {
        enforce_not_exit_node_target(next_hop)?;
        if !self.connected.contains(next_hop) {
            return Err(NetError::Unreachable(format!(
                "neighbor {next_hop} is not connected"
            )));
        }
        self.sent_controls.push((next_hop.to_owned(), msg));
        Ok(())
    }

    fn send_routed(&mut self, next_hop: &str, envelope: RoutedEnvelope) -> Result<(), NetError> {
        enforce_not_exit_node_target(next_hop)?;
        if !self.connected.contains(next_hop) {
            return Err(NetError::Unreachable(format!(
                "neighbor {next_hop} is not connected"
            )));
        }
        self.sent_routed.push((next_hop.to_owned(), envelope));
        Ok(())
    }

    fn connected_neighbors(&self) -> Vec<String> {
        let mut peers: Vec<String> = self.connected.iter().cloned().collect();
        peers.sort();
        peers
    }
}

/// Trust-domain membership filter (`PLAN_v2.1.md` §7.4.6, `CPHelp.md` §5.2).
///
/// Only friends, same-group members, own devices, and explicitly opted-in public volunteer
/// nodes with non-revoked certificates are admitted.
#[derive(Debug, Clone, Default)]
pub struct TrustDomain {
    trusted_peers: HashSet<String>,
    revoked_peers: HashSet<String>,
}

impl TrustDomain {
    /// Adds `device_id` to the accepted trust domain.
    pub fn trust_peer(&mut self, device_id: impl Into<String>) {
        self.trusted_peers.insert(device_id.into());
    }

    /// Removes `device_id` from the accepted trust domain.
    pub fn untrust_peer(&mut self, device_id: &str) {
        self.trusted_peers.remove(device_id);
    }

    /// Marks `device_id` as revoked (revoked devices are rejected even if previously trusted).
    pub fn revoke_peer(&mut self, device_id: impl Into<String>) {
        let id = device_id.into();
        self.trusted_peers.remove(&id);
        self.revoked_peers.insert(id);
    }

    /// Returns `true` if `device_id` is in the trust domain and has NOT been revoked.
    #[inline]
    pub fn is_trusted(&self, device_id: &str) -> bool {
        self.trusted_peers.contains(device_id) && !self.revoked_peers.contains(device_id)
    }
}

/// Verification hook for signed routing control announcements (`RouteUpdate`, `TreeAdvert`,
/// `ClusterElect`, `RouteWithdraw`, etc.).
///
/// Production callers plug in `echo-crypto`'s multi-signature verifier; deterministic tests
/// can use [`KeyedBlake3Verifier`].
pub trait AnnouncementVerifier: fmt::Debug + Send + Sync {
    /// Returns `true` if `signature` is a valid device signature by `sender_device_id` over `payload`.
    fn verify(&self, sender_device_id: &str, payload: &[u8], signature: &[u8]) -> bool;
}

/// Computes a 32-byte keyed BLAKE3 authentication signature over `payload`.
pub fn sign_announcement_blake3(secret_key: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_keyed(secret_key);
    hasher.update(b"ECHO-v2.1-ROUTE-SIG");
    hasher.update(payload);
    hasher.finalize().as_bytes().to_vec()
}

/// Signs a routing announcement payload with an asymmetric `Ed25519` device key (`WP-16`).
pub fn sign_announcement_ed25519(signing_key: &SigningKey, payload: &[u8]) -> Vec<u8> {
    let mut domain_msg = Vec::with_capacity(24 + payload.len());
    domain_msg.extend_from_slice(b"ECHO-v2.2-ROUTE-ED25519|");
    domain_msg.extend_from_slice(payload);
    signing_key.sign(&domain_msg).to_bytes().to_vec()
}

/// Asymmetric production [`AnnouncementVerifier`] using strict `Ed25519` verification
/// (`verify_strict`, immune to signature malleability and symmetric key-compromise spoofing, `WP-16`).
#[derive(Debug, Clone, Default)]
pub struct Ed25519RouteVerifier {
    keys: HashMap<String, VerifyingKey>,
}

impl Ed25519RouteVerifier {
    /// Registers a 32-byte `Ed25519` public key for `device_id`.
    pub fn register_pubkey(
        &mut self,
        device_id: impl Into<String>,
        pk_bytes: &[u8; 32],
    ) -> Result<(), NetError> {
        let vk = VerifyingKey::from_bytes(pk_bytes)
            .map_err(|e| NetError::InvalidArg(format!("invalid Ed25519 route pubkey: {e}")))?;
        self.keys.insert(device_id.into(), vk);
        Ok(())
    }
}

impl AnnouncementVerifier for Ed25519RouteVerifier {
    fn verify(&self, sender_device_id: &str, payload: &[u8], signature: &[u8]) -> bool {
        let Ok(sig_arr): Result<[u8; 64], _> = signature.try_into() else {
            return false;
        };
        let Some(vk) = self.keys.get(sender_device_id) else {
            return false;
        };
        let sig = EdSignature::from_bytes(&sig_arr);
        let mut domain_msg = Vec::with_capacity(24 + payload.len());
        domain_msg.extend_from_slice(b"ECHO-v2.2-ROUTE-ED25519|");
        domain_msg.extend_from_slice(payload);
        vk.verify_strict(&domain_msg, &sig).is_ok()
    }
}

/// Built-in [`AnnouncementVerifier`] backed by keyed BLAKE3 MACs and constant-time equality
/// (`subtle::ConstantTimeEq`, for deterministic simulation tests).
#[derive(Debug, Clone, Default)]
pub struct KeyedBlake3Verifier {
    keys: HashMap<String, [u8; 32]>,
}

impl KeyedBlake3Verifier {
    /// Registers the 32-byte verification key for `device_id`.
    pub fn register_key(&mut self, device_id: impl Into<String>, key: [u8; 32]) {
        self.keys.insert(device_id.into(), key);
    }
}

impl AnnouncementVerifier for KeyedBlake3Verifier {
    fn verify(&self, sender_device_id: &str, payload: &[u8], signature: &[u8]) -> bool {
        if signature.len() != 32 {
            return false;
        }
        let Some(key) = self.keys.get(sender_device_id) else {
            return false;
        };
        let expected = sign_announcement_blake3(key, payload);
        bool::from(expected.as_slice().ct_eq(signature))
    }
}

/// Per-neighbor 1-second fixed-window rate limiter and violation tracker.
#[derive(Debug, Clone, Copy, Default)]
struct NeighborRateWindow {
    window_start_ms: u64,
    count_in_window: u32,
    violations: u32,
}

/// Unified security guardrail for the overlay routing layer (`PLAN_v2.1.md` §7.4.6, `CPHelp.md` §5.2):
/// 1. Trust-domain & revocation filter
/// 2. Per-neighbor route control rate limit (`<= 20 msg/s`) + reputation penalty counter
/// 3. Mandatory signed announcement verification (unsigned / forged announcements rejected)
/// 4. Not-an-Exit-Node enforcement
#[derive(Debug)]
pub struct RouteSecurityGuard {
    trust_domain: TrustDomain,
    verifier: Box<dyn AnnouncementVerifier>,
    max_ctrl_per_sec: u32,
    rate_windows: HashMap<String, NeighborRateWindow>,
}

impl RouteSecurityGuard {
    /// Creates a new security guard with the default `20 msg/s` per-neighbor rate limit.
    pub fn new(trust_domain: TrustDomain, verifier: Box<dyn AnnouncementVerifier>) -> Self {
        Self {
            trust_domain,
            verifier,
            max_ctrl_per_sec: DEFAULT_ROUTE_CTRL_RATE_LIMIT_PER_SEC,
            rate_windows: HashMap::new(),
        }
    }

    /// Overrides the per-neighbor control plane rate limit (messages per second).
    pub fn with_rate_limit(mut self, max_ctrl_per_sec: u32) -> Self {
        self.max_ctrl_per_sec = max_ctrl_per_sec.max(1);
        self
    }

    /// Returns a mutable reference to the underlying [`TrustDomain`].
    #[inline]
    pub fn trust_domain_mut(&mut self) -> &mut TrustDomain {
        &mut self.trust_domain
    }

    /// Returns the recorded rate-limit/security violation count for `neighbor_id`.
    pub fn violation_count(&self, neighbor_id: &str) -> u32 {
        self.rate_windows
            .get(neighbor_id)
            .map_or(0, |w| w.violations)
    }

    /// Verifies trust domain, rate limit (`<= 20 msg/s`), and cryptographic signature for an
    /// inbound routing control message from `sender_device_id`.
    pub fn verify_control_message(
        &mut self,
        sender_device_id: &str,
        canonical_payload: &[u8],
        signature: &[u8],
        now_ms: u64,
    ) -> Result<(), NetError> {
        enforce_not_exit_node_target(sender_device_id)?;

        // 1. Trust domain & revocation check
        if !self.trust_domain.is_trusted(sender_device_id) {
            return Err(NetError::UntrustedRoute(format!(
                "sender {sender_device_id} is outside trust domain or revoked"
            )));
        }

        // 2. Per-neighbor route control rate limit (<= 20 msg/s)
        let win = self
            .rate_windows
            .entry(sender_device_id.to_owned())
            .or_insert(NeighborRateWindow {
                window_start_ms: now_ms,
                count_in_window: 0,
                violations: 0,
            });
        if now_ms.saturating_sub(win.window_start_ms) >= 1_000 {
            win.window_start_ms = now_ms;
            win.count_in_window = 0;
        }
        if win.count_in_window >= self.max_ctrl_per_sec {
            win.violations = win.violations.saturating_add(1);
            return Err(NetError::QuotaExceeded(format!(
                "route control rate limit exceeded for {sender_device_id} (> {} msg/s)",
                self.max_ctrl_per_sec
            )));
        }
        win.count_in_window = win.count_in_window.saturating_add(1);

        // 3. Signature check (unsigned or forged announcements MUST be rejected)
        if signature.is_empty() || !self.verifier.verify(sender_device_id, canonical_payload, signature) {
            win.violations = win.violations.saturating_add(1);
            return Err(NetError::UntrustedRoute(format!(
                "invalid or missing route announcement signature from {sender_device_id}"
            )));
        }

        Ok(())
    }
}

/// Enforces the Not-an-Exit-Node invariant on a routing target identifier (`PLAN_v2.1.md` §7.4.6):
/// rejects external URL schemes (`http://`, `https://`, `socks://`, `tcp://`, `udp://`),
/// raw external IP:port proxy strings, bare `host:port` targets, and path/URL-like strings so
/// ECHO relays ONLY forward to ECHO overlay device IDs (`WP-16`).
pub fn enforce_not_exit_node_target(target_device_id: &str) -> Result<(), NetError> {
    if target_device_id.is_empty() {
        return Err(NetError::InvalidArg("empty routing target".into()));
    }
    let lower = target_device_id.to_ascii_lowercase();
    let is_bare_host_port = !lower.contains('@')
        && lower
            .rsplit_once(':')
            .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
    let is_bare_fqdn = !lower.contains('@')
        && lower.contains('.')
        && lower
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()));
    if lower.contains("://")
        || lower.contains('/')
        || lower.starts_with("http:")
        || lower.starts_with("https:")
        || is_bare_host_port
        || is_bare_fqdn
        || target_device_id.parse::<std::net::SocketAddr>().is_ok()
        || target_device_id.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(NetError::PolicyDenied(format!(
            "Not-an-Exit-Node: refusing non-ECHO external target {target_device_id}"
        )));
    }
    Ok(())
}

/// Enforces the Not-an-Exit-Node invariant on raw relayed wire frames (`PLAN_v2.1.md` §7.4.6):
/// relayed bytes MUST start with `EchoFrameV2` magic (`0xEC 0x4F`).
pub fn enforce_not_exit_node_frame(wire_bytes: &[u8]) -> Result<(), NetError> {
    if wire_bytes.len() < 2
        || wire_bytes[0] != echo_proto::FRAME_MAGIC[0]
        || wire_bytes[1] != echo_proto::FRAME_MAGIC[1]
    {
        return Err(NetError::PolicyDenied(
            "Not-an-Exit-Node: relayed payload must be a valid EchoFrameV2 frame".into(),
        ));
    }
    Ok(())
}

/// Facade coordinating environment probing, topology policy, mesh multi-hop routing,
/// spanning-tree group fabrics, cluster management, and route security guardrails.
#[derive(Debug)]
pub struct AdaptiveRouter {
    local_device_id: String,
    policy: TopologyPolicy,
    probe: NetEnvProbe,
    mesh: MeshRouter,
    trees: HashMap<String, TreeFabric>,
    clusters: ClusterManager,
    security: RouteSecurityGuard,
}

impl AdaptiveRouter {
    /// Creates a new [`AdaptiveRouter`] facade for `local_device_id`.
    pub fn new(
        local_device_id: impl Into<String>,
        policy: TopologyPolicy,
        probe: NetEnvProbe,
        security: RouteSecurityGuard,
    ) -> Self {
        let local_id = local_device_id.into();
        Self {
            mesh: MeshRouter::new(local_id.clone()),
            trees: HashMap::new(),
            clusters: ClusterManager::new(),
            local_device_id: local_id,
            policy,
            probe,
            security,
        }
    }

    /// Returns this node's local device identifier.
    #[inline]
    pub fn local_device_id(&self) -> &str {
        &self.local_device_id
    }

    /// Returns the active [`TopologyPolicy`].
    #[inline]
    pub const fn policy(&self) -> TopologyPolicy {
        self.policy
    }

    /// Updates the active [`TopologyPolicy`].
    pub fn set_policy(&mut self, policy: TopologyPolicy) {
        self.policy = policy;
    }

    /// Returns a reference to the environment probe.
    #[inline]
    pub fn probe(&self) -> &NetEnvProbe {
        &self.probe
    }

    /// Returns a mutable reference to the environment probe.
    #[inline]
    pub fn probe_mut(&mut self) -> &mut NetEnvProbe {
        &mut self.probe
    }

    /// Returns a reference to the [`MeshRouter`].
    #[inline]
    pub fn mesh(&self) -> &MeshRouter {
        &self.mesh
    }

    /// Returns a mutable reference to the [`MeshRouter`].
    #[inline]
    pub fn mesh_mut(&mut self) -> &mut MeshRouter {
        &mut self.mesh
    }

    /// Returns a reference to the [`ClusterManager`].
    #[inline]
    pub fn clusters(&self) -> &ClusterManager {
        &self.clusters
    }

    /// Returns a mutable reference to the [`ClusterManager`].
    #[inline]
    pub fn clusters_mut(&mut self) -> &mut ClusterManager {
        &mut self.clusters
    }

    /// Returns a mutable reference to the [`RouteSecurityGuard`].
    #[inline]
    pub fn security_mut(&mut self) -> &mut RouteSecurityGuard {
        &mut self.security
    }

    /// Gets or creates the [`TreeFabric`] for `group_id` using the current [`NetEnv`] capability score.
    pub fn ensure_group_tree(&mut self, group_id: &str, fanout: FanoutLimit) -> &mut TreeFabric {
        let env = self.probe.snapshot();
        let cap = TreeCapabilityInput {
            publicly_reachable: env.is_publicly_reachable(),
            is_full_mesh_node: env.power_policy == crate::policy::MobilePowerMeshPolicy::FullMeshNode,
            desktop_plugged_in: env.is_desktop_plugged_in(),
            uptime_hours: (env.uptime_secs / 3600) as u32,
            bandwidth_tier: BandwidthTier::from_upload_mbps(env.upload_bandwidth_mbps),
            is_battery_mobile: env.is_battery_mobile(),
            is_metered: env.metered_network,
        };
        let local_id = self.local_device_id.clone();
        self.trees
            .entry(group_id.to_owned())
            .or_insert_with(|| TreeFabric::new(group_id.to_owned(), local_id, cap, fanout))
    }

    /// Plans a unicast route to `dest_id`, consulting live [`NetEnv`], [`MeshRouter`], and
    /// [`TopologyPolicy`].
    pub fn plan_unicast(
        &self,
        dest_id: &str,
        can_direct: bool,
        ip_shield_enabled: bool,
        target_online: bool,
        is_realtime_av: bool,
        is_large_file_transfer: bool,
    ) -> UnicastRouteDecision {
        let mesh_entry = self.mesh.get_route(dest_id);
        let available_mesh_hops = mesh_entry.map(|e| e.primary.hop_count);
        let available_privacy_mesh_hops = mesh_entry.and_then(|e| {
            if e.primary.hop_count >= 2 {
                Some(e.primary.hop_count)
            } else {
                e.backup
                    .as_ref()
                    .filter(|b| b.hop_count >= 2)
                    .map(|b| b.hop_count)
            }
        });
        let available_multipath_count = match mesh_entry {
            Some(e) if e.backup.is_some() => 2,
            Some(_) => 1,
            None => 0,
        };

        decide_unicast_route(UnicastRouteContext {
            policy: self.policy,
            can_direct: can_direct || self.probe.snapshot().is_same_lan_peer(dest_id),
            ip_shield_enabled,
            available_mesh_hops,
            available_privacy_mesh_hops,
            target_online,
            is_realtime_av,
            is_large_file_transfer,
            available_multipath_count,
            max_hops_override: None,
        })
    }

    /// Plans a group broadcast topology given online member counts and live network quality.
    pub fn plan_group(
        &self,
        online_device_count: usize,
        trunk_capable_count: usize,
        mostly_battery_mobile: bool,
    ) -> GroupRouteDecision {
        let distinct_cluster_count = self.clusters.clusters().len().max(1);
        decide_group_topology(GroupRouteContext {
            policy: self.policy,
            online_device_count,
            trunk_capable_count,
            distinct_cluster_count,
            high_loss_or_weak_net: self.probe.snapshot().is_weak_network(),
            mostly_battery_mobile,
        })
    }

    /// Dispatches an inbound [`RouteControlMessage`] through [`RouteSecurityGuard`] to the
    /// appropriate routing subsystem (`MeshRouter`, `TreeFabric`, or `ClusterManager`).
    pub fn handle_route_control(
        &mut self,
        msg: &RouteControlMessage,
        now_ms: u64,
    ) -> Result<(), NetError> {
        let Some(body) = &msg.body else {
            return Err(NetError::InvalidArg("empty RouteControlMessage body".into()));
        };
        match body {
            RouteControlBody::RouteUpdate(upd) => {
                let _ = self
                    .mesh
                    .handle_route_update(upd, now_ms, &mut self.security)?;
                Ok(())
            }
            RouteControlBody::SeqnoRequest(req) => {
                let _ = self
                    .mesh
                    .handle_seqno_request(req, now_ms, &mut self.security)?;
                Ok(())
            }
            RouteControlBody::RouteRequest(req) => {
                let _ = self
                    .mesh
                    .handle_route_request(req, now_ms, &mut self.security)?;
                Ok(())
            }
            RouteControlBody::Withdraw(wd) => {
                let _ = self.mesh.handle_withdraw(wd, now_ms, &mut self.security)?;
                Ok(())
            }
            RouteControlBody::TreeAdvert(adv) => {
                let group_id = adv.group_id.clone();
                let tree = self
                    .trees
                    .get_mut(&group_id)
                    .ok_or_else(|| NetError::InvalidArg(format!("unknown tree group {group_id}")))?;
                let _ = tree.handle_tree_advert(adv, now_ms, &mut self.security)?;
                Ok(())
            }
            RouteControlBody::TreeJoin(join) => {
                let group_id = join.group_id.clone();
                let tree = self
                    .trees
                    .get_mut(&group_id)
                    .ok_or_else(|| NetError::InvalidArg(format!("unknown tree group {group_id}")))?;
                let _ = tree.handle_tree_join(join, now_ms, &mut self.security)?;
                Ok(())
            }
            RouteControlBody::TreeLeave(leave) => {
                let group_id = leave.group_id.clone();
                let tree = self
                    .trees
                    .get_mut(&group_id)
                    .ok_or_else(|| NetError::InvalidArg(format!("unknown tree group {group_id}")))?;
                tree.handle_tree_leave(leave, now_ms, &mut self.security)?;
                Ok(())
            }
            RouteControlBody::ClusterElect(elect) => {
                let _ = self
                    .clusters
                    .handle_cluster_elect(elect, now_ms, &mut self.security)?;
                Ok(())
            }
            RouteControlBody::NeighborHello(hello) => {
                enforce_not_exit_node_target(&hello.sender_device_id)?;
                if !self.security.trust_domain.is_trusted(&hello.sender_device_id) {
                    return Err(NetError::UntrustedRoute(format!(
                        "NeighborHello from untrusted peer {}",
                        hello.sender_device_id
                    )));
                }
                self.probe.record_neighbor_observation(NeighborLinkMetric {
                    device_id: hello.sender_device_id.clone(),
                    rtt_ms: hello.rtt_ms,
                    loss_rate: NeighborLinkMetric::loss_rate_from_ppm(hello.loss_ppm),
                    capability_score: hello.capability_score,
                    last_seen_ms: hello.timestamp_ms,
                    is_battery_mobile: hello.capability_score == 0,
                    is_metered: false,
                    relay_load_ratio: 0.0,
                    same_lan: false,
                    ipv6_prefix_64: None,
                    mdns_domain: None,
                });
                Ok(())
            }
            RouteControlBody::RouteReply(_)
            | RouteControlBody::RelayRefuse(_)
            | RouteControlBody::PunchRequest(_)
            | RouteControlBody::PunchReply(_) => Ok(()),
        }
    }

    /// Peels an inbound [`RoutedEnvelope`] and either blind-forwards it over `link` (if relay
    /// policy permits and Not-an-Exit-Node holds) or returns `Some(inner_payload)` for local delivery.
    pub fn process_routed_envelope(
        &self,
        envelope: &RoutedEnvelope,
        hop_key: &[u8; 32],
        link: &mut dyn LinkLayer,
    ) -> Result<Option<Vec<u8>>, NetError> {
        match peel_layer(envelope, hop_key)? {
            PeeledLayer::DeliverLocal { inner_payload } => Ok(Some(inner_payload)),
            PeeledLayer::Forward { next_hop, envelope } => {
                enforce_not_exit_node_target(&next_hop)?;
                if !self.probe.snapshot().can_serve_as_relay(false, false) {
                    return Err(NetError::PolicyDenied(
                        "local power/metered policy prohibits multi-hop relaying".into(),
                    ));
                }
                link.send_routed(&next_hop, envelope)?;
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_an_exit_node_and_adaptive_router_facade_integration() {
        // Not-an-Exit-Node blocks external URLs, raw IPs, and non-EchoFrameV2 payloads
        assert!(enforce_not_exit_node_target("https://example.com").is_err());
        assert!(enforce_not_exit_node_target("socks5://1.2.3.4:1080").is_err());
        assert!(enforce_not_exit_node_target("8.8.8.8:53").is_err());
        assert!(enforce_not_exit_node_target("1.1.1.1").is_err());
        assert!(enforce_not_exit_node_target("dev-peer-01").is_ok());

        assert!(enforce_not_exit_node_frame(b"GET / HTTP/1.1").is_err());
        assert!(enforce_not_exit_node_frame(&[0xEC, 0x4F, 0x02, 0x00]).is_ok());

        // AdaptiveRouter facade forwarding via InMemoryLinkLayer
        let mut domain = TrustDomain::default();
        domain.trust_peer("relay-1");
        domain.trust_peer("dest-1");
        let verifier = KeyedBlake3Verifier::default();
        let guard = RouteSecurityGuard::new(domain, Box::new(verifier));

        let router = AdaptiveRouter::new("relay-0", TopologyPolicy::Auto, NetEnvProbe::default(), guard);
        let hops = vec![
            OnionHopSpec {
                node_id: "relay-0".into(),
                hop_key: [0x11; 32],
                circuit_id: [0xAA; CIRCUIT_ID_LEN],
            },
            OnionHopSpec {
                node_id: "dest-1".into(),
                hop_key: [0x22; 32],
                circuit_id: [0xBB; CIRCUIT_ID_LEN],
            },
        ];
        let env = build_onion_envelope(&hops, b"facade-payload", DEFAULT_HOP_LIMIT, 1);
        assert!(env.is_ok());
        if let Ok(env) = env {
            let mut link = InMemoryLinkLayer::default();
            link.connect("dest-1");
            let fwd_res = router.process_routed_envelope(&env, &hops[0].hop_key, &mut link);
            assert_eq!(fwd_res.ok(), Some(None));
            assert_eq!(link.sent_routed.len(), 1);
            assert_eq!(link.sent_routed[0].0, "dest-1");

            // Destination peels forwarded envelope locally
            let forwarded = link.sent_routed[0].1.clone();
            let local = router.process_routed_envelope(&forwarded, &hops[1].hop_key, &mut link);
            assert_eq!(local.ok(), Some(Some(b"facade-payload".to_vec())));
        }

        // Revoked peer in TrustDomain is immediately rejected
        let mut td = TrustDomain::default();
        td.trust_peer("alice-phone");
        assert!(td.is_trusted("alice-phone"));
        td.revoke_peer("alice-phone");
        assert!(!td.is_trusted("alice-phone"));
    }
}
