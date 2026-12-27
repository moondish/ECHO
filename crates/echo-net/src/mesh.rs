//! STUN NAT classification, 4-level adaptive P2P/mobile route planning, acquaintance-graph
//! `DCUtR` introducer with micro token bucket, zero-trust `Circuit Relay v2` (Not an Exit Node),
//! and adaptive group topology (`FullMesh` / `GossipSub` / `VirtualSuperPeer`).

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::error::NetError;
use crate::policy::{DeviceClass, MobilePowerMeshPolicy, NatTableGuardConfig};

/// Maximum single `DCUtR` introduction packet size (2 KiB per `PLAN_v2.1.md` §4.2).
pub const DCUTR_MAX_PACKET_BYTES: usize = 2048;

/// Default `DCUtR` micro token bucket rate limit per peer per minute.
pub const DCUTR_MAX_REQ_PER_MIN: u32 = 10;

/// Detected NAT / reachability class from public STUN pool probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatType {
    /// Direct public IPv6 or public IPv4 (no NAT).
    PublicOrIpv6,
    /// Full-cone / endpoint-independent NAT (easy UDP hole-punching).
    FullCone,
    /// Address- or port-restricted cone NAT (simultaneous open succeeds).
    RestrictedCone,
    /// Strict symmetric NAT / carrier CGNAT with randomized port mapping.
    Symmetric,
}

/// Selected transport route for establishing a peer connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlannedRoute {
    /// Level 1: Same LAN / hotspot direct QUIC via local mDNS.
    LanMdnsDirect,
    /// Level 2: Direct QUIC via native public IPv6 or cone NAT simultaneous open.
    DirectQuicPunch,
    /// Level 3a: Direct QUIC assisted by an acquaintance `DCUtR` mutual-peer introducer.
    DcutrAssistedDirect,
    /// Level 3b: Blinded `Circuit Relay v2` via a volunteer peer / `FullMeshNode`.
    PeerBlindRelay,
    /// Level 4: Fallback to home node `echo-server` or rate-limited public micro-relay (128 Kbps).
    HomeNodeOrPublicRelayFallback,
}

/// Inputs describing both endpoints for adaptive route selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePlanInput {
    /// Whether both peers are on the same LAN / hotspot.
    pub same_lan: bool,
    /// Whether IP-Shield is enabled for this conversation (forces relay to hide real IP).
    pub ip_shield_enabled: bool,
    /// Local NAT type.
    pub local_nat: NatType,
    /// Remote peer NAT type.
    pub remote_nat: NatType,
    /// Whether an active acquaintance `DCUtR` introducer is available.
    pub has_dcutr_introducer: bool,
    /// Whether a volunteer peer `Circuit Relay v2` node is available.
    pub has_peer_blind_relay: bool,
}

/// Plans the optimal transport path following the 4-level adaptive fallback chain (`PLAN_v2.1.md` §4.3).
pub fn plan_connection_route(input: RoutePlanInput) -> PlannedRoute {
    // IP-Shield strictly hides real IP from untrusted contacts by forcing a blind relay hop.
    if input.ip_shield_enabled {
        return if input.has_peer_blind_relay {
            PlannedRoute::PeerBlindRelay
        } else {
            PlannedRoute::HomeNodeOrPublicRelayFallback
        };
    }

    // Level 1: Same LAN / hotspot mDNS direct QUIC.
    if input.same_lan {
        return PlannedRoute::LanMdnsDirect;
    }

    // Level 2 & 3a: Direct QUIC / IPv6 / Cone NAT hole-punching.
    let both_symmetric =
        input.local_nat == NatType::Symmetric && input.remote_nat == NatType::Symmetric;
    if !both_symmetric {
        if input.local_nat == NatType::PublicOrIpv6 || input.remote_nat == NatType::PublicOrIpv6 {
            return PlannedRoute::DirectQuicPunch;
        }
        return if input.has_dcutr_introducer {
            PlannedRoute::DcutrAssistedDirect
        } else {
            PlannedRoute::DirectQuicPunch
        };
    }

    // Level 3b -> Level 4: Dual Symmetric NAT cannot UDP punch; fall back to blind relay.
    if input.has_peer_blind_relay {
        PlannedRoute::PeerBlindRelay
    } else {
        PlannedRoute::HomeNodeOrPublicRelayFallback
    }
}

/// Acquaintance-graph `DCUtR` mutual-peer introducer with micro token bucket anti-abuse guard.
#[derive(Debug, Default)]
pub struct DcutrIntroducer {
    acquaintances: HashSet<String>,
    window_counts: HashMap<String, (u64, u32)>,
}

impl DcutrIntroducer {
    /// Registers an established friend / same-group peer allowed to request introductions.
    pub fn allow_acquaintance(&mut self, peer_id: impl Into<String>) {
        self.acquaintances.insert(peer_id.into());
    }

    /// Validates an introduction request from `requester_peer_id` for `packet_len` bytes at `now_secs`.
    pub fn authorize_intro(
        &mut self,
        requester_peer_id: &str,
        packet_len: usize,
        now_secs: u64,
    ) -> Result<(), NetError> {
        if !self.acquaintances.contains(requester_peer_id) {
            return Err(NetError::PolicyDenied(
                "DCUtR introducer only serves established friends/group peers".into(),
            ));
        }
        if packet_len > DCUTR_MAX_PACKET_BYTES {
            return Err(NetError::QuotaExceeded(format!(
                "DCUtR packet {}B exceeds {}B limit",
                packet_len, DCUTR_MAX_PACKET_BYTES
            )));
        }

        let entry = self
            .window_counts
            .entry(requester_peer_id.to_owned())
            .or_insert((now_secs, 0));
        if now_secs.saturating_sub(entry.0) >= 60 {
            entry.0 = now_secs;
            entry.1 = 0;
        }
        if entry.1 >= DCUTR_MAX_REQ_PER_MIN {
            return Err(NetError::QuotaExceeded(
                "DCUtR per-minute micro token bucket exhausted".into(),
            ));
        }
        entry.1 += 1;
        Ok(())
    }
}

/// Blinded `Circuit Relay v2` reservation manager enforcing:
/// 1. Constant-time blinded circuit token verification (`subtle::ConstantTimeEq`).
/// 2. `NatTableGuardConfig` (with optional `uncapped_override`).
/// 3. Strict Not-an-Exit-Node rule (only valid `EchoFrameV2` magic `0xEC 0x4F` frames relayed).
#[derive(Debug)]
pub struct CircuitRelayV2 {
    guard: NatTableGuardConfig,
    active_circuits: HashMap<[u8; 32], String>,
    draining: bool,
}

impl CircuitRelayV2 {
    /// Creates a new relay reservation manager.
    pub fn new(guard: NatTableGuardConfig) -> Self {
        Self {
            guard,
            active_circuits: HashMap::new(),
            draining: false,
        }
    }

    /// Computes a blinded circuit token hiding real `uid@node` identities from the relay.
    pub fn compute_blinded_token(circuit_secret: &[u8; 32], nonce: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(circuit_secret);
        hasher.update(b"ECHO-v2-BLINDED-CIRCUIT");
        hasher.update(nonce);
        *hasher.finalize().as_bytes()
    }

    /// Admits a new blinded circuit reservation subject to [`NatTableGuardConfig`].
    pub fn reserve_circuit(
        &mut self,
        blinded_token: [u8; 32],
        circuit_label: impl Into<String>,
    ) -> Result<(), NetError> {
        if self.draining {
            return Err(NetError::PolicyDenied(
                "relay is gracefully draining before shutdown".into(),
            ));
        }
        if !self.guard.allows_slot(self.active_circuits.len() as u32) {
            return Err(NetError::QuotaExceeded(
                "NAT table guard concurrent slot cap reached".into(),
            ));
        }
        self.active_circuits.insert(blinded_token, circuit_label.into());
        Ok(())
    }

    /// Validates an inbound blinded relay frame in constant time and enforces Not-an-Exit-Node
    /// (frame MUST begin with `EchoFrameV2` magic `0xEC 0x4F`).
    pub fn validate_relay_frame(
        &self,
        presented_token: &[u8; 32],
        frame_bytes: &[u8],
    ) -> Result<(), NetError> {
        let mut matched = false;
        for stored in self.active_circuits.keys() {
            if bool::from(stored.ct_eq(presented_token)) {
                matched = true;
            }
        }
        if !matched {
            return Err(NetError::PolicyDenied("unknown blinded circuit token".into()));
        }
        if frame_bytes.len() < 2
            || frame_bytes[0] != echo_proto::FRAME_MAGIC[0]
            || frame_bytes[1] != echo_proto::FRAME_MAGIC[1]
        {
            return Err(NetError::PolicyDenied(
                "Not-an-Exit-Node: only EchoFrameV2 encrypted payloads may be relayed".into(),
            ));
        }
        Ok(())
    }

    /// Triggers graceful drain (`200 ms` handover window before process exit / sleep).
    pub fn begin_graceful_drain(&mut self) {
        self.draining = true;
    }
}

/// Online group member summary used to choose adaptive group topology (`PLAN_v2.1.md` §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberProfile {
    /// Device platform.
    pub device: DeviceClass,
    /// Active power/mesh policy.
    pub policy: MobilePowerMeshPolicy,
    /// Whether this member has public reachability.
    pub publicly_reachable: bool,
}

/// Chosen group broadcast overlay topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupTopology {
    /// `<= 8` online devices: 1-hop pairwise QUIC Full Mesh.
    FullMesh,
    /// `>= 9` online devices with >= 1 desktop or `FullMeshNode` trunk: P2P GossipSub (`D ≈ 6`).
    P2pGossipSub {
        /// Target mesh degree `D`.
        mesh_degree: u8,
    },
    /// `>= 9` pure-mobile devices with NO desktop and NO `FullMeshNode`: mount home node as
    /// zero-knowledge `Virtual Super-Peer` with low mobile degree (`D = 2..=3`).
    VirtualSuperPeerFallback {
        /// Reduced mobile mesh degree.
        mobile_degree: u8,
    },
}

/// Selects adaptive group topology per `PLAN_v2.1.md` §4.4.
pub fn select_group_topology(members: &[GroupMemberProfile]) -> GroupTopology {
    if members.len() <= 8 {
        return GroupTopology::FullMesh;
    }

    let has_trunk_capable = members.iter().any(|m| {
        (m.device == DeviceClass::Desktop && m.publicly_reachable)
            || m.policy == MobilePowerMeshPolicy::FullMeshNode
    });

    if has_trunk_capable {
        GroupTopology::P2pGossipSub { mesh_degree: 6 }
    } else {
        GroupTopology::VirtualSuperPeerFallback { mobile_degree: 2 }
    }
}
