//! Adaptive overlay topology policy (`TopologyPolicy`) and complete `PLAN_v2.1.md` §7.4.3
//! decision engine for unicast and group routing (WP-9A).

use serde::{Deserialize, Serialize};

use crate::route::mesh::{DEFAULT_HOP_LIMIT, MAX_HOP_LIMIT, REALTIME_AV_MAX_HOPS};
use crate::route::LinkBadge;

/// Maximum group size eligible for 1-hop pairwise Full Mesh (`PLAN_v2.1.md` §7.4.3).
pub const FULL_MESH_MAX_DEVICES: usize = 8;

/// Maximum gateway count for preferring a Tree inter-cluster backbone (`CPHelp.md` §5.6).
pub const TREE_BACKBONE_MAX_CLUSTERS: usize = 6;

/// Default reduced neighbor degree for pure-mobile groups mounted on a virtual root.
pub const VIRTUAL_ROOT_MOBILE_DEGREE: u8 = 2;

/// Minimum hop count enforced when IP-Shield privacy mode is enabled (`PLAN_v2.1.md` §7.4.3).
pub const IP_SHIELD_MIN_HOPS: u8 = 2;

/// User-selectable or automatic overlay topology policy (`PLAN_v2.1.md` §7.4.3, `CPHelp.md` §5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum TopologyPolicy {
    /// Automatic selection driven by live network probes (`PLAN_v2.1.md` §7.4.3).
    #[default]
    Auto,
    /// Prefer direct connections only; fall back straight to home relay or offline mailbox
    /// without traversing third-party peer relays.
    PreferDirect,
    /// Prefer multi-hop mesh routing up to `max_hops` (enforces `>= 2` hops under IP-Shield).
    MeshMultiHop {
        /// Maximum permitted hop limit (clamped to `1..=8`).
        max_hops: u8,
    },
    /// Force tree-based fanout for group distribution.
    Tree,
    /// Force hybrid topology (intra-cluster switching + inter-cluster backbone).
    Hybrid,
}

/// Inputs required to evaluate a unicast (1-on-1 / multi-device sync) route decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnicastRouteContext {
    /// Active user or system topology policy.
    pub policy: TopologyPolicy,
    /// Whether a direct 1-hop transport path is available (same LAN, IPv6, or hole-punch).
    pub can_direct: bool,
    /// Whether IP-Shield privacy mode is enabled (hides real IP via `>= 2` trusted hops).
    pub ip_shield_enabled: bool,
    /// Shortest hop count currently available in the mesh routing table, if any.
    pub available_mesh_hops: Option<u8>,
    /// Shortest hop count with `>= 2` trusted hops (used when IP-Shield is enabled).
    /// When `None`, falls back to `available_mesh_hops.filter(|&h| h >= 2)`.
    pub available_privacy_mesh_hops: Option<u8>,
    /// Whether the destination device is currently reachable/online.
    pub target_online: bool,
    /// Whether this flow carries real-time AV media (constrains `hop_limit <= 2`).
    pub is_realtime_av: bool,
    /// Whether this flow is a large encrypted file transfer eligible for multipath striping.
    pub is_large_file_transfer: bool,
    /// Number of distinct healthy paths available to the destination (for multipath).
    pub available_multipath_count: u8,
    /// Optional explicit hop-limit cap (defaults to `DEFAULT_HOP_LIMIT = 4`, max `8`).
    pub max_hops_override: Option<u8>,
}

impl Default for UnicastRouteContext {
    fn default() -> Self {
        Self {
            policy: TopologyPolicy::Auto,
            can_direct: false,
            ip_shield_enabled: false,
            available_mesh_hops: None,
            available_privacy_mesh_hops: None,
            target_online: true,
            is_realtime_av: false,
            is_large_file_transfer: false,
            available_multipath_count: 1,
            max_hops_override: None,
        }
    }
}

/// Selected unicast forwarding mode produced by [`decide_unicast_route`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnicastRouteDecision {
    /// Direct 1-hop QUIC link (same LAN / IPv6 / hole-punch).
    Direct {
        /// Whether large file chunks may also stripe across auxiliary paths.
        multipath: bool,
    },
    /// Multi-hop onion-routed mesh path through trusted peers.
    MeshMultiHop {
        /// Selected hop count.
        hops: u8,
        /// Minimum hops enforced (`2` when IP-Shield is active, else `1`).
        min_hops_enforced: u8,
        /// Whether parallel multipath chunk striping is enabled (`2..=3` paths).
        multipath: bool,
    },
    /// Blind relay via the user's home `echo-server` node.
    HomeRelay,
    /// Target is offline; store sealed envelope in the encrypted offline mailbox.
    OfflineMailbox,
}

impl UnicastRouteDecision {
    /// Maps this route decision to its user-facing [`LinkBadge`].
    #[inline]
    pub const fn badge(&self) -> LinkBadge {
        match *self {
            Self::Direct { .. } => LinkBadge::Direct,
            Self::MeshMultiHop { hops, .. } => LinkBadge::Mesh(hops),
            Self::HomeRelay => LinkBadge::HomeRelay,
            Self::OfflineMailbox => LinkBadge::OfflineMailbox,
        }
    }
}

/// Evaluates the effective maximum hop limit for a unicast flow.
#[inline]
pub fn effective_max_hops(ctx: &UnicastRouteContext) -> u8 {
    let policy_cap = match ctx.policy {
        TopologyPolicy::MeshMultiHop { max_hops } => max_hops,
        _ => ctx.max_hops_override.unwrap_or(DEFAULT_HOP_LIMIT),
    };
    let clamped = policy_cap.clamp(1, MAX_HOP_LIMIT);
    if ctx.is_realtime_av {
        clamped.min(REALTIME_AV_MAX_HOPS)
    } else {
        clamped
    }
}

/// Runs the complete `PLAN_v2.1.md` §7.4.3 unicast routing decision engine.
pub fn decide_unicast_route(ctx: UnicastRouteContext) -> UnicastRouteDecision {
    let max_hops = effective_max_hops(&ctx);
    let multipath = ctx.is_large_file_transfer && ctx.available_multipath_count >= 2;

    // IP-Shield strictly prevents direct peer-to-peer exposure of real IP addresses.
    if ctx.ip_shield_enabled {
        if ctx.policy == TopologyPolicy::PreferDirect {
            // PreferDirect forbids third-party peer relays; IP-Shield forbids direct.
            return if ctx.target_online {
                UnicastRouteDecision::HomeRelay
            } else {
                UnicastRouteDecision::OfflineMailbox
            };
        }

        let privacy_hops = ctx
            .available_privacy_mesh_hops
            .or_else(|| ctx.available_mesh_hops.filter(|&h| h >= IP_SHIELD_MIN_HOPS));

        if let Some(hops) = privacy_hops {
            if hops >= IP_SHIELD_MIN_HOPS && hops <= max_hops {
                return UnicastRouteDecision::MeshMultiHop {
                    hops,
                    min_hops_enforced: IP_SHIELD_MIN_HOPS,
                    multipath,
                };
            }
        }

        return if ctx.target_online {
            UnicastRouteDecision::HomeRelay
        } else {
            UnicastRouteDecision::OfflineMailbox
        };
    }

    match ctx.policy {
        TopologyPolicy::PreferDirect => {
            if ctx.can_direct {
                UnicastRouteDecision::Direct { multipath }
            } else if ctx.target_online {
                UnicastRouteDecision::HomeRelay
            } else {
                UnicastRouteDecision::OfflineMailbox
            }
        }
        TopologyPolicy::MeshMultiHop { .. } => {
            if let Some(hops) = ctx.available_mesh_hops {
                if hops >= 1 && hops <= max_hops {
                    return UnicastRouteDecision::MeshMultiHop {
                        hops,
                        min_hops_enforced: 1,
                        multipath,
                    };
                }
            }
            if ctx.can_direct {
                UnicastRouteDecision::Direct { multipath }
            } else if ctx.target_online {
                UnicastRouteDecision::HomeRelay
            } else {
                UnicastRouteDecision::OfflineMailbox
            }
        }
        TopologyPolicy::Auto | TopologyPolicy::Tree | TopologyPolicy::Hybrid => {
            if ctx.can_direct {
                UnicastRouteDecision::Direct { multipath }
            } else if let Some(hops) = ctx.available_mesh_hops {
                if hops >= 1 && hops <= max_hops {
                    UnicastRouteDecision::MeshMultiHop {
                        hops,
                        min_hops_enforced: 1,
                        multipath,
                    }
                } else if ctx.target_online {
                    UnicastRouteDecision::HomeRelay
                } else {
                    UnicastRouteDecision::OfflineMailbox
                }
            } else if ctx.target_online {
                UnicastRouteDecision::HomeRelay
            } else {
                UnicastRouteDecision::OfflineMailbox
            }
        }
    }
}

/// Inputs required to evaluate a group broadcast overlay topology (`PLAN_v2.1.md` §7.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRouteContext {
    /// Active topology policy.
    pub policy: TopologyPolicy,
    /// Number of currently online devices in the group.
    pub online_device_count: usize,
    /// Number of devices capable of acting as a tree trunk / gateway
    /// (public desktop, plugged-in desktop, or `FullMeshNode`).
    pub trunk_capable_count: usize,
    /// Number of distinct network clusters across which online devices are distributed.
    pub distinct_cluster_count: usize,
    /// Whether the network environment exhibits high packet loss / weak links.
    pub high_loss_or_weak_net: bool,
    /// Whether the group is predominantly battery-powered mobile devices.
    pub mostly_battery_mobile: bool,
}

impl Default for GroupRouteContext {
    fn default() -> Self {
        Self {
            policy: TopologyPolicy::Auto,
            online_device_count: 1,
            trunk_capable_count: 1,
            distinct_cluster_count: 1,
            high_loss_or_weak_net: false,
            mostly_battery_mobile: false,
        }
    }
}

/// Selected group distribution overlay produced by [`decide_group_topology`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GroupRouteDecision {
    /// `<= 8` online devices: 1-hop pairwise Full Mesh.
    FullMesh,
    /// Hybrid: intra-cluster direct/subtree + inter-cluster gateway backbone.
    Hybrid {
        /// Number of clusters connected by the backbone.
        cluster_count: usize,
        /// `true` when gateway count `<= 6` (tree backbone), `false` for mesh backbone.
        use_tree_backbone: bool,
    },
    /// Tree broadcast distribution with Gossip Bloom-filter missing-message repair.
    TreeWithGossip,
    /// Pure-mobile group with no eligible P2P trunk: home node mounts a zero-knowledge virtual root.
    TreeWithVirtualRoot {
        /// Reduced mobile neighbor degree (`2..=3`).
        mobile_degree: u8,
    },
    /// Explicit multi-hop mesh overlay chosen by user policy.
    MeshMultiHop {
        /// Maximum hop limit.
        max_hops: u8,
    },
    /// Direct-only policy on a large group that cannot full-mesh directly falls back to home relay.
    HomeRelayFallback,
}

impl GroupRouteDecision {
    /// Maps this group topology decision to its user-facing [`LinkBadge`].
    #[inline]
    pub const fn badge(&self) -> LinkBadge {
        match *self {
            Self::FullMesh => LinkBadge::Direct,
            Self::Hybrid { .. } => LinkBadge::Hybrid,
            Self::TreeWithGossip | Self::TreeWithVirtualRoot { .. } => LinkBadge::Tree,
            Self::MeshMultiHop { max_hops } => LinkBadge::Mesh(max_hops),
            Self::HomeRelayFallback => LinkBadge::HomeRelay,
        }
    }
}

/// Runs the complete `PLAN_v2.1.md` §7.4.3 group topology decision engine.
pub fn decide_group_topology(ctx: GroupRouteContext) -> GroupRouteDecision {
    match ctx.policy {
        TopologyPolicy::Tree => {
            if ctx.trunk_capable_count == 0 {
                GroupRouteDecision::TreeWithVirtualRoot {
                    mobile_degree: VIRTUAL_ROOT_MOBILE_DEGREE,
                }
            } else {
                GroupRouteDecision::TreeWithGossip
            }
        }
        TopologyPolicy::Hybrid => {
            if ctx.trunk_capable_count == 0 {
                GroupRouteDecision::TreeWithVirtualRoot {
                    mobile_degree: VIRTUAL_ROOT_MOBILE_DEGREE,
                }
            } else {
                let clusters = ctx.distinct_cluster_count.max(1);
                GroupRouteDecision::Hybrid {
                    cluster_count: clusters,
                    use_tree_backbone: clusters <= TREE_BACKBONE_MAX_CLUSTERS,
                }
            }
        }
        TopologyPolicy::MeshMultiHop { max_hops } => {
            if ctx.online_device_count <= FULL_MESH_MAX_DEVICES {
                GroupRouteDecision::FullMesh
            } else {
                GroupRouteDecision::MeshMultiHop {
                    max_hops: max_hops.clamp(1, MAX_HOP_LIMIT),
                }
            }
        }
        TopologyPolicy::PreferDirect => {
            if ctx.online_device_count <= FULL_MESH_MAX_DEVICES {
                GroupRouteDecision::FullMesh
            } else {
                GroupRouteDecision::HomeRelayFallback
            }
        }
        TopologyPolicy::Auto => {
            if ctx.online_device_count <= FULL_MESH_MAX_DEVICES {
                return GroupRouteDecision::FullMesh;
            }
            if ctx.trunk_capable_count == 0 {
                return GroupRouteDecision::TreeWithVirtualRoot {
                    mobile_degree: VIRTUAL_ROOT_MOBILE_DEGREE,
                };
            }
            // High-loss weak network or predominantly battery mobile devices favor pure Tree + Gossip
            // to minimize routing control overhead and keep leaves at 1 uplink.
            if ctx.distinct_cluster_count >= 2
                && !ctx.high_loss_or_weak_net
                && !ctx.mostly_battery_mobile
            {
                GroupRouteDecision::Hybrid {
                    cluster_count: ctx.distinct_cluster_count,
                    use_tree_backbone: ctx.distinct_cluster_count <= TREE_BACKBONE_MAX_CLUSTERS,
                }
            } else {
                GroupRouteDecision::TreeWithGossip
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct UnicastCase {
        name: &'static str,
        ctx: UnicastRouteContext,
        expected: UnicastRouteDecision,
        expected_badge: LinkBadge,
    }

    #[test]
    fn unicast_policy_decision_table_covers_all_plan_7_4_3_branches() {
        let cases = [
            UnicastCase {
                name: "auto direct 1-hop when LAN/IPv6/punch succeeds",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::Auto,
                    can_direct: true,
                    ..Default::default()
                },
                expected: UnicastRouteDecision::Direct { multipath: false },
                expected_badge: LinkBadge::Direct,
            },
            UnicastCase {
                name: "auto IP-shield forces mesh >= 2 hops even when direct is possible",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::Auto,
                    can_direct: true,
                    ip_shield_enabled: true,
                    available_mesh_hops: Some(1),
                    available_privacy_mesh_hops: Some(2),
                    ..Default::default()
                },
                expected: UnicastRouteDecision::MeshMultiHop {
                    hops: 2,
                    min_hops_enforced: 2,
                    multipath: false,
                },
                expected_badge: LinkBadge::Mesh(2),
            },
            UnicastCase {
                name: "auto IP-shield rejects 1-hop mesh and falls back to home relay when online",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::Auto,
                    can_direct: true,
                    ip_shield_enabled: true,
                    available_mesh_hops: Some(1),
                    available_privacy_mesh_hops: None,
                    target_online: true,
                    ..Default::default()
                },
                expected: UnicastRouteDecision::HomeRelay,
                expected_badge: LinkBadge::HomeRelay,
            },
            UnicastCase {
                name: "auto IP-shield falls back to offline mailbox when offline",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::Auto,
                    can_direct: false,
                    ip_shield_enabled: true,
                    available_mesh_hops: None,
                    target_online: false,
                    ..Default::default()
                },
                expected: UnicastRouteDecision::OfflineMailbox,
                expected_badge: LinkBadge::OfflineMailbox,
            },
            UnicastCase {
                name: "auto mesh within default max_hops (<= 4)",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::Auto,
                    can_direct: false,
                    available_mesh_hops: Some(3),
                    ..Default::default()
                },
                expected: UnicastRouteDecision::MeshMultiHop {
                    hops: 3,
                    min_hops_enforced: 1,
                    multipath: false,
                },
                expected_badge: LinkBadge::Mesh(3),
            },
            UnicastCase {
                name: "auto mesh exceeding default max_hops falls back to home relay",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::Auto,
                    can_direct: false,
                    available_mesh_hops: Some(5),
                    target_online: true,
                    ..Default::default()
                },
                expected: UnicastRouteDecision::HomeRelay,
                expected_badge: LinkBadge::HomeRelay,
            },
            UnicastCase {
                name: "auto no mesh and target offline -> offline mailbox",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::Auto,
                    can_direct: false,
                    available_mesh_hops: None,
                    target_online: false,
                    ..Default::default()
                },
                expected: UnicastRouteDecision::OfflineMailbox,
                expected_badge: LinkBadge::OfflineMailbox,
            },
            UnicastCase {
                name: "realtime AV constrains mesh to <= 2 hops",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::Auto,
                    can_direct: false,
                    available_mesh_hops: Some(3),
                    is_realtime_av: true,
                    target_online: true,
                    ..Default::default()
                },
                expected: UnicastRouteDecision::HomeRelay,
                expected_badge: LinkBadge::HomeRelay,
            },
            UnicastCase {
                name: "realtime AV allows 2-hop mesh",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::Auto,
                    can_direct: false,
                    available_mesh_hops: Some(2),
                    is_realtime_av: true,
                    ..Default::default()
                },
                expected: UnicastRouteDecision::MeshMultiHop {
                    hops: 2,
                    min_hops_enforced: 1,
                    multipath: false,
                },
                expected_badge: LinkBadge::Mesh(2),
            },
            UnicastCase {
                name: "large file transfer enables multipath when >= 2 paths exist",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::Auto,
                    can_direct: false,
                    available_mesh_hops: Some(2),
                    is_large_file_transfer: true,
                    available_multipath_count: 3,
                    ..Default::default()
                },
                expected: UnicastRouteDecision::MeshMultiHop {
                    hops: 2,
                    min_hops_enforced: 1,
                    multipath: true,
                },
                expected_badge: LinkBadge::Mesh(2),
            },
            UnicastCase {
                name: "PreferDirect uses direct when available",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::PreferDirect,
                    can_direct: true,
                    available_mesh_hops: Some(2),
                    ..Default::default()
                },
                expected: UnicastRouteDecision::Direct { multipath: false },
                expected_badge: LinkBadge::Direct,
            },
            UnicastCase {
                name: "PreferDirect skips third-party mesh and goes to HomeRelay",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::PreferDirect,
                    can_direct: false,
                    available_mesh_hops: Some(2),
                    target_online: true,
                    ..Default::default()
                },
                expected: UnicastRouteDecision::HomeRelay,
                expected_badge: LinkBadge::HomeRelay,
            },
            UnicastCase {
                name: "PreferDirect with IP-shield refuses direct and skips third-party mesh",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::PreferDirect,
                    can_direct: true,
                    ip_shield_enabled: true,
                    available_privacy_mesh_hops: Some(2),
                    target_online: true,
                    ..Default::default()
                },
                expected: UnicastRouteDecision::HomeRelay,
                expected_badge: LinkBadge::HomeRelay,
            },
            UnicastCase {
                name: "MeshMultiHop prefers mesh even if direct is available, up to max_hops 6",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::MeshMultiHop { max_hops: 6 },
                    can_direct: true,
                    available_mesh_hops: Some(5),
                    ..Default::default()
                },
                expected: UnicastRouteDecision::MeshMultiHop {
                    hops: 5,
                    min_hops_enforced: 1,
                    multipath: false,
                },
                expected_badge: LinkBadge::Mesh(5),
            },
            UnicastCase {
                name: "MeshMultiHop clamps max_hops to MAX_HOP_LIMIT (8)",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::MeshMultiHop { max_hops: 20 },
                    can_direct: false,
                    available_mesh_hops: Some(8),
                    ..Default::default()
                },
                expected: UnicastRouteDecision::MeshMultiHop {
                    hops: 8,
                    min_hops_enforced: 1,
                    multipath: false,
                },
                expected_badge: LinkBadge::Mesh(8),
            },
            UnicastCase {
                name: "MeshMultiHop rejects > 8 hops even if user requested 20",
                ctx: UnicastRouteContext {
                    policy: TopologyPolicy::MeshMultiHop { max_hops: 20 },
                    can_direct: false,
                    available_mesh_hops: Some(9),
                    target_online: true,
                    ..Default::default()
                },
                expected: UnicastRouteDecision::HomeRelay,
                expected_badge: LinkBadge::HomeRelay,
            },
        ];

        for case in cases {
            let actual = decide_unicast_route(case.ctx);
            assert_eq!(actual, case.expected, "failed case: {}", case.name);
            assert_eq!(
                actual.badge(),
                case.expected_badge,
                "badge mismatch for case: {}",
                case.name
            );
        }
    }

    struct GroupCase {
        name: &'static str,
        ctx: GroupRouteContext,
        expected: GroupRouteDecision,
        expected_badge: LinkBadge,
    }

    #[test]
    fn group_policy_decision_table_covers_all_plan_7_4_3_branches() {
        let cases = [
            GroupCase {
                name: "auto <= 8 devices -> FullMesh",
                ctx: GroupRouteContext {
                    policy: TopologyPolicy::Auto,
                    online_device_count: 8,
                    trunk_capable_count: 0,
                    distinct_cluster_count: 3,
                    ..Default::default()
                },
                expected: GroupRouteDecision::FullMesh,
                expected_badge: LinkBadge::Direct,
            },
            GroupCase {
                name: "auto >= 9 devices, multi-cluster (<= 6), trunk capable -> Hybrid tree backbone",
                ctx: GroupRouteContext {
                    policy: TopologyPolicy::Auto,
                    online_device_count: 40,
                    trunk_capable_count: 4,
                    distinct_cluster_count: 4,
                    ..Default::default()
                },
                expected: GroupRouteDecision::Hybrid {
                    cluster_count: 4,
                    use_tree_backbone: true,
                },
                expected_badge: LinkBadge::Hybrid,
            },
            GroupCase {
                name: "auto >= 9 devices, multi-cluster (> 6), trunk capable -> Hybrid mesh backbone",
                ctx: GroupRouteContext {
                    policy: TopologyPolicy::Auto,
                    online_device_count: 120,
                    trunk_capable_count: 10,
                    distinct_cluster_count: 8,
                    ..Default::default()
                },
                expected: GroupRouteDecision::Hybrid {
                    cluster_count: 8,
                    use_tree_backbone: false,
                },
                expected_badge: LinkBadge::Hybrid,
            },
            GroupCase {
                name: "auto >= 9 devices, concentrated in 1 cluster -> Tree + Gossip",
                ctx: GroupRouteContext {
                    policy: TopologyPolicy::Auto,
                    online_device_count: 30,
                    trunk_capable_count: 2,
                    distinct_cluster_count: 1,
                    ..Default::default()
                },
                expected: GroupRouteDecision::TreeWithGossip,
                expected_badge: LinkBadge::Tree,
            },
            GroupCase {
                name: "auto >= 9 devices, weak network biases toward Tree + Gossip",
                ctx: GroupRouteContext {
                    policy: TopologyPolicy::Auto,
                    online_device_count: 30,
                    trunk_capable_count: 3,
                    distinct_cluster_count: 3,
                    high_loss_or_weak_net: true,
                    ..Default::default()
                },
                expected: GroupRouteDecision::TreeWithGossip,
                expected_badge: LinkBadge::Tree,
            },
            GroupCase {
                name: "auto >= 9 devices, mostly battery mobile biases toward Tree + Gossip",
                ctx: GroupRouteContext {
                    policy: TopologyPolicy::Auto,
                    online_device_count: 25,
                    trunk_capable_count: 2,
                    distinct_cluster_count: 3,
                    mostly_battery_mobile: true,
                    ..Default::default()
                },
                expected: GroupRouteDecision::TreeWithGossip,
                expected_badge: LinkBadge::Tree,
            },
            GroupCase {
                name: "auto >= 9 pure-mobile group (0 trunks) -> TreeWithVirtualRoot",
                ctx: GroupRouteContext {
                    policy: TopologyPolicy::Auto,
                    online_device_count: 15,
                    trunk_capable_count: 0,
                    distinct_cluster_count: 3,
                    mostly_battery_mobile: true,
                    ..Default::default()
                },
                expected: GroupRouteDecision::TreeWithVirtualRoot { mobile_degree: 2 },
                expected_badge: LinkBadge::Tree,
            },
            GroupCase {
                name: "explicit Tree policy forces TreeWithGossip even for <= 8 devices",
                ctx: GroupRouteContext {
                    policy: TopologyPolicy::Tree,
                    online_device_count: 5,
                    trunk_capable_count: 1,
                    distinct_cluster_count: 1,
                    ..Default::default()
                },
                expected: GroupRouteDecision::TreeWithGossip,
                expected_badge: LinkBadge::Tree,
            },
            GroupCase {
                name: "explicit Tree policy with 0 trunks uses VirtualRoot",
                ctx: GroupRouteContext {
                    policy: TopologyPolicy::Tree,
                    online_device_count: 12,
                    trunk_capable_count: 0,
                    distinct_cluster_count: 1,
                    ..Default::default()
                },
                expected: GroupRouteDecision::TreeWithVirtualRoot { mobile_degree: 2 },
                expected_badge: LinkBadge::Tree,
            },
            GroupCase {
                name: "explicit Hybrid policy forces Hybrid even for <= 8 devices",
                ctx: GroupRouteContext {
                    policy: TopologyPolicy::Hybrid,
                    online_device_count: 6,
                    trunk_capable_count: 2,
                    distinct_cluster_count: 2,
                    ..Default::default()
                },
                expected: GroupRouteDecision::Hybrid {
                    cluster_count: 2,
                    use_tree_backbone: true,
                },
                expected_badge: LinkBadge::Hybrid,
            },
            GroupCase {
                name: "explicit MeshMultiHop policy for > 8 devices",
                ctx: GroupRouteContext {
                    policy: TopologyPolicy::MeshMultiHop { max_hops: 5 },
                    online_device_count: 20,
                    trunk_capable_count: 4,
                    distinct_cluster_count: 2,
                    ..Default::default()
                },
                expected: GroupRouteDecision::MeshMultiHop { max_hops: 5 },
                expected_badge: LinkBadge::Mesh(5),
            },
            GroupCase {
                name: "explicit PreferDirect policy falls back to HomeRelay on > 8 devices",
                ctx: GroupRouteContext {
                    policy: TopologyPolicy::PreferDirect,
                    online_device_count: 12,
                    trunk_capable_count: 2,
                    distinct_cluster_count: 2,
                    ..Default::default()
                },
                expected: GroupRouteDecision::HomeRelayFallback,
                expected_badge: LinkBadge::HomeRelay,
            },
        ];

        for case in cases {
            let actual = decide_group_topology(case.ctx);
            assert_eq!(actual, case.expected, "failed case: {}", case.name);
            assert_eq!(
                actual.badge(),
                case.expected_badge,
                "badge mismatch for case: {}",
                case.name
            );
        }
    }
}
