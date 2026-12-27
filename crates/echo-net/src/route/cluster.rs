//! Cluster formation, Gateway (GW) / Backup Gateway (BGW) election, intra-cluster switching,
//! inter-cluster backbone selection, and fast GW->BGW failover (`ClusterManager`, WP-9D,
//! `PLAN_v2.1.md` §7.4.2, `CPHelp.md` §5.6).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use echo_proto::models::ClusterElect;
use serde::{Deserialize, Serialize};

use crate::error::NetError;
use crate::route::policy::{FULL_MESH_MAX_DEVICES, TREE_BACKBONE_MAX_CLUSTERS};
use crate::route::tree::compare_root_candidate;
use crate::route::{LinkBadge, RouteSecurityGuard};

/// Pairwise RTT threshold (ms) below which two peers are grouped into the same cluster (`CPHelp.md` §5.6).
pub const CLUSTER_RTT_THRESHOLD_MS: u32 = 20;

/// Canonical signing payload for [`ClusterElect`].
pub fn canonical_cluster_elect_bytes(elect: &ClusterElect) -> Vec<u8> {
    let mut buf = Vec::with_capacity(80);
    buf.extend_from_slice(b"ECHO-v2.1-CLUSTER-ELECT");
    buf.extend_from_slice(&(elect.cluster_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(elect.cluster_id.as_bytes());
    buf.extend_from_slice(&(elect.candidate_device_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(elect.candidate_device_id.as_bytes());
    buf.extend_from_slice(&elect.capability_score.to_be_bytes());
    buf.extend_from_slice(&elect.term.to_be_bytes());
    buf
}

/// Device metadata used by [`ClusterManager`] to group peers into clusters and elect gateways.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterPeerInfo {
    /// Peer device identifier.
    pub device_id: String,
    /// Capability score computed via [`crate::route::tree::compute_capability_score`].
    pub capability_score: u32,
    /// Optional mDNS local domain / LAN label.
    pub mdns_domain: Option<String>,
    /// Optional global IPv6 `/64` prefix.
    pub ipv6_prefix_64: Option<[u8; 8]>,
}

/// Intra-cluster communication topology (`CPHelp.md` §5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IntraClusterTopology {
    /// `<= 8` devices in cluster: 1-hop pairwise full mesh.
    FullMesh,
    /// `> 8` devices in cluster: local spanning subtree rooted at the cluster GW.
    LocalSubtree,
}

/// Inter-cluster gateway backbone topology (`CPHelp.md` §5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InterClusterBackbone {
    /// `<= 6` gateways with stable links: efficient spanning tree backbone.
    TreeBackbone,
    /// `> 6` gateways or unstable links: redundant Babel mesh backbone.
    MeshBackbone,
}

/// State of a single discovered cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterInfo {
    /// Deterministic cluster identifier.
    pub cluster_id: String,
    /// Sorted list of member device IDs belonging to this cluster.
    pub members: Vec<String>,
    /// Elected primary Gateway (GW) device ID.
    pub gateway_id: String,
    /// Elected Backup Gateway (BGW) device ID, if at least 2 members exist.
    pub backup_gateway_id: Option<String>,
    /// Election term incremented on each gateway failover.
    pub term: u64,
    /// Intra-cluster topology (`FullMesh` if `<= 8`, `LocalSubtree` if `> 8`).
    pub intra_topology: IntraClusterTopology,
}

/// Result of routing between two devices across the hybrid cluster fabric.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HybridRoutePlan {
    /// Both endpoints are inside the same cluster (local switching).
    IntraCluster {
        /// Shared cluster ID.
        cluster_id: String,
        /// Local switching mode (`FullMesh` direct or `LocalSubtree`).
        topology: IntraClusterTopology,
        /// User-facing link badge (`Direct` for FullMesh, `Tree` for LocalSubtree).
        badge: LinkBadge,
    },
    /// Endpoints reside in different clusters: source -> src GW -> backbone -> dst GW -> target.
    InterCluster {
        /// Source cluster identifier.
        src_cluster_id: String,
        /// Source cluster active gateway.
        src_gateway: String,
        /// Selected inter-cluster backbone mode.
        backbone: InterClusterBackbone,
        /// Destination cluster identifier.
        dst_cluster_id: String,
        /// Destination cluster active gateway.
        dst_gateway: String,
        /// User-facing link badge (`Hybrid`).
        badge: LinkBadge,
    },
}

/// Manages cluster discovery, GW/BGW election, inter-cluster backbone selection, and fast failover.
#[derive(Debug, Clone, Default)]
pub struct ClusterManager {
    peers: BTreeMap<String, ClusterPeerInfo>,
    /// Symmetric pairwise RTT measurements keyed by `(min_id, max_id)`.
    pairwise_rtt_ms: BTreeMap<(String, String), u32>,
    clusters: BTreeMap<String, ClusterInfo>,
    device_to_cluster: BTreeMap<String, String>,
    backbone_links_stable: bool,
}

impl ClusterManager {
    /// Creates a new [`ClusterManager`] with `backbone_links_stable` defaulting to `true`.
    pub fn new() -> Self {
        Self {
            peers: BTreeMap::new(),
            pairwise_rtt_ms: BTreeMap::new(),
            clusters: BTreeMap::new(),
            device_to_cluster: BTreeMap::new(),
            backbone_links_stable: true,
        }
    }

    /// Sets whether inter-cluster backbone links are currently considered stable.
    pub fn set_backbone_stability(&mut self, stable: bool) {
        self.backbone_links_stable = stable;
    }

    /// Registers or updates a peer in the cluster membership pool.
    pub fn upsert_peer(&mut self, peer: ClusterPeerInfo) {
        self.peers.insert(peer.device_id.clone(), peer);
    }

    /// Records a pairwise RTT observation (ms) between two devices.
    pub fn record_pairwise_rtt(&mut self, a: &str, b: &str, rtt_ms: u32) {
        if a == b {
            return;
        }
        let key = if a < b {
            (a.to_owned(), b.to_owned())
        } else {
            (b.to_owned(), a.to_owned())
        };
        self.pairwise_rtt_ms.insert(key, rtt_ms);
    }

    /// Recomputes connected cluster components from mDNS domain, IPv6 `/64` prefix, and
    /// pairwise RTT `< 20ms`, then elects GW and BGW per cluster.
    pub fn recompute_clusters(&mut self) {
        let prev_terms: BTreeMap<String, u64> = self
            .clusters
            .iter()
            .map(|(cid, info)| (cid.clone(), info.term))
            .collect();

        self.clusters.clear();
        self.device_to_cluster.clear();

        let peer_list: Vec<&ClusterPeerInfo> = self.peers.values().collect();
        let n = peer_list.len();
        if n == 0 {
            return;
        }

        // Disjoint-set union (Union-Find) over peer indices `0..n`.
        let mut parent: Vec<usize> = (0..n).collect();

        for i in 0..n {
            for j in (i + 1)..n {
                if self.same_cluster_criteria(peer_list[i], peer_list[j]) {
                    dsu_union(&mut parent, i, j);
                }
            }
        }

        let mut groups: BTreeMap<usize, Vec<&ClusterPeerInfo>> = BTreeMap::new();
        for (idx, peer) in peer_list.iter().enumerate() {
            let root = dsu_find(&mut parent, idx);
            groups.entry(root).or_default().push(*peer);
        }

        for mut members in groups.into_values() {
            members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
            let cluster_id = derive_cluster_id(&members);
            let term = prev_terms.get(&cluster_id).copied().unwrap_or(1);

            let (gw_id, bgw_id) = elect_gw_and_bgw(&members);
            let intra_topology = if members.len() <= FULL_MESH_MAX_DEVICES {
                IntraClusterTopology::FullMesh
            } else {
                IntraClusterTopology::LocalSubtree
            };

            let member_ids: Vec<String> = members.iter().map(|m| m.device_id.clone()).collect();
            for mid in &member_ids {
                self.device_to_cluster
                    .insert(mid.clone(), cluster_id.clone());
            }

            self.clusters.insert(
                cluster_id.clone(),
                ClusterInfo {
                    cluster_id,
                    members: member_ids,
                    gateway_id: gw_id,
                    backup_gateway_id: bgw_id,
                    term,
                    intra_topology,
                },
            );
        }
    }

    /// Returns all currently formed clusters keyed by `cluster_id`.
    #[inline]
    pub fn clusters(&self) -> &BTreeMap<String, ClusterInfo> {
        &self.clusters
    }

    /// Looks up the [`ClusterInfo`] containing `device_id`.
    pub fn cluster_of(&self, device_id: &str) -> Option<&ClusterInfo> {
        self.device_to_cluster
            .get(device_id)
            .and_then(|cid| self.clusters.get(cid))
    }

    /// Returns the list of all active cluster Gateway (GW) device IDs.
    pub fn active_gateways(&self) -> Vec<String> {
        self.clusters
            .values()
            .map(|c| c.gateway_id.clone())
            .collect()
    }

    /// Selects the inter-cluster backbone mode (`CPHelp.md` §5.6):
    /// `<= 6` gateways with stable links -> [`InterClusterBackbone::TreeBackbone`],
    /// otherwise -> [`InterClusterBackbone::MeshBackbone`].
    pub fn select_inter_cluster_backbone(&self) -> InterClusterBackbone {
        if self.clusters.len() <= TREE_BACKBONE_MAX_CLUSTERS && self.backbone_links_stable {
            InterClusterBackbone::TreeBackbone
        } else {
            InterClusterBackbone::MeshBackbone
        }
    }

    /// Builds an unsigned [`ClusterElect`] announcement for the elected GW of `cluster_id`.
    pub fn build_cluster_elect(&self, cluster_id: &str) -> Option<ClusterElect> {
        let cluster = self.clusters.get(cluster_id)?;
        let score = self
            .peers
            .get(&cluster.gateway_id)
            .map_or(0, |p| p.capability_score);
        Some(ClusterElect {
            cluster_id: cluster.cluster_id.clone(),
            candidate_device_id: cluster.gateway_id.clone(),
            capability_score: score,
            term: cluster.term,
            signature: Vec::new(),
        })
    }

    /// Processes a signed [`ClusterElect`] announcement after verifying trust domain,
    /// rate limit, and signature via `guard`.
    ///
    /// Updates the cluster's active GW if the announcement carries a higher `term`, or the
    /// same `term` with a strictly superior candidate score/tie-break.
    pub fn handle_cluster_elect(
        &mut self,
        elect: &ClusterElect,
        now_ms: u64,
        guard: &mut RouteSecurityGuard,
    ) -> Result<bool, NetError> {
        let canonical = canonical_cluster_elect_bytes(elect);
        guard.verify_control_message(
            &elect.candidate_device_id,
            &canonical,
            &elect.signature,
            now_ms,
        )?;

        let Some(cluster) = self.clusters.get_mut(&elect.cluster_id) else {
            return Err(NetError::InvalidArg(format!(
                "unknown cluster_id {}",
                elect.cluster_id
            )));
        };
        if !cluster.members.iter().any(|m| m == &elect.candidate_device_id) {
            return Err(NetError::UntrustedRoute(format!(
                "ClusterElect candidate {} is not a member of cluster {}",
                elect.candidate_device_id, elect.cluster_id
            )));
        }

        if elect.term < cluster.term {
            return Ok(false);
        }

        let current_gw_score = self
            .peers
            .get(&cluster.gateway_id)
            .map_or(0, |p| p.capability_score);

        let adopt = if elect.term > cluster.term {
            true
        } else {
            compare_root_candidate(
                elect.capability_score,
                &elect.candidate_device_id,
                current_gw_score,
                &cluster.gateway_id,
            ) == Ordering::Greater
        };

        if adopt {
            let old_gw = cluster.gateway_id.clone();
            cluster.term = elect.term;
            cluster.gateway_id = elect.candidate_device_id.clone();
            if old_gw != elect.candidate_device_id {
                cluster.backup_gateway_id = Some(old_gw);
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Handles sudden disconnect of a cluster's active GW (`gw_device_id`):
    /// removes the failed GW, immediately promotes BGW -> GW, increments `term`, elects a new
    /// BGW from remaining cluster members, and returns an unsigned [`ClusterElect`] for the new GW.
    pub fn on_gateway_disconnected(
        &mut self,
        cluster_id: &str,
        gw_device_id: &str,
    ) -> Option<ClusterElect> {
        self.peers.remove(gw_device_id);
        self.device_to_cluster.remove(gw_device_id);
        self.pairwise_rtt_ms
            .retain(|(a, b), _| a != gw_device_id && b != gw_device_id);

        let cluster = self.clusters.get_mut(cluster_id)?;
        cluster.members.retain(|m| m != gw_device_id);

        if cluster.members.is_empty() {
            self.clusters.remove(cluster_id);
            return None;
        }

        cluster.intra_topology = if cluster.members.len() <= FULL_MESH_MAX_DEVICES {
            IntraClusterTopology::FullMesh
        } else {
            IntraClusterTopology::LocalSubtree
        };

        // Immediately promote BGW if it is still a live member; otherwise pick top remaining peer.
        let promoted_gw = cluster
            .backup_gateway_id
            .clone()
            .filter(|bgw| bgw != gw_device_id && cluster.members.iter().any(|m| m == bgw))
            .unwrap_or_else(|| {
                let remaining: Vec<&ClusterPeerInfo> = cluster
                    .members
                    .iter()
                    .filter_map(|id| self.peers.get(id))
                    .collect();
                elect_gw_and_bgw(&remaining).0
            });

        // Elect next BGW from remaining members excluding `promoted_gw`.
        let next_bgw = cluster
            .members
            .iter()
            .filter(|id| id.as_str() != promoted_gw.as_str())
            .filter_map(|id| self.peers.get(id))
            .max_by(|a, b| {
                compare_root_candidate(
                    a.capability_score,
                    &a.device_id,
                    b.capability_score,
                    &b.device_id,
                )
            })
            .map(|p| p.device_id.clone());

        cluster.gateway_id = promoted_gw.clone();
        cluster.backup_gateway_id = next_bgw;
        cluster.term = cluster.term.saturating_add(1);

        let score = self
            .peers
            .get(&promoted_gw)
            .map_or(0, |p| p.capability_score);

        Some(ClusterElect {
            cluster_id: cluster.cluster_id.clone(),
            candidate_device_id: promoted_gw,
            capability_score: score,
            term: cluster.term,
            signature: Vec::new(),
        })
    }

    /// Plans a hybrid route between `src_device` and `dst_device`.
    pub fn plan_hybrid_route(
        &self,
        src_device: &str,
        dst_device: &str,
    ) -> Result<HybridRoutePlan, NetError> {
        let src_cluster = self.cluster_of(src_device).ok_or_else(|| {
            NetError::NoRoute(format!("source device {src_device} not in any cluster"))
        })?;
        let dst_cluster = self.cluster_of(dst_device).ok_or_else(|| {
            NetError::NoRoute(format!("destination device {dst_device} not in any cluster"))
        })?;

        if src_cluster.cluster_id == dst_cluster.cluster_id {
            let badge = match src_cluster.intra_topology {
                IntraClusterTopology::FullMesh => LinkBadge::Direct,
                IntraClusterTopology::LocalSubtree => LinkBadge::Tree,
            };
            return Ok(HybridRoutePlan::IntraCluster {
                cluster_id: src_cluster.cluster_id.clone(),
                topology: src_cluster.intra_topology,
                badge,
            });
        }

        let backbone = self.select_inter_cluster_backbone();
        Ok(HybridRoutePlan::InterCluster {
            src_cluster_id: src_cluster.cluster_id.clone(),
            src_gateway: src_cluster.gateway_id.clone(),
            backbone,
            dst_cluster_id: dst_cluster.cluster_id.clone(),
            dst_gateway: dst_cluster.gateway_id.clone(),
            badge: LinkBadge::Hybrid,
        })
    }

    fn same_cluster_criteria(&self, a: &ClusterPeerInfo, b: &ClusterPeerInfo) -> bool {
        // 1. Same non-empty mDNS domain
        if let (Some(da), Some(db)) = (&a.mdns_domain, &b.mdns_domain) {
            if !da.is_empty() && da == db {
                return true;
            }
        }
        // 2. Same IPv6 /64 prefix
        if let (Some(pa), Some(pb)) = (a.ipv6_prefix_64, b.ipv6_prefix_64) {
            if pa == pb {
                return true;
            }
        }
        // 3. Pairwise RTT < 20ms
        let key = if a.device_id < b.device_id {
            (a.device_id.clone(), b.device_id.clone())
        } else {
            (b.device_id.clone(), a.device_id.clone())
        };
        self.pairwise_rtt_ms
            .get(&key)
            .is_some_and(|&rtt| rtt < CLUSTER_RTT_THRESHOLD_MS)
    }
}

fn dsu_find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

fn dsu_union(parent: &mut [usize], a: usize, b: usize) {
    let ra = dsu_find(parent, a);
    let rb = dsu_find(parent, b);
    if ra != rb {
        if ra < rb {
            parent[rb] = ra;
        } else {
            parent[ra] = rb;
        }
    }
}

fn derive_cluster_id(sorted_members: &[&ClusterPeerInfo]) -> String {
    // Prefer a shared mDNS domain if all members share it; else hash sorted member list or IPv6 prefix.
    let domains: BTreeSet<&str> = sorted_members
        .iter()
        .filter_map(|m| m.mdns_domain.as_deref())
        .filter(|d| !d.is_empty())
        .collect();
    if domains.len() == 1 {
        if let Some(&dom) = domains.iter().next() {
            return format!("cluster-mdns-{dom}");
        }
    }
    let prefixes: BTreeSet<[u8; 8]> = sorted_members
        .iter()
        .filter_map(|m| m.ipv6_prefix_64)
        .collect();
    if prefixes.len() == 1 {
        if let Some(p) = prefixes.iter().next() {
            return format!(
                "cluster-v6-{:02x}{:02x}{:02x}{:02x}",
                p[0], p[1], p[2], p[3]
            );
        }
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ECHO-v2.1-CLUSTER-ID");
    for m in sorted_members {
        hasher.update(m.device_id.as_bytes());
        hasher.update(b"|");
    }
    let hex = hasher.finalize().to_hex();
    format!("cluster-rtt-{}", &hex[..12])
}

fn elect_gw_and_bgw(members: &[&ClusterPeerInfo]) -> (String, Option<String>) {
    let mut ranked: Vec<&ClusterPeerInfo> = members.to_vec();
    ranked.sort_by(|a, b| {
        // Descending order: highest capability_score first, tie-break by smaller BLAKE3(device_id).
        compare_root_candidate(
            b.capability_score,
            &b.device_id,
            a.capability_score,
            &a.device_id,
        )
    });
    let gw = ranked
        .first()
        .map_or_else(String::new, |p| p.device_id.clone());
    let bgw = ranked.get(1).map(|p| p.device_id.clone());
    (gw, bgw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::{sign_announcement_blake3, KeyedBlake3Verifier, TrustDomain};

    #[test]
    fn multi_cluster_hybrid_topology_and_gw_to_bgw_failover() {
        let mut mgr = ClusterManager::new();

        // Cluster 1: Home LAN (mDNS "home.local"), 4 devices (<= 8 -> FullMesh)
        mgr.upsert_peer(ClusterPeerInfo {
            device_id: "home-desktop-gw".into(),
            capability_score: 110,
            mdns_domain: Some("home.local".into()),
            ipv6_prefix_64: None,
        });
        mgr.upsert_peer(ClusterPeerInfo {
            device_id: "home-laptop-bgw".into(),
            capability_score: 85,
            mdns_domain: Some("home.local".into()),
            ipv6_prefix_64: None,
        });
        mgr.upsert_peer(ClusterPeerInfo {
            device_id: "home-phone-1".into(),
            capability_score: 0,
            mdns_domain: Some("home.local".into()),
            ipv6_prefix_64: None,
        });
        mgr.upsert_peer(ClusterPeerInfo {
            device_id: "home-tablet-1".into(),
            capability_score: 0,
            mdns_domain: Some("home.local".into()),
            ipv6_prefix_64: None,
        });

        // Cluster 2: Office IPv6 /64, 10 devices (> 8 -> LocalSubtree)
        let office_prefix = [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02];
        for i in 0..10 {
            mgr.upsert_peer(ClusterPeerInfo {
                device_id: format!("office-dev-{i:02}"),
                capability_score: match i {
                    0 => 100,
                    1 => 80,
                    _ => 20,
                },
                mdns_domain: None,
                ipv6_prefix_64: Some(office_prefix),
            });
        }

        // Cluster 3: Low-RTT metro cluster (pairwise RTT < 20ms), 3 devices (<= 8 -> FullMesh)
        mgr.upsert_peer(ClusterPeerInfo {
            device_id: "metro-node-a".into(),
            capability_score: 90,
            mdns_domain: None,
            ipv6_prefix_64: None,
        });
        mgr.upsert_peer(ClusterPeerInfo {
            device_id: "metro-node-b".into(),
            capability_score: 70,
            mdns_domain: None,
            ipv6_prefix_64: None,
        });
        mgr.upsert_peer(ClusterPeerInfo {
            device_id: "metro-node-c".into(),
            capability_score: 0,
            mdns_domain: None,
            ipv6_prefix_64: None,
        });
        mgr.record_pairwise_rtt("metro-node-a", "metro-node-b", 12);
        mgr.record_pairwise_rtt("metro-node-b", "metro-node-c", 15);
        // Cross-cluster RTT >= 20ms does NOT merge clusters
        mgr.record_pairwise_rtt("home-desktop-gw", "metro-node-a", 45);

        mgr.recompute_clusters();
        assert_eq!(mgr.clusters().len(), 3);

        // Verify Cluster 1 (FullMesh, GW = home-desktop-gw, BGW = home-laptop-bgw)
        let home_c = mgr.cluster_of("home-phone-1").cloned();
        assert!(home_c.is_some());
        if let Some(hc) = &home_c {
            assert_eq!(hc.intra_topology, IntraClusterTopology::FullMesh);
            assert_eq!(hc.gateway_id, "home-desktop-gw");
            assert_eq!(hc.backup_gateway_id.as_deref(), Some("home-laptop-bgw"));
        }

        // Verify Cluster 2 (LocalSubtree for 10 devices, GW = office-dev-00, BGW = office-dev-01)
        let office_c = mgr.cluster_of("office-dev-05").cloned();
        assert!(office_c.is_some());
        if let Some(oc) = &office_c {
            assert_eq!(oc.intra_topology, IntraClusterTopology::LocalSubtree);
            assert_eq!(oc.gateway_id, "office-dev-00");
            assert_eq!(oc.backup_gateway_id.as_deref(), Some("office-dev-01"));
        }

        // Verify Inter-cluster backbone: 3 stable GWs (<= 6) -> TreeBackbone
        assert_eq!(
            mgr.select_inter_cluster_backbone(),
            InterClusterBackbone::TreeBackbone
        );

        // Intra-cluster route (home-phone-1 -> home-tablet-1) -> Direct FullMesh
        let intra = mgr.plan_hybrid_route("home-phone-1", "home-tablet-1").ok();
        assert!(matches!(
            intra,
            Some(HybridRoutePlan::IntraCluster {
                topology: IntraClusterTopology::FullMesh,
                badge: LinkBadge::Direct,
                ..
            })
        ));

        // Inter-cluster route (home-phone-1 -> office-dev-05) -> Hybrid via home-desktop-gw & office-dev-00
        let inter = mgr.plan_hybrid_route("home-phone-1", "office-dev-05").ok();
        assert!(matches!(
            inter,
            Some(HybridRoutePlan::InterCluster {
                ref src_gateway,
                ref dst_gateway,
                backbone: InterClusterBackbone::TreeBackbone,
                badge: LinkBadge::Hybrid,
                ..
            }) if src_gateway == "home-desktop-gw" && dst_gateway == "office-dev-00"
        ));

        // GW disconnect -> fast BGW failover!
        if let Some(hc) = &home_c {
            let elect = mgr.on_gateway_disconnected(&hc.cluster_id, "home-desktop-gw");
            assert!(elect.is_some());
            if let Some(mut elect_msg) = elect {
                assert_eq!(elect_msg.candidate_device_id, "home-laptop-bgw");
                assert_eq!(elect_msg.term, 2);

                // Verify signed ClusterElect handling and forged rejection
                let key = *blake3::hash(b"home-laptop-bgw-key").as_bytes();
                let mut domain = TrustDomain::default();
                domain.trust_peer("home-laptop-bgw");
                let mut verifier = KeyedBlake3Verifier::default();
                verifier.register_key("home-laptop-bgw", key);
                let mut guard = RouteSecurityGuard::new(domain, Box::new(verifier));

                // Forged fails
                elect_msg.signature = vec![0u8; 32];
                assert!(matches!(
                    mgr.handle_cluster_elect(&elect_msg, 1_000, &mut guard),
                    Err(NetError::UntrustedRoute(_))
                ));

                // Valid signed higher-term ClusterElect succeeds
                elect_msg.term = 3;
                elect_msg.signature =
                    sign_announcement_blake3(&key, &canonical_cluster_elect_bytes(&elect_msg));
                assert_eq!(
                    mgr.handle_cluster_elect(&elect_msg, 1_000, &mut guard).ok(),
                    Some(true)
                );
            }
        }

        // After failover, inter-cluster route immediately routes through promoted BGW (home-laptop-bgw)
        let inter_after = mgr.plan_hybrid_route("home-phone-1", "office-dev-05").ok();
        assert!(matches!(
            inter_after,
            Some(HybridRoutePlan::InterCluster {
                ref src_gateway,
                ..
            }) if src_gateway == "home-laptop-bgw"
        ));

        // Add 4 more isolated clusters -> total 7 clusters (> 6) -> MeshBackbone!
        for k in 0..4 {
            mgr.upsert_peer(ClusterPeerInfo {
                device_id: format!("remote-gw-{k}"),
                capability_score: 95,
                mdns_domain: Some(format!("site-{k}.local")),
                ipv6_prefix_64: None,
            });
        }
        mgr.recompute_clusters();
        assert_eq!(mgr.clusters().len(), 7);
        assert_eq!(
            mgr.select_inter_cluster_backbone(),
            InterClusterBackbone::MeshBackbone
        );
    }
}
