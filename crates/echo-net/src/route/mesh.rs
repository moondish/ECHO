//! Babel-style loop-free distance-vector mesh router (`MeshRouter`), onion-routed
//! `RoutedEnvelope` construction & peeling, multipath chunk scheduling, blackhole detection,
//! and graceful `Withdraw` draining (WP-9B, `PLAN_v2.1.md` §7.4.4, `CPHelp.md` §5.3–5.4).

use std::collections::{BTreeMap, HashMap};

use echo_proto::models::{
    RelayRefuse, RouteReply, RouteRequest, RouteUpdate, RouteUpdateEntry, RouteWithdraw,
    RoutedEnvelope, SeqnoRequest,
};
use echo_proto::{pad_256, unpad_256};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::error::NetError;
use crate::route::{enforce_not_exit_node_target, RouteSecurityGuard};

/// Default multi-hop `hop_limit` (`PLAN_v2.1.md` §7.4.4, `CPHelp.md` §5.3).
pub const DEFAULT_HOP_LIMIT: u8 = 4;

/// Hard maximum `hop_limit` permitted on the overlay (`PLAN_v2.1.md` §7.4.4).
pub const MAX_HOP_LIMIT: u8 = 8;

/// Maximum `hop_limit` for real-time audio/video streams (`PLAN_v2.1.md` §8, `CPHelp.md` §5.3).
pub const REALTIME_AV_MAX_HOPS: u8 = 2;

/// Sentinel infinite metric representing an unreachable or non-relayable link/route.
pub const METRIC_INFINITY: u32 = u32::MAX;

/// Power penalty applied to battery-powered mobile devices (`CPHelp.md` §5.3).
pub const POWER_PENALTY_BATTERY_MOBILE: u32 = 500;

/// Fixed blinded circuit identifier length in bytes (`CPHelp.md` §5.4).
pub const CIRCUIT_ID_LEN: usize = 16;

/// Fixed BLAKE3 keyed authentication tag length per onion layer.
const ONION_TAG_LEN: usize = 32;

/// Onion layer payload discriminant: forward to next hop.
const ONION_TAG_FORWARD: u8 = 0x01;

/// Onion layer payload discriminant: deliver encrypted payload locally.
const ONION_TAG_DELIVER: u8 = 0x02;

/// Minimum E2E delivery samples before blackhole detection triggers.
pub const BLACKHOLE_MIN_SAMPLES: u32 = 5;

/// Minimum acceptable E2E delivery ratio before a relay is penalized as a blackhole.
pub const BLACKHOLE_DELIVERY_THRESHOLD: f32 = 0.5;

/// Metric penalty added to a neighbor suspected of silently dropping forwarded packets.
pub const BLACKHOLE_PENALTY: u32 = 50_000;

/// Inputs to the `CPHelp.md` §5.3 link cost formula.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkCostInput {
    /// Round-trip time to neighbor in milliseconds.
    pub rtt_ms: u32,
    /// Packet loss ratio in `[0.0, 1.0]`.
    pub loss_rate: f32,
    /// `true` if the neighbor is a battery-powered mobile device (`+500`), `false` if plugged-in (`0`).
    pub is_battery_mobile: bool,
    /// `true` if the neighbor is on a metered connection (`+∞`, ineligible for relaying).
    pub is_metered: bool,
    /// Current relay traffic load divided by quota in `[0.0, 1.0]` (`× 100`).
    pub load_ratio: f32,
}

/// Computes the Babel link cost per `CPHelp.md` §5.3:
/// `rtt_ms * (1 + 10 * loss_rate) + power_penalty + metered_penalty + load_penalty`.
pub fn compute_link_cost(input: LinkCostInput) -> u32 {
    if input.is_metered {
        return METRIC_INFINITY;
    }
    let loss = f64::from(input.loss_rate.clamp(0.0, 1.0));
    let load = f64::from(input.load_ratio.clamp(0.0, 1.0));
    let base = f64::from(input.rtt_ms) * (1.0 + 10.0 * loss);
    let power_penalty = if input.is_battery_mobile {
        f64::from(POWER_PENALTY_BATTERY_MOBILE)
    } else {
        0.0
    };
    let load_penalty = load * 100.0;
    let total = (base + power_penalty + load_penalty).round();
    if !total.is_finite() || total >= f64::from(METRIC_INFINITY) {
        METRIC_INFINITY
    } else {
        (total as u32).max(1)
    }
}

/// Canonical signing payload for a [`RouteUpdate`] message.
pub fn canonical_route_update_bytes(update: &RouteUpdate) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + update.entries.len() * 48);
    buf.extend_from_slice(b"ECHO-v2.1-ROUTE-UPDATE");
    buf.extend_from_slice(&(update.sender_device_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(update.sender_device_id.as_bytes());
    buf.extend_from_slice(&(update.entries.len() as u32).to_be_bytes());
    for entry in &update.entries {
        buf.extend_from_slice(&(entry.dest_id.len() as u32).to_be_bytes());
        buf.extend_from_slice(entry.dest_id.as_bytes());
        buf.extend_from_slice(&entry.seqno.to_be_bytes());
        buf.extend_from_slice(&entry.metric.to_be_bytes());
        buf.extend_from_slice(&(entry.router_id.len() as u32).to_be_bytes());
        buf.extend_from_slice(entry.router_id.as_bytes());
        buf.extend_from_slice(&entry.hop_count.to_be_bytes());
    }
    buf
}

/// Canonical signing payload for a [`RouteRequest`] message.
pub fn canonical_route_request_bytes(req: &RouteRequest) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"ECHO-v2.1-ROUTE-REQUEST");
    buf.extend_from_slice(&(req.sender_device_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(req.sender_device_id.as_bytes());
    buf.extend_from_slice(&(req.target_dest_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(req.target_dest_id.as_bytes());
    buf.extend_from_slice(&req.hop_limit.to_be_bytes());
    buf
}

/// Canonical signing payload for a [`RouteReply`] message.
pub fn canonical_route_reply_bytes(reply: &RouteReply) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"ECHO-v2.1-ROUTE-REPLY");
    buf.extend_from_slice(&(reply.sender_device_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(reply.sender_device_id.as_bytes());
    if let Some(entry) = &reply.entry {
        buf.push(1);
        buf.extend_from_slice(&(entry.dest_id.len() as u32).to_be_bytes());
        buf.extend_from_slice(entry.dest_id.as_bytes());
        buf.extend_from_slice(&entry.seqno.to_be_bytes());
        buf.extend_from_slice(&entry.metric.to_be_bytes());
        buf.extend_from_slice(&(entry.router_id.len() as u32).to_be_bytes());
        buf.extend_from_slice(entry.router_id.as_bytes());
        buf.extend_from_slice(&entry.hop_count.to_be_bytes());
    } else {
        buf.push(0);
    }
    buf
}

/// Canonical signing payload for a [`SeqnoRequest`] message.
pub fn canonical_seqno_request_bytes(req: &SeqnoRequest) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"ECHO-v2.1-SEQNO-REQUEST");
    buf.extend_from_slice(&(req.sender_device_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(req.sender_device_id.as_bytes());
    buf.extend_from_slice(&(req.dest_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(req.dest_id.as_bytes());
    buf.extend_from_slice(&req.min_seqno.to_be_bytes());
    buf.extend_from_slice(&req.hop_limit.to_be_bytes());
    buf
}

/// Canonical signing payload for a [`RouteWithdraw`] message.
pub fn canonical_withdraw_bytes(withdraw: &RouteWithdraw) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    buf.extend_from_slice(b"ECHO-v2.1-ROUTE-WITHDRAW");
    buf.extend_from_slice(&(withdraw.sender_device_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(withdraw.sender_device_id.as_bytes());
    buf.extend_from_slice(&withdraw.drain_ms.to_be_bytes());
    buf
}

/// Babel feasibility distance recorded per destination to guarantee loop-freedom (RFC 8966).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeasibilityDistance {
    /// Highest sequence number observed/advertised for the destination.
    pub seqno: u32,
    /// Lowest metric advertised at `seqno`.
    pub metric: u32,
}

impl FeasibilityDistance {
    /// Evaluates Babel's feasibility condition:
    /// `seqno > fd.seqno || (seqno == fd.seqno && metric < fd.metric)`.
    #[inline]
    pub const fn accepts(self, seqno: u32, metric: u32) -> bool {
        seqno > self.seqno || (seqno == self.seqno && metric < self.metric)
    }

    /// Tightens the feasibility distance if `(seqno, metric)` is strictly better.
    #[inline]
    pub fn tighten(&mut self, seqno: u32, metric: u32) {
        if seqno > self.seqno || (seqno == self.seqno && metric < self.metric) {
            self.seqno = seqno;
            self.metric = metric;
        }
    }
}

/// Single candidate next-hop route learned from a neighbor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteCandidate {
    /// Target destination device identifier.
    pub dest_id: String,
    /// Direct neighbor device identifier serving as next hop.
    pub next_hop: String,
    /// Destination sequence number.
    pub seqno: u32,
    /// Metric advertised by `next_hop` (excluding local hop cost).
    pub advertised_metric: u32,
    /// Total end-to-end metric (`advertised_metric + effective_link_cost(next_hop)`).
    pub total_metric: u32,
    /// Originating router identifier from the announcement.
    pub router_id: String,
    /// Estimated hop count to `dest_id`.
    pub hop_count: u8,
}

/// Active routing table entry holding a primary path and a disjoint backup path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingEntry {
    /// Target destination device identifier.
    pub dest_id: String,
    /// Current feasibility distance for `dest_id`.
    pub feasibility: FeasibilityDistance,
    /// Primary lowest-metric route.
    pub primary: RouteCandidate,
    /// Disjoint backup route using a different `next_hop` for sub-300ms failover.
    pub backup: Option<RouteCandidate>,
}

/// Per-neighbor state tracked by [`MeshRouter`], including blackhole E2E ACK statistics.
#[derive(Debug, Clone, PartialEq)]
pub struct MeshNeighborState {
    /// Neighbor device identifier.
    pub device_id: String,
    /// Base computed link cost (`compute_link_cost`).
    pub link_cost: u32,
    /// Original link cost inputs.
    pub cost_input: LinkCostInput,
    /// Whether this neighbor has announced graceful `Withdraw` and is draining.
    pub draining: bool,
    /// Cumulative blackhole penalty applied when E2E ACK ratio drops below threshold.
    pub blackhole_penalty: u32,
    /// Number of E2E packets sent via this neighbor.
    pub e2e_sent: u32,
    /// Number of E2E ACKs confirmed via this neighbor.
    pub e2e_acked: u32,
}

impl MeshNeighborState {
    /// Effective link cost including any blackhole penalty.
    #[inline]
    pub fn effective_cost(&self) -> u32 {
        if self.draining || self.link_cost == METRIC_INFINITY {
            return METRIC_INFINITY;
        }
        self.link_cost.saturating_add(self.blackhole_penalty)
    }

    /// Observed E2E delivery ratio in `[0.0, 1.0]` (`1.0` when no packets have been sent yet).
    #[inline]
    pub fn delivery_ratio(&self) -> f32 {
        if self.e2e_sent == 0 {
            1.0
        } else {
            (self.e2e_acked as f32) / (self.e2e_sent as f32)
        }
    }

    /// Returns `true` if this neighbor is currently flagged as a suspected blackhole relay.
    #[inline]
    pub fn is_suspected_blackhole(&self) -> bool {
        self.e2e_sent >= BLACKHOLE_MIN_SAMPLES
            && self.delivery_ratio() < BLACKHOLE_DELIVERY_THRESHOLD
    }
}

/// Summary of applying an inbound [`RouteUpdate`] to [`MeshRouter`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RouteUpdateOutcome {
    /// Destinations whose primary or backup route changed.
    pub updated_destinations: Vec<String>,
    /// Destinations for which an unfeasible update was rejected (loop prevention) and a
    /// `SeqnoRequest` should be emitted to clear starvation.
    pub starvation_requests: Vec<SeqnoRequest>,
}

/// Babel-inspired loop-free distance-vector mesh router (`PLAN_v2.1.md` §7.4.4, `CPHelp.md` §5.3).
#[derive(Debug, Clone)]
pub struct MeshRouter {
    local_device_id: String,
    local_seqno: u32,
    neighbors: BTreeMap<String, MeshNeighborState>,
    /// Learned feasible routes keyed by `(dest_id, next_hop)`.
    learned: BTreeMap<(String, String), RouteCandidate>,
    /// Recorded feasibility distance per destination.
    feasibility: HashMap<String, FeasibilityDistance>,
    /// Selected primary + disjoint backup routes per destination.
    table: BTreeMap<String, RoutingEntry>,
}

impl MeshRouter {
    /// Creates a new [`MeshRouter`] for `local_device_id`.
    pub fn new(local_device_id: impl Into<String>) -> Self {
        Self {
            local_device_id: local_device_id.into(),
            local_seqno: 1,
            neighbors: BTreeMap::new(),
            learned: BTreeMap::new(),
            feasibility: HashMap::new(),
            table: BTreeMap::new(),
        }
    }

    /// Returns this node's device identifier.
    #[inline]
    pub fn local_device_id(&self) -> &str {
        &self.local_device_id
    }

    /// Returns this node's current Babel sequence number.
    #[inline]
    pub const fn local_seqno(&self) -> u32 {
        self.local_seqno
    }

    /// Increments this node's local sequence number (e.g. upon link change or `SeqnoRequest`).
    pub fn bump_seqno(&mut self) -> u32 {
        self.local_seqno = self.local_seqno.saturating_add(1);
        self.local_seqno
    }

    /// Registers or updates a direct neighbor link and refreshes routes traversing it.
    pub fn upsert_neighbor(&mut self, neighbor_id: impl Into<String>, cost_input: LinkCostInput) {
        let neighbor_id = neighbor_id.into();
        if neighbor_id == self.local_device_id {
            return;
        }
        let link_cost = compute_link_cost(cost_input);
        let entry = self
            .neighbors
            .entry(neighbor_id.clone())
            .or_insert_with(|| MeshNeighborState {
                device_id: neighbor_id.clone(),
                link_cost,
                cost_input,
                draining: false,
                blackhole_penalty: 0,
                e2e_sent: 0,
                e2e_acked: 0,
            });
        entry.link_cost = link_cost;
        entry.cost_input = cost_input;
        entry.draining = false;

        let effective = entry.effective_cost();
        // Direct 1-hop route to the neighbor itself.
        if effective < METRIC_INFINITY {
            let direct_seqno = self
                .feasibility
                .get(&neighbor_id)
                .map_or(1, |fd| fd.seqno.max(1));
            self.learned.insert(
                (neighbor_id.clone(), neighbor_id.clone()),
                RouteCandidate {
                    dest_id: neighbor_id.clone(),
                    next_hop: neighbor_id.clone(),
                    seqno: direct_seqno,
                    advertised_metric: 0,
                    total_metric: effective,
                    router_id: neighbor_id.clone(),
                    hop_count: 1,
                },
            );
        }

        self.refresh_neighbor_costs(&neighbor_id);
        self.recompute_all_routes();
    }

    /// Removes a disconnected neighbor and immediately promotes backup paths for affected destinations.
    ///
    /// Returns the list of destinations that had their route changed or lost.
    pub fn remove_neighbor(&mut self, neighbor_id: &str) -> Vec<String> {
        self.neighbors.remove(neighbor_id);
        let mut affected = Vec::new();
        self.learned.retain(|(dest, nh), _| {
            if nh == neighbor_id {
                affected.push(dest.clone());
                false
            } else {
                true
            }
        });
        affected.sort();
        affected.dedup();
        for dest in &affected {
            self.recompute_dest(dest);
        }
        affected
    }

    /// Returns the neighbor table state for inspection.
    #[inline]
    pub fn neighbors(&self) -> &BTreeMap<String, MeshNeighborState> {
        &self.neighbors
    }

    /// Looks up the active [`RoutingEntry`] for `dest_id`.
    #[inline]
    pub fn get_route(&self, dest_id: &str) -> Option<&RoutingEntry> {
        self.table.get(dest_id)
    }

    /// Returns the complete active routing table.
    #[inline]
    pub fn routing_table(&self) -> &BTreeMap<String, RoutingEntry> {
        &self.table
    }

    /// Evaluates Babel's feasibility condition for `(dest_id, seqno, advertised_metric)`.
    pub fn is_feasible(&self, dest_id: &str, seqno: u32, advertised_metric: u32) -> bool {
        if advertised_metric == METRIC_INFINITY {
            return true;
        }
        match self.feasibility.get(dest_id) {
            None => true,
            Some(fd) => fd.accepts(seqno, advertised_metric),
        }
    }

    /// Builds an unsigned [`RouteUpdate`] advertising self (`metric = 0`) and all selected routes.
    ///
    /// Callers attach a device signature over [`canonical_route_update_bytes`] before sending.
    pub fn build_route_update(&self) -> RouteUpdate {
        let mut entries = Vec::with_capacity(self.table.len() + 1);
        entries.push(RouteUpdateEntry {
            dest_id: self.local_device_id.clone(),
            seqno: self.local_seqno,
            metric: 0,
            router_id: self.local_device_id.clone(),
            hop_count: 0,
        });
        for route in self.table.values() {
            if route.primary.total_metric < METRIC_INFINITY {
                entries.push(RouteUpdateEntry {
                    dest_id: route.dest_id.clone(),
                    seqno: route.primary.seqno,
                    metric: route.primary.total_metric,
                    router_id: self.local_device_id.clone(),
                    hop_count: u32::from(route.primary.hop_count),
                });
            }
        }
        RouteUpdate {
            sender_device_id: self.local_device_id.clone(),
            entries,
            signature: Vec::new(),
        }
    }

    /// Builds an unsigned graceful [`RouteWithdraw`] message prior to sleep or shutdown.
    pub fn build_withdraw(&self, drain_ms: u64) -> RouteWithdraw {
        RouteWithdraw {
            sender_device_id: self.local_device_id.clone(),
            drain_ms,
            signature: Vec::new(),
        }
    }

    /// Processes a signed inbound [`RouteUpdate`] after enforcing trust domain, rate limit,
    /// and signature verification via `guard`.
    pub fn handle_route_update(
        &mut self,
        update: &RouteUpdate,
        now_ms: u64,
        guard: &mut RouteSecurityGuard,
    ) -> Result<RouteUpdateOutcome, NetError> {
        let canonical = canonical_route_update_bytes(update);
        guard.verify_control_message(
            &update.sender_device_id,
            &canonical,
            &update.signature,
            now_ms,
        )?;

        let sender = &update.sender_device_id;
        if sender == &self.local_device_id {
            return Ok(RouteUpdateOutcome::default());
        }

        let Some(neighbor_cost) = self.neighbors.get(sender).map(MeshNeighborState::effective_cost)
        else {
            return Err(NetError::Unreachable(format!(
                "received RouteUpdate from unconnected neighbor {sender}"
            )));
        };

        let mut outcome = RouteUpdateOutcome::default();

        for entry in &update.entries {
            if entry.dest_id == self.local_device_id {
                continue;
            }
            // Retraction (infinite metric)
            if entry.metric == METRIC_INFINITY || neighbor_cost == METRIC_INFINITY {
                if self
                    .learned
                    .remove(&(entry.dest_id.clone(), sender.clone()))
                    .is_some()
                {
                    self.recompute_dest(&entry.dest_id);
                    outcome.updated_destinations.push(entry.dest_id.clone());
                }
                continue;
            }

            // Babel feasibility check (guarantees loop-freedom).
            if !self.is_feasible(&entry.dest_id, entry.seqno, entry.metric) {
                // Only emit a SeqnoRequest if we currently have no valid route (starvation)
                // or the sender is our current primary next-hop trying to increase metric.
                let needs_refresh = self
                    .table
                    .get(&entry.dest_id)
                    .is_none_or(|r| r.primary.next_hop == *sender);
                if needs_refresh {
                    let min_seqno = self
                        .feasibility
                        .get(&entry.dest_id)
                        .map_or(entry.seqno.saturating_add(1), |fd| {
                            fd.seqno.saturating_add(1)
                        });
                    outcome.starvation_requests.push(SeqnoRequest {
                        sender_device_id: self.local_device_id.clone(),
                        dest_id: entry.dest_id.clone(),
                        min_seqno,
                        hop_limit: u32::from(DEFAULT_HOP_LIMIT),
                        signature: Vec::new(),
                    });
                }
                continue;
            }

            let total_metric = entry.metric.saturating_add(neighbor_cost);
            let hop_count = if entry.dest_id == *sender && entry.metric == 0 {
                1
            } else if entry.hop_count > 0 {
                (entry.hop_count as u8).saturating_add(1).clamp(1, MAX_HOP_LIMIT)
            } else if entry.metric == 0 {
                1
            } else {
                2
            };

            let candidate = RouteCandidate {
                dest_id: entry.dest_id.clone(),
                next_hop: sender.clone(),
                seqno: entry.seqno,
                advertised_metric: entry.metric,
                total_metric,
                router_id: entry.router_id.clone(),
                hop_count,
            };

            let changed = self
                .learned
                .get(&(entry.dest_id.clone(), sender.clone()))
                .is_none_or(|old| old != &candidate);

            if changed {
                self.learned
                    .insert((entry.dest_id.clone(), sender.clone()), candidate);
                self.recompute_dest(&entry.dest_id);
                outcome.updated_destinations.push(entry.dest_id.clone());
            }
        }

        outcome.updated_destinations.sort();
        outcome.updated_destinations.dedup();
        Ok(outcome)
    }

    /// Processes a signed [`SeqnoRequest`]. If addressed to this node, bumps `local_seqno`
    /// and returns a fresh [`RouteUpdate`] for self.
    pub fn handle_seqno_request(
        &mut self,
        req: &SeqnoRequest,
        now_ms: u64,
        guard: &mut RouteSecurityGuard,
    ) -> Result<Option<RouteUpdate>, NetError> {
        let canonical = canonical_seqno_request_bytes(req);
        guard.verify_control_message(&req.sender_device_id, &canonical, &req.signature, now_ms)?;

        if req.dest_id == self.local_device_id {
            self.local_seqno = self.local_seqno.saturating_add(1).max(req.min_seqno);
            return Ok(Some(self.build_route_update()));
        }
        Ok(None)
    }

    /// Processes a signed [`RouteRequest`] and returns an unsigned [`RouteReply`] if a route is known.
    pub fn handle_route_request(
        &self,
        req: &RouteRequest,
        now_ms: u64,
        guard: &mut RouteSecurityGuard,
    ) -> Result<Option<RouteReply>, NetError> {
        let canonical = canonical_route_request_bytes(req);
        guard.verify_control_message(&req.sender_device_id, &canonical, &req.signature, now_ms)?;

        if req.hop_limit == 0 {
            return Err(NetError::HopLimitExceeded(
                "RouteRequest hop_limit reached 0".into(),
            ));
        }

        if req.target_dest_id == self.local_device_id {
            return Ok(Some(RouteReply {
                sender_device_id: self.local_device_id.clone(),
                entry: Some(RouteUpdateEntry {
                    dest_id: self.local_device_id.clone(),
                    seqno: self.local_seqno,
                    metric: 0,
                    router_id: self.local_device_id.clone(),
                    hop_count: 0,
                }),
                signature: Vec::new(),
            }));
        }

        if let Some(entry) = self.table.get(&req.target_dest_id) {
            return Ok(Some(RouteReply {
                sender_device_id: self.local_device_id.clone(),
                entry: Some(RouteUpdateEntry {
                    dest_id: entry.dest_id.clone(),
                    seqno: entry.primary.seqno,
                    metric: entry.primary.total_metric,
                    router_id: self.local_device_id.clone(),
                    hop_count: u32::from(entry.primary.hop_count),
                }),
                signature: Vec::new(),
            }));
        }

        Ok(None)
    }

    /// Processes a signed graceful [`RouteWithdraw`], draining all active flows off the
    /// withdrawing neighbor onto backup paths.
    ///
    /// Returns the list of destination IDs drained/rerouted.
    pub fn handle_withdraw(
        &mut self,
        withdraw: &RouteWithdraw,
        now_ms: u64,
        guard: &mut RouteSecurityGuard,
    ) -> Result<Vec<String>, NetError> {
        let canonical = canonical_withdraw_bytes(withdraw);
        guard.verify_control_message(
            &withdraw.sender_device_id,
            &canonical,
            &withdraw.signature,
            now_ms,
        )?;

        if let Some(n) = self.neighbors.get_mut(&withdraw.sender_device_id) {
            n.draining = true;
        }
        let mut drained = Vec::new();
        for (dest, entry) in &self.table {
            if entry.primary.next_hop == withdraw.sender_device_id {
                drained.push(dest.clone());
            }
        }
        self.recompute_all_routes();
        Ok(drained)
    }

    /// Handles an explicit [`RelayRefuse`] from `neighbor_id` for `dest_id`, switching to
    /// the backup route if available.
    pub fn handle_relay_refuse(&mut self, neighbor_id: &str, dest_id: &str, _refuse: &RelayRefuse) {
        self.learned
            .remove(&(dest_id.to_owned(), neighbor_id.to_owned()));
        self.recompute_dest(dest_id);
    }

    /// Records an E2E packet transmission routed through `next_hop` for blackhole detection.
    ///
    /// Returns `true` if this sample caused `next_hop` to cross the blackhole threshold and
    /// triggered an immediate route bypass.
    pub fn record_e2e_send(&mut self, next_hop: &str) -> bool {
        let Some(neighbor) = self.neighbors.get_mut(next_hop) else {
            return false;
        };
        neighbor.e2e_sent = neighbor.e2e_sent.saturating_add(1);
        self.evaluate_blackhole_for(next_hop)
    }

    /// Records a confirmed E2E ACK received for a packet routed through `next_hop`.
    pub fn record_e2e_ack(&mut self, next_hop: &str) {
        if let Some(neighbor) = self.neighbors.get_mut(next_hop) {
            neighbor.e2e_acked = neighbor.e2e_acked.saturating_add(1);
            if !neighbor.is_suspected_blackhole() && neighbor.blackhole_penalty > 0 {
                neighbor.blackhole_penalty = 0;
                self.refresh_neighbor_costs(next_hop);
                self.recompute_all_routes();
            }
        }
    }

    /// Schedules a batch of file chunk IDs across `2..=3` disjoint next-hop paths to `dest_id`,
    /// weighted inversely by path cost (`PLAN_v2.1.md` §7.4.4, §8).
    ///
    /// Falls back to a single path when only one healthy next-hop exists.
    pub fn schedule_multipath_chunks(
        &self,
        dest_id: &str,
        chunk_ids: &[u64],
        max_paths: usize,
    ) -> Result<Vec<(u64, String)>, NetError> {
        let capped_paths = max_paths.clamp(1, 3);
        let mut candidates: Vec<&RouteCandidate> = self
            .learned
            .iter()
            .filter(|((d, _), c)| {
                d == dest_id
                    && c.total_metric < METRIC_INFINITY
                    && self
                        .neighbors
                        .get(&c.next_hop)
                        .is_some_and(|n| !n.draining && !n.is_suspected_blackhole())
            })
            .map(|(_, c)| c)
            .collect();

        candidates.sort_by(|a, b| {
            a.total_metric
                .cmp(&b.total_metric)
                .then_with(|| a.next_hop.cmp(&b.next_hop))
        });

        // Keep unique next hops up to `capped_paths`.
        let mut selected: Vec<&RouteCandidate> = Vec::with_capacity(capped_paths);
        for c in candidates {
            if !selected.iter().any(|s| s.next_hop == c.next_hop) {
                selected.push(c);
                if selected.len() == capped_paths {
                    break;
                }
            }
        }

        if selected.is_empty() {
            return Err(NetError::NoRoute(format!(
                "no healthy mesh paths available to {dest_id}"
            )));
        }

        // Compute inverse-cost integer weights (fastest path gets proportionally more chunks).
        let max_metric = selected
            .iter()
            .map(|c| c.total_metric.max(1))
            .max()
            .unwrap_or(1);
        let mut weighted_ring: Vec<&str> = Vec::new();
        for c in &selected {
            let weight = (max_metric / c.total_metric.max(1)).clamp(1, 4) as usize;
            for _ in 0..weight {
                weighted_ring.push(c.next_hop.as_str());
            }
        }

        let mut schedule = Vec::with_capacity(chunk_ids.len());
        for (idx, &chunk_id) in chunk_ids.iter().enumerate() {
            let next_hop = weighted_ring[idx % weighted_ring.len()].to_owned();
            schedule.push((chunk_id, next_hop));
        }
        Ok(schedule)
    }

    fn evaluate_blackhole_for(&mut self, next_hop: &str) -> bool {
        let triggered = match self.neighbors.get_mut(next_hop) {
            Some(n) if n.is_suspected_blackhole() && n.blackhole_penalty == 0 => {
                n.blackhole_penalty = BLACKHOLE_PENALTY;
                true
            }
            _ => false,
        };
        if triggered {
            self.refresh_neighbor_costs(next_hop);
            self.recompute_all_routes();
        }
        triggered
    }

    fn refresh_neighbor_costs(&mut self, neighbor_id: &str) {
        let effective = self
            .neighbors
            .get(neighbor_id)
            .map_or(METRIC_INFINITY, MeshNeighborState::effective_cost);
        for ((_, nh), cand) in &mut self.learned {
            if nh == neighbor_id {
                cand.total_metric = if effective == METRIC_INFINITY {
                    METRIC_INFINITY
                } else {
                    cand.advertised_metric.saturating_add(effective)
                };
            }
        }
    }

    fn recompute_all_routes(&mut self) {
        let mut dests: Vec<String> = self
            .learned
            .keys()
            .map(|(d, _)| d.clone())
            .chain(self.table.keys().cloned())
            .collect();
        dests.sort();
        dests.dedup();
        for dest in dests {
            self.recompute_dest(&dest);
        }
    }

    fn recompute_dest(&mut self, dest_id: &str) {
        let mut candidates: Vec<RouteCandidate> = self
            .learned
            .iter()
            .filter(|((d, nh), c)| {
                d == dest_id
                    && c.total_metric < METRIC_INFINITY
                    && self
                        .neighbors
                        .get(nh)
                        .is_some_and(|n| !n.draining && n.effective_cost() < METRIC_INFINITY)
            })
            .map(|(_, c)| c.clone())
            .collect();

        candidates.sort_by(|a, b| {
            a.total_metric
                .cmp(&b.total_metric)
                .then_with(|| b.seqno.cmp(&a.seqno))
                .then_with(|| a.next_hop.cmp(&b.next_hop))
        });

        let Some(primary) = candidates.first().cloned() else {
            self.table.remove(dest_id);
            return;
        };

        // Pick the best disjoint backup route (different next_hop from primary).
        let backup = candidates
            .into_iter()
            .find(|c| c.next_hop != primary.next_hop);

        let fd = self
            .feasibility
            .entry(dest_id.to_owned())
            .or_insert(FeasibilityDistance {
                seqno: primary.seqno,
                metric: primary.total_metric,
            });
        fd.tighten(primary.seqno, primary.total_metric);

        self.table.insert(
            dest_id.to_owned(),
            RoutingEntry {
                dest_id: dest_id.to_owned(),
                feasibility: *fd,
                primary,
                backup,
            },
        );
    }
}

/// Single hop descriptor for building an onion-routed [`RoutedEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionHopSpec {
    /// Target device identifier for this hop (relay or final destination).
    pub node_id: String,
    /// Ephemeral 32-byte per-hop symmetric key negotiated with `node_id`.
    pub hop_key: [u8; 32],
    /// Blinded 16-byte circuit identifier recognized by `node_id`.
    pub circuit_id: [u8; CIRCUIT_ID_LEN],
}

/// Outcome of peeling a single onion layer on a relay or final destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeeledLayer {
    /// Relay must blind-forward `envelope` (with decremented `hop_limit`) to `next_hop`.
    Forward {
        /// Next overlay device identifier.
        next_hop: String,
        /// Peeled envelope carrying the next hop's `circuit_id` and inner onion ciphertext.
        envelope: RoutedEnvelope,
    },
    /// Packet reached its final destination; deliver `inner_payload` to the E2EE ratchet/MLS layer.
    DeliverLocal {
        /// Decrypted innermost end-to-end encrypted payload bytes.
        inner_payload: Vec<u8>,
    },
}

/// Constructs an onion-encrypted [`RoutedEnvelope`] from innermost destination outward to the
/// first hop (`CPHelp.md` §5.4).
///
/// Every onion layer is padded to a 256-byte ISO/IEC 7816-4 boundary via [`echo_proto::pad_256`]
/// and authenticated with a keyed BLAKE3 stream + MAC so relays cannot observe endpoint identity,
/// inner payload, or remaining hop count.
pub fn build_onion_envelope(
    hops: &[OnionHopSpec],
    inner_payload: &[u8],
    hop_limit: u8,
    priority: u8,
) -> Result<RoutedEnvelope, NetError> {
    if hops.is_empty() {
        return Err(NetError::InvalidArg("onion circuit requires at least 1 hop".into()));
    }
    if hop_limit == 0 || hop_limit > MAX_HOP_LIMIT {
        return Err(NetError::HopLimitExceeded(format!(
            "hop_limit {hop_limit} outside permitted range 1..={MAX_HOP_LIMIT}"
        )));
    }
    for hop in hops {
        enforce_not_exit_node_target(&hop.node_id)?;
    }

    let prio_u32 = u32::from(priority.min(3));

    // Build innermost DeliverLocal plaintext for the final hop.
    let last_idx = hops.len() - 1;
    let mut deliver_plain = Vec::with_capacity(5 + inner_payload.len());
    deliver_plain.push(ONION_TAG_DELIVER);
    deliver_plain.extend_from_slice(&(inner_payload.len() as u32).to_be_bytes());
    deliver_plain.extend_from_slice(inner_payload);

    let mut current_layer = seal_onion_layer(
        &hops[last_idx].hop_key,
        &hops[last_idx].circuit_id,
        prio_u32,
        &deliver_plain,
    )?;

    // Wrap outwards from second-to-last hop down to hop 0.
    for idx in (0..last_idx).rev() {
        let next = &hops[idx + 1];
        let next_id_bytes = next.node_id.as_bytes();
        let next_id_len = u16::try_from(next_id_bytes.len())
            .map_err(|_| NetError::InvalidArg("next_hop device_id exceeds u16 length".into()))?;

        let mut fwd_plain =
            Vec::with_capacity(1 + 2 + next_id_bytes.len() + CIRCUIT_ID_LEN + 4 + current_layer.len());
        fwd_plain.push(ONION_TAG_FORWARD);
        fwd_plain.extend_from_slice(&next_id_len.to_be_bytes());
        fwd_plain.extend_from_slice(next_id_bytes);
        fwd_plain.extend_from_slice(&next.circuit_id);
        fwd_plain.extend_from_slice(&(current_layer.len() as u32).to_be_bytes());
        fwd_plain.extend_from_slice(&current_layer);

        current_layer = seal_onion_layer(
            &hops[idx].hop_key,
            &hops[idx].circuit_id,
            prio_u32,
            &fwd_plain,
        )?;
    }

    Ok(RoutedEnvelope {
        circuit_id: hops[0].circuit_id.to_vec(),
        hop_limit: u32::from(hop_limit),
        priority: prio_u32,
        layer: current_layer,
    })
}

/// Peels a single onion layer from `envelope` using this node's `hop_key`.
///
/// Drops immediately with [`NetError::HopLimitExceeded`] if `hop_limit == 0` or if forwarding
/// would decrement `hop_limit` to `0`.
pub fn peel_layer(
    envelope: &RoutedEnvelope,
    hop_key: &[u8; 32],
) -> Result<PeeledLayer, NetError> {
    if envelope.hop_limit == 0 {
        return Err(NetError::HopLimitExceeded(
            "routed envelope dropped: hop_limit == 0".into(),
        ));
    }
    if envelope.hop_limit > u32::from(MAX_HOP_LIMIT) {
        return Err(NetError::HopLimitExceeded(format!(
            "routed envelope hop_limit {} exceeds MAX_HOP_LIMIT {}",
            envelope.hop_limit, MAX_HOP_LIMIT
        )));
    }
    let circuit_id: [u8; CIRCUIT_ID_LEN] = envelope
        .circuit_id
        .as_slice()
        .try_into()
        .map_err(|_| NetError::InvalidArg("circuit_id must be 16 bytes".into()))?;

    let plaintext = open_onion_layer(hop_key, &circuit_id, envelope.priority, &envelope.layer)?;
    let (&tag, rest) = plaintext
        .split_first()
        .ok_or_else(|| NetError::InvalidArg("empty onion layer plaintext".into()))?;

    match tag {
        ONION_TAG_DELIVER => {
            if rest.len() < 4 {
                return Err(NetError::InvalidArg("truncated DeliverLocal payload".into()));
            }
            let payload_len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            let body = &rest[4..];
            if body.len() != payload_len {
                return Err(NetError::InvalidArg("DeliverLocal length mismatch".into()));
            }
            Ok(PeeledLayer::DeliverLocal {
                inner_payload: body.to_vec(),
            })
        }
        ONION_TAG_FORWARD => {
            let next_hop_limit = envelope.hop_limit.saturating_sub(1);
            if next_hop_limit == 0 {
                return Err(NetError::HopLimitExceeded(
                    "routed envelope dropped before forward: hop_limit exhausted".into(),
                ));
            }
            if rest.len() < 2 {
                return Err(NetError::InvalidArg("truncated Forward next_hop len".into()));
            }
            let id_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            let cursor = 2;
            if rest.len() < cursor + id_len + CIRCUIT_ID_LEN + 4 {
                return Err(NetError::InvalidArg("truncated Forward header".into()));
            }
            let next_hop = std::str::from_utf8(&rest[cursor..cursor + id_len])
                .map_err(|_| NetError::InvalidArg("next_hop is not valid UTF-8".into()))?
                .to_owned();
            enforce_not_exit_node_target(&next_hop)?;

            let cid_start = cursor + id_len;
            let next_circuit_id = rest[cid_start..cid_start + CIRCUIT_ID_LEN].to_vec();
            let len_start = cid_start + CIRCUIT_ID_LEN;
            let inner_len = u32::from_be_bytes([
                rest[len_start],
                rest[len_start + 1],
                rest[len_start + 2],
                rest[len_start + 3],
            ]) as usize;
            let inner_start = len_start + 4;
            if rest.len() != inner_start + inner_len {
                return Err(NetError::InvalidArg("Forward inner layer length mismatch".into()));
            }
            let inner_layer = rest[inner_start..].to_vec();

            Ok(PeeledLayer::Forward {
                next_hop,
                envelope: RoutedEnvelope {
                    circuit_id: next_circuit_id,
                    hop_limit: next_hop_limit,
                    priority: envelope.priority,
                    layer: inner_layer,
                },
            })
        }
        other => Err(NetError::InvalidArg(format!(
            "unknown onion layer discriminant 0x{other:02X}"
        ))),
    }
}

fn derive_onion_subkeys(hop_key: &[u8; 32], circuit_id: &[u8; CIRCUIT_ID_LEN]) -> ([u8; 32], [u8; 32]) {
    let mut enc_hasher = blake3::Hasher::new_keyed(hop_key);
    enc_hasher.update(b"ECHO-v2.1-ONION-ENC-KEY");
    enc_hasher.update(circuit_id);
    let enc_key = *enc_hasher.finalize().as_bytes();

    let mut mac_hasher = blake3::Hasher::new_keyed(hop_key);
    mac_hasher.update(b"ECHO-v2.1-ONION-MAC-KEY");
    mac_hasher.update(circuit_id);
    let mac_key = *mac_hasher.finalize().as_bytes();

    (enc_key, mac_key)
}

fn apply_blake3_stream(
    enc_key: &[u8; 32],
    circuit_id: &[u8; CIRCUIT_ID_LEN],
    packet_nonce: &[u8; 16],
    buf: &mut [u8],
) {
    let mut xof = blake3::Hasher::new_keyed(enc_key)
        .update(b"ECHO-v2.2-ONION-STREAM")
        .update(circuit_id)
        .update(packet_nonce)
        .finalize_xof();
    let mut keystream = vec![0u8; buf.len()];
    xof.fill(&mut keystream);
    for (b, k) in buf.iter_mut().zip(keystream.iter()) {
        *b ^= *k;
    }
}

fn compute_onion_tag_16(
    mac_key: &[u8; 32],
    circuit_id: &[u8; CIRCUIT_ID_LEN],
    packet_nonce: &[u8; 16],
    priority: u32,
    ciphertext: &[u8],
) -> [u8; 16] {
    let mut mac = blake3::Hasher::new_keyed(mac_key);
    mac.update(b"ECHO-v2.2-ONION-TAG128");
    mac.update(circuit_id);
    mac.update(packet_nonce);
    mac.update(&priority.to_be_bytes());
    mac.update(&(ciphertext.len() as u64).to_be_bytes());
    mac.update(ciphertext);
    let full = *mac.finalize().as_bytes();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    tag
}

fn seal_onion_layer(
    hop_key: &[u8; 32],
    circuit_id: &[u8; CIRCUIT_ID_LEN],
    priority: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>, NetError> {
    // 32-byte header = `packet_nonce[16] || mac_tag_128[16]` (preserves 32B header alignment
    // while guaranteeing a fresh CSPRNG keystream per packet on the same circuit).
    let mut packet_nonce = [0u8; 16];
    getrandom::getrandom(&mut packet_nonce)
        .map_err(|e| NetError::InvalidArg(format!("onion csprng failed: {e}")))?;

    let mut ciphertext = pad_256(plaintext)?;
    let (enc_key, mac_key) = derive_onion_subkeys(hop_key, circuit_id);
    apply_blake3_stream(&enc_key, circuit_id, &packet_nonce, &mut ciphertext);
    let tag = compute_onion_tag_16(&mac_key, circuit_id, &packet_nonce, priority, &ciphertext);

    let mut out = Vec::with_capacity(ONION_TAG_LEN + ciphertext.len());
    out.extend_from_slice(&packet_nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn open_onion_layer(
    hop_key: &[u8; 32],
    circuit_id: &[u8; CIRCUIT_ID_LEN],
    priority: u32,
    layer: &[u8],
) -> Result<Vec<u8>, NetError> {
    if layer.len() < ONION_TAG_LEN + echo_proto::PADDING_BLOCK_SIZE {
        return Err(NetError::InvalidArg("onion layer shorter than minimum padded block".into()));
    }
    let (header, ciphertext) = layer.split_at(ONION_TAG_LEN);
    let mut packet_nonce = [0u8; 16];
    packet_nonce.copy_from_slice(&header[..16]);
    let presented_tag = &header[16..32];

    let (enc_key, mac_key) = derive_onion_subkeys(hop_key, circuit_id);
    let expected_tag =
        compute_onion_tag_16(&mac_key, circuit_id, &packet_nonce, priority, ciphertext);
    if !bool::from(expected_tag.ct_eq(presented_tag)) {
        return Err(NetError::UntrustedRoute(
            "onion layer authentication tag verification failed".into(),
        ));
    }

    let mut decrypted = ciphertext.to_vec();
    apply_blake3_stream(&enc_key, circuit_id, &packet_nonce, &mut decrypted);
    let unpadded = unpad_256(&decrypted)?;
    Ok(unpadded.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::{sign_announcement_blake3, KeyedBlake3Verifier, TrustDomain};
    use echo_ffi_abi::EchoStatus;

    fn make_key(seed: u8) -> [u8; 32] {
        *blake3::hash(&[b'K', seed]).as_bytes()
    }

    fn make_cid(seed: u8) -> [u8; CIRCUIT_ID_LEN] {
        let h = blake3::hash(&[b'C', seed]);
        let mut out = [0u8; CIRCUIT_ID_LEN];
        out.copy_from_slice(&h.as_bytes()[..CIRCUIT_ID_LEN]);
        out
    }

    #[test]
    fn link_cost_formula_matches_cphelp_5_3() {
        // rtt=20, loss=0.1 -> 20 * (1 + 1.0) = 40; battery=+500; load=0.5 -> +50 => 590
        let cost = compute_link_cost(LinkCostInput {
            rtt_ms: 20,
            loss_rate: 0.1,
            is_battery_mobile: true,
            is_metered: false,
            load_ratio: 0.5,
        });
        assert_eq!(cost, 590);

        // Plugged-in desktop, 0% loss, 25% load: 15 * 1 + 0 + 25 = 40
        let desktop_cost = compute_link_cost(LinkCostInput {
            rtt_ms: 15,
            loss_rate: 0.0,
            is_battery_mobile: false,
            is_metered: false,
            load_ratio: 0.25,
        });
        assert_eq!(desktop_cost, 40);

        // Metered network -> infinity (cannot relay)
        let metered_cost = compute_link_cost(LinkCostInput {
            rtt_ms: 5,
            loss_rate: 0.0,
            is_battery_mobile: false,
            is_metered: true,
            load_ratio: 0.0,
        });
        assert_eq!(metered_cost, METRIC_INFINITY);
    }

    #[test]
    fn six_node_mesh_simulation_loop_freedom_failover_onion_blackhole_and_security() {
        // 6-node diamond/mesh topology with deterministic feasible backup paths:
        //        B (10ms) --- D (10ms)
        //       /     |   \  /   |    \
        //     A       |    \/    |     F
        //       \     |    /\    |    /
        //        C (25ms) --- E (15ms)
        // D->F=10, E->F=15 => B gets D (adv=10, total=20) & feasible backup E (adv=15 < 20, total=35)
        // C->E=12 => C gets E (adv=15, total=27) => A gets B (adv=20, total=30) & feasible backup C (adv=27 < 30, total=52)
        let node_ids = ["A", "B", "C", "D", "E", "F"];
        let mut keys: HashMap<String, [u8; 32]> = HashMap::new();
        for (i, id) in node_ids.iter().enumerate() {
            keys.insert((*id).to_owned(), make_key((i + 1) as u8));
        }

        let mut routers: HashMap<String, MeshRouter> = HashMap::new();
        let mut guards: HashMap<String, RouteSecurityGuard> = HashMap::new();

        for id in node_ids {
            routers.insert(id.to_owned(), MeshRouter::new(id));
            let mut domain = TrustDomain::default();
            let mut verifier = KeyedBlake3Verifier::default();
            for other in node_ids {
                domain.trust_peer(other);
                if let Some(k) = keys.get(other) {
                    verifier.register_key(other, *k);
                }
            }
            guards.insert(id.to_owned(), RouteSecurityGuard::new(domain, Box::new(verifier)));
        }

        let edges: [(&str, &str, u32); 10] = [
            ("A", "B", 10),
            ("A", "C", 25),
            ("B", "D", 10),
            ("B", "E", 20),
            ("B", "C", 15),
            ("C", "D", 20),
            ("C", "E", 12),
            ("D", "F", 10),
            ("E", "F", 15),
            ("D", "E", 15),
        ];

        let mut adj: HashMap<String, Vec<String>> = HashMap::new();
        for (u, v, rtt) in edges {
            let cost = LinkCostInput {
                rtt_ms: rtt,
                loss_rate: 0.0,
                is_battery_mobile: false,
                is_metered: false,
                load_ratio: 0.0,
            };
            if let Some(ru) = routers.get_mut(u) {
                ru.upsert_neighbor(v, cost);
            }
            if let Some(rv) = routers.get_mut(v) {
                rv.upsert_neighbor(u, cost);
            }
            adj.entry(u.to_owned()).or_default().push(v.to_owned());
            adj.entry(v.to_owned()).or_default().push(u.to_owned());
        }

        // Converge Babel updates over 5 synchronous rounds.
        let mut now_ms = 1_000u64;
        for _round in 0..5 {
            now_ms += 1_000;
            let mut updates: Vec<(String, RouteUpdate)> = Vec::new();
            for id in node_ids {
                if let (Some(r), Some(k)) = (routers.get(id), keys.get(id)) {
                    let mut upd = r.build_route_update();
                    let payload = canonical_route_update_bytes(&upd);
                    upd.signature = sign_announcement_blake3(k, &payload);
                    updates.push((id.to_owned(), upd));
                }
            }
            for (sender, upd) in updates {
                if let Some(peers) = adj.get(&sender) {
                    for peer in peers {
                        if let (Some(r), Some(g)) = (routers.get_mut(peer), guards.get_mut(peer)) {
                            let res = r.handle_route_update(&upd, now_ms, g);
                            assert!(res.is_ok(), "trusted signed update must succeed: {res:?}");
                        }
                    }
                }
            }
        }

        // Verify loop-freedom from every node to every other node by walking next-hops!
        for src in node_ids {
            for dst in node_ids {
                if src == dst {
                    continue;
                }
                let mut cur = src.to_owned();
                let mut visited = vec![cur.clone()];
                for _step in 0..=node_ids.len() {
                    if cur == dst {
                        break;
                    }
                    let next = routers
                        .get(&cur)
                        .and_then(|r| r.get_route(dst))
                        .map(|e| e.primary.next_hop.clone());
                    assert!(next.is_some(), "expected path from {src} to {dst} via {cur}");
                    if let Some(nh) = next {
                        assert!(
                            !visited.contains(&nh),
                            "routing loop detected from {src} to {dst}: {visited:?} -> {nh}"
                        );
                        visited.push(nh.clone());
                        cur = nh;
                    }
                }
                assert_eq!(cur, dst, "failed to reach {dst} from {src}");
            }
        }

        // Optimal path A -> F must go via B (cost 10+10+10 = 30), with disjoint backup via C!
        let a_to_f = routers.get("A").and_then(|r| r.get_route("F")).cloned();
        assert!(a_to_f.is_some());
        if let Some(entry) = a_to_f {
            assert_eq!(entry.primary.next_hop, "B");
            assert_eq!(entry.primary.total_metric, 30);
            assert_eq!(
                entry.backup.as_ref().map(|b| b.next_hop.as_str()),
                Some("C")
            );
        }

        // 1. Onion multi-hop forwarding: A -> B -> D -> F
        let hops = vec![
            OnionHopSpec {
                node_id: "B".into(),
                hop_key: make_key(101),
                circuit_id: make_cid(101),
            },
            OnionHopSpec {
                node_id: "D".into(),
                hop_key: make_key(102),
                circuit_id: make_cid(102),
            },
            OnionHopSpec {
                node_id: "F".into(),
                hop_key: make_key(103),
                circuit_id: make_cid(103),
            },
        ];
        let secret_msg = b"echo-v2.1-e2ee-ratchet-ciphertext";
        let env0 = build_onion_envelope(&hops, secret_msg, DEFAULT_HOP_LIMIT, 1);
        assert!(env0.is_ok());
        if let Ok(env0) = env0 {
            // Check 256B padded ciphertext alignment (32B MAC + multiple of 256B)
            assert_eq!((env0.layer.len() - ONION_TAG_LEN) % 256, 0);

            // Tampered layer MUST fail MAC verification
            let mut tampered = env0.clone();
            tampered.layer[40] ^= 0xFF;
            assert!(matches!(
                peel_layer(&tampered, &hops[0].hop_key),
                Err(NetError::UntrustedRoute(_))
            ));

            // Hop 1: B peels -> forwards to D with hop_limit=3
            let p1 = peel_layer(&env0, &hops[0].hop_key);
            assert!(matches!(p1, Ok(PeeledLayer::Forward { ref next_hop, .. }) if next_hop == "D"));
            if let Ok(PeeledLayer::Forward { envelope: env1, .. }) = p1 {
                assert_eq!(env1.hop_limit, 3);
                // Hop 2: D peels -> forwards to F with hop_limit=2
                let p2 = peel_layer(&env1, &hops[1].hop_key);
                assert!(
                    matches!(p2, Ok(PeeledLayer::Forward { ref next_hop, .. }) if next_hop == "F")
                );
                if let Ok(PeeledLayer::Forward { envelope: env2, .. }) = p2 {
                    assert_eq!(env2.hop_limit, 2);
                    // Hop 3: F peels -> DeliverLocal
                    let p3 = peel_layer(&env2, &hops[2].hop_key);
                    assert_eq!(
                        p3.ok(),
                        Some(PeeledLayer::DeliverLocal {
                            inner_payload: secret_msg.to_vec()
                        })
                    );
                }
            }
        }

        // Hop limit exhaustion: 3-hop path with hop_limit = 2 MUST fail with ErrHopLimitExceeded!
        if let Ok(short_env) = build_onion_envelope(&hops, secret_msg, 2, 0) {
            if let Ok(PeeledLayer::Forward { envelope: hop1, .. }) =
                peel_layer(&short_env, &hops[0].hop_key)
            {
                let err = peel_layer(&hop1, &hops[1].hop_key);
                assert!(matches!(err, Err(NetError::HopLimitExceeded(_))));
                if let Err(e) = err {
                    assert_eq!(EchoStatus::from(&e), EchoStatus::ErrHopLimitExceeded);
                }
            }
        }

        // Explicit hop_limit == 0 drop
        let zero_hop = RoutedEnvelope {
            circuit_id: make_cid(101).to_vec(),
            hop_limit: 0,
            priority: 1,
            layer: vec![0u8; 32 + 256],
        };
        assert!(matches!(
            peel_layer(&zero_hop, &hops[0].hop_key),
            Err(NetError::HopLimitExceeded(_))
        ));

        // 2. Multipath chunk scheduling across 2 paths (B and C)
        if let Some(ra) = routers.get("A") {
            let chunks: Vec<u64> = (0..10).collect();
            let sched = ra.schedule_multipath_chunks("F", &chunks, 3);
            assert!(sched.is_ok());
            if let Ok(assignments) = sched {
                assert_eq!(assignments.len(), 10);
                let used_b = assignments.iter().any(|(_, nh)| nh == "B");
                let used_c = assignments.iter().any(|(_, nh)| nh == "C");
                assert!(used_b && used_c, "multipath must stripe across B and C");
            }
        }

        // 3. Blackhole detection: B silently drops E2E packets -> A switches to C!
        if let Some(ra) = routers.get_mut("A") {
            let mut switched = false;
            for _ in 0..BLACKHOLE_MIN_SAMPLES {
                if ra.record_e2e_send("B") {
                    switched = true;
                }
            }
            assert!(switched, "blackhole detector must trigger after 5 unacked packets");
            assert_eq!(
                ra.get_route("F").map(|e| e.primary.next_hop.as_str()),
                Some("C"),
                "A must bypass blackhole relay B and route via backup C"
            );
        }

        // 4. Primary link failure on B: B loses link to D -> immediately switches to disjoint backup E!
        if let Some(rb) = routers.get_mut("B") {
            assert_eq!(
                rb.get_route("F").map(|e| e.primary.next_hop.as_str()),
                Some("D")
            );
            assert_eq!(
                rb.get_route("F")
                    .and_then(|e| e.backup.as_ref())
                    .map(|b| b.next_hop.as_str()),
                Some("E")
            );
            let _ = rb.remove_neighbor("D");
            assert_eq!(
                rb.get_route("F").map(|e| e.primary.next_hop.as_str()),
                Some("E"),
                "B must immediately switch to disjoint backup E when D disconnects"
            );

            // Babel feasibility loop-freedom check: stale metric >= FD(20) at same seqno=1 from C is rejected
            // and triggers a SeqnoRequest when B has no route to F.
            let _ = rb.remove_neighbor("E");
            assert!(rb.get_route("F").is_none());
            if let (Some(gb), Some(kc)) = (guards.get_mut("B"), keys.get("C")) {
                let mut unfeasible = RouteUpdate {
                    sender_device_id: "C".into(),
                    entries: vec![RouteUpdateEntry {
                        dest_id: "F".into(),
                        seqno: 1,
                        metric: 27, // >= FD(B,F)=20 at seqno=1 -> unfeasible!
                        router_id: "C".into(),
                        hop_count: 2,
                    }],
                    signature: Vec::new(),
                };
                unfeasible.signature =
                    sign_announcement_blake3(kc, &canonical_route_update_bytes(&unfeasible));
                now_ms += 1_000;
                let out = rb.handle_route_update(&unfeasible, now_ms, gb).ok();
                assert!(out.is_some());
                assert!(
                    rb.get_route("F").is_none(),
                    "unfeasible update must be rejected to guarantee loop-freedom"
                );
                if let Some(outcome) = out {
                    assert_eq!(outcome.starvation_requests.len(), 1);
                    let mut seq_req = outcome.starvation_requests[0].clone();
                    if let Some(kb) = keys.get("B") {
                        seq_req.signature =
                            sign_announcement_blake3(kb, &canonical_seqno_request_bytes(&seq_req));
                    }
                    // F receives SeqnoRequest, bumps seqno to 2, and emits fresh RouteUpdate
                    if let (Some(rf), Some(gf)) = (routers.get_mut("F"), guards.get_mut("F")) {
                        let refreshed = rf.handle_seqno_request(&seq_req, now_ms, gf).ok().flatten();
                        assert!(refreshed.is_some());
                        assert_eq!(rf.local_seqno(), 2);
                    }
                }
            }
        }

        // Graceful Withdraw from E drains F's routes off E
        if let (Some(re), Some(rf), Some(gf), Some(ke)) = (
            routers.get("E").cloned(),
            routers.get_mut("F"),
            guards.get_mut("F"),
            keys.get("E"),
        ) {
            let mut wd = re.build_withdraw(200);
            wd.signature = sign_announcement_blake3(ke, &canonical_withdraw_bytes(&wd));
            now_ms += 1_000;
            let res = rf.handle_withdraw(&wd, now_ms, gf);
            assert!(res.is_ok());
            assert!(rf.neighbors().get("E").is_some_and(|n| n.draining));
        }

        // 5. Security guardrails: forged signature, untrusted sender, and rate limit > 20/s
        if let (Some(ra), Some(ga)) = (routers.get_mut("A"), guards.get_mut("A")) {
            // Forged signature from trusted neighbor B
            let forged = RouteUpdate {
                sender_device_id: "B".into(),
                entries: vec![RouteUpdateEntry {
                    dest_id: "F".into(),
                    seqno: 99,
                    metric: 1,
                    router_id: "B".into(),
                    hop_count: 1,
                }],
                signature: vec![0xDE, 0xAD, 0xBE, 0xEF],
            };
            assert!(matches!(
                ra.handle_route_update(&forged, now_ms + 5_000, ga),
                Err(NetError::UntrustedRoute(_))
            ));

            // Untrusted stranger outside trust domain
            let stranger_key = make_key(250);
            let mut stranger_upd = RouteUpdate {
                sender_device_id: "STRANGER".into(),
                entries: vec![],
                signature: Vec::new(),
            };
            stranger_upd.signature =
                sign_announcement_blake3(&stranger_key, &canonical_route_update_bytes(&stranger_upd));
            assert!(matches!(
                ra.handle_route_update(&stranger_upd, now_ms + 5_000, ga),
                Err(NetError::UntrustedRoute(_))
            ));

            // Rate limit > 20 msg/s from neighbor C
            if let Some(kc) = keys.get("C") {
                let mut valid_c = RouteUpdate {
                    sender_device_id: "C".into(),
                    entries: vec![],
                    signature: Vec::new(),
                };
                valid_c.signature =
                    sign_announcement_blake3(kc, &canonical_route_update_bytes(&valid_c));
                let burst_ts = now_ms + 10_000;
                for _ in 0..20 {
                    assert!(ra.handle_route_update(&valid_c, burst_ts, ga).is_ok());
                }
                assert!(matches!(
                    ra.handle_route_update(&valid_c, burst_ts, ga),
                    Err(NetError::QuotaExceeded(_))
                ));
            }
        }
    }
}
