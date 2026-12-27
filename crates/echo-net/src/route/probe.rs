//! Network environment probing (`NetEnvProbe`) and live runtime profile (`NetEnv`)
//! for WP-9A Adaptive Overlay Routing (`PLAN_v2.1.md` §7.3.1, §7.4.3).

use std::collections::BTreeMap;
use std::net::{Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::mesh::NatType;
use crate::policy::{DeviceClass, MobilePowerMeshPolicy, PowerRuntimeState};

/// Default RTT threshold (ms) above which a link is considered weak/high-latency.
pub const WEAK_NET_RTT_THRESHOLD_MS: u32 = 250;

/// Default packet loss ratio above which a link is considered weak/lossy.
pub const WEAK_NET_LOSS_THRESHOLD: f32 = 0.08;

/// A peer discovered on the local LAN via mDNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanPeer {
    /// Peer device identifier.
    pub device_id: String,
    /// Local LAN socket address.
    pub addr: SocketAddr,
    /// Measured local round-trip time in milliseconds.
    pub rtt_ms: u32,
    /// Optional mDNS domain or local broadcast segment label.
    pub mdns_domain: Option<String>,
}

/// Live link quality and capability observation for a directly connected neighbor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NeighborLinkMetric {
    /// Neighbor device identifier.
    pub device_id: String,
    /// Smoothed round-trip time in milliseconds.
    pub rtt_ms: u32,
    /// Packet loss ratio in `[0.0, 1.0]`.
    pub loss_rate: f32,
    /// Advertised capability score from `NeighborHello`.
    pub capability_score: u32,
    /// Last observation timestamp in milliseconds.
    pub last_seen_ms: u64,
    /// Whether the neighbor is a battery-powered mobile device.
    pub is_battery_mobile: bool,
    /// Whether the neighbor is currently on a metered network.
    pub is_metered: bool,
    /// Neighbor's reported relay load ratio in `[0.0, 1.0]`.
    pub relay_load_ratio: f32,
    /// Whether the neighbor is on the same LAN (discovered via mDNS).
    pub same_lan: bool,
    /// Optional IPv6 `/64` prefix shared by the neighbor.
    pub ipv6_prefix_64: Option<[u8; 8]>,
    /// Optional mDNS domain label reported for the neighbor.
    pub mdns_domain: Option<String>,
}

impl NeighborLinkMetric {
    /// Converts `loss_rate` into parts-per-million (`loss_ppm`) for wire encoding.
    #[inline]
    pub fn loss_ppm(&self) -> u32 {
        (self.loss_rate.clamp(0.0, 1.0) * 1_000_000.0).round() as u32
    }

    /// Creates a `loss_rate` from wire `loss_ppm`.
    #[inline]
    pub fn loss_rate_from_ppm(loss_ppm: u32) -> f32 {
        ((loss_ppm.min(1_000_000)) as f32) / 1_000_000.0
    }
}

/// Complete network environment profile produced by [`NetEnvProbe`] (`PLAN_v2.1.md` §7.3.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetEnv {
    /// Detected NAT / reachability class from public STUN probing.
    pub nat_type: NatType,
    /// Whether this device has a globally routable IPv6 unicast address.
    pub ipv6_global_unicast: bool,
    /// Local IPv6 `/64` prefix when global unicast IPv6 is available.
    pub ipv6_prefix_64: Option<[u8; 8]>,
    /// Local mDNS domain / LAN segment label if detected.
    pub mdns_domain: Option<String>,
    /// ECHO devices discovered on the local LAN via mDNS.
    pub mdns_lan_peers: Vec<LanPeer>,
    /// Mapped external port obtained via UPnP / NAT-PMP, if available.
    pub upnp_mapped_port: Option<u16>,
    /// Live power and uplink state (desktop/mobile, foreground, charging, Wi-Fi).
    pub power_state: PowerRuntimeState,
    /// Active 4-tier user power/mesh policy.
    pub power_policy: MobilePowerMeshPolicy,
    /// Whether the active uplink is metered (e.g. cellular data plan).
    pub metered_network: bool,
    /// Continuous uptime in seconds for capability scoring.
    pub uptime_secs: u64,
    /// Estimated uplink bandwidth in Mbps.
    pub upload_bandwidth_mbps: u32,
    /// Current relay bandwidth utilization ratio in `[0.0, 1.0]`.
    pub relay_load_ratio: f32,
    /// Observed link quality metrics keyed by neighbor `device_id`.
    pub neighbors: BTreeMap<String, NeighborLinkMetric>,
}

impl Default for NetEnv {
    fn default() -> Self {
        Self {
            nat_type: NatType::RestrictedCone,
            ipv6_global_unicast: false,
            ipv6_prefix_64: None,
            mdns_domain: None,
            mdns_lan_peers: Vec::new(),
            upnp_mapped_port: None,
            power_state: PowerRuntimeState {
                device: DeviceClass::Desktop,
                is_foreground: true,
                is_charging: true,
                on_wifi_or_ethernet: true,
            },
            power_policy: MobilePowerMeshPolicy::Smart,
            metered_network: false,
            uptime_secs: 0,
            upload_bandwidth_mbps: 50,
            relay_load_ratio: 0.0,
            neighbors: BTreeMap::new(),
        }
    }
}

impl NetEnv {
    /// Returns `true` if this device is publicly reachable (public IPv4/IPv6 or UPnP mapped port).
    #[inline]
    pub fn is_publicly_reachable(&self) -> bool {
        self.nat_type == NatType::PublicOrIpv6
            || self.ipv6_global_unicast
            || self.upnp_mapped_port.is_some()
    }

    /// Returns `true` if this device is currently a battery-powered mobile device.
    #[inline]
    pub fn is_battery_mobile(&self) -> bool {
        self.power_state.device == DeviceClass::Mobile && !self.power_state.is_charging
    }

    /// Returns `true` if this device is a plugged-in desktop/server.
    #[inline]
    pub fn is_desktop_plugged_in(&self) -> bool {
        self.power_state.device == DeviceClass::Desktop && self.power_state.is_charging
    }

    /// Evaluates whether this device is allowed to serve as a multi-hop relay or tree trunk.
    ///
    /// Metered networks and battery-powered mobile devices (unless explicitly `FullMeshNode`
    /// with cellular opt-in) are prohibited from relaying.
    pub fn can_serve_as_relay(
        &self,
        mobile_charging_relay_opt_in: bool,
        allow_cellular_relay: bool,
    ) -> bool {
        if self.metered_network && !allow_cellular_relay {
            return false;
        }
        if self.is_battery_mobile() && self.power_policy != MobilePowerMeshPolicy::FullMeshNode {
            return false;
        }
        let caps = self.power_policy.evaluate(
            self.power_state,
            mobile_charging_relay_opt_in,
            allow_cellular_relay,
        );
        caps.allow_blind_relay
    }

    /// Returns `true` if observed neighbor links indicate a high-loss or high-latency weak network.
    pub fn is_weak_network(&self) -> bool {
        if self.neighbors.is_empty() {
            return false;
        }
        let count = self.neighbors.len() as f32;
        let avg_loss: f32 = self.neighbors.values().map(|n| n.loss_rate).sum::<f32>() / count;
        let avg_rtt: f32 =
            self.neighbors.values().map(|n| n.rtt_ms as f32).sum::<f32>() / count;
        avg_loss >= WEAK_NET_LOSS_THRESHOLD || avg_rtt >= WEAK_NET_RTT_THRESHOLD_MS as f32
    }

    /// Checks whether `device_id` was discovered on the local LAN via mDNS.
    pub fn is_same_lan_peer(&self, device_id: &str) -> bool {
        self.mdns_lan_peers.iter().any(|p| p.device_id == device_id)
            || self
                .neighbors
                .get(device_id)
                .is_some_and(|n| n.same_lan)
    }
}

/// Extracts the `/64` prefix of a global unicast IPv6 address, returning `None` for non-global
/// addresses (loopback, link-local, unique-local, multicast, unspecified).
pub fn extract_global_ipv6_prefix_64(addr: Ipv6Addr) -> Option<[u8; 8]> {
    let segs = addr.segments();
    // Global unicast IPv6 is 2000::/3 (top 3 bits == 001).
    if (segs[0] & 0xE000) != 0x2000 {
        return None;
    }
    let octets = addr.octets();
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&octets[..8]);
    Some(prefix)
}

/// Stateful environment probe collector maintaining the live [`NetEnv`] profile.
#[derive(Debug, Clone, Default)]
pub struct NetEnvProbe {
    env: NetEnv,
    probe_generation: u64,
}

impl NetEnvProbe {
    /// Creates a new probe initialized with `env`.
    pub fn new(env: NetEnv) -> Self {
        Self {
            env,
            probe_generation: 0,
        }
    }

    /// Returns an immutable snapshot of the current [`NetEnv`].
    #[inline]
    pub fn snapshot(&self) -> &NetEnv {
        &self.env
    }

    /// Returns the monotonic count of network-environment updates observed.
    #[inline]
    pub const fn generation(&self) -> u64 {
        self.probe_generation
    }

    /// Updates detected NAT type from public STUN pool probing.
    pub fn update_nat_type(&mut self, nat_type: NatType) {
        self.env.nat_type = nat_type;
        self.probe_generation = self.probe_generation.saturating_add(1);
    }

    /// Updates IPv6 global unicast reachability from a local interface address.
    pub fn update_ipv6_address(&mut self, addr: Option<Ipv6Addr>) {
        match addr.and_then(extract_global_ipv6_prefix_64) {
            Some(prefix) => {
                self.env.ipv6_global_unicast = true;
                self.env.ipv6_prefix_64 = Some(prefix);
            }
            None => {
                self.env.ipv6_global_unicast = false;
                self.env.ipv6_prefix_64 = None;
            }
        }
        self.probe_generation = self.probe_generation.saturating_add(1);
    }

    /// Replaces the current mDNS LAN peer discovery table and optional domain label.
    pub fn update_mdns_peers(&mut self, mdns_domain: Option<String>, peers: Vec<LanPeer>) {
        self.env.mdns_domain = mdns_domain;
        self.env.mdns_lan_peers = peers;
        self.probe_generation = self.probe_generation.saturating_add(1);
    }

    /// Updates the UPnP / NAT-PMP external mapped port availability.
    pub fn update_upnp_port(&mut self, mapped_port: Option<u16>) {
        self.env.upnp_mapped_port = mapped_port;
        self.probe_generation = self.probe_generation.saturating_add(1);
    }

    /// Updates live power, charging, metered-network, and policy state.
    pub fn update_power_and_network(
        &mut self,
        power_state: PowerRuntimeState,
        power_policy: MobilePowerMeshPolicy,
        metered_network: bool,
    ) {
        self.env.power_state = power_state;
        self.env.power_policy = power_policy;
        self.env.metered_network = metered_network;
        self.probe_generation = self.probe_generation.saturating_add(1);
    }

    /// Updates uptime, upload bandwidth estimate, and current relay load ratio.
    pub fn update_capacity(
        &mut self,
        uptime_secs: u64,
        upload_bandwidth_mbps: u32,
        relay_load_ratio: f32,
    ) {
        self.env.uptime_secs = uptime_secs;
        self.env.upload_bandwidth_mbps = upload_bandwidth_mbps;
        self.env.relay_load_ratio = relay_load_ratio.clamp(0.0, 1.0);
        self.probe_generation = self.probe_generation.saturating_add(1);
    }

    /// Records or updates an EWMA-smoothed RTT/loss observation for a neighbor.
    pub fn record_neighbor_observation(&mut self, obs: NeighborLinkMetric) {
        let clamped_loss = obs.loss_rate.clamp(0.0, 1.0);
        let clamped_load = obs.relay_load_ratio.clamp(0.0, 1.0);
        match self.env.neighbors.get_mut(&obs.device_id) {
            Some(existing) => {
                // Smooth RTT & loss with alpha = 0.25 to dampen transient jitter.
                existing.rtt_ms = ((existing.rtt_ms as f32) * 0.75 + (obs.rtt_ms as f32) * 0.25)
                    .round() as u32;
                existing.loss_rate = (existing.loss_rate * 0.75 + clamped_loss * 0.25).clamp(0.0, 1.0);
                existing.capability_score = obs.capability_score;
                existing.last_seen_ms = obs.last_seen_ms;
                existing.is_battery_mobile = obs.is_battery_mobile;
                existing.is_metered = obs.is_metered;
                existing.relay_load_ratio = clamped_load;
                existing.same_lan = obs.same_lan;
                existing.ipv6_prefix_64 = obs.ipv6_prefix_64;
                existing.mdns_domain = obs.mdns_domain;
            }
            None => {
                let mut entry = obs;
                entry.loss_rate = clamped_loss;
                entry.relay_load_ratio = clamped_load;
                self.env.neighbors.insert(entry.device_id.clone(), entry);
            }
        }
        self.probe_generation = self.probe_generation.saturating_add(1);
    }

    /// Removes a neighbor observation when a link disconnects or times out.
    pub fn remove_neighbor(&mut self, device_id: &str) -> Option<NeighborLinkMetric> {
        let removed = self.env.neighbors.remove(device_id);
        if removed.is_some() {
            self.probe_generation = self.probe_generation.saturating_add(1);
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn ipv6_global_unicast_extraction_and_probe_lifecycle() {
        let global: Ipv6Addr = "2001:db8:abcd:0012::42".parse().unwrap_or(Ipv6Addr::UNSPECIFIED);
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap_or(Ipv6Addr::UNSPECIFIED);
        let ula: Ipv6Addr = "fd12:3456:789a::1".parse().unwrap_or(Ipv6Addr::UNSPECIFIED);

        assert_eq!(
            extract_global_ipv6_prefix_64(global),
            Some([0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0x00, 0x12])
        );
        assert_eq!(extract_global_ipv6_prefix_64(link_local), None);
        assert_eq!(extract_global_ipv6_prefix_64(ula), None);

        let mut probe = NetEnvProbe::default();
        probe.update_nat_type(NatType::Symmetric);
        assert!(!probe.snapshot().is_publicly_reachable());

        probe.update_ipv6_address(Some(global));
        assert!(probe.snapshot().is_publicly_reachable());

        probe.update_ipv6_address(None);
        probe.update_upnp_port(Some(42420));
        assert!(probe.snapshot().is_publicly_reachable());

        probe.update_mdns_peers(
            Some("home.local".into()),
            vec![LanPeer {
                device_id: "peer-lan-1".into(),
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 9000),
                rtt_ms: 2,
                mdns_domain: Some("home.local".into()),
            }],
        );
        assert!(probe.snapshot().is_same_lan_peer("peer-lan-1"));
        assert!(!probe.snapshot().is_same_lan_peer("peer-remote"));

        // Metered network prohibits relay unless allow_cellular_relay is set
        probe.update_power_and_network(
            PowerRuntimeState {
                device: DeviceClass::Mobile,
                is_foreground: true,
                is_charging: false,
                on_wifi_or_ethernet: false,
            },
            MobilePowerMeshPolicy::Smart,
            true,
        );
        assert!(!probe.snapshot().can_serve_as_relay(true, false));
    }
}
