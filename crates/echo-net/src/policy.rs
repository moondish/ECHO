//! User-sovereign power & Mesh collaboration policies (`MobilePowerMeshPolicy`),
//! three-tier hole-punching/relay pool boundaries, NAT table guard with optional
//! `Uncapped / Power-User Override`, and IP-Shield privacy controls.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Device platform class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceClass {
    /// Linux or Windows desktop/server.
    Desktop,
    /// Android mobile device.
    Mobile,
}

/// Live runtime power & connectivity state of the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerRuntimeState {
    /// Device class.
    pub device: DeviceClass,
    /// Whether the app is currently in the foreground (screen on / active).
    pub is_foreground: bool,
    /// Whether the device is plugged into external power.
    pub is_charging: bool,
    /// Whether the active uplink is Wi-Fi / Ethernet (vs. metered cellular).
    pub on_wifi_or_ethernet: bool,
}

/// Four-tier user-controlled power & Mesh collaboration policy per `PLAN_v2.1.md` §4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum MobilePowerMeshPolicy {
    /// Extreme battery saver: heartbeat only in foreground, pure leaf node.
    Eco,
    /// Balanced default: foreground & charging Wi-Fi keepalive; foreground `DCUtR`;
    /// mobile relay only if plugged-in + Wi-Fi + manually opted in.
    #[default]
    Smart,
    /// Always-on direct P2P: background keepalive + foreground service / WakeLock + `DCUtR`,
    /// no bulk traffic relaying for others.
    AlwaysOnDirect,
    /// Full Mesh super-peer: unlocks mobile leaf restriction, participates in `GossipSub`
    /// trunk and `Circuit Relay v2` blind relaying (with optional cellular permission).
    FullMeshNode,
}

/// Effective runtime capabilities computed from [`MobilePowerMeshPolicy`] + [`PowerRuntimeState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveMeshCapabilities {
    /// Whether NAT keepalive heartbeats are actively sent.
    pub keepalive_heartbeat: bool,
    /// Whether lightweight `DCUtR` mutual-peer introduction (1~2 KB) is enabled.
    pub allow_dcutr_introducer: bool,
    /// Whether `Circuit Relay v2` blind traffic relaying is permitted.
    pub allow_blind_relay: bool,
    /// Whether this device may serve as a `GossipSub` high-fanout trunk node.
    pub allow_gossip_trunk: bool,
    /// Whether Android Foreground Service + WakeLock should be requested.
    pub require_android_foreground_service: bool,
}

impl MobilePowerMeshPolicy {
    /// Evaluates effective capabilities given live power state and user opt-in flags.
    pub fn evaluate(
        self,
        state: PowerRuntimeState,
        mobile_charging_relay_opt_in: bool,
        allow_cellular_relay: bool,
    ) -> EffectiveMeshCapabilities {
        let link_ok_for_relay = state.on_wifi_or_ethernet || allow_cellular_relay;

        match self {
            Self::Eco => EffectiveMeshCapabilities {
                keepalive_heartbeat: state.is_foreground,
                allow_dcutr_introducer: false,
                allow_blind_relay: false,
                allow_gossip_trunk: false,
                require_android_foreground_service: false,
            },
            Self::Smart => {
                let keepalive = state.is_foreground
                    || (state.is_charging && state.on_wifi_or_ethernet)
                    || state.device == DeviceClass::Desktop;
                let dcutr = state.is_foreground || state.device == DeviceClass::Desktop;
                let relay = match state.device {
                    DeviceClass::Desktop => true,
                    DeviceClass::Mobile => {
                        state.is_charging && state.on_wifi_or_ethernet && mobile_charging_relay_opt_in
                    }
                };
                EffectiveMeshCapabilities {
                    keepalive_heartbeat: keepalive,
                    allow_dcutr_introducer: dcutr,
                    allow_blind_relay: relay,
                    allow_gossip_trunk: state.device == DeviceClass::Desktop || relay,
                    require_android_foreground_service: false,
                }
            }
            Self::AlwaysOnDirect => EffectiveMeshCapabilities {
                keepalive_heartbeat: true,
                allow_dcutr_introducer: true,
                allow_blind_relay: false,
                allow_gossip_trunk: state.device == DeviceClass::Desktop,
                require_android_foreground_service: state.device == DeviceClass::Mobile,
            },
            Self::FullMeshNode => EffectiveMeshCapabilities {
                keepalive_heartbeat: true,
                allow_dcutr_introducer: true,
                allow_blind_relay: link_ok_for_relay,
                allow_gossip_trunk: link_ok_for_relay,
                require_android_foreground_service: state.device == DeviceClass::Mobile,
            },
        }
    }
}

/// Three-tier hole-punching & relay pool visibility boundary per `PLAN_v2.1.md` §4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayPoolTier {
    /// Tier 1: Fixed 24/7 community `echo-server --public-rendezvous` bootstrap pool.
    StaticPublicPool,
    /// Tier 2 (Desktop default): Exposed ONLY to friends and same-group members.
    PrivateGroupMeshPool,
    /// Tier 3 (Manual Opt-in): Public Kademlia DHT super-peer pool.
    PublicDhtSuperPeerPool,
}

/// Home-router NAT table guard with optional `Uncapped / Power-User Override`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatTableGuardConfig {
    /// Default safe cap on concurrent UDP relay/punch slots (128..=256 for home routers).
    pub max_concurrent_slots: u32,
    /// Default safe cap on hole-punching introductions per second (`<= 30/s`).
    pub max_punches_per_sec: u32,
    /// Default upload bandwidth budget in KiB/s (`0` = unlimited when `uncapped_override` is set).
    pub max_relay_upload_kib_s: u32,
    /// Power-user override for x86 soft-routers, NAS, or dedicated servers: disables software caps.
    pub uncapped_override: bool,
}

impl Default for NatTableGuardConfig {
    fn default() -> Self {
        Self {
            max_concurrent_slots: 192,
            max_punches_per_sec: 30,
            max_relay_upload_kib_s: 2048,
            uncapped_override: false,
        }
    }
}

impl NatTableGuardConfig {
    /// Checks whether a new concurrent slot may be admitted.
    #[inline]
    pub const fn allows_slot(&self, current_active: u32) -> bool {
        self.uncapped_override || current_active < self.max_concurrent_slots
    }

    /// Checks whether a punch rate is within the guard.
    #[inline]
    pub const fn allows_punch_rate(&self, current_rate_per_sec: u32) -> bool {
        self.uncapped_override || current_rate_per_sec < self.max_punches_per_sec
    }
}

/// Admission configuration for Tier 3 Public DHT Super-Peer Pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicDhtAdmissionConfig {
    /// Explicit user opt-in for public hole-punching.
    pub opt_in_public_punch: bool,
    /// Explicit user opt-in for public blind relaying.
    pub opt_in_public_relay: bool,
    /// Minimum continuous uptime before joining public DHT (default 20 minutes).
    pub required_uptime_secs: u64,
    /// Dedicated always-on server override skipping the 20-minute warmup gate.
    pub skip_warmup_gate: bool,
    /// NAT table guard configuration.
    pub nat_guard: NatTableGuardConfig,
}

impl Default for PublicDhtAdmissionConfig {
    fn default() -> Self {
        Self {
            opt_in_public_punch: false,
            opt_in_public_relay: false,
            required_uptime_secs: 20 * 60,
            skip_warmup_gate: false,
            nat_guard: NatTableGuardConfig::default(),
        }
    }
}

impl PublicDhtAdmissionConfig {
    /// Returns `true` if this node is eligible to advertise in Tier 3 Public DHT.
    pub fn can_join_public_dht(&self, has_public_reachability: bool, continuous_uptime: Duration) -> bool {
        if (!self.opt_in_public_punch && !self.opt_in_public_relay) || !has_public_reachability {
            return false;
        }
        self.skip_warmup_gate || continuous_uptime.as_secs() >= self.required_uptime_secs
    }
}
