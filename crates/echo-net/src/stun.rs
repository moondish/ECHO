//! RFC 5389 STUN Binding Request / `XOR-MAPPED-ADDRESS` Response codec and live UDP reflector
//! probe for discovering public IPv4/IPv6 endpoints and NAT behavior without touching user data.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

use crate::error::NetError;

/// Default STUN UDP probe timeout.
pub const DEFAULT_STUN_TIMEOUT: Duration = Duration::from_secs(3);

/// Classified NAT mapping behavior discovered by probing two distinct STUN reflectors (`WP-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatMappingBehavior {
    /// Reflexive endpoint equals the local socket address (no NAT).
    DirectPublic,
    /// Two distinct STUN servers observed the exact same reflexive `(ip, port)` (Cone NAT, hole-punchable).
    EndpointIndependent,
    /// Two distinct STUN servers observed different reflexive ports/IPs (Symmetric NAT, needs relay/fallback).
    AddressPortDependentSymmetric,
    /// STUN probes timed out or failed (UDP blocked).
    BlockedOrUnknown,
}

/// Default public STUN server pool (`PLAN_v2.1.md` §4.2, customizable by user).
pub const DEFAULT_PUBLIC_STUN_POOL: [&str; 3] = [
    "stun.cloudflare.com:3478",
    "stun.l.google.com:19302",
    "stun.stunprotocol.org:3478",
];

const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS_RESPONSE: u16 = 0x0101;
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Encodes a 20-byte RFC 5389 STUN Binding Request with a 12-byte `transaction_id`.
pub fn encode_stun_binding_request(transaction_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&transaction_id);
    pkt
}

/// Encodes an RFC 5389 STUN Binding Success Response carrying `XOR-MAPPED-ADDRESS` for `mapped`.
pub fn encode_stun_binding_response(transaction_id: [u8; 12], mapped: SocketAddr) -> Vec<u8> {
    let mut attr_val = Vec::with_capacity(20);
    attr_val.push(0x00);
    let xport = mapped.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match mapped.ip() {
        IpAddr::V4(v4) => {
            attr_val.push(0x01); // IPv4 family
            attr_val.extend_from_slice(&xport.to_be_bytes());
            let xip = u32::from_be_bytes(v4.octets()) ^ STUN_MAGIC_COOKIE;
            attr_val.extend_from_slice(&xip.to_be_bytes());
        }
        IpAddr::V6(v6) => {
            attr_val.push(0x02); // IPv6 family
            attr_val.extend_from_slice(&xport.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(&transaction_id);
            let mut xip = v6.octets();
            for i in 0..16 {
                xip[i] ^= mask[i];
            }
            attr_val.extend_from_slice(&xip);
        }
    }

    let attr_total_len = 4 + attr_val.len();
    let mut pkt = Vec::with_capacity(20 + attr_total_len);
    pkt.extend_from_slice(&STUN_BINDING_SUCCESS_RESPONSE.to_be_bytes());
    pkt.extend_from_slice(&(attr_total_len as u16).to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&transaction_id);
    pkt.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    pkt.extend_from_slice(&(attr_val.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&attr_val);
    pkt
}

/// Decodes an RFC 5389 STUN Binding Success Response and extracts the `XOR-MAPPED-ADDRESS`.
pub fn decode_stun_binding_response(
    pkt: &[u8],
    expected_tx_id: &[u8; 12],
) -> Result<SocketAddr, NetError> {
    if pkt.len() < 20 {
        return Err(NetError::InvalidArg("STUN packet shorter than 20 bytes".into()));
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    if msg_type != STUN_BINDING_SUCCESS_RESPONSE {
        return Err(NetError::InvalidArg(format!("unexpected STUN type {msg_type:#06X}")));
    }
    let magic = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if magic != STUN_MAGIC_COOKIE {
        return Err(NetError::InvalidArg("invalid STUN magic cookie".into()));
    }
    if &pkt[8..20] != expected_tx_id {
        return Err(NetError::InvalidArg("STUN transaction ID mismatch".into()));
    }

    let mut pos = 20usize;
    while pos + 4 <= pkt.len() {
        let attr_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let attr_len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > pkt.len() {
            break;
        }
        if attr_type == ATTR_XOR_MAPPED_ADDRESS && attr_len >= 8 {
            let family = pkt[pos + 1];
            let xport = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
            let port = xport ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            if family == 0x01 && attr_len >= 8 {
                let xip = u32::from_be_bytes([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]);
                let ip = Ipv4Addr::from(xip ^ STUN_MAGIC_COOKIE);
                return Ok(SocketAddr::new(IpAddr::V4(ip), port));
            }
            if family == 0x02 && attr_len >= 20 {
                let mut mask = [0u8; 16];
                mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                mask[4..16].copy_from_slice(expected_tx_id);
                let mut ip_bytes = [0u8; 16];
                ip_bytes.copy_from_slice(&pkt[pos + 4..pos + 20]);
                for i in 0..16 {
                    ip_bytes[i] ^= mask[i];
                }
                return Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_bytes)), port));
            }
        }
        // Attributes are padded to 4-byte boundaries.
        pos += (attr_len + 3) & !3;
    }

    Err(NetError::Unreachable("STUN response missing XOR-MAPPED-ADDRESS".into()))
}

/// Probes a live UDP STUN server at `stun_addr` with default timeout and source-address verification.
pub async fn probe_stun_udp(
    socket: &UdpSocket,
    stun_addr: SocketAddr,
    tx_id: [u8; 12],
) -> Result<SocketAddr, NetError> {
    probe_stun_udp_with_timeout(socket, stun_addr, tx_id, DEFAULT_STUN_TIMEOUT).await
}

/// Probes a live UDP STUN server at `stun_addr` with explicit `timeout`, strictly verifying
/// the responder's source [`SocketAddr`] matches `stun_addr` (ignoring spoofed packets, `WP-16`).
pub async fn probe_stun_udp_with_timeout(
    socket: &UdpSocket,
    stun_addr: SocketAddr,
    tx_id: [u8; 12],
    timeout: Duration,
) -> Result<SocketAddr, NetError> {
    let req = encode_stun_binding_request(tx_id);
    socket
        .send_to(&req, stun_addr)
        .await
        .map_err(|e| NetError::Unreachable(format!("STUN send failed: {e}")))?;

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 256];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(NetError::Unreachable(format!(
                "STUN probe to {stun_addr} timed out"
            )));
        }
        let recv_res = tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await;
        let (n, from_addr) = match recv_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return Err(NetError::Unreachable(format!("STUN recv failed: {e}"))),
            Err(_) => {
                return Err(NetError::Unreachable(format!(
                    "STUN probe to {stun_addr} timed out"
                )))
            }
        };
        if from_addr != stun_addr {
            continue;
        }
        if let Ok(mapped) = decode_stun_binding_response(&buf[..n], &tx_id) {
            return Ok(mapped);
        }
    }
}

/// Classifies NAT mapping behavior by probing two independent STUN reflectors from the same
/// local UDP socket (`WP-16`).
pub async fn classify_nat_behavior(
    socket: &UdpSocket,
    server_a: SocketAddr,
    server_b: SocketAddr,
    timeout: Duration,
) -> (NatMappingBehavior, Option<SocketAddr>) {
    let mut tx_a = [0u8; 12];
    let mut tx_b = [0u8; 12];
    let _ = getrandom::getrandom(&mut tx_a);
    let _ = getrandom::getrandom(&mut tx_b);

    let Ok(mapped_a) = probe_stun_udp_with_timeout(socket, server_a, tx_a, timeout).await else {
        return (NatMappingBehavior::BlockedOrUnknown, None);
    };
    let Ok(mapped_b) = probe_stun_udp_with_timeout(socket, server_b, tx_b, timeout).await else {
        return (NatMappingBehavior::EndpointIndependent, Some(mapped_a));
    };

    if socket.local_addr().ok() == Some(mapped_a) && mapped_a == mapped_b {
        (NatMappingBehavior::DirectPublic, Some(mapped_a))
    } else if mapped_a == mapped_b {
        (NatMappingBehavior::EndpointIndependent, Some(mapped_a))
    } else {
        (NatMappingBehavior::AddressPortDependentSymmetric, Some(mapped_a))
    }
}
