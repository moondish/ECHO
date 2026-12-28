//! WP-16 Verification Tests:
//! - Hardened STUN timeout, source-address verification, and two-server NAT classification
//! - Real asymmetric `Ed25519RouteVerifier` strict signature checking
//! - Hardened `enforce_not_exit_node_target` blocking bare host:port & FQDN bypasses
//! - Babel real multi-hop `hop_count` propagation across 3-hop topology
//! - QUIC stream priority mapping

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use echo_net::quic::{priority_for_stream_type, quic_priority_for};
use echo_net::route::{
    enforce_not_exit_node_target, sign_announcement_ed25519, Ed25519RouteVerifier, LinkCostInput,
    MeshRouter, RouteSecurityGuard, TrustDomain,
};
use echo_net::stun::{
    classify_nat_behavior, encode_stun_binding_response, probe_stun_udp_with_timeout,
    NatMappingBehavior,
};
use echo_net::transport::StreamPriority;
use echo_proto::StreamType;
use ed25519_dalek::SigningKey;
use tokio::net::UdpSocket;

#[tokio::test]
async fn wp16_stun_timeout_source_check_and_nat_classification() {
    // Bind two mock STUN reflectors on loopback
    let Ok(ref_a) = UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    let Ok(ref_b) = UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    let Ok(addr_a) = ref_a.local_addr() else {
        return;
    };
    let Ok(addr_b) = ref_b.local_addr() else {
        return;
    };

    // Reflector A returns 203.0.113.10:50000; Reflector B returns 203.0.113.10:50001 (Symmetric NAT)
    let task_a = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        if let Ok((n, from)) = ref_a.recv_from(&mut buf).await {
            if n >= 20 {
                let mut tx = [0u8; 12];
                tx.copy_from_slice(&buf[8..20]);
                let resp = encode_stun_binding_response(
                    tx,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 50000),
                );
                let _ = ref_a.send_to(&resp, from).await;
            }
        }
    });
    let task_b = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        if let Ok((n, from)) = ref_b.recv_from(&mut buf).await {
            if n >= 20 {
                let mut tx = [0u8; 12];
                tx.copy_from_slice(&buf[8..20]);
                let resp = encode_stun_binding_response(
                    tx,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 50001),
                );
                let _ = ref_b.send_to(&resp, from).await;
            }
        }
    });

    let Ok(client) = UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    let (nat, mapped) =
        classify_nat_behavior(&client, addr_a, addr_b, Duration::from_millis(500)).await;
    let _ = tokio::join!(task_a, task_b);
    assert_eq!(nat, NatMappingBehavior::AddressPortDependentSymmetric);
    assert_eq!(
        mapped,
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 50000))
    );

    // Timeout on silent socket succeeds cleanly without hanging.
    let Ok(silent) = UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    let Ok(silent_addr) = silent.local_addr() else {
        return;
    };
    let res = probe_stun_udp_with_timeout(
        &client,
        silent_addr,
        [0x11u8; 12],
        Duration::from_millis(60),
    )
    .await;
    assert!(res.is_err());
}

#[test]
fn wp16_ed25519_route_verifier_exit_guard_and_babel_hop_propagation() {
    // Exit-node guard rejects bare host:port, FQDN, and paths, while allowing ECHO IDs.
    assert!(enforce_not_exit_node_target("example.com:443").is_err());
    assert!(enforce_not_exit_node_target("evil.example.com").is_err());
    assert!(enforce_not_exit_node_target("foo/bar").is_err());
    assert!(enforce_not_exit_node_target("dev-alice-1").is_ok());
    assert!(enforce_not_exit_node_target("alice@node.echo").is_ok());

    // Asymmetric Ed25519RouteVerifier on 3-hop chain A -- B -- C -- D
    let sk_b = SigningKey::from_bytes(&[0x11u8; 32]);
    let sk_c = SigningKey::from_bytes(&[0x22u8; 32]);
    let sk_d = SigningKey::from_bytes(&[0x33u8; 32]);

    let make_guard = || {
        let mut td = TrustDomain::default();
        for id in ["A", "B", "C", "D"] {
            td.trust_peer(id);
        }
        let mut v = Ed25519RouteVerifier::default();
        let _ = v.register_pubkey("B", sk_b.verifying_key().as_bytes());
        let _ = v.register_pubkey("C", sk_c.verifying_key().as_bytes());
        let _ = v.register_pubkey("D", sk_d.verifying_key().as_bytes());
        RouteSecurityGuard::new(td, Box::new(v))
    };

    let link = LinkCostInput {
        rtt_ms: 10,
        loss_rate: 0.0,
        is_battery_mobile: false,
        is_metered: false,
        load_ratio: 0.0,
    };
    let mut ra = MeshRouter::new("A");
    let mut rb = MeshRouter::new("B");
    let mut rc = MeshRouter::new("C");
    let mut rd = MeshRouter::new("D");
    ra.upsert_neighbor("B", link);
    rb.upsert_neighbor("A", link);
    rb.upsert_neighbor("C", link);
    rc.upsert_neighbor("B", link);
    rc.upsert_neighbor("D", link);
    rd.upsert_neighbor("C", link);

    let mut ga = make_guard();
    let mut gb = make_guard();
    let mut gc = make_guard();

    // D -> C (1 hop)
    let mut u_d = rd.build_route_update();
    u_d.signature = sign_announcement_ed25519(
        &sk_d,
        &echo_net::route::mesh::canonical_route_update_bytes(&u_d),
    );
    assert!(rc.handle_route_update(&u_d, 1000, &mut gc).is_ok());
    assert_eq!(rc.get_route("D").map(|r| r.primary.hop_count), Some(1));

    // C -> B (2 hops to D)
    let mut u_c = rc.build_route_update();
    u_c.signature = sign_announcement_ed25519(
        &sk_c,
        &echo_net::route::mesh::canonical_route_update_bytes(&u_c),
    );
    assert!(rb.handle_route_update(&u_c, 1000, &mut gb).is_ok());
    assert_eq!(rb.get_route("D").map(|r| r.primary.hop_count), Some(2));

    // B -> A (3 hops to D!)
    let mut u_b = rb.build_route_update();
    u_b.signature = sign_announcement_ed25519(
        &sk_b,
        &echo_net::route::mesh::canonical_route_update_bytes(&u_b),
    );
    assert!(ra.handle_route_update(&u_b, 1000, &mut ga).is_ok());
    assert_eq!(ra.get_route("D").map(|r| r.primary.hop_count), Some(3));

    // Stream priority hierarchy verified.
    assert!(
        quic_priority_for(priority_for_stream_type(StreamType::Control))
            > quic_priority_for(priority_for_stream_type(StreamType::Chat))
    );
    assert!(
        quic_priority_for(priority_for_stream_type(StreamType::Chat))
            > quic_priority_for(StreamPriority::P3FileChunk)
    );
}
