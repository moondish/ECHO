//! Real `quinn` QUIC (TLS 1.3) P2P endpoint carrying multiplexed `EchoFrameV2` streams
//! with peer-certificate BLAKE3 fingerprint pinning (no WebPKI CA dependency for P2P).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use echo_proto::models::{RouteControlMessage, RoutedEnvelope};
use echo_proto::{CompressionAlgo, EchoFrameV2, StreamType, FRAME_HEADER_LEN};
use prost::Message as ProstMessage;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use subtle::ConstantTimeEq;

use crate::error::NetError;
use crate::route::enforce_not_exit_node_target;
use crate::transport::StreamPriority;

/// ALPN protocol identifier for ECHO v2 QUIC streams.
pub const ECHO_QUIC_ALPN: &[u8] = b"echo-v2";

/// Peer-to-peer TLS 1.3 verifier that pins the remote peer's exact certificate `BLAKE3` digest
/// (exchanged out-of-band via PQXDH / QR / `DCUtR` signed coordinates) in constant time.
#[derive(Debug)]
struct PinnedCertVerifier {
    expected_blake3: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = *blake3::hash(end_entity.as_ref()).as_bytes();
        if bool::from(actual.ct_eq(&self.expected_blake3)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "ECHO v2 QUIC peer certificate BLAKE3 pin mismatch".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Binds a real `quinn` QUIC TLS 1.3 server endpoint on `addr` using the provided DER cert + key.
pub fn bind_quic_server(
    addr: SocketAddr,
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> Result<Endpoint, NetError> {
    // Inner E2EE layer runs full Hybrid PQC (ML-KEM + SPQR); ring provides fast portable TLS 1.3.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::InvalidArg(format!("tls13 server builder: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| NetError::InvalidArg(format!("invalid server cert/key: {e}")))?;
    tls_cfg.alpn_protocols = vec![ECHO_QUIC_ALPN.to_vec()];

    let quic_crypto = QuicServerConfig::try_from(tls_cfg)
        .map_err(|e| NetError::InvalidArg(format!("quinn server config: {e}")))?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = TransportConfig::default();
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
    server_cfg.transport_config(Arc::new(transport));

    Endpoint::server(server_cfg, addr)
        .map_err(|e| NetError::Unreachable(format!("bind quic server {addr}: {e}")))
}

/// Creates a real `quinn` QUIC TLS 1.3 client endpoint pinned to `expected_peer_cert_blake3`.
pub fn create_pinned_quic_client(
    bind_addr: SocketAddr,
    expected_peer_cert_blake3: [u8; 32],
) -> Result<Endpoint, NetError> {
    // Inner E2EE layer runs full Hybrid PQC (ML-KEM + SPQR); ring provides fast portable TLS 1.3.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedCertVerifier {
        expected_blake3: expected_peer_cert_blake3,
        provider: Arc::clone(&provider),
    });

    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::InvalidArg(format!("tls13 client builder: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![ECHO_QUIC_ALPN.to_vec()];

    let quic_crypto = QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| NetError::InvalidArg(format!("quinn client config: {e}")))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = TransportConfig::default();
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
    client_cfg.transport_config(Arc::new(transport));

    let mut endpoint = Endpoint::client(bind_addr)
        .map_err(|e| NetError::Unreachable(format!("bind quic client {bind_addr}: {e}")))?;
    endpoint.set_default_client_config(client_cfg);
    Ok(endpoint)
}

/// Maps ECHO [`StreamPriority`] levels onto `quinn` stream scheduling priority integers.
#[inline]
pub const fn quic_priority_for(priority: StreamPriority) -> i32 {
    match priority {
        StreamPriority::P0RealtimeControl => 100,
        StreamPriority::P1ChatAndAck => 60,
        StreamPriority::P2SyncAndThumb => 30,
        StreamPriority::P3FileChunk => 0,
    }
}

/// Maps an [`EchoFrameV2`] [`StreamType`] to its canonical [`StreamPriority`].
#[inline]
pub const fn priority_for_stream_type(stream_type: StreamType) -> StreamPriority {
    StreamPriority::for_stream_type(stream_type)
}

/// Writes an [`EchoFrameV2`] onto a QUIC [`SendStream`] and applies `quinn` stream priority.
pub async fn quic_write_frame(
    send: &mut SendStream,
    stream_type: StreamType,
    compression: CompressionAlgo,
    payload: Bytes,
) -> Result<(), NetError> {
    let _ = send.set_priority(quic_priority_for(priority_for_stream_type(stream_type)));
    let wire = EchoFrameV2 {
        stream_type,
        compression,
        fragmented: false,
        payload,
    }
    .encode()?;
    send.write_all(&wire)
        .await
        .map_err(|e| NetError::Unreachable(format!("quic write: {e}")))
}

/// Reads and decodes an [`EchoFrameV2`] from a QUIC [`RecvStream`] using per-stream-type
/// pre-allocation bounds (supports 1 MiB `FileChunk` and 1.2 MiB `Routed` frames, `WP-16`).
pub async fn quic_read_frame(recv: &mut RecvStream) -> Result<EchoFrameV2, NetError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    recv.read_exact(&mut header)
        .await
        .map_err(|e| NetError::Unreachable(format!("quic read header: {e}")))?;
    let stream_type = StreamType::from_u8(header[4])?;
    let max_len = stream_type.max_payload_bytes();
    let payload_len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if payload_len > max_len {
        return Err(NetError::QuotaExceeded(format!(
            "quic {stream_type:?} frame {payload_len} exceeds {max_len}"
        )));
    }
    let mut buf = vec![0u8; FRAME_HEADER_LEN + payload_len];
    buf[..FRAME_HEADER_LEN].copy_from_slice(&header);
    recv.read_exact(&mut buf[FRAME_HEADER_LEN..])
        .await
        .map_err(|e| NetError::Unreachable(format!("quic read payload: {e}")))?;
    let (frame, _) = EchoFrameV2::decode(&buf)?;
    Ok(frame)
}

/// Production QUIC P2P link layer multiplexing `StreamType::Route`, `StreamType::Routed`,
/// and general `EchoFrameV2` streams over pinned TLS 1.3 `quinn::Connection` links (`WP-16`).
#[derive(Debug, Default)]
pub struct QuicLinkLayer {
    peers: HashMap<String, Connection>,
}

impl QuicLinkLayer {
    /// Creates an empty [`QuicLinkLayer`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an established pinned QUIC connection for `peer_device_id`.
    pub fn register_peer(
        &mut self,
        peer_device_id: impl Into<String>,
        conn: Connection,
    ) -> Result<(), NetError> {
        let peer_id = peer_device_id.into();
        enforce_not_exit_node_target(&peer_id)?;
        self.peers.insert(peer_id, conn);
        Ok(())
    }

    /// Removes and closes the connection for `peer_device_id`.
    pub fn remove_peer(&mut self, peer_device_id: &str) {
        if let Some(conn) = self.peers.remove(peer_device_id) {
            conn.close(0u32.into(), b"peer removed");
        }
    }

    /// Returns sorted connected neighbor IDs whose QUIC connection is still open.
    pub fn connected_neighbors(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, c)| c.close_reason().is_none())
            .map(|(id, _)| id.clone())
            .collect();
        out.sort();
        out
    }

    /// Sends a prioritized `EchoFrameV2` over a fresh unidirectional QUIC stream to `next_hop`.
    pub async fn send_frame(
        &self,
        next_hop: &str,
        stream_type: StreamType,
        compression: CompressionAlgo,
        payload: Bytes,
    ) -> Result<(), NetError> {
        enforce_not_exit_node_target(next_hop)?;
        let conn = self
            .peers
            .get(next_hop)
            .ok_or_else(|| NetError::Unreachable(format!("quic neighbor {next_hop} not connected")))?;
        let mut send = conn
            .open_uni()
            .await
            .map_err(|e| NetError::Unreachable(format!("quic open_uni to {next_hop}: {e}")))?;
        quic_write_frame(&mut send, stream_type, compression, payload).await?;
        send.finish()
            .map_err(|e| NetError::Unreachable(format!("quic finish stream: {e}")))?;
        Ok(())
    }

    /// Sends a signed [`RouteControlMessage`] on `StreamType::Route` (P0 priority).
    pub async fn send_route_control(
        &self,
        next_hop: &str,
        msg: &RouteControlMessage,
    ) -> Result<(), NetError> {
        self.send_frame(
            next_hop,
            StreamType::Route,
            CompressionAlgo::None,
            Bytes::from(msg.encode_to_vec()),
        )
        .await
    }

    /// Sends an onion-wrapped [`RoutedEnvelope`] on `StreamType::Routed` (P2 priority).
    pub async fn send_routed(
        &self,
        next_hop: &str,
        envelope: &RoutedEnvelope,
    ) -> Result<(), NetError> {
        self.send_frame(
            next_hop,
            StreamType::Routed,
            CompressionAlgo::None,
            Bytes::from(envelope.encode_to_vec()),
        )
        .await
    }
}
