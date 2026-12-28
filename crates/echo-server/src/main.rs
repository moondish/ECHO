//! `echo-server` — Self-hosted / federated ECHO v2.1 node server & `store migrate` CLI.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use echo_server::auth::ServerError;
use echo_server::server::{
    bind_node_quic_server_with_state, bind_node_server_with_state, NodeServerState,
};
use echo_server::store::mariadb::{MariaDbConfig, MariaDbStore};
use echo_server::store::memory_hot::MemoryHotStore;
use echo_server::store::migrate::{migrate_store, migrate_store_incremental};
#[cfg(feature = "store-mariadb-redis")]
use echo_server::store::mysql_live::LiveMySqlStore;
#[cfg(feature = "store-mariadb-redis")]
use echo_server::store::redis_live::LiveRedisHotStore;
use echo_server::store::sqlite::SqliteStore;
use echo_server::store::{
    encode_hex, hash_invite_code, validate_pow_mode_str, HotStore, ServerStore, StoreBackend,
    StoreConfig,
};
use tracing::{error, info};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();

    if args.get(1).map(String::as_str) == Some("store") {
        if let Err(e) = handle_store_cli(&args[2..]) {
            error!("store command failed: {e}");
            std::process::exit(1);
        }
        return;
    }

    if args.get(1).map(String::as_str) == Some("invite") {
        if let Err(e) = handle_invite_cli(&args[2..]) {
            error!("invite command failed: {e}");
            std::process::exit(1);
        }
        return;
    }

    let public_rendezvous = args.iter().any(|arg| arg == "--public-rendezvous");
    let bind_str = flag_value(&args, "--bind").unwrap_or("127.0.0.1:7443");
    let quic_bind_str = flag_value(&args, "--quic-bind");
    let quic_cert_path = flag_value(&args, "--quic-cert");
    let quic_key_path = flag_value(&args, "--quic-key");
    let config_path = flag_value(&args, "--config");
    let db_override = flag_value(&args, "--db");
    let reg_pow_override = flag_value(&args, "--registration-pow");
    let login_pow_override = flag_value(&args, "--login-pow");
    let pow_bits_override = flag_value(&args, "--pow-bits");
    let reg_pow_bits_override = flag_value(&args, "--registration-pow-bits");
    let login_pow_bits_override = flag_value(&args, "--login-pow-bits");

    let addr: SocketAddr = match bind_str.parse() {
        Ok(a) => a,
        Err(e) => {
            error!("invalid --bind address '{bind_str}': {e}");
            return;
        }
    };

    let state = match build_server_state(
        public_rendezvous,
        config_path,
        db_override,
        reg_pow_override,
        login_pow_override,
        pow_bits_override,
        reg_pow_bits_override,
        login_pow_bits_override,
    ) {
        Ok(st) => st,
        Err(e) => {
            error!("failed to initialize echo-server storage: {e}");
            return;
        }
    };

    let mut quic_handle: Option<tokio::task::JoinHandle<()>> = None;
    let mut _quic_endpoint: Option<quinn::Endpoint> = None;
    if let Some(qb) = quic_bind_str {
        match (qb.parse::<SocketAddr>(), quic_cert_path, quic_key_path) {
            (Ok(qaddr), Some(cert_p), Some(key_p)) => {
                match (std::fs::read(cert_p), std::fs::read(key_p)) {
                    (Ok(cert_bytes), Ok(key_bytes)) => {
                        let cert_der = rustls::pki_types::CertificateDer::from(cert_bytes);
                        match rustls::pki_types::PrivateKeyDer::try_from(key_bytes) {
                            Ok(key_der) => {
                                match bind_node_quic_server_with_state(
                                    qaddr,
                                    cert_der,
                                    key_der,
                                    Arc::clone(&state),
                                )
                                .await
                                {
                                    Ok((qbound, qep, qh)) => {
                                        info!("ECHO v2.2 QUIC TLS 1.3 listener active on {qbound}");
                                        _quic_endpoint = Some(qep);
                                        quic_handle = Some(qh);
                                    }
                                    Err(e) => error!("failed to start QUIC listener: {e}"),
                                }
                            }
                            Err(e) => error!("invalid --quic-key DER: {e}"),
                        }
                    }
                    _ => error!("failed to read --quic-cert or --quic-key file"),
                }
            }
            _ => {
                error!("--quic-bind requires valid SocketAddr plus --quic-cert and --quic-key DER paths");
            }
        }
    }

    match bind_node_server_with_state(addr, state).await {
        Ok((bound, handle)) => {
            info!("ECHO v2.2 node active on {bound}; press Ctrl+C to gracefully stop");
            let _ = tokio::signal::ctrl_c().await;
            handle.abort();
            if let Some(qh) = quic_handle {
                qh.abort();
            }
        }
        Err(e) => error!("failed to start echo-server: {e}"),
    }
}

fn handle_invite_cli(args: &[String]) -> Result<(), ServerError> {
    match args.first().map(String::as_str) {
        Some("create") => {
            let label = flag_value(args, "--label").unwrap_or("operator-invite");
            let max_uses: u32 = flag_value(args, "--max-uses")
                .map(|v| {
                    v.parse::<u32>().map_err(|_| {
                        ServerError::InvalidRequest(format!("invalid --max-uses '{v}'"))
                    })
                })
                .transpose()?
                .unwrap_or(1)
                .max(1);
            let st = NodeServerState::new(false)?;
            let raw = st.create_invite_code(label, max_uses, None)?;
            let digest = encode_hex(&hash_invite_code(&raw));
            println!("invite_code={raw}\ncode_hash={digest}\nlabel={label}\nmax_uses={max_uses}");
            Ok(())
        }
        _ => Err(ServerError::InvalidRequest(
            "usage: echo-server invite create [--label <label>] [--max-uses <n>]".into(),
        )),
    }
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn parse_pow_bits_flag(flag: &str, bits_str: &str) -> Result<u8, ServerError> {
    let bits: u8 = bits_str.parse().map_err(|_| {
        ServerError::InvalidRequest(format!(
            "invalid {flag} '{bits_str}': expected 0..={}",
            echo_server::store::MAX_POW_DIFFICULTY_BITS
        ))
    })?;
    if bits > echo_server::store::MAX_POW_DIFFICULTY_BITS {
        return Err(ServerError::InvalidRequest(format!(
            "{flag} ({bits}) must be within 0..={}",
            echo_server::store::MAX_POW_DIFFICULTY_BITS
        )));
    }
    Ok(bits)
}

#[allow(clippy::too_many_arguments)]
fn build_server_state(
    public_rendezvous: bool,
    config_path: Option<&str>,
    db_override: Option<&str>,
    reg_pow_override: Option<&str>,
    login_pow_override: Option<&str>,
    pow_bits_override: Option<&str>,
    reg_pow_bits_override: Option<&str>,
    login_pow_bits_override: Option<&str>,
) -> Result<Arc<NodeServerState>, ServerError> {
    if public_rendezvous {
        return NodeServerState::new(true);
    }

    let mut cfg = match config_path {
        Some(p) => StoreConfig::from_toml_file(Path::new(p))?,
        None => StoreConfig::default(),
    };

    if let Some(db_path) = db_override {
        cfg.backend = StoreBackend::Sqlite;
        cfg.sqlite.path = db_path.to_owned();
    }
    if let Some(mode) = reg_pow_override {
        validate_pow_mode_str("--registration-pow", mode)?;
        cfg.auth.registration_pow = mode.to_owned();
    }
    if let Some(mode) = login_pow_override {
        validate_pow_mode_str("--login-pow", mode)?;
        cfg.auth.login_pow = mode.to_owned();
    }
    if let Some(bits_str) = pow_bits_override {
        cfg.auth.pow_difficulty_bits = parse_pow_bits_flag("--pow-bits", bits_str)?;
    }
    if let Some(bits_str) = reg_pow_bits_override {
        cfg.auth.registration_pow_bits =
            Some(parse_pow_bits_flag("--registration-pow-bits", bits_str)?);
    }
    if let Some(bits_str) = login_pow_bits_override {
        cfg.auth.login_pow_bits = Some(parse_pow_bits_flag("--login-pow-bits", bits_str)?);
    }

    match cfg.backend {
        StoreBackend::Sqlite => {
            let store: Arc<dyn ServerStore> = if config_path.is_none() && db_override.is_none() {
                Arc::new(SqliteStore::open_in_memory()?)
            } else {
                Arc::new(SqliteStore::open_with_config(&cfg.sqlite)?)
            };
            let hot: Arc<dyn HotStore> = Arc::new(MemoryHotStore::new());
            hot.assert_ephemeral_non_persistent()?;
            Ok(NodeServerState::with_full_config(
                false,
                store,
                hot,
                cfg.auth,
                cfg.federation,
            ))
        }
        StoreBackend::MariadbRedis => {
            #[cfg(feature = "store-mariadb-redis")]
            {
                let mdb_cfg = MariaDbConfig::new(cfg.mariadb.clone())?;
                let store: Arc<dyn ServerStore> = if cfg.mariadb.url.starts_with("mariadb+file://")
                {
                    Arc::new(MariaDbStore::connect(mdb_cfg)?)
                } else {
                    Arc::new(LiveMySqlStore::connect(mdb_cfg)?)
                };
                let hot: Arc<dyn HotStore> = Arc::new(LiveRedisHotStore::connect(cfg.redis.clone())?);
                hot.assert_ephemeral_non_persistent()?;
                Ok(NodeServerState::with_full_config(
                    false,
                    store,
                    hot,
                    cfg.auth,
                    cfg.federation,
                ))
            }
            #[cfg(not(feature = "store-mariadb-redis"))]
            {
                Err(ServerError::InvalidRequest(
                    "backend 'mariadb_redis' requires building echo-server with `--features store-sqlite,store-mariadb-redis`"
                        .into(),
                ))
            }
        }
    }
}

fn handle_store_cli(args: &[String]) -> Result<(), ServerError> {
    match args.first().map(String::as_str) {
        Some("migrate") => {
            let from = flag_value(args, "--from").ok_or_else(|| {
                ServerError::InvalidRequest("store migrate requires --from <sqlite_path>".into())
            })?;
            let to = flag_value(args, "--to").ok_or_else(|| {
                ServerError::InvalidRequest("store migrate requires --to <target_path>".into())
            })?;
            let dry_run = args.iter().any(|a| a == "--dry-run");
            let since_updated_at = flag_value(args, "--since-updated-at")
                .map(|v| {
                    v.parse::<u64>().map_err(|_| {
                        ServerError::InvalidRequest(format!("invalid --since-updated-at '{v}'"))
                    })
                })
                .transpose()?;
            let since_mailbox_seq = flag_value(args, "--since-mailbox-seq")
                .map(|v| {
                    v.parse::<u64>().map_err(|_| {
                        ServerError::InvalidRequest(format!("invalid --since-mailbox-seq '{v}'"))
                    })
                })
                .transpose()?;

            let src = open_store_target(from)?;
            let dst = open_store_target(to)?;

            let report = if since_updated_at.is_some() || since_mailbox_seq.is_some() {
                migrate_store_incremental(
                    src.as_ref(),
                    dst.as_ref(),
                    since_updated_at.unwrap_or(0),
                    since_mailbox_seq.unwrap_or(0),
                    dry_run,
                )?
            } else {
                migrate_store(src.as_ref(), dst.as_ref(), dry_run)?
            };

            let summary = serde_json::to_string_pretty(&report)
                .map_err(|e| ServerError::Storage(format!("serialize migration report: {e}")))?;
            info!("migration complete:\n{summary}");

            if !dry_run && !report.verified {
                return Err(ServerError::Storage(
                    "migration digest verification failed".into(),
                ));
            }
            Ok(())
        }
        Some("backup") => {
            let db = flag_value(args, "--db").ok_or_else(|| {
                ServerError::InvalidRequest("store backup requires --db <sqlite_path>".into())
            })?;
            let to = flag_value(args, "--to").ok_or_else(|| {
                ServerError::InvalidRequest("store backup requires --to <backup_path>".into())
            })?;
            let src = SqliteStore::open(Path::new(db), 2, 10, 200)?;
            src.backup_to_path(Path::new(to))?;
            info!("online SQLite backup written to {to}");
            Ok(())
        }
        other => Err(ServerError::InvalidRequest(format!(
            "unknown store subcommand {:?}; expected 'migrate' or 'backup'",
            other
        ))),
    }
}

fn open_store_target(spec: &str) -> Result<Box<dyn ServerStore>, ServerError> {
    if spec.starts_with("mariadb+file://") {
        let cfg = MariaDbConfig::new(echo_server::store::MariaDbStoreConfig {
            url: spec.to_owned(),
            max_connections: 64,
            read_replica_urls: Vec::new(),
        })?;
        Ok(Box::new(MariaDbStore::connect(cfg)?))
    } else if spec.starts_with("mysql://") || spec.starts_with("mariadb://") {
        #[cfg(feature = "store-mariadb-redis")]
        {
            let cfg = MariaDbConfig::new(echo_server::store::MariaDbStoreConfig {
                url: spec.to_owned(),
                max_connections: 64,
                read_replica_urls: Vec::new(),
            })?;
            Ok(Box::new(LiveMySqlStore::connect(cfg)?))
        }
        #[cfg(not(feature = "store-mariadb-redis"))]
        {
            Err(ServerError::InvalidRequest(
                "live mysql:// / mariadb:// migration target requires `--features store-sqlite,store-mariadb-redis`"
                    .into(),
            ))
        }
    } else if spec.ends_with(".json") {
        Ok(Box::new(MariaDbStore::open_file_backed(Path::new(spec))?))
    } else {
        Ok(Box::new(SqliteStore::open(Path::new(spec), 2, 10, 200)?))
    }
}

#[cfg(test)]
mod tests {
    use echo_crypto::combiner::{hybrid_sig_keygen, hybrid_sig_sign};
    use echo_crypto::opaque::{opaque_client_finish, opaque_client_start, opaque_register};
    use echo_crypto::policy::ResolvedSuite;
    use echo_crypto::ratchet::generate_prekey_bundle;
    use echo_proto::models::CryptoPreset;

    use echo_server::auth::{AuthDirectory, EphemeralEmailOtpStore};
    use echo_server::mailbox::OfflineMailbox;
    use echo_server::rendezvous::PublicRendezvousRelay;

    #[test]
    fn sealed_sender_mailbox_auth_idempotency_and_batch_ack_purge() {
        let mut mbox = OfflineMailbox::new(2);
        let queue = b"bob-device-queue-1";
        let good_cap = [0xAAu8; 32];
        let bad_cap = [0xBBu8; 32];

        // 1. Missing/unauthorized capability MUST be rejected
        assert!(mbox
            .deliver_sealed(queue, &bad_cap, b"ct-1".to_vec())
            .is_err());

        mbox.authorize_capability(queue, good_cap);
        assert!(mbox
            .deliver_sealed(queue, &bad_cap, b"ct-1".to_vec())
            .is_err());

        // 2. Duplicate retry MUST be idempotent (same seq, no duplicate stored)
        let seq1 = mbox.deliver_sealed(queue, &good_cap, b"ct-1".to_vec()).ok();
        let seq1_retry = mbox.deliver_sealed(queue, &good_cap, b"ct-1".to_vec()).ok();
        assert_eq!(seq1, Some(1));
        assert_eq!(seq1_retry, Some(1));
        assert_eq!(mbox.fetch_since(queue, 0).len(), 1);

        let seq2 = mbox.deliver_sealed(queue, &good_cap, b"ct-2".to_vec()).ok();
        assert_eq!(seq2, Some(2));
        assert_eq!(mbox.fetch_since(queue, 0).len(), 2);

        // 3. BatchAck permanently destroys delivered envelopes
        assert_eq!(mbox.batch_ack(queue, 1), 1);
        let remaining = mbox.fetch_since(queue, 0);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].mailbox_seq, 2);

        // 4. Revoked capability is immediately rejected
        mbox.revoke_capability(queue, &good_cap);
        assert!(mbox
            .deliver_sealed(queue, &good_cap, b"ct-3".to_vec())
            .is_err());

        // 5. StrangerRequestBox enforces isolated quota
        assert!(mbox
            .deliver_stranger_request(queue, b"hi-1".to_vec())
            .is_ok());
        assert!(mbox
            .deliver_stranger_request(queue, b"hi-2".to_vec())
            .is_ok());
        assert!(mbox
            .deliver_stranger_request(queue, b"hi-3".to_vec())
            .is_err());
    }

    #[test]
    fn zero_retention_email_otp_and_opaque_device_revocation() {
        let otp_res = EphemeralEmailOtpStore::new();
        assert!(otp_res.is_ok());
        let Ok(mut otp) = otp_res else { return };
        otp.issue_otp("Alice@Example.com", "849201", 10_000);
        assert!(otp
            .verify_and_destroy("alice@example.com", "000000", 11_000)
            .is_err());
        let ticket = otp
            .verify_and_destroy("alice@example.com", "849201", 11_000)
            .ok();
        assert!(ticket.is_some());
        assert!(otp
            .verify_and_destroy("alice@example.com", "849201", 11_001)
            .is_err());
        if let Some(t) = ticket {
            assert!(otp.consume_ticket(&t).is_ok());
            assert!(otp.consume_ticket(&t).is_err());
        }

        let suite = ResolvedSuite::from_preset(CryptoPreset::EchoBalanced).ok();
        assert!(suite.is_some());
        let Some(suite) = suite else { return };
        let root_kp = hybrid_sig_keygen(suite.pq_sig).ok();
        assert!(root_kp.is_some());
        let Some(root_kp) = root_kp else { return };

        let record = opaque_register("alice@node.echo", b"strong-pass", 4096, 1, 1).ok();
        assert!(record.is_some());
        let Some(record) = record else { return };

        let mut dir = AuthDirectory::default();
        assert!(dir
            .register_account("alice@node.echo", record, root_kp.public.clone(), suite)
            .is_ok());

        let start = opaque_client_start("alice@node.echo").ok();
        assert!(start.is_some());
        let Some((c_state, start_msg)) = start else {
            return;
        };
        let chal = dir.login_challenge(&start_msg).ok();
        assert!(chal.is_some());
        let Some(chal) = chal else { return };
        let fin = opaque_client_finish(c_state, b"strong-pass", &chal).ok();
        assert!(fin.is_some());
        let Some((fin_msg, c_sk)) = fin else { return };
        let s_sk = dir.login_verify("alice@node.echo", &fin_msg).ok();
        assert!(s_sk.is_some());
        if let Some(s_sk) = s_sk {
            assert_eq!(c_sk.as_bytes(), s_sk.as_bytes());
        }

        let bundle = generate_prekey_bundle(suite).ok().map(|(b, _)| b);
        assert!(bundle.is_some());
        let Some(bundle) = bundle else { return };
        let cert_sig = hybrid_sig_sign(
            &suite,
            &root_kp,
            b"device-cert",
            b"ECHO-v2-DEV-CERT|alice@node.echo|dev-phone",
        )
        .ok();
        assert!(cert_sig.is_some());
        if let Some(sig) = cert_sig {
            assert!(dir
                .register_device("alice@node.echo", "dev-phone", bundle.clone(), &sig)
                .is_ok());
        }

        let rev_sig = hybrid_sig_sign(
            &suite,
            &root_kp,
            b"device-revoke",
            b"ECHO-v2-DEV-REVOKE|alice@node.echo|dev-phone",
        )
        .ok();
        assert!(rev_sig.is_some());
        if let Some(sig) = rev_sig {
            assert!(dir
                .revoke_device("alice@node.echo", "dev-phone", &sig)
                .is_ok());
            assert!(dir
                .register_device("alice@node.echo", "dev-phone", bundle, &sig)
                .is_err());
        }
    }

    #[test]
    fn public_rendezvous_stateless_coord_limit() {
        let mut relay = PublicRendezvousRelay::default();
        let pair = [0x33u8; 32];
        assert!(relay.post_coordinate(pair, vec![0u8; 4096]).is_err());
        assert!(relay
            .post_coordinate(pair, b"enc-coord-1".to_vec())
            .is_ok());
        assert_eq!(relay.take_coordinates(&pair).len(), 1);
        assert!(relay.take_coordinates(&pair).is_empty());
    }

    #[tokio::test]
    async fn live_loopback_echo_frame_v2_mailbox_and_rendezvous() {
        use bytes::Bytes;
        use echo_proto::{CompressionAlgo, EchoFrameV2, StreamType, FRAME_HEADER_LEN};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        use echo_server::server::{bind_node_server, NodeRpcRequest, NodeRpcResponse};

        let bind_res = bind_node_server(
            "127.0.0.1:0"
                .parse()
                .ok()
                .unwrap_or_else(|| std::net::SocketAddr::from(([127, 0, 0, 1], 0))),
            false,
        )
        .await;
        assert!(bind_res.is_ok());
        let Ok((addr, handle)) = bind_res else {
            return;
        };

        let stream_res = TcpStream::connect(addr).await;
        assert!(stream_res.is_ok());
        let Ok(mut stream) = stream_res else {
            handle.abort();
            return;
        };

        async fn rpc(stream: &mut TcpStream, req: &NodeRpcRequest) -> Option<NodeRpcResponse> {
            let payload = serde_json::to_vec(req).ok()?;
            let wire = EchoFrameV2 {
                stream_type: StreamType::Control,
                compression: CompressionAlgo::Zstd,
                fragmented: false,
                payload: Bytes::from(payload),
            }
            .encode()
            .ok()?;
            stream.write_all(&wire).await.ok()?;

            let mut hdr = [0u8; FRAME_HEADER_LEN];
            stream.read_exact(&mut hdr).await.ok()?;
            let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
            let mut buf = vec![0u8; FRAME_HEADER_LEN + len];
            buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
            stream.read_exact(&mut buf[FRAME_HEADER_LEN..]).await.ok()?;
            let (frame, _) = EchoFrameV2::decode(&buf).ok()?;
            serde_json::from_slice(&frame.payload).ok()
        }

        assert_eq!(
            rpc(&mut stream, &NodeRpcRequest::Ping { ts_ms: 12345 }).await,
            Some(NodeRpcResponse::Pong { ts_ms: 12345 })
        );

        let now = echo_server::store::current_unix_ms();
        let raw_tok = b"live-smoke-session-token-32bytes".to_vec();
        let tok_hash = echo_server::store::hash_session_token(&raw_tok);
        let uid = "smoke@localhost:7443".to_owned();
        let pow_sol = match rpc(
            &mut stream,
            &NodeRpcRequest::RequestPowChallenge {
                action: echo_server::pow::PowAction::Register,
                uid: uid.clone(),
            },
        )
        .await
        {
            Some(NodeRpcResponse::PowChallengeIssued(ch)) => {
                echo_server::pow::solve_pow_challenge(&uid, &ch)
            }
            _ => None,
        };
        let boot_req = echo_server::store::AccountBootstrapRequest {
            account: echo_server::store::AccountRecord {
                uid: uid.clone(),
                root_pubkey: vec![0x11; 32],
                status: echo_server::store::AccountStatus::Active,
                created_at: now,
                updated_at: now,
            },
            opaque: echo_server::store::OpaqueRecordRow {
                uid: uid.clone(),
                registration_record: vec![0x22; 64],
                opaque_suite_version: 1,
                updated_at: now,
            },
            initial_device: echo_server::store::DeviceRecord {
                device_id: "dev-smoke-1".to_owned(),
                uid: uid.clone(),
                certificate: vec![0x33; 32],
                platform: "linux".to_owned(),
                last_seen_at: now,
                updated_at: now,
            },
            initial_prekeys: Vec::new(),
            root_key_backup: None,
        };
        assert_eq!(
            rpc(
                &mut stream,
                &NodeRpcRequest::AccountBootstrap {
                    req: Box::new(boot_req),
                    initial_session_token_hash: Some(tok_hash),
                    session_expires_at: Some(now + 600_000),
                    pow_solution: pow_sol,
                }
            )
            .await,
            Some(NodeRpcResponse::AccountBootstrapped { uid: uid.clone() })
        );

        let q = echo_server::server::compute_mailbox_queue_id(&uid);
        let cap = [0x77u8; 32];
        // Unauthenticated MailboxAuthorize MUST be rejected
        assert!(matches!(
            rpc(
                &mut stream,
                &NodeRpcRequest::MailboxAuthorize {
                    queue_id: q.clone(),
                    capability_token: cap,
                    session_token: None,
                }
            )
            .await,
            Some(NodeRpcResponse::Error { .. })
        ));
        assert_eq!(
            rpc(
                &mut stream,
                &NodeRpcRequest::MailboxAuthorize {
                    queue_id: q.clone(),
                    capability_token: cap,
                    session_token: Some(raw_tok.clone()),
                }
            )
            .await,
            Some(NodeRpcResponse::Ok)
        );
        assert_eq!(
            rpc(
                &mut stream,
                &NodeRpcRequest::MailboxDeliver {
                    queue_id: q.clone(),
                    capability_token: cap,
                    outer_ciphertext: b"e2ee-spqr-packet".to_vec(),
                }
            )
            .await,
            Some(NodeRpcResponse::Delivered { mailbox_seq: 1 })
        );
        assert_eq!(
            rpc(
                &mut stream,
                &NodeRpcRequest::MailboxDeliver {
                    queue_id: q.clone(),
                    capability_token: cap,
                    outer_ciphertext: b"e2ee-spqr-packet".to_vec(),
                }
            )
            .await,
            Some(NodeRpcResponse::Delivered { mailbox_seq: 1 })
        );
        assert_eq!(
            rpc(
                &mut stream,
                &NodeRpcRequest::MailboxFetch {
                    queue_id: q.clone(),
                    after_seq: 0,
                    session_token: Some(raw_tok.clone()),
                }
            )
            .await,
            Some(NodeRpcResponse::Envelopes {
                items: vec![(1, b"e2ee-spqr-packet".to_vec())],
            })
        );
        assert_eq!(
            rpc(
                &mut stream,
                &NodeRpcRequest::MailboxBatchAck {
                    queue_id: q.clone(),
                    up_to_seq: 1,
                    session_token: Some(raw_tok),
                }
            )
            .await,
            Some(NodeRpcResponse::Acked { purged: 1 })
        );

        let pair = [0x99u8; 32];
        assert_eq!(
            rpc(
                &mut stream,
                &NodeRpcRequest::RendezvousPost {
                    pair_token: pair,
                    encrypted_coord: b"enc-ipv6-endpoint".to_vec(),
                }
            )
            .await,
            Some(NodeRpcResponse::Ok)
        );
        assert_eq!(
            rpc(&mut stream, &NodeRpcRequest::RendezvousTake { pair_token: pair }).await,
            Some(NodeRpcResponse::Coordinates {
                coords: vec![b"enc-ipv6-endpoint".to_vec()],
            })
        );

        handle.abort();
    }
}
