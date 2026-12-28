//! Local `127.0.0.1` HTTP Range media streaming server protected by 256-bit CSPRNG
//! single-session path tokens (`PLAN_v2.1.md` §3.5 / `WP-7A`).
//!
//! Large encrypted video/audio files are decrypted on-demand from [`EncryptedChunkStore`] without
//! ever Base64-encoding or copying entire media blobs into the Dart heap.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use echo_core::{serve_media_uri, CoreError};
use echo_storage::EncryptedChunkStore;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use zeroize::Zeroize;

use crate::api::BridgeError;

const GRANT_TTL: Duration = Duration::from_secs(2 * 3600);
const MAX_ACTIVE_GRANTS: usize = 256;
const MAX_CONCURRENT_MEDIA_STREAMS: usize = 64;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Active single-session loopback stream grant bound to a 256-bit random URL token.
#[derive(Debug, Clone)]
pub struct MediaStreamGrant {
    /// Local loopback URL (`http://127.0.0.1:<port>/media/<64-hex-token>/<chunk_id>`).
    pub url: String,
    /// Opaque token hex used to revoke the grant when playback ends.
    pub token_id: String,
}

#[derive(Debug)]
struct GrantEntry {
    token_bytes: [u8; 32],
    chunk_id: String,
    store: Arc<EncryptedChunkStore>,
    expires_at: Instant,
}

impl Drop for GrantEntry {
    fn drop(&mut self) {
        self.token_bytes.zeroize();
    }
}

/// Process-local `127.0.0.1` ephemeral HTTP/1.1 Range server for `media_kit` playback.
#[derive(Debug)]
pub struct LoopbackMediaServer {
    addr: SocketAddr,
    grants: Arc<Mutex<HashMap<String, GrantEntry>>>,
    task: JoinHandle<()>,
}

impl Drop for LoopbackMediaServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl LoopbackMediaServer {
    /// Binds an ephemeral loopback listener on `127.0.0.1:0` (never exposed to external interfaces).
    pub async fn start() -> Result<Self, BridgeError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| BridgeError::Io(format!("loopback bind failed: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| BridgeError::Io(format!("loopback local_addr failed: {e}")))?;
        let grants: Arc<Mutex<HashMap<String, GrantEntry>>> = Arc::new(Mutex::new(HashMap::new()));
        let task_grants = Arc::clone(&grants);
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_MEDIA_STREAMS));

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let g = Arc::clone(&task_grants);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_http_request(stream, g).await;
                });
            }
        });

        Ok(Self {
            addr,
            grants,
            task,
        })
    }

    /// Returns the bound `127.0.0.1:<port>` address.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Issues a 256-bit OS CSPRNG single-session URL grant for `chunk_id`.
    pub fn issue_grant(
        &self,
        store: Arc<EncryptedChunkStore>,
        chunk_id: impl Into<String>,
    ) -> Result<MediaStreamGrant, BridgeError> {
        let chunk_id = chunk_id.into();
        if chunk_id.is_empty() || chunk_id.contains("..") || chunk_id.contains('/') {
            return Err(BridgeError::InvalidArg("invalid chunk_id".into()));
        }
        let mut token_bytes = [0u8; 32];
        getrandom::getrandom(&mut token_bytes)
            .map_err(|e| BridgeError::Internal(format!("OS CSPRNG failed: {e}")))?;
        let token_hex = encode_hex(&token_bytes);
        let url = format!("http://{}/media/{token_hex}/{chunk_id}", self.addr);

        let now = Instant::now();
        let mut map = self
            .grants
            .lock()
            .map_err(|_| BridgeError::Internal("grants lock poisoned".into()))?;
        map.retain(|_, g| g.expires_at > now);
        if map.len() >= MAX_ACTIVE_GRANTS {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, g)| g.expires_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(
            token_hex.clone(),
            GrantEntry {
                token_bytes,
                chunk_id,
                store,
                expires_at: now + GRANT_TTL,
            },
        );
        token_bytes.zeroize();

        Ok(MediaStreamGrant {
            url,
            token_id: token_hex,
        })
    }

    /// Immediately invalidates a playback token so further Range requests return `403 Forbidden`.
    pub fn revoke_grant(&self, token_id: &str) -> Result<bool, BridgeError> {
        let mut map = self
            .grants
            .lock()
            .map_err(|_| BridgeError::Internal("grants lock poisoned".into()))?;
        Ok(map.remove(token_id).is_some())
    }
}

async fn handle_http_request(
    mut stream: TcpStream,
    grants: Arc<Mutex<HashMap<String, GrantEntry>>>,
) -> Result<(), BridgeError> {
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(HTTP_IO_TIMEOUT, stream.read(&mut buf))
        .await
        .map_err(|_| BridgeError::Io("loopback http read timeout".into()))?
        .map_err(|e| BridgeError::Io(e.to_string()))?;
    if n == 0 {
        return Ok(());
    }
    let req_text = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req_text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let is_head = method == "HEAD";
    if method != "GET" && !is_head {
        write_error(&mut stream, 405, "Method Not Allowed").await?;
        return Ok(());
    }

    let mut range_header: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("Range") {
                range_header = Some(v.trim().to_owned());
            }
        }
    }

    let Some(rest) = path.strip_prefix("/media/") else {
        write_error(&mut stream, 403, "Forbidden").await?;
        return Ok(());
    };
    let Some((token_hex, chunk_id)) = rest.split_once('/') else {
        write_error(&mut stream, 403, "Forbidden").await?;
        return Ok(());
    };
    let Some(provided_bytes) = decode_hex_32(token_hex) else {
        write_error(&mut stream, 403, "Forbidden").await?;
        return Ok(());
    };

    let now = Instant::now();
    let matched: Option<(Arc<EncryptedChunkStore>, String)> = {
        let mut map = grants
            .lock()
            .map_err(|_| BridgeError::Internal("grants lock poisoned".into()))?;
        map.retain(|_, g| g.expires_at > now);
        map.get(token_hex).and_then(|entry| {
            let token_ok = bool::from(entry.token_bytes.ct_eq(&provided_bytes));
            let chunk_ok = entry.chunk_id == chunk_id && entry.expires_at > now;
            if token_ok && chunk_ok {
                Some((Arc::clone(&entry.store), entry.chunk_id.clone()))
            } else {
                None
            }
        })
    };

    let Some((store, valid_chunk_id)) = matched else {
        write_error(&mut stream, 403, "Forbidden").await?;
        return Ok(());
    };

    let uri = format!("echo-media://chunk/{valid_chunk_id}");
    let serve_res = tokio::task::spawn_blocking(move || {
        serve_media_uri(&store, &uri, range_header.as_deref())
    })
    .await
    .map_err(|e| BridgeError::Internal(format!("media worker join error: {e}")))?;

    let media_resp = match serve_res {
        Ok(r) => r,
        Err(CoreError::NotFound(_) | CoreError::Storage(_)) => {
            write_error(&mut stream, 404, "Not Found").await?;
            return Ok(());
        }
        Err(_) => {
            write_error(&mut stream, 416, "Range Not Satisfiable").await?;
            return Ok(());
        }
    };

    let status_text = if media_resp.status_code == 206 {
        "Partial Content"
    } else {
        "OK"
    };
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n",
        media_resp.status_code,
        status_text,
        media_resp.body.len()
    );
    if media_resp.status_code == 206 {
        let end_inc = media_resp.end.saturating_sub(1);
        header.push_str(&format!(
            "Content-Range: bytes {}-{}/{}\r\n",
            media_resp.start, end_inc, media_resp.total_len
        ));
    }
    header.push_str("\r\n");

    stream
        .write_all(header.as_bytes())
        .await
        .map_err(|e| BridgeError::Io(e.to_string()))?;
    if !is_head {
        stream
            .write_all(&media_resp.body)
            .await
            .map_err(|e| BridgeError::Io(e.to_string()))?;
    }
    Ok(())
}

async fn write_error(stream: &mut TcpStream, code: u16, reason: &str) -> Result<(), BridgeError> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| BridgeError::Io(e.to_string()))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    for i in 0..32 {
        let hi = from_hex_digit(bytes[i * 2])?;
        let lo = from_hex_digit(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

const fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
