//! Private hidden-symbol SQLCipher vault with:
//! - `1 Writer + N Readers` WAL pool
//! - `10 ms` / `200 ops` Group Commit batch writer
//! - Cross-path idempotent deduplication: `UNIQUE(conversation_id, sender_uid, sender_device_id, msg_id)`
//! - Persistent `seen_msg_tombstones` anti-resurrection guard
//! - Local encrypted `FTS5` full-text search

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::StorageError;

/// Current local SQLCipher schema version tracked in `PRAGMA user_version`.
pub const VAULT_SCHEMA_VERSION: i32 = 2;

/// Bounded writer channel capacity providing backpressure under sustained disk stall.
pub const WRITER_QUEUE_CAPACITY: usize = 4096;

/// Maximum operations batched into a single SQLite transaction before flushing.
pub const GROUP_COMMIT_MAX_OPS: usize = 200;

/// Maximum wait window before flushing a pending write batch.
pub const GROUP_COMMIT_MAX_WAIT: Duration = Duration::from_millis(10);

/// Stored chat message record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessage {
    /// Global logical UUIDv7 message ID.
    pub msg_id: String,
    /// Conversation identifier (1v1 or group).
    pub conversation_id: String,
    /// Sender global account ID (`uid@node_host`).
    pub sender_uid: String,
    /// Sender device UUIDv7.
    pub sender_device_id: String,
    /// Timestamp in Unix milliseconds.
    pub sent_at_ms: i64,
    /// Decrypted UTF-8 text body (or structured JSON preview).
    pub body: String,
    /// Optional expiration timestamp in Unix milliseconds (`None` = persistent).
    pub expires_at_ms: Option<i64>,
}

/// Full-text search hit returned by [`SqlCipherVault::search_fts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    /// Matching message ID.
    pub msg_id: String,
    /// Conversation ID.
    pub conversation_id: String,
    /// Sender ID.
    pub sender_uid: String,
    /// Timestamp in Unix milliseconds.
    pub sent_at_ms: i64,
    /// Message body snippet.
    pub body: String,
}

enum WriteOp {
    InsertMessage {
        msg: StoredMessage,
        ack: mpsc::SyncSender<Result<bool, StorageError>>,
    },
    InsertBatch {
        msgs: Vec<StoredMessage>,
        ack: mpsc::SyncSender<Result<usize, StorageError>>,
    },
    RecallMessage {
        conversation_id: String,
        sender_uid: String,
        sender_device_id: String,
        msg_id: String,
        tombstoned_at_ms: i64,
        ack: mpsc::SyncSender<Result<(), StorageError>>,
    },
    PurgeExpired {
        now_ms: i64,
        ack: mpsc::SyncSender<Result<usize, StorageError>>,
    },
    DeleteConversation {
        conversation_id: String,
        ack: mpsc::SyncSender<Result<usize, StorageError>>,
    },
    ReassignConversation {
        from_conversation_id: String,
        to_conversation_id: String,
        ack: mpsc::SyncSender<Result<usize, StorageError>>,
    },
    UpdateMessageBody {
        conversation_id: String,
        msg_id: String,
        new_body: String,
        ack: mpsc::SyncSender<Result<bool, StorageError>>,
    },
    Shutdown,
}

/// Multi-reader, single-group-commit-writer SQLCipher vault handle.
pub struct SqlCipherVault {
    writer_tx: mpsc::SyncSender<WriteOp>,
    writer_thread: Option<thread::JoinHandle<()>>,
    readers: Vec<Arc<Mutex<Connection>>>,
    next_reader: std::sync::atomic::AtomicUsize,
}

impl fmt::Debug for SqlCipherVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqlCipherVault")
            .field("reader_count", &self.readers.len())
            .finish()
    }
}

impl SqlCipherVault {
    /// Opens (or initializes) a SQLCipher-encrypted vault at `db_path` using a 32-byte raw key
    /// with `1 Writer + reader_count Readers`.
    pub fn open(
        db_path: impl AsRef<Path>,
        key_32: &[u8; 32],
        reader_count: usize,
    ) -> Result<Self, StorageError> {
        let path: PathBuf = db_path.as_ref().to_path_buf();
        let hex_key = Zeroizing::new(encode_hex_key(key_32));

        // 1. Open writer connection, apply SQLCipher key & hardened PRAGMAs, and initialize schema.
        let writer_conn = open_encrypted_connection(&path, &hex_key, false)?;
        init_schema(&writer_conn)?;

        // 2. Open N read-only WAL reader connections.
        let n_readers = reader_count.max(1);
        let mut readers = Vec::with_capacity(n_readers);
        for _ in 0..n_readers {
            let conn = open_encrypted_connection(&path, &hex_key, true)?;
            readers.push(Arc::new(Mutex::new(conn)));
        }

        // 3. Spawn dedicated single writer thread with 10ms / 200-op group commit merger.
        let (tx, rx) = mpsc::sync_channel::<WriteOp>(WRITER_QUEUE_CAPACITY);
        let writer_thread = thread::Builder::new()
            .name("echo-storage-writer".into())
            .spawn(move || writer_loop(writer_conn, rx))
            .map_err(|e| StorageError::InvalidArg(format!("failed to spawn writer thread: {e}")))?;

        Ok(Self {
            writer_tx: tx,
            writer_thread: Some(writer_thread),
            readers,
            next_reader: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Inserts a single message via the group-commit writer.
    ///
    /// Returns `Ok(true)` if inserted, or `Ok(false)` if deduplicated or blocked by a tombstone.
    pub fn insert_message(&self, msg: StoredMessage) -> Result<bool, StorageError> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.writer_tx
            .send(WriteOp::InsertMessage { msg, ack: ack_tx })
            .map_err(|_| StorageError::InvalidHandle)?;
        ack_rx.recv().map_err(|_| StorageError::InvalidHandle)?
    }

    /// Inserts a batch of messages in a single SQLite transaction (high-throughput sync/migration).
    pub fn insert_messages_batch(&self, msgs: Vec<StoredMessage>) -> Result<usize, StorageError> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.writer_tx
            .send(WriteOp::InsertBatch { msgs, ack: ack_tx })
            .map_err(|_| StorageError::InvalidHandle)?;
        ack_rx.recv().map_err(|_| StorageError::InvalidHandle)?
    }

    /// Recalls/deletes a message and records its tombstone in `seen_msg_tombstones` so delayed
    /// P2P/GossipSub/Mailbox copies cannot resurrect it.
    pub fn recall_message(
        &self,
        conversation_id: &str,
        sender_uid: &str,
        sender_device_id: &str,
        msg_id: &str,
        tombstoned_at_ms: i64,
    ) -> Result<(), StorageError> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.writer_tx
            .send(WriteOp::RecallMessage {
                conversation_id: conversation_id.to_owned(),
                sender_uid: sender_uid.to_owned(),
                sender_device_id: sender_device_id.to_owned(),
                msg_id: msg_id.to_owned(),
                tombstoned_at_ms,
                ack: ack_tx,
            })
            .map_err(|_| StorageError::InvalidHandle)?;
        ack_rx.recv().map_err(|_| StorageError::InvalidHandle)?
    }

    /// Purges all disappearing messages whose `expires_at_ms <= now_ms`, writing tombstones.
    pub fn purge_expired_messages(&self, now_ms: i64) -> Result<usize, StorageError> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.writer_tx
            .send(WriteOp::PurgeExpired { now_ms, ack: ack_tx })
            .map_err(|_| StorageError::InvalidHandle)?;
        ack_rx.recv().map_err(|_| StorageError::InvalidHandle)?
    }

    /// Permanently deletes all local messages belonging to `conversation_id` (triggering FTS5
    /// index cleanup and SQLCipher `secure_delete`).
    pub fn delete_conversation_messages(&self, conversation_id: &str) -> Result<usize, StorageError> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.writer_tx
            .send(WriteOp::DeleteConversation {
                conversation_id: conversation_id.to_owned(),
                ack: ack_tx,
            })
            .map_err(|_| StorageError::InvalidHandle)?;
        ack_rx.recv().map_err(|_| StorageError::InvalidHandle)?
    }

    /// Merges all messages from a duplicate `from_conversation_id` into `to_conversation_id`,
    /// ignoring any duplicate `msg_id` rows and removing leftover duplicates.
    pub fn reassign_conversation_messages(
        &self,
        from_conversation_id: &str,
        to_conversation_id: &str,
    ) -> Result<usize, StorageError> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.writer_tx
            .send(WriteOp::ReassignConversation {
                from_conversation_id: from_conversation_id.to_owned(),
                to_conversation_id: to_conversation_id.to_owned(),
                ack: ack_tx,
            })
            .map_err(|_| StorageError::InvalidHandle)?;
        ack_rx.recv().map_err(|_| StorageError::InvalidHandle)?
    }

    /// Updates a stored message's plaintext body in SQLCipher (and refreshes FTS5 index via trigger).
    pub fn update_message_body(
        &self,
        conversation_id: &str,
        msg_id: &str,
        new_body: &str,
    ) -> Result<bool, StorageError> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.writer_tx
            .send(WriteOp::UpdateMessageBody {
                conversation_id: conversation_id.to_owned(),
                msg_id: msg_id.to_owned(),
                new_body: new_body.to_owned(),
                ack: ack_tx,
            })
            .map_err(|_| StorageError::InvalidHandle)?;
        ack_rx.recv().map_err(|_| StorageError::InvalidHandle)?
    }

    /// Queries messages in a conversation ordered by `sent_at_ms ASC` using a reader connection.
    pub fn list_conversation_messages(
        &self,
        conversation_id: &str,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, StorageError> {
        let reader = self.pick_reader();
        let conn = reader.lock().map_err(|_| StorageError::InvalidHandle)?;
        let mut stmt = conn.prepare_cached(
            "SELECT msg_id, conversation_id, sender_uid, sender_device_id, sent_at_ms, body, expires_at_ms
             FROM messages
             WHERE conversation_id = ?1
             ORDER BY sent_at_ms ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![conversation_id, limit as i64], |r| {
            Ok(StoredMessage {
                msg_id: r.get(0)?,
                conversation_id: r.get(1)?,
                sender_uid: r.get(2)?,
                sender_device_id: r.get(3)?,
                sent_at_ms: r.get(4)?,
                body: r.get(5)?,
                expires_at_ms: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Looks up a single message by `(conversation_id, msg_id)` via index without scanning 500 rows.
    pub fn get_message_by_id(
        &self,
        conversation_id: &str,
        msg_id: &str,
    ) -> Result<Option<StoredMessage>, StorageError> {
        let reader = self.pick_reader();
        let conn = reader.lock().map_err(|_| StorageError::InvalidHandle)?;
        let row = conn
            .query_row(
                "SELECT msg_id, conversation_id, sender_uid, sender_device_id, sent_at_ms, body, expires_at_ms
                 FROM messages
                 WHERE conversation_id = ?1 AND msg_id = ?2
                 LIMIT 1",
                params![conversation_id, msg_id],
                |r| {
                    Ok(StoredMessage {
                        msg_id: r.get(0)?,
                        conversation_id: r.get(1)?,
                        sender_uid: r.get(2)?,
                        sender_device_id: r.get(3)?,
                        sent_at_ms: r.get(4)?,
                        body: r.get(5)?,
                        expires_at_ms: r.get(6)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Performs local encrypted FTS5 full-text search across all non-expired stored messages.
    ///
    /// Safely escapes user punctuation (`-`, `:`, `@`, `"`, `*`, parentheses) into quoted FTS5
    /// phrase tokens so arbitrary user input never triggers SQLite FTS5 query syntax errors.
    pub fn search_fts(&self, query: &str, limit: usize) -> Result<Vec<SearchHit>, StorageError> {
        let safe_fts = sanitize_fts5_query(query);
        if safe_fts.is_empty() {
            return Ok(Vec::new());
        }
        let now_ms = current_unix_ms_i64();
        let reader = self.pick_reader();
        let conn = reader.lock().map_err(|_| StorageError::InvalidHandle)?;
        let mut stmt = conn.prepare_cached(
            "SELECT m.msg_id, m.conversation_id, m.sender_uid, m.sent_at_ms, m.body
             FROM messages_fts f
             JOIN messages m ON m.rowid = f.rowid
             WHERE messages_fts MATCH ?1
               AND (m.expires_at_ms IS NULL OR m.expires_at_ms > ?2)
             ORDER BY m.sent_at_ms DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![safe_fts, now_ms, limit as i64], |r| {
            Ok(SearchHit {
                msg_id: r.get(0)?,
                conversation_id: r.get(1)?,
                sender_uid: r.get(2)?,
                sent_at_ms: r.get(3)?,
                body: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn pick_reader(&self) -> &Arc<Mutex<Connection>> {
        let idx = self
            .next_reader
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            % self.readers.len();
        &self.readers[idx]
    }
}

impl Drop for SqlCipherVault {
    fn drop(&mut self) {
        let _ = self.writer_tx.send(WriteOp::Shutdown);
        if let Some(handle) = self.writer_thread.take() {
            let _ = handle.join();
        }
    }
}

fn encode_hex_key(key: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in key {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn open_encrypted_connection(
    path: &Path,
    hex_key: &str,
    read_only: bool,
) -> Result<Connection, StorageError> {
    let flags = if read_only {
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
    };
    let conn = Connection::open_with_flags(path, flags)?;
    // Apply raw 256-bit SQLCipher key in a zeroizing buffer so the hex key never lingers on heap.
    let pragma_key = Zeroizing::new(format!("x'{hex_key}'"));
    conn.pragma_update(None, "key", pragma_key.as_str())?;
    conn.pragma_update(None, "cipher_page_size", 4096)?;
    conn.pragma_update(None, "cipher_memory_security", "ON")?;
    if !read_only {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "secure_delete", "ON")?;
    }
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "cache_size", -16000)?;
    conn.busy_timeout(Duration::from_secs(5))?;

    // Force immediate key verification by reading schema root page.
    let _: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
    Ok(conn)
}

fn init_schema(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS accounts (
            account_id TEXT PRIMARY KEY,
            device_id TEXT NOT NULL,
            display_name TEXT NOT NULL DEFAULT '',
            created_at_ms INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            msg_id TEXT NOT NULL,
            conversation_id TEXT NOT NULL,
            sender_uid TEXT NOT NULL,
            sender_device_id TEXT NOT NULL,
            sent_at_ms INTEGER NOT NULL,
            body TEXT NOT NULL,
            expires_at_ms INTEGER,
            UNIQUE(conversation_id, sender_uid, sender_device_id, msg_id)
        );

        CREATE INDEX IF NOT EXISTS idx_messages_conv_time
            ON messages(conversation_id, sent_at_ms);

        CREATE INDEX IF NOT EXISTS idx_messages_conv_msgid
            ON messages(conversation_id, msg_id);

        CREATE TABLE IF NOT EXISTS seen_msg_tombstones (
            conversation_id TEXT NOT NULL,
            sender_uid TEXT NOT NULL,
            sender_device_id TEXT NOT NULL,
            msg_id TEXT NOT NULL,
            tombstoned_at_ms INTEGER NOT NULL,
            PRIMARY KEY (conversation_id, sender_uid, sender_device_id, msg_id)
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
            body,
            content='messages',
            content_rowid='id'
        );

        CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
            INSERT INTO messages_fts(rowid, body) VALUES (new.id, new.body);
        END;

        CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
            INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', old.id, old.body);
        END;

        CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE OF body ON messages BEGIN
            INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', old.id, old.body);
            INSERT INTO messages_fts(rowid, body) VALUES (new.id, new.body);
        END;",
    )?;
    let ver: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if ver < VAULT_SCHEMA_VERSION {
        conn.pragma_update(None, "user_version", VAULT_SCHEMA_VERSION)?;
    }
    Ok(())
}

fn current_unix_ms_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn sanitize_fts5_query(raw: &str) -> String {
    let mut phrases = Vec::new();
    for token in raw.split_whitespace() {
        let cleaned = token.replace('"', "\"\"");
        if !cleaned.is_empty() {
            phrases.push(format!("\"{cleaned}\""));
        }
    }
    phrases.join(" ")
}

fn writer_loop(mut conn: Connection, rx: mpsc::Receiver<WriteOp>) {
    let mut batch: Vec<WriteOp> = Vec::with_capacity(GROUP_COMMIT_MAX_OPS);

    loop {
        let first = match rx.recv() {
            Ok(WriteOp::Shutdown) | Err(_) => break,
            Ok(op) => op,
        };
        batch.push(first);

        let deadline = Instant::now() + GROUP_COMMIT_MAX_WAIT;
        while batch.len() < GROUP_COMMIT_MAX_OPS {
            match rx.try_recv() {
                Ok(WriteOp::Shutdown) => {
                    execute_batch(&mut conn, &mut batch);
                    return;
                }
                Ok(op) => batch.push(op),
                Err(mpsc::TryRecvError::Empty) => {
                    // When multiple writers are active (`batch.len() >= 2`), coalesce up to a brief
                    // slice within `GROUP_COMMIT_MAX_WAIT`; for single interactive writes, flush at
                    // once to preserve sub-ms latency.
                    let now = Instant::now();
                    if batch.len() >= 2 && now < deadline {
                        let wait = (deadline - now).min(Duration::from_micros(250));
                        match rx.recv_timeout(wait) {
                            Ok(WriteOp::Shutdown) => {
                                execute_batch(&mut conn, &mut batch);
                                return;
                            }
                            Ok(op) => {
                                batch.push(op);
                                continue;
                            }
                            Err(_) => break,
                        }
                    }
                    break;
                }
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }

        execute_batch(&mut conn, &mut batch);
    }
}

fn fail_op(op: WriteOp, err_msg: String) {
    let err = StorageError::CommitFailed(err_msg);
    match op {
        WriteOp::InsertMessage { ack, .. } => {
            let _ = ack.send(Err(err));
        }
        WriteOp::InsertBatch { ack, .. } => {
            let _ = ack.send(Err(err));
        }
        WriteOp::RecallMessage { ack, .. } => {
            let _ = ack.send(Err(err));
        }
        WriteOp::PurgeExpired { ack, .. } => {
            let _ = ack.send(Err(err));
        }
        WriteOp::DeleteConversation { ack, .. } => {
            let _ = ack.send(Err(err));
        }
        WriteOp::ReassignConversation { ack, .. } => {
            let _ = ack.send(Err(err));
        }
        WriteOp::UpdateMessageBody { ack, .. } => {
            let _ = ack.send(Err(err));
        }
        WriteOp::Shutdown => {}
    }
}

type BatchNotifyFn = Box<dyn FnOnce(Option<&str>)>;

fn execute_batch(conn: &mut Connection, batch: &mut Vec<WriteOp>) {
    if batch.is_empty() {
        return;
    }

    let tx = match conn.transaction() {
        Ok(t) => t,
        Err(e) => {
            let msg = e.to_string();
            for op in batch.drain(..) {
                fail_op(op, msg.clone());
            }
            return;
        }
    };

    let mut notifications: Vec<BatchNotifyFn> = Vec::with_capacity(batch.len());

    for op in batch.drain(..) {
        match op {
            WriteOp::InsertMessage { msg, ack } => {
                let res = insert_one_in_tx(&tx, &msg);
                notifications.push(Box::new(move |commit_err| {
                    let final_res = match commit_err {
                        Some(m) => Err(StorageError::CommitFailed(m.to_owned())),
                        None => res,
                    };
                    let _ = ack.send(final_res);
                }));
            }
            WriteOp::InsertBatch { msgs, ack } => {
                let mut inserted = 0usize;
                let mut err_opt = None;
                for msg in &msgs {
                    match insert_one_in_tx(&tx, msg) {
                        Ok(true) => inserted += 1,
                        Ok(false) => {}
                        Err(e) => {
                            err_opt = Some(e);
                            break;
                        }
                    }
                }
                let res = match err_opt {
                    Some(e) => Err(e),
                    None => Ok(inserted),
                };
                notifications.push(Box::new(move |commit_err| {
                    let final_res = match commit_err {
                        Some(m) => Err(StorageError::CommitFailed(m.to_owned())),
                        None => res,
                    };
                    let _ = ack.send(final_res);
                }));
            }
            WriteOp::RecallMessage {
                conversation_id,
                sender_uid,
                sender_device_id,
                msg_id,
                tombstoned_at_ms,
                ack,
            } => {
                let res = recall_one_in_tx(
                    &tx,
                    &conversation_id,
                    &sender_uid,
                    &sender_device_id,
                    &msg_id,
                    tombstoned_at_ms,
                );
                notifications.push(Box::new(move |commit_err| {
                    let final_res = match commit_err {
                        Some(m) => Err(StorageError::CommitFailed(m.to_owned())),
                        None => res,
                    };
                    let _ = ack.send(final_res);
                }));
            }
            WriteOp::PurgeExpired { now_ms, ack } => {
                let res = purge_expired_in_tx(&tx, now_ms);
                notifications.push(Box::new(move |commit_err| {
                    let final_res = match commit_err {
                        Some(m) => Err(StorageError::CommitFailed(m.to_owned())),
                        None => res,
                    };
                    let _ = ack.send(final_res);
                }));
            }
            WriteOp::DeleteConversation {
                conversation_id,
                ack,
            } => {
                let now_ms = current_unix_ms_i64();
                let res = (|| -> Result<usize, StorageError> {
                    tx.execute(
                        "INSERT OR IGNORE INTO seen_msg_tombstones
                            (conversation_id, sender_uid, sender_device_id, msg_id, tombstoned_at_ms)
                         SELECT conversation_id, sender_uid, sender_device_id, msg_id, ?2
                         FROM messages WHERE conversation_id = ?1",
                        params![conversation_id, now_ms],
                    )?;
                    let deleted = tx.execute(
                        "DELETE FROM messages WHERE conversation_id = ?1",
                        params![conversation_id],
                    )?;
                    Ok(deleted)
                })();
                notifications.push(Box::new(move |commit_err| {
                    let final_res = match commit_err {
                        Some(m) => Err(StorageError::CommitFailed(m.to_owned())),
                        None => res,
                    };
                    let _ = ack.send(final_res);
                }));
            }
            WriteOp::ReassignConversation {
                from_conversation_id,
                to_conversation_id,
                ack,
            } => {
                let res = (|| -> Result<usize, StorageError> {
                    let _ = tx.execute(
                        "UPDATE OR IGNORE seen_msg_tombstones
                         SET conversation_id = ?1 WHERE conversation_id = ?2",
                        params![to_conversation_id, from_conversation_id],
                    )?;
                    let _ = tx.execute(
                        "DELETE FROM seen_msg_tombstones WHERE conversation_id = ?1",
                        params![from_conversation_id],
                    )?;
                    let moved = tx.execute(
                        "UPDATE OR IGNORE messages SET conversation_id = ?1 WHERE conversation_id = ?2",
                        params![to_conversation_id, from_conversation_id],
                    )?;
                    let _ = tx.execute(
                        "DELETE FROM messages WHERE conversation_id = ?1",
                        params![from_conversation_id],
                    )?;
                    Ok(moved)
                })();
                notifications.push(Box::new(move |commit_err| {
                    let final_res = match commit_err {
                        Some(m) => Err(StorageError::CommitFailed(m.to_owned())),
                        None => res,
                    };
                    let _ = ack.send(final_res);
                }));
            }
            WriteOp::UpdateMessageBody {
                conversation_id,
                msg_id,
                new_body,
                ack,
            } => {
                let res = tx
                    .execute(
                        "UPDATE messages SET body = ?1 WHERE conversation_id = ?2 AND msg_id = ?3",
                        params![new_body, conversation_id, msg_id],
                    )
                    .map(|changed| changed > 0)
                    .map_err(StorageError::from);
                notifications.push(Box::new(move |commit_err| {
                    let final_res = match commit_err {
                        Some(m) => Err(StorageError::CommitFailed(m.to_owned())),
                        None => res,
                    };
                    let _ = ack.send(final_res);
                }));
            }
            WriteOp::Shutdown => {}
        }
    }

    // NEVER discard `tx.commit()` failures — propagate commit errors to all waiters in the batch!
    match tx.commit() {
        Ok(()) => {
            for notify in notifications {
                notify(None);
            }
        }
        Err(e) => {
            let err_str = e.to_string();
            for notify in notifications {
                notify(Some(&err_str));
            }
        }
    }
}

fn insert_one_in_tx(tx: &rusqlite::Transaction<'_>, msg: &StoredMessage) -> Result<bool, StorageError> {
    // 1. Check tombstone table first — NEVER resurrect recalled or expired messages!
    let mut tomb_stmt = tx.prepare_cached(
        "SELECT 1 FROM seen_msg_tombstones
         WHERE conversation_id = ?1 AND sender_uid = ?2 AND sender_device_id = ?3 AND msg_id = ?4",
    )?;
    let is_tombstoned = tomb_stmt
        .query_row(
            params![
                msg.conversation_id,
                msg.sender_uid,
                msg.sender_device_id,
                msg.msg_id
            ],
            |_| Ok(()),
        )
        .is_ok();
    if is_tombstoned {
        return Ok(false);
    }

    // 2. Idempotent insert across P2P / GossipSub / Offline Mailbox paths.
    let mut ins_stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO messages
            (msg_id, conversation_id, sender_uid, sender_device_id, sent_at_ms, body, expires_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    let changed = ins_stmt.execute(params![
        msg.msg_id,
        msg.conversation_id,
        msg.sender_uid,
        msg.sender_device_id,
        msg.sent_at_ms,
        msg.body,
        msg.expires_at_ms
    ])?;
    Ok(changed > 0)
}

fn recall_one_in_tx(
    tx: &rusqlite::Transaction<'_>,
    conversation_id: &str,
    sender_uid: &str,
    sender_device_id: &str,
    msg_id: &str,
    tombstoned_at_ms: i64,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR IGNORE INTO seen_msg_tombstones
            (conversation_id, sender_uid, sender_device_id, msg_id, tombstoned_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            conversation_id,
            sender_uid,
            sender_device_id,
            msg_id,
            tombstoned_at_ms
        ],
    )?;
    tx.execute(
        "DELETE FROM messages
         WHERE conversation_id = ?1 AND sender_uid = ?2 AND sender_device_id = ?3 AND msg_id = ?4",
        params![conversation_id, sender_uid, sender_device_id, msg_id],
    )?;
    Ok(())
}

fn purge_expired_in_tx(tx: &rusqlite::Transaction<'_>, now_ms: i64) -> Result<usize, StorageError> {
    tx.execute(
        "INSERT OR IGNORE INTO seen_msg_tombstones
            (conversation_id, sender_uid, sender_device_id, msg_id, tombstoned_at_ms)
         SELECT conversation_id, sender_uid, sender_device_id, msg_id, ?1
         FROM messages
         WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?1",
        params![now_ms],
    )?;
    let deleted = tx.execute(
        "DELETE FROM messages WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?1",
        params![now_ms],
    )?;
    Ok(deleted)
}
