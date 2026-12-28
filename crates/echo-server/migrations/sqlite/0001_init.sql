-- ECHO v2.1 Cold Persistence Schema (SQLite WAL, PLAN.md §6.4)
-- Persistence Redlines:
--   * ZERO plaintext email columns
--   * ZERO plaintext password or offline-crackable password hash columns
--   * ZERO raw session token columns (only BLAKE3 token_hash)
--   * Componentized PreKeys keyed by (device_id, alg_id, key_id) for multi-select PQC
--   * Content-addressed idempotent mailbox with UNIQUE(queue_id, envelope_id)

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    uid TEXT PRIMARY KEY,
    root_pubkey BLOB NOT NULL,
    status INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_local_part_cs
    ON accounts(
        CASE WHEN instr(uid, '@') > 0 THEN substr(uid, 1, instr(uid, '@') - 1) ELSE uid END
    );

CREATE TABLE IF NOT EXISTS opaque_records (
    uid TEXT PRIMARY KEY REFERENCES accounts(uid) ON DELETE CASCADE,
    registration_record BLOB NOT NULL,
    opaque_suite_version INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS root_key_backups (
    uid TEXT PRIMARY KEY REFERENCES accounts(uid) ON DELETE CASCADE,
    ciphertext BLOB NOT NULL,
    version INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    uid TEXT NOT NULL REFERENCES accounts(uid) ON DELETE CASCADE,
    certificate BLOB NOT NULL,
    platform TEXT NOT NULL,
    last_seen_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_devices_uid ON devices(uid);

CREATE TABLE IF NOT EXISTS prekeys (
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    alg_id INTEGER NOT NULL,
    key_id INTEGER NOT NULL,
    pubkey_bundle BLOB NOT NULL,
    one_time INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (device_id, alg_id, key_id)
);

CREATE INDEX IF NOT EXISTS idx_prekeys_pop
    ON prekeys(device_id, alg_id, one_time, key_id);

CREATE TABLE IF NOT EXISTS session_tokens (
    token_hash BLOB PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_session_tokens_device
    ON session_tokens(device_id);

CREATE TABLE IF NOT EXISTS device_revocations (
    device_id TEXT PRIMARY KEY,
    uid TEXT NOT NULL,
    revocation_cert BLOB NOT NULL,
    revoked_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_device_revocations_uid
    ON device_revocations(uid);

CREATE TABLE IF NOT EXISTS mailbox_queues (
    queue_id BLOB PRIMARY KEY,
    uid TEXT NOT NULL,
    next_seq INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mailbox_capabilities (
    queue_id BLOB NOT NULL REFERENCES mailbox_queues(queue_id) ON DELETE CASCADE,
    capability_hash BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (queue_id, capability_hash)
);

CREATE TABLE IF NOT EXISTS mailbox_envelopes (
    queue_id BLOB NOT NULL REFERENCES mailbox_queues(queue_id) ON DELETE CASCADE,
    envelope_id BLOB NOT NULL,
    mailbox_seq INTEGER NOT NULL,
    outer_ciphertext BLOB NOT NULL,
    expire_at INTEGER NOT NULL,
    PRIMARY KEY (queue_id, mailbox_seq),
    UNIQUE (queue_id, envelope_id)
);

CREATE INDEX IF NOT EXISTS idx_mailbox_envelopes_expire
    ON mailbox_envelopes(expire_at);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid TEXT NOT NULL,
    event_type TEXT NOT NULL,
    metadata_hmac BLOB,
    at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_uid_at
    ON audit_events(uid, at);

CREATE INDEX IF NOT EXISTS idx_accounts_updated_at
    ON accounts(updated_at);

CREATE INDEX IF NOT EXISTS idx_devices_updated_at
    ON devices(updated_at);

CREATE INDEX IF NOT EXISTS idx_session_tokens_expires
    ON session_tokens(expires_at);

CREATE TABLE IF NOT EXISTS invite_codes (
    code_hash BLOB PRIMARY KEY,
    label TEXT NOT NULL,
    max_uses INTEGER NOT NULL DEFAULT 1,
    uses INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER
);

CREATE TABLE IF NOT EXISTS stranger_requests (
    request_id TEXT PRIMARY KEY,
    recipient_uid TEXT NOT NULL,
    sender_uid TEXT NOT NULL,
    encrypted_intro BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_stranger_recipient
    ON stranger_requests(recipient_uid, created_at);

CREATE INDEX IF NOT EXISTS idx_stranger_expires
    ON stranger_requests(expires_at);

INSERT OR IGNORE INTO schema_migrations (version, applied_at)
VALUES (1, CAST(strftime('%s', 'now') AS INTEGER) * 1000);
