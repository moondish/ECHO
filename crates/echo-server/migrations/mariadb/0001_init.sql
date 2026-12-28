-- ECHO v2.1 Cold Persistence Schema (MariaDB 10.11+ / 11+ InnoDB, PLAN.md §6.4)
-- Persistence Redlines:
--   * ZERO plaintext email columns
--   * ZERO plaintext password or offline-crackable password hash columns
--   * ZERO raw session token columns (only BLAKE3 token_hash VARBINARY(32))
--   * Componentized PreKeys indexed for atomic `SELECT ... FOR UPDATE SKIP LOCKED` pop
--   * Content-addressed idempotent mailbox with UNIQUE(queue_id, envelope_id)

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INT UNSIGNED NOT NULL PRIMARY KEY,
    applied_at BIGINT UNSIGNED NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS accounts (
    uid VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
    root_pubkey VARBINARY(8192) NOT NULL,
    status TINYINT UNSIGNED NOT NULL DEFAULT 0,
    created_at BIGINT UNSIGNED NOT NULL,
    updated_at BIGINT UNSIGNED NOT NULL,
    INDEX idx_accounts_updated_at (updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS opaque_records (
    uid VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
    registration_record BLOB NOT NULL,
    opaque_suite_version INT UNSIGNED NOT NULL,
    updated_at BIGINT UNSIGNED NOT NULL,
    CONSTRAINT fk_opaque_account FOREIGN KEY (uid)
        REFERENCES accounts(uid) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS root_key_backups (
    uid VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
    ciphertext MEDIUMBLOB NOT NULL,
    version INT UNSIGNED NOT NULL,
    updated_at BIGINT UNSIGNED NOT NULL,
    CONSTRAINT fk_backup_account FOREIGN KEY (uid)
        REFERENCES accounts(uid) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS devices (
    device_id VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
    uid VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    certificate BLOB NOT NULL,
    platform VARCHAR(64) NOT NULL,
    last_seen_at BIGINT UNSIGNED NOT NULL,
    updated_at BIGINT UNSIGNED NOT NULL,
    INDEX idx_devices_uid (uid),
    INDEX idx_devices_updated_at (updated_at),
    CONSTRAINT fk_devices_account FOREIGN KEY (uid)
        REFERENCES accounts(uid) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS prekeys (
    device_id VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    alg_id INT UNSIGNED NOT NULL,
    key_id INT UNSIGNED NOT NULL,
    pubkey_bundle MEDIUMBLOB NOT NULL,
    one_time TINYINT(1) NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (device_id, alg_id, key_id),
    -- Covering index optimized for `SELECT ... WHERE device_id=? AND alg_id=? AND one_time=1 ORDER BY key_id ASC LIMIT 1 FOR UPDATE SKIP LOCKED`
    INDEX idx_prekeys_pop (device_id, alg_id, one_time, key_id),
    CONSTRAINT fk_prekeys_device FOREIGN KEY (device_id)
        REFERENCES devices(device_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS session_tokens (
    token_hash VARBINARY(32) NOT NULL PRIMARY KEY,
    device_id VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    expires_at BIGINT UNSIGNED NOT NULL,
    INDEX idx_session_tokens_device (device_id),
    INDEX idx_session_tokens_expires (expires_at),
    CONSTRAINT fk_session_tokens_device FOREIGN KEY (device_id)
        REFERENCES devices(device_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS device_revocations (
    device_id VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
    uid VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    revocation_cert BLOB NOT NULL,
    revoked_at BIGINT UNSIGNED NOT NULL,
    INDEX idx_device_revocations_uid (uid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS mailbox_queues (
    queue_id VARBINARY(128) NOT NULL PRIMARY KEY,
    uid VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    next_seq BIGINT UNSIGNED NOT NULL DEFAULT 1,
    updated_at BIGINT UNSIGNED NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS mailbox_capabilities (
    queue_id VARBINARY(128) NOT NULL,
    capability_hash VARBINARY(32) NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (queue_id, capability_hash),
    CONSTRAINT fk_mailbox_cap_queue FOREIGN KEY (queue_id)
        REFERENCES mailbox_queues(queue_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS mailbox_envelopes (
    queue_id VARBINARY(128) NOT NULL,
    envelope_id VARBINARY(32) NOT NULL,
    mailbox_seq BIGINT UNSIGNED NOT NULL,
    outer_ciphertext MEDIUMBLOB NOT NULL,
    expire_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (queue_id, mailbox_seq),
    UNIQUE KEY uq_mailbox_queue_env (queue_id, envelope_id),
    INDEX idx_mailbox_envelopes_expire (expire_at),
    CONSTRAINT fk_mailbox_env_queue FOREIGN KEY (queue_id)
        REFERENCES mailbox_queues(queue_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS audit_events (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    uid VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    metadata_hmac VARBINARY(32) NULL,
    at BIGINT UNSIGNED NOT NULL,
    INDEX idx_audit_events_uid_at (uid, at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS invite_codes (
    code_hash VARBINARY(32) NOT NULL PRIMARY KEY,
    label VARCHAR(128) NOT NULL,
    max_uses INT UNSIGNED NOT NULL DEFAULT 1,
    uses INT UNSIGNED NOT NULL DEFAULT 0,
    revoked TINYINT(1) NOT NULL DEFAULT 0,
    created_at BIGINT UNSIGNED NOT NULL,
    expires_at BIGINT UNSIGNED NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS stranger_requests (
    request_id VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
    recipient_uid VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    sender_uid VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    encrypted_intro MEDIUMBLOB NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    expires_at BIGINT UNSIGNED NOT NULL,
    INDEX idx_stranger_recipient (recipient_uid, created_at),
    INDEX idx_stranger_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

INSERT IGNORE INTO schema_migrations (version, applied_at)
VALUES (1, UNIX_TIMESTAMP() * 1000);
