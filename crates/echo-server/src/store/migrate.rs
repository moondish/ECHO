//! Cold-store backend migration engine with batching, dry-run validation,
//! incremental catch-up, and per-table BLAKE3 digest verification (WP-8C, `PLAN_v2.1.md` §6.8).
//!
//! Ephemeral hot data (`otp:*`, `regticket:*`, `opaque_ke:*`, `pair:*`) is NEVER migrated.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::auth::ServerError;
use crate::store::{ColdSnapshot, ServerStore, TableDigest};

/// Default rows per migration write batch.
pub const DEFAULT_MIGRATION_BATCH_SIZE: usize = 500;

/// Per-table migration count and BLAKE3 integrity comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationTableStats {
    /// Table name.
    pub table_name: String,
    /// Row count in the source store.
    pub source_rows: usize,
    /// Row count in the destination store after migration (or pre-check in dry-run).
    pub target_rows: usize,
    /// Canonical BLAKE3 digest of the source table.
    pub source_digest: [u8; 32],
    /// Canonical BLAKE3 digest of the destination table.
    pub target_digest: [u8; 32],
    /// `true` iff both row count and BLAKE3 digest match identically.
    pub digest_match: bool,
}

/// Summary report returned by [`migrate_store`] and [`migrate_store_incremental`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReport {
    /// Source backend identifier.
    pub source_backend: String,
    /// Target backend identifier.
    pub target_backend: String,
    /// Whether this execution was a non-mutating `--dry-run`.
    pub dry_run: bool,
    /// Whether this execution performed an incremental catch-up.
    pub incremental: bool,
    /// Total rows written to the destination store (`0` during dry-run).
    pub copied_rows: usize,
    /// `true` iff every cold table matches row count and BLAKE3 digest.
    pub verified: bool,
    /// Confirms ephemeral hot data was intentionally skipped (`PLAN_v2.1.md` §6.8).
    pub ephemeral_skipped: bool,
    /// Per-table verification details.
    pub tables: Vec<MigrationTableStats>,
}

/// Migrates all cold tables from `src` to `dst` in batches and verifies per-table
/// row counts and BLAKE3 digests (`PLAN_v2.1.md` §6.8).
///
/// - When `dry_run` is `true`, validates schemas and computes pre-migration diffs without
///   writing any rows to `dst`.
/// - Never migrates ephemeral hot data (`ephemeral_skipped = true`).
pub fn migrate_store(
    src: &dyn ServerStore,
    dst: &dyn ServerStore,
    dry_run: bool,
) -> Result<MigrationReport, ServerError> {
    migrate_store_batched(src, dst, dry_run, DEFAULT_MIGRATION_BATCH_SIZE)
}

/// Migrates all cold tables from `src` to `dst` using an explicit `batch_size`.
pub fn migrate_store_batched(
    src: &dyn ServerStore,
    dst: &dyn ServerStore,
    dry_run: bool,
    batch_size: usize,
) -> Result<MigrationReport, ServerError> {
    let batch_size = batch_size.max(1);
    let src_snap = src.export_snapshot(None, None)?;

    let mut copied_rows = 0usize;
    if !dry_run {
        copied_rows = apply_snapshot_in_batches(dst, &src_snap, batch_size)?;
    }

    let src_digests = src.table_row_counts_and_digests()?;
    let dst_digests = dst.table_row_counts_and_digests()?;
    let (tables, verified) = compare_digests(&src_digests, &dst_digests);

    Ok(MigrationReport {
        source_backend: src.backend_name().to_owned(),
        target_backend: dst.backend_name().to_owned(),
        dry_run,
        incremental: false,
        copied_rows,
        verified,
        ephemeral_skipped: true,
        tables,
    })
}

/// Performs an incremental catch-up migration for rows modified since `since_updated_at`
/// and mailbox envelopes with `mailbox_seq > since_mailbox_seq`, then verifies full
/// per-table row counts and BLAKE3 digests between `src` and `dst`.
pub fn migrate_store_incremental(
    src: &dyn ServerStore,
    dst: &dyn ServerStore,
    since_updated_at: u64,
    since_mailbox_seq: u64,
    dry_run: bool,
) -> Result<MigrationReport, ServerError> {
    let delta = src.export_snapshot(Some(since_updated_at), Some(since_mailbox_seq))?;

    let mut copied_rows = 0usize;
    if !dry_run {
        copied_rows = apply_snapshot_in_batches(dst, &delta, DEFAULT_MIGRATION_BATCH_SIZE)?;
    }

    let src_digests = src.table_row_counts_and_digests()?;
    let dst_digests = dst.table_row_counts_and_digests()?;
    let (tables, verified) = compare_digests(&src_digests, &dst_digests);

    Ok(MigrationReport {
        source_backend: src.backend_name().to_owned(),
        target_backend: dst.backend_name().to_owned(),
        dry_run,
        incremental: true,
        copied_rows,
        verified,
        ephemeral_skipped: true,
        tables,
    })
}

/// Performs an incremental catch-up migration with **per-queue mailbox sequence cursors**
/// (`WP-15`), avoiding the global `since_mailbox_seq` blind spot where a low-traffic queue
/// could miss envelopes while another high-traffic queue advanced ahead.
pub fn migrate_store_incremental_with_cursors(
    src: &dyn ServerStore,
    dst: &dyn ServerStore,
    since_updated_at: u64,
    queue_cursors: &HashMap<Vec<u8>, u64>,
    dry_run: bool,
) -> Result<MigrationReport, ServerError> {
    let mut delta = src.export_snapshot(Some(since_updated_at), Some(0))?;
    delta.mailbox_envelopes.retain(|env| {
        let cursor = queue_cursors.get(&env.queue_id).copied().unwrap_or(0);
        env.mailbox_seq > cursor
    });

    let mut copied_rows = 0usize;
    if !dry_run {
        copied_rows = apply_snapshot_in_batches(dst, &delta, DEFAULT_MIGRATION_BATCH_SIZE)?;
    }

    let src_digests = src.table_row_counts_and_digests()?;
    let dst_digests = dst.table_row_counts_and_digests()?;
    let (tables, verified) = compare_digests(&src_digests, &dst_digests);

    Ok(MigrationReport {
        source_backend: src.backend_name().to_owned(),
        target_backend: dst.backend_name().to_owned(),
        dry_run,
        incremental: true,
        copied_rows,
        verified,
        ephemeral_skipped: true,
        tables,
    })
}

fn apply_snapshot_in_batches(
    dst: &dyn ServerStore,
    snap: &ColdSnapshot,
    batch_size: usize,
) -> Result<usize, ServerError> {
    let mut total = 0usize;

    // Preserve foreign-key parent -> child insertion order.
    for chunk in snap.accounts.chunks(batch_size) {
        total = total.saturating_add(dst.import_snapshot_batch(&ColdSnapshot {
            accounts: chunk.to_vec(),
            ..ColdSnapshot::default()
        })?);
    }
    for chunk in snap.opaque_records.chunks(batch_size) {
        total = total.saturating_add(dst.import_snapshot_batch(&ColdSnapshot {
            opaque_records: chunk.to_vec(),
            ..ColdSnapshot::default()
        })?);
    }
    for chunk in snap.root_key_backups.chunks(batch_size) {
        total = total.saturating_add(dst.import_snapshot_batch(&ColdSnapshot {
            root_key_backups: chunk.to_vec(),
            ..ColdSnapshot::default()
        })?);
    }
    for chunk in snap.devices.chunks(batch_size) {
        total = total.saturating_add(dst.import_snapshot_batch(&ColdSnapshot {
            devices: chunk.to_vec(),
            ..ColdSnapshot::default()
        })?);
    }
    for chunk in snap.prekeys.chunks(batch_size) {
        total = total.saturating_add(dst.import_snapshot_batch(&ColdSnapshot {
            prekeys: chunk.to_vec(),
            ..ColdSnapshot::default()
        })?);
    }
    for chunk in snap.session_tokens.chunks(batch_size) {
        total = total.saturating_add(dst.import_snapshot_batch(&ColdSnapshot {
            session_tokens: chunk.to_vec(),
            ..ColdSnapshot::default()
        })?);
    }
    for chunk in snap.device_revocations.chunks(batch_size) {
        total = total.saturating_add(dst.import_snapshot_batch(&ColdSnapshot {
            device_revocations: chunk.to_vec(),
            ..ColdSnapshot::default()
        })?);
    }
    for chunk in snap.mailbox_queues.chunks(batch_size) {
        total = total.saturating_add(dst.import_snapshot_batch(&ColdSnapshot {
            mailbox_queues: chunk.to_vec(),
            ..ColdSnapshot::default()
        })?);
    }
    for chunk in snap.mailbox_capabilities.chunks(batch_size) {
        total = total.saturating_add(dst.import_snapshot_batch(&ColdSnapshot {
            mailbox_capabilities: chunk.to_vec(),
            ..ColdSnapshot::default()
        })?);
    }
    for chunk in snap.mailbox_envelopes.chunks(batch_size) {
        total = total.saturating_add(dst.import_snapshot_batch(&ColdSnapshot {
            mailbox_envelopes: chunk.to_vec(),
            ..ColdSnapshot::default()
        })?);
    }
    for chunk in snap.audit_events.chunks(batch_size) {
        total = total.saturating_add(dst.import_snapshot_batch(&ColdSnapshot {
            audit_events: chunk.to_vec(),
            ..ColdSnapshot::default()
        })?);
    }

    Ok(total)
}

fn compare_digests(
    src_digests: &[TableDigest],
    dst_digests: &[TableDigest],
) -> (Vec<MigrationTableStats>, bool) {
    let dst_map: HashMap<&str, &TableDigest> = dst_digests
        .iter()
        .map(|d| (d.table_name.as_str(), d))
        .collect();

    let mut tables = Vec::with_capacity(src_digests.len());
    let mut all_match = true;

    for s in src_digests {
        let (target_rows, target_digest) = match dst_map.get(s.table_name.as_str()) {
            Some(d) => (d.row_count, d.blake3_digest),
            None => (0, [0u8; 32]),
        };
        let digest_match = s.row_count == target_rows && s.blake3_digest == target_digest;
        if !digest_match {
            all_match = false;
        }
        tables.push(MigrationTableStats {
            table_name: s.table_name.clone(),
            source_rows: s.row_count,
            target_rows,
            source_digest: s.blake3_digest,
            target_digest,
            digest_match,
        });
    }

    (tables, all_match)
}
