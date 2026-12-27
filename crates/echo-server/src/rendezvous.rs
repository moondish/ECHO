//! Stateless `--public-rendezvous` community hole-punching coordinator (`PLAN_v2.1.md` §4.2).
//!
//! Forwards tiny (`<= 2 KiB`) encrypted hole-punching coordinate packets without persisting
//! any user metadata or chat data to disk.

use std::collections::HashMap;

use crate::auth::ServerError;
use crate::store::current_unix_ms;

/// Hard size cap on stateless rendezvous coordinate packets (2 KiB).
pub const RENDEZVOUS_MAX_COORD_BYTES: usize = 2048;

/// Ephemeral rendezvous slot TTL (120 seconds).
pub const RENDEZVOUS_SLOT_TTL_MS: u64 = 120_000;

/// Global cap on concurrent ephemeral rendezvous slots (anti-OOM DoS).
pub const RENDEZVOUS_MAX_SLOTS: usize = 8192;

#[derive(Debug)]
struct RendezvousSlot {
    expires_at_ms: u64,
    coords: Vec<Vec<u8>>,
}

/// Stateless in-memory coordinate relay for `--public-rendezvous` mode.
#[derive(Debug, Default)]
pub struct PublicRendezvousRelay {
    /// Ephemeral RAM-only mailboxes keyed by one-time rendezvous pair token.
    ephemeral_slots: HashMap<[u8; 32], RendezvousSlot>,
}

impl PublicRendezvousRelay {
    fn prune_expired(&mut self, now_ms: u64) {
        self.ephemeral_slots
            .retain(|_, slot| slot.expires_at_ms > now_ms);
    }

    /// Posts an encrypted hole-punching coordinate packet into an ephemeral RAM slot.
    pub fn post_coordinate(
        &mut self,
        pair_token: [u8; 32],
        encrypted_coord: Vec<u8>,
    ) -> Result<(), ServerError> {
        if encrypted_coord.len() > RENDEZVOUS_MAX_COORD_BYTES {
            return Err(ServerError::QuotaExceeded(format!(
                "rendezvous coordinate {}B exceeds {}B limit",
                encrypted_coord.len(),
                RENDEZVOUS_MAX_COORD_BYTES
            )));
        }
        let now = current_unix_ms();
        self.prune_expired(now);
        if !self.ephemeral_slots.contains_key(&pair_token)
            && self.ephemeral_slots.len() >= RENDEZVOUS_MAX_SLOTS
        {
            return Err(ServerError::QuotaExceeded(
                "global ephemeral rendezvous capacity reached".into(),
            ));
        }
        let slot = self
            .ephemeral_slots
            .entry(pair_token)
            .or_insert_with(|| RendezvousSlot {
                expires_at_ms: now.saturating_add(RENDEZVOUS_SLOT_TTL_MS),
                coords: Vec::new(),
            });
        if slot.coords.len() >= 4 {
            return Err(ServerError::QuotaExceeded(
                "ephemeral rendezvous slot full".into(),
            ));
        }
        slot.expires_at_ms = now.saturating_add(RENDEZVOUS_SLOT_TTL_MS);
        slot.coords.push(encrypted_coord);
        Ok(())
    }

    /// Consumes and immediately destroys the ephemeral coordinates for `pair_token`.
    pub fn take_coordinates(&mut self, pair_token: &[u8; 32]) -> Vec<Vec<u8>> {
        let now = current_unix_ms();
        self.prune_expired(now);
        self.ephemeral_slots
            .remove(pair_token)
            .filter(|s| s.expires_at_ms > now)
            .map(|s| s.coords)
            .unwrap_or_default()
    }
}
