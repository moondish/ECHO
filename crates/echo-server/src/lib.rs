//! `echo-server` — Self-hosted / federated ECHO v2.1 node server library.
//!
//! Provides:
//! - [`auth`]: OPAQUE zero-knowledge authentication & zero-retention email OTP.
//! - [`mailbox`]: In-memory Sealed-Sender offline mailbox primitives & envelope hashing.
//! - [`pow`]: Operator-configurable single-use BLAKE3 Proof-of-Work challenge engine.
//! - [`rendezvous`]: Stateless `--public-rendezvous` hole-punching coordinate relay.
//! - [`store`]: Dual-tier persistence (`ServerStore` SQLite/MariaDB + `HotStore` Memory/Redis + migration).
//! - [`server`]: Async `EchoFrameV2` RPC server wiring `ServerStore` and `HotStore`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
pub mod mailbox;
pub mod pow;
pub mod rendezvous;
pub mod server;
pub mod store;
