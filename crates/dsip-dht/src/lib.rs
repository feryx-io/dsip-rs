//! `dsip-dht` — reachability hints over a Kademlia DHT (experimental, Workstream D).
//!
//! Spec: sections owned by this crate — §8.5 (DHT discovery is experimental in
//! v1.0), §8.3 (conflict rules: signed beats unsigned, newer `seq` wins,
//! expired records are invalid, same-key live conflicts warn), §8.1 rule 6
//! (DHTs distribute records but are **not authoritative**), §7.4 (records are
//! signed by the subject or a delegated device).
//!
//! The authority order of §8.1 is untouchable: nothing in this crate returns
//! a hint as anything other than a hint. [`record::evaluate`] verifies a
//! record against the subject DID (or a delegation) before it is stored,
//! forwarded, or offered to a caller, and the caller labels it hint-sourced.
//!
//! Plan §10: `did:dsip` is the flagship path — a hint verifies against the key record its credential bundle
//! carries, which hashes to the subject DID itself (§7.2; DHT Hints Profile §2.1), so discovery needs no DNS, no
//! Web PKI, and no directory. Browsers do not join the DHT (they ask a node over HTTP, Hints Profile §10);
//! bootstrap nodes are configuration and a centralization point. Both are
//! findings, documented in `impl/docs/dht-findings.md`, not hidden.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod bundles;
#[cfg(feature = "node")]
pub mod control;
#[cfg(feature = "node")]
pub mod error;
#[cfg(feature = "node")]
pub mod node;
#[cfg(all(test, feature = "node"))]
mod overlay_tests;
#[cfg(feature = "node")]
mod puts;
#[cfg(feature = "node")]
pub mod store;
#[cfg(feature = "node")]
pub mod room;
pub mod record;

/// Kademlia protocol name for the DSIP hints overlay.
///
/// Spec: DHT Hints Profile §3 (2.0, spec-gap 200): `/dsip/hints/0.6` carried 1.0 hints and is not spoken.
pub const PROTOCOL: &str = "/dsip/hints/2.0";

/// The largest Kademlia message a node accepts: a response holds a credential bundle at its 32,768-byte cap and its
/// closer peers.
///
/// Spec: DHT Hints Profile §3.
pub const MAX_MESSAGE_BYTES: usize = 65_536;
