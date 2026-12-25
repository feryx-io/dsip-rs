//! `dsip-transport` — the `ws/2.0` signaling binding and the endpoint agent.
//!
//! Spec: sections owned by this crate — §13.1 (binding requirements), §13.2
//! (`ws/2.0`: wss only, one envelope per text frame, 524,288-byte cap, `hello`
//! binding with `in_reply_to` anti-splicing, keepalive, reconnection), §20.5
//! (connection binding), §8.1/§7.2 (`did:web` fetching behind the resolver).
//!
//! [`agent::Agent`] joins a verified connection to a `dsip_session::Endpoint`:
//! it turns the engine's abbreviated [`dsip_session::Emission::Send`]s into
//! signed payloads and every inbound frame into a verified
//! [`dsip_session::Message`]. The relay binary reuses [`verify`] and [`tls`].

#![deny(missing_docs)]
#![forbid(unsafe_code)]

#[cfg(feature = "cli")]
pub mod admin;
pub mod agent;
pub mod callee;
#[cfg(feature = "cli")]
pub mod config_file;
pub mod conn;
pub mod error;
pub mod files;
pub mod hints;
pub mod identity;
pub mod limits;
pub mod liveness;
#[cfg(feature = "cli")]
pub mod logging;
pub mod outbound;
pub mod resolver;
pub mod revocations;
#[cfg(feature = "cli")]
pub mod shutdown;
pub mod status;
pub mod tls;
pub mod turn;
pub mod wake;
pub mod waker;
/// Inbound verification (re-exported from `dsip-endpoint`, where it is shared with the WASM build).
pub use dsip_endpoint::verify;
pub use dsip_core::delegation::DelegationLifetime;
pub use dsip_endpoint::{calls, AnswerPolicy, CallCommand, CallEvent, CallsConfig, Command, GrantClaims, Invite, InvitePatch, MediaRequest, MediaResult, PresenceSealing, RecipientKey};
pub use error::{Error, HelloFailure, Result};
pub use outbound::Addresses;
pub use resolver::{Chain, DidResolver, DidWebResolver};

/// Seconds of inactivity before the client sends a WebSocket Ping. Spec: §13.2 (RECOMMENDED 30 s).
pub const PING_IDLE_S: u64 = 30;
/// Seconds without traffic or Pong after which either side MAY close. Spec: §13.2 (90 s).
pub const DEAD_AFTER_S: u64 = 90;
/// Seconds a relay waits for a verified `hello` before closing. Spec: §13.2 (RECOMMENDED 10 s).
pub const HELLO_TIMEOUT_S: u64 = 10;
/// Seconds a client gives one dial to reach the relay's `hello`: the TCP connection, TLS and the WebSocket upgrade.
///
/// Impl: §13.2 bounds the relay's wait for a `hello` (10 s) and spaces the client's attempts, and says nothing of how
/// long one attempt may take. Without a bound, a dial whose far end went away unheard (the machine slept in the
/// middle of it) waits for ever, and no later attempt is made.
pub const CONNECT_TIMEOUT_S: u64 = 20;
/// Reconnect backoff: initial, factor, max (seconds). Spec: §13.2 (1 s, ×2, 60 s, full jitter).
pub const BACKOFF: (u64, u32, u64) = (1, 2, 60);
/// The binding identifier.
pub const BINDING: &str = "ws/2.0";

/// Current Unix time in whole seconds.
pub fn now_s() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}
