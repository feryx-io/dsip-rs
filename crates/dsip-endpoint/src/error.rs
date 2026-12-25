//! The errors [`crate::Core`] returns. A refused frame is not an error: it comes back as
//! [`crate::CoreEvent::Rejected`]. An error means the core could not do what the host asked.
//!
//! Spec: none (infrastructure)

/// Why a [`crate::Core`] call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A verified payload could not be read as a [`dsip_session::Message`].
    #[error("payload shape: {0}")]
    PayloadShape(&'static str),
    /// The engine asked the core to send a message type the core cannot build.
    #[error("engine asked to send unsupported type {0}")]
    UnsupportedType(String),
    /// A record for a sealed presence scope, without the identity's secret to seal it (P§12.6: never sent in clear).
    #[error("no identity secret to seal presence for {0}")]
    PresenceSecret(String),
    /// What the host gave to send holds a number that is not an integer from -(2^53-1) to 2^53-1: no receiver takes it
    /// (§10.3; 2.0, spec-gap 247).
    #[error("payload-float: {0} holds a number that is not an integer from -(2^53-1) to 2^53-1")]
    NumberRange(&'static str),
    /// The key agreement key of this DID, whom an invite is for, was not found, and the invite does not say that the user
    /// chose to send it in clear ([`crate::Invite::clear_without_key`]). Nothing was signed or sent.
    ///
    /// Spec: §10.4 "A key that was not found" (2.0, spec-gap 257).
    #[error("the key of {0} was not found, so what is sent to it cannot be sealed; nothing was sent")]
    KeyNotFound(String),
    /// A payload could not be serialized.
    #[error("serializing payload: {0}")]
    Json(#[from] serde_json::Error),
}

/// `Result` with [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
