//! The errors a phone returns. Each names what failed, so `{e}` alone is a complete log line.
//!
//! Spec: none (infrastructure)

/// Why a phone call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The agent or its connection failed.
    #[error(transparent)]
    Transport(#[from] dsip_transport::Error),
    /// The builder lacks something it needs.
    #[error("the phone needs {0}")]
    Missing(&'static str),
    /// A media leg failed.
    #[cfg(feature = "media")]
    #[error("media: {0}")]
    Media(#[from] dsip_media::Error),
    /// A request to the relay got no answer in time.
    #[error("{0} got no answer from the relay")]
    NoAnswer(&'static str),
    /// The relay's answer to a request did not verify.
    #[error(transparent)]
    Wake(#[from] dsip_transport::wake::WakeError),
    /// The key of this DID was not found, so a call to it cannot be sealed: nothing was sent, and no media was started. The
    /// application tells its user that the operators of the relays on the way could read what the invite says (the caller's
    /// name, the numbers it presents, its network addresses, the media offered; sound and video stay encrypted, and what
    /// follows the invite is sealed), and offers to look again (the same call once more), to call anyway
    /// ([`crate::Phone::call_in_clear`]) and to give up, which is what happens when the user chooses nothing.
    ///
    /// Spec: §10.4 "A key that was not found" (2.0, spec-gap 257).
    #[error("the key of {0} was not found, so a call to it cannot be sealed; nothing was sent")]
    KeyNotFound(String),
    /// The phone has closed.
    #[error("the phone has closed")]
    Closed,
}

/// A phone result.
pub type Result<T> = std::result::Result<T, Error>;
