//! The errors a running node returns.
//!
//! Spec: none (infrastructure)

/// Why a node call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The node's event loop has stopped.
    #[error("node stopped")]
    Stopped,
    /// A publish of a hint that does not verify (§8.3): the node never stores what it would refuse from a peer.
    #[error("refusing to publish an unverifiable hint: {0}")]
    Unverifiable(String),
    /// A publish of a hint that names a credential bundle this node does not hold (DHT Hints Profile §4 step 1): the
    /// publisher gives the bundle, then the hint again (§10, `424`).
    #[error("the node does not hold the credential bundle the hint names")]
    CredentialsMissing,
    /// A publish superseded by a newer record already held (§8.3).
    #[error("refusing to publish: superseded by a record already held ({0})")]
    Superseded(String),
    /// A record that passed its checks and is held nowhere: this node's store is full, and what it was given comes first
    /// in what a full store sheds (DHT Hints Profile §4, 2.0, spec-gap 245), and no peer took it. Not a verdict on the
    /// record: it may be given again later, or to another node.
    #[error("the node's store is full and has no place for this record")]
    NoRoom,
    /// A control request naming no known operation.
    #[error("unknown op {0}")]
    UnknownOp(String),
    /// The record store failed.
    #[error("record store {at}: {detail}")]
    Store {
        /// The store's path, or `(memory)`.
        at: String,
        /// redb's message.
        detail: String,
    },
    /// Listening on an address failed.
    #[error("listen on {addr}: {source}")]
    Listen {
        /// The address.
        addr: String,
        /// libp2p's error.
        source: libp2p::TransportError<std::io::Error>,
    },
    /// The swarm could not be built.
    #[error("swarm: {0}")]
    Swarm(String),
    /// A socket failed.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// `Result` with [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
