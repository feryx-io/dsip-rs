//! `dsip-node`'s configuration: a TOML file whose every key can be overridden by a command-line flag, and the
//! state directory that lets a restarted node rejoin at once.
//!
//! Spec: none (infrastructure). Plan `impl/docs/dsip-node-plan.md` §4–§5.

use std::path::{Path, PathBuf};

use serde::Deserialize;

/// The config file (`/etc/dsip-node/config.toml`). Every key is optional; a flag wins over the file, and the file
/// over the default. Unknown keys are an error, so a misspelt one is not silently ignored.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// `[node]`.
    #[serde(default)]
    pub node: NodeSection,
    /// `[overlay]`.
    #[serde(default)]
    pub overlay: OverlaySection,
    /// `[http]`.
    #[serde(default)]
    pub http: HttpSection,
    /// `[limits]`.
    #[serde(default)]
    pub limits: LimitsSection,
    /// `[numbers]`.
    #[serde(default)]
    pub numbers: NumbersSection,
}

/// `[numbers]`: number bindings (Number Attestation Profile N§6, route 1), served only with a trust policy.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumbersSection {
    /// The binding policy (JSON: trust_anchors, certificates, …) that bindings are verified against before they are
    /// stored. Without it the `/dsip/v1/tn/` routes answer 404.
    pub policy: Option<PathBuf>,
}

/// `[limits]`: what a misbehaving peer or client costs before it is cut off.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSection {
    /// Ban an overlay peer for this long once it spends its rejection budget (default 600; 0: never ban).
    pub ban_secs: Option<u64>,
    /// Also refuse a banned peer's IP (default false: honest peers behind the same NAT would be refused too).
    pub ban_ip: Option<bool>,
    /// The most one overlay peer may make this node store in 1200 s, MB (default: four times `max_store_mb`, at least
    /// 16384; 0: no limit). What is put again unchanged does not count.
    pub accept_per_peer_mb: Option<u64>,
    /// Hints and bundles accepted over HTTP from one client IP in 1200 s (default 20000; 0: no limit).
    pub http_accepted_per_ip: Option<u32>,
    /// HTTP requests per client IP per minute (default 120; 0: no limit).
    pub http_requests_per_ip_per_min: Option<u32>,
    /// Take the client IP from `X-Forwarded-For` on loopback connections (default false; for a node behind its
    /// co-located relay, which sets the header). Other connections are limited by their own address.
    pub trust_x_forwarded_for: Option<bool>,
}

/// `[node]`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSection {
    /// Where the overlay identity, learned peers and held records live.
    pub state_dir: Option<PathBuf>,
    /// Whether a device delegation that lasts longer than D-Delegation (30 days) is refused in a credential bundle
    /// (§7.4 "Lifetime", 2.0): `required` (the default) or `optional`.
    ///
    /// Impl (DSIP spec-gap 231): a transition setting. `optional` takes such a bundle as before the rule, which is
    /// what clients released before it publish (their delegations last a year), and counts it in a rate-limited log
    /// line. It exists so that nodes can be upgraded before clients, and goes when the clients in use issue within
    /// the bound.
    pub delegation_lifetime: Option<String>,
}

/// `[overlay]`: the DSIP overlay (libp2p Kademlia).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlaySection {
    /// Listen multiaddrs; empty stays out of the overlay.
    pub listen: Option<Vec<String>>,
    /// Bootstrap multiaddrs with `/p2p/<PeerId>` (`/dns4/…` names let an operator rotate nodes).
    pub bootstrap: Option<Vec<String>>,
    /// The most disk the records held take, MB (default 4096, at least 4): about 100,000 hints with their bundles, at
    /// 41 KB each. At the bound the node sheds the hints farthest from its own id, each with its bundle. `bytes` against
    /// `max_bytes` at `/dsip/v1/node`.
    ///
    /// Spec: DHT Hints Profile §4 "A full store" (2.0, spec-gap 245).
    pub max_store_mb: Option<u64>,
    /// The most records held too, hints and bundles alike (default: no such bound). Until `v2026.12.20` this was the
    /// only bound, and the node refused new keys at it; now the node sheds at whichever bound it comes to first.
    pub max_records: Option<usize>,
    /// Memory for the record store's page cache, MB (default 256): what bounds the node's memory for records.
    pub store_cache_mb: Option<usize>,
    /// Seconds between two puts of each hint held, with the bundle it names (default 1200: a third of a hint's 3600 s
    /// life, so a hint reaches peers that joined near its key about twice before its publisher re-signs it at ⅔).
    /// More than 1200 is used, with a warning at start.
    ///
    /// Spec: DHT Hints Profile §3 "Where a record is put" (2.0, spec-gap 252).
    pub republish_secs: Option<u64>,
}

/// `[http]`: the hints API.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSection {
    /// Listen address.
    pub listen: Option<String>,
}

/// Why loading the configuration or the state directory failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// Reading or writing a file failed.
    #[error("{}: {source}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// The I/O failure.
        source: std::io::Error,
    },
    /// The config file is not valid TOML for [`Config`].
    #[error("{}: {source}", path.display())]
    Toml {
        /// The file.
        path: PathBuf,
        /// The parser's error.
        source: Box<toml::de::Error>,
    },
    /// `overlay.key` is not 32 bytes of hex.
    #[error("{}: not 32 bytes of hex", .0.display())]
    BadKey(PathBuf),
    /// Generating the overlay key failed.
    #[error("generating the overlay key: {0}")]
    KeyGen(String),
}

/// `Result` with [`ConfigError`].
pub type Result<T> = std::result::Result<T, ConfigError>;

fn file(path: &Path) -> impl FnOnce(std::io::Error) -> ConfigError {
    let path = path.to_path_buf();
    move |source| ConfigError::File { path, source }
}

impl Config {
    /// Read and parse a config file.
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).map_err(file(path))?;
        toml::from_str(&text).map_err(|source| ConfigError::Toml { path: path.to_path_buf(), source: Box::new(source) })
    }
}

/// The state directory's files.
#[derive(Debug, Clone)]
pub struct StateDir(pub PathBuf);

impl StateDir {
    /// Create the directory if needed.
    pub fn open(path: &Path) -> Result<StateDir> {
        std::fs::create_dir_all(path).map_err(file(path))?;
        Ok(StateDir(path.to_path_buf()))
    }

    /// The overlay identity: a 32-byte seed, generated once, so the PeerId survives restarts.
    pub fn overlay_seed(&self) -> Result<[u8; 32]> {
        let p = self.0.join("overlay.key");
        if let Ok(hex) = std::fs::read_to_string(&p) {
            let b: Vec<u8> = (0..32).filter_map(|i| u8::from_str_radix(hex.trim().get(2 * i..2 * i + 2)?, 16).ok()).collect();
            return b.try_into().map_err(|_| ConfigError::BadKey(p.clone()));
        }
        // a fresh Ed25519 key from libp2p (the OS's CSPRNG); its secret is the seed kept from now on
        let kp = libp2p::identity::Keypair::generate_ed25519().try_into_ed25519().map_err(|e| ConfigError::KeyGen(e.to_string()))?;
        let seed: [u8; 32] = kp.secret().as_ref().try_into().map_err(|_| ConfigError::KeyGen("ed25519 secret is not 32 bytes".into()))?;
        let tmp = p.with_extension("tmp");
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            // the node's signing identity: readable by its owner only, from the first byte written
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).map_err(file(&tmp))?;
            f.write_all(seed.iter().map(|b| format!("{b:02x}")).collect::<String>().as_bytes()).map_err(file(&tmp))?;
        }
        std::fs::rename(&tmp, &p).map_err(file(&p))?;
        Ok(seed)
    }

    /// Learned overlay peers.
    pub fn overlay_peers(&self) -> PathBuf {
        self.0.join("overlay-peers")
    }

    /// Held overlay records as the node kept them before its record store: imported once, then renamed.
    pub fn overlay_records(&self) -> PathBuf {
        self.0.join("overlay-records.jsonl")
    }

    /// The overlay's record store (redb).
    pub fn overlay_db(&self) -> PathBuf {
        self.0.join("overlay-records.redb")
    }
}

/// Write via a temporary file and a rename, so a crash never leaves half a file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}
