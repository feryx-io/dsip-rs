//! `did:web` fetching and the resolver used by live endpoints.
//!
//! Spec: §7.2 (`did:web` for organizations, relays, services), §8.1 (the DID
//! document is authoritative; it is fetched from the DID's own domain over
//! HTTPS), §8.4 (honest treatment: this path depends on DNS and Web PKI).
//! Impl: the did:web URL mapping is native ([`dsip_core::did::did_web_url`]); the `ssi` crate
//! named in the plan is not used, which avoids API churn.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dsip_core::did::{DidDocument, ResolveError, StaticResolver};

use crate::error::{file, Error, Result};
use crate::outbound::{Addresses, Client, Failure, Places};

/// Map a `did:web` to its document URL ([`dsip_core::did::did_web_url`], which reads the DID strictly).
pub fn did_web_url(did: &str) -> Result<String> {
    dsip_core::did::did_web_url(did).ok_or_else(|| Error::NotDidWeb(did.to_string()))
}

/// Fetch and parse a `did:web` document. Verifies that the document `id` matches the DID. Bounded as
/// [`DidWebResolver`]'s fetches are; any address is asked ([`Addresses::Any`]).
pub async fn fetch_did_web(did: &str) -> Result<DidDocument> {
    let client = Client::new(Addresses::Any, Duration::from_secs(DidWebResolver::TIMEOUT_S), &[]).map_err(Error::FetchClient)?;
    Ok(fetch_with(&client, did).await?.0)
}

/// The document and its length as served.
async fn fetch_with(client: &Client, did: &str) -> Result<(DidDocument, usize)> {
    let url = did_web_url(did)?;
    let body = client.get(&url, DidWebResolver::MAX_BYTES).await.map_err(|source| Error::Fetch { url: url.clone(), source })?;
    let doc: DidDocument = serde_json::from_slice(&body).map_err(|source| Error::NotADocument { url, source })?;
    if doc.id != did {
        return Err(Error::DocumentMismatch { did: did.to_string(), got: doc.id });
    }
    Ok((doc, body.len()))
}

/// Build a static resolver from JSON document files plus optionally fetched `did:web` DIDs.
pub async fn build_resolver(files: &[std::path::PathBuf], fetch: &[String]) -> Result<StaticResolver> {
    let mut r = StaticResolver::default();
    for f in files {
        let v: serde_json::Value = serde_json::from_slice(&file(f, std::fs::read(f))?)?;
        if v.get("id").is_some() {
            r.insert(serde_json::from_value(v)?);
        } else {
            for (_, d) in v.as_object().into_iter().flatten() {
                r.insert(serde_json::from_value(d.clone())?);
            }
        }
    }
    for did in fetch.iter().filter(|d| d.starts_with("did:web:")) {
        r.insert(fetch_did_web(did).await?);
    }
    Ok(r)
}

/// What [`DidResolver::resolve`] returns.
pub type ResolveFuture<'a> = Pin<Box<dyn Future<Output = std::result::Result<DidDocument, ResolveError>> + Send + 'a>>;

/// A resolver that may fetch, and so may fail: what a host runs when [`dsip_endpoint::CoreEvent::Resolve`] asks for
/// a document.
///
/// Spec: §8.1 — the DID document is authoritative and is obtained by the DID method; nothing may answer from a
/// cache, a DHT or a relay as if it were authoritative (a cache here only saves refetching what the method returned).
pub trait DidResolver: Send + Sync {
    /// Resolve `did` to its document.
    fn resolve<'a>(&'a self, did: &'a str) -> ResolveFuture<'a>;
}

impl DidResolver for StaticResolver {
    fn resolve<'a>(&'a self, did: &'a str) -> ResolveFuture<'a> {
        let doc = dsip_core::did::Resolver::resolve(self, did);
        Box::pin(async move { doc.ok_or_else(|| ResolveError::NotFound(did.to_string())) })
    }
}

/// Fetches `did:web` documents over HTTPS and reuses each for [`DidWebResolver::ttl`].
///
/// Spec: §7.2 (`did:web`), §8.4 (it depends on DNS and Web PKI).
/// Impl: whom a frame names decides which host is asked, so a fetch goes to that host alone, without redirects
/// ([`crate::outbound`]), at most [`DidWebResolver::MAX_BYTES`] are read, and [`DidWebResolver::CONCURRENT`] fetches are
/// under way at once, [`DidWebResolver::PER_HOST`] of them to one host. The documents held are bounded in number and in
/// size; at the bound the one used longest ago gives way.
pub struct DidWebResolver {
    /// `None` when no HTTPS client could be made: then nothing is fetched.
    client: Option<Client>,
    addresses: Addresses,
    roots: Vec<reqwest::Certificate>,
    ttl: Duration,
    timeout: Duration,
    cache: Mutex<Cache>,
    places: Places,
}

impl DidWebResolver {
    /// Seconds a fetched document is reused before it is fetched again.
    pub const TTL_S: u64 = 300;
    /// Seconds a fetch may take.
    pub const TIMEOUT_S: u64 = 5;
    /// The longest document read. Impl: in 2.0 a signing key takes about 3 KB of a document (an ML-DSA-65-Ed25519 public
    /// key is 1,984 bytes) and a revocation it lists about 5 KB (its signature is 3,373 bytes). The largest document of
    /// the vectors has 8.5 KB; 256 KiB is one with several keys and forty revocations.
    pub const MAX_BYTES: usize = 262_144;
    /// Fetches under way at once.
    pub const CONCURRENT: usize = 32;
    /// Of those, the ones to one host: one that answers slowly does not hold up the others.
    pub const PER_HOST: usize = 4;

    /// A resolver with the default lifetime and timeout, asking any address ([`Addresses::Any`]; a service narrows it with
    /// [`DidWebResolver::with_addresses`]).
    pub fn new() -> DidWebResolver {
        DidWebResolver::with(Duration::from_secs(Self::TTL_S), Duration::from_secs(Self::TIMEOUT_S))
    }

    /// A resolver reusing documents for `ttl` and giving each fetch `timeout`.
    pub fn with(ttl: Duration, timeout: Duration) -> DidWebResolver {
        let addresses = Addresses::default();
        let places = Places::new(Self::CONCURRENT, Self::PER_HOST, 8 * Self::CONCURRENT);
        DidWebResolver { client: Client::new(addresses, timeout, &[]).ok(), addresses, roots: vec![], ttl, timeout, cache: Mutex::default(), places }
    }

    /// This resolver, also trusting the certificates in `pem` (one or more PEM certificates): for document hosts
    /// under a private CA, or a test's self-signed one. The public web PKI roots stay trusted.
    pub fn with_ca(mut self, pem: &[u8]) -> Result<DidWebResolver> {
        self.roots = reqwest::Certificate::from_pem_bundle(pem).map_err(Error::FetchClient)?;
        self.client = Some(Client::new(self.addresses, self.timeout, &self.roots).map_err(Error::FetchClient)?);
        Ok(self)
    }

    /// This resolver, asking only hosts at `addresses`.
    pub fn with_addresses(mut self, addresses: Addresses) -> Result<DidWebResolver> {
        self.client = Some(Client::new(addresses, self.timeout, &self.roots).map_err(Error::FetchClient)?);
        self.addresses = addresses;
        Ok(self)
    }

    /// How long a fetched document is reused.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// The document fetched for `did`, while it is within [`DidWebResolver::ttl`]; never fetches.
    pub fn cached(&self, did: &str) -> Option<DidDocument> {
        self.cache.lock().ok()?.get(did, self.ttl)
    }

    /// The document of `did`: the one held, or fetched now.
    async fn get(&self, did: &str) -> Result<DidDocument> {
        if let Some(doc) = self.cached(did) {
            return Ok(doc);
        }
        let started = Instant::now();
        let host = crate::outbound::destination(&did_web_url(did)?);
        let busy = || Error::FetchBusy(did.to_string());
        let _place = self.places.take(&host, self.timeout).await.ok_or_else(busy)?;
        // the one that had the place may have fetched this very document
        if let Some(doc) = self.cached(did) {
            return Ok(doc);
        }
        let client = self.client.as_ref().ok_or_else(|| Error::Io(std::io::Error::other("no HTTPS client")))?;
        // the wait for a place is part of the time a caller was told
        let left = self.timeout.saturating_sub(started.elapsed());
        let (doc, bytes) = tokio::time::timeout(left, fetch_with(client, did)).await.map_err(|_| Error::Fetch {
            url: did_web_url(did).unwrap_or_default(),
            source: Failure::Exchange(format!("no answer within {} s", self.timeout.as_secs())),
        })??;
        if let Ok(mut c) = self.cache.lock() {
            c.insert(did, doc.clone(), bytes, self.ttl);
        }
        Ok(doc)
    }
}

impl Default for DidWebResolver {
    fn default() -> DidWebResolver {
        DidWebResolver::new()
    }
}

impl DidResolver for DidWebResolver {
    fn resolve<'a>(&'a self, did: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move {
            if !did.starts_with("did:web:") {
                return Err(ResolveError::Unsupported(did.to_string()));
            }
            self.get(did).await.map_err(|e| match e {
                Error::DocumentMismatch { did, got } => ResolveError::Mismatch { did, got },
                Error::NotADocument { source, .. } => ResolveError::Invalid { did: did.to_string(), detail: source.to_string() },
                other => ResolveError::Fetch { did: did.to_string(), detail: other.to_string() },
            })
        })
    }
}

/// Documents held at once, and failures remembered.
const CACHE_MAX: usize = 4096;
/// Bytes of documents held at once, counted as they were served.
const CACHE_MAX_BYTES: usize = 32 << 20;

/// The documents fetched, at most [`CACHE_MAX`] of them and [`CACHE_MAX_BYTES`] together.
#[derive(Default)]
struct Cache {
    docs: HashMap<String, Cached>,
    bytes: usize,
    uses: u64,
}

struct Cached {
    doc: DidDocument,
    fetched: Instant,
    bytes: usize,
    used: u64,
}

impl Cache {
    fn get(&mut self, did: &str, ttl: Duration) -> Option<DidDocument> {
        self.uses += 1;
        let c = self.docs.get_mut(did).filter(|c| c.fetched.elapsed() < ttl)?;
        c.used = self.uses;
        Some(c.doc.clone())
    }

    fn remove(&mut self, did: &str) {
        if let Some(c) = self.docs.remove(did) {
            self.bytes -= c.bytes;
        }
    }

    fn insert(&mut self, did: &str, doc: DidDocument, bytes: usize, ttl: Duration) {
        self.remove(did);
        let full = |c: &Cache| c.docs.len() >= CACHE_MAX || c.bytes + bytes > CACHE_MAX_BYTES;
        if full(self) {
            self.docs.retain(|_, c| c.fetched.elapsed() < ttl);
            self.bytes = self.docs.values().map(|c| c.bytes).sum();
        }
        while full(self) {
            let Some(oldest) = self.docs.iter().min_by_key(|(_, c)| c.used).map(|(d, _)| d.clone()) else { break };
            self.remove(&oldest);
        }
        self.uses += 1;
        self.bytes += bytes;
        self.docs.insert(did.to_string(), Cached { doc, fetched: Instant::now(), bytes, used: self.uses });
    }
}

/// The `did:web` documents a service fetches for the frames it verifies. A service's verification is synchronous
/// (the envelope pipeline takes a [`dsip_core::did::Resolver`]), so documents are fetched first: [`WebDocuments::missing`]
/// names the ones a frame needs, [`WebDocuments::fetch`] fetches them, and [`Over`] verifies with the service's own
/// documents and then these.
///
/// Spec: §8.1 — the fetched document is authoritative; it is reused only for the resolver's TTL, and a frame naming a
/// DID whose document cannot be fetched fails verification (`kid-unresolvable`), never falls back to a hint. §8.4 —
/// a fetch depends on DNS and Web PKI.
/// Impl: a frame is verified after its documents are fetched, so a fetch is a cost any sender can impose: a DID that
/// failed is not fetched again for [`WebDocuments::RETRY_S`], at most [`WebDocuments::PER_FRAME`] DIDs are fetched per
/// frame, each connection has a budget of them ([`Fetches`]), and the resolver bounds those under way at once; beyond
/// that the frame is verified without them.
pub struct WebDocuments {
    web: DidWebResolver,
    failed: Mutex<HashMap<String, Instant>>,
}

impl WebDocuments {
    /// Seconds before a DID whose fetch failed is fetched again.
    pub const RETRY_S: u64 = 60;
    /// DIDs fetched for one frame: its signer and its delegations' issuers.
    pub const PER_FRAME: usize = 4;

    /// Documents fetched by `web`.
    pub fn new(web: DidWebResolver) -> WebDocuments {
        WebDocuments { web, failed: Mutex::new(HashMap::new()) }
    }

    /// The `did:web` DIDs `frame` needs documents for that neither `held` nor this has, less those that failed
    /// within [`WebDocuments::RETRY_S`]. Empty when no document could make the frame verify
    /// ([`dsip_core::did::missing_web_dids`]).
    pub fn missing(&self, frame: &str, held: &dyn dsip_core::did::Resolver) -> Vec<String> {
        let mut dids = dsip_core::did::missing_web_dids(frame, &Over(held, Some(self)));
        dids.retain(|d| !self.recently_failed(d));
        dids.truncate(Self::PER_FRAME);
        dids
    }

    /// Whether `did` needs fetching for `held`: a `did:web` neither has, that has not failed recently.
    pub fn needs(&self, did: &str, held: &dyn dsip_core::did::Resolver) -> bool {
        did_web_url(did).is_ok() && dsip_core::did::Resolver::resolve(&Over(held, Some(self)), did).is_none() && !self.recently_failed(did)
    }

    /// Fetch `dids`, concurrently. A failure is logged and remembered; the frame that needed it then fails
    /// verification.
    pub async fn fetch(&self, dids: &[String]) {
        let one = |did: String| async move {
            match self.web.get(&did).await {
                Ok(_) => {
                    tracing::info!("did:web {did}: document fetched");
                    if let Ok(mut f) = self.failed.lock() {
                        f.remove(&did);
                    }
                }
                // nothing was asked, so nothing is known of its host
                Err(e @ Error::FetchBusy(_)) => tracing::info!("did:web {e}"),
                Err(e) => {
                    tracing::info!("did:web {did}: {e}");
                    self.remember_failure(did);
                }
            }
        };
        futures_util::future::join_all(dids.iter().cloned().map(one)).await;
    }

    /// The document of `did` this holds, if fetched within the TTL.
    pub fn held(&self, did: &str) -> Option<DidDocument> {
        self.web.cached(did)
    }

    /// At most [`CACHE_MAX`]: at the bound the oldest gives way.
    fn remember_failure(&self, did: String) {
        let Ok(mut f) = self.failed.lock() else { return };
        if f.len() >= CACHE_MAX {
            f.retain(|_, at| at.elapsed() < Duration::from_secs(Self::RETRY_S));
        }
        if f.len() >= CACHE_MAX {
            if let Some(oldest) = f.iter().min_by_key(|(_, at)| **at).map(|(d, _)| d.clone()) {
                f.remove(&oldest);
            }
        }
        f.insert(did, Instant::now());
    }

    fn recently_failed(&self, did: &str) -> bool {
        self.failed.lock().is_ok_and(|f| f.get(did).is_some_and(|at| at.elapsed() < Duration::from_secs(Self::RETRY_S)))
    }
}

/// The documents one connection may have fetched for its frames, or one request.
///
/// Spec: §8.1, §7.4 — a `did:web` identity's delegation is verified against its document whenever it is presented, and a
/// document is reused only for its lifetime, so frames after the `hello` need documents too: the sender's own once that has
/// passed, and those of the people whose grants it presents.
/// Impl: what they may cost is bounded. A `hello` names one device and one identity: two documents, and any other frame
/// in its place gets none. A bound connection may have [`Fetches::AT_ONCE`] fetched at once and one more each second
/// after; past that a frame is verified with what is held. A frame gets none once it has expired, nor, on a connection that
/// takes only its own device's frames ([`Fetches::of_device`]), when another signed it.
#[derive(Debug)]
pub struct Fetches {
    hello: bool,
    device: Option<String>,
    left: f64,
    per_second: f64,
    at: Instant,
}

impl Fetches {
    /// Documents fetched for one bound connection before it is held to one a second.
    pub const AT_ONCE: usize = 60;

    fn new(hello: bool, device: Option<String>, left: usize, per_second: f64) -> Fetches {
        Fetches { hello, device, left: left as f64, per_second, at: Instant::now() }
    }

    /// For the first frame of a connection, which is a `hello` (§13.2).
    pub fn of_hello() -> Fetches {
        Fetches::new(true, None, 2, 0.0)
    }

    /// For one request that a device signed.
    pub fn of_request() -> Fetches {
        Fetches::new(false, None, 2, 0.0)
    }

    /// For a connection whose frames are `device`'s own, but for a `delegation-revocation`, which its identity signs (§7.5).
    pub fn of_device(device: &str) -> Fetches {
        Fetches::new(false, Some(device.to_string()), Self::AT_ONCE, 1.0)
    }

    /// For a connection that carries others' frames too (a mailbox forwards its users' deposits, M§5.2).
    pub fn of_connection() -> Fetches {
        Fetches::new(false, None, Self::AT_ONCE, 1.0)
    }

    /// Of `dids`, needed for `frame` at `now`, those to fetch.
    pub fn take(&mut self, frame: &str, mut dids: Vec<String>, now: i64) -> Vec<String> {
        if dids.is_empty() || !self.concerns(frame, now) {
            return vec![];
        }
        self.left = (self.left + self.at.elapsed().as_secs_f64() * self.per_second).min(Self::AT_ONCE as f64);
        self.at = Instant::now();
        dids.truncate(WebDocuments::PER_FRAME.min(self.left as usize));
        self.left -= dids.len() as f64;
        dids
    }

    fn concerns(&self, frame: &str, now: i64) -> bool {
        let Ok(env) = dsip_core::envelope::Envelope::from_frame(frame) else { return false };
        let member = |b64: &str| dsip_core::b64::decode(b64).and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).unwrap_or_default();
        let p = member(&env.payload);
        if p["expires_at"].as_i64().is_some_and(|at| at <= now) || (self.hello && p["type"] != "hello") {
            return false;
        }
        self.device.as_ref().is_none_or(|device| {
            let kid = member(&env.protected)["kid"].as_str().unwrap_or("").to_string();
            p["type"] == "delegation-revocation" || dsip_core::did::split_did_url(&kid).is_some_and(|(did, _)| did == device)
        })
    }
}

/// What a service binary's `did:web` flags build: `None` when fetching is off, else documents fetched with a
/// `ttl_s` lifetime from hosts at `addresses`, trusting `ca` (PEM) besides the public web PKI.
pub fn web_documents(fetch: bool, ttl_s: u64, ca: Option<&std::path::Path>, addresses: Addresses) -> Result<Option<Arc<WebDocuments>>> {
    if !fetch {
        tracing::info!("did:web: document files only (fetching off)");
        return Ok(None);
    }
    let mut web = DidWebResolver::with(Duration::from_secs(ttl_s), Duration::from_secs(DidWebResolver::TIMEOUT_S)).with_addresses(addresses)?;
    if let Some(ca) = ca {
        web = web.with_ca(&file(ca, std::fs::read(ca))?)?;
    }
    let from = if addresses == Addresses::Public { "public addresses only" } else { "private addresses too" };
    tracing::info!("did:web: documents fetched over HTTPS ({from}), reused for {ttl_s} s");
    Ok(Some(Arc::new(WebDocuments::new(web))))
}

impl std::fmt::Debug for WebDocuments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDocuments").field("ttl", &self.web.ttl()).finish_non_exhaustive()
    }
}

/// A service's own documents, then the `did:web` documents it has fetched: the synchronous resolver it verifies with.
///
/// Spec: §8.1 — the service's documents (its configured files) answer first, as overrides.
pub struct Over<'a>(pub &'a dyn dsip_core::did::Resolver, pub Option<&'a WebDocuments>);

impl dsip_core::did::Resolver for Over<'_> {
    fn resolve(&self, did: &str) -> Option<DidDocument> {
        self.0.resolve(did).or_else(|| self.1?.held(did))
    }

    /// The key records the static resolver holds (§7.2): fetched documents have none.
    fn key_record(&self, did: &str) -> Option<Vec<u8>> {
        self.0.key_record(did)
    }
}

/// Ask the first resolver, then the second when the first has no document (or does not handle the method).
pub struct Chain(pub Arc<dyn DidResolver>, pub Arc<dyn DidResolver>);

impl DidResolver for Chain {
    fn resolve<'a>(&'a self, did: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move {
            match self.0.resolve(did).await {
                Err(ResolveError::NotFound(_) | ResolveError::Unsupported(_)) => self.1.resolve(did).await,
                r => r,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::testing::{ok, Server};

    #[test]
    fn async_resolvers_chain_held_documents_before_fetching() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let key = dsip_core::keys::KeyPair::from_seed([7; 32]);
        let mut held = StaticResolver::default();
        held.insert(DidDocument::minimal_web("did:web:held.example", key.public(), None));
        let web = DidWebResolver::new();
        rt.block_on(async {
            assert_eq!(DidResolver::resolve(&held, "did:web:held.example").await.unwrap().id, "did:web:held.example");
            assert!(matches!(DidResolver::resolve(&held, "did:web:other.example").await, Err(ResolveError::NotFound(_))));
            assert!(matches!(web.resolve(&key.did()).await, Err(ResolveError::Unsupported(_))));
            let chain = Chain(Arc::new(held), Arc::new(web));
            assert_eq!(chain.resolve("did:web:held.example").await.unwrap().id, "did:web:held.example");
            // Falls through to the fetcher, which refuses a did:dsip without touching the network.
            assert!(matches!(chain.resolve(&key.did()).await, Err(ResolveError::Unsupported(_))));
        });
    }

    #[test]
    fn a_failed_fetch_is_not_retried_at_once() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let key = dsip_core::keys::KeyPair::from_seed([9; 32]);
        // Port 1 on loopback refuses at once: the fetch fails without waiting for the timeout.
        let did = "did:web:localhost%3A1";
        let frame = dsip_core::envelope::sign(&serde_json::json!({"type": "hello"}), &key, &format!("{did}#k1")).frame();
        let mut held = StaticResolver::default();
        let docs = WebDocuments::new(DidWebResolver::new());
        assert_eq!(docs.missing(&frame, &held), [did]);
        assert!(docs.needs(did, &held));
        rt.block_on(docs.fetch(&[did.to_string()]));
        assert!(docs.held(did).is_none());
        assert!(docs.missing(&frame, &held).is_empty(), "failed within RETRY_S");
        assert!(!docs.needs(did, &held));
        // A document the service holds answers first, and is never fetched.
        held.insert(DidDocument::minimal_web("did:web:held.example", key.public(), None));
        assert!(!docs.needs("did:web:held.example", &held));
        assert!(dsip_core::did::Resolver::resolve(&Over(&held, Some(&docs)), "did:web:held.example").is_some());
    }

    /// A server of `did:web` documents on `localhost`: `/<name>/did.json` is `name`'s, after `slow`.
    async fn documents(slow: Duration) -> Server {
        let port = Arc::new(std::sync::atomic::AtomicU16::new(0));
        let at = port.clone();
        let s = Server::start(slow, move |path, _| {
            let name = path.trim_start_matches('/').trim_end_matches("/did.json").to_string();
            let did = format!("did:web:localhost%3A{}:{name}", at.load(std::sync::atomic::Ordering::SeqCst));
            let key = dsip_core::keys::KeyPair::from_seed([7; 32]);
            let mut doc = serde_json::to_value(DidDocument::minimal_web(&did, key.public(), None)).unwrap();
            match name.as_str() {
                "gone" => return b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
                "large" => doc["note"] = "x".repeat(DidWebResolver::MAX_BYTES).into(),
                "other" => doc["id"] = "did:web:other.example".into(),
                "text" => return ok(b"hello"),
                _ => {}
            }
            ok(doc.to_string().as_bytes())
        })
        .await;
        port.store(s.port, std::sync::atomic::Ordering::SeqCst);
        s
    }

    #[tokio::test]
    async fn a_document_is_fetched_once_within_its_lifetime_and_is_that_of_its_did() {
        let s = documents(Duration::ZERO).await;
        let did = |name: &str| format!("did:web:localhost%3A{}:{name}", s.port);
        let web = DidWebResolver::new().with_ca(&s.ca).unwrap();
        assert_eq!(web.resolve(&did("alice")).await.unwrap().id, did("alice"));
        assert_eq!(web.resolve(&did("alice")).await.unwrap().id, did("alice"));
        assert_eq!(s.asked(), 1);
        assert!(matches!(web.resolve(&did("other")).await, Err(ResolveError::Mismatch { .. })));
        assert!(matches!(web.resolve(&did("text")).await, Err(ResolveError::Invalid { .. })));
        assert!(matches!(web.resolve(&did("gone")).await, Err(ResolveError::Fetch { detail, .. }) if detail.contains("404")));
        assert!(matches!(web.resolve(&did("large")).await, Err(ResolveError::Fetch { detail, .. }) if detail.contains("over 262144 bytes")));
        let asked = s.asked();
        assert!(web.resolve(&did("..")).await.is_err(), "no URL");
        let public = DidWebResolver::new().with_ca(&s.ca).unwrap().with_addresses(Addresses::Public).unwrap();
        assert!(matches!(public.resolve(&did("alice")).await, Err(ResolveError::Fetch { detail, .. }) if detail.contains("no public address")));
        assert_eq!(s.asked(), asked);
    }

    #[tokio::test]
    async fn one_host_is_asked_for_a_few_documents_at_once() {
        let s = documents(Duration::from_millis(100)).await;
        let docs = WebDocuments::new(DidWebResolver::new().with_ca(&s.ca).unwrap());
        let dids: Vec<String> = (0..10).map(|n| format!("did:web:localhost%3A{}:u{n}", s.port)).collect();
        docs.fetch(&dids).await;
        assert!(dids.iter().all(|d| docs.held(d).is_some()));
        assert!(s.busiest.load(std::sync::atomic::Ordering::SeqCst) <= DidWebResolver::PER_HOST);
        // the same document, asked for by several at once, is not fetched by those that waited
        let same = vec![format!("did:web:localhost%3A{}:same", s.port); 20];
        let before = s.asked();
        docs.fetch(&same).await;
        assert!(s.asked() - before <= DidWebResolver::PER_HOST);
    }

    #[test]
    fn what_is_held_is_bounded_in_number_and_in_size() {
        let key = dsip_core::keys::KeyPair::from_seed([7; 32]);
        let doc = DidDocument::minimal_web("did:web:held.example", key.public(), None);
        let (ttl, mut c) = (Duration::from_secs(60), Cache::default());
        for n in 0..CACHE_MAX {
            c.insert(&n.to_string(), doc.clone(), 10, ttl);
        }
        assert!(c.get("0", ttl).is_some());
        c.insert("one more", doc.clone(), 10, ttl);
        assert_eq!(c.docs.len(), CACHE_MAX);
        assert!(c.get("0", ttl).is_some() && c.get("1", ttl).is_none(), "the one used longest ago gave way");
        c.insert("large", doc.clone(), CACHE_MAX_BYTES - 100, ttl);
        assert!(c.docs.len() <= 11 && c.bytes <= CACHE_MAX_BYTES, "{} {}", c.docs.len(), c.bytes);
        assert!(c.get("large", ttl).is_some());
        c.insert("large", doc, 10, ttl);
        assert_eq!(c.bytes, c.docs.len() * 10);

        let docs = WebDocuments::new(DidWebResolver::new());
        for n in 0..CACHE_MAX + 5 {
            docs.remember_failure(format!("did:web:gone{n}.example"));
        }
        assert_eq!(docs.failed.lock().unwrap().len(), CACHE_MAX);
        assert!(!docs.recently_failed("did:web:gone0.example") && docs.recently_failed("did:web:gone5.example"));
    }

    #[test]
    fn a_connection_has_a_budget_of_documents() {
        const NOW: i64 = 1_800_000_000;
        let (device, other) = (dsip_core::keys::KeyPair::from_seed([1; 32]), dsip_core::keys::KeyPair::from_seed([2; 32]));
        let frame = |by: &dsip_core::keys::KeyPair, t: &str, expires: i64| {
            dsip_core::envelope::sign(&serde_json::json!({"type": t, "expires_at": expires}), by, &by.kid()).frame()
        };
        let dids = |n: usize| (0..n).map(|i| format!("did:web:h{i}.example")).collect::<Vec<_>>();
        let hello = frame(&device, "hello", NOW + 60);
        assert_eq!(Fetches::of_hello().take(&hello, dids(4), NOW).len(), 2);
        assert!(Fetches::of_hello().take(&frame(&device, "invite", NOW + 60), dids(1), NOW).is_empty(), "not a hello");
        assert!(Fetches::of_hello().take(&frame(&device, "hello", NOW), dids(1), NOW).is_empty(), "expired");
        let mut once = Fetches::of_hello();
        assert_eq!((once.take(&hello, dids(2), NOW).len(), once.take(&hello, dids(1), NOW).len()), (2, 0));

        let mut own = Fetches::of_device(&device.did());
        assert!(own.take(&frame(&other, "invite", NOW + 60), dids(1), NOW).is_empty(), "another's frame");
        assert_eq!(own.take(&frame(&other, "delegation-revocation", NOW + 60), dids(1), NOW).len(), 1);
        assert_eq!(Fetches::of_connection().take(&frame(&other, "deposit", NOW + 60), dids(1), NOW).len(), 1);
        let invite = frame(&device, "invite", NOW + 60);
        let mut got = 1;
        for _ in 0..40 {
            let n = own.take(&invite, dids(9), NOW).len();
            assert!(n <= WebDocuments::PER_FRAME);
            got += n;
        }
        assert!((Fetches::AT_ONCE..Fetches::AT_ONCE + 5).contains(&got), "{got}");
        own.at -= Duration::from_secs(3);
        assert!(own.take(&invite, dids(4), NOW).len() >= 3, "one a second after that");
    }
}
