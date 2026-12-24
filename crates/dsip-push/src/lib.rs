//! `dsip-push` — a push gateway (Wake Profile, draft `wake/0.1`): the service an app's publisher runs so that relays
//! and mailboxes run by anyone can wake that app's devices. It holds the APNs key and the FCM service account; a
//! device enrols its platform token here and gets an opaque handle; a waker's signed `wake` is checked and forwarded.
//!
//! Spec: sections owned by this crate — W§2.1 (one signed envelope per HTTPS `POST`, one signed envelope back), W§3
//! (enrolment: the handle), W§5.3 (the gateway's checks, the push it forwards, `wake.registration-ended` once the
//! provider reports the token unknown, rate limits answered `transport.rate-limited` with `retry_after`, and
//! `wake-revoke`, by which a device ends a waker's permission here), W§9.
//! The rules themselves are `dsip-wake`'s ([`dsip_wake::check_enrol`], [`dsip_wake::check_wake`],
//! [`dsip_wake::check_revoke`]); this crate is the service around them: [`Gateway`] (the requests), [`revocations`] (what
//! devices ended, on disk), [`providers`] (APNs, FCM, and a recording provider for tests),
//! [`server`] (HTTPS, and the gateway's own `did:web` document).
//!
//! §12.9 "What survives a restart" (2.0, spec-gap 235): the handles that ended outlast one ([`GatewayConfig::ended`]),
//! and so do the revocations ([`GatewayConfig::revocations`]; W§5.3, spec-gap 243).
//! Impl (DSIP spec-gap 235): the replay ids do not. For 300 s after it starts the gateway refuses what was issued
//! before (`replay-window`), as §12.9 allows: it has no store of its own, writing one for every wake would cost each of
//! them a disk sync, and what it refuses this way is only the wakes in flight while it restarted. The rate windows
//! ([`Limits`]) start empty: they are this gateway's own bound, a minute long.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod providers;
pub mod revocations;
pub mod server;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde_json::{json, Value};

use dsip_core::did::{DidDocument, Service, StaticResolver};
use dsip_core::envelope::{self, sign, Context, Envelope};
use dsip_core::keys::KeyPair;
use dsip_transport::resolver::{Over, WebDocuments};
use dsip_transport::verify::SeenIds;
use dsip_wake::Handle;

pub use providers::{Outcome, Provider};
pub use revocations::Revocations;
use revocations::Keeping;

/// The largest request a gateway reads: the `ws/2.0` envelope cap (§13.2). Spec: W§2.1
pub const MAX_REQUEST_BYTES: usize = dsip_core::WS_MAX_ENVELOPE_BYTES;
/// The longest handle. Spec: W§3
pub const MAX_HANDLE_CHARS: usize = 512;
/// How long a handle that ended is remembered: as long as a registration that names it can last (W-Registration, 30
/// days). A registration made for it later has it end again at its first wake. Spec: W§5.3
pub const ENDED_KEPT_S: i64 = 2_592_000;
/// How many ended handles are remembered; past it the ones that ended first are forgotten.
pub const ENDED_MAX: usize = 100_000;
const HANDLE_AAD: &[u8] = b"dsip-push handle v1";

/// Wakes per handle, and per waker, within [`Limits::window_s`].
///
/// Spec: W§5.3 ("it bounds wakes per handle and per waker"); the values are this gateway's own.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Wakes for one handle in a window.
    pub per_handle: usize,
    /// Wakes from one waker in a window.
    pub per_waker: usize,
    /// The window, seconds.
    pub window_s: i64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { per_handle: 30, per_waker: 3000, window_s: 60 }
    }
}

/// How a gateway is set up.
pub struct GatewayConfig {
    /// The gateway's signing key.
    pub key: KeyPair,
    /// The gateway's DID (a `did:web`, whose document names its `DSIPWake` endpoint).
    pub did: String,
    /// The key its handles are sealed under (AES-256-GCM).
    pub handle_key: [u8; 32],
    /// The `(provider, app)` pairs it pushes for (W§3).
    pub apps: Vec<(String, String)>,
    /// A provider per provider name (`apns`, `fcm`).
    pub providers: HashMap<String, Arc<dyn Provider>>,
    /// Documents of `did:web` wakers it holds; [`GatewayConfig::web`] fetches the others.
    pub resolver: StaticResolver,
    /// Fetches the `did:web` documents of wakers (§8.1); `None`: only `did:dsip` wakers and the held documents verify.
    pub web: Option<Arc<WebDocuments>>,
    /// Rate limits.
    pub limits: Limits,
    /// Whether a device delegation that lasts longer than D-Delegation (30 days) is refused (§7.4 "Lifetime", 2.0):
    /// `Required` is the rule.
    ///
    /// Impl (DSIP spec-gap 231): a transition setting. `Optional` judges such a delegation as before the rule, which
    /// is what devices released before it present with a `wake-enrol` (theirs last a year), and counts it in a
    /// rate-limited log line. It exists so that gateways can be upgraded before clients, and goes when the clients in
    /// use issue within the bound.
    pub delegation_lifetime: dsip_core::delegation::DelegationLifetime,
    /// The file that keeps the handles that ended across a restart (§12.9, W§5.3; 2.0, spec-gap 235). `None`: in
    /// memory only; after a restart the provider is asked once more for each.
    pub ended: Option<PathBuf>,
    /// The revocations devices sent (`wake-revoke`, W§5.3; 2.0, spec-gap 243), on disk.
    ///
    /// Impl: `None` for a gateway with nowhere durable: it cannot keep a revocation across a restart, so it takes none,
    /// answering `transport.routing-refused` as a gateway from before `wake-revoke` does.
    pub revocations: Option<Arc<Revocations>>,
}

struct State {
    seen: SeenIds,
    /// Handles whose platform token the provider reported unknown (W§5.3: every later wake is answered so), by the
    /// SHA-256 of the handle, with when each ended.
    ended: HashMap<String, i64>,
    per_handle: HashMap<String, VecDeque<i64>>,
    per_waker: HashMap<String, VecDeque<i64>>,
}

/// A push gateway: the requests of W§3 and W§5.3, answered with signed envelopes.
pub struct Gateway {
    cfg: GatewayConfig,
    /// How the lifetime rule of §7.4 is applied ([`GatewayConfig::delegation_lifetime`]).
    delegation_lifetime: dsip_core::delegation::LifetimePolicy,
    state: Mutex<State>,
}

/// What the HTTP layer sends back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// `200` with this signed envelope (W§2.1).
    Answer(String),
    /// A status with no envelope: a request that cannot be addressed (it does not verify), or a provider failure, which
    /// the waker treats as a transport failure and MAY retry once (W§2.1, W§5.2).
    Status(u16, &'static str),
}

impl Gateway {
    /// A gateway.
    pub fn new(cfg: GatewayConfig) -> Gateway {
        if cfg.delegation_lifetime == dsip_core::delegation::DelegationLifetime::Optional {
            tracing::warn!("delegation_lifetime is optional: a device delegation that lasts longer than 30 days is accepted (a transition setting, §7.4)");
        }
        // Impl (DSIP spec-gap 231): what `Optional` lets through is counted, one line a minute at most
        let delegation_lifetime = dsip_core::delegation::LifetimePolicy::reporting(cfg.delegation_lifetime, dsip_transport::now_s, |total| {
            tracing::warn!("accepted a device delegation that lasts longer than 30 days (delegation_lifetime = optional, §7.4): {total} so far")
        });
        let ended = match &cfg.ended {
            Some(path) => match std::fs::read(path).map(|b| serde_json::from_slice(&b)) {
                Ok(Ok(ended)) => ended,
                Ok(Err(e)) => {
                    tracing::warn!("{}: {e}; starting with no ended handles", path.display());
                    HashMap::new()
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
                Err(e) => {
                    tracing::warn!("{}: {e}; starting with no ended handles", path.display());
                    HashMap::new()
                }
            },
            None => HashMap::new(),
        };
        let seen = SeenIds::starting_at(dsip_transport::now_s());
        Gateway { cfg, delegation_lifetime, state: Mutex::new(State { seen, ended, per_handle: HashMap::new(), per_waker: HashMap::new() }) }
    }

    /// The gateway's DID.
    pub fn did(&self) -> &str {
        &self.cfg.did
    }

    /// The gateway's DID document: its key and its `DSIPWake` endpoint `endpoint` (W§2).
    pub fn document(&self, endpoint: &str) -> DidDocument {
        let mut doc = DidDocument::minimal_web(&self.cfg.did, self.cfg.key.public(), None);
        doc.service.push(Service { id: format!("{}#dsip-wake", self.cfg.did), service_type: "DSIPWake".into(), service_endpoint: json!(endpoint) });
        doc
    }

    fn kid(&self) -> String {
        format!("{}#key-1", self.cfg.did)
    }

    fn signed(&self, p: &Value) -> Reply {
        Reply::Answer(sign(p, &self.cfg.key, &self.kid()).frame())
    }

    fn error(&self, to: &str, in_reply_to: &str, reason: &str, retry_after: Option<i64>, now: i64) -> Reply {
        let mut p = json!({"dsip": dsip_wake::version(), "type": "error", "id": dsip_core::ulid::Ulid::generate().as_str(),
                           "from": self.cfg.did, "to": to, "in_reply_to": in_reply_to, "reason": reason,
                           "issued_at": now, "expires_at": now + 30});
        if let Some(r) = retry_after {
            p["retry_after"] = json!(r);
        }
        self.signed(&p)
    }

    /// Seal `h` into a handle only this gateway can read. `None` when it would be longer than 512 characters.
    ///
    /// Spec: W§3. Impl: AES-256-GCM under the gateway's handle key with a random nonce, so the gateway keeps no table;
    /// a platform token too long for that is refused.
    pub fn seal_handle(&self, h: &Handle) -> Option<String> {
        let mut pt = json!({"p": h.provider, "a": h.app, "t": h.token, "k": h.key});
        if let Some(e) = &h.environment {
            pt["e"] = json!(e);
        }
        let nonce: [u8; 12] = rand::random();
        let cipher = Aes256Gcm::new_from_slice(&self.cfg.handle_key).ok()?;
        let ct = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: pt.to_string().as_bytes(), aad: HANDLE_AAD }).ok()?;
        let handle = dsip_core::b64::encode(&[nonce.as_slice(), &ct].concat());
        (handle.len() <= MAX_HANDLE_CHARS).then_some(handle)
    }

    /// Read a handle this gateway sealed. Spec: W§3
    pub fn open_handle(&self, handle: &str) -> Option<Handle> {
        let raw = dsip_core::b64::decode(handle)?;
        if raw.len() < 12 + 16 {
            return None;
        }
        let cipher = Aes256Gcm::new_from_slice(&self.cfg.handle_key).ok()?;
        let pt = cipher.decrypt(Nonce::from_slice(&raw[..12]), Payload { msg: &raw[12..], aad: HANDLE_AAD }).ok()?;
        let v: Value = serde_json::from_slice(&pt).ok()?;
        Some(Handle {
            key: v["k"].as_str()?.to_string(),
            provider: v["p"].as_str()?.to_string(),
            app: v["a"].as_str()?.to_string(),
            token: v["t"].as_str()?.to_string(),
            environment: v["e"].as_str().map(String::from),
        })
    }

    /// Fetch the `did:web` documents the request names that the gateway does not hold (before verifying it).
    async fn fetch_documents(&self, body: &str) {
        let Some(web) = &self.cfg.web else { return };
        let mut dids = web.missing(body, &self.cfg.resolver);
        dids.truncate(WebDocuments::PER_FRAME);
        if !dids.is_empty() {
            web.fetch(&dids).await;
        }
    }

    /// Answer one request body.
    ///
    /// Spec: W§2.1, W§3, W§5.3.
    pub async fn handle(&self, body: &str, now: i64) -> Reply {
        if body.len() > MAX_REQUEST_BYTES {
            return Reply::Status(413, "request over the envelope cap");
        }
        self.fetch_documents(body).await;
        let verified = {
            let Ok(env) = Envelope::from_frame(body.trim()) else { return Reply::Status(400, "not an envelope") };
            let resolver = Over(&self.cfg.resolver, self.cfg.web.as_deref());
            let mut st = self.state.lock().expect("state");
            st.seen.sweep(now);
            // §10.2 (stage 7b): a request is for the gateway it names in `to`; one for another gateway is refused after
            // its signer is bound and before the replay stages, so its id is not remembered
            let mut ctx = Context::new(now, &resolver).addressed_as([self.cfg.did.clone()]);
            ctx.seen_ids = st.seen.set();
            ctx.delegation_lifetime = self.delegation_lifetime.clone();
            match envelope::verify(&env, &ctx, None) {
                // §12.9 (2.0, spec-gap 235): issued before this gateway started, which keeps no replay ids
                Ok(v) if st.seen.before_start(v.payload["issued_at"].as_i64().unwrap_or(0), now) => {
                    return Reply::Status(400, "the request does not verify");
                }
                Ok(v) => {
                    st.seen.insert(v.payload["id"].as_str().unwrap_or(""), now, now);
                    Ok(v)
                }
                Err(v) if v.code == Some(dsip_core::RejectCode::Misdirected) => {
                    // the signature and the signer's binding held: the sender can be answered
                    let p = dsip_core::b64::decode(&env.payload).and_then(|b| serde_json::from_slice::<Value>(&b).ok()).unwrap_or_default();
                    Err((p["from"].as_str().unwrap_or("").to_string(), p["id"].as_str().unwrap_or("").to_string()))
                }
                Err(_) => return Reply::Status(400, "the request does not verify"),
            }
        };
        let verified = match verified {
            Ok(v) => v,
            Err((from, id)) => return self.error(&from, &id, "transport.misdirected", None, now),
        };
        let p = &verified.payload;
        let from = verified.identity.clone();
        let id = p["id"].as_str().unwrap_or("").to_string();
        if p["to"] != self.cfg.did.as_str() {
            // no `to` at all: one that names another gateway was refused `transport.misdirected` above (§10.2)
            return self.error(&from, &id, "transport.routing-refused", None, now);
        }
        match verified.msg_type() {
            "wake-enrol" => self.enrol(p, &from, &id, now),
            "wake-revoke" => self.revoke(p, &from, &id, now).await,
            "wake" => self.wake(p, &from, &id, now).await,
            _ => self.error(&from, &id, "transport.routing-refused", None, now),
        }
    }

    fn enrol(&self, p: &Value, from: &str, id: &str, now: i64) -> Reply {
        let e = match dsip_wake::check_enrol(p, &self.cfg.apps) {
            Ok(e) => e,
            Err(r) => return self.error(from, id, r.reason.unwrap_or("transport.routing-refused"), None, now),
        };
        let h = Handle {
            key: e["key"].as_str().unwrap_or("").to_string(),
            provider: e["provider"].as_str().unwrap_or("").to_string(),
            app: e["app"].as_str().unwrap_or("").to_string(),
            token: e["token"].as_str().unwrap_or("").to_string(),
            environment: e["environment"].as_str().map(String::from),
        };
        match self.seal_handle(&h) {
            Some(handle) => {
                tracing::info!("enrolled a {} token for {}", h.provider, h.app);
                self.signed(&dsip_wake::accepted_message(&self.cfg.did, from, id, Some(&handle), now))
            }
            None => self.error(from, id, "transport.routing-refused", None, now),
        }
    }

    /// A device ends a waker's permission: on disk before it is answered.
    ///
    /// Spec: W§5.3 `wake-revoke` (2.0, spec-gap 243), §12.9.
    async fn revoke(&self, p: &Value, from: &str, id: &str, now: i64) -> Reply {
        let r = match dsip_wake::check_revoke(p, now, |h| self.open_handle(h)) {
            Ok(r) => r,
            Err(r) => return self.error(from, id, r.reason.unwrap_or("transport.routing-refused"), None, now),
        };
        let Some(store) = self.cfg.revocations.clone() else {
            return self.error(from, id, "transport.routing-refused", None, now);
        };
        // the wake key is the handle's: `check_revoke` compared them
        let (key, waker) = (p["from"].as_str().unwrap_or("").to_string(), r.waker.clone());
        match tokio::task::spawn_blocking(move || store.keep(&key, &r, now)).await {
            Ok(Ok(Keeping::Kept)) => {
                tracing::info!("a device ended {} at one of its handles", waker.as_deref().unwrap_or("every waker"));
                self.signed(&dsip_wake::accepted_message(&self.cfg.did, from, id, None, now))
            }
            Ok(Ok(Keeping::Full { retry_after })) => {
                tracing::warn!("a revocation was refused: no place for it for {retry_after} s");
                self.error(from, id, "transport.rate-limited", Some(retry_after), now)
            }
            // not accepted, so the device sends it again (W§2.1: a transport failure)
            Ok(Err(e)) => {
                tracing::error!("{e}");
                Reply::Status(503, "the revocation could not be kept")
            }
            Err(e) => {
                tracing::error!("keeping a revocation: {e}");
                Reply::Status(503, "the revocation could not be kept")
            }
        }
    }

    /// Spec: W§5.3 — the checks, then the dead-token answer, then the rate limits, then the provider.
    async fn wake(&self, p: &Value, waker: &str, id: &str, now: i64) -> Reply {
        // Impl: a store that fails while it runs answers nothing: the wake is not forwarded (a transport failure, W§2.1)
        let failed = std::cell::Cell::new(false);
        let revoked = |handle: &str, w: Option<&str>| {
            let key = self.open_handle(handle)?.key;
            self.cfg.revocations.as_ref()?.until(&key, handle, w).unwrap_or_else(|e| {
                tracing::error!("{e}");
                failed.set(true);
                None
            })
        };
        let checked = dsip_wake::check_wake(p, waker, &self.cfg.did, now, |h| self.open_handle(h), revoked);
        if failed.get() {
            return Reply::Status(503, "the revocations cannot be read");
        }
        let fwd = match checked {
            Ok(f) => f,
            Err(r) => return self.error(waker, id, r.reason.unwrap_or("transport.routing-refused"), None, now),
        };
        // check_wake opened the handle; read it again for the provider
        let handle = dsip_wake::verify_registration(&p["registration"], now).and_then(|r| r["handle"].as_str().map(String::from)).unwrap_or_default();
        let Some(h) = self.open_handle(&handle) else { return self.error(waker, id, "wake.not-authorized", None, now) };
        {
            let mut st = self.state.lock().expect("state");
            if st.ended.get(&ended_name(&handle)).is_some_and(|at| *at + ENDED_KEPT_S > now) {
                return self.error(waker, id, "wake.registration-ended", None, now);
            }
            let l = self.cfg.limits;
            let wait = window(&mut st.per_handle, &handle, now, l.per_handle, l.window_s).max(window(&mut st.per_waker, waker, now, l.per_waker, l.window_s));
            if wait > 0 {
                return self.error(waker, id, "transport.rate-limited", Some(wait), now);
            }
        }
        let Some(provider) = self.cfg.providers.get(&h.provider).cloned() else {
            return self.error(waker, id, "wake.unsupported-app", None, now);
        };
        match provider.push(&h, &fwd).await {
            Outcome::Sent => {
                tracing::info!("wake {} from {waker} handed to {}", fwd["data"]["dsip-wake"]["kind"], h.provider);
                self.signed(&dsip_wake::accepted_message(&self.cfg.did, waker, id, None, now))
            }
            Outcome::Unregistered => {
                tracing::info!("{} reports a token unknown: its handle is ended", h.provider);
                self.end(&handle, now);
                self.error(waker, id, "wake.registration-ended", None, now)
            }
            Outcome::Failed(why) => {
                tracing::warn!("{}: {why}", h.provider);
                Reply::Status(503, "the push provider failed")
            }
        }
    }
}

impl Gateway {
    /// W§5.3: `handle` ended; every later wake for it is answered so, after a restart too.
    fn end(&self, handle: &str, now: i64) {
        let mut st = self.state.lock().expect("state");
        st.ended.insert(ended_name(handle), now);
        st.ended.retain(|_, at| *at + ENDED_KEPT_S > now);
        while st.ended.len() > ENDED_MAX {
            let Some(first) = st.ended.iter().min_by_key(|(_, at)| **at).map(|(k, _)| k.clone()) else { break };
            st.ended.remove(&first);
        }
        let Some(path) = &self.cfg.ended else { return };
        let write = serde_json::to_vec(&st.ended).map_err(std::io::Error::other).and_then(|b| dsip_transport::files::write_atomically(path, &b));
        if let Err(e) = write {
            tracing::warn!("writing {}: {e}", path.display());
        }
    }
}

/// What an ended handle is remembered by: its SHA-256, so that the file names no handle.
fn ended_name(handle: &str) -> String {
    use sha2::Digest as _;
    dsip_core::b64::encode(&sha2::Sha256::digest(handle.as_bytes()))
}

/// A sliding-window limit: `0` and the time recorded when `key` is under `max` in the last `window_s`, else the
/// seconds until a slot frees.
fn window(log: &mut HashMap<String, VecDeque<i64>>, key: &str, now: i64, max: usize, window_s: i64) -> i64 {
    log.retain(|_, q| q.back().is_some_and(|t| *t + window_s > now));
    let q = log.entry(key.to_string()).or_default();
    while q.front().is_some_and(|t| *t + window_s <= now) {
        q.pop_front();
    }
    if q.len() >= max {
        return q.front().map_or(1, |t| (t + window_s - now).max(1));
    }
    q.push_back(now);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gateway() -> Gateway {
        Gateway::new(GatewayConfig {
            key: KeyPair::from_seed([3; 32]),
            did: "did:web:push.test".into(),
            handle_key: [9; 32],
            apps: vec![("fcm".into(), "proj".into())],
            providers: HashMap::new(),
            resolver: StaticResolver::default(),
            web: None,
            limits: Limits::default(),
            delegation_lifetime: Default::default(),
            ended: None,
            revocations: None,
        })
    }

    #[test]
    fn a_handle_opens_and_a_tampered_one_does_not() {
        let g = gateway();
        let h = Handle { key: "did:key:z6Mk".into(), provider: "apns".into(), app: "a.voip".into(), token: "ab".repeat(32), environment: Some("sandbox".into()) };
        let s = g.seal_handle(&h).unwrap();
        assert_eq!(g.open_handle(&s), Some(h));
        let mut t = s.into_bytes();
        t[20] = if t[20] == b'A' { b'B' } else { b'A' };
        assert_eq!(g.open_handle(&String::from_utf8(t).unwrap()), None);
    }

    #[test]
    fn a_token_too_long_for_a_handle_is_refused() {
        let h = Handle { key: "did:key:z6Mk".into(), provider: "fcm".into(), app: "p".into(), token: "x".repeat(400), environment: None };
        assert!(gateway().seal_handle(&h).is_none());
    }

    /// A `wake` signed by a device for its identity under a delegation that lasts `lasts` seconds: what the gateway
    /// answers under `mode`.
    async fn delegated_request(mode: dsip_core::delegation::DelegationLifetime, lasts: i64) -> Reply {
        // before the clock is read: what was issued before the gateway started is refused (§12.9)
        let g = Gateway::new(GatewayConfig { delegation_lifetime: mode, ..gateway().cfg });
        let now = dsip_transport::now_s();
        let (identity, device) = (KeyPair::from_seed([5; 32]), KeyPair::from_seed([6; 32]));
        let d = dsip_core::delegation::issue(&identity, &identity.kid(), &identity.did(), &device.did(), &["dsip.signaling"], None, now - 60, now - 60 + lasts);
        let p = serde_json::json!({
            "dsip": dsip_core::version::version_block(&dsip_core::version::Supported::all_known(), &[]),
            "type": "wake", "id": dsip_core::ulid::Ulid::generate().as_str(), "from": identity.did(), "to": g.did(),
            "issued_at": now, "expires_at": now + 30,
        });
        let frame = dsip_core::envelope::sign_bytes(&serde_json::to_vec(&p).unwrap(), &device, &device.kid(), vec![d]).frame();
        g.handle(&frame, now).await
    }

    #[tokio::test]
    async fn a_request_under_a_delegation_that_lasts_too_long_does_not_verify_unless_in_transition() {
        // §7.4 "Lifetime" (2.0, spec-gap 231); Impl (DSIP spec-gap 231): `Optional` is the transition setting
        use dsip_core::delegation::{DelegationLifetime, DELEGATION_MAX_LIFETIME_S};
        let unverified = Reply::Status(400, "the request does not verify");
        assert_ne!(delegated_request(DelegationLifetime::Required, DELEGATION_MAX_LIFETIME_S).await, unverified, "30 days verifies");
        assert_eq!(delegated_request(DelegationLifetime::Required, DELEGATION_MAX_LIFETIME_S + 1).await, unverified);
        assert_eq!(delegated_request(DelegationLifetime::Required, 365 * 86_400).await, unverified);
        assert!(matches!(delegated_request(DelegationLifetime::Optional, 365 * 86_400).await, Reply::Answer(_)), "optional: verified, and answered");
    }

    #[test]
    fn the_window_counts_and_frees() {
        let mut log = HashMap::new();
        assert_eq!(window(&mut log, "h", 100, 2, 60), 0);
        assert_eq!(window(&mut log, "h", 110, 2, 60), 0);
        assert_eq!(window(&mut log, "h", 120, 2, 60), 40);
        assert_eq!(window(&mut log, "h", 160, 2, 60), 0);
    }
    #[test]
    fn a_handle_that_ended_stays_ended_after_a_restart_for_as_long_as_a_registration_lasts() {
        let dir = std::env::temp_dir().join(format!("dsip-push-ended-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("ended.json");
        let start = || Gateway::new(GatewayConfig { ended: Some(file.clone()), ..gateway().cfg });
        let ended = |g: &Gateway, h: &str| g.state.lock().unwrap().ended.contains_key(&ended_name(h));
        start().end("handle-1", 1_000);
        let g = start();
        assert!(ended(&g, "handle-1") && !ended(&g, "handle-2"));
        assert!(!std::fs::read_to_string(&file).unwrap().contains("handle-1"), "the file names no handle");
        g.end("handle-2", 1_000 + ENDED_KEPT_S);
        let g = start();
        assert!(!ended(&g, "handle-1") && ended(&g, "handle-2"), "one no registration can name any more is forgotten");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn what_was_issued_before_the_gateway_started_is_not_taken() {
        // §12.9 (2.0, spec-gap 235): it keeps no replay ids, so it refuses these for the replay window
        let g = gateway();
        let started = dsip_transport::now_s();
        let k = KeyPair::from_seed([5; 32]);
        let request = |issued_at: i64| {
            let p = serde_json::json!({
                "dsip": dsip_core::version::version_block(&dsip_core::version::Supported::all_known(), &[]),
                "type": "wake", "id": dsip_core::ulid::Ulid::from_parts(issued_at as u64 * 1000, rand::random()).as_str(), "from": k.did(), "to": g.did(),
                "issued_at": issued_at, "expires_at": issued_at + 600,
            });
            sign(&p, &k, &k.kid()).frame()
        };
        assert_eq!(g.handle(&request(started - 5), started).await, Reply::Status(400, "the request does not verify"));
        assert!(matches!(g.handle(&request(started + 1), started + 1).await, Reply::Answer(_)));
        assert!(matches!(g.handle(&request(started + 200), started + 301).await, Reply::Answer(_)));
    }
}
