//! `dsip-push` — a push gateway (Wake Profile, draft `wake/0.1`): the service an app's publisher runs so that relays
//! and mailboxes run by anyone can wake that app's devices. It holds the APNs key and the FCM service account; a
//! device enrols its platform token here and gets an opaque handle; a waker's signed `wake` is checked and forwarded.
//!
//! Spec: sections owned by this crate — W§2.1 (one signed envelope per HTTPS `POST`, one signed envelope back), W§3
//! (enrolment: the handle), W§5.3 (the gateway's checks, the push it forwards, `wake.registration-ended` once the
//! provider reports the token unknown, rate limits answered `transport.rate-limited` with `retry_after`, and
//! `wake-revoke`, by which a device ends a waker's permission here), W§9.
//! The rules themselves are `dsip-wake`'s ([`dsip_wake::check_enrol`], [`dsip_wake::check_wake`],
//! [`dsip_wake::check_revoke`]); this crate is the service around them: [`Gateway`] (the requests), [`limits`] (how
//! much one sender is given), [`revocations`] (what devices ended, on disk), [`providers`] (APNs, FCM, and a recording provider for tests),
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

mod ended;
pub mod limits;
pub mod providers;
pub mod revocations;
pub mod server;

use std::collections::HashMap;
use std::net::IpAddr;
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

pub use ended::{ENDED_KEPT_S, ENDED_MAX};
use ended::Ended;
pub use limits::Limits;
use limits::Window;
pub use providers::{Outcome, Provider};
pub use revocations::Revocations;
use revocations::Keeping;

/// The largest request a gateway reads: the `ws/2.0` envelope cap (§13.2). Spec: W§2.1
pub const MAX_REQUEST_BYTES: usize = dsip_core::WS_MAX_ENVELOPE_BYTES;
/// The longest handle. Spec: W§3
pub const MAX_HANDLE_CHARS: usize = 512;
const HANDLE_AAD: &[u8] = b"dsip-push handle v1";

/// Ids of verified requests followed at once for the replay check (§12.9).
const SEEN_MAX: usize = 500_000;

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
    /// The wakers (DIDs of relays and mailboxes) it pushes for; `None`: any that a device registered with. A wake from
    /// another is refused `wake.not-authorized`, which ends the registration at that waker (W§4.3).
    ///
    /// Impl: the profile leaves a gateway's policy open. W§5.3 names what a gateway refuses and lists no such policy, but
    /// its relays and mailboxes may be "run by anyone", so the default is any.
    pub wakers: Option<Vec<String>>,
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

/// What the requests share. It is held for a look-up and never while a signature is checked, a file is written or an answer is
/// waited for.
struct State {
    seen: SeenIds,
    swept: i64,
    per_handle: Window,
    per_token: Window,
    per_waker: Window,
    per_address: Window,
    enrolments: Window,
    fetches: Window,
}

/// A push gateway: the requests of W§3 and W§5.3, answered with signed envelopes.
pub struct Gateway {
    cfg: GatewayConfig,
    /// How the lifetime rule of §7.4 is applied ([`GatewayConfig::delegation_lifetime`]).
    delegation_lifetime: dsip_core::delegation::LifetimePolicy,
    ended: Arc<Ended>,
    state: Mutex<State>,
}

/// What a request says of itself, before anything of it is verified.
#[derive(Default)]
struct Claims {
    payload: Value,
}

impl Claims {
    fn of(env: &Envelope) -> Claims {
        Claims { payload: dsip_core::b64::decode(&env.payload).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default() }
    }

    fn str(&self, member: &str) -> &str {
        self.payload[member].as_str().unwrap_or("")
    }

    /// Whether it is outside the replay window at `now` in either direction, or has expired (§10.2 stages 8–9).
    fn stale(&self, now: i64) -> bool {
        let at = |m: &str| self.payload[m].as_i64();
        at("expires_at").is_some_and(|t| t <= now) || at("issued_at").is_none_or(|t| (now - t).abs() > dsip_core::REPLAY_WINDOW_S)
    }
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
        let seen = SeenIds::starting_at(dsip_transport::now_s());
        let (per_handle, per_token, per_waker, per_address, enrolments, fetches) = Default::default();
        let ended = Arc::new(Ended::open(cfg.ended.clone()));
        Gateway { cfg, delegation_lifetime, ended, state: Mutex::new(State { seen, swept: 0, per_handle, per_token, per_waker, per_address, enrolments, fetches }) }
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

    /// Fetch the `did:web` documents the request `body` needs that the gateway does not hold, before it is verified.
    ///
    /// Spec: §8.1, W§3 (a wake key is a `did:dsip`: only a `wake`'s signer has a document).
    /// Impl: a document is fetched for a wake whose registration holds, which is checked first: it is signed by its wake key,
    /// its handle is one this gateway issued to that key, and it names the sender, who is one the gateway pushes for. A sender
    /// whose registration does not hold is owed `wake.not-authorized` (W§5.3), for which it must verify: its document is
    /// fetched within a bound for all such senders together.
    async fn fetch_documents(&self, body: &str, claims: &Claims, address: Option<&str>, now: i64) {
        let Some(web) = self.cfg.web.as_ref().filter(|_| claims.str("type") == "wake") else { return };
        let mut dids = web.missing(body, &self.cfg.resolver);
        dids.truncate(2); // the waker's, and its identity's
        if dids.is_empty() {
            return;
        }
        let holds = self.admits(claims.str("from"))
            && dsip_wake::verify_registration(&claims.payload["registration"], now).is_some_and(|r| {
                r["waker"] == claims.str("from") && self.open_handle(r["handle"].as_str().unwrap_or("")).is_some_and(|h| r["key"] == h.key.as_str())
            });
        {
            let (mut st, window_s) = (self.state.lock().expect("state"), self.cfg.limits.window_s);
            let bounds = [address.map(|a| (a, limits::FETCHES_PER_ADDRESS)), (!holds).then_some(("unproven", limits::FETCHES_UNPROVEN))];
            if bounds.iter().flatten().any(|(key, max)| st.fetches.wait(key, now, *max, window_s) > 0) {
                tracing::info!("documents not fetched: too many within {window_s} s");
                return;
            }
            for (key, _) in bounds.iter().flatten() {
                st.fetches.count(key, now, window_s);
            }
        }
        web.fetch(&dids).await;
    }

    fn admits(&self, waker: &str) -> bool {
        self.cfg.wakers.as_ref().is_none_or(|all| all.iter().any(|w| w == waker))
    }

    /// Answer one request body.
    ///
    /// Spec: W§2.1, W§3, W§5.3.
    pub async fn handle(&self, body: &str, now: i64) -> Reply {
        self.handle_from(body, now, None).await
    }

    /// Answer one request body that came from `address`: what counts for a public one ([`limits::counted_as`]) is bounded.
    ///
    /// Spec: W§2.1, W§3, W§5.3.
    /// Impl: what costs little is asked first: the size, the address's rate, the times and the id a request states, then a
    /// document if one is needed ([`WebDocuments`]), then the signatures.
    pub async fn handle_from(&self, body: &str, now: i64, address: Option<IpAddr>) -> Reply {
        if body.len() > MAX_REQUEST_BYTES {
            return Reply::Status(413, "request over the envelope cap");
        }
        let address = address.and_then(limits::counted_as).map(|a| a.to_string());
        let l = self.cfg.limits;
        if let Some(a) = &address {
            // nothing is verified yet, so there is no one to address an answer to
            if self.state.lock().expect("state").per_address.take(a, now, l.per_address, l.window_s) > 0 {
                return Reply::Status(429, "too many requests from this address");
            }
        }
        let Ok(env) = Envelope::from_frame(body.trim()) else { return Reply::Status(400, "not an envelope") };
        let claims = Claims::of(&env);
        // one for another gateway is judged below, before the replay stages (§10.2 stage 7b)
        if claims.str("to") == self.cfg.did && (claims.stale(now) || self.state.lock().expect("state").seen.contains(claims.str("id"))) {
            return Reply::Status(400, "the request does not verify");
        }
        self.fetch_documents(body, &claims, address.as_deref(), now).await;
        let verified = {
            let resolver = Over(&self.cfg.resolver, self.cfg.web.as_deref());
            // §10.2 (stage 7b): a request is for the gateway it names in `to`; one for another gateway is refused after
            // its signer is bound and before the replay stages, so its id is not remembered
            let mut ctx = Context::new(now, &resolver).addressed_as([self.cfg.did.clone()]);
            ctx.delegation_lifetime = self.delegation_lifetime.clone();
            match envelope::verify(&env, &ctx, None) {
                Ok(v) => match self.first_seen(&v.payload, now) {
                    Ok(()) => Ok(v),
                    Err(refused) => return refused,
                },
                Err(v) if v.code == Some(dsip_core::RejectCode::Misdirected) => {
                    // the signature and the signer's binding held: the sender can be answered
                    Err((claims.str("from").to_string(), claims.str("id").to_string()))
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
        if let (Some(a), "wake-enrol" | "wake-revoke") = (&address, verified.msg_type()) {
            let wait = self.state.lock().expect("state").enrolments.take(a, now, l.enrolments_per_address, l.window_s);
            if wait > 0 {
                return self.error(&from, &id, "transport.rate-limited", Some(wait), now);
            }
        }
        match verified.msg_type() {
            "wake-enrol" => self.enrol(p, &from, &id, now),
            "wake-revoke" => self.revoke(p, &from, &id, now).await,
            "wake" => self.wake(p, &from, &id, now).await,
            _ => self.error(&from, &id, "transport.routing-refused", None, now),
        }
    }

    /// Remember a verified request's id; the refusal of one seen before, or issued before this gateway started.
    ///
    /// Spec: §10.2 (stage 10), §12.9 (2.0, spec-gap 235: a gateway that keeps no replay ids refuses what was issued before it
    /// started). Impl: the ids are compared after the signature is checked, under a lock that is held for this alone; of two
    /// copies that arrive together one is refused.
    fn first_seen(&self, p: &Value, now: i64) -> Result<(), Reply> {
        let (mut st, id) = (self.state.lock().expect("state"), p["id"].as_str().unwrap_or(""));
        if now != st.swept && (now >= st.swept + 10 || now < st.swept || st.seen.len() >= SEEN_MAX) {
            st.seen.sweep(now);
            st.swept = now;
        }
        if st.seen.contains(id) || st.seen.before_start(p["issued_at"].as_i64().unwrap_or(0), now) {
            return Err(Reply::Status(400, "the request does not verify"));
        }
        if st.seen.len() >= SEEN_MAX {
            return Err(Reply::Status(503, "too many requests"));
        }
        st.seen.insert(id, now, now);
        Ok(())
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

    /// Spec: W§5.3 — the gateway's own policy ([`GatewayConfig::wakers`]), the checks, then the dead-token answer, then the rate limits, then the provider.
    async fn wake(&self, p: &Value, waker: &str, id: &str, now: i64) -> Reply {
        if !self.admits(waker) {
            return self.error(waker, id, "wake.not-authorized", None, now);
        }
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
        if self.ended.contains(&handle, now) {
            return self.error(waker, id, "wake.registration-ended", None, now);
        }
        {
            let (mut st, l, token) = (self.state.lock().expect("state"), self.cfg.limits, token_name(&h));
            let State { per_handle, per_token, per_waker, .. } = &mut *st;
            let mut windows = [(per_handle, handle.as_str(), l.per_handle), (per_token, token.as_str(), l.per_token), (per_waker, waker, l.per_waker)];
            // all three, then none of them is counted for a wake that another refuses
            let wait = windows.iter_mut().map(|(w, key, max)| w.wait(key, now, *max, l.window_s)).max().unwrap_or(0);
            if wait > 0 {
                return self.error(waker, id, "transport.rate-limited", Some(wait), now);
            }
            for (w, key, _) in &mut windows {
                w.count(key, now, l.window_s);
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
                // W§5.3: every later wake for it is answered so, after a restart too
                self.ended.insert(&handle, now);
                let ended = self.ended.clone();
                let _ = tokio::task::spawn_blocking(move || ended.write()).await;
                self.error(waker, id, "wake.registration-ended", None, now)
            }
            Outcome::Failed(why) => {
                tracing::warn!("{}: {why}", h.provider);
                Reply::Status(503, "the push provider failed")
            }
        }
    }
}

/// What a platform token is counted by: a hash of it and of the app it is for.
fn token_name(h: &Handle) -> String {
    use sha2::Digest as _;
    dsip_core::b64::encode(&sha2::Sha256::digest(json!([h.provider, h.app, h.token]).to_string().as_bytes()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn gateway() -> Gateway {
        Gateway::new(GatewayConfig {
            key: KeyPair::from_seed([3; 32]),
            did: "did:web:push.test".into(),
            handle_key: [9; 32],
            apps: vec![("fcm".into(), "proj".into())],
            providers: HashMap::new(),
            resolver: StaticResolver::default(),
            web: None,
            limits: Limits::default(),
            wakers: None,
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

    /// A gateway with the FCM app `proj`, recording its pushes, which started long enough ago to take any request.
    fn recording(change: impl FnOnce(&mut GatewayConfig)) -> (Gateway, providers::Recorder) {
        let recorder = providers::Recorder::default();
        let mut cfg = gateway().cfg;
        cfg.providers = [("fcm".to_string(), Arc::new(recorder.clone()) as Arc<dyn Provider>)].into();
        change(&mut cfg);
        let g = Gateway::new(cfg);
        g.state.lock().unwrap().seen = SeenIds::default();
        (g, recorder)
    }

    /// A handle for `token` with a new wake key.
    fn handle_of(g: &Gateway, token: &str) -> (KeyPair, String) {
        let k = KeyPair::generate();
        let h = Handle { key: k.did(), provider: "fcm".into(), app: "proj".into(), token: token.into(), environment: None };
        (k, g.seal_handle(&h).unwrap())
    }

    /// A `wake` at `now`, signed by `by` as `waker`, under a registration of `handle` for it.
    fn wake(g: &Gateway, by: &KeyPair, waker: &str, (key, handle): &(KeyPair, String), now: i64) -> String {
        let registration = dsip_wake::registration(key, waker, g.did(), handle, now);
        let p = json!({"dsip": dsip_wake::version(), "type": "wake", "id": dsip_core::ulid::Ulid::generate_at(now as u64 * 1000).to_string(), "from": waker, "to": g.did(),
                       "registration": registration, "kind": "message", "deliver_by": now + 60, "issued_at": now, "expires_at": now + 30});
        let kid = if waker.starts_with("did:web:") { format!("{waker}#key-1") } else { by.kid() };
        sign(&p, by, &kid).frame()
    }

    /// The reason a reply gives; `"accepted"` for a `wake-accepted`, the status for one that is no envelope.
    fn said(r: Reply) -> String {
        match r {
            Reply::Status(code, _) => code.to_string(),
            Reply::Answer(frame) => {
                let p = Claims::of(&Envelope::from_frame(&frame).unwrap());
                if p.str("type") == "wake-accepted" { "accepted".into() } else { p.str("reason").to_string() }
            }
        }
    }

    const PUBLIC: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)));

    #[tokio::test]
    async fn a_platform_token_is_woken_so_often_whatever_handles_and_wakers_ask() {
        let (g, recorder) = recording(|c| c.limits.per_token = 3);
        let now = dsip_transport::now_s();
        let mut got = vec![];
        for _ in 0..4 {
            let (waker, handle) = (KeyPair::generate(), handle_of(&g, "one-token"));
            got.push(said(g.handle(&wake(&g, &waker, &waker.did(), &handle, now), now).await));
        }
        assert_eq!(got, ["accepted", "accepted", "accepted", "transport.rate-limited"]);
        let (waker, handle) = (KeyPair::generate(), handle_of(&g, "another"));
        assert_eq!(said(g.handle(&wake(&g, &waker, &waker.did(), &handle, now), now).await), "accepted");
        assert_eq!(recorder.pushes().len(), 4);
    }

    #[tokio::test]
    async fn an_address_has_its_rate_and_one_that_is_not_public_has_none() {
        let (g, _) = recording(|c| (c.limits.per_address, c.limits.enrolments_per_address) = (5, 2));
        let now = dsip_transport::now_s();
        let enrol = |now: i64| {
            let k = KeyPair::generate();
            sign(&dsip_wake::enrol_message(&k.did(), g.did(), "fcm", "proj", "token", None, now), &k, &k.kid()).frame()
        };
        let mut got = vec![];
        for _ in 0..6 {
            got.push(said(g.handle_from(&enrol(now), now, PUBLIC).await));
        }
        assert_eq!(got, ["accepted", "accepted", "transport.rate-limited", "transport.rate-limited", "transport.rate-limited", "429"]);
        for from in [Some("2600::1".parse().unwrap()), Some("127.0.0.1".parse().unwrap()), None] {
            assert_eq!(said(g.handle_from(&enrol(now), now, from).await), "accepted");
        }
        assert_eq!(said(g.handle_from(&enrol(now + 60), now + 60, PUBLIC).await), "accepted");
    }

    #[tokio::test]
    async fn a_request_is_taken_once_and_a_stale_one_is_not() {
        let (g, _) = recording(|_| {});
        let now = dsip_transport::now_s();
        let (waker, handle) = (KeyPair::generate(), handle_of(&g, "token"));
        let frame = wake(&g, &waker, &waker.did(), &handle, now);
        assert_eq!(said(g.handle(&frame, now + 31).await), "400", "expired");
        let (a, b) = tokio::join!(g.handle(&frame, now), g.handle(&frame, now));
        let mut both = [said(a), said(b)];
        both.sort();
        assert_eq!(both, ["400", "accepted"]);
        assert_eq!(said(g.handle(&frame, now + 1).await), "400");
    }

    #[tokio::test]
    async fn a_gateway_with_a_list_pushes_for_the_wakers_on_it() {
        let (listed, other) = (KeyPair::generate(), KeyPair::generate());
        let (g, recorder) = recording(|c| c.wakers = Some(vec![listed.did()]));
        let now = dsip_transport::now_s();
        let handle = handle_of(&g, "token");
        assert_eq!(said(g.handle(&wake(&g, &other, &other.did(), &handle, now), now).await), "wake.not-authorized");
        assert_eq!(said(g.handle(&wake(&g, &listed, &listed.did(), &handle, now), now).await), "accepted");
        assert_eq!(recorder.pushes().len(), 1);
    }

    #[tokio::test]
    async fn a_document_is_fetched_for_a_wake_that_needs_it_and_within_a_bound() {
        // port 1 refuses at once: a fetch that was made is one that failed, which the documents remember
        let (g, _) = recording(|c| c.web = Some(Arc::new(WebDocuments::new(dsip_transport::DidWebResolver::new()))));
        let (now, by) = (dsip_transport::now_s(), KeyPair::generate());
        let fetched = |did: &str| !g.cfg.web.as_ref().unwrap().needs(did, &g.cfg.resolver);
        let waker = |name: &str| format!("did:web:localhost%3A1:{name}");
        let handle = handle_of(&g, "token");

        g.handle(&wake(&g, &by, &waker("holds"), &handle, now), now).await;
        assert!(fetched(&waker("holds")));
        g.handle(&wake(&g, &by, &waker("expired"), &handle, now), now + 31).await;
        assert!(!fetched(&waker("expired")));
        let hello = json!({"dsip": dsip_wake::version(), "type": "hello", "id": dsip_core::ulid::Ulid::generate().as_str(), "from": waker("hello"), "to": g.did(),
                           "issued_at": now, "expires_at": now + 30});
        g.handle(&sign(&hello, &by, &format!("{}#key-1", waker("hello"))).frame(), now).await;
        assert!(!fetched(&waker("hello")), "not a wake");

        // a registration that does not hold: its handle is not this gateway's
        let foreign = (KeyPair::generate(), "bm90LWEtaGFuZGxl".to_string());
        for n in 0..=limits::FETCHES_UNPROVEN {
            g.handle(&wake(&g, &by, &waker(&format!("u{n}")), &foreign, now), now).await;
        }
        assert!(fetched(&waker("u0")) && fetched(&waker(&format!("u{}", limits::FETCHES_UNPROVEN - 1))));
        assert!(!fetched(&waker(&format!("u{}", limits::FETCHES_UNPROVEN))), "past the bound for those");
        g.handle(&wake(&g, &by, &waker("holds-too"), &handle, now), now).await;
        assert!(fetched(&waker("holds-too")), "which one that holds does not share");
        for n in 0..=limits::FETCHES_PER_ADDRESS {
            g.handle_from(&wake(&g, &by, &waker(&format!("a{n}")), &handle, now), now, PUBLIC).await;
        }
        assert!(fetched(&waker("a0")) && !fetched(&waker(&format!("a{}", limits::FETCHES_PER_ADDRESS))));
    }
}
