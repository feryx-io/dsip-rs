//! A service as a waker (Wake Profile, draft `wake/0.1`), shared by the relay and the mailbox: it keeps the
//! registrations its devices send in `wake-register`, turns what [`dsip_wake::Waker`] decides into signed `wake`s for
//! the devices' push gateways, and acts on the gateways' answers.
//!
//! Spec: W§4.2 (the checks on `wake-register`, one registration per device), W§4.3 (when a registration ends), W§4.5
//! (hint schedules and the credential bundles their hints name, published with them), W§5.1
//! (`call`, `call-ended` from a relay; `message` from a mailbox; "Whose call": 2.0, spec-gap 242), W§5.2 (the `wake`,
//! one retry for a transport failure, never for an answered one), W§6 (the caller sealed to the device's `seal_key`).
//! Impl: registrations are kept in a JSON file beside the service's state, so a restarted waker still wakes devices
//! that are asleep (they register again only when they next bind).

use std::collections::HashMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;

use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_wake::{Emit, Waker};

use crate::wake::{Answer, WakeClient};

/// How a service wakes devices.
#[derive(Clone)]
pub struct WakeConfig {
    /// Sends wakes to gateways (W§2.1).
    pub client: WakeClient,
    /// The gateways this service will use; `None` admits any (W§4.2 step 4).
    pub gateways: Option<Vec<String>>,
    /// Where registrations are kept across a restart; `None`: in memory only.
    pub store: Option<PathBuf>,
}

impl std::fmt::Debug for WakeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WakeConfig").field("gateways", &self.gateways).field("store", &self.store).finish_non_exhaustive()
    }
}

/// A device's registration as kept.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Record {
    identity: String,
    gateway: String,
    registration: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seal_key: Option<String>,
    expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kinds: Option<Vec<String>>,
    /// When the delegation the device last presented in a `hello` ends, and the registration with it (§7.4, W§4.3;
    /// 2.0, spec-gap 234). `None` for a device that acts for itself, and in a record kept before the rule, until the
    /// device's next `hello`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delegation_until: Option<i64>,
    /// Whom the device is woken for, as it registered (W§4.2; 2.0, spec-gap 242). `None` when it said nothing, and in
    /// a record kept before the rule: `any`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    callers: Option<String>,
}

/// Who sent an invite a relay holds ([`Wakes::hold`]).
#[derive(Debug, Clone, Copy)]
pub struct Caller<'a> {
    /// The device that signed the invite.
    pub device: &'a str,
    /// The identity it acts for.
    pub identity: &'a str,
    /// Whether the invite presents a grant that admits it ([`dsip_wake::caller_admitted`]): asked only when
    /// [`Wakes::asks_who_calls`]. Spec: W§5.1 "Whose call" (2.0, spec-gap 242).
    pub admitted: bool,
}

/// A wake to send: the device it is for (to act on the answer), the gateway, the signed `wake`, its `deliver_by`.
#[derive(Debug, Clone)]
pub struct Outgoing {
    /// The device woken.
    pub device: String,
    /// Its gateway's DID.
    pub gateway: String,
    /// The signed `wake`.
    pub wake: Envelope,
    /// After it the wake is useless (W§5.2).
    pub deliver_by: i64,
}

/// A waker's state: registrations, the invites held for registered devices, and the wakes to send, which go out on
/// the channel [`Wakes::new`] returns.
pub struct Wakes {
    waker: Waker,
    records: HashMap<String, Record>,
    /// Per held invite: its caller's device and identity, for the sealed hint (W§6), and when it can be forgotten.
    callers: HashMap<String, (String, Option<String>, i64)>,
    gateways: Option<Vec<String>>,
    store: Option<PathBuf>,
    /// The hint schedules devices left (W§4.5), and the identity each device is of.
    schedules: dsip_wake::Schedules,
    schedule_of: HashMap<String, String>,
    /// Per device, the credential bundles its scheduled hints name, as their bytes (W§4.5; Hints Profile §2.1): kept
    /// for as long as a hint held for the device names them.
    bundles: HashMap<String, Vec<String>>,
    /// Sends the wakes (W§2.1).
    pub client: WakeClient,
    tx: mpsc::UnboundedSender<Outgoing>,
}

/// A scheduled hint whose time has come ([`Wakes::due_hints`]).
///
/// Spec: W§4.5 ("Publishing").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueHint {
    /// The device that left it.
    pub device: String,
    /// The hint.
    pub hint: dsip_wake::ScheduledHint,
    /// The credential bundle it names, as its bytes, when the waker holds it: posted to a node that lacks it.
    pub credentials: Option<String>,
}

/// The name of the credential bundle the hint `frame` names (its payload's `credentials`), unverified.
fn bundle_named(frame: &str) -> Option<String> {
    let env = Envelope::from_frame(frame).ok()?;
    let p: Value = serde_json::from_slice(&dsip_core::b64::decode(&env.payload)?).ok()?;
    p["credentials"].as_str().map(String::from)
}

/// Publish scheduled hints whose time has come on the hints nodes (W§4.5 "Publishing"; Hints Profile §10): each is
/// the frame its device signed, posted as any publisher posts a hint, with the bundle it names where a node lacks
/// it. A node that does not take it is logged; the device's next scheduled hint follows within the hint's lifetime.
pub async fn publish_scheduled(client: crate::hints::HintsClient, due: Vec<DueHint>) {
    for d in due {
        for (node, r) in client.publish_frame(&d.hint.frame, d.credentials.as_deref()).await {
            tracing::info!("scheduled hint seq {} of {} → {node}: {r:?}", d.hint.seq, d.device);
        }
    }
}

impl Wakes {
    /// The wake state, with what `cfg.store` holds; wakes go out on the returned channel.
    pub fn new(cfg: WakeConfig, now: i64) -> (Wakes, mpsc::UnboundedReceiver<Outgoing>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut w = Wakes { waker: Waker::new(), records: HashMap::new(), callers: HashMap::new(), gateways: cfg.gateways, store: cfg.store,
                            schedules: dsip_wake::Schedules::new(), schedule_of: HashMap::new(), bundles: HashMap::new(), client: cfg.client, tx };
        if let Some(path) = w.schedule_store() {
            match std::fs::read(&path).map(|b| serde_json::from_slice::<Value>(&b)) {
                Ok(Ok(held)) => {
                    w.schedules = dsip_wake::Schedules::from_json(&held["schedules"]);
                    w.schedule_of = serde_json::from_value(held["identities"].clone()).unwrap_or_default();
                    w.bundles = serde_json::from_value(held["credentials"].clone()).unwrap_or_default();
                    w.schedules.due(now - dsip_core::HINT_MAX_VALIDITY_S); // what expired while we were away
                    tracing::info!("wake: hint schedules of {} device(s) restored", w.schedules.counts().len());
                }
                Ok(Err(e)) => tracing::warn!("wake: {}: {e}; starting with no hint schedules", path.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!("wake: {}: {e}; starting with no hint schedules", path.display()),
            }
        }
        if let Some(path) = &w.store {
            match std::fs::read(path).map(|b| serde_json::from_slice::<HashMap<String, Record>>(&b)) {
                Ok(Ok(held)) => {
                    // W§4.3: not the ones that expired while we were away, nor those whose delegation did (§7.4); nor,
                    // W§4.2 step 4, those with a gateway that has since been left out of the list
                    let used = |g: &String| w.gateways.as_ref().is_none_or(|all| all.contains(g));
                    let held = held.into_iter().filter(|(_, r)| r.expires_at > now && r.delegation_until.is_none_or(|t| t > now) && used(&r.gateway));
                    for (device, r) in held.collect::<Vec<_>>() {
                        w.waker.register(&device, &r.identity, r.expires_at, r.kinds.clone(), r.callers.clone());
                        w.records.insert(device, r);
                    }
                    tracing::info!("wake: {} registrations restored", w.records.len());
                }
                Ok(Err(e)) => tracing::warn!("wake: {}: {e}; starting with no registrations", path.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!("wake: {}: {e}; starting with no registrations", path.display()),
            }
        }
        (w, rx)
    }

    /// Where the hint schedules are kept: beside the registrations.
    fn schedule_store(&self) -> Option<PathBuf> {
        self.store.as_ref().map(|p| p.with_file_name("hint-schedules.json"))
    }

    fn persist_schedules(&mut self) {
        let held: std::collections::HashSet<String> = self.schedules.counts().into_iter().map(|(d, _)| d).collect();
        self.schedule_of.retain(|d, _| held.contains(d));
        // W§4.5: a bundle is kept for as long as a held hint names it
        let named: std::collections::HashSet<(String, String)> = self
            .schedules
            .frames()
            .into_iter()
            .filter_map(|(device, frame)| Some((device.to_string(), bundle_named(frame)?)))
            .collect();
        self.bundles.retain(|device, of| {
            of.retain(|b| named.contains(&(device.clone(), dsip_dht::record::bundle_name(b.as_bytes()))));
            !of.is_empty()
        });
        let Some(path) = self.schedule_store() else { return };
        let v = serde_json::json!({"schedules": self.schedules.to_json(), "identities": self.schedule_of, "credentials": self.bundles});
        let write = serde_json::to_vec(&v).map_err(std::io::Error::other).and_then(|b| crate::files::write_atomically(&path, &b));
        if let Err(e) = write {
            tracing::warn!("wake: writing {}: {e}", path.display());
        }
    }

    /// A verified `hint-schedule` from bound `device` of `identity`: the W§4.5 checks under `ctx` (the documents,
    /// delegations and revocations this waker verifies with, and its clock), then the hints are kept. Returns how many
    /// the device now holds; `Err` is the refusal's reason token (`transport.routing-refused` for a schema failure,
    /// which has none). A hint is verified with the bundles held for the device and the one the message carries,
    /// which is then kept with the schedule. Spec: W§4.5
    pub fn schedule(&mut self, payload: &Value, device: &str, identity: &str, ctx: &dsip_core::envelope::Context) -> Result<usize, &'static str> {
        let held: Vec<Vec<u8>> = self.bundles.get(device).into_iter().flatten().map(|b| b.clone().into_bytes()).collect();
        match dsip_wake::check_schedule(payload, identity, self.schedules.held(device), ctx, &held) {
            Ok(s) => {
                let (replace, n) = (s.replace, s.entries.len());
                if let Some(text) = s.credentials.as_ref().and_then(|c| String::from_utf8(c.clone()).ok()) {
                    let of = self.bundles.entry(device.to_string()).or_default();
                    if !of.contains(&text) {
                        of.push(text);
                    }
                }
                self.schedules.keep(device, s);
                self.schedule_of.insert(device.to_string(), identity.to_string());
                let held = self.schedules.held(device);
                tracing::info!("wake: {device} left {n} scheduled hint(s){}: {held} held", if replace { ", replacing its schedule" } else { "" });
                self.persist_schedules();
                Ok(held)
            }
            Err(r) => Err(r.reason.unwrap_or("transport.routing-refused")),
        }
    }

    /// The scheduled hints to publish at `now`, each with its device: the caller publishes them to the hints tier
    /// (Hints Profile §3, §10), with the bundle each names. They are held no longer. Spec: W§4.5 ("Publishing")
    pub fn due_hints(&mut self, now: i64) -> Vec<DueHint> {
        if self.schedules.next_due().is_none_or(|at| at > now) {
            return vec![];
        }
        let due = self
            .schedules
            .due(now)
            .into_iter()
            .map(|(device, hint)| {
                let credentials = bundle_named(&hint.frame).and_then(|name| {
                    self.bundles.get(&device)?.iter().find(|b| dsip_dht::record::bundle_name(b.as_bytes()) == name).cloned()
                });
                DueHint { device, hint, credentials }
            })
            .collect();
        self.persist_schedules();
        due
    }

    fn drop_schedule(&mut self, device: &str) {
        if self.schedules.drop_device(device) {
            tracing::info!("wake: the hint schedule of {device} dropped");
            self.persist_schedules();
        }
    }

    fn persist(&self) {
        let Some(path) = &self.store else { return };
        let write = serde_json::to_vec(&self.records).map_err(std::io::Error::other).and_then(|b| crate::files::write_atomically(path, &b));
        if let Err(e) = write {
            tracing::warn!("wake: writing {}: {e}", path.display());
        }
    }

    /// A verified `wake-register` from bound `device` of `identity` to `waker` (this service's DID): the W§4.2
    /// checks, then the registration is kept or ended. `Err` is the refusal's reason token
    /// (`transport.routing-refused` for a schema failure, which has none). `delegation_until` is when the delegation
    /// the device bound with ends (`None` for a device that acts for itself): the registration ends then too, unless
    /// a later `hello` of the device moves it ([`Wakes::delegation`]).
    ///
    /// Spec: W§4.2; W§4.3 and §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234).
    pub fn register(&mut self, payload: &Value, device: &str, identity: &str, waker: &str, delegation_until: Option<i64>, now: i64) -> Result<(), &'static str> {
        match dsip_wake::check_register(payload, device, waker, now, self.gateways.as_deref()) {
            Ok(dsip_wake::Registered::Removed) => {
                self.waker.end_registration(device, "removed");
                if self.records.remove(device).is_some() {
                    tracing::info!("wake: {device} removed its registration");
                    self.persist();
                }
                Ok(())
            }
            Ok(dsip_wake::Registered::Registration(r)) => {
                let kinds: Option<Vec<String>> = r["kinds"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect());
                let expires_at = r["expires_at"].as_i64().unwrap_or(now);
                let callers = r["callers"].as_str().map(String::from);
                self.waker.register(device, identity, expires_at, kinds.clone(), callers.clone());
                let record = Record {
                    identity: identity.to_string(),
                    gateway: r["gateway"].as_str().unwrap_or("").to_string(),
                    registration: payload["registration"].clone(),
                    seal_key: r["seal_key"].as_str().map(String::from),
                    expires_at,
                    kinds,
                    delegation_until,
                    callers,
                };
                tracing::info!("wake: {device} registered through {} until {expires_at}", record.gateway);
                self.records.insert(device.to_string(), record);
                self.persist();
                Ok(())
            }
            Err(refusal) => Err(refusal.reason.unwrap_or("transport.routing-refused")),
        }
    }

    /// The registered devices an invite to `to` is held for: `to` itself, or every registered device of the identity
    /// `to` (§12.7: a device of it that binds while the attempt is live becomes a leg).
    pub fn devices_for(&self, to: &str) -> Vec<String> {
        if self.records.contains_key(to) {
            return vec![to.to_string()];
        }
        let mut d: Vec<String> = self.records.iter().filter(|(_, r)| r.identity == to).map(|(d, _)| d.clone()).collect();
        d.sort();
        d
    }

    /// Whether holding the invite `session` for `devices` wakes a device or not by who calls: then, and only then, the
    /// relay verifies the grant the invite presents ([`Caller::admitted`]). Spec: W§5.1 "Whose call" (2.0, spec-gap 242)
    pub fn asks_who_calls(&self, now: i64, session: &str, devices: &[String]) -> bool {
        self.waker.asks_who_calls(now, session, devices)
    }

    /// Whether `device` holds a registration here made for `identity` under a delegation that has not ended at `now`: this
    /// waker verified it in the device's latest `hello` and ends the registration when it is revoked.
    ///
    /// Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234), W§4.3.
    pub fn acts_for(&self, device: &str, identity: &str, now: i64) -> bool {
        self.records.get(device).is_some_and(|r| r.identity == identity && r.expires_at > now && r.delegation_until.is_some_and(|t| t > now))
    }

    /// A relay holds the invite `session` from `caller` until `expires_at` for `devices`. A device registered `callers:
    /// granted` is woken only when [`Caller::admitted`]. Spec: W§5.1
    pub fn hold(&mut self, now: i64, session: &str, devices: &[String], expires_at: i64, caller: Caller, key: &KeyPair) {
        if devices.is_empty() {
            return;
        }
        let obo = (caller.identity != caller.device).then(|| caller.identity.to_string());
        self.callers.insert(session.to_string(), (caller.device.to_string(), obo, expires_at + dsip_wake::W_CALL_ENDED_S));
        let emits = self.waker.hold(now, session, devices, expires_at, caller.admitted);
        self.act(emits, key, now);
    }

    /// The initiator's `cancel` for `session` reached the relay. Spec: W§5.1
    pub fn drop_invite(&mut self, now: i64, session: &str, key: &KeyPair) {
        let emits = self.waker.drop_invite(now, session);
        self.act(emits, key, now);
    }

    /// A mailbox stored an item of `class` for `identity` (M§5.2): `message` to its registered devices that are not
    /// bound, coalesced. `solicited` says of a `grant` that it answers an introduction the owner sent (M§14.1): a device
    /// registered `callers: granted` is woken for no other grant, nor for an introduction. Spec: W§5.1
    pub fn store(&mut self, now: i64, identity: &str, class: &str, solicited: bool, key: &KeyPair) {
        let emits = self.waker.store(now, identity, class, solicited);
        self.act(emits, key, now);
    }

    /// `device` said `hello` for `identity` under a delegation that ends at `until` (`None`: it acts for itself): the
    /// registration it holds for that identity, if any, now lasts as long as that delegation, and no longer than its own
    /// `expires_at`. One it made for another identity keeps the end it had.
    ///
    /// Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234: a device renews by
    /// sending `hello` again with its new delegation); W§4.3; §13.2 (2.0, spec-gap 250: a device may bind for another
    /// identity).
    pub fn delegation(&mut self, device: &str, identity: &str, until: Option<i64>) {
        if let Some(r) = self.records.get_mut(device).filter(|r| r.identity == identity && r.delegation_until != until) {
            r.delegation_until = until;
            self.persist();
        }
    }

    /// Settle expiries at `now`: held invites and registrations at their `expires_at`, and the registrations of
    /// devices whose delegation has ended (its `expires_at` is the first instant it no longer holds, §12.9).
    /// Impl: a scheduled hint is left to its own rule: W§4.5 drops a schedule on a revocation and when the device
    /// is forgotten, and each hint is published only with a bundle whose delegation covers it.
    ///
    /// Spec: W§4.3 (a registration ends when the device's delegation expires; §7.4, 2.0, spec-gap 234), W§5.1
    pub fn settle(&mut self, now: i64, key: &KeyPair) {
        let mut ended: Vec<String> = self.records.iter().filter(|(_, r)| r.delegation_until.is_some_and(|t| t <= now)).map(|(d, _)| d.clone()).collect();
        ended.sort();
        for d in ended {
            let emits = self.waker.end_registration(&d, "delegation-expired");
            self.act(emits, key, now);
        }
        let emits = self.waker.settle(now);
        self.callers.retain(|_, (_, _, until)| *until > now);
        self.act(emits, key, now);
    }

    /// `device` bound or unbound (§13.3: a binding flushes what is held for it; W§5.1: it restarts the coalescing).
    pub fn bound(&mut self, device: &str, bound: bool) {
        if bound {
            self.waker.bind(device);
        } else {
            self.waker.unbind(device);
        }
    }

    /// The identity `device` registered or left a schedule for, if it did either. Spec: W§4.2, W§4.5
    pub fn identity_of(&self, device: &str) -> Option<&str> {
        self.records.get(device).map(|r| r.identity.as_str()).or_else(|| self.schedule_of.get(device).map(String::as_str))
    }

    /// `device`'s delegation was revoked (§7.4). Spec: W§4.3
    pub fn revoked(&mut self, device: &str, key: &KeyPair, now: i64) {
        self.drop_schedule(device); // W§4.5
        let emits = self.waker.end_registration(device, "revoked");
        self.act(emits, key, now);
    }

    /// The service forgot every device of `identity` (a mailbox's released enrolment, M§4.1, M§4.4). Spec: W§4.3
    pub fn forget_identity(&mut self, identity: &str, key: &KeyPair, now: i64) {
        let scheduled: Vec<String> = self.schedule_of.iter().filter(|(_, i)| i.as_str() == identity).map(|(d, _)| d.clone()).collect();
        for d in scheduled {
            self.drop_schedule(&d); // W§4.5
        }
        let devices: Vec<String> = self.records.iter().filter(|(_, r)| r.identity == identity).map(|(d, _)| d.clone()).collect();
        for d in devices {
            let emits = self.waker.end_registration(&d, "forgotten");
            self.act(emits, key, now);
        }
    }

    /// The gateway answered a wake for `device` with `reason`. Spec: W§4.3, W§8.1
    pub fn answered(&mut self, device: &str, reason: &str, key: &KeyPair, now: i64) {
        let emits = self.waker.answered(device, reason);
        self.act(emits, key, now);
    }

    /// The devices that can be woken for a call, when that may have changed since this was last asked.
    ///
    /// Spec: P§13.2 (2.0, spec-gap 275).
    pub fn take_callable(&mut self) -> Option<Vec<String>> {
        self.waker.take_callable()
    }

    /// The devices with a registration, in code-point order.
    pub fn registrations(&self) -> Vec<String> {
        self.waker.registrations()
    }

    fn act(&mut self, emits: Vec<Emit>, key: &KeyPair, now: i64) {
        let mut changed = false;
        for e in emits {
            match &e {
                Emit::Wake { device, kind, session, deliver_by } => {
                    let Some(r) = self.records.get(device) else { continue };
                    let sealed = match (*kind, session, &r.seal_key) {
                        ("call", Some(s), Some(k)) => self.seal(s, k),
                        _ => None,
                    };
                    let Some(p) = dsip_wake::wake_message(&key.did(), &r.gateway, &r.registration, &e, sealed, now) else { continue };
                    tracing::info!("wake: {kind} → {device} through {}", r.gateway);
                    let out = Outgoing { device: device.clone(), gateway: r.gateway.clone(), wake: sign(&p, key, &key.kid()), deliver_by: *deliver_by };
                    let _ = self.tx.send(out);
                }
                Emit::Ended { device, cause } => {
                    tracing::info!("wake: registration of {device} ended ({cause})");
                    changed |= self.records.remove(device).is_some();
                }
            }
        }
        if changed {
            self.persist();
        }
    }

    /// The caller of `session`, sealed to `seal_key` (W§6). `None` when the key does not decode or the hint is too long.
    fn seal(&self, session: &str, seal_key: &str) -> Option<Value> {
        let (from, obo, _) = self.callers.get(session)?;
        let pk = dsip_core::b64::decode(seal_key)?;
        dsip_wake::seal_hint(&pk, session, from, obo.as_deref(), &dsip_core::hpke::fresh_eseed())
    }
}

/// Send `out` to its gateway, retrying once a transport failure while the wake is still useful (W§5.2), and give back
/// the reason of a refusal to act on ([`Wakes::answered`]).
pub async fn send(client: &WakeClient, out: &Outgoing) -> Option<String> {
    for attempt in 0..2 {
        // Impl: a wake waits for its place while it is of use, and no longer than a minute
        let wait = (out.deliver_by - crate::now_s()).clamp(0, 60) as u64;
        match client.send_within(&out.gateway, &out.wake, std::time::Duration::from_secs(wait)).await {
            Ok(Answer::Accepted { .. }) => return None,
            Ok(Answer::Refused { reason, .. }) => {
                tracing::info!("wake: {} refused for {}: {reason}", out.gateway, out.device);
                return Some(reason);
            }
            Err(e) => {
                tracing::warn!("wake: {e}");
                if attempt == 0 && crate::now_s() < out.deliver_by {
                    continue;
                }
                return None;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const GATEWAY: &str = "did:web:push.example";

    fn wakes(store: Option<PathBuf>, now: i64) -> Wakes {
        let client = WakeClient::new(Arc::new(dsip_core::did::StaticResolver::default()));
        Wakes::new(WakeConfig { client, gateways: None, store }, now).0
    }

    /// `device`'s `wake-register` to `waker`.
    fn register(device: &KeyPair, waker: &str, now: i64) -> Value {
        let wake_key = KeyPair::generate();
        let registration = dsip_wake::registration(&wake_key, waker, GATEWAY, "handle-1", now);
        dsip_wake::register_message(&device.did(), waker, &registration, None, None, None, now)
    }

    #[test]
    fn a_registration_ends_with_the_delegation_its_device_bound_under() {
        // W§4.3: a waker forgets a registration when the device's delegation expires (§7.4; 2.0, spec-gap 234)
        let (key, device, now) = (KeyPair::generate(), KeyPair::generate(), 1_800_000_000);
        let (waker, d) = (key.did(), device.did());
        let mut w = wakes(None, now);
        w.register(&register(&device, &waker, now), &d, "did:web:alice.example", &waker, Some(now + 100), now).unwrap();
        w.settle(now + 99, &key);
        assert_eq!(w.registrations(), vec![d.clone()], "held while the delegation lasts");
        w.settle(now + 100, &key);
        assert!(w.registrations().is_empty(), "ended at the delegation's expires_at");
        assert_eq!(w.identity_of(&d), None);
    }

    #[test]
    fn a_hello_with_a_renewed_delegation_moves_the_registrations_end() {
        // §7.4: a device renews by sending hello again with its new delegation; the registration is its own still
        let (key, device, now) = (KeyPair::generate(), KeyPair::generate(), 1_800_000_000);
        let (waker, d) = (key.did(), device.did());
        let mut w = wakes(None, now);
        w.register(&register(&device, &waker, now), &d, "did:web:alice.example", &waker, Some(now + 100), now).unwrap();
        w.delegation(&d, "did:web:alice.example", Some(now + 5_000));
        // §13.2 (spec-gap 250): it binds for another identity, whose delegation is not the one the registration was made under
        w.delegation(&d, "did:web:carol.example", Some(now + 9_000));
        w.settle(now + 100, &key);
        assert_eq!(w.registrations(), vec![d.clone()]);
        w.settle(now + 5_000, &key);
        assert!(w.registrations().is_empty());
        // a device that acts for itself has no delegation to end
        w.register(&register(&device, &waker, now), &d, &d, &waker, None, now).unwrap();
        w.settle(now + 86_400, &key);
        assert_eq!(w.registrations(), vec![d]);
    }

    #[test]
    fn a_registration_is_kept_across_a_restart_while_its_gateway_is_used() {
        // W§4.2 step 4: which gateways are used is the waker's own policy, and its operator may have changed it
        let (key, device, now) = (KeyPair::generate(), KeyPair::generate(), 1_800_000_000);
        let (waker, d) = (key.did(), device.did());
        let dir = std::env::temp_dir().join(format!("dsip-waker-gateways-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("wake.json");
        wakes(Some(store.clone()), now).register(&register(&device, &waker, now), &d, &d, &waker, None, now).unwrap();
        for (gateways, kept) in [(None, 1), (Some(vec![GATEWAY.to_string()]), 1), (Some(vec!["did:web:other.example".to_string()]), 0)] {
            let client = WakeClient::new(Arc::new(dsip_core::did::StaticResolver::default()));
            let w = Wakes::new(WakeConfig { client, gateways, store: Some(store.clone()) }, now + 1).0;
            assert_eq!(w.registrations().len(), kept);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn whom_a_device_is_woken_for_outlasts_a_restart() {
        // W§4.2 (2.0, spec-gap 242): kept with the registration, and a record from before it reads as `any`
        let (key, device, now) = (KeyPair::generate(), KeyPair::generate(), 1_800_000_000);
        let (waker, d) = (key.did(), device.did());
        let dir = std::env::temp_dir().join(format!("dsip-waker-callers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("wake.json");
        let asks = |w: &Wakes| w.asks_who_calls(now + 1, "s", std::slice::from_ref(&d));
        for (callers, granted_only) in [(Some(dsip_wake::CALLERS_GRANTED), true), (Some("contacts"), true), (Some(dsip_wake::CALLERS_ANY), false), (None, false)] {
            let mut w = wakes(Some(store.clone()), now);
            let mut p = register(&device, &waker, now);
            if let Some(c) = callers {
                p["callers"] = c.into();
            }
            w.register(&p, &d, "did:web:alice.example", &waker, None, now).unwrap();
            assert_eq!(asks(&w), granted_only, "{callers:?}");
            assert_eq!(asks(&wakes(Some(store.clone()), now)), granted_only, "{callers:?}, restored");
        }
        // what a release from before `callers` wrote
        let mut held: Value = serde_json::from_slice(&std::fs::read(&store).unwrap()).unwrap();
        for r in held.as_object_mut().unwrap().values_mut() {
            r.as_object_mut().unwrap().remove("callers");
        }
        std::fs::write(&store, held.to_string()).unwrap();
        let w = wakes(Some(store), now);
        assert_eq!(w.registrations(), vec![d.clone()], "it loads");
        assert!(!asks(&w));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_registration_whose_delegation_ended_is_not_restored() {
        let (key, device, now) = (KeyPair::generate(), KeyPair::generate(), 1_800_000_000);
        let (waker, d) = (key.did(), device.did());
        let dir = std::env::temp_dir().join(format!("dsip-waker-delegation-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("wake.json");
        let mut w = wakes(Some(store.clone()), now);
        w.register(&register(&device, &waker, now), &d, "did:web:alice.example", &waker, Some(now + 100), now).unwrap();
        assert_eq!(wakes(Some(store.clone()), now + 50).registrations(), vec![d], "restored while the delegation lasts");
        assert!(wakes(Some(store), now + 100).registrations().is_empty(), "not once it has ended");
        let _ = std::fs::remove_dir_all(dir);
    }
}
