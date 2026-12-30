//! The device's and the subscriber's sides of the Presence Profile: a device's own record kept fresh at its authority
//! ([`Publisher`]), and several devices' records combined into one identity's presence ([`combine`], [`Watch`]).
//!
//! Spec: P§4 (the combining rule: valid records and the authority's assertion as candidates, ranked `dnd` > `busy` >
//! `available` > `away` > `offline`, ties broken deterministically: a record before the assertion, a registered state
//! before an unknown one, code-point order), P§5 (an unknown state ranks and shows as
//! `available`, its token kept), P§12.4 (a subscriber's view of sealed records: one it cannot read takes no part).

use serde_json::{json, Value};

use dsip_core::registry::{effective_presence_state, PRESENCE_STATES};

/// The profile identifier a presence record names in `dsip.profiles`.
///
/// Spec: §9.4, P§3 (a record names `presence/0.1`, spec-gap 142), §11.2 (a receiver supporting none of the named
/// profiles refuses the payload).
pub const PROFILE: &str = "presence/0.1";

/// Whether `a` is an audience token: `[a-z][a-z0-9-]*`, at most 64 characters (the schemas check the same pattern).
///
/// Spec: P§6.
pub fn is_audience(a: &str) -> bool {
    dsip_core::is_presence_audience(a)
}

/// The identity's presence as P§4 combines it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Combined {
    /// The effective state: a `dsip-presence-state` registered value.
    pub state: String,
    /// The token that won, shown raw when unknown (P§5).
    pub token: String,
    /// `record`, `assertion` or `none`: where the winner came from. A client renders an assertion as the authority's
    /// claim (§9.3).
    pub source: &'static str,
}

/// P§4 rank of an effective state, highest first.
fn rank(state: &str) -> u8 {
    match state {
        "dnd" => 5,
        "busy" => 4,
        "available" => 3,
        "away" => 2,
        "reachable" => 1, // 2.0 (spec-gap 275)
        _ => 0,
    }
}

/// Combine the records a subscriber holds (each `{state, expires_at, device?}`) with the body's assertion at `now`.
///
/// Spec: P§4, P§5.
pub fn combine(records: &[Value], asserted: Option<&str>, now: i64) -> Combined {
    let mut candidates: Vec<(String, &'static str)> = records
        .iter()
        .filter(|r| r["expires_at"].as_i64().is_some_and(|e| e > now))
        .filter_map(|r| r["state"].as_str().map(|s| (s.to_string(), "record")))
        .collect();
    if asserted == Some("available") {
        candidates.push(("available".into(), "assertion"));
    }
    // highest rank, then a record before the assertion, a registered token before an unknown one, code-point order
    let best = candidates.into_iter().min_by(|(a, sa), (b, sb)| {
        let key = |t: &str, s: &str| {
            (std::cmp::Reverse(rank(effective_presence_state(t))), s != "record", !PRESENCE_STATES.contains(&t), t.to_string())
        };
        key(a, sa).cmp(&key(b, sb))
    });
    match best {
        None => Combined { state: "offline".into(), token: "offline".into(), source: "none" },
        Some((token, source)) => Combined { state: effective_presence_state(&token).into(), token, source },
    }
}

/// The identity's presence from a body's records, sealed ones (P§12) opened with the keys `keys` returns: a record
/// that cannot be read takes no part in combining, and its device is listed. Returns the combined presence and the
/// unreadable devices, sorted.
///
/// Spec: P§12.4, P§4.
pub fn view(records: &[Value], keys: impl Fn(&str) -> Option<[u8; 32]>, asserted: Option<&str>, now: i64) -> (Combined, Vec<String>) {
    use dsip_core::presence_seal::{open_record, RecordFields};
    let mut readable = Vec::new();
    let mut unreadable = std::collections::BTreeSet::new();
    for r in records {
        let state = match r["sealed_state"].as_str() {
            Some(sealed) => match RecordFields::of(r).map(|f| open_record(&f, sealed, &keys)) {
                Some(Ok(state)) => state,
                _ => {
                    unreadable.insert(r["device"].as_str().unwrap_or("").to_string());
                    continue;
                }
            },
            None => r["state"].as_str().unwrap_or("").to_string(),
        };
        readable.push(json!({"state": state, "expires_at": r["expires_at"]}));
    }
    (combine(&readable, asserted, now), unreadable.into_iter().collect())
}

fn unhex<const N: usize>(h: &Value) -> [u8; N] {
    let mut out = [0u8; N];
    let s = h.as_str().unwrap_or("");
    for (i, b) in out.iter_mut().enumerate() {
        *b = s.get(2 * i..2 * i + 2).and_then(|x| u8::from_str_radix(x, 16).ok()).unwrap_or(0);
    }
    out
}

fn hex32(h: &Value) -> [u8; 32] {
    unhex(h)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Run a `presence` vector: `input.check` `aggregate` (P§4), and `audience-tag`, `key`, `seal-record`, `open-record`,
/// `grant-keys-open`, `view` (P§12).
///
/// Spec: P§4, P§12.
pub fn run_vector(v: &Value) -> Value {
    use dsip_core::presence_seal as seal;
    let i = &v["input"];
    let now = v["context"]["now"].as_i64().unwrap_or(0);
    let keys = |kid: &str| i["keys"].get(kid).map(hex32);
    let reject = |code: &str| json!({"verdict": "reject", "code": code});
    match i["check"].as_str() {
        Some("aggregate") => {
            let records = i["records"].as_array().cloned().unwrap_or_default();
            let c = combine(&records, i["asserted"].as_str(), now);
            json!({"state": c.state, "token": c.token, "source": c.source})
        }
        Some("audience-tag") => {
            json!({"tag": seal::audience_tag(&hex32(&i["secret_hex"]), i["subject"].as_str().unwrap_or(""), i["label"].as_str().unwrap_or(""))})
        }
        Some("key") => json!({"key_hex": hex(&seal::key(&hex32(&i["secret_hex"]), i["subject"].as_str().unwrap_or(""), i["kid"].as_str().unwrap_or("")))}),
        Some("seal-record") => {
            let Some(f) = seal::RecordFields::of(&i["record"]) else { return json!({"error": "record fields"}) };
            json!({"sealed_state": seal::seal_record(&f, i["state"].as_str().unwrap_or(""), &hex32(&i["key_hex"]), &unhex(&i["nonce_hex"]))})
        }
        Some("open-record") => {
            let r = &i["record"];
            match seal::RecordFields::of(r).map(|f| seal::open_record(&f, r["sealed_state"].as_str().unwrap_or(""), keys)) {
                Some(Ok(state)) => json!({"verdict": "accept", "state": state}),
                Some(Err(e)) => reject(e.code()),
                None => json!({"error": "record fields"}),
            }
        }
        Some("grant-keys-open") => match seal::open_grant_keys(&i["grant"], &hex32(&i["recipient_secret_hex"])) {
            Ok(k) => json!({"verdict": "accept", "keys": k.iter().map(|(kid, k)| (kid.clone(), json!(hex(k)))).collect::<serde_json::Map<_, _>>()}),
            Err(e) => reject(e.code()),
        },
        Some("view") => {
            let records = i["records"].as_array().cloned().unwrap_or_default();
            let (c, unreadable) = view(&records, keys, i["asserted"].as_str(), now);
            json!({"state": c.state, "token": c.token, "source": c.source, "unreadable": unreadable})
        }
        other => json!({"error": format!("unknown presence check {other:?}")}),
    }
}

/// A device's own presence records, kept fresh at its authority: one with no audience and one per audience it shares
/// with, each signed by itself.
///
/// Clockless: the host calls [`Publisher::set`] (or [`Publisher::set_for`] for an audience) when the user picks a
/// state and [`Publisher::tick`] on its timer, until it returns `None`; it signs each payload returned with the
/// record's lifetime as its validity (`expires_at − issued_at`) and sends it to the authority. It reports an
/// authority's `error` with [`Publisher::refused_for`], naming the audience of the record refused (its `audience`).
///
/// Spec: P§3 (the record: `to` the authority, `subject` the identity, `device` the signer; `seq` must grow), P§6
/// (a record MAY carry `audience`; records, `seq` and the publish interval are per `(device, audience)`, a record
/// without one counting as an audience of its own), P§8 (lifetime 60–3,600 s, at least 5 s between two accepted
/// records of one device and audience; devices publish again before expiry).
/// Impl: `seq` is the larger of the last one plus one and the current time, as for reachability hints, so it keeps
/// growing across restarts; each record is published again at ⅔ of its lifetime, as hints are re-signed (DHT Hints
/// Profile §2); when several are due, the one with no audience goes first, then audiences in code-point order. Client
/// behaviour only: the authority's checks are what the vectors pin.
#[derive(Debug, Clone)]
pub struct Publisher {
    identity: String,
    device: String,
    authority: String,
    lifetime: i64,
    /// Whether its records are resting ones (P§13).
    resting: bool,
    /// By audience (`None`: the record with no audience); ordered, so ties go no-audience first.
    records: std::collections::BTreeMap<Option<String>, Published>,
}

/// How long a [`Publisher`] holds a record back after the last one: P§8's publish interval and a second's margin.
///
/// Impl: spec-gap 160.
pub const HOLD_BACK_S: i64 = crate::authority::PUBLISH_INTERVAL_S + 1;

/// How old a resting record is when a [`Publisher`] leaves the next one. Spec: P§13.3 (more than an hour).
pub const REST_RENEW_S: i64 = 3_601;

/// One record a [`Publisher`] keeps fresh.
#[derive(Debug, Clone)]
struct Published {
    state: String,
    seq: i64,
    last_sent: Option<i64>,
    due: Option<i64>,
}

impl Published {
    /// When it may next be sent: its own due time, held back by P§8's interval after the last one.
    ///
    /// Impl: the interval is measured between two records the authority accepted, on its clock (P§8), so the
    /// publisher waits [`HOLD_BACK_S`]: a record that crossed a second boundary in transit and a next one that did
    /// not would otherwise arrive 4 s apart and be refused `policy.rate-limited` (spec-gap 160).
    fn ready_at(&self) -> Option<i64> {
        let due = self.due?;
        Some(self.last_sent.map_or(due, |l| due.max(l + HOLD_BACK_S)))
    }
}

impl Publisher {
    /// A publisher for `device`, acting for `identity`, whose records go to `authority` (its relay's DID) with
    /// `lifetime` seconds of validity, clamped to P§8's bounds.
    pub fn new(identity: &str, device: &str, authority: &str, lifetime: i64) -> Publisher {
        Publisher {
            identity: identity.into(),
            device: device.into(),
            authority: authority.into(),
            lifetime: lifetime.clamp(crate::authority::RECORD_MIN_LIFETIME_S, dsip_core::PRESENCE_MAX_VALIDITY_S),
            resting: false,
            records: Default::default(),
        }
    }

    /// A publisher of `device`'s resting records: what is shown of it while it sleeps and can be woken for calls. They live
    /// a day, and each is left again once it is an hour old: at the next [`Publisher::tick`], so by a device that a push
    /// woke too. Only for an authority whose `hello` says that it keeps them (`presence.resting`).
    ///
    /// Spec: P§13.1, P§13.2, P§13.3 (2.0, spec-gap 275).
    pub fn resting(identity: &str, device: &str, authority: &str) -> Publisher {
        Publisher { lifetime: dsip_core::RESTING_MAX_VALIDITY_S, resting: true, ..Publisher::new(identity, device, authority, 0) }
    }

    /// The record lifetime the host signs with.
    pub fn lifetime(&self) -> i64 {
        self.lifetime
    }

    /// The state published with no audience, if any.
    pub fn state(&self) -> Option<&str> {
        self.state_for(None)
    }

    /// The state published for `audience` (`None`: no audience), if any.
    pub fn state_for(&self, audience: Option<&str>) -> Option<&str> {
        self.records.get(&audience.map(String::from)).map(|r| r.state.as_str())
    }

    /// Every audience published for, with its state; the record with no audience first.
    pub fn states(&self) -> impl Iterator<Item = (Option<&str>, &str)> {
        self.records.iter().map(|(a, r)| (a.as_deref(), r.state.as_str()))
    }

    /// A new authority (the device bound to another relay): every record goes there at once. Returns the first due;
    /// [`Publisher::tick`] returns the rest.
    ///
    /// A resting record outlasts the binding (P§13.2): bound again to the authority that has it, it stays as it is.
    pub fn rebind(&mut self, authority: &str, now: i64) -> Option<Value> {
        if self.resting && self.authority == authority {
            return self.tick(now);
        }
        self.authority = authority.into();
        for r in self.records.values_mut() {
            r.last_sent = None;
            r.due = Some(now);
        }
        self.tick(now)
    }

    /// The user picked `state` for the record with no audience (`None` stops publishing it). See [`Publisher::set_for`].
    pub fn set(&mut self, state: Option<&str>, now: i64) -> Option<Value> {
        self.set_for(None, state, now)
    }

    /// The user picked `state` for `audience` (`None` stops publishing that record; it then lapses at its
    /// `expires_at`). Returns the payload to sign now, or `None` when P§8's publish interval holds it back:
    /// [`Publisher::tick`] sends it then.
    ///
    /// Spec: P§6 (a token `[a-z][a-z0-9-]*` of at most 64 characters; the host checks it), P§8.
    pub fn set_for(&mut self, audience: Option<&str>, state: Option<&str>, now: i64) -> Option<Value> {
        let key = audience.map(String::from);
        match state {
            None => {
                self.records.remove(&key);
                None
            }
            Some(st) => {
                let r = self.records.entry(key.clone()).or_insert(Published { state: st.into(), seq: 0, last_sent: None, due: None });
                r.state = st.into();
                r.due = Some(now);
                self.send(&key, now)
            }
        }
    }

    /// The audiences' tags changed (old → new) with the identity's key agreement key: each record published for one
    /// goes on under its new tag, and goes out at the next [`Publisher::tick`]. The record under the old tag lapses at
    /// its `expires_at`.
    ///
    /// Spec: P§12.1, P§12.5 "A new key agreement key" (2.0, spec-gap 236). Impl: P§8's interval is per audience, so a
    /// tag the authority has no record for is not held back.
    pub fn rename(&mut self, tags: &std::collections::BTreeMap<String, String>, now: i64) {
        for (old, new) in tags {
            let Some(mut r) = self.records.remove(&Some(old.clone())) else { continue };
            (r.last_sent, r.due) = (None, Some(now));
            self.records.entry(Some(new.clone())).or_insert(r);
        }
    }

    /// A payload to sign at `now`, if one is due: call until `None`.
    pub fn tick(&mut self, now: i64) -> Option<Value> {
        let key = self.records.iter().find(|(_, r)| r.ready_at().is_some_and(|t| t <= now)).map(|(k, _)| k.clone())?;
        self.send(&key, now)
    }

    fn send(&mut self, key: &Option<String>, now: i64) -> Option<Value> {
        let (lifetime, resting) = (self.lifetime, self.resting);
        let r = self.records.get_mut(key)?;
        let ready = r.ready_at()?;
        if now < ready {
            // P§8: at least the publish interval between two records of this device and audience
            r.due = Some(ready);
            return None;
        }
        r.seq = (r.seq + 1).max(now);
        r.last_sent = Some(now);
        r.due = Some(now + if resting { REST_RENEW_S } else { lifetime * 2 / 3 });
        let mut p = json!({
            "dsip": {"core": "2.0", "min_core": "2.0", "profiles": [PROFILE], "extensions": [], "critical": []},
            "type": "presence", "to": self.authority, "subject": self.identity, "device": self.device,
            "state": r.state, "seq": r.seq,
        });
        if let Some(a) = key {
            p["audience"] = a.as_str().into();
        }
        if resting {
            p["dsip"]["profiles"] = json!([dsip_core::PRESENCE_RESTING_PROFILE]);
            p["resting"] = true.into();
        }
        Some(p)
    }

    /// When [`Publisher::tick`] next has something to send.
    pub fn next_deadline(&self) -> Option<i64> {
        self.records.values().filter_map(Published::ready_at).min()
    }

    /// The authority refused the last record with no audience. See [`Publisher::refused_for`].
    pub fn refused(&mut self, reason: &str, retry_after: Option<i64>, now: i64) {
        self.refused_for(None, reason, retry_after, now)
    }

    /// The authority refused the last record for `audience` with `reason` (P§9). `policy.rate-limited` is tried again
    /// after its `retry_after`; `presence.stale` again at once with a larger `seq`; anything else is not sent again
    /// until the user picks a state for it (P§9: the device publishes a corrected record).
    pub fn refused_for(&mut self, audience: Option<&str>, reason: &str, retry_after: Option<i64>, now: i64) {
        let Some(r) = self.records.get_mut(&audience.map(String::from)) else { return };
        match reason {
            // Impl: a second past `retry_after`, as for HOLD_BACK_S (spec-gap 160)
            "policy.rate-limited" => r.due = Some(now + retry_after.map_or(HOLD_BACK_S, |s| s + 1)),
            "presence.stale" => {
                r.seq += 1;
                r.last_sent = None;
                r.due = Some(now);
            }
            _ => r.due = None,
        }
    }
}

/// What a subscriber holds of one identity's presence, from its authority's `notify` bodies.
///
/// Spec: §9.3 (notifies apply in `seq` order; `terminated` ends the subscription), P§3 (the body: the assertion and
/// each held record as the signed envelope, which the subscriber verifies itself), P§4 (records combined by the
/// subscriber), §9.3 (an assertion is rendered as the authority's claim).
#[derive(Debug, Clone, Default)]
pub struct Watch {
    target: String,
    seq: Option<i64>,
    asserted: Option<String>,
    records: Vec<Value>,
    terminated: bool,
    notified: bool,
}

impl Watch {
    /// A watch on `target`'s presence.
    pub fn new(target: &str) -> Watch {
        Watch { target: target.into(), ..Default::default() }
    }

    /// The identity watched.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Whether the subscription has ended.
    pub fn terminated(&self) -> bool {
        self.terminated
    }

    /// Whether a `notify` was applied: until then the authority has not admitted the subscription, and nothing is
    /// known of the target's presence (§9.3).
    pub fn notified(&self) -> bool {
        self.notified
    }

    /// Apply a verified `notify` payload. Each carried record's signed `frame` goes through `verify`, which returns the
    /// record's verified payload and the identity its signer acts for (§7.4), or `None`. A record is kept only when it
    /// verifies, is a `presence` record, names this target as `subject`, is signed by the identity it names, and names
    /// its signer as `device` (P§3). Returns whether the notify was applied (a stale `seq` is ignored, §9.3).
    pub fn notify(&mut self, payload: &Value, mut verify: impl FnMut(&str) -> Option<(Value, String)>) -> bool {
        let seq = payload["seq"].as_i64();
        if let (Some(have), Some(got)) = (self.seq, seq) {
            if got <= have {
                return false;
            }
        }
        self.seq = seq.or(self.seq);
        self.notified = true;
        if payload["state"] == "terminated" {
            self.terminated = true;
        }
        let body = &payload["body"];
        if body["event"] != "presence" {
            return true;
        }
        self.asserted = body["state"].as_str().map(String::from);
        self.records = body["records"]
            .as_array()
            .map(|rs| {
                rs.iter()
                    .filter_map(|r| r["frame"].as_str())
                    .filter_map(&mut verify)
                    .filter(|(p, identity)| {
                        p["type"] == "presence" && p["subject"] == self.target.as_str() && identity == &self.target && p["device"] == p["from"]
                    })
                    .map(|(p, _)| {
                        let mut r = json!({"device": p["device"], "seq": p["seq"], "expires_at": p["expires_at"]});
                        // P§12.2: a sealed record keeps what opening it needs, the AAD's fields among them
                        for k in ["state", "subject", "audience", "kid", "sealed_state", "from", "type"] {
                            if let Some(v) = p.get(k) {
                                r[k] = v.clone();
                            }
                        }
                        r
                    })
                    .collect()
            })
            .unwrap_or_default();
        true
    }

    /// The identity's presence at `now` (P§4). A sealed record takes no part: see [`Watch::view`].
    pub fn combined(&self, now: i64) -> Combined {
        combine(&self.records, self.asserted.as_deref(), now)
    }

    /// The identity's presence at `now`, sealed records opened with the keys `keys` returns for a `kid`, and the
    /// devices whose records could not be read (P§12.4).
    pub fn view(&self, now: i64, keys: impl Fn(&str) -> Option<[u8; 32]>) -> (Combined, Vec<String>) {
        view(&self.records, keys, self.asserted.as_deref(), now)
    }

    /// The verified records held, each `{device, seq, expires_at}` with `state`, or with `kid` and `sealed_state` when
    /// sealed (and the record's `type`, `from`, `subject` and `audience`, if any).
    pub fn records(&self) -> &[Value] {
        &self.records
    }
}
