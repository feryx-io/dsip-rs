//! `dsip-wake` — the rules of the DSIP Wake Profile (draft `wake/0.1`, `v1.0/dsip-wake-profile-v1.0-draft.md`, cited
//! `W§n`). Pure: no network, no push provider. A relay and a mailbox use [`Waker`] and [`check_register`]; a push
//! gateway uses [`check_enrol`], [`check_wake`] and [`check_revoke`]; a woken app uses [`open_hint`].
//!
//! Spec: sections owned by this crate — W§3 (enrolment at the gateway — [`check_enrol`]), W§4 (the registration
//! credential, `wake-register`, when a registration ends — [`verify_registration`], [`check_register`], [`Waker`]),
//! W§5 (when a waker wakes, whose call it wakes for — [`caller_admitted`] —, the gateway's checks and what it forwards,
//! and the end of a waker's permission there — [`Waker`], [`check_wake`], [`check_revoke`]), W§6 (the sealed
//! hint — [`seal_hint`], [`open_hint`]), W§7 (timers), W§8 (reason tokens).
//!
//! Every rule is pinned by `impl/vectors/wake/`; the Python reference is `impl/tools/dsipvec/wake.py`.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod schemas;

use std::collections::{BTreeMap, BTreeSet};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{self, Context, Envelope};
use dsip_core::{b64, hpke, wire};
use serde_json::{json, Map, Value};

pub use schemas::schema_ok;

/// The profile token every message of this profile names in `dsip.profiles`. Spec: W§2
pub const PROFILE: &str = "wake/0.1";
/// The longest registration, `expires_at` − `issued_at`. Spec: W§7 (W-Registration)
pub const W_REGISTRATION_S: i64 = 2_592_000;
/// A mailbox's minimum gap between `message` wakes to one device. Spec: W§7 (W-Coalesce)
pub const W_COALESCE_S: i64 = 60;
/// How long a `call-ended` wake is worth delivering. Spec: W§7 (W-Call-Ended)
pub const W_CALL_ENDED_S: i64 = 60;
/// How far ahead a registration's `issued_at` may be: the replay window (§12.9). Spec: W§4.2 step 3
pub const FUTURE_S: i64 = 300;
/// How long a gateway keeps a `wake-revoke`: W-Registration, and the 300 s a registration may be issued ahead, so that none
/// signed before the revocation outlives it. Spec: W§5.3 (2.0, spec-gap 243)
pub const REVOCATION_S: i64 = W_REGISTRATION_S + FUTURE_S;
/// `wake-register` `callers`: the device is woken for every held invite and stored item, as when it says nothing.
/// Spec: W§4.2 (registry `dsip-wake-callers`; 2.0, spec-gap 242)
pub const CALLERS_ANY: &str = "any";
/// `wake-register` `callers`: the device is woken only for what its identity asked for ([`caller_admitted`]).
/// Spec: W§4.2, W§5.1 "Whose call" (registry `dsip-wake-callers`; 2.0, spec-gap 242)
pub const CALLERS_GRANTED: &str = "granted";
/// The sealed hint's HPKE suite, M§6.9's. Spec: W§6
pub const HINT_ALG: &str = hpke::ALG;
/// The sealed hint's HPKE `info`. Spec: W§6
pub const HINT_INFO: &[u8] = b"dsip wake hint v1";
/// The sealed hint's plaintext length, padded with spaces. Spec: W§6
pub const HINT_BYTES: usize = 256;

/// A refusal: the code the vectors compare, and the W§8.1 reason token when the refusal carries one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// The condition (`registration-invalid`, `schema-invalid`, …).
    pub code: &'static str,
    /// The reason token sent in a core `error` (`wake.registration-invalid`), when there is one.
    pub reason: Option<&'static str>,
}

impl Refusal {
    const fn token(reason: &'static str, code: &'static str) -> Refusal {
        Refusal {
            code,
            reason: Some(reason),
        }
    }
    const fn plain(code: &'static str) -> Refusal {
        Refusal { code, reason: None }
    }

    /// The vector form: `{"verdict": "reject", "code", "reason"?}`.
    pub fn to_json(self) -> Value {
        let mut out = json!({"verdict": "reject", "code": self.code});
        if let Some(r) = self.reason {
            out["reason"] = json!(r);
        }
        out
    }
}

/// The payload is not valid against its schema.
pub const SCHEMA_INVALID: Refusal = Refusal::plain("schema-invalid");
/// Spec: W§8.1 `wake.registration-invalid`.
pub const REGISTRATION_INVALID: Refusal =
    Refusal::token("wake.registration-invalid", "registration-invalid");
/// Spec: W§8.1 `wake.waker-mismatch`.
pub const WAKER_MISMATCH: Refusal = Refusal::token("wake.waker-mismatch", "waker-mismatch");
/// Spec: W§8.1 `wake.gateway-unknown`.
pub const GATEWAY_UNKNOWN: Refusal = Refusal::token("wake.gateway-unknown", "gateway-unknown");
/// Spec: W§8.1 `wake.unsupported-app`.
pub const UNSUPPORTED_APP: Refusal = Refusal::token("wake.unsupported-app", "unsupported-app");
/// Spec: W§8.1 `wake.not-authorized`.
pub const NOT_AUTHORIZED: Refusal = Refusal::token("wake.not-authorized", "not-authorized");
/// The device revoked the waker at this gateway. Spec: W§5.3 step 2 (2.0, spec-gap 243), W§8.1 `wake.registration-ended`.
pub const REGISTRATION_ENDED: Refusal = Refusal::token("wake.registration-ended", "registration-ended");
/// Spec: W§8.1 `wake.expired`.
pub const EXPIRED: Refusal = Refusal::token("wake.expired", "expired");

fn i64_of(v: &Value, k: &str) -> i64 {
    v[k].as_i64().unwrap_or(0)
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

/// How far ahead a scheduled hint's `issued_at` may be. Spec: W§7 (W-Schedule)
pub const W_SCHEDULE_S: i64 = 604_800;
/// The most scheduled hints a waker holds for one device. Spec: W§4.5
pub const SCHEDULE_MAX: usize = 256;
/// The most scheduled hints in one `hint-schedule`. Spec: W§4.5
pub const SCHEDULE_MESSAGE_MAX: usize = 64;
/// A scheduled hint does not verify, is not the device's identity's, or is out of order. Spec: W§4.5, W§8.1
pub const SCHEDULE_INVALID: Refusal =
    Refusal::token("wake.schedule-invalid", "schedule-invalid");
/// A scheduled hint is too far ahead, or the device would hold too many. Spec: W§4.5, W§8.1
pub const SCHEDULE_TOO_LONG: Refusal =
    Refusal::token("wake.schedule-too-long", "schedule-too-long");

/// One scheduled hint as a waker keeps it: the times it is published by, and the frame it publishes.
///
/// Spec: W§4.5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledHint {
    /// The hint's `seq` (§8.3): what a waker holds it by.
    pub seq: i64,
    /// When it is published.
    pub issued_at: i64,
    /// When it is of no more use.
    pub expires_at: i64,
    /// The hint, as it is published (Hints Profile §3: the envelope's text frame).
    pub frame: String,
}

impl ScheduledHint {
    /// `{seq, issued_at, expires_at}`, as the vectors and a waker's store spell an entry.
    pub fn to_json(&self) -> Value {
        json!({"seq": self.seq, "issued_at": self.issued_at, "expires_at": self.expires_at})
    }
}

/// Verify one scheduled hint: its payload parses as stage 6 parses a payload to an object with an integer
/// `issued_at`, and the envelope is then accepted as a hint (Hints Profile §4 steps 1–2) with the clock at that
/// `issued_at`, nothing seen and no existing record, against `bundles`: the credential bundles the waker holds for
/// the device and the one the message carries. `ctx` gives the documents, key records, delegations and revocations;
/// its clock is not used. Returns the hint and its subject.
///
/// Spec: W§4.5 check 1.
pub fn scheduled_hint(hint: &Value, ctx: &Context, bundles: &[Vec<u8>]) -> Option<(ScheduledHint, String)> {
    let env = Envelope::from_value(hint).ok()?;
    let raw = b64::decode(&env.payload)?;
    let p = wire::parse_payload(&raw, false).ok()?;
    let at = p.as_object()?.get("issued_at")?;
    let at = (at.is_i64() || at.is_u64()).then(|| at.as_i64()).flatten()?;
    let then = Context {
        now: at,
        resolver: ctx.resolver,
        delegations: ctx.delegations.clone(),
        seen_ids: Default::default(),
        seen: None,
        supported: ctx.supported.clone(),
        revocations: ctx.revocations.clone(),
        key_records: ctx.key_records.clone(),
        addressed_as: None,
        router: false,
        delegation_lifetime: ctx.delegation_lifetime.clone(),
    };
    let frame = env.frame();
    // Hints Profile §4 step 2 (2.0, spec-gap 232): with the revocations of every bundle held for the device
    let h = dsip_dht::record::evaluate_held(&frame, &then, None, bundles).hint?;
    Some((
        ScheduledHint {
            seq: h.seq,
            issued_at: h.issued_at,
            expires_at: h.expires_at,
            frame,
        },
        h.subject,
    ))
}

/// What a `hint-schedule` asks of a waker ([`check_schedule`]).
///
/// Spec: W§4.5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    /// Drop what the device holds first.
    pub replace: bool,
    /// The hints to keep, in the message's order.
    pub entries: Vec<ScheduledHint>,
    /// The credential bundle the message carried, checked: the waker keeps it with the schedule and publishes it
    /// with the hints that name it (2.0, spec-gap 205).
    pub credentials: Option<Vec<u8>>,
}

/// A waker's checks on a verified `hint-schedule`, in the order W§4.5 gives: every hint verifies at its own
/// `issued_at` and is `identity`'s (the identity the device is bound for), the hints are in rising `seq` and
/// `issued_at` order, none is more than [`W_SCHEDULE_S`] after `ctx.now`, and with `held` (what the device holds
/// already, not counted with `replace`) the device holds at most [`SCHEDULE_MAX`]. A bundle the message carries in
/// `credentials` is checked first, as the Hints Profile §2.1 requires, for `identity`; a hint that names a bundle
/// neither held (`bundles`) nor carried does not verify.
///
/// Spec: W§4.5.
pub fn check_schedule(
    schedule: &Value,
    identity: &str,
    held: usize,
    ctx: &Context,
    bundles: &[Vec<u8>],
) -> Result<Schedule, Refusal> {
    if !schema_ok("hint-schedule", schedule) {
        return Err(SCHEDULE_SCHEMA_INVALID);
    }
    let mut bundles = bundles.to_vec();
    let credentials = schedule.get("credentials").and_then(Value::as_str).map(|c| c.as_bytes().to_vec());
    if let Some(c) = &credentials {
        dsip_dht::record::check_bundle(c, identity, ctx).map_err(|_| SCHEDULE_INVALID)?;
        bundles.push(c.clone());
    }
    let mut entries: Vec<ScheduledHint> = vec![];
    for hint in schedule["hints"].as_array().into_iter().flatten() {
        // W§4.5 checks 1 and 2, a hint at a time
        let (h, subject) = scheduled_hint(hint, ctx, &bundles).ok_or(SCHEDULE_INVALID)?;
        if subject != identity {
            return Err(SCHEDULE_INVALID);
        }
        if entries
            .last()
            .is_some_and(|l| !(h.seq > l.seq && h.issued_at > l.issued_at))
        {
            return Err(SCHEDULE_INVALID);
        }
        entries.push(h);
    }
    let replace = schedule["replace"] == json!(true);
    // W§4.5 check 3
    if entries.iter().any(|e| e.issued_at > ctx.now + W_SCHEDULE_S)
        || entries.len() + if replace { 0 } else { held } > SCHEDULE_MAX
    {
        return Err(SCHEDULE_TOO_LONG);
    }
    Ok(Schedule { replace, entries, credentials })
}

const SCHEDULE_SCHEMA_INVALID: Refusal = SCHEMA_INVALID;

/// A waker's scheduled hints: held per device by `seq`, each published when its `issued_at` has come.
///
/// Spec: W§4.5 ("Publishing", "When a schedule ends").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Schedules {
    held: std::collections::BTreeMap<String, std::collections::BTreeMap<i64, ScheduledHint>>,
}

impl Schedules {
    /// No schedules.
    pub fn new() -> Schedules {
        Schedules::default()
    }

    /// Keep `schedule` for `device`: with `replace` what it holds is dropped first, and a hint with a `seq` it holds
    /// replaces that one. Spec: W§4.5
    pub fn keep(&mut self, device: &str, schedule: Schedule) {
        if schedule.replace {
            self.held.remove(device);
        }
        if schedule.entries.is_empty() {
            return;
        }
        let of = self.held.entry(device.to_string()).or_default();
        for e in schedule.entries {
            of.insert(e.seq, e);
        }
    }

    /// Drop `device`'s schedule: its delegation was revoked, or the waker forgets it. Spec: W§4.5
    pub fn drop_device(&mut self, device: &str) -> bool {
        self.held.remove(device).is_some()
    }

    /// The hints to publish at `at`, in code point order of their devices: of each device's hints whose `issued_at`
    /// has come, the one with the highest `seq`, unless it has expired. Every hint whose time has come is dropped,
    /// published or not. Spec: W§4.5 ("Publishing")
    pub fn due(&mut self, at: i64) -> Vec<(String, ScheduledHint)> {
        let mut out = vec![];
        for (device, of) in self.held.iter_mut() {
            let due: Vec<i64> = of
                .values()
                .filter(|e| e.issued_at <= at)
                .map(|e| e.seq)
                .collect();
            let top = due.iter().max().and_then(|s| of.get(s)).cloned();
            for s in &due {
                of.remove(s);
            }
            if let Some(top) = top.filter(|t| t.expires_at > at) {
                out.push((device.clone(), top));
            }
        }
        self.held.retain(|_, of| !of.is_empty());
        out
    }

    /// How many hints `device` holds.
    pub fn held(&self, device: &str) -> usize {
        self.held.get(device).map_or(0, |of| of.len())
    }

    /// Each device with hints, and how many, in code point order.
    pub fn counts(&self) -> Vec<(String, usize)> {
        self.held.iter().map(|(d, of)| (d.clone(), of.len())).collect()
    }

    /// Every held hint's frame with its device, in no particular order: for a waker to see which credential bundles
    /// its hints still name. Spec: W§4.5
    pub fn frames(&self) -> Vec<(&str, &str)> {
        self.held.iter().flat_map(|(d, of)| of.values().map(move |e| (d.as_str(), e.frame.as_str()))).collect()
    }

    /// When the next hint is due, if any is held.
    pub fn next_due(&self) -> Option<i64> {
        self.held
            .values()
            .flat_map(|of| of.values().map(|e| e.issued_at))
            .min()
    }

    /// The schedules as JSON, for a waker to keep across a restart: `{device: [{seq, issued_at, expires_at, frame}]}`.
    pub fn to_json(&self) -> Value {
        Value::Object(
            self.held
                .iter()
                .map(|(d, of)| {
                    let hints: Vec<Value> = of
                        .values()
                        .map(|e| {
                            let mut v = e.to_json();
                            v["frame"] = json!(e.frame);
                            v
                        })
                        .collect();
                    (d.clone(), Value::Array(hints))
                })
                .collect(),
        )
    }

    /// The schedules [`Schedules::to_json`] wrote; what does not read is left out.
    pub fn from_json(v: &Value) -> Schedules {
        let mut s = Schedules::new();
        for (device, hints) in v.as_object().into_iter().flatten() {
            for h in hints.as_array().into_iter().flatten() {
                let (Some(seq), Some(issued_at), Some(expires_at), Some(frame)) = (
                    h["seq"].as_i64(),
                    h["issued_at"].as_i64(),
                    h["expires_at"].as_i64(),
                    h["frame"].as_str(),
                ) else {
                    continue;
                };
                s.held.entry(device.clone()).or_default().insert(
                    seq,
                    ScheduledHint {
                        seq,
                        issued_at,
                        expires_at,
                        frame: frame.to_string(),
                    },
                );
            }
        }
        s
    }
}

/// A `hint-schedule` payload: `hints` (envelope objects) for `waker` to publish at their times, dropping what it holds
/// for the device first with `replace`. At most [`SCHEDULE_MESSAGE_MAX`] hints, and the §13.2 frame cap, a message.
/// `credentials` is the credential bundle the hints name, as its bytes' text (Hints Profile §2.1): the waker keeps
/// it with the schedule, so a message whose hints name a bundle the waker already holds for the device needs none.
///
/// Spec: W§4.5.
pub fn schedule_message(device: &str, waker: &str, hints: &[Value], replace: bool, credentials: Option<&str>, now: i64) -> Value {
    let mut fields = json!({"hints": hints});
    if let Some(c) = credentials {
        fields["credentials"] = json!(c);
    }
    if replace {
        fields["replace"] = json!(true);
    }
    message("hint-schedule", device, waker, now, fields)
}

/// `hints` (scheduled hints in the order of their times) as the `hints` of as many `hint-schedule` messages as they
/// need: at most [`SCHEDULE_MESSAGE_MAX`] a message, and a frame inside the §13.2 cap (the envelope's own base64,
/// its signature and its header, which presents the device's delegation and key record, add to the payload). No
/// hints is one empty message: with `replace`, it ends the schedule. `credentials` is the bundle the first message
/// carries ([`schedule_message`]), whose size counts against that message.
///
/// Spec: W§4.5 — about 26 hints fit a message with their bundle and 30 without.
/// Impl: a payload budget of 150,000 bytes a message: base64 makes it 200,000 of the 524,288, and beside it is the
/// header (about 24,000 with a delegation that names an `mls_key` and two key records) and the signature.
pub fn schedule_batches(hints: &[Envelope], credentials: Option<&str>) -> Vec<Vec<Value>> {
    const BUDGET: usize = 150_000;
    let mut batches: Vec<Vec<Value>> = vec![vec![]];
    // a JSON string of the bundle's text: its quotes are escaped
    let mut size = credentials.map_or(0, |c| json!(c).to_string().len());
    for h in hints {
        let v = json!({"protected": h.protected, "payload": h.payload, "signature": h.signature});
        let n = v.to_string().len();
        let last = batches.last_mut().expect("one batch");
        if !last.is_empty() && (last.len() >= SCHEDULE_MESSAGE_MAX || size + n > BUDGET) {
            batches.push(vec![]);
            size = 0;
        }
        size += n;
        batches.last_mut().expect("one batch").push(v);
    }
    batches
}

/// Verify a registration credential: stages 2–6 of the pipeline with no core-field check, no replay window and no
/// dedup; its payload valid against `wake-registration`; signed by a key of its `key`. Returns the payload.
///
/// Spec: W§4.1, W§4.2 step 1, §7.4 (the delegation's form; a credential is verified by its signature, not by a
/// delivery window).
pub fn verify_registration(registration: &Value, now: i64) -> Option<Value> {
    let env = Envelope::from_value(registration).ok()?;
    let resolver = StaticResolver::from_json_map(&Value::Null);
    let ver = envelope::verify_raw(&env, &Context::new(now, &resolver), false).ok()?;
    let p = ver.payload;
    (schema_ok("wake-registration", &p) && ver.signer_did == str_of(&p, "key")).then_some(p)
}

/// The gateway's reading of a verified `wake-enrol`: `{key, provider, app, token, environment?}`. `apps` are the
/// `(provider, app)` pairs it pushes for.
///
/// Spec: W§3.
pub fn check_enrol(enrol: &Value, apps: &[(String, String)]) -> Result<Value, Refusal> {
    if !schema_ok("wake-enrol", enrol) {
        return Err(SCHEMA_INVALID);
    }
    let (provider, app) = (str_of(enrol, "provider"), str_of(enrol, "app"));
    if !apps.iter().any(|(p, a)| p == provider && a == app) {
        return Err(UNSUPPORTED_APP);
    }
    let mut out =
        json!({"key": enrol["from"], "provider": provider, "app": app, "token": enrol["token"]});
    if provider == "apns" {
        // Spec: W§3 — `environment` is APNs only, `production` by default.
        out["environment"] = json!(enrol["environment"].as_str().unwrap_or("production"));
    }
    Ok(out)
}

/// Whether a registration's times are ones a waker and a gateway take at `now`: `issued_at` < `expires_at` ≤
/// `issued_at` + W-Registration, `expires_at` after `now`, and `issued_at` at most 300 s ahead.
///
/// Spec: W§4.2 step 3, W§5.3 step 1 (2.0, spec-gap 243: the gateway asks the same).
fn registration_times_ok(r: &Value, now: i64) -> bool {
    let (issued, expires) = (i64_of(r, "issued_at"), i64_of(r, "expires_at"));
    issued < expires && expires.saturating_sub(issued) <= W_REGISTRATION_S && expires > now && issued <= now + FUTURE_S
}

/// What a waker accepted from a `wake-register`. Spec: W§4.2
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Registered {
    /// The device's registration, to keep: `{device, key, gateway, handle, expires_at, kinds?, seal_key?, callers?}`.
    Registration(Value),
    /// `remove: true`: the device's registration ends.
    Removed,
}

/// A waker's checks on a verified `wake-register` from `device`, in the order W§4.2 gives. `gateways`, when given,
/// are the gateways it will use; `None` admits any.
///
/// Spec: W§4.2.
pub fn check_register(
    register: &Value,
    device: &str,
    waker: &str,
    now: i64,
    gateways: Option<&[String]>,
) -> Result<Registered, Refusal> {
    if !schema_ok("wake-register", register) {
        return Err(SCHEMA_INVALID);
    }
    if register["remove"] == json!(true) {
        return Ok(Registered::Removed);
    }
    let r = verify_registration(&register["registration"], now).ok_or(REGISTRATION_INVALID)?;
    if str_of(&r, "waker") != waker {
        return Err(WAKER_MISMATCH);
    }
    if !registration_times_ok(&r, now) {
        return Err(REGISTRATION_INVALID);
    }
    if gateways.is_some_and(|g| !g.iter().any(|x| x == str_of(&r, "gateway"))) {
        return Err(GATEWAY_UNKNOWN);
    }
    let mut out = json!({"device": device, "key": r["key"], "gateway": r["gateway"], "handle": r["handle"], "expires_at": r["expires_at"]});
    if let Some(kinds) = register["kinds"].as_array() {
        let set: BTreeSet<&str> = kinds.iter().filter_map(Value::as_str).collect();
        out["kinds"] = json!(set);
    }
    if let Some(k) = register.get("seal_key") {
        out["seal_key"] = k.clone();
    }
    if let Some(c) = register.get("callers") {
        out["callers"] = c.clone(); // W§4.2 (2.0, spec-gap 242): kept as it was sent, known or not
    }
    Ok(Registered::Registration(out))
}

/// What a gateway knows of a handle it issued. Spec: W§3
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handle {
    /// The wake key's `did:dsip`.
    pub key: String,
    /// `apns` or `fcm`.
    pub provider: String,
    /// The APNs topic or the FCM project.
    pub app: String,
    /// The platform token.
    pub token: String,
    /// APNs only: `production` or `sandbox`.
    pub environment: Option<String>,
}

/// The gateway's checks on a verified `wake` from `signer`, and the push it forwards: `{provider, app, token, class,
/// deliver_by, data, environment?}`. `handles` reads a handle the gateway issued. `revoked` gives the `until` of the
/// [`Revocation`] the gateway holds for a handle and exactly that waker, `None` standing for every waker.
///
/// Spec: W§5.3 (steps 1–3; 2.0, spec-gap 243: the registration's times, and a revoked waker).
pub fn check_wake(
    wake: &Value,
    signer: &str,
    gateway: &str,
    now: i64,
    handles: impl Fn(&str) -> Option<Handle>,
    revoked: impl Fn(&str, Option<&str>) -> Option<i64>,
) -> Result<Value, Refusal> {
    if !schema_ok("wake", wake) {
        return Err(SCHEMA_INVALID);
    }
    let r = verify_registration(&wake["registration"], now).ok_or(NOT_AUTHORIZED)?;
    let handle = str_of(&r, "handle");
    let h = handles(handle).ok_or(NOT_AUTHORIZED)?;
    if str_of(&r, "key") != h.key
        || str_of(&r, "waker") != signer
        || str_of(&r, "gateway") != gateway
        || !registration_times_ok(&r, now)
    {
        return Err(NOT_AUTHORIZED);
    }
    // Spec: W§5.3 step 2 — when the registration was signed plays no part.
    if [None, Some(signer)].into_iter().any(|w| revoked(handle, w).is_some_and(|until| until > now)) {
        return Err(REGISTRATION_ENDED);
    }
    if i64_of(wake, "deliver_by") <= now {
        return Err(EXPIRED);
    }
    let kind = str_of(wake, "kind");
    let mut data = json!({"kind": kind, "waker": signer});
    for k in ["session", "sealed"] {
        if let Some(x) = wake.get(k) {
            data[k] = x.clone();
        }
    }
    // Spec: W§5.3, W§8.2 — `call` and `call-ended` are the call class; any other kind, unknown ones included, is
    // `message`.
    let class = if matches!(kind, "call" | "call-ended") {
        "call"
    } else {
        "message"
    };
    let mut out = json!({"provider": h.provider, "app": h.app, "token": h.token, "class": class,
                         "deliver_by": wake["deliver_by"], "data": {"dsip-wake": data}});
    if h.provider == "apns" {
        out["environment"] = json!(h.environment.as_deref().unwrap_or("production"));
    }
    Ok(out)
}

/// A waker's permission to wake a handle, ended at the gateway by the device: what the gateway keeps of a
/// `wake-revoke`, across a restart too.
///
/// Spec: W§5.3 (2.0, spec-gap 243).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    /// The handle.
    pub handle: String,
    /// The waker whose permission ended; `None`: every waker's.
    pub waker: Option<String>,
    /// The first instant it no longer refuses: [`REVOCATION_S`] after the gateway received it.
    pub until: i64,
}

impl Revocation {
    /// The vector form: `{handle, waker, until}`.
    pub fn to_json(&self) -> Value {
        json!({"handle": self.handle, "waker": self.waker, "until": self.until})
    }
}

/// The gateway's checks on a verified `wake-revoke` it received at `now`, and the revocation it keeps. `handles` reads a
/// handle the gateway issued.
///
/// Spec: W§5.3 (2.0, spec-gap 243).
pub fn check_revoke(revoke: &Value, now: i64, handles: impl Fn(&str) -> Option<Handle>) -> Result<Revocation, Refusal> {
    if !schema_ok("wake-revoke", revoke) {
        return Err(SCHEMA_INVALID);
    }
    let handle = str_of(revoke, "handle");
    if handles(handle).is_none_or(|h| h.key != str_of(revoke, "from")) {
        return Err(NOT_AUTHORIZED);
    }
    Ok(Revocation { handle: handle.to_string(), waker: revoke["waker"].as_str().map(String::from), until: now + REVOCATION_S })
}

/// Seal a `call` wake's hint to a registration's `seal_key` (an X-Wing key): `{alg, enc, ct}`, or `None` when the
/// hint would exceed 256 bytes or `seal_key` is not an X-Wing key (it is then not sent). `ephemeral` is the HPKE
/// encapsulation randomness, fresh for every hint.
///
/// Spec: W§6.
pub fn seal_hint(
    seal_key: &[u8],
    session: &str,
    from: &str,
    on_behalf_of: Option<&str>,
    ephemeral: &[u8; 64],
) -> Option<Value> {
    let mut hint = Map::new();
    hint.insert("from".into(), json!(from));
    if let Some(o) = on_behalf_of {
        hint.insert("on_behalf_of".into(), json!(o));
    }
    let mut pt = serde_json::to_vec(&Value::Object(hint)).ok()?;
    if pt.len() > HINT_BYTES {
        return None;
    }
    pt.resize(HINT_BYTES, b' ');
    let (enc, ct) = hpke::hpke_seal(seal_key, HINT_INFO, session.as_bytes(), &pt, ephemeral)?;
    Some(json!({"alg": HINT_ALG, "enc": b64::encode(&enc), "ct": b64::encode(&ct)}))
}

/// A woken device opens a `call` wake's sealed hint with its seal secret: the hint `{from, on_behalf_of?}`, or why it
/// cannot be read (`sealed-alg-unsupported`, `sealed-open-failed`, `sealed-plaintext-invalid`).
///
/// Spec: W§6. The hint is the relay's claim: never the caller's identity until the invite verifies.
pub fn open_hint(sealed: &Value, session: &str, secret: &[u8; 32]) -> Result<Value, &'static str> {
    if sealed["alg"] != HINT_ALG {
        return Err("sealed-alg-unsupported");
    }
    let enc = b64::decode(str_of(sealed, "enc")).ok_or("sealed-open-failed")?;
    let ct = b64::decode(str_of(sealed, "ct")).ok_or("sealed-open-failed")?;
    let pt = hpke::hpke_open(&enc, secret, HINT_INFO, session.as_bytes(), &ct)
        .ok_or("sealed-open-failed")?;
    if pt.len() != HINT_BYTES {
        return Err("sealed-plaintext-invalid");
    }
    let end = pt.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
    let hint = wire::parse_payload(&pt[..end], false).map_err(|_| "sealed-plaintext-invalid")?;
    if !schema_ok("wake-hint", &hint) {
        return Err("sealed-plaintext-invalid");
    }
    Ok(hint)
}

/// The `dsip` version block every message of this profile carries. Spec: W§2
pub fn version() -> Value {
    json!({"core": "2.0", "min_core": "2.0", "profiles": [PROFILE], "extensions": [], "critical": []})
}

fn message(msg_type: &str, from: &str, to: &str, now: i64, fields: Value) -> Value {
    let mut p = json!({"dsip": version(), "type": msg_type, "id": dsip_core::ulid::Ulid::generate().as_str(), "from": from, "to": to});
    if let Value::Object(f) = fields {
        for (k, v) in f {
            p[k] = v;
        }
    }
    p["issued_at"] = json!(now);
    p["expires_at"] = json!(now + 30);
    p
}

/// A `wake-enrol` payload from the wake key `from` (its `did:dsip`) to `gateway`. Spec: W§3
pub fn enrol_message(from: &str, gateway: &str, provider: &str, app: &str, token: &str, environment: Option<&str>, now: i64) -> Value {
    let mut f = json!({"provider": provider, "app": app, "token": token});
    if let Some(e) = environment {
        f["environment"] = json!(e);
    }
    message("wake-enrol", from, gateway, now, f)
}

/// A `wake-revoke` payload from the wake key `from` to `gateway`, which issued it `handle`: it ends the permission of
/// `waker`, or of every waker of the handle with `None`. Spec: W§5.3 (2.0, spec-gap 243)
pub fn revoke_message(from: &str, gateway: &str, handle: &str, waker: Option<&str>, now: i64) -> Value {
    let mut f = json!({"handle": handle});
    if let Some(w) = waker {
        f["waker"] = json!(w);
    }
    message("wake-revoke", from, gateway, now, f)
}

/// A `wake-accepted` payload answering `in_reply_to`, with the `handle` when it answers an enrolment. Spec: W§3,
/// W§4.2, W§5.3
pub fn accepted_message(from: &str, to: &str, in_reply_to: &str, handle: Option<&str>, now: i64) -> Value {
    let mut f = json!({"in_reply_to": in_reply_to});
    if let Some(h) = handle {
        f["handle"] = json!(h);
    }
    message("wake-accepted", from, to, now, f)
}

/// A `WakeRegistration` credential payload: `waker` may ask `gateway` to wake `handle` until `expires_at`. Signed by
/// the wake key `key`. Spec: W§4.1
pub fn registration_payload(key: &str, waker: &str, gateway: &str, handle: &str, issued_at: i64, expires_at: i64) -> Value {
    json!({"type": "WakeRegistration", "key": key, "waker": waker, "gateway": gateway, "handle": handle,
           "issued_at": issued_at, "expires_at": expires_at})
}

/// A device's `WakeRegistration` for `waker` (W§4.1), signed by `wake_key` (the key it enrolled `handle` with at
/// `gateway`) and good for W-Registration from `now`: what `wake-register` carries, as JSON. Once the device has
/// revoked `waker` for `handle` ([`revoke_message`]), the gateway refuses this too: a device that returns to a waker
/// enrols again first and registers the new handle.
/// Spec: W§4.1, W§5.3, W§7.
pub fn registration(wake_key: &dsip_core::keys::KeyPair, waker: &str, gateway: &str, handle: &str, now: i64) -> Value {
    let p = registration_payload(&wake_key.did(), waker, gateway, handle, now, now + W_REGISTRATION_S);
    serde_json::to_value(envelope::sign(&p, wake_key, &wake_key.kid())).expect("an envelope is JSON")
}

/// A fresh seal secret for a device (W§6), an X-Wing seed, and its 1,216-byte public key, the `seal_key` it
/// registers with a relay; the secret opens the hints sealed to it ([`open_hint`]). Spec: W§4.2, W§6.
pub fn seal_keys() -> ([u8; 32], Vec<u8>) {
    let secret: [u8; 32] = hpke::fresh_eseed()[..32].try_into().expect("32");
    (secret, hpke::xwing_public(&secret))
}

/// A `wake-register` payload from `device` to `waker`, carrying a signed registration. `callers` says whom the device
/// is woken for ([`CALLERS_ANY`], [`CALLERS_GRANTED`]); `None` leaves it out, which reads as `any`. A waker from
/// before `callers` refuses a registration that has it. Spec: W§4.2 (`callers`: 2.0, spec-gap 242)
pub fn register_message(device: &str, waker: &str, registration: &Value, seal_key: Option<&[u8]>, kinds: Option<&[&str]>,
                        callers: Option<&str>, now: i64) -> Value {
    let mut f = json!({"registration": registration});
    if let Some(k) = seal_key {
        f["seal_key"] = json!(b64::encode(k));
    }
    if let Some(k) = kinds {
        f["kinds"] = json!(k);
    }
    if let Some(c) = callers {
        f["callers"] = json!(c);
    }
    message("wake-register", device, waker, now, f)
}

/// A `wake-register` payload ending `device`'s registration at `waker`. Spec: W§4.2
pub fn remove_message(device: &str, waker: &str, now: i64) -> Value {
    message("wake-register", device, waker, now, json!({"remove": true}))
}

/// The `wake` payload from `waker` to `gateway` for a [`Waker`]'s [`Emit::Wake`] (`None` for any other emission),
/// with the sealed hint when there is one. Spec: W§5.2
pub fn wake_message(waker: &str, gateway: &str, registration: &Value, emit: &Emit, sealed: Option<Value>, now: i64) -> Option<Value> {
    let Emit::Wake { kind, session, deliver_by, .. } = emit else { return None };
    let mut f = json!({"registration": registration, "kind": kind});
    if let Some(s) = session {
        f["session"] = json!(s);
    }
    if let Some(s) = sealed {
        f["sealed"] = s;
    }
    f["deliver_by"] = json!(deliver_by);
    Some(message("wake", waker, gateway, now, f))
}

/// The `DSIPWake` endpoint a gateway's DID document names: the first such service whose `serviceEndpoint` is an
/// `https` URI.
///
/// Spec: W§2.
pub fn wake_endpoint(doc: &dsip_core::did::DidDocument) -> Option<String> {
    doc.service
        .iter()
        .filter(|s| s.service_type == "DSIPWake")
        .find_map(|s| s.service_endpoint.as_str().filter(|u| u.starts_with("https://")).map(String::from))
}

/// What a [`Waker`] emits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Emit {
    /// Send the gateway a `wake` for `device` (W§5.2).
    Wake {
        /// The device's DID.
        device: String,
        /// `call`, `call-ended` or `message`.
        kind: &'static str,
        /// The invite's session, for `call` and `call-ended`.
        session: Option<String>,
        /// After it the wake is useless.
        deliver_by: i64,
    },
    /// A device's registration ended (W§4.3).
    Ended {
        /// The device's DID.
        device: String,
        /// `expired`, `removed`, `revoked`, `forgotten` or `gateway`.
        cause: &'static str,
    },
}

impl Emit {
    /// The vector form.
    pub fn to_json(&self) -> Value {
        match self {
            Emit::Wake {
                device,
                kind,
                session,
                deliver_by,
            } => {
                let mut w = json!({"device": device, "kind": kind, "deliver_by": deliver_by});
                if let Some(s) = session {
                    w["session"] = json!(s);
                }
                json!({"wake": w})
            }
            Emit::Ended { device, cause } => json!({"ended": {"device": device, "cause": cause}}),
        }
    }
}

/// Whether the grant an invite presents admits its caller at a relay: `from_identity` calls `to_identity`, and `grant`
/// is `{id, verified, identity, to, scope, valid_until}` as the relay verified it (`identity` the granting identity, the
/// one its signer acts for; `to` the grantee), or null for an invite that presents none. `revoked` says whether the relay
/// holds a revocation of a grant id.
///
/// Spec: W§5.1 "Whose call" (2.0, spec-gap 242), §19.4 (a grant admits its grantee, to the operations in its `scope`),
/// §12.9 (`valid_until` is the first instant the grant is over).
pub fn caller_admitted(from_identity: &str, to_identity: &str, grant: &Value, now: i64, revoked: impl Fn(&str) -> bool) -> bool {
    grant["verified"] == json!(true)
        && grant["identity"] == to_identity
        && grant["to"] == from_identity
        && grant["scope"].as_array().is_some_and(|s| s.iter().any(|x| x == "dsip.invite"))
        && grant["valid_until"].as_i64().is_some_and(|t| t > now)
        && grant["id"].as_str().is_some_and(|id| !revoked(id))
}

#[derive(Debug, Clone)]
struct Reg {
    identity: String,
    expires_at: i64,
    kinds: Option<Vec<String>>,
    callers: Option<String>,
}

#[derive(Debug, Clone)]
struct Held {
    expires_at: i64,
    devices: BTreeSet<String>,
    woken: BTreeSet<String>,
    /// Whether the invite presents a grant that admits its caller (W§5.1 "Whose call").
    admitted: bool,
}

/// A relay's or a mailbox's wake state: registrations, bound devices, held invites, and the wakes it sends. Every
/// operation takes the time `at`; [`Waker::settle`] first settles what has expired by then, held invites before
/// registrations.
///
/// Spec: W§4.3 (when a registration ends), W§5.1 (when a waker wakes, and "Whose call": 2.0, spec-gap 242), §13.3 (a
/// binding flushes what is held).
#[derive(Debug, Clone, Default)]
pub struct Waker {
    regs: BTreeMap<String, Reg>,
    bound: BTreeSet<String>,
    held: BTreeMap<String, Held>,
    last_message: BTreeMap<String, i64>,
    /// A registration was taken or ended since [`Waker::take_callable`].
    regs_changed: bool,
}

impl Waker {
    /// An empty waker.
    pub fn new() -> Waker {
        Waker::default()
    }

    fn live(&self, d: &str, t: i64) -> bool {
        self.regs.get(d).is_some_and(|r| r.expires_at > t)
    }

    fn wants(&self, d: &str, kind: &str) -> bool {
        self.regs
            .get(d)
            .and_then(|r| r.kinds.as_ref())
            .is_none_or(|k| k.iter().any(|x| x == kind))
    }

    /// Whether `d` is woken only for what its identity asked for. Spec: W§4.2 (2.0, spec-gap 242) — `callers` absent
    /// is `any`, and a token the waker does not know is read as `granted`.
    fn granted_only(&self, d: &str) -> bool {
        self.regs
            .get(d)
            .and_then(|r| r.callers.as_deref())
            .is_some_and(|c| c != CALLERS_ANY)
    }

    fn end(&mut self, d: &str, cause: &'static str) -> Vec<Emit> {
        match self.regs.remove(d) {
            Some(_) => {
                self.regs_changed = true;
                vec![Emit::Ended {
                    device: d.to_string(),
                    cause,
                }]
            }
            None => vec![],
        }
    }

    /// The invite `session` stops being held at `when`: each woken device still held for it gets `call-ended`.
    fn stop_holding(&mut self, session: &str, when: i64) -> Vec<Emit> {
        let Some(h) = self.held.remove(session) else {
            return vec![];
        };
        h.woken
            .intersection(&h.devices)
            .filter(|d| self.live(d, when) && self.wants(d, "call-ended"))
            .map(|d| Emit::Wake {
                device: d.clone(),
                kind: "call-ended",
                session: Some(session.to_string()),
                deliver_by: when + W_CALL_ENDED_S,
            })
            .collect()
    }

    /// Settle what has expired by `at`: held invites (in session order) at their `expires_at`, then registrations
    /// (§12.9: `expires_at` is the first instant they are no longer valid).
    pub fn settle(&mut self, at: i64) -> Vec<Emit> {
        let mut out = vec![];
        let due: Vec<(String, i64)> = self
            .held
            .iter()
            .filter(|(_, h)| h.expires_at <= at)
            .map(|(s, h)| (s.clone(), h.expires_at))
            .collect();
        for (s, when) in due {
            out.extend(self.stop_holding(&s, when));
        }
        let ended: Vec<String> = self
            .regs
            .iter()
            .filter(|(_, r)| r.expires_at <= at)
            .map(|(d, _)| d.clone())
            .collect();
        for d in ended {
            out.extend(self.end(&d, "expired"));
        }
        out
    }

    /// The devices with a registration, in code-point order.
    pub fn registrations(&self) -> Vec<String> {
        self.regs.keys().cloned().collect()
    }

    /// The devices with a registration for calls (`kinds` absent, or naming `call`), when a registration was taken or ended
    /// since this was last asked; `None` when none was.
    ///
    /// Spec: P§13.2 (2.0, spec-gap 275: a resting record is held for these alone); W§4.2, W§4.3.
    pub fn take_callable(&mut self) -> Option<Vec<String>> {
        std::mem::take(&mut self.regs_changed).then(|| self.regs.keys().filter(|d| self.wants(d, "call")).cloned().collect())
    }

    /// Keep `device`'s registration, replacing any (W§4.2). `callers` is whom it is woken for, as registered: `None`
    /// is `any`, and a token that is not `any` is read as `granted`.
    pub fn register(
        &mut self,
        device: &str,
        identity: &str,
        expires_at: i64,
        kinds: Option<Vec<String>>,
        callers: Option<String>,
    ) {
        self.regs_changed = true;
        self.regs.insert(
            device.to_string(),
            Reg {
                identity: identity.to_string(),
                expires_at,
                kinds,
                callers,
            },
        );
    }

    /// End `device`'s registration with `cause` (`removed`, `revoked`, `delegation-expired`, `forgotten`; W§4.3).
    pub fn end_registration(&mut self, device: &str, cause: &'static str) -> Vec<Emit> {
        self.end(device, cause)
    }

    /// The gateway answered a wake for `device` with `reason`: any `wake.*` token, known or not, ends the
    /// registration (W§4.3, W§8.1); anything else changes nothing.
    pub fn answered(&mut self, device: &str, reason: &str) -> Vec<Emit> {
        if reason.starts_with("wake.") {
            self.end(device, "gateway")
        } else {
            vec![]
        }
    }

    /// `device` bound: what is held for it is flushed (§13.3), and its message count starts afresh (W§5.1).
    pub fn bind(&mut self, device: &str) {
        self.bound.insert(device.to_string());
        for h in self.held.values_mut() {
            h.devices.remove(device);
            h.woken.remove(device);
        }
        self.last_message.remove(device);
    }

    /// `device`'s binding ended.
    pub fn unbind(&mut self, device: &str) {
        self.bound.remove(device);
    }

    /// Whether a [`Waker::hold`] of `session` for `devices` at `at` depends on who calls: the invite is not held yet, and
    /// one of the devices it could wake is woken only for a caller its grant admits. When it does not, `admitted`
    /// changes nothing and the relay need not verify what the invite presents.
    ///
    /// Spec: W§5.1 "Whose call" (2.0, spec-gap 242).
    pub fn asks_who_calls(&self, at: i64, session: &str, devices: &[String]) -> bool {
        !self.held.contains_key(session)
            && devices.iter().any(|d| {
                !self.bound.contains(d)
                    && self.granted_only(d)
                    && self.live(d, at)
                    && self.wants(d, "call")
            })
    }

    /// A relay holds the invite `session` for `devices` (§13.3): each unbound, registered device that wants calls is
    /// woken once (W§5.1). `admitted` says that the invite presents a grant that admits its caller
    /// ([`caller_admitted`]): without it a device registered `callers: granted` is not woken, and the invite is held
    /// for it all the same. The first hold of a session fixes it, like its `expires_at` (2.0, spec-gap 242).
    pub fn hold(
        &mut self,
        at: i64,
        session: &str,
        devices: &[String],
        expires_at: i64,
        admitted: bool,
    ) -> Vec<Emit> {
        if expires_at <= at {
            return vec![];
        }
        let candidates: BTreeSet<&String> = devices
            .iter()
            .filter(|d| !self.bound.contains(*d))
            .collect();
        let wake: Vec<String> = {
            let h = self.held.get(session);
            let admitted = h.map_or(admitted, |h| h.admitted);
            candidates
                .iter()
                .filter(|d| {
                    !h.is_some_and(|h| h.woken.contains(**d))
                        && self.live(d, at)
                        && self.wants(d, "call")
                        && (admitted || !self.granted_only(d)) // W§5.1 "Whose call"
                })
                .map(|d| (*d).clone())
                .collect()
        };
        let h = self
            .held
            .entry(session.to_string())
            .or_insert_with(|| Held {
                expires_at,
                devices: BTreeSet::new(),
                woken: BTreeSet::new(),
                admitted,
            });
        h.devices.extend(candidates.into_iter().cloned());
        h.woken.extend(wake.iter().cloned());
        wake.into_iter()
            .map(|d| Emit::Wake {
                device: d,
                kind: "call",
                session: Some(session.to_string()),
                deliver_by: expires_at,
            })
            .collect()
    }

    /// The held invite `session` was dropped at `at` (the initiator's `cancel`): `call-ended` to the woken (W§5.1).
    pub fn drop_invite(&mut self, at: i64, session: &str) -> Vec<Emit> {
        self.stop_holding(session, at)
    }

    /// A mailbox stored an item of `class` for `identity` (M§5.2): a `message` wake to each unbound, registered device
    /// of it that wants messages, at most once per W-Coalesce; never for `ephemeral` (W§5.1). A device registered
    /// `callers: granted` is passed over for an `introduction`, and for a `grant` unless it is `solicited`: the answer
    /// to an introduction its owner sent (M§14.1). Passing over does not count towards W-Coalesce (2.0, spec-gap 242).
    pub fn store(&mut self, at: i64, identity: &str, class: &str, solicited: bool) -> Vec<Emit> {
        if class == "ephemeral" {
            return vec![];
        }
        let unasked = class == "introduction" || (class == "grant" && !solicited);
        let due: Vec<String> = self
            .regs
            .iter()
            .filter(|(d, r)| {
                r.identity == identity
                    && !self.bound.contains(*d)
                    && self.live(d, at)
                    && self.wants(d, "message")
                    && !(unasked && self.granted_only(d)) // W§5.1 "Whose call"
                    && self
                        .last_message
                        .get(*d)
                        .is_none_or(|last| at - last >= W_COALESCE_S)
            })
            .map(|(d, _)| d.clone())
            .collect();
        due.into_iter()
            .map(|d| {
                self.last_message.insert(d.clone(), at);
                Emit::Wake {
                    device: d,
                    kind: "message",
                    session: None,
                    deliver_by: at + W_COALESCE_S,
                }
            })
            .collect()
    }

    /// One trace event of the `wake` vectors (README, kind `wake`).
    fn step(&mut self, component: &str, ev: &Value) -> Vec<Emit> {
        let at = i64_of(ev, "at");
        let mut out = self.settle(at);
        let s = |k: &str| str_of(ev, k).to_string();
        if let Some(r) = ev.get("register") {
            let kinds = r["kinds"].as_array().map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            });
            self.register(
                str_of(r, "device"),
                str_of(r, "identity"),
                i64_of(r, "expires_at"),
                kinds,
                r["callers"].as_str().map(String::from),
            );
        } else if ev.get("remove").is_some() {
            out.extend(self.end(&s("remove"), "removed"));
        } else if ev.get("revoke").is_some() {
            out.extend(self.end(&s("revoke"), "revoked"));
        } else if ev.get("forget").is_some() {
            out.extend(self.end(&s("forget"), "forgotten"));
        } else if ev.get("bind").is_some() {
            self.bind(&s("bind"));
        } else if ev.get("unbind").is_some() {
            self.unbind(&s("unbind"));
        } else if let (Some(x), "relay") = (ev.get("hold"), component) {
            let devices: Vec<String> = x["devices"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect();
            let admitted = x["admitted"] == json!(true);
            out.extend(self.hold(at, str_of(x, "session"), &devices, i64_of(x, "expires_at"), admitted));
        } else if let (Some(_), "relay") = (ev.get("drop"), component) {
            out.extend(self.drop_invite(at, &s("drop")));
        } else if let (Some(x), "mailbox") = (ev.get("store"), component) {
            out.extend(self.store(at, str_of(x, "identity"), str_of(x, "class"), x["solicited"] == json!(true)));
        } else if let Some(a) = ev.get("answer") {
            out.extend(self.answered(str_of(a, "device"), str_of(a, "reason")));
        }
        out
    }
}

/// Run one `wake/` vector; the result is compared with its `expect`.
///
/// Spec: none (infrastructure).
pub fn run_vector(v: &Value) -> Value {
    let (i, c) = (&v["input"], &v["context"]);
    let now = i64_of(c, "now");
    let verdict = |r: Result<Value, Refusal>, key: &str| match r {
        Ok(x) => json!({"verdict": "accept", key: x}),
        Err(e) => e.to_json(),
    };
    // the handles the gateway of the vector issued
    let issued = |h: &str| {
        let e = c["handles"].get(h)?;
        Some(Handle {
            key: str_of(e, "key").to_string(),
            provider: str_of(e, "provider").to_string(),
            app: str_of(e, "app").to_string(),
            token: str_of(e, "token").to_string(),
            environment: e["environment"].as_str().map(String::from),
        })
    };
    match i["check"].as_str() {
        Some("schema") => {
            if schema_ok(str_of(i, "schema"), &i["value"]) {
                json!({"verdict": "accept"})
            } else {
                SCHEMA_INVALID.to_json()
            }
        }
        Some("enrol") => {
            let apps: Vec<(String, String)> = c["apps"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|a| {
                    (
                        str_of(a, "provider").to_string(),
                        str_of(a, "app").to_string(),
                    )
                })
                .collect();
            verdict(check_enrol(&i["enrol"], &apps), "enrolment")
        }
        Some("register") => {
            let gateways: Option<Vec<String>> = c["gateways"].as_array().map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            });
            match check_register(
                &i["register"],
                str_of(i, "device"),
                str_of(c, "waker"),
                now,
                gateways.as_deref(),
            ) {
                Ok(Registered::Removed) => json!({"verdict": "accept", "removed": true}),
                Ok(Registered::Registration(r)) => json!({"verdict": "accept", "registration": r}),
                Err(e) => e.to_json(),
            }
        }
        Some("gateway-revoke") => verdict(check_revoke(&i["revoke"], now, issued).map(|r| r.to_json()), "revocation"),
        Some("gateway") => {
            let revoked = |handle: &str, waker: Option<&str>| {
                let of = c["revoked"].as_array().into_iter().flatten();
                of.filter(|x| str_of(x, "handle") == handle && x["waker"].as_str() == waker).map(|x| i64_of(x, "until")).max()
            };
            verdict(
                check_wake(
                    &i["wake"],
                    str_of(i, "signer"),
                    str_of(c, "gateway"),
                    now,
                    issued,
                    revoked,
                ),
                "forward",
            )
        }
        Some("open-hint") => {
            let secret: Option<[u8; 32]> =
                hex(str_of(i, "secret_hex")).and_then(|b| b.try_into().ok());
            match secret.map(|s| open_hint(&i["sealed"], str_of(i, "session"), &s)) {
                Some(Ok(h)) => json!({"verdict": "accept", "hint": h}),
                Some(Err(code)) => json!({"verdict": "reject", "code": code}),
                None => json!({"error": "bad secret_hex"}),
            }
        }
        Some("caller-admitted") => {
            let inv = &i["invite"];
            let revoked = |id: &str| c["revoked"].as_array().is_some_and(|r| r.iter().any(|x| x == id));
            let admitted = caller_admitted(str_of(inv, "from_identity"), str_of(inv, "to_identity"), &i["grant"], now, revoked);
            json!({"verdict": "accept", "admitted": admitted})
        }
        Some("schedule") => {
            let resolver = Context::resolver_from_vector(c);
            let ctx = Context::from_vector(c, &resolver);
            let held = c["held"].as_u64().unwrap_or(0) as usize;
            let bundles: Vec<Vec<u8>> =
                c["bundles"].as_array().into_iter().flatten().filter_map(|b| b.as_str().map(|b| b.as_bytes().to_vec())).collect();
            match check_schedule(&i["schedule"], str_of(c, "identity"), held, &ctx, &bundles) {
                Ok(s) => {
                    let mut out = json!({"device": i["device"], "replace": s.replace,
                        "entries": s.entries.iter().map(ScheduledHint::to_json).collect::<Vec<_>>()});
                    if let Some(b) = &s.credentials {
                        out["credentials"] = json!(dsip_dht::record::bundle_name(b));
                    }
                    json!({"verdict": "accept", "schedule": out})
                }
                Err(e) => e.to_json(),
            }
        }
        Some("schedule-trace") => {
            let mut s = Schedules::new();
            let steps = i["steps"].as_array().cloned().unwrap_or_default();
            Value::Array(
                steps
                    .iter()
                    .map(|st| {
                        let ev = &st["event"];
                        let at = i64_of(ev, "at");
                        if let Some(x) = ev.get("schedule") {
                            let entries = x["entries"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .map(|e| ScheduledHint {
                                    seq: i64_of(e, "seq"),
                                    issued_at: i64_of(e, "issued_at"),
                                    expires_at: i64_of(e, "expires_at"),
                                    frame: String::new(),
                                })
                                .collect();
                            s.keep(str_of(x, "device"), Schedule { replace: x["replace"] == json!(true), entries, credentials: None });
                        } else if let Some(d) = ev.get("revoke").or(ev.get("forget")).and_then(Value::as_str) {
                            s.drop_device(d);
                        }
                        let emit: Vec<Value> = s
                            .due(at)
                            .into_iter()
                            .map(|(d, h)| json!({"publish": {"device": d, "seq": h.seq}}))
                            .collect();
                        let held: Map<String, Value> = s.counts().into_iter().map(|(d, n)| (d, json!(n))).collect();
                        json!({"emit": emit, "held": held})
                    })
                    .collect(),
            )
        }
        Some(_) => json!({"error": "unknown check"}),
        None => {
            let component = str_of(c, "component");
            let mut w = Waker::new();
            Value::Array(
                i["steps"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|st| {
                        let emit: Vec<Value> = w
                            .step(component, &st["event"])
                            .iter()
                            .map(Emit::to_json)
                            .collect();
                        json!({"emit": emit, "registrations": w.registrations()})
                    })
                    .collect(),
            )
        }
    }
}

fn hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A caller's DID, shaped as a `did:dsip` is spelled (§7.2): it names no key record.
    const CALLER: &str = "did:dsip:calleraaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn a_sealed_hint_opens() {
        let secret = [7u8; 32];
        let pk = hpke::xwing_public(&secret);
        let s = seal_hint(
            &pk,
            "01K8S0E8M3000000000000000A",
            CALLER,
            Some("did:web:alice.example"),
            &[9u8; 64],
        )
        .unwrap();
        let h = open_hint(&s, "01K8S0E8M3000000000000000A", &secret).unwrap();
        assert_eq!(
            h,
            json!({"from": CALLER, "on_behalf_of": "did:web:alice.example"})
        );
        assert_eq!(
            open_hint(&s, "01K8S0E8M3000000000000000B", &secret),
            Err("sealed-open-failed")
        );
    }

    #[test]
    fn a_hint_too_long_is_not_sealed() {
        let long = format!("did:web:{}", "a".repeat(250));
        assert!(seal_hint(&hpke::xwing_public(&[1u8; 32]), "s", &long, None, &[2u8; 64]).is_none());
        // a key that is not an X-Wing key seals nothing either
        assert!(seal_hint(&[1u8; 32], "s", CALLER, None, &[2u8; 64]).is_none());
    }
}
