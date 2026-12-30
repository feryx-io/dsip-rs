//! The target authority: publication registry, subscriptions, notifies, provenance attachment.
//!
//! Spec: §9.3 (authorization is the authority's policy; anti-enumeration:
//! identical `reject policy.blocked` for unauthorized and nonexistent targets, a presence target being one this authority
//! has seen: bound here now or within `offline_retention_s`, across a restart too (2.0, spec-gap 249);
//! per-event caps; a class this authority does not serve contributes nothing, each served class named admits by its own
//! rule, and a subscription has one body (spec-gap 238); renewal replaces and `expires_in: 0` terminates the same device's subscription (spec-gap 177); the first
//! notify carries current state; terminal notifies carry a reason), §22.1
//! (the publisher's record, keyed by stream), §22.3 (statements attached, never
//! overwriting), §8.3 (newer replaces older; expired records are invalid); Presence Profile P§3 (a device's own
//! presence record kept to its `expires_at`, refused in the profile's order, held through an unbind's grace, and
//! carried in every presence notify beside the assertion for devices without one), P§4 (one record per device, `seq`
//! per `(subject, device)`), P§6 (who may watch: the subject's own devices, a presented grant, a capability, the
//! authority's policy, private by default; audiences; a body per subscription), P§7 (a grant's `valid_until` and a
//! `grant-revocation` end the subscriptions it admitted), P§8 (lifetime bounds, T-Presence-Grace, the publish interval),
//! P§12.6 (sealed records kept and routed as any other, given only to subscriptions that listed `presence/0.2`);
//! §12.9 "What survives a restart" (2.0, spec-gap 235: [`AuthorityEvent::Restart`]; a host that keeps an authority on
//! disk follows it with [`Authority::take_changes`] and starts it again with [`Authority::restore`]).
//!
//! Impl (spec-gap 18): `publisher` MUST equal the verified identity; `stream_id`
//! is namespaced under it. Impl (spec-gap 19): presence derives from device
//! bindings at this authority. Impl (spec-gap 21): provenance rides to
//! subscribers in `notify.body`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use dsip_core::registry::SUBSCRIPTION_EVENTS;
use dsip_core::{PRESENCE_MAX_VALIDITY_S, PRESENCE_RESTING_PROFILE, RESTING_MAX_VALIDITY_S};

/// A presence record's shortest lifetime, `expires_at − issued_at` (P§8).
pub const RECORD_MIN_LIFETIME_S: i64 = 60;
/// T-Presence-Grace's default: how long a record outlives its device's unbind (P§8; bounds 0–300 s).
pub const PRESENCE_GRACE_S: i64 = 60;
/// The shortest interval between two accepted records of one device (P§8).
pub const PUBLISH_INTERVAL_S: i64 = 5;

/// How many grant revocations are kept for one granting identity; past it the ones whose grants end first go.
///
/// Spec: §19.4 (the authority keeps a revocation until the grant's `valid_until`).
/// Impl (DSIP spec-gap 235): what is held outlasts a restart, so it is bounded. The bound is per identity, so that no
/// identity's revocations displace another's.
pub const REVOCATIONS_PER_IDENTITY: usize = 4096;

/// How long a presence target stays seen after its last binding here ended, unless the host says otherwise
/// ([`Authority::offline_retention`]).
///
/// Spec: §9.3, §13.3 (`offline_retention_s`); the vectors README's default.
pub const OFFLINE_RETENTION_S: i64 = 86_400;

/// A device's current presence record for one audience, as the authority holds it (P§3, P§6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PresenceRecord {
    /// The record's id.
    pub id: String,
    /// The device that signed it.
    pub device: String,
    /// The state of a plain record; a sealed one carries `kid` and `sealed_state` instead (P§12.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// The key id of a sealed record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// The sealed state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_state: Option<String>,
    /// Its `seq`, ordered per `(subject, device, audience)` (P§4, P§6).
    pub seq: i64,
    /// Its `expires_at`.
    pub expires_at: i64,
    /// Its audience, if it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// A resting record: shown of its device only while no ordinary one is held (P§13; 2.0, spec-gap 275).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub resting: bool,
}

/// Names one thing an authority keeps across a restart ([`Kept`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeptKey {
    /// A grant revocation, by the granting identity and the grant's id.
    Revocation(String, String),
    /// When a device's last record was accepted, by device and audience (`""`: none), its resting records apart (P§13.2).
    Accepted(String, String, bool),
    /// A presence record, by subject, device and audience (`""`: none).
    Record(String, String, String),
    /// A resting record, by the same (P§13).
    Resting(String, String, String),
    /// A publication, by stream.
    Publication(String),
}

/// One thing an authority keeps across a restart.
///
/// Spec: §12.9 "What survives a restart" (2.0, spec-gap 235) — grant revocations until the grant's `valid_until`
/// (§19.4), the last accepted time of each record's device (P§8), and with them what the authority answers from: the
/// records it holds (P§3) and the publications (§22.1). Subscriptions and bindings end with the process.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kept", rename_all = "snake_case")]
pub enum Kept {
    /// A revoked grant (P§7).
    Revocation {
        /// The granting identity.
        identity: String,
        /// The grant's id.
        grant: String,
        /// The grant's `valid_until`: the revocation is kept until then.
        valid_until: i64,
    },
    /// A record was accepted (P§8).
    Accepted {
        /// The device.
        device: String,
        /// The audience (`""`: none).
        audience: String,
        /// Whether it was a resting record (P§13.2).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        resting: bool,
        /// When.
        at: i64,
    },
    /// A presence record held (P§3).
    Record {
        /// The subject identity.
        subject: String,
        /// The record.
        record: PresenceRecord,
        /// When it is dropped, once its device unbound; `None` while the device is bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grace_until: Option<i64>,
    },
    /// A publication held (§22.1).
    Publication {
        /// The stream id.
        stream: String,
        /// The publication.
        publication: Publication,
    },
}

impl Kept {
    /// Its name.
    pub fn key(&self) -> KeptKey {
        match self {
            Kept::Revocation { identity, grant, .. } => KeptKey::Revocation(identity.clone(), grant.clone()),
            Kept::Accepted { device, audience, resting, .. } => KeptKey::Accepted(device.clone(), audience.clone(), *resting),
            Kept::Record { subject, record, .. } if record.resting => {
                KeptKey::Resting(subject.clone(), record.device.clone(), record.audience.clone().unwrap_or_default())
            }
            Kept::Record { subject, record, .. } => KeptKey::Record(subject.clone(), record.device.clone(), record.audience.clone().unwrap_or_default()),
            Kept::Publication { stream, .. } => KeptKey::Publication(stream.clone()),
        }
    }

    /// When it stops mattering: from then on it refuses nothing and is valid nowhere.
    pub fn until(&self) -> i64 {
        match self {
            Kept::Revocation { valid_until, .. } => *valid_until,
            Kept::Accepted { at, .. } => at + PUBLISH_INTERVAL_S,
            Kept::Record { record, .. } => record.expires_at,
            Kept::Publication { publication, .. } => publication.expires_at,
        }
    }
}

/// Records are kept per `(subject, device, audience)`; `""` is the record without an audience (P§6).
type RecordKey = (String, String, String);

/// What admitting a presence subscriber fixes (P§6): admitted as the target's own device, the admitting grant and its
/// `valid_until`, the audience.
type Admission = (bool, Option<(String, i64)>, Option<String>);
use dsip_session::event::{Emission, SendMsg};
use dsip_session::Message;

/// A held publication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Publication {
    /// Record id (ULID; newer replaces older).
    pub publication: String,
    /// Publisher DID.
    pub publisher: String,
    /// `live` | `scheduled` | `ended` | `withdrawn` | `expired`.
    pub state: String,
    /// Record expiry.
    pub expires_at: i64,
    /// Variants as advertised.
    pub variants: Vec<Value>,
    /// Policy block.
    pub policy: Value,
    /// Processors that attached statements, in order.
    pub provenance: Vec<String>,
    /// The original frame (for third-party-verifiable notify bodies).
    pub frame: Option<String>,
}

/// A live subscription.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    /// Subscriber identity.
    pub subscriber: String,
    /// Subscriber device (where notifies go).
    pub device: String,
    /// Target (stream id or subject DID).
    pub target: String,
    /// Event classes.
    pub events: Vec<String>,
    /// Soft-state expiry.
    pub expires_at: i64,
    /// Last seq sent.
    pub seq: u64,
    /// Admitted as the target's own device: sees every record (P§6 rule 1).
    #[serde(default)]
    pub own: bool,
    /// The grant that admitted it (P§6 rule 2), and that grant's `valid_until` (P§7).
    #[serde(default)]
    pub grant: Option<(String, i64)>,
    /// Its audience (P§6): the records with this `audience`, and those with none, are the ones it sees.
    #[serde(default)]
    pub audience: Option<String>,
    /// Its `subscribe` listed `presence/0.2`: it is given sealed records (P§12.6).
    #[serde(default)]
    pub sealed: bool,
    /// Its `subscribe` listed `presence/0.3`: it is given resting records (P§13.2).
    #[serde(default)]
    pub resting: bool,
    /// The body of its last notify; a presence event notifies it only when this changes (P§6).
    #[serde(default)]
    pub body: Value,
}

/// Authorization policy for one target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// `public` | `allow`.
    pub mode: String,
    /// Allowed subscriber identities (mode `allow`).
    pub allow: Vec<String>,
    /// The presence audience the policy admits subscribers to (P§6).
    #[serde(default)]
    pub audience: Option<String>,
}

/// Events into the authority.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AuthorityEvent {
    /// Clock.
    Advance {
        /// Seconds.
        advance: i64,
    },
    /// A verified message (publish / unpublish / subscribe / provenance).
    Recv {
        /// The message.
        recv: Value,
    },
    /// Local policy.
    Local(LocalPolicy),
    /// Device binding (presence).
    Relay(Binding),
    /// A device's wake registration (P§13.2).
    Wake(Registration),
    /// The authority stopped and started again; nothing is emitted.
    ///
    /// Spec: §12.9 "What survives a restart" (2.0, spec-gap 235).
    Restart {
        /// Always `true`.
        restart: bool,
    },
}

/// Local policy actions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "local", rename_all = "snake_case")]
pub enum LocalPolicy {
    /// Set a target's policy.
    Policy {
        /// Target.
        target: String,
        /// `public` | `allow`.
        mode: String,
        /// Allowlist.
        #[serde(default)]
        allow: Vec<String>,
        /// The presence audience it admits to (P§6).
        #[serde(default)]
        audience: Option<String>,
    },
    /// Issue a capability token for a target (e.g. a follow token).
    IssueCapability {
        /// Token.
        token: String,
        /// Target.
        target: String,
    },
}

/// The wake registrations the authority is told of: a resting record is held only for a device that can be woken.
///
/// Spec: P§13.2 (2.0, spec-gap 275); W§4.2, W§4.3.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "wake", rename_all = "snake_case")]
pub enum Registration {
    /// Taken, in place of any earlier one.
    Registered {
        /// Device.
        device: String,
        /// The kinds it is woken for; `None`: every kind.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kinds: Option<Vec<String>>,
    },
    /// Ended.
    Ended {
        /// Device.
        device: String,
    },
}

/// Device bindings seen by the authority (presence source).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "relay", rename_all = "snake_case")]
pub enum Binding {
    /// Bound.
    Bind {
        /// Device.
        device: String,
        /// Identity.
        identity: String,
    },
    /// Unbound.
    Unbind {
        /// Device.
        device: String,
        /// Identity.
        identity: String,
    },
}

/// The authority.
pub struct Authority {
    /// Clock.
    pub now: i64,
    /// device → the identity it acts for.
    identities: HashMap<String, String>,
    /// The identities named when this authority was made: targets it knows from the start (§9.3).
    known: BTreeSet<String>,
    /// stream → record.
    pub publications: BTreeMap<String, Publication>,
    /// subscription id → subscription.
    pub subscriptions: BTreeMap<String, Subscription>,
    policy: HashMap<String, Policy>,
    capabilities: HashMap<String, String>,
    /// identity → its bound devices.
    bound: BTreeMap<String, BTreeSet<String>>,
    /// identity with no device bound → when its last binding ended, while it counts as seen (§9.3, spec-gap 249).
    last_bound: BTreeMap<String, i64>,
    /// (subject, device, audience) → the device's current record for that audience (P§3, P§6).
    records: BTreeMap<RecordKey, PresenceRecord>,
    /// The same of its resting records, kept beside those (P§13.2).
    resting: BTreeMap<RecordKey, PresenceRecord>,
    /// The devices with a wake registration for calls (P§13.2).
    wakeable: BTreeSet<String>,
    /// bound device → the identity it is bound for: one (§13.2; 2.0, spec-gap 250).
    bound_for: BTreeMap<String, String>,
    /// (subject, device) → when the device's records for that subject are dropped, after an unbind (P§3; per identity
    /// and device: 2.0, spec-gap 250).
    grace_until: BTreeMap<(String, String), i64>,
    /// (device, audience, resting) → when its last record was accepted (P§8, per audience P§6, resting ones apart P§13.2).
    last_accepted: HashMap<(String, String, bool), i64>,
    /// (granting identity, grant id) → the grant's `valid_until`, until which the revocation is kept (P§7).
    revoked: HashMap<(String, String), i64>,
    /// What changed since [`Authority::take_changes`]; `None` while nobody asked for it.
    touched: Option<BTreeSet<KeptKey>>,
    /// T-Presence-Grace, the authority's choice within P§8's bounds.
    pub presence_grace: i64,
    /// §13.3 `offline_retention_s`, the relay's: how long a presence target stays seen after its last binding ended, up
    /// to and with that second (§9.3; 2.0, spec-gap 249). 0: while it is bound only.
    pub offline_retention: i64,
    out: Vec<Emission>,
    /// Extra (non-Send) emissions in README shape, interleaved in order with sends via [`Authority::step`].
    events: Vec<Value>,
}

impl Authority {
    /// Create an authority at clock `start` with a device→identity map: those identities are targets it knows (§9.3).
    pub fn new(start: i64, identities: HashMap<String, String>) -> Authority {
        Authority {
            now: start,
            known: identities.values().cloned().collect(),
            identities,
            publications: BTreeMap::new(),
            subscriptions: BTreeMap::new(),
            policy: HashMap::new(),
            capabilities: HashMap::new(),
            bound: BTreeMap::new(),
            last_bound: BTreeMap::new(),
            records: BTreeMap::new(),
            resting: BTreeMap::new(),
            wakeable: BTreeSet::new(),
            bound_for: BTreeMap::new(),
            grace_until: BTreeMap::new(),
            last_accepted: HashMap::new(),
            revoked: HashMap::new(),
            touched: None,
            presence_grace: PRESENCE_GRACE_S,
            offline_retention: OFFLINE_RETENTION_S,
            out: vec![],
            events: vec![],
        }
    }

    /// From a state vector's context.
    pub fn from_vector(ctx: &Value) -> Authority {
        let ids = ctx
            .get("identities")
            .and_then(Value::as_object)
            .map(|o| o.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect())
            .unwrap_or_default();
        let mut a = Authority::new(ctx["start"].as_i64().unwrap_or(0), ids);
        a.presence_grace = ctx["presence_grace"].as_i64().unwrap_or(PRESENCE_GRACE_S);
        a.offline_retention = ctx["offline_retention_s"].as_i64().unwrap_or(OFFLINE_RETENTION_S);
        a
    }

    /// Record that `device` acts for `identity`: what it sends is that identity's. A host says so before it gives a message
    /// ([`Authority::recv_value`]); a [`Binding`] does not (spec-gap 250: a device may send for one identity while it is
    /// bound for another). It does not make `identity` a target this authority has seen: a
    /// binding does (§9.3; 2.0, spec-gap 249).
    pub fn learn_identity(&mut self, device: &str, identity: &str) {
        self.identities.insert(device.into(), identity.into());
    }

    /// Forget that `device` acted for an identity. For a host, which knows how long ago the device was bound. Whether the
    /// identity is a target this authority has seen does not hang on it (§9.3; 2.0, spec-gap 249).
    ///
    /// Spec: §13.3 "What a relay forgets".
    pub fn forget_identity(&mut self, device: &str) {
        self.identities.remove(device);
    }

    /// Forget the publications that are over (`ended`, `withdrawn` or `expired`) and whose record expired before `before`.
    /// For a host: an authority left alone keeps them.
    ///
    /// Spec: §8.3 (an expired record is invalid). Impl: a new subscriber is told the state of a stream that is over for
    /// as long as the host keeps it, and after that the stream is one this authority has not seen, as after a restart.
    pub fn forget_publications(&mut self, before: i64) {
        let touched = &mut self.touched;
        self.publications.retain(|stream, p| {
            let keep = matches!(p.state.as_str(), "live" | "scheduled") || p.expires_at >= before;
            if let (false, Some(t)) = (keep, touched.as_mut()) {
                t.insert(KeptKey::Publication(stream.clone()));
            }
            keep
        });
    }

    /// How many grant revocations are held, of every identity together.
    ///
    /// Spec: none (infrastructure).
    pub fn revocations_held(&self) -> usize {
        self.revoked.len()
    }

    /// The ids of the presence records held.
    ///
    /// Spec: none (infrastructure).
    pub fn record_ids(&self) -> impl Iterator<Item = &str> {
        self.records.values().chain(self.resting.values()).map(|r| r.id.as_str())
    }

    /// The audiences `device` has a presence record held for (`""`: the record with none).
    ///
    /// Spec: P§6.
    pub fn audiences_of<'a>(&'a self, device: &'a str) -> impl Iterator<Item = &'a str> {
        self.records.keys().filter(move |(_, d, _)| d == device).map(|(_, _, a)| a.as_str())
    }

    /// The audiences `device` has a resting record held for (`""`: the record with none).
    ///
    /// Spec: P§6, P§13.2.
    pub fn resting_audiences_of<'a>(&'a self, device: &'a str) -> impl Iterator<Item = &'a str> {
        self.resting.keys().filter(move |(_, d, _)| d == device).map(|(_, _, a)| a.as_str())
    }

    /// Whether this authority holds `identity`'s revocation of `grant`: it admits nothing more, neither a subscription
    /// nor an invite where the relay judges one by its grant.
    ///
    /// Spec: §19.4 (`grant-revocation`), P§7, W§5.1 "Whose call" (2.0, spec-gap 242).
    pub fn grant_revoked(&self, identity: &str, grant: &str) -> bool {
        self.revoked.contains_key(&(identity.to_string(), grant.to_string()))
    }

    /// Set a target's policy.
    pub fn set_policy(&mut self, target: &str, mode: &str, allow: Vec<String>) {
        self.policy.insert(target.into(), Policy { mode: mode.into(), allow, audience: None });
    }

    /// Issue a capability token.
    pub fn issue_capability(&mut self, token: &str, target: &str) {
        self.capabilities.insert(token.into(), target.into());
    }

    fn touch(&mut self, key: impl FnOnce() -> KeptKey) {
        if let Some(t) = &mut self.touched {
            t.insert(key());
        }
    }

    /// Every record `device` has for `subject` changed: its grace began or ended.
    fn touch_records(&mut self, subject: &str, device: &str) {
        if let Some(t) = &mut self.touched {
            t.extend(self.records.keys().filter(|(s, d, _)| s == subject && d == device).map(|(s, d, a)| KeptKey::Record(s.clone(), d.clone(), a.clone())));
        }
    }

    /// Start following what a restart must not lose, for [`Authority::take_changes`].
    ///
    /// Spec: §12.9 (2.0, spec-gap 235).
    pub fn follow_changes(&mut self) {
        self.touched.get_or_insert_default();
    }

    /// What changed of the things kept across a restart since the last call: each with its present value, or `None`
    /// when it is no longer held or has run out. Empty without [`Authority::follow_changes`].
    ///
    /// Spec: §12.9 (2.0, spec-gap 235).
    pub fn take_changes(&mut self) -> Vec<(KeptKey, Option<Kept>)> {
        let touched = self.touched.as_mut().map(std::mem::take).unwrap_or_default();
        touched.into_iter().map(|k| (k.clone(), self.kept(&k).filter(|v| v.until() > self.now))).collect()
    }

    fn kept(&self, key: &KeptKey) -> Option<Kept> {
        Some(match key {
            KeptKey::Revocation(identity, grant) => {
                let valid_until = *self.revoked.get(&(identity.clone(), grant.clone()))?;
                Kept::Revocation { identity: identity.clone(), grant: grant.clone(), valid_until }
            }
            KeptKey::Accepted(device, audience, resting) => {
                let at = *self.last_accepted.get(&(device.clone(), audience.clone(), *resting))?;
                Kept::Accepted { device: device.clone(), audience: audience.clone(), resting: *resting, at }
            }
            KeptKey::Resting(subject, device, audience) => {
                let record = self.resting.get(&(subject.clone(), device.clone(), audience.clone()))?.clone();
                Kept::Record { subject: subject.clone(), record, grace_until: None }
            }
            KeptKey::Record(subject, device, audience) => {
                let record = self.records.get(&(subject.clone(), device.clone(), audience.clone()))?.clone();
                Kept::Record { subject: subject.clone(), record, grace_until: self.grace_until.get(&(subject.clone(), device.clone())).copied() }
            }
            KeptKey::Publication(stream) => Kept::Publication { stream: stream.clone(), publication: self.publications.get(stream)?.clone() },
        })
    }

    /// Take back what an authority kept across a restart, at the present clock. No device is bound: a record whose
    /// device had unbound keeps the grace it had, and for one whose device was bound the restart is its unbind (P§3).
    ///
    /// Spec: §12.9 "What survives a restart" (2.0, spec-gap 235); P§3.
    /// Impl (DSIP spec-gap 235): that unbind is counted from the start, not from the stop, which a process that was
    /// killed did not record; no record outlives its own `expires_at` by it.
    ///
    /// The host then says which devices it can still wake ([`Authority::only_wakeable`]): resting records go with their
    /// registrations (P§13.2).
    pub fn restore(&mut self, kept: impl IntoIterator<Item = Kept>) {
        for k in kept {
            match k {
                Kept::Revocation { identity, grant, valid_until } => {
                    self.revoked.insert((identity, grant), valid_until);
                }
                Kept::Accepted { device, audience, resting, at } => {
                    self.last_accepted.insert((device, audience, resting), at);
                }
                Kept::Record { subject, record, .. } if record.resting => {
                    self.resting.insert((subject, record.device.clone(), record.audience.clone().unwrap_or_default()), record);
                }
                Kept::Record { subject, record, grace_until } => {
                    if let Some(g) = grace_until {
                        self.grace_until.insert((subject.clone(), record.device.clone()), g);
                    }
                    self.records.insert((subject, record.device.clone(), record.audience.clone().unwrap_or_default()), record);
                }
                Kept::Publication { stream, publication } => {
                    self.publications.insert(stream, publication);
                }
            }
        }
        let held: BTreeSet<(String, String)> = self.records.keys().map(|(s, d, _)| (s.clone(), d.clone())).collect();
        for (subject, device) in held {
            self.start_grace(&subject, &device);
        }
    }

    /// The devices with a wake registration for calls, for a host that keeps them itself: it says so when they change, and
    /// after [`Authority::restore`]. A resting record of any other device is dropped. Returns README-shaped emissions.
    ///
    /// Spec: P§13.2 (2.0, spec-gap 275).
    pub fn only_wakeable(&mut self, devices: impl IntoIterator<Item = String>) -> Vec<Value> {
        self.out.clear();
        self.events.clear();
        self.wakeable = devices.into_iter().collect();
        let gone: BTreeSet<String> = self.resting.keys().map(|(_, d, _)| d.clone()).filter(|d| !self.wakeable.contains(d)).collect();
        for device in gone {
            self.drop_resting(&device);
        }
        std::mem::take(&mut self.events)
    }

    /// P§13.2, W§4.3: `device` can no longer be woken for a call; its resting records go, and whose body that changes
    /// is notified.
    fn drop_resting(&mut self, device: &str) {
        let gone: Vec<RecordKey> = self.resting.keys().filter(|(_, d, _)| d == device).cloned().collect();
        for key in &gone {
            self.resting.remove(key);
            self.touch(|| KeptKey::Resting(key.0.clone(), key.1.clone(), key.2.clone()));
        }
        for subject in gone.into_iter().map(|(s, _, _)| s).collect::<BTreeSet<_>>() {
            self.presence_changed(&subject);
        }
    }

    /// Take back which targets this authority had seen before a restart: each identity with the time its last binding
    /// ended, the stop for one that was bound then. The window runs from that time.
    ///
    /// Spec: §9.3, §13.3 (2.0, spec-gap 249).
    /// Impl: apart from [`Authority::take_changes`], since a relay keeps these times already, for the recipients it
    /// knows (§13.3), and the two answer alike about one identity when they come from one place.
    pub fn restore_seen(&mut self, ended: impl IntoIterator<Item = (String, i64)>) {
        for (identity, at) in ended {
            if !self.is_bound(&identity) {
                let held = self.last_bound.entry(identity).or_insert(at);
                *held = at.max(*held);
            }
        }
    }

    fn is_bound(&self, identity: &str) -> bool {
        self.bound.get(identity).is_some_and(|d| !d.is_empty())
    }

    /// `device`'s binding for `identity` ended: with the identity's last, its retention window begins (§13.3). The grace
    /// of the records it holds for that identity begins, and the subscriptions whose body this changes are notified.
    ///
    /// Spec: P§3, P§6 (a binding change notifies only the subscriptions whose body it changes); §13.2 (2.0, spec-gap
    /// 250) — for a device bound for another identity now, nothing: that binding ended when the newer one began. One with
    /// no binding at all begins the grace, and no window.
    fn end_binding(&mut self, device: &str, identity: &str) {
        match self.bound_for.get(device) {
            Some(i) if i != identity => return,
            Some(_) => {
                self.bound_for.remove(device);
                let devices = self.bound.entry(identity.to_string()).or_default();
                devices.remove(device);
                if devices.is_empty() {
                    self.bound.remove(identity);
                    self.last_bound.insert(identity.to_string(), self.now);
                }
            }
            None => {}
        }
        self.start_grace(identity, device);
        self.presence_changed(identity);
    }

    /// P§3: `device` unbound, or the authority restarted. Its records outlive the binding by T-Presence-Grace, from the
    /// first unbind; 0 drops them now.
    fn start_grace(&mut self, subject: &str, device: &str) {
        let key = (subject.to_string(), device.to_string());
        if !self.holds_record(subject, device) || self.grace_until.contains_key(&key) {
            return;
        }
        if self.presence_grace == 0 {
            self.drop_device(subject, device);
        } else {
            self.grace_until.insert(key, self.now + self.presence_grace);
            self.touch_records(subject, device);
        }
    }

    fn identity_of(&self, did: &str) -> String {
        self.identities.get(did).cloned().unwrap_or_else(|| did.to_string())
    }

    fn event(&mut self, v: Value) {
        self.events.push(v);
    }

    /// Drive one event. Returns README-shaped emissions in order (sends as `{"send": …}`).
    pub fn step(&mut self, ev: &AuthorityEvent) -> Vec<Value> {
        self.out.clear();
        self.events.clear();
        match ev {
            AuthorityEvent::Advance { advance } => {
                self.now += advance;
                self.expire();
            }
            AuthorityEvent::Recv { recv } => self.recv(recv),
            AuthorityEvent::Local(LocalPolicy::Policy { target, mode, allow, audience }) => {
                self.policy.insert(target.clone(), Policy { mode: mode.clone(), allow: allow.clone(), audience: audience.clone() });
            }
            AuthorityEvent::Local(LocalPolicy::IssueCapability { token, target }) => self.issue_capability(token, target),
            AuthorityEvent::Relay(Binding::Bind { device, identity }) => {
                // §13.2 (2.0, spec-gap 250): a newer binding for another identity ends the older one, its notifies first
                if let Some(was) = self.bound_for.get(device).filter(|was| *was != identity).cloned() {
                    self.end_binding(device, &was);
                }
                self.bound_for.insert(device.clone(), identity.clone());
                self.bound.entry(identity.clone()).or_default().insert(device.clone());
                self.last_bound.remove(identity);
                if self.grace_until.remove(&(identity.clone(), device.clone())).is_some() {
                    self.touch_records(identity, device); // P§3: back within the grace, the record stays
                }
                self.presence_changed(identity);
            }
            AuthorityEvent::Relay(Binding::Unbind { device, identity }) => {
                self.end_binding(device, identity);
            }
            AuthorityEvent::Wake(r) => {
                // a registration without `call` rings nothing (P§13.2)
                let (device, calls) = match r {
                    Registration::Registered { device, kinds } => (device, kinds.as_ref().is_none_or(|k| k.iter().any(|k| k == "call"))),
                    Registration::Ended { device } => (device, false),
                };
                if calls {
                    self.wakeable.insert(device.clone());
                } else {
                    self.wakeable.remove(device);
                    self.drop_resting(device);
                }
            }
            AuthorityEvent::Restart { .. } => {
                // §12.9 (2.0, spec-gap 235): subscriptions and bindings end with the process, silently; what the
                // authority holds to refuse, and what it answers from, is kept. For a device's records it is an unbind,
                // and for a target bound now the window it stays seen runs from here (§9.3; 2.0, spec-gap 249)
                self.subscriptions.clear();
                self.bound_for.clear();
                for (identity, devices) in std::mem::take(&mut self.bound) {
                    for device in devices {
                        self.start_grace(&identity, &device);
                    }
                    self.last_bound.insert(identity, self.now);
                }
            }
        }
        std::mem::take(&mut self.events)
    }

    /// Drive a verified message directly (hosts); returns README-shaped emissions.
    pub fn recv_value(&mut self, m: &Value) -> Vec<Value> {
        self.step(&AuthorityEvent::Recv { recv: m.clone() })
    }

    /// Advance the clock (hosts).
    pub fn advance_to(&mut self, now: i64) -> Vec<Value> {
        let d = now - self.now;
        if d > 0 { self.step(&AuthorityEvent::Advance { advance: d }) } else { vec![] }
    }

    fn recv(&mut self, m: &Value) {
        let t = m["type"].as_str().unwrap_or("");
        let from = m["from"].as_str().unwrap_or("").to_string();
        let identity = self.identity_of(&from);
        match t {
            "publish" => {
                let publisher = m["publisher"].as_str().unwrap_or("").to_string();
                let stream = m["stream_id"].as_str().unwrap_or("").to_string();
                if publisher != identity {
                    return self.event(json!({"drop": "publisher-mismatch"}));
                }
                if !crate::receiver::stream_in_namespace(&stream, &publisher) {
                    return self.event(json!({"drop": "stream-id-namespace"}));
                }
                let id = m["id"].as_str().unwrap_or("").to_string();
                if let Some(cur) = self.publications.get(&stream) {
                    if id <= cur.publication {
                        return self.event(json!({"drop": "stale-publication"}));
                    }
                }
                let state = m["state"].as_str().unwrap_or("live").to_string();
                self.publications.insert(
                    stream.clone(),
                    Publication {
                        publication: id,
                        publisher,
                        state: state.clone(),
                        expires_at: m["expires_at"].as_i64().unwrap_or(0),
                        variants: m["variants"].as_array().cloned().unwrap_or_default(),
                        policy: m.get("policy").cloned().unwrap_or(json!({})),
                        provenance: vec![],
                        frame: m.get("_frame").and_then(Value::as_str).map(String::from),
                    },
                );
                self.touch(|| KeptKey::Publication(stream.clone()));
                self.event(json!({"publication": {"stream": stream, "state": state}}));
                self.notify_all("publication", &stream);
            }
            "unpublish" => {
                let stream = m["stream_id"].as_str().unwrap_or("").to_string();
                let pid = m["publication"].as_str().unwrap_or("");
                let Some(cur) = self.publications.get_mut(&stream).filter(|c| c.publication == pid) else {
                    return self.event(json!({"drop": "unknown-publication"}));
                };
                if cur.publisher != identity {
                    return self.event(json!({"drop": "publisher-mismatch"}));
                }
                cur.state = "withdrawn".into();
                self.touch(|| KeptKey::Publication(stream.clone()));
                self.event(json!({"publication": {"stream": stream, "state": "withdrawn"}}));
                self.notify_all("publication", &stream);
            }
            "provenance" => {
                let stream = m["original_stream"].as_str().unwrap_or("").to_string();
                let pid = m["original_publication"].as_str().unwrap_or("");
                let processor = m["processor"].as_str().unwrap_or("").to_string();
                let Some(cur) = self.publications.get_mut(&stream).filter(|c| c.publication == pid) else {
                    return self.event(json!({"drop": "provenance-unknown-publication"}));
                };
                if processor != identity {
                    return self.event(json!({"drop": "provenance-processor-mismatch"}));
                }
                let inv = m["input_variant"].as_str().unwrap_or("");
                if !cur.variants.iter().any(|v| v["id"].as_str() == Some(inv)) {
                    return self.event(json!({"drop": "provenance-variant-unknown"}));
                }
                cur.provenance.push(processor.clone());
                self.touch(|| KeptKey::Publication(stream.clone()));
                self.event(json!({"provenance": {"stream": stream, "processor": processor}}));
                self.notify_all("publication", &stream);
            }
            "subscribe" => self.recv_subscribe(m, &identity),
            "presence" => self.recv_presence(m, &identity),
            "grant-revocation" => self.recv_revocation(m, &identity),
            _ => self.event(json!({"drop": "not-broadcast"})),
        }
    }

    /// P§3: a device's own record, checked in the profile's order; accepted silently, refused with `error`.
    fn recv_presence(&mut self, m: &Value, identity: &str) {
        let from = m["from"].as_str().unwrap_or("").to_string();
        let id = m["id"].as_str().unwrap_or("").to_string();
        let refuse = |a: &mut Authority, reason: &str, extra: Vec<(&'static str, Value)>| {
            a.send(SendMsg { msg_type: "error".into(), to: from.clone(), in_reply_to: Some(id.clone()), reason: Some(reason.into()), extra, ..Default::default() });
        };
        let device = m["device"].as_str().map(String::from);
        let Some(device) = device.filter(|d| *d == from && m["subject"].as_str() == Some(identity)) else {
            return refuse(self, "presence.signer-mismatch", vec![]);
        };
        let lifetime = m["expires_at"].as_i64().unwrap_or(0) - m["issued_at"].as_i64().unwrap_or(0);
        let resting = m["resting"] == true;
        if !(RECORD_MIN_LIFETIME_S..=if resting { RESTING_MAX_VALIDITY_S } else { PRESENCE_MAX_VALIDITY_S }).contains(&lifetime) {
            return refuse(self, "presence.lifetime", vec![]); // P§8
        }
        if resting && !self.wakeable.contains(&device) {
            return refuse(self, "presence.not-wakeable", vec![]); // P§13.2
        }
        let seq = m["seq"].as_i64().unwrap_or(0);
        let audience = m["audience"].as_str().map(String::from);
        let aud = audience.clone().unwrap_or_default();
        let key = (identity.to_string(), device.clone(), aud.clone());
        // P§13.2: resting records are kept beside the ordinary ones, each with its own seq and publish interval
        if (if resting { &self.resting } else { &self.records }).get(&key).is_some_and(|held| seq <= held.seq) {
            return refuse(self, "presence.stale", vec![]); // P§4, P§6: seq is ordered per (subject, device, audience)
        }
        let last_key = (device.clone(), aud, resting);
        if let Some(last) = self.last_accepted.get(&last_key).copied().filter(|last| self.now - last < PUBLISH_INTERVAL_S) {
            // P§8, per audience (P§6)
            return refuse(self, "policy.rate-limited", vec![("retry_after", json!(PUBLISH_INTERVAL_S - (self.now - last)))]);
        }
        // P§12.6: a sealed record is kept and routed as any other; its state is not the authority's to read
        let field = |k: &str| m[k].as_str().map(String::from);
        let (state, kid, sealed_state) = (field("state"), field("kid"), field("sealed_state"));
        let expires_at = m["expires_at"].as_i64().unwrap_or(0);
        self.touch(|| if resting { KeptKey::Resting(key.0.clone(), key.1.clone(), key.2.clone()) } else { KeptKey::Record(key.0.clone(), key.1.clone(), key.2.clone()) });
        self.touch(|| KeptKey::Accepted(last_key.0.clone(), last_key.1.clone(), resting));
        let kept = if resting { &mut self.resting } else { &mut self.records };
        kept.insert(key, PresenceRecord { id, device, state, kid, sealed_state, seq, expires_at, audience, resting });
        self.last_accepted.insert(last_key, self.now);
        self.presence_changed(identity);
    }

    /// P§7, §19.4: a grant withdrawn by a device of its grantor; every subscription it admitted ends at once.
    fn recv_revocation(&mut self, m: &Value, identity: &str) {
        let grant = m["grant"].as_str().unwrap_or("").to_string();
        self.revoked.insert((identity.to_string(), grant.clone()), m["valid_until"].as_i64().unwrap_or(0));
        self.touch(|| KeptKey::Revocation(identity.to_string(), grant.clone()));
        self.bound_revocations(identity);
        let ended: Vec<String> = self
            .subscriptions
            .iter()
            .filter(|(_, s)| s.target == identity && s.grant.as_ref().is_some_and(|(g, _)| *g == grant))
            .map(|(k, _)| k.clone())
            .collect();
        for sid in ended {
            self.notify(&sid, "terminated", Some("policy.terminated"));
        }
    }

    /// How many revocations the identity that holds most has here, and which it is.
    fn most_revocations(&self) -> Option<(usize, String)> {
        let mut held: HashMap<&str, usize> = HashMap::new();
        for (identity, _) in self.revoked.keys() {
            *held.entry(identity).or_default() += 1;
        }
        held.into_iter().map(|(identity, n)| (n, identity.to_string())).max()
    }

    /// Whether [`Authority::make_room_for_revocation`] would make room: an identity holds more than one.
    ///
    /// Spec: none (infrastructure).
    pub fn revocation_can_give_way(&self) -> bool {
        self.most_revocations().is_some_and(|(n, _)| n > 1)
    }

    /// Drop one revocation of the identity that holds most, the one whose grant ends first.
    ///
    /// Spec: §19.4 (the authority keeps a revocation until the grant's `valid_until`). Impl (DSIP spec-gap 235): a host
    /// that bounds what it holds of all identities calls this at its bound, so that those with many do not leave the
    /// others none; an identity with a single one never loses it.
    pub fn make_room_for_revocation(&mut self) {
        let Some((_, identity)) = self.most_revocations().filter(|(n, _)| *n > 1) else { return };
        let first = self.revoked.iter().filter(|((i, _), _)| *i == identity).map(|((_, g), t)| (*t, g.clone())).min();
        if let Some((_, grant)) = first {
            self.revoked.remove(&(identity.clone(), grant.clone()));
            self.touch(|| KeptKey::Revocation(identity, grant));
        }
    }

    /// Keep at most [`REVOCATIONS_PER_IDENTITY`] of `identity`'s revocations: the ones whose grants end first go.
    fn bound_revocations(&mut self, identity: &str) {
        let mut own: Vec<(i64, String)> = self.revoked.iter().filter(|((i, _), _)| i == identity).map(|((_, g), t)| (*t, g.clone())).collect();
        if own.len() <= REVOCATIONS_PER_IDENTITY {
            return;
        }
        own.sort();
        for (_, grant) in own.iter().take(own.len() - REVOCATIONS_PER_IDENTITY) {
            self.revoked.remove(&(identity.to_string(), grant.clone()));
            self.touch(|| KeptKey::Revocation(identity.to_string(), grant.clone()));
        }
    }

    fn holds_record(&self, subject: &str, device: &str) -> bool {
        self.records.keys().any(|(s, d, _)| s == subject && d == device)
    }

    /// P§3: a device whose grace ran out loses every record, and their seqs are forgotten.
    fn drop_device(&mut self, subject: &str, device: &str) {
        self.touch_records(subject, device);
        self.records.retain(|(s, d, _), _| !(s == subject && d == device));
        self.grace_until.remove(&(subject.to_string(), device.to_string()));
    }

    /// P§3, P§6: over the records `sub` sees, the assertion for the subject's bound devices that hold none of them, and
    /// those records by device, then audience (none first). `sub` None: every record.
    fn presence_body(&self, subject: &str, sub: Option<&Subscription>) -> Value {
        let sees = |r: &PresenceRecord| match (sub, &r.audience) {
            // P§12.6 (spec-gap 156): a subscription that did not list presence/0.2 is given no sealed record
            (Some(s), _) if r.sealed_state.is_some() && !s.sealed => false,
            // P§13.2: nor a resting one to a subscription that did not list presence/0.3
            (Some(s), _) if r.resting && !s.resting => false,
            (None, _) | (_, None) => true,
            (Some(s), Some(a)) => s.own || s.audience.as_deref() == Some(a.as_str()),
        };
        // P§13.2: a resting record stands in place of the ordinary one that is not held
        let mut shown: BTreeMap<&RecordKey, &PresenceRecord> = self.resting.iter().filter(|((s, _, _), _)| s == subject).collect();
        shown.extend(self.records.iter().filter(|((s, _, _), _)| s == subject));
        let seen: Vec<&PresenceRecord> = shown.into_values().filter(|r| sees(r)).collect();
        let unrecorded_bound = self
            .bound
            .get(subject)
            .is_some_and(|devices| devices.iter().any(|d| seen.iter().all(|r| r.device != *d)));
        let mut body = json!({"event": "presence", "state": if unrecorded_bound { "available" } else { "offline" }});
        let records: Vec<Value> = seen
            .iter()
            .map(|r| {
                let mut v = json!({"id": r.id, "device": r.device, "seq": r.seq, "expires_at": r.expires_at});
                for (k, f) in [("state", &r.state), ("kid", &r.kid), ("sealed_state", &r.sealed_state), ("audience", &r.audience)] {
                    if let Some(f) = f {
                        v[k] = json!(f);
                    }
                }
                if r.resting {
                    v["resting"] = json!(true);
                }
                v
            })
            .collect();
        if !records.is_empty() {
            body["records"] = Value::Array(records);
        }
        body
    }

    /// P§6 (spec-gap 146): each presence subscription to the subject is notified exactly when its own body changed.
    ///
    /// Spec: §9.3 (spec-gap 238) — a subscription has one body: one that also names `publication` carries the
    /// publication body, and is notified when the publication changes and not when presence does.
    fn presence_changed(&mut self, subject: &str) {
        let changed: Vec<String> = self
            .subscriptions
            .iter()
            .filter(|(_, s)| {
                s.target == subject
                    && s.events.iter().any(|e| e == "presence")
                    && !s.events.iter().any(|e| e == "publication")
                    && self.body_for(s) != s.body
            })
            .map(|(k, _)| k.clone())
            .collect();
        for sid in changed {
            self.notify(&sid, "active", None);
        }
    }

    /// P§6 (spec-gap 144): the first rule that admits a presence subscriber — its own identity, a presented grant, a
    /// capability, the authority's policy — as a subscription template carrying what it fixes (`own`, the grant, the
    /// audience). With no policy for the target only the first three can admit: presence is private by default.
    fn admit_presence(&self, target: &str, identity: &str, m: &Value) -> Option<Admission> {
        if identity == target {
            return Some((true, None, None));
        }
        for claim in m["claims"].as_array().into_iter().flatten() {
            if claim["type"] != "dsip-grant" {
                continue;
            }
            let g = &claim["grant"];
            let id = g["id"].as_str().unwrap_or("");
            let until = g["valid_until"].as_i64().unwrap_or(0);
            if g["verified"].as_bool() != Some(false)
                && g["identity"].as_str() == Some(target)
                && g["to"].as_str() == Some(identity)
                && g["scope"].as_array().is_some_and(|s| s.iter().any(|x| x == "dsip.subscribe"))
                && until > self.now // §12.9: valid while now < valid_until
                && !self.revoked.contains_key(&(target.to_string(), id.to_string()))
            {
                return Some((false, Some((id.to_string(), until)), g["presence_audience"].as_str().map(String::from)));
            }
        }
        if m["capability"].as_str().is_some_and(|t| self.capabilities.get(t).map(String::as_str) == Some(target)) {
            return Some((false, None, None));
        }
        let p = self.policy.get(target)?;
        (p.mode == "public" || p.allow.iter().any(|a| a == identity)).then(|| (false, None, p.audience.clone()))
    }

    fn authorized(&self, target: &str, identity: &str, token: Option<&str>) -> bool {
        if token.is_some_and(|t| self.capabilities.get(t).map(String::as_str) == Some(target)) {
            return true;
        }
        match self.policy.get(target) {
            None => true,
            Some(p) => p.mode == "public" || p.allow.iter().any(|a| a == identity),
        }
    }

    /// §9.3: a target this authority has seen (spec-gap 149 (a)), by class: for `publication`, a published stream; for
    /// `presence`, an identity with a bound device, one whose last binding ended no more than
    /// [`Authority::offline_retention`] ago (2.0, spec-gap 249), or one it holds a policy or an issued capability for.
    fn target_exists(&self, target: &str, class: &str) -> bool {
        if class == "publication" {
            return self.publications.contains_key(target);
        }
        self.known.contains(target)
            || self.is_bound(target)
            || self.resting.keys().any(|(subject, _, _)| subject == target) // P§13.2 (2.0, spec-gap 275)
            || self.last_bound.get(target).is_some_and(|t| self.now - t <= self.offline_retention)
            || self.policy.contains_key(target)
            || self.capabilities.values().any(|t| t == target)
    }

    fn recv_subscribe(&mut self, m: &Value, identity: &str) {
        let target = m["target"].as_str().unwrap_or("").to_string();
        let events: Vec<String> = m["events"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()).unwrap_or_default();
        let expires_in = m["expires_in"].as_i64().unwrap_or(0);
        let id = m["id"].as_str().unwrap_or("").to_string();
        let from = m["from"].as_str().unwrap_or("").to_string();
        // §9.3 (spec-gap 177): a subscription is the subscribing device's; renewal and termination match its device
        let existing = self
            .subscriptions
            .iter()
            .find(|(_, s)| s.device == from && s.target == target && s.events == events)
            .map(|(k, _)| k.clone());
        if expires_in == 0 {
            // §9.3: expires_in 0 terminates a matching subscription
            match existing {
                Some(sid) => {
                    self.subscriptions.remove(&sid);
                    self.event(json!({"subscription": {"id": sid, "state": "terminated"}}));
                }
                None => self.event(json!({"drop": "no-matching-subscription"})),
            }
            return;
        }
        // §9.3 anti-enumeration: unauthorized and nonexistent targets get the identical reject
        // §9.3 (spec-gap 238): a class this authority does not serve, an unregistered one included, contributes
        // nothing: it admits nothing, caps nothing and has no body. The subscribe is admitted only when it names a
        // served class and every served class named admits it by its own rule (presence: P§6; publication: §22), each
        // with its own target test; otherwise the same uniform reject.
        let named = |class: &str| events.iter().any(|e| e == class);
        let (presence, publication) = (named("presence"), named("publication"));
        let admitted = if presence {
            self.admit_presence(&target, identity, m).filter(|_| self.target_exists(&target, "presence"))
        } else {
            Some((false, None, None))
        };
        let Some((own, grant, audience)) = admitted.filter(|_| {
            (presence || publication)
                && (!publication
                    || (self.target_exists(&target, "publication") && self.authorized(&target, identity, m["capability"].as_str())))
        }) else {
            self.send(SendMsg { msg_type: "reject".into(), to: from, session: Some(id), reason: Some("policy.blocked".into()), ..Default::default() });
            return;
        };
        // §9.3: the tightest cap among the served classes named (the semantic stage has refused a longer request)
        let cap = SUBSCRIPTION_EVENTS.iter().filter(|(n, _)| events.iter().any(|e| e == n)).map(|(_, c)| *c).min().unwrap_or(0);
        let lifetime = expires_in.min(cap);
        if let Some(sid) = existing {
            self.subscriptions.remove(&sid);
            self.event(json!({"subscription": {"id": sid, "state": "replaced"}}));
        }
        self.subscriptions.insert(
            id.clone(),
            Subscription {
                subscriber: identity.into(),
                device: from,
                target,
                events,
                expires_at: self.now + lifetime,
                seq: 0,
                own,
                grant,
                audience,
                sealed: m["profiles"].as_array().is_some_and(|p| p.iter().any(|p| p == dsip_core::presence_seal::PROFILE)),
                resting: m["profiles"].as_array().is_some_and(|p| p.iter().any(|p| p == PRESENCE_RESTING_PROFILE)),
                body: Value::Null,
            },
        );
        self.notify(&id, "active", None);
    }

    fn body_for(&self, sub: &Subscription) -> Value {
        if sub.events.iter().any(|e| e == "publication") {
            match self.publications.get(&sub.target) {
                Some(p) => {
                    let mut b = json!({"event": "publication", "state": p.state, "publication": p.publication});
                    if !p.provenance.is_empty() {
                        b["provenance"] = json!(p.provenance);
                    }
                    b
                }
                None => json!({"event": "publication", "state": "unknown"}),
            }
        } else {
            self.presence_body(&sub.target, Some(sub))
        }
    }

    fn send(&mut self, m: SendMsg) {
        self.events.push(Emission::Send(m).to_json());
    }

    fn notify(&mut self, sid: &str, state: &str, reason: Option<&str>) {
        let Some(sub) = self.subscriptions.get_mut(sid) else { return };
        sub.seq += 1;
        let (to, seq) = (sub.device.clone(), sub.seq);
        let body = self.body_for(self.subscriptions.get(sid).expect("exists"));
        self.subscriptions.get_mut(sid).expect("exists").body = body.clone();
        let mut extra = vec![("subscription", json!(sid)), ("seq", json!(seq)), ("state", json!(state))];
        if let Some(r) = reason {
            extra.push(("reason", json!(r)));
        }
        extra.push(("body", body));
        self.send(SendMsg { msg_type: "notify".into(), to, extra, ..Default::default() });
        if state == "terminated" {
            self.subscriptions.remove(sid);
        }
    }

    fn notify_all(&mut self, event: &str, target: &str) {
        let ids: Vec<String> = self
            .subscriptions
            .iter()
            .filter(|(_, s)| s.target == target && s.events.iter().any(|e| e == event))
            .map(|(k, _)| k.clone())
            .collect();
        for sid in ids {
            self.notify(&sid, "active", None);
        }
    }

    fn expire(&mut self) {
        let ending: Vec<(String, bool)> = self
            .subscriptions
            .iter()
            .filter_map(|(k, s)| {
                let lapsed = s.expires_at <= self.now;
                (lapsed || s.grant.as_ref().is_some_and(|(_, until)| *until <= self.now)).then(|| (k.clone(), lapsed))
            })
            .collect();
        for (sid, lapsed) in ending {
            if lapsed {
                // §9.3: soft state — lapsed subscriptions end with a terminal notify carrying session.expired
                self.notify(&sid, "terminated", Some("session.expired"));
            } else {
                self.notify(&sid, "terminated", Some("policy.terminated")); // P§7: the admitting grant (the share) ended
            }
        }
        // P§7: a revocation is kept until the revoked grant's valid_until
        let now = self.now;
        let touched = &mut self.touched;
        self.revoked.retain(|(identity, grant), until| {
            let keep = *until > now;
            if let (false, Some(t)) = (keep, touched.as_mut()) {
                t.insert(KeptKey::Revocation(identity.clone(), grant.clone()));
            }
            keep
        });
        // §9.3: past the window a target is unseen again (2.0, spec-gap 249)
        let window = self.offline_retention;
        self.last_bound.retain(|_, t| now - *t <= window);
        // P§8: past the publish interval a last accepted time refuses nothing
        self.last_accepted.retain(|(device, audience, resting), at| {
            let keep = now - *at < PUBLISH_INTERVAL_S;
            if let (false, Some(t)) = (keep, touched.as_mut()) {
                t.insert(KeptKey::Accepted(device.clone(), audience.clone(), *resting));
            }
            keep
        });
        let expired: Vec<String> = self
            .publications
            .iter()
            .filter(|(_, p)| (p.state == "live" || p.state == "scheduled") && p.expires_at <= self.now)
            .map(|(k, _)| k.clone())
            .collect();
        for stream in expired {
            self.publications.get_mut(&stream).expect("exists").state = "expired".into();
            self.touch(|| KeptKey::Publication(stream.clone()));
            self.event(json!({"publication": {"stream": stream, "state": "expired"}}));
            self.notify_all("publication", &stream);
        }
        // P§3: records past expires_at, and every record of a device whose grace ran out, are dropped; one notify per
        // subscription whose body changed, subjects in order
        let mut changed = BTreeSet::new();
        let graced: BTreeSet<(String, String)> = self.grace_until.iter().filter(|(_, g)| **g <= self.now).map(|(k, _)| k.clone()).collect();
        let now = self.now;
        let touched = &mut self.touched;
        self.records.retain(|(subject, device, audience), r| {
            let keep = r.expires_at > now && !graced.contains(&(subject.clone(), device.clone()));
            if !keep {
                if let Some(t) = touched.as_mut() {
                    t.insert(KeptKey::Record(subject.clone(), device.clone(), audience.clone()));
                }
                changed.insert(subject.clone());
            }
            keep
        });
        self.resting.retain(|(subject, device, audience), r| {
            let keep = r.expires_at > now; // P§13.2: no grace ends it
            if !keep {
                if let Some(t) = touched.as_mut() {
                    t.insert(KeptKey::Resting(subject.clone(), device.clone(), audience.clone()));
                }
                changed.insert(subject.clone());
            }
            keep
        });
        for d in graced {
            self.grace_until.remove(&d);
        }
        for subject in changed {
            self.presence_changed(&subject);
        }
    }

    /// README `presence` snapshot: `{subject: {device: {seq, state, expires_at, grace_until?}}}` (P§3); a record with
    /// an audience is keyed `device/audience` (P§6).
    pub fn snapshot_presence(&self) -> Value {
        let mut out = serde_json::Map::new();
        for ((subject, device, audience), r) in &self.records {
            let mut snap = json!({"seq": r.seq, "expires_at": r.expires_at});
            match (&r.state, &r.kid) {
                (Some(st), _) => snap["state"] = json!(st),
                (None, Some(kid)) => snap["kid"] = json!(kid),
                (None, None) => {}
            }
            if let Some(g) = self.grace_until.get(&(subject.clone(), device.clone())) {
                snap["grace_until"] = json!(g);
            }
            let key = if audience.is_empty() { device.clone() } else { format!("{device}/{audience}") };
            out.entry(subject.clone()).or_insert_with(|| json!({}))[key] = snap;
        }
        Value::Object(out)
    }

    /// README `resting` snapshot: the resting records held, keyed as [`Authority::snapshot_presence`] keys them (P§13.2).
    pub fn snapshot_resting(&self) -> Value {
        let mut out = serde_json::Map::new();
        for ((subject, device, audience), r) in &self.resting {
            let mut snap = json!({"seq": r.seq, "expires_at": r.expires_at});
            match (&r.state, &r.kid) {
                (Some(st), _) => snap["state"] = json!(st),
                (None, Some(kid)) => snap["kid"] = json!(kid),
                (None, None) => {}
            }
            let key = if audience.is_empty() { device.clone() } else { format!("{device}/{audience}") };
            out.entry(subject.clone()).or_insert_with(|| json!({}))[key] = snap;
        }
        Value::Object(out)
    }

    /// README `publications` snapshot.
    pub fn snapshot_publications(&self) -> Value {
        let m: serde_json::Map<String, Value> = self
            .publications
            .iter()
            .map(|(s, p)| (s.clone(), json!({"publication": p.publication, "publisher": p.publisher, "state": p.state})))
            .collect();
        Value::Object(m)
    }

    /// README `subscriptions` snapshot.
    pub fn snapshot_subscriptions(&self) -> Value {
        let m: serde_json::Map<String, Value> = self
            .subscriptions
            .iter()
            .map(|(k, s)| {
                let mut v = json!({"subscriber": s.subscriber, "target": s.target, "events": s.events, "seq": s.seq, "expires_at": s.expires_at});
                // P§6: how a presence subscription was admitted, when not by policy or a capability
                if s.own {
                    v["own"] = json!(true);
                }
                if let Some((g, _)) = &s.grant {
                    v["grant"] = json!(g);
                }
                if let Some(a) = &s.audience {
                    v["audience"] = json!(a);
                }
                if s.sealed {
                    v["sealed"] = json!(true);
                }
                if s.resting {
                    v["resting"] = json!(true);
                }
                (k.clone(), v)
            })
            .collect();
        Value::Object(m)
    }
}

/// Abbreviate a verified full payload into the authority's message view (it reads the payload directly).
pub fn message_of(m: &Message) -> Value {
    serde_json::to_value(m).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// At a host's bound on all revocations, the identity with most gives up the one whose grant ends first, and one with a
    /// single revocation keeps it. Spec: §19.4; DSIP spec-gap 235.
    #[test]
    fn at_the_hosts_bound_who_holds_most_gives_one_up() {
        let mut a = Authority::new(NOW, HashMap::new());
        let revoke = |a: &mut Authority, identity: &str, grant: &str, until: i64| {
            a.learn_identity(&format!("{identity}-device"), identity);
            a.recv_value(&json!({"type": "grant-revocation", "from": format!("{identity}-device"), "grant": grant, "valid_until": until}));
        };
        revoke(&mut a, "alice", "g1", NOW + 10);
        assert!(!a.revocation_can_give_way(), "nobody loses the only one it has");
        a.make_room_for_revocation();
        assert!(a.grant_revoked("alice", "g1"));
        for (grant, until) in [("m1", 300), ("m2", 200), ("m3", 400)] {
            revoke(&mut a, "mallory", grant, NOW + until);
        }
        assert!(a.revocation_can_give_way());
        a.make_room_for_revocation();
        assert_eq!(a.revocations_held(), 3);
        assert!(!a.grant_revoked("mallory", "m2") && a.grant_revoked("mallory", "m1") && a.grant_revoked("alice", "g1"));
    }

    const NOW: i64 = 1_790_000_000;
}
