//! The mailbox: durable store, sync and live push, KeyPackage directory, group registration.
//!
//! Spec: M§4.4 (`sync` retains; `queue` deletes once every registered device has acknowledged),
//! M§5.4 (cursors, pagination, live push), M§5.5 (single-use KeyPackages, last resort, per-device
//! bound), M§5.7 (configuration and grant revocation; the introductions the owner sent, each answered by the
//! identity it was sent to; the grants the owner holds, each followed by the identity that issued it), M§14.1 with
//! core §19.4 (first contact: the sender's limit answered, the inbox's bounds never, the oldest held giving way — 2.0,
//! spec-gap 240), M§6.6 (pending registration, bound, TTL, hub match), M§11.2 (ephemeral never stored), M§12.2 (archive first-wins, refused in `queue`),
//! M§14.2 (first-contact authorization, `origin` on hub-forwarded welcomes), M§15.5 (unknown recipients),
//! M§5.2 (forwarding an owner device's deposit to its group's hub), M§5.6 and M§8.4 (the blob endpoint —
//! [`blob_put`], [`blob_get`]), M§4.3 with §7.4 (2.0, spec-gap 234: a device's access lasts as long as the delegation
//! it bound with — at its `expires_at` the live binding is closed and the device's owner operations are refused
//! `policy.blocked` until it binds again with one that verifies; registration and KeyPackages stay).
//!
//! Impl: cursors are `c:` plus 16 lowercase hex digits of a per-mailbox counter; a grant is
//! presented already verified (signature checks are the envelope pipeline's job), and so is an `origin`
//! (its identity, group and `issued_at`); forwarding targets and `origin` refusals are spec-gaps 45 and 46.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::checks::MAILBOX_MODES;

/// Maximum one-time KeyPackages kept per device.
///
/// Spec: M§5.5 (RECOMMENDED bound).
pub const KEY_PACKAGES_PER_DEVICE: i64 = 100;

/// Grant scopes that authorize messaging first contact.
///
/// Spec: M§14.2 condition 2.
pub const MESSAGE_GRANT_SCOPES: &[&str] = &["dsip.message", "dsip.invite"];

/// The steps an owner device makes: each is refused `policy.blocked` once the delegation the device bound with has
/// ended.
///
/// Spec: M§4.3, §7.4 (2.0, spec-gap 234).
pub const OWNER_OPERATIONS: &[&str] = &["sync", "config", "archive", "kp_upload", "forward", "forward_failed"];

/// Maximum distance between a hub-forwarded welcome's `origin` and the hub deposit, seconds.
///
/// Spec: M§14.2.
pub const ORIGIN_SKEW_S: i64 = 300;

/// How long a mailbox holds a moved group's new hub off while the old hub's items through `handover_seq` are
/// still missing, seconds, from the `mailbox-config` that named the new hub.
///
/// Spec: M§7.4 (RECOMMENDED 300 s). Impl (spec-gap 71): a mailbox's own choice, `handover_wait` in a vector context.
pub const HANDOVER_WAIT_S: i64 = 300;

/// How many held grants (`mailbox-config` `grants_held`) a mailbox keeps for its owner; past it the one listed longest
/// ago is dropped.
///
/// Spec: M§5.7 (2.0, spec-gap 241) — a mailbox MAY bound them at no fewer than 256. Impl: 512, twice what one
/// `mailbox-config` lists.
pub const GRANTS_HELD_KEPT: usize = 512;

/// How many introductions the owner sent a mailbox keeps, of each of the two lists (`mailbox-config`
/// `introductions_sent`, `introductions`); past it the oldest is dropped, and an answer to it is a grant nobody asked for
/// (M§14.1): counted, and held like any.
///
/// Spec: M§5.7 (at most 256 per message; the lists are durable). Impl: the section sets no bound on what is held. 1,024 is
/// four messages full of introductions that nobody has answered.
pub const INTRODUCTIONS_KEPT: usize = 1_024;

/// How many groups an owner may have registered, and how many grants it may have revoked: a `mailbox-config` that would go
/// past either is refused `mailbox.quota-exceeded` and changes nothing.
///
/// Spec: M§5.7, M§4.4 (what a mailbox keeps for its owner is bounded). Impl: neither is in the owner's bytes, so they have
/// a bound of their own. Nothing is dropped to make room: a revoked grant would count again, and a group's items would be
/// refused. 10,000 of either is many years of a person's conversations.
pub const LISTED_KEPT: usize = 10_000;

/// How many senders the first-contact window follows at once (§19.4). Past it one that is not followed yet is answered as
/// over its limit, since it cannot be counted.
///
/// Spec: §19.4 (the sender's limit is mandatory). Impl: the bound is reached by senders alone and says nothing of any
/// recipient; a relay has the same.
pub const SENDERS_FOLLOWED: usize = 200_000;

/// The longest identity a held grant's entry keeps as it is ([`issuer`]).
const ISSUER_MAX: usize = 128;

/// The hub a group moved from (M§7.4, spec-gap 60) and how far its delivery got (spec-gap 71).
#[derive(Serialize, Deserialize, Clone)]
struct Previous {
    hub: String,
    /// `handover_seq`: the seq the old hub gave the moving commit.
    through: i64,
    /// When the owner's device named the new hub; the wait for the old hub's last items starts here.
    #[serde(default)]
    since: i64,
    /// The group's highest stored seq when the wait expired and the new hub was admitted regardless.
    #[serde(default)]
    released: Option<i64>,
    /// Seqs the old hub delivered after the wait expired, stored out of order.
    #[serde(default)]
    late: Vec<i64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Group {
    hub: String,
    state: String,
    since: i64,
    items: i64,
    #[serde(default)]
    high_seq: i64,
    /// The hub the group moved from and the seq of the commit that moved it (M§7.4, spec-gap 60).
    #[serde(default)]
    previous: Option<Previous>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Item {
    cursor: String,
    n: i64,
    class: String,
    group: String,
    expires_at: Option<i64>,
    seq: Option<i64>,
    /// Digest of a welcome's MLS bytes, which tells a redelivery from a new invitation (spec-gap 66).
    #[serde(default)]
    digest: Option<String>,
    /// Bytes the deposit declared, counted against the owner's quota (spec-gap 99).
    #[serde(default)]
    size: i64,
    /// Of a first-contact item: the recipient whose inbox it counts for (§19.4, spec-gap 240), empty for one outside the
    /// counts (a solicited grant, an introduction with a valid token). `None` for any other item, and in a state saved
    /// before this was kept ([`Mailbox::from_full_state`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    counted: Option<String>,
}

/// The KeyPackages held for a device, each as the time it ends at, `None` for one that has no end.
///
/// Spec: M§5.5 "How long a KeyPackage is kept" (2.0, spec-gap 260).
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(from = "SavedKeyPackages")]
struct KeyPackages {
    /// The one-time ones, in the order they came.
    one_time: Vec<Option<i64>>,
    /// The last-resort one, or none.
    last_resort: Vec<Option<i64>>,
}

impl KeyPackages {
    /// Drop those that have ended at `now` (§12.9: the end is the first instant they have).
    fn end(&mut self, now: i64) {
        for ends in [&mut self.one_time, &mut self.last_resort] {
            ends.retain(|until| until.is_none_or(|t| t > now));
        }
    }

    /// Whether any has ended at `now`.
    fn ended(&self, now: i64) -> bool {
        self.one_time.iter().chain(&self.last_resort).flatten().any(|t| *t <= now)
    }
}

/// [`KeyPackages`] as a state holds them: a state from before their ends were kept has how many there are, and whether
/// there is a last-resort one.
#[derive(Deserialize)]
struct SavedKeyPackages {
    one_time: Ends,
    last_resort: Ends,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Ends {
    Has(bool),
    Count(i64),
    Each(Vec<Option<i64>>),
}

impl From<Ends> for Vec<Option<i64>> {
    fn from(e: Ends) -> Self {
        match e {
            Ends::Has(has) => vec![None; usize::from(has)],
            Ends::Count(n) => vec![None; n.max(0) as usize],
            Ends::Each(ends) => ends,
        }
    }
}

impl From<SavedKeyPackages> for KeyPackages {
    fn from(s: SavedKeyPackages) -> KeyPackages {
        KeyPackages { one_time: s.one_time.into(), last_resort: s.last_resort.into() }
    }
}

/// Mailbox state for one served owner.
#[derive(Clone, Serialize, Deserialize)]
pub struct Mailbox {
    now: i64,
    owner: String,
    serves: BTreeSet<String>,
    devices: Vec<String>,
    mode: String,
    admit: String,
    pending_ttl: i64,
    pending_max: i64,
    /// The owner's quota in bytes (M§4.3 `quota_bytes`); `None` = unlimited (spec-gap 99).
    #[serde(default)]
    quota: Option<i64>,
    #[serde(default = "default_handover_wait")]
    handover_wait: i64,
    groups: BTreeMap<String, Group>,
    kp: BTreeMap<String, KeyPackages>,
    revoked: BTreeSet<String>,
    items: Vec<Item>,
    counter: i64,
    acks: HashMap<String, i64>,
    #[serde(skip)]
    bound: BTreeSet<String>,
    #[serde(with = "archived_index")]
    archived: HashMap<(String, i64), String>,
    intro_limit: usize,
    intro_window: i64,
    inbox_cap: usize,
    intro_log: HashMap<String, Vec<i64>>,
    /// When the keys of `intro_log` with no time left in the window were last taken out ([`Mailbox::recent`]): not state.
    #[serde(skip)]
    intro_swept: Option<i64>,
    /// Introductions the owner sent and has no answer for yet (`mailbox-config` `introductions_sent`, spec-gap 81).
    #[serde(default)]
    introductions_sent: Vec<String>,
    /// Introductions the owner sent and has no answer for yet, each with the identity it was sent to
    /// (`mailbox-config` `introductions`, M§5.7, spec-gap 239): id → that identity.
    #[serde(default)]
    introductions: BTreeMap<String, String>,
    /// Grants the owner holds, `(id, the identity that issued it)`, the one listed longest ago first, at most
    /// [`GRANTS_HELD_KEPT`] (`mailbox-config` `grants_held`, M§5.7, spec-gap 241). The identity is as [`issuer`] writes it.
    #[serde(default)]
    grants_held: Vec<(String, String)>,
    /// Owner device → the `expires_at` of the delegation it bound with (M§4.3, §7.4; spec-gap 234). A device not
    /// listed has no end. Kept across a restart.
    #[serde(default)]
    link_until: BTreeMap<String, i64>,
    /// Cursors stored and dropped since the host last saved them ([`Mailbox::changes`]): not state.
    #[serde(skip)]
    changes: Changes,
}

/// What a host saving item by item needs: the cursors stored and those dropped, in order.
#[derive(Clone, Default)]
struct Changes {
    stored: Vec<String>,
    dropped: Vec<String>,
}

fn default_handover_wait() -> i64 {
    HANDOVER_WAIT_S
}

/// The archive index as a list of `[group, seq, cursor]`: JSON object keys cannot be tuples.
mod archived_index {
    use std::collections::HashMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(m: &HashMap<(String, i64), String>, ser: S) -> Result<S::Ok, S::Error> {
        let mut v: Vec<(&String, i64, &String)> = m.iter().map(|((g, s), c)| (g, *s, c)).collect();
        v.sort();
        v.serialize(ser)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<HashMap<(String, i64), String>, D::Error> {
        Ok(Vec::<(String, i64, String)>::deserialize(de)?.into_iter().map(|(g, s, c)| ((g, s), c)).collect())
    }
}

fn s(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

/// What a held grant's entry keeps of the identity `did`: the identity, or the SHA-256 of one longer than
/// [`ISSUER_MAX`]. Two are equal when the identities are the same string.
///
/// Impl: a DID has no length limit in the schemas (a composite `did:key` is over 2 KB), and an owner's state is written
/// whole when it changes; this bounds an entry as [`GRANTS_HELD_KEPT`] bounds their number.
fn issuer(did: &str) -> String {
    use sha2::Digest as _;
    if did.len() <= ISSUER_MAX {
        return did.to_string();
    }
    let hex: String = sha2::Sha256::digest(did.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

/// Cursor text for counter value `n`.
pub fn cursor(n: i64) -> String {
    format!("c:{n:016x}")
}

/// Counter value of a cursor this mailbox format could have issued: exactly the text [`cursor`] gives an item, the first
/// of which is 1. Another spelling of the number (upper case, a sign) was never issued, nor was 0.
///
/// Spec: M§5.4 (2.0, spec-gap 253) — "Cursors are compared as strings."
pub fn cursor_num(c: &Value) -> Option<i64> {
    let c = c.as_str()?;
    let n = i64::from_str_radix(c.strip_prefix("c:")?, 16).ok()?;
    (n > 0 && cursor(n) == c).then_some(n)
}

impl Mailbox {
    /// A mailbox from a vector `context`.
    pub fn new(ctx: &Value) -> Mailbox {
        let now = ctx["now"].as_i64().unwrap_or(0);
        let owner = s(&ctx["owner"]);
        let serves = match ctx["serves"].as_array() {
            Some(a) => a.iter().map(s).collect(),
            None => BTreeSet::from([owner.clone()]),
        };
        let mut devices: Vec<String> = ctx["devices"].as_array().into_iter().flatten().map(s).collect();
        devices.sort();
        let groups = ctx["groups"]
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(g, r)| (g.clone(), Group { hub: s(&r["hub"]), state: s(&r["state"]), since: now, items: 0, high_seq: 0, previous: None }))
                    .collect()
            })
            .unwrap_or_default();
        let kp = ctx["key_packages"]
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(d, k)| {
                        let one_time = Ends::Count(k["one_time"].as_i64().unwrap_or(0));
                        let last_resort = Ends::Has(k["last_resort"].as_bool().unwrap_or(false));
                        (d.clone(), SavedKeyPackages { one_time, last_resort }.into())
                    })
                    .collect()
            })
            .unwrap_or_default();
        Mailbox {
            now,
            owner,
            serves,
            devices,
            mode: ctx["mode"].as_str().unwrap_or("sync").to_string(),
            admit: ctx["admit"].as_str().unwrap_or("grant").to_string(),
            pending_ttl: ctx["pending_group_ttl"].as_i64().unwrap_or(604_800),
            pending_max: ctx["pending_group_max_items"].as_i64().unwrap_or(500),
            quota: ctx["quota_bytes"].as_i64(),
            handover_wait: ctx["handover_wait"].as_i64().unwrap_or(HANDOVER_WAIT_S),
            groups,
            kp,
            revoked: BTreeSet::new(),
            items: vec![],
            counter: 0,
            acks: HashMap::new(),
            bound: BTreeSet::new(),
            archived: HashMap::new(),
            intro_limit: ctx["intro_limit"].as_u64().unwrap_or(5) as usize,
            intro_window: ctx["intro_window"].as_i64().unwrap_or(3600),
            inbox_cap: ctx["inbox_cap"].as_u64().unwrap_or(16) as usize,
            intro_log: HashMap::new(),
            intro_swept: None,
            introductions_sent: Vec::new(),
            introductions: BTreeMap::new(),
            grants_held: Vec::new(),
            link_until: ctx["delegation_until"]
                .as_object()
                .map(|m| m.iter().filter_map(|(d, t)| Some((d.clone(), t.as_i64()?))).collect())
                .unwrap_or_default(),
            changes: Changes::default(),
        }
    }

    /// Everything a mailbox keeps across a restart: items, cursor counter, acknowledgements, registrations (with their
    /// pending age and bound), KeyPackages, revoked grants, the archive index and the first-contact rate window.
    ///
    /// Spec: M§4.4, M§5.4, M§5.5, M§5.7, M§6.6, M§12.2, §19.4. Impl (spec-gap 59): live bindings are not state; a
    /// restarted mailbox pushes nothing until a device syncs live again.
    pub fn full_state(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// A mailbox restored from [`Mailbox::full_state`], with no live bindings; `None` if the value is not one.
    ///
    /// Impl (spec-gap 240): a state saved before items said whose inbox they count for has introductions, which all
    /// were counted, and grants, of which it does not say which were solicited. Those introductions count for the owner;
    /// those grants do not, so that a solicited one never gives way (§19.4, M§14.1).
    pub fn from_full_state(v: &Value) -> Option<Mailbox> {
        let mut m: Mailbox = serde_json::from_value(v.clone()).ok()?;
        for it in m.items.iter_mut().filter(|it| it.class == "introduction" && it.counted.is_none()) {
            it.counted = Some(m.owner.clone());
        }
        Some(m)
    }

    /// The owner's mailbox mode (M§4.4): `sync` or `queue`.
    pub fn mode(&self) -> &str {
        &self.mode
    }

    /// The mailbox's clock, seconds; a host advances it with `advance` events.
    pub fn now(&self) -> i64 {
        self.now
    }

    /// The owner's registered devices.
    pub fn devices(&self) -> &[String] {
        &self.devices
    }

    /// Set the owner's registered devices (M§4.4: those that have completed a verified `hello`
    /// within the retention window). A host calls this as devices bind; vectors set it in `context`.
    pub fn register_devices(&mut self, devices: &[String]) {
        let mut d: Vec<String> = devices.to_vec();
        d.sort();
        d.dedup();
        self.devices = d;
    }

    /// Apply one event and return what the mailbox emits.
    pub fn step(&mut self, ev: &Value) -> Vec<Value> {
        let Some((name, e)) = ev.as_object().and_then(|m| m.iter().next()) else { return vec![] };
        if OWNER_OPERATIONS.contains(&name.as_str()) && self.delegation_ended(e["device"].as_str().unwrap_or("")) {
            // M§4.3 (2.0, spec-gap 234): access lasts as long as the delegation the device bound with; refused
            // before anything else is looked at, and nothing else about the device changes
            return Self::error(&e["device"], &e["id"], "policy.blocked");
        }
        match name.as_str() {
            "advance" => self.advance(e.as_i64().unwrap_or(0)),
            "welcome" => self.welcome(e),
            "forward" => self.forward(e),
            "forward_failed" => {
                // M§9.4 (spec-gap 72): a forwarded deposit the mailbox could not hand to the hub (connection refused
                // or lost) is answered mailbox.hub-unreachable, so the device keeps it pending and retries
                Self::error(&e["device"], &e["id"], "mailbox.hub-unreachable")
            }
            "first_contact" => self.first_contact(e),
            "hub_deposit" => self.hub_deposit(e),
            "sync" => self.sync(e),
            "unbind" => {
                self.bound.remove(&s(&e["device"]));
                vec![]
            }
            "config" => self.config(e),
            "archive" => self.archive(e),
            "kp_upload" => self.kp_upload(e),
            "kp_fetch" => self.kp_fetch(e),
            "delegation" => {
                // M§4.3, §7.4 (2.0, spec-gap 234): the device bound again with a delegation that verified. Only the
                // end moves: a live binding still comes from a `sync` with `live: true`
                if let (Some(device), Some(until)) = (e["device"].as_str(), e["until"].as_i64()) {
                    self.link_until.insert(device.to_string(), until);
                }
                vec![]
            }
            "restart" => {
                // spec-gap 59: everything durable survives; live bindings are connections and do not
                if let Some(m) = Mailbox::from_full_state(&self.full_state()) {
                    *self = m;
                }
                vec![]
            }
            _ => vec![],
        }
    }

    /// Whether the delegation `device` bound with has ended at the mailbox's clock (M§4.3, §7.4; spec-gap 234).
    fn delegation_ended(&self, device: &str) -> bool {
        self.link_until.get(device).is_some_and(|until| *until <= self.now)
    }

    /// When the delegation `device` bound with ends, if the mailbox was told ([`Mailbox::step`] `delegation`).
    ///
    /// Spec: M§4.3, §7.4 (2.0, spec-gap 234).
    pub fn delegation_until(&self, device: &str) -> Option<i64> {
        self.link_until.get(device).copied()
    }

    fn error(to: &Value, id: &Value, reason: &str) -> Vec<Value> {
        vec![json!({"error": {"to": to, "in_reply_to": id, "reason": reason}})]
    }

    fn grant_ok(&self, grant: &Value, grantee: &str, target: &str) -> bool {
        grant.is_object()
            && grant["from"].as_str() == Some(target)
            && grant["to"].as_str() == Some(grantee)
            && grant["scope"].as_array().into_iter().flatten().any(|sc| MESSAGE_GRANT_SCOPES.contains(&sc.as_str().unwrap_or("")))
            && grant["valid_until"].as_i64().unwrap_or(0) > self.now
            && !self.revoked.contains(&s(&grant["id"]))
    }

    /// Keep the items `keep` accepts, noting each dropped cursor for the host ([`Mailbox::changes`]).
    fn drop_items(&mut self, keep: impl Fn(&Item) -> bool) {
        let dropped = &mut self.changes.dropped;
        self.items.retain(|it| {
            let k = keep(it);
            if !k {
                dropped.push(it.cursor.clone());
            }
            k
        });
    }

    /// The cursors stored and those dropped since [`Mailbox::saved`], for a host that saves item by item: its
    /// payload for each cursor lives while the machine holds it (M§5.4). A cursor can be in both.
    ///
    /// Spec: none (infrastructure).
    pub fn changes(&self) -> (&[String], &[String]) {
        (&self.changes.stored, &self.changes.dropped)
    }

    /// The host has saved [`Mailbox::changes`].
    ///
    /// Spec: none (infrastructure).
    pub fn saved(&mut self) {
        self.changes = Changes::default();
    }

    /// Count every item held as stored since the last save: a host writing this machine whole, once.
    ///
    /// Spec: none (infrastructure).
    pub fn all_stored(&mut self) {
        self.changes.stored = self.items.iter().map(|it| it.cursor.clone()).collect();
    }

    /// The machine's record of the item at `cursor`, as [`Mailbox::full_state`] lists it under `items`.
    ///
    /// Spec: none (infrastructure).
    pub fn record(&self, cursor: &str) -> Option<Value> {
        let n = cursor_num(&json!(cursor))?;
        // items are held in the order they were stored, which is cursor order
        let i = self.items.binary_search_by_key(&n, |it| it.n).ok()?;
        serde_json::to_value(&self.items[i]).ok()
    }

    /// [`Mailbox::full_state`] with `items` empty: what a host saving the items one by one ([`Mailbox::record`])
    /// saves for the rest. [`Mailbox::from_full_state`] takes it back with the records put under `items`.
    ///
    /// Spec: none (infrastructure).
    pub fn full_state_without_items(&mut self) -> Value {
        let items = std::mem::take(&mut self.items);
        let v = self.full_state();
        self.items = items;
        v
    }

    /// Bytes held for the owner: the declared sizes of the retained items (spec-gap 99).
    pub fn used_bytes(&self) -> i64 {
        self.items.iter().map(|it| it.size).sum()
    }

    /// Spec: M§4.3 `quota_bytes`, M§4.4, M§14.3. Impl (spec-gap 99): would storing this deposit's declared `size`
    /// take the owner past the quota? Checked after the duplicate checks (a redelivery stores nothing) and before
    /// anything is stored or registered.
    fn over_quota(&self, e: &Value) -> bool {
        self.quota.is_some_and(|q| self.used_bytes() + e["size"].as_i64().unwrap_or(0) > q)
    }

    /// Set the owner's quota (M§4.3 `quota_bytes`; `None` = unlimited). A host applies its configuration after
    /// reloading saved state, which may predate the quota (spec-gap 99).
    pub fn set_quota(&mut self, quota: Option<i64>) {
        self.quota = quota;
    }

    /// Go by the operator's limits in `ctx`, a context as [`Mailbox::new`] takes it: `intro_limit`, `intro_window` and
    /// `inbox_cap` (§19.4), and `handover_wait` (M§7.4). One it does not name stays. A host applies its configuration
    /// after reloading saved state, which has those of the time it was saved. What is held stays until a new item needs
    /// the room.
    ///
    /// Spec: §19.4, M§7.4. Impl: `admit` is not among them: the owner sets it with `mailbox-config` (M§5.7), the operator's
    /// is what a new mailbox starts with, and a saved state does not say which of the two its value is.
    pub fn set_limits(&mut self, ctx: &Value) {
        let count = |k: &str, now: usize| ctx[k].as_u64().map_or(now, |n| n as usize);
        self.intro_limit = count("intro_limit", self.intro_limit);
        self.inbox_cap = count("inbox_cap", self.inbox_cap);
        self.intro_window = ctx["intro_window"].as_i64().unwrap_or(self.intro_window);
        self.handover_wait = ctx["handover_wait"].as_i64().unwrap_or(self.handover_wait);
    }

    /// Record the declared size on the item just stored.
    fn size_last(&mut self, e: &Value) {
        if let Some(it) = self.items.last_mut() {
            it.size = e["size"].as_i64().unwrap_or(0);
        }
    }

    fn store(&mut self, class: &str, group: &str, depositor: Option<&str>) -> (String, Vec<Value>) {
        if class == "group-info" {
            // M§5.2: latest per group only
            self.drop_items(|it| !(it.group == group && it.class == "group-info"));
        }
        self.counter += 1;
        let c = cursor(self.counter);
        self.items.push(Item { cursor: c.clone(), n: self.counter, class: class.into(), group: group.into(), expires_at: None, seq: None,
            digest: None, size: 0, counted: None });
        self.changes.stored.push(c.clone());
        let pushes =
            self.bound.iter().filter(|d| Some(d.as_str()) != depositor).map(|d| json!({"push": {"to": d, "cursor": c}})).collect();
        (c, pushes)
    }

    /// Whether a first-contact deposit (the `first_contact` event's object) is one the owner's lists admit whatever the
    /// first-contact budgets have taken: a `grant` that answers an introduction it sent
    /// ([`Mailbox::answers_introduction`]) or follows a grant it holds, or that is one of those deposited again. Nothing
    /// is consumed here.
    ///
    /// Spec: M§5.7, M§14.1 (spec-gaps 81, 239, 241).
    pub fn solicited(&self, e: &Value) -> bool {
        self.answers_introduction(e) || self.follows_held(e) || self.deposited_again(e)
    }

    /// Whether a first-contact deposit is a `grant` whose own id is entered with its signer's identity: one deposited
    /// again, whose first `accepted` was lost after it had taken the entry it names.
    ///
    /// Spec: M§5.7 (2.0, spec-gap 241). Impl: asked after the two rules that change an entry.
    fn deposited_again(&self, e: &Value) -> bool {
        let id = e["grant"].as_str().or(e["id"].as_str()).unwrap_or("");
        s(&e["kind"]) == "grant" && self.holds(id, e["sender_identity"].as_str().unwrap_or(""))
    }

    /// Whether grant `id` is entered with `from` as the identity that issued it, the two compared as strings.
    fn holds(&self, id: &str, from: &str) -> bool {
        self.grants_held.iter().any(|(held, by)| held == id && *by == issuer(from))
    }

    /// Whether a first-contact deposit is a `grant` that follows one the owner listed in `grants_held`: its `session`
    /// names the entry, and its signer acts for the identity that issued it (the two compared as strings). An id that
    /// has an introduction entry of either kind is an introduction's and is not looked for here.
    ///
    /// Spec: M§5.7, M§14.1 (2.0, spec-gap 241), core §19.4.
    fn follows_held(&self, e: &Value) -> bool {
        let session = e["session"].as_str().unwrap_or("");
        s(&e["kind"]) == "grant"
            && !self.introductions.contains_key(session)
            && !self.introductions_sent.iter().any(|x| x == session)
            && self.holds(session, e["sender_identity"].as_str().unwrap_or(""))
    }

    /// Enter grant `id`, issued by `from`, as the latest of those held. An id held already keeps one entry.
    ///
    /// Spec: M§5.7 (2.0, spec-gap 241). Impl: listing an id again makes it the latest, so the ones dropped at the bound
    /// are those no device has listed for longest.
    fn hold_grant(&mut self, id: String, from: &str) {
        self.grants_held.retain(|(held, _)| *held != id);
        self.grants_held.push((id, issuer(from)));
        let over = self.grants_held.len().saturating_sub(GRANTS_HELD_KEPT);
        self.grants_held.drain(..over);
    }

    /// Enter the grant a `first_contact` event carries, by its own id, with the identity its signer acts for.
    fn enter(&mut self, e: &Value) {
        let id = e["grant"].as_str().or(e["id"].as_str()).unwrap_or("").to_string();
        self.hold_grant(id, e["sender_identity"].as_str().unwrap_or(""));
    }

    /// Whether a first-contact deposit (the `first_contact` event's object) is the answer to an introduction the owner
    /// listed: a `grant` whose `session` names one. For an introduction listed with the identity it was sent to
    /// (`introductions`), only a grant of that identity is; from another identity it is unsolicited and the entry
    /// stays for the answer. An id listed both ways is held to that identity. The two identities are compared as the
    /// strings they are. Nothing is consumed here.
    ///
    /// Spec: M§5.7, M§14.1 (spec-gaps 81, 239), core §19.4 (the answer to an introduction is the introduced
    /// identity's).
    pub fn answers_introduction(&self, e: &Value) -> bool {
        if s(&e["kind"]) != "grant" {
            return false;
        }
        let session = e["session"].as_str().unwrap_or("");
        match self.introductions.get(session) {
            Some(to) => *to == s(&e["sender_identity"]),
            None => self.introductions_sent.iter().any(|x| x == session),
        }
    }

    /// The first-contact times under `key` that are still inside the window, at the mailbox's clock.
    ///
    /// Impl: a key with no time left in the window says nothing, and any number of senders passes through a mailbox. Such
    /// keys are looked for once in an eighth of the window, not at every deposit, and are kept no longer than that.
    fn recent(&mut self, key: &str) -> &mut Vec<i64> {
        self.sweep_intro_log();
        let (now, window) = (self.now, self.intro_window);
        let log = self.intro_log.entry(key.to_string()).or_default();
        log.retain(|t| *t > now - window);
        log
    }

    fn sweep_intro_log(&mut self) {
        let (now, window) = (self.now, self.intro_window);
        if self.intro_swept.is_none_or(|at| now - at > window / 8) {
            self.intro_swept = Some(now);
            self.intro_log.retain(|_, log| log.last().is_some_and(|t| *t > now - window));
        }
    }

    /// Spec: core §19.4 carried to mailboxes, M§14.1 (2.0, spec-gap 240). Only the sender's own limit is answered. The
    /// recipient's inbox bounds what is held and never answers: at its limit, and at the hold bound, the oldest counted
    /// item held gives way to the new one, silently. A solicited grant, and an introduction with `token` (it bears a
    /// contact token the host found valid), are outside both counts and do not give way. An unknown recipient is accepted
    /// without holding; what is held is held until the envelope expires (spec-gap 54).
    ///
    /// `grant` is the carried grant's own id, the one entered in `grants_held` (M§5.7): a trace gives one id, the
    /// event's, for the deposit and for the grant in it; a host gives both.
    fn first_contact(&mut self, e: &Value) -> Vec<Value> {
        let recipient = s(&e["recipient"]);
        let kind = s(&e["kind"]);
        let mut counted = !(kind == "introduction" && e["token"] == json!(true));
        // M§14.1 (spec-gap 81): a grant answering an introduction the owner sent is the reply it asked for — not
        // metered, and the entry is consumed: one introduction, one answer. Any other grant is an unsolicited write
        // into the mailbox and takes the introduction budget below.
        //
        // M§4.4 (2.0, spec-gap 241): the inbox does not bound what an existing contact sends, so the quota does: a follower
        // or one deposited again is counted, and refused past it with nothing changed, so its retry is solicited too
        let answers = self.answers_introduction(e);
        let contacts = !answers && (self.follows_held(e) || self.deposited_again(e));
        if contacts && self.serves.contains(&s(&e["recipient"])) && self.over_quota(e) {
            return Self::error(&e["from"], &e["id"], "mailbox.quota-exceeded");
        }
        if self.follows_held(e) {
            // M§14.1 (2.0, spec-gap 241): what an existing contact sends. Its own id takes the entry's place, whether or
            // not the deposit is then held, so the grant that follows it is solicited in turn
            let session = e["session"].as_str().unwrap_or("");
            self.grants_held.retain(|(id, _)| id != session);
            self.enter(e);
            counted = false;
        } else if answers {
            // M§5.7 (spec-gap 239): an id listed both ways is one introduction, and its answer consumes both entries
            let session = e["session"].as_str().unwrap_or("");
            let named = self.introductions.remove(session).is_some();
            self.introductions_sent.retain(|x| x != session);
            // M§5.7 (2.0, spec-gap 241): the answer of the identity the introduction was sent to is a grant held from
            // here on, whether or not the deposit is then held. An entry of `introductions_sent` alone "does not say
            // whose answer was expected": the device lists that one
            if named {
                self.enter(e);
            }
            counted = false;
        } else if self.deposited_again(e) {
            // M§5.7 (2.0, spec-gap 241): the entries stay as its first deposit left them, and it is stored as any other
            counted = false;
        }
        let (now, window, limit) = (self.now, self.intro_window, self.intro_limit);
        if counted {
            // §19.4: the sender's own limit, whoever it writes to, is the only one answered
            let sender = format!("sender:{}", issuer(e["sender_identity"].as_str().unwrap_or("")));
            self.sweep_intro_log(); // before it is said to be full: what fills it may have ended
            if self.intro_log.len() >= SENDERS_FOLLOWED && !self.intro_log.contains_key(&sender) {
                let retry = (window / 8).max(1); // when those with nothing in the window are next forgotten
                return vec![json!({"error": {"to": e["from"], "in_reply_to": e["id"], "reason": "policy.rate-limited", "retry_after": retry}})];
            }
            let log = self.recent(&sender);
            if log.len() >= limit {
                // the one whose end leaves room: not the first, when the limit was higher before (`Mailbox::set_limits`)
                let retry = log.get(log.len() - limit).map_or(window, |t| t + window - now);
                return vec![json!({"error": {"to": e["from"], "in_reply_to": e["id"], "reason": "policy.rate-limited", "retry_after": retry}})];
            }
            log.push(now);
        }
        let accepted = vec![json!({"accepted": {"to": e["from"], "in_reply_to": e["id"]}})];
        if !self.serves.contains(&recipient) {
            return accepted;
        }
        if counted {
            // §19.4 (2.0, spec-gap 240): the inbox is the recipient's. At its limit or the hold bound the oldest counted
            // item held makes room; with none held the limit bounds nothing, and a hold bound of 0 holds nothing
            if self.inbox_cap == 0 {
                return accepted;
            }
            let held: Vec<i64> = self.items.iter().filter(|it| it.counted.as_deref() == Some(recipient.as_str())).map(|it| it.n).collect();
            let at_limit = self.recent(&format!("inbox:{recipient}")).len() >= limit;
            // more than one goes only where the hold bound was higher before (`Mailbox::set_limits`)
            let go = (held.len() + 1).saturating_sub(self.inbox_cap).max(usize::from(at_limit)).min(held.len());
            if go > 0 {
                self.drop_items(|it| !held[..go].contains(&it.n));
            }
            let log = self.recent(&format!("inbox:{recipient}"));
            log.push(now);
            // whether the inbox is at its limit is told by its latest `limit` times: the log grows no longer than that
            log.drain(..log.len().saturating_sub(limit));
        }
        let (c, pushes) = self.store(&kind, "", None);
        if let Some(it) = self.items.last_mut() {
            it.expires_at = e["expires_at"].as_i64();
            it.counted = Some(if counted { recipient } else { String::new() });
            // M§4.4 (2.0, spec-gap 241): never both, so an item that gives way is never one the quota counts
            if contacts {
                it.size = e["size"].as_i64().unwrap_or(0);
            }
        }
        let mut out = vec![json!({"accepted": {"to": e["from"], "in_reply_to": e["id"], "cursor": c}})];
        out.extend(pushes);
        out
    }

    fn advance(&mut self, n: i64) -> Vec<Value> {
        self.now += n;
        let now = self.now;
        // M§4.3, §7.4 (2.0, spec-gap 234): a live binding ends with the delegation it was made with, devices in DID
        // order, first in what this advance emits. Registration, KeyPackages and acknowledgements stay.
        let ended: Vec<String> = self.bound.iter().filter(|d| self.delegation_ended(d)).cloned().collect();
        let mut out = vec![];
        for d in ended {
            self.bound.remove(&d);
            out.push(json!({"close": {"device": d, "reason": "delegation-expired"}}));
        }
        self.drop_items(|it| it.expires_at.is_none_or(|t| t > now)); // §19.4: held until the envelope expires (at expires_at, spec-gap 141)
        let expired: Vec<String> = self
            .groups
            .iter()
            .filter(|(_, r)| r.state == "pending" && r.since + self.pending_ttl < self.now)
            .map(|(g, _)| g.clone())
            .collect();
        for g in expired {
            // M§6.6: an unconfirmed pending group is dropped with its items
            self.groups.remove(&g);
            self.drop_items(|it| !(it.group == g && it.class != "archive"));
        }
        for k in self.kp.values_mut().filter(|k| k.ended(now)) {
            k.end(now); // M§5.5 (2.0, spec-gap 260)
        }
        out
    }

    fn welcome(&mut self, e: &Value) -> Vec<Value> {
        let recipient = s(&e["recipient"]);
        if !self.serves.contains(&recipient) {
            return Self::error(&e["from"], &e["id"], "transport.unknown-recipient");
        }
        let mut adder = s(&e["adder_identity"]);
        if e["via_hub"].as_bool().unwrap_or(false) {
            // M§14.2 (spec-gap 46): only `origin` proves who added the owner; the hub connection does not. Its age
            // (spec-gap 118): not from the future beyond 300 s of skew, and not older than the pending-group retention —
            // the hub re-signs every retry, so a welcome delivered after an outage carries an origin as old as the outage.
            let o = &e["origin"];
            let age = e["issued_at"].as_i64().unwrap_or(0).saturating_sub(o["issued_at"].as_i64().unwrap_or(i64::MAX / 2));
            if !o.is_object() || o["group"] != e["group"] || age < -ORIGIN_SKEW_S || age > self.pending_ttl {
                return Self::error(&e["from"], &e["id"], "policy.blocked");
            }
            adder = s(&o["identity"]);
        }
        // M§14.2 (2.0, spec-gap 226): `successor_of` is given no weight; a successor's creator presents a grant
        let ok = self.admit == "open" || adder == self.owner || self.grant_ok(&e["grant"], &adder, &recipient);
        if !ok {
            return Self::error(&e["from"], &e["id"], "policy.first-contact-required"); // M§14.2
        }
        let group = s(&e["group"]);
        let now = self.now;
        if let Some(digest) = e["digest"].as_str() {
            // spec-gap 66: the hub retries a welcome it saw no acknowledgement for. A redelivery is the same MLS bytes
            // (M§9.3), not merely another welcome for the group: adding a sibling device sends a new one (M§6.7).
            // Among the welcomes still held for that group: one dropped with an expired pending registration is held no
            // more, and the same bytes for another group are not this group's welcome (spec-gap 94).
            if let Some(it) = self.items.iter().find(|it| it.class == "welcome" && it.group == group && it.digest.as_deref() == Some(digest)) {
                return vec![json!({"accepted": {"to": e["from"], "in_reply_to": e["id"], "cursor": it.cursor, "duplicate": true}})];
            }
        }
        if self.over_quota(e) {
            return Self::error(&e["from"], &e["id"], "mailbox.quota-exceeded");
        }
        self.groups.entry(group.clone()).or_insert_with(|| Group { hub: s(&e["hub"]), state: "pending".into(), since: now, items: 0, high_seq: 0, previous: None });
        let (c, pushes) = self.store("welcome", &group, None);
        if let Some(it) = self.items.last_mut() {
            it.digest = e["digest"].as_str().map(String::from);
        }
        self.size_last(e);
        let mut out = vec![json!({"accepted": {"to": e["from"], "in_reply_to": e["id"], "cursor": c}})];
        out.extend(pushes);
        out
    }

    /// Spec: M§5.2, M§6.6. Impl (spec-gap 45): forward only an owner device's deposit, and only to the
    /// hub registered for its group; nothing is stored.
    fn forward(&mut self, e: &Value) -> Vec<Value> {
        if s(&e["identity"]) != self.owner {
            return Self::error(&e["device"], &e["id"], "policy.blocked");
        }
        match self.groups.get(&s(&e["group"])) {
            Some(r) if e["to"].as_str() == Some(r.hub.as_str()) => vec![json!({"forward": {"to": e["to"], "id": e["id"]}})],
            _ => Self::error(&e["device"], &e["id"], "mailbox.unknown-group"),
        }
    }

    fn hub_deposit(&mut self, e: &Value) -> Vec<Value> {
        if !self.serves.contains(&s(&e["recipient"])) {
            return Self::error(&e["from"], &e["id"], "transport.unknown-recipient");
        }
        let group = s(&e["group"]);
        let from = s(&e["from"]);
        let now = self.now;
        let wait = self.handover_wait;
        let Some(reg) = self.groups.get_mut(&group) else {
            return Self::error(&e["from"], &e["id"], "mailbox.unknown-group"); // M§6.6
        };
        let seq_in = e["seq"].as_i64();
        // An item of the previous hub arriving after the wait for it expired (spec-gap 71): stored out of order.
        let mut late = false;
        let mut out = vec![];
        match &mut reg.previous {
            Some(prev) if prev.hub == from && reg.hub != from => {
                // spec-gap 60: the previous hub still delivers what it ordered, through the commit that moved the group
                let Some(n) = seq_in.filter(|n| *n <= prev.through) else {
                    return Self::error(&e["from"], &e["id"], "mailbox.unknown-group");
                };
                // spec-gap 71: after the wait, what it still delivers at or below handover_seq is stored (the owner's
                // devices fill their gap with it); what was stored before is a redelivery as usual
                late = prev.released.is_some_and(|r| n > r) && !prev.late.contains(&n);
            }
            _ if reg.hub != from => return Self::error(&e["from"], &e["id"], "mailbox.unknown-group"), // M§6.6
            Some(prev) => {
                if reg.high_seq < prev.through && prev.released.is_none() {
                    if now - prev.since < wait {
                        // spec-gap 60: not before the previous hub's items through the move are stored (the new hub retries)
                        return Self::error(&e["from"], &e["id"], "mailbox.unknown-group");
                    }
                    // spec-gap 71: the previous hub did not finish within handover_wait of the owner naming the new one;
                    // the new hub is admitted and the missing seqs are left to the owner's devices (M§6.5 gap handling)
                    prev.released = Some(reg.high_seq);
                    prev.late = vec![];
                    let missing: Vec<i64> = (reg.high_seq + 1..=prev.through).collect();
                    out.push(json!({"handover_expired": {"group": group, "hub": prev.hub, "missing": missing}}));
                }
                if seq_in.is_some_and(|n| n <= prev.through) {
                    // spec-gap 60: numbering continues — and the expiry just noticed is still announced (spec-gap 88)
                    out.extend(Self::error(&e["from"], &e["id"], "policy.blocked"));
                    return out;
                }
            }
            None => {}
        }
        let reg = &self.groups[&group];
        let class = s(&e["class"]);
        if class == "ephemeral" {
            // M§11.2: pushed to bound devices, never stored, never acknowledged; dropped at the
            // originating deposit's expires_at (spec-gap 49)
            if e["expires_at"].as_i64().is_some_and(|t| t <= self.now) {
                return out;
            }
            out.extend(self.bound.iter().map(|d| json!({"push": {"to": d, "class": "ephemeral"}})));
            return out;
        }
        let seq = e["seq"].as_i64();
        if let Some(seq) = seq.filter(|n| *n <= reg.high_seq && !late) {
            // spec-gap 59: a hub retries an unacknowledged fan-out (M§6.5 rule 5) and delivers in seq order, so a seq at
            // or below the group's highest stored is a redelivery: acknowledged as a duplicate, not stored or pushed again
            let mut acc = json!({"to": e["from"], "in_reply_to": e["id"], "duplicate": true});
            // by group and seq, across a registration the owner left and made again; an archive record shares the seq
            // space (its ref_seq) and is never the item (spec-gap 92)
            if let Some(it) = self.items.iter().find(|it| it.group == group && it.seq == Some(seq) && it.class != "archive") {
                acc["cursor"] = json!(it.cursor);
            }
            return vec![json!({"accepted": acc})];
        }
        if reg.state == "pending" && reg.items >= self.pending_max {
            return Self::error(&e["from"], &e["id"], "mailbox.quota-exceeded");
        }
        if self.over_quota(e) {
            out.extend(Self::error(&e["from"], &e["id"], "mailbox.quota-exceeded"));
            return out;
        }
        if let Some(r) = self.groups.get_mut(&group) {
            r.items += 1;
            match (seq, late, &mut r.previous) {
                (Some(n), true, Some(prev)) => prev.late.push(n),
                (Some(n), _, _) => r.high_seq = n,
                _ => {}
            }
        }
        let (c, pushes) = self.store(&class, &group, None);
        if let Some(it) = self.items.last_mut() {
            it.seq = seq;
        }
        self.size_last(e);
        out.push(json!({"accepted": {"to": e["from"], "in_reply_to": e["id"], "cursor": c}}));
        out.extend(pushes);
        out
    }

    fn sync(&mut self, e: &Value) -> Vec<Value> {
        let dev = s(&e["device"]);
        let mut n_since = 0;
        if let Some(since) = e.get("since").filter(|v| !v.is_null()) {
            match cursor_num(since) {
                Some(n) if n <= self.counter => n_since = n,
                _ => return Self::error(&e["device"], &e["id"], "mailbox.cursor-invalid"),
            }
        }
        // M§5.4 (2.0, spec-gap 253): one never issued is refused as `since` is, with nothing acknowledged, deleted or bound;
        // one issued is taken whether or not its item is still held, and a lower one takes nothing back
        if let Some(ack) = e.get("ack_through") {
            let Some(n) = cursor_num(ack).filter(|n| *n <= self.counter) else {
                return Self::error(&e["device"], &e["id"], "mailbox.cursor-invalid");
            };
            let a = self.acks.entry(dev.clone()).or_insert(0);
            *a = (*a).max(n);
            if self.mode == "queue" {
                // M§4.4: deleted once every registered device has acknowledged
                let floor = self.devices.iter().map(|d| self.acks.get(d).copied().unwrap_or(0)).min().unwrap_or(0);
                self.drop_items(|it| it.n > floor);
            }
        }
        if e["live"].as_bool().unwrap_or(false) {
            self.bound.insert(dev);
        }
        let limit = e["limit"].as_u64().unwrap_or(200) as usize;
        let avail: Vec<&Item> = self.items.iter().filter(|it| it.n > n_since).collect();
        let page = &avail[..avail.len().min(limit)];
        let next = if avail.len() > limit { json!(page.last().map(|it| it.cursor.clone())) } else { Value::Null };
        let cursors: Vec<&str> = page.iter().map(|it| it.cursor.as_str()).collect();
        vec![json!({"items": {"to": e["device"], "in_reply_to": e["id"], "cursors": cursors, "next": next}})]
    }

    /// Whether a `config` would leave the owner with more than [`LISTED_KEPT`] groups or revoked grants. One that adds to
    /// neither is within it, however many there are.
    fn past_listed(&self, e: &Value) -> bool {
        let list = |k: &str| e[k].as_array().map_or(&[][..], Vec::as_slice);
        let joins: BTreeSet<&str> = list("groups").iter().filter(|g| g["state"] != "left").filter_map(|g| g["group"].as_str())
            .filter(|g| !self.groups.contains_key(*g)).collect();
        let revokes: BTreeSet<&str> = list("revoked_grants").iter().filter_map(Value::as_str).filter(|g| !self.revoked.contains(*g)).collect();
        (!joins.is_empty() && self.groups.len() + joins.len() > LISTED_KEPT)
            || (!revokes.is_empty() && self.revoked.len() + revokes.len() > LISTED_KEPT)
    }

    /// The hub `group` is registered with (M§6.6).
    pub fn hub_of(&self, group: &str) -> Option<&str> {
        self.groups.get(group).map(|r| r.hub.as_str())
    }

    /// How many one-time KeyPackages of `device` may be served (M§5.5).
    pub fn one_time_key_packages(&self, device: &str) -> usize {
        self.kp.get(device).map_or(0, |k| k.one_time.len())
    }

    /// The KeyPackages the host holds, by device: when each one-time one ends, in the order they came, and the last-resort
    /// one, if there is one. In place of what a saved state said of them, which may be from before their ends were kept.
    ///
    /// Spec: M§5.5 "How long a KeyPackage is kept" (2.0, spec-gap 260).
    pub fn key_packages_held(&mut self, held: impl IntoIterator<Item = (String, Vec<Option<i64>>, Option<Option<i64>>)>) {
        self.kp = held.into_iter()
            .map(|(device, one_time, last)| (device, KeyPackages { one_time, last_resort: last.into_iter().collect() }))
            .collect();
    }

    /// How many senders the first-contact window follows now.
    pub fn senders_followed(&self) -> usize {
        self.intro_log.len()
    }

    /// The latest first-contact deposit counted for `sender_identity` was not taken after all: the host could not save it.
    pub fn uncount(&mut self, sender_identity: &str) {
        if let Some(log) = self.intro_log.get_mut(&format!("sender:{}", issuer(sender_identity))) {
            log.pop();
        }
    }

    fn config(&mut self, e: &Value) -> Vec<Value> {
        if let Some(mode) = e.get("mode") {
            let m = mode.as_str().unwrap_or("");
            if !MAILBOX_MODES.contains(&m) {
                return Self::error(&e["device"], &e["id"], "mailbox.unsupported-mode");
            }
            if self.past_listed(e) {
                return Self::error(&e["device"], &e["id"], "mailbox.quota-exceeded");
            }
            self.mode = m.to_string();
        } else if self.past_listed(e) {
            return Self::error(&e["device"], &e["id"], "mailbox.quota-exceeded");
        }
        if let Some(a) = e["admit"].as_str() {
            self.admit = a.to_string();
        }
        for g in e["groups"].as_array().into_iter().flatten() {
            let group = s(&g["group"]);
            if g["state"] == "left" {
                self.groups.remove(&group);
            } else if let Some(r) = self.groups.get_mut(&group) {
                r.state = "joined".into();
                if let Some(hub) = g["hub"].as_str().filter(|h| *h != r.hub) {
                    // M§7.4 (spec-gap 60): an owner device that processed the commit moving the group names the new hub
                    // and that commit's seq; the old hub's items through it are still admitted
                    let through = g["handover_seq"].as_i64().unwrap_or(r.high_seq);
                    let hub = std::mem::replace(&mut r.hub, hub.to_string());
                    // spec-gap 71: the wait for the old hub's last items starts here
                    r.previous = Some(Previous { hub, through, since: self.now, released: None, late: vec![] });
                }
            } else if let Some(hub) = g["hub"].as_str() {
                self.groups.insert(group, Group { hub: hub.into(), state: "joined".into(), since: self.now, items: 0, high_seq: 0, previous: None });
            }
        }
        self.revoked.extend(e["revoked_grants"].as_array().into_iter().flatten().map(s));
        // M§5.7 (2.0, spec-gap 241): what the owner's lists held of an identity it no longer keeps as a contact goes, before
        // this message's own lists are added; nothing is kept of the drop
        for dropped in e["dropped_contacts"].as_array().into_iter().flatten().map(s) {
            let by = issuer(&dropped);
            self.grants_held.retain(|(_, from)| *from != by);
            // an id listed both ways is one introduction: its entry of `introductions_sent` goes with it
            let (introductions, sent) = (&mut self.introductions, &mut self.introductions_sent);
            introductions.retain(|id, to| {
                let stays = *to != dropped;
                if !stays {
                    sent.retain(|x| x != id);
                }
                stays
            });
        }
        for id in e["introductions_sent"].as_array().into_iter().flatten().map(s) {
            if !self.introductions_sent.contains(&id) {
                self.introductions_sent.push(id);
            }
        }
        let over = self.introductions_sent.len().saturating_sub(INTRODUCTIONS_KEPT);
        self.introductions_sent.drain(..over);
        // M§5.7 (spec-gap 239): added to what the mailbox holds, each id with the identity it was sent to
        for i in e["introductions"].as_array().into_iter().flatten() {
            self.introductions.insert(s(&i["id"]), s(&i["to"]));
        }
        while self.introductions.len() > INTRODUCTIONS_KEPT {
            self.introductions.pop_first(); // by id, a ULID: the oldest
        }
        // M§5.7 (2.0, spec-gap 241): likewise, each with the identity that issued it
        for g in e["grants_held"].as_array().into_iter().flatten() {
            self.hold_grant(s(&g["id"]), g["from"].as_str().unwrap_or(""));
        }
        let mut out = vec![json!({"accepted": {"to": e["device"], "in_reply_to": e["id"]}})];
        for d in e["revoked_devices"].as_array().into_iter().flatten().map(s) {
            // spec-gap 57: a revoked device loses its binding now, its registration and its KeyPackages
            if self.bound.remove(&d) {
                out.push(json!({"close": {"device": d, "reason": "delegation-revoked"}}));
            }
            self.devices.retain(|x| *x != d);
            self.kp.remove(&d);
        }
        out
    }

    fn archive(&mut self, e: &Value) -> Vec<Value> {
        if self.mode == "queue" {
            return Self::error(&e["device"], &e["id"], "mailbox.unsupported-class"); // M§12.2
        }
        let key = (s(&e["ref_group"]), e["ref_seq"].as_i64().unwrap_or(0));
        if let Some(c) = self.archived.get(&key) {
            return vec![json!({"accepted": {"to": e["device"], "in_reply_to": e["id"], "cursor": c, "duplicate": true}})];
        }
        let dev = s(&e["device"]);
        if self.over_quota(e) {
            return Self::error(&e["device"], &e["id"], "mailbox.quota-exceeded");
        }
        let (c, pushes) = self.store("archive", &key.0, Some(&dev));
        self.size_last(e);
        self.archived.insert(key, c.clone());
        let mut out = vec![json!({"accepted": {"to": e["device"], "in_reply_to": e["id"], "cursor": c}})];
        out.extend(pushes);
        out
    }

    fn kp_upload(&mut self, e: &Value) -> Vec<Value> {
        let dev = s(&e["device"]);
        if !self.devices.contains(&dev) {
            return Self::error(&e["device"], &e["id"], "policy.blocked");
        }
        let until = e["until"].as_i64();
        if until.is_some_and(|t| t <= self.now) {
            return Self::error(&e["device"], &e["id"], "policy.blocked"); // M§5.5 (2.0, spec-gap 260)
        }
        let k = self.kp.entry(dev).or_default();
        k.end(self.now);
        let count = e["count"].as_i64().unwrap_or(0).clamp(0, KEY_PACKAGES_PER_DEVICE);
        k.one_time.extend(std::iter::repeat_n(until, count as usize));
        let over = k.one_time.len().saturating_sub(KEY_PACKAGES_PER_DEVICE as usize);
        k.one_time.drain(..over); // the oldest give way to the new ones (M§5.5)
        if e["last_resort"].as_bool().unwrap_or(false) {
            k.last_resort = vec![until];
        }
        vec![json!({"accepted": {"to": e["device"], "in_reply_to": e["id"]}})]
    }

    fn kp_fetch(&mut self, e: &Value) -> Vec<Value> {
        let target = s(&e["target"]);
        if !self.serves.contains(&target) {
            return Self::error(&e["from"], &e["id"], "transport.unknown-recipient");
        }
        let who = s(&e["from_identity"]);
        // M§7.5 (2.0, spec-gap 226): a fetch carrying `successor_of` is served on the terms of any other
        if !(self.admit == "open" || who == target || self.grant_ok(&e["grant"], &who, &target)) {
            return Self::error(&e["from"], &e["id"], "policy.first-contact-required");
        }
        let mut served = serde_json::Map::new();
        for d in &self.devices {
            // M§5.5: one per device that has not ended, single use, then the last resort
            let Some(k) = self.kp.get_mut(d) else { continue };
            k.end(self.now);
            if !k.one_time.is_empty() {
                k.one_time.remove(0);
                served.insert(d.clone(), json!("one-time"));
            } else if !k.last_resort.is_empty() {
                served.insert(d.clone(), json!("last-resort"));
            }
        }
        if served.is_empty() {
            return Self::error(&e["from"], &e["id"], "mailbox.no-key-packages");
        }
        vec![json!({"key_packages": {"to": e["from"], "in_reply_to": e["id"], "devices": served}})]
    }

    /// Snapshot compared by the vectors: stored cursors, group registration states, KeyPackage counts.
    pub fn snapshot(&self) -> Value {
        let groups: serde_json::Map<String, Value> = self.groups.iter().map(|(g, r)| (g.clone(), json!(r.state))).collect();
        let kps: serde_json::Map<String, Value> = self
            .kp
            .iter()
            .map(|(d, k)| (d.clone(), json!({"one_time": k.one_time.len(), "last_resort": !k.last_resort.is_empty()})))
            .collect();
        let mut snap = json!({"items": self.items.iter().map(|it| it.cursor.as_str()).collect::<Vec<_>>(), "groups": groups, "key_packages": kps});
        if self.quota.is_some() {
            snap["used_bytes"] = json!(self.used_bytes()); // spec-gap 99
        }
        snap
    }
}

/// Attempts a member mailbox makes at replicating one blob before leaving it at its origin.
///
/// Spec: M§8.4 rule 6 (SHOULD replicate). Impl (spec-gap 67).
pub const BLOB_REPLICATION_ATTEMPTS: i64 = 5;

/// Whether a member mailbox replicates a manifest blob (no `fetched`), and whether it keeps what it fetched.
///
/// Spec: M§8.4 rule 6 — a member mailbox of a `sync`-mode owner SHOULD replicate every manifest blob on receipt,
/// verifying `sha256`. Impl (spec-gap 65): skipped when not `sync`, already stored, over `max_blob_bytes`, or not
/// https; a fetched body is stored only for a 200 matching the manifest's `sha256` and `size`.
pub fn blob_replicate(inp: &Value) -> Value {
    let e = &inp["entry"];
    let Some(f) = inp.get("fetched") else {
        let skip = |reason: &str| json!({"action": "skip", "reason": reason});
        if inp["mode"] != "sync" {
            return skip("mode");
        }
        if inp["stored"].as_array().into_iter().flatten().any(|h| *h == e["sha256"]) {
            return skip("stored");
        }
        if e["size"].as_i64().unwrap_or(i64::MAX) > inp["max_blob_bytes"].as_i64().unwrap_or(0) {
            return skip("too-large");
        }
        if !e["uri"].as_str().unwrap_or("").starts_with("https://") {
            return skip("not-https");
        }
        return json!({"action": "fetch"});
    };
    if f["status"] != 200 {
        // spec-gap 67: the origin was unreachable or had nothing to serve — worth trying again, boundedly
        let attempts = inp["max_attempts"].as_i64().unwrap_or(BLOB_REPLICATION_ATTEMPTS);
        return json!({"action": "discard", "reason": "unavailable", "retry": inp["attempt"].as_i64().unwrap_or(1) < attempts});
    }
    if f["sha256"] != e["sha256"] || f["size"] != e["size"] {
        // the origin served something else: retrying fetches the same wrong bytes
        return json!({"action": "discard", "reason": "mismatch", "retry": false});
    }
    json!({"action": "store"})
}

/// The `items-pages` check: a mailbox holding `input.items` answers a `sync` from `null`, and the device follows each
/// `next` until it is `null`. Each page is what the mailbox service sends: the machine's page by count (`limit`), then
/// [`crate::wire::fit_items`] by bytes, signed with the fixture key `context.mailbox_key`. Reports what every
/// conforming mailbox shares, not where it splits: `{cursors, fit, within_limit, next_chain}`.
///
/// Spec: M§5.4 (every `items` envelope fits the transport cap; spec-gap 180), §13.2 (524,288 bytes).
pub fn items_pages(v: &Value) -> Value {
    let (ctx, inp) = (&v["context"], &v["input"]);
    let key = dsip_core::keys::KeyPair::from_fixture_name(ctx["mailbox_key"].as_str().unwrap_or(""));
    let (device, now) = (ctx["device"].as_str().unwrap_or(""), ctx["now"].as_i64().unwrap_or(0));
    let limit = inp["limit"].as_u64().unwrap_or(200) as usize;
    let sync_id = crate::wire::new_id(now);
    let mut rest: Vec<Value> = inp["items"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|it| {
            let mut o = it.clone();
            let n = o.as_object_mut().and_then(|m| m.remove("mls_bytes")).and_then(|n| n.as_u64()).unwrap_or(0);
            o["mls"] = json!(dsip_core::b64::encode(&vec![0u8; n as usize]));
            o
        })
        .collect();
    let (mut cursors, mut fit, mut within, mut chain) = (vec![], true, true, true);
    loop {
        let k = limit.min(rest.len());
        let next = if rest.len() > k { rest[k - 1]["cursor"].clone() } else { Value::Null };
        let env = crate::wire::fit_items(rest[..k].to_vec(), next, |items, next| {
            crate::wire::items(&key, device, now, Some(&sync_id), items, next)
        });
        fit &= env.frame().len() <= dsip_core::WS_MAX_ENVELOPE_BYTES;
        let p = crate::wire::payload_of(&env).unwrap_or_default();
        let page = p["items"].as_array().cloned().unwrap_or_default();
        within &= page.len() <= limit;
        cursors.extend(page.iter().map(|it| it["cursor"].clone()));
        rest.drain(..page.len().min(rest.len()));
        if p["next"].is_null() {
            chain &= rest.is_empty();
            break;
        }
        chain &= page.last().is_some_and(|l| l["cursor"] == p["next"]);
        if page.is_empty() {
            break;
        }
    }
    json!({"cursors": cursors, "fit": fit, "within_limit": within, "next_chain": chain})
}

/// How long a source mailbox keeps a blob at least, seconds.
///
/// Spec: M§8.4 rule 8 (RECOMMENDED 2,592,000 s).
pub const BLOB_RETENTION_S: i64 = 2_592_000;

/// Whether a mailbox still has to keep a ratchet tree it holds: `{keep}`.
///
/// Spec: M§8.4 "How long a ratchet tree is kept" (2.0, spec-gap 211) — kept while an item the mailbox stores names
/// it (`named_by_item`), and otherwise until `blob_retention_s` has passed since a deposit or item it handled last
/// named it (`named_at`); at the bound it may go.
pub fn tree_retain(inp: &Value) -> Value {
    if inp["named_by_item"] == json!(true) {
        return json!({"keep": true});
    }
    let retention = inp["blob_retention_s"].as_i64().unwrap_or(BLOB_RETENTION_S);
    json!({"keep": inp["now"].as_i64().unwrap_or(0) - inp["named_at"].as_i64().unwrap_or(0) < retention})
}

/// The `blobs` manifest a mailbox puts in `items`: `uri` at its own blob endpoint for every blob it holds.
///
/// Spec: M§8.4 rule 6 ("rewrite `uri` in `items`"). Impl (spec-gap 65): only held blobs are rewritten.
pub fn items_blobs(inp: &Value) -> Value {
    let endpoint = inp["blob_endpoint"].as_str().unwrap_or("").trim_end_matches('/');
    let stored: Vec<&Value> = inp["stored"].as_array().into_iter().flatten().collect();
    let blobs: Vec<Value> = inp["manifest"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            let mut e = e.clone();
            if stored.contains(&&e["sha256"]) {
                e["uri"] = json!(format!("{endpoint}/{}", e["sha256"].as_str().unwrap_or("")));
            }
            e
        })
        .collect();
    json!({"blobs": blobs})
}

/// What a mailbox answers to `PUT {blob_endpoint}/{sha256}`: `{status, reason}` or `{status, accepted}`.
///
/// Spec: M§5.6 (verify the envelope, the device delegated by a served identity, SHA-256 and length of the
/// body; `201` with a signed `accepted`), M§8.4, M§16 (`mailbox.object-too-large` over `max_blob_bytes`).
///
/// Impl (spec-gap 48): the profile names no statuses for refusals and no token for a body that does not
/// match. `authorization` is the verified envelope (`{identity, payload}`) or null; checks run in the order
/// a server can make them — credential (401), addressee and served identity (403), URL bound to the
/// authorized hash (400), declared size before the body is read (413), body (400
/// `mailbox.blob-mismatch`) — and a hash already stored is an idempotent `200` with `duplicate`.
pub fn blob_put(inp: &Value) -> Value {
    let (mbx, req, auth) = (&inp["mailbox"], &inp["request"], &inp["authorization"]);
    if !auth.is_object() {
        return json!({"status": 401, "reason": "policy.blocked"});
    }
    let p = &auth["payload"];
    if p["to"] != mbx["did"] {
        return json!({"status": 403, "reason": "policy.blocked"});
    }
    if !mbx["serves"].as_array().is_some_and(|a| a.contains(&auth["identity"])) {
        return json!({"status": 403, "reason": "transport.unknown-recipient"});
    }
    if req["path_sha256"] != p["sha256"] {
        return json!({"status": 400, "reason": "policy.blocked"});
    }
    if p["size"].as_i64().unwrap_or(i64::MAX) > mbx["max_blob_bytes"].as_i64().unwrap_or(0) {
        return json!({"status": 413, "reason": "mailbox.object-too-large"});
    }
    // Impl (spec-gap 99): the owner's quota, decided from the authorized size before the body is read; a hash already
    // stored stores nothing more and is never refused for quota.
    let stored = inp["stored"].as_array().is_some_and(|a| a.contains(&p["sha256"]));
    if let Some(quota) = mbx["quota_bytes"].as_i64() {
        if !stored && mbx["used_bytes"].as_i64().unwrap_or(0) + p["size"].as_i64().unwrap_or(0) > quota {
            return json!({"status": 507, "reason": "mailbox.quota-exceeded"});
        }
    }
    if req["body_size"] != p["size"] || req["body_sha256"] != p["sha256"] {
        return json!({"status": 400, "reason": "mailbox.blob-mismatch"});
    }
    if inp["stored"].as_array().is_some_and(|a| a.contains(&p["sha256"])) {
        return json!({"status": 200, "accepted": {"in_reply_to": p["id"], "duplicate": true}});
    }
    json!({"status": 201, "accepted": {"in_reply_to": p["id"]}})
}

/// What a mailbox answers to `GET {blob_endpoint}/{sha256}`.
///
/// Spec: M§8.4 rule 5 — the hash is a capability; the mailbox serves what it stored under it.
pub fn blob_get(inp: &Value) -> Value {
    let stored = inp["stored"].as_array().is_some_and(|a| a.contains(&inp["path_sha256"]));
    json!({"status": if stored { 200 } else { 404 }})
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "did:dsip:a";
    const B: &str = "did:dsip:b";

    fn mailbox() -> Mailbox {
        Mailbox::new(&json!({"now": 1000, "owner": B, "intro_limit": 0}))
    }

    fn list(m: &mut Mailbox, from: &str, ids: std::ops::Range<usize>) {
        let held: Vec<Value> = ids.map(|n| json!({"id": format!("g{n}"), "from": from})).collect();
        m.step(&json!({"config": {"id": "c", "device": "d", "grants_held": held}}));
    }

    fn follow(session: &str, from: &str) -> Value {
        json!({"kind": "grant", "id": "deposit", "grant": "next", "from": "x", "sender_identity": from, "recipient": B, "session": session,
               "expires_at": 2000})
    }

    /// As [`follow`], a grant with an id of its own that was not deposited before.
    fn another(session: &str, from: &str) -> Value {
        let mut e = follow(session, from);
        e["grant"] = json!("another");
        e
    }

    #[test]
    fn a_config_that_lists_too_much_is_refused_whole_and_nothing_is_forgotten() {
        let mut m = mailbox();
        let groups = |of: std::ops::Range<usize>| of.map(|n| json!({"group": format!("g{n}"), "hub": "h", "state": "joined"})).collect::<Vec<_>>();
        let revoked = |of: std::ops::Range<usize>| of.map(|n| format!("r{n}")).collect::<Vec<_>>();
        let config = |m: &mut Mailbox, c: Value| {
            let mut e = json!({"id": "c", "device": "d"});
            e.as_object_mut().unwrap().extend(c.as_object().unwrap().clone());
            m.step(&json!({"config": e}))
        };
        assert!(config(&mut m, json!({"groups": groups(0..LISTED_KEPT), "revoked_grants": revoked(0..LISTED_KEPT)}))[0].get("accepted").is_some());
        for more in [json!({"admit": "open", "groups": groups(LISTED_KEPT..LISTED_KEPT + 1)}), json!({"mode": "queue", "revoked_grants": ["one more"]})] {
            assert_eq!(config(&mut m, more)[0]["error"]["reason"], "mailbox.quota-exceeded");
        }
        assert_eq!((m.mode(), m.admit.as_str()), ("sync", "grant"), "none of it was applied");
        assert!(config(&mut m, json!({"groups": groups(0..2), "revoked_grants": ["r1"]}))[0].get("accepted").is_some(), "what is there may be listed again");
        config(&mut m, json!({"groups": [{"group": "g0", "state": "left"}]}));
        assert!(config(&mut m, json!({"groups": groups(LISTED_KEPT..LISTED_KEPT + 1)}))[0].get("accepted").is_some());
    }

    #[test]
    fn the_introductions_kept_are_the_latest() {
        let mut m = mailbox();
        for at in (0..5).map(|n| n * 256) {
            let sent: Vec<String> = (at..at + 256).map(|n| format!("s{n:05}")).collect();
            let named: Vec<Value> = (at..at + 256).map(|n| json!({"id": format!("i{n:05}"), "to": A})).collect();
            m.step(&json!({"config": {"id": "c", "device": "d", "introductions_sent": sent, "introductions": named}}));
        }
        assert_eq!((m.introductions_sent.len(), m.introductions.len()), (INTRODUCTIONS_KEPT, INTRODUCTIONS_KEPT));
        assert!(!m.answers_introduction(&follow("s00255", A)) && m.answers_introduction(&follow("s00256", A)));
        assert!(!m.answers_introduction(&follow("i00255", A)) && m.answers_introduction(&follow("i00256", A)));
    }

    #[test]
    fn listing_again_and_again_keeps_a_bounded_list() {
        let mut m = mailbox();
        for _ in 0..5 {
            list(&mut m, A, 0..256);
        }
        assert_eq!(m.grants_held.len(), 256, "an id is one entry");
        list(&mut m, A, 256..GRANTS_HELD_KEPT + 1);
        assert_eq!(m.grants_held.len(), GRANTS_HELD_KEPT);
        assert!(!m.solicited(&follow("g0", A)), "the one listed longest ago went");
        assert!(m.solicited(&follow("g1", A)));
        // listed again, one is the latest
        list(&mut m, A, 1..2);
        list(&mut m, A, 1000..1001);
        assert!(m.solicited(&follow("g1", A)) && !m.solicited(&follow("g2", A)));
    }

    #[test]
    fn a_long_identity_takes_no_more_room_and_is_still_compared_whole() {
        let mut m = mailbox();
        let long = format!("did:key:z{}", "a".repeat(100_000));
        list(&mut m, &long, 0..1);
        assert!(m.full_state().to_string().len() < 2000);
        assert!(m.solicited(&follow("g0", &long)));
        assert!(!m.solicited(&follow("g0", &format!("{long}a"))));
    }

    #[test]
    fn the_grants_own_id_takes_the_entrys_place() {
        let mut m = mailbox();
        list(&mut m, A, 0..1);
        assert!(!m.solicited(&follow("g0", B)));
        assert!(!m.answers_introduction(&follow("g0", A)), "it answers no introduction (W§5.1)");
        let out = m.step(&json!({"first_contact": follow("g0", A)}));
        assert!(out[0]["accepted"]["cursor"].is_string(), "{out:?}");
        assert!(m.solicited(&another("next", A)) && !m.solicited(&another("deposit", A)) && !m.solicited(&another("g0", A)));
    }

    #[test]
    fn the_answer_to_an_introduction_is_held_when_the_entry_says_whose_it_is() {
        let mut m = mailbox();
        m.step(&json!({"config": {"id": "c", "device": "d", "introductions": [{"id": "i", "to": A}], "introductions_sent": ["i", "j"]}}));
        m.step(&json!({"first_contact": follow("i", A)}));
        assert!(m.solicited(&another("next", A)) && !m.solicited(&another("next", B)) && !m.solicited(&another("deposit", A)));
        let mut answer = follow("j", A);
        answer["grant"] = json!("other");
        m.step(&json!({"first_contact": answer}));
        assert!(!m.solicited(&another("other", A)), "nobody was named");
    }

    #[test]
    fn a_dropped_contacts_entries_go_however_long_its_identity() {
        let mut m = mailbox();
        let long = format!("did:key:z{}", "a".repeat(1000));
        list(&mut m, &long, 0..2);
        list(&mut m, A, 2..3);
        m.step(&json!({"config": {"id": "c", "device": "d", "introductions": [{"id": "i", "to": long}, {"id": "j", "to": A}]}}));
        // one listed in the same message is entered after the drop
        m.step(&json!({"config": {"id": "c", "device": "d", "dropped_contacts": [long], "grants_held": [{"id": "g9", "from": long}]}}));
        assert!(!m.solicited(&follow("g0", &long)) && !m.solicited(&follow("g1", &long)) && !m.solicited(&follow("i", &long)));
        // an id listed both ways is one introduction, and goes with it; one listed by its id alone says nothing of whom
        m.step(&json!({"config": {"id": "c", "device": "d", "introductions": [{"id": "i", "to": long}], "introductions_sent": ["i", "k"]}}));
        m.step(&json!({"config": {"id": "c", "device": "d", "dropped_contacts": [long], "grants_held": [{"id": "g9", "from": long}]}}));
        assert!(!m.solicited(&follow("i", &long)) && m.solicited(&follow("k", &long)));
        assert!(m.solicited(&follow("g9", &long)) && m.solicited(&follow("g2", A)) && m.solicited(&follow("j", A)));
    }

    #[test]
    fn a_grant_deposited_again_changes_no_entry() {
        let mut m = mailbox();
        list(&mut m, A, 0..1);
        for _ in 0..3 {
            let out = m.step(&json!({"first_contact": follow("g0", A)}));
            assert!(out[0]["accepted"]["cursor"].is_string(), "{out:?}");
            assert_eq!(m.grants_held, [("next".to_string(), A.to_string())]);
        }
        assert!(!m.solicited(&follow("g0", B)), "the same id from another identity is another grant");
        assert!(!m.answers_introduction(&follow("g0", A)), "it wakes as a follower does (W§5.1)");
    }

    #[test]
    fn grants_wait_seven_days_each_in_its_own_count() {
        // core §19.4 (2.0, spec-gap 254); M§4.4 (what a contact sends is the quota's), §19.4 (the rest is the inbox's)
        const WEEK: i64 = 604_800;
        let mut m = Mailbox::new(&json!({"now": 1000, "owner": B, "intro_limit": 2, "inbox_cap": 2, "quota_bytes": 100}));
        list(&mut m, A, 0..1);
        let deposit = |m: &mut Mailbox, session: &str, grant: &str, from: &str| {
            let mut e = follow(session, from);
            (e["grant"], e["size"], e["expires_at"]) = (json!(grant), json!(60), json!(1000 + WEEK));
            m.step(&json!({"first_contact": e})).remove(0)
        };
        assert!(deposit(&mut m, "g0", "next", A)["accepted"]["cursor"].is_string());
        for n in 0..3 {
            assert!(deposit(&mut m, "nothing", &format!("s{n}"), &format!("did:dsip:s{n}"))["accepted"].is_object());
        }
        // on day 6, after a restart: two of the strangers' (the oldest gave way), and the contact's, which has the room
        m.step(&json!({"advance": 6 * 86_400}));
        let mut m = Mailbox::from_full_state(&m.full_state()).unwrap();
        assert_eq!((m.items.len(), m.used_bytes()), (3, 60));
        assert_eq!(deposit(&mut m, "next", "third", A)["error"]["reason"], "mailbox.quota-exceeded");
        assert!(m.solicited(&another("next", A)), "refused with nothing changed");
        m.step(&json!({"advance": 86_399}));
        assert_eq!(m.items.len(), 3);
        // all three go at their `expires_at`, and the room with them
        m.step(&json!({"advance": 1}));
        assert_eq!((m.items.len(), m.used_bytes()), (0, 0));
        assert!(m.solicited(&another("next", A)));
    }

    #[test]
    fn a_state_from_before_the_list_loads() {
        let mut v = mailbox().full_state();
        v.as_object_mut().unwrap().remove("grants_held");
        let mut m = Mailbox::from_full_state(&v).unwrap();
        assert!(m.grants_held.is_empty());
        list(&mut m, A, 0..1);
        assert!(Mailbox::from_full_state(&m.full_state()).unwrap().solicited(&follow("g0", A)));
    }

    fn introduce(m: &mut Mailbox, id: &str, from: &str) -> Value {
        m.step(&json!({"first_contact": {"id": id, "from": from, "sender_identity": from, "recipient": B, "kind": "introduction", "expires_at": 9000}}))[0].clone()
    }

    #[test]
    fn a_table_of_senders_that_is_full_has_room_again_when_their_time_has_passed() {
        let mut m = Mailbox::new(&json!({"now": 1000, "intro_limit": 5, "intro_window": 3600}));
        introduce(&mut m, "x", "first"); // which sweeps, so that the next is not due at once
        m.intro_log.extend((0..SENDERS_FOLLOWED).map(|n| (format!("sender:{n}"), vec![1000])));
        assert_eq!(introduce(&mut m, "y", "second")["error"]["reason"], "policy.rate-limited");
        m.step(&json!({"advance": 3601}));
        assert!(introduce(&mut m, "z", "second").get("accepted").is_some());
        assert_eq!(m.senders_followed(), 1);
    }

    fn held(m: &Mailbox) -> Vec<i64> {
        m.items.iter().map(|it| it.n).collect()
    }

    #[test]
    fn what_an_earlier_state_holds_gives_way_unless_it_may_have_been_asked_for() {
        let mut m = Mailbox::new(&json!({"now": 1000, "owner": B, "intro_limit": 9, "inbox_cap": 2}));
        list(&mut m, A, 0..1);
        m.step(&json!({"first_contact": follow("g0", A)}));
        introduce(&mut m, "i1", "s1");
        introduce(&mut m, "i2", "s2");
        let mut v = m.full_state();
        for it in v["items"].as_array_mut().unwrap() {
            assert!(it.as_object_mut().unwrap().remove("counted").is_some());
        }
        let mut m = Mailbox::from_full_state(&v).unwrap();
        introduce(&mut m, "i3", "s3");
        assert_eq!(held(&m), [1, 3, 4], "the grant stays, the older introduction goes");
    }

    #[test]
    fn the_counts_take_no_more_room_than_the_window_needs() {
        let mut m = Mailbox::new(&json!({"now": 1000, "owner": B, "intro_limit": 2, "intro_window": 100, "inbox_cap": 4}));
        for n in 0..50 {
            assert!(introduce(&mut m, &format!("i{n}"), &format!("s{n}"))["accepted"]["cursor"].is_string());
        }
        assert_eq!(m.intro_log[&format!("inbox:{B}")].len(), 2);
        assert_eq!(m.intro_log.len(), 51, "each sender's is inside the window");
        m.step(&json!({"advance": 100}));
        introduce(&mut m, "later", "s0");
        assert_eq!(m.intro_log.len(), 2, "theirs went with the window");
    }

    #[test]
    fn times_past_the_window_count_for_nothing_before_their_keys_go() {
        let mut m = Mailbox::new(&json!({"now": 1000, "owner": B, "intro_limit": 1, "intro_window": 100, "inbox_cap": 4}));
        let taken = |v: Value| v.get("accepted").is_some();
        for n in 0..5 {
            introduce(&mut m, &format!("i{n}"), &format!("s{n}"));
        }
        m.step(&json!({"advance": 95}));
        assert!(!taken(introduce(&mut m, "again", "s0")) && taken(introduce(&mut m, "i5", "s5")));
        m.step(&json!({"advance": 5}));
        assert!(taken(introduce(&mut m, "after", "s0")));
        assert_eq!(m.intro_log.len(), 7, "looked for a moment ago: s1 to s4 are still there");
        m.step(&json!({"advance": 8}));
        assert!(!taken(introduce(&mut m, "again", "s0")));
        assert_eq!(m.intro_log.len(), 3, "the inbox, s0 and s5");
    }

    /// Spec: M§5.4 (2.0, spec-gap 253).
    #[test]
    fn a_cursor_is_the_string_that_was_issued() {
        for n in [1, 10, 0xabcdef, i64::MAX] {
            assert_eq!(cursor_num(&json!(cursor(n))), Some(n));
        }
        for c in ["c:000000000000000A", "c:+00000000000000a", "c:-00000000000000a", "c:0000000000000000", "c:a", "c:0000000000000000a", "c:",
                  "c:ffffffffffffffff", "C:000000000000000a", " c:000000000000000a", "c:000000000000000g", "000000000000000a", "c:00000000000000é"] {
            assert_eq!(cursor_num(&json!(c)), None, "{c}");
        }
        assert_eq!(cursor_num(&json!(10)), None);

        let mut m = Mailbox::new(&json!({"now": 1000, "owner": B, "devices": ["d"], "mode": "queue"}));
        for n in 0..10 {
            introduce(&mut m, &format!("i{n}"), &format!("s{n}"));
        }
        let before = m.full_state();
        for (field, c) in [("since", "c:000000000000000A"), ("since", "c:0000000000000000"), ("ack_through", "c:000000000000000A"),
                           ("ack_through", "c:0000000000000000"), ("ack_through", "c:000000000000000b")] {
            let out = m.step(&json!({"sync": {"id": "x", "device": "d", field: c, "live": true}}));
            assert_eq!(out[0]["error"]["reason"], "mailbox.cursor-invalid", "{field} {c}");
            assert!(m.full_state() == before && m.bound.is_empty(), "{field} {c}");
        }
        // issued, then acknowledged and gone; a lower one after it
        for c in ["c:000000000000000a", "c:000000000000000a", "c:0000000000000001"] {
            assert!(m.step(&json!({"sync": {"id": "x", "device": "d", "since": c, "ack_through": c}}))[0].get("items").is_some());
            assert_eq!((m.acks["d"], held(&m).len()), (10, 0));
        }
    }

    #[test]
    fn a_limit_lowered_since_the_state_was_saved_is_kept_to_from_the_next_deposit() {
        let ctx = |limit: u64, cap: u64| json!({"now": 1000, "owner": B, "intro_limit": limit, "intro_window": 100, "inbox_cap": cap});
        let mut m = Mailbox::new(&ctx(9, 9));
        for n in 0..5 {
            introduce(&mut m, &format!("i{n}"), "s");
            m.step(&json!({"advance": 10}));
        }
        let mut m = Mailbox::from_full_state(&m.full_state()).unwrap();
        m.set_limits(&ctx(2, 3));
        assert_eq!(held(&m), [1, 2, 3, 4, 5]);
        // the sender's five were at 1000 to 1040: the fourth's end leaves room for one
        assert_eq!(introduce(&mut m, "over", "s")["error"]["retry_after"], 1030 + 100 - 1050);
        assert_eq!(held(&m), [1, 2, 3, 4, 5], "what is refused displaces nothing");
        introduce(&mut m, "i5", "t");
        assert_eq!(held(&m), [4, 5, 6]);
        // a bound of none holds nothing new, and lets what is held be delivered
        m.set_limits(&json!({"inbox_cap": 0}));
        assert!(introduce(&mut m, "i6", "u")["accepted"].get("cursor").is_none());
        assert_eq!(held(&m), [4, 5, 6]);
    }

    #[test]
    fn a_limit_of_none_is_answered_with_the_window() {
        let mut m = Mailbox::new(&json!({"now": 1000, "owner": B, "intro_limit": 0, "intro_window": 100}));
        assert_eq!(introduce(&mut m, "i", "s")["error"]["retry_after"], 100);
    }
}
