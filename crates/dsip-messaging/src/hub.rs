//! The hub: per-group ordering authority and fan-out.
//!
//! Spec: M§6.5 (authenticate depositors, first valid commit per epoch wins, application messages
//! for the current or previous epoch, per-group `seq`, per-mailbox fan-out in `seq` order with
//! retry before later items), M§6.8 (external joins), M§7.3 (membership rules), M§9.3
//! (idempotent re-deposit), M§11.2 (ephemeral activity is forwarded, never sequenced), M§7.4 (a commit with `moves_to`
//! is the group's last here: later deposits are refused `mailbox.unknown-group` while the queues drain; spec-gap 60),
//! M§4.4 (`mls_retention_s` bounds what is kept for a member that acknowledges nothing; spec-gap 119), and a group that
//! comes back to a hub it left (spec-gap 128), M§7.1 (the hub of a personal group orders no commit that adds another
//! identity than its owner; spec-gap 225).
//!
//! Impl: MLS is abstracted — a deposit event carries the epoch, a digest of the MLS bytes, and for
//! a commit its adds, removes, validity, whether it is external, and what was read of a GroupInfo it carries; for a
//! standalone proposal its type and the leaf it names (spec-gap 224). A fan-out a member's mailbox refuses
//! `mailbox.object-too-large` is dropped for that member (M§6.5 rule 5, spec-gap 227).
//! Refusals without a profile-specific token use `policy.blocked` (spec-gap 34 records the hub model).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::checks::{check_commit_form, check_direct_group, check_external_join, check_roster_change, check_standalone_proposal};

/// Hub state for one group.
#[derive(Clone, Serialize, Deserialize)]
pub struct Hub {
    now: i64,
    kind: String,
    owner: Option<String>,
    /// The group this hub state is for, when its context names it (spec-gap 221).
    #[serde(default)]
    group: Option<String>,
    epoch: i64,
    next_seq: i64,
    roster: BTreeMap<String, BTreeSet<String>>,
    /// The roster the last ordered commit replaced: the leaves of the epoch before, for as long as its application
    /// messages are taken. `None` before any commit and after a return, when only the current roster is tested
    /// (spec-gap 223). Kept across a restart; not part of the snapshot.
    #[serde(default)]
    previous: Option<BTreeMap<String, BTreeSet<String>>>,
    digests: HashMap<String, i64>,
    seq_class: HashMap<i64, String>,
    pending: BTreeMap<String, Vec<i64>>,
    group_info: bool,
    #[serde(default)]
    moved_to: Option<String>,
    /// Unacknowledged welcomes per added identity, by the seq of the commit that added it (spec-gap 66).
    #[serde(default)]
    welcomes: BTreeMap<String, Vec<i64>>,
    /// Identities a commit brought in whose welcome is not yet acknowledged: their mailbox has no registration for
    /// the group and would refuse a sequenced item (M§6.6), so their queue is held (spec-gap 66). A member that
    /// gained a device is not among them (spec-gap 87).
    #[serde(default)]
    unregistered: BTreeSet<String>,
    /// How long a member identity may acknowledge nothing before its queues are dropped, seconds (spec-gap 119).
    #[serde(default = "default_retention")]
    retention: i64,
    /// Per member identity with something queued: when its queues last went from empty to not, or saw a head
    /// acknowledged (spec-gap 119).
    #[serde(default)]
    waiting: BTreeMap<String, i64>,
    /// The digests entered since [`Hub::saved`]: not state.
    #[serde(skip)]
    new_digests: Vec<String>,
}

/// The retention bound a hub uses when its context names none.
///
/// Spec: M§4.4 (`mls_retention_s`, RECOMMENDED 2,592,000 s), M§6.5 (it bounds a hub's queues; v0.13, spec-gap 119).
pub const MLS_RETENTION_S: i64 = 2_592_000;

fn default_retention() -> i64 {
    MLS_RETENTION_S
}

fn s(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

/// A roster as a trace gives it, `{identity: [device]}`, as sets of devices.
fn roster_of(v: &Value) -> BTreeMap<String, BTreeSet<String>> {
    v.as_object().into_iter().flatten().map(|(i, devs)| (i.clone(), devs.as_array().into_iter().flatten().map(s).collect())).collect()
}

impl Hub {
    /// A hub from a vector `context`: `now`, `kind`, `owner`, `group`, `epoch`, `next_seq`, `roster`,
    /// `previous_roster`.
    pub fn new(ctx: &Value) -> Hub {
        let roster = ctx["roster"]
            .as_object()
            .map(|m| m.iter().map(|(i, d)| (i.clone(), d.as_array().into_iter().flatten().map(s).collect())).collect())
            .unwrap_or_default();
        Hub {
            now: ctx["now"].as_i64().unwrap_or(0),
            kind: ctx["kind"].as_str().unwrap_or("direct").to_string(),
            owner: ctx["owner"].as_str().map(String::from),
            group: ctx["group"].as_str().map(String::from),
            epoch: ctx["epoch"].as_i64().unwrap_or(0),
            next_seq: ctx["next_seq"].as_i64().unwrap_or(1),
            roster,
            previous: ctx.get("previous_roster").filter(|p| p.is_object()).map(roster_of),
            digests: HashMap::new(),
            seq_class: HashMap::new(),
            pending: BTreeMap::new(),
            group_info: false,
            moved_to: None,
            welcomes: BTreeMap::new(),
            unregistered: BTreeSet::new(),
            retention: ctx["mls_retention_s"].as_i64().unwrap_or(MLS_RETENTION_S),
            waiting: BTreeMap::new(),
            new_digests: vec![],
        }
    }

    /// Set how long a member identity may acknowledge nothing, `mls_retention_s`. A host applies its configuration after
    /// reloading saved state, which has the bound of the time it was saved; a member past a shorter one loses its queues
    /// as time next passes.
    ///
    /// Spec: M§6.5 "How long a queue is kept", M§4.4 ("the hub's operator sets it"; for at most that long).
    pub fn set_retention(&mut self, seconds: i64) {
        self.retention = seconds;
    }

    /// The hub's clock, seconds.
    pub fn now(&self) -> i64 {
        self.now
    }

    /// Time passes: a member identity whose clock has reached the retention bound has every queue it has here dropped,
    /// welcome included, and its welcome hold lifted; it stays in the roster.
    ///
    /// Spec: M§6.5 "How long a queue is kept" (v0.13, spec-gap 119): the clock runs while anything is queued for the
    /// identity and restarts at every acknowledgement of a head; a returning device re-joins by external commit (M§6.8).
    fn advance(&mut self, n: i64) -> Vec<Value> {
        self.now += n;
        let due: Vec<String> = self.waiting.iter().filter(|(_, t)| self.now - **t >= self.retention).map(|(i, _)| i.clone()).collect();
        let mut out = vec![];
        for i in due {
            let pending = self.pending.remove(&i).unwrap_or_default();
            let welcomes = self.welcomes.remove(&i).unwrap_or_default();
            self.unregistered.remove(&i);
            self.waiting.remove(&i);
            out.push(json!({"dropped": {"identity": i, "pending": pending, "welcomes": welcomes}}));
        }
        out
    }

    fn start_clock(&mut self, ident: &str) {
        let now = self.now;
        self.waiting.entry(ident.to_string()).or_insert(now);
    }

    /// Apply one event (`deposit`, `ack`, `refused`, `advance`, `restart`) and return what the hub emits.
    pub fn step(&mut self, ev: &Value) -> Vec<Value> {
        if let Some(n) = ev.get("advance").and_then(Value::as_i64) {
            return self.advance(n);
        }
        if let Some(a) = ev.get("ack") {
            return self.ack(&s(&a["identity"]), a["seq"].as_i64().unwrap_or(0), a["class"].as_str().unwrap_or(""));
        }
        if let Some(r) = ev.get("refused") {
            return self.refused(&s(&r["identity"]), r["seq"].as_i64(), r["class"].as_str().unwrap_or(""), r["reason"].as_str().unwrap_or(""));
        }
        if ev.get("restart").is_some() {
            if let Some(h) = Hub::from_full_state(&self.full_state()) {
                *self = h;
            }
            return self.resend_heads();
        }
        self.deposit(&ev["deposit"])
    }

    /// Everything a hub keeps across a restart: epoch, roster, sequence counter, digests, fan-out queues.
    ///
    /// Spec: M§6.5, M§9.3. Impl (spec-gap 59): all hub state is durable; a restart loses nothing.
    pub fn full_state(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// A hub restored from [`Hub::full_state`]; `None` if the value is not one.
    ///
    /// An identity with something queued but no clock, as in a state saved before the retention clock existed (or
    /// re-saved by a hub that loaded one), gets a clock started at the hub's clock; otherwise a queue held then would
    /// never be dropped (spec-gap 119). A state this hub saved always has the clocks already.
    pub fn from_full_state(v: &Value) -> Option<Hub> {
        let mut h: Hub = serde_json::from_value(v.clone()).ok()?;
        let queued: Vec<String> =
            h.pending.iter().chain(h.welcomes.iter()).filter(|(_, q)| !q.is_empty()).map(|(i, _)| i.clone()).collect();
        for i in queued {
            h.start_clock(&i);
        }
        Some(h)
    }

    /// [`Hub::full_state`] with `digests` empty, for a host that saves each by itself ([`Hub::ordered`]): they are the
    /// one part of the state that grows with every message. [`Hub::from_full_state`] takes it, and [`Hub::enter`] each.
    ///
    /// Spec: none (infrastructure). Impl: the class of a `seq` is needed while the `seq` is queued; the others go here.
    pub fn full_state_without_digests(&mut self) -> Value {
        let queued = self.queued_seqs();
        self.seq_class.retain(|seq, _| queued.contains(seq));
        let digests = std::mem::take(&mut self.digests);
        let v = self.full_state();
        self.digests = digests;
        v
    }

    /// The messages ordered since [`Hub::saved`]: digest and `seq`.
    ///
    /// Spec: none (infrastructure).
    pub fn ordered(&self) -> impl Iterator<Item = (&String, i64)> {
        self.new_digests.iter().filter_map(|d| Some((d, *self.digests.get(d)?)))
    }

    /// The host has saved [`Hub::ordered`].
    ///
    /// Spec: none (infrastructure).
    pub fn saved(&mut self) {
        self.new_digests.clear();
    }

    /// Count every digest held as entered since the last save: a host that has a state whole and saves it apart, once.
    ///
    /// Spec: none (infrastructure).
    pub fn all_ordered(&mut self) {
        self.new_digests = self.digests.keys().cloned().collect();
    }

    /// Enter a message the host had saved by itself.
    ///
    /// Spec: none (infrastructure).
    pub fn enter(&mut self, digest: &str, seq: i64) {
        self.digests.insert(digest.to_string(), seq);
    }

    /// Forget the digest of a message: the same bytes, deposited again, are then a new item.
    ///
    /// Spec: M§9.3 (a hub remembers them for `mls_retention_s` at the least). Impl: when, is the host's to say; this
    /// machine does not know how old one is.
    pub fn forget(&mut self, digest: &str) {
        self.digests.remove(digest);
    }

    /// This hub as it is, for [`Hub::roll_back`], without what it need not copy.
    ///
    /// Spec: none (infrastructure).
    pub fn checkpoint(&mut self) -> Hub {
        let digests = std::mem::take(&mut self.digests);
        let was = self.clone();
        self.digests = digests;
        was
    }

    /// Be as at `was`, a [`Hub::checkpoint`] of this hub since which nothing was saved: what was ordered since is undone.
    ///
    /// Spec: none (infrastructure).
    pub fn roll_back(&mut self, was: Hub) {
        let mut digests = std::mem::take(&mut self.digests);
        for d in self.new_digests.iter().skip(was.new_digests.len()) {
            digests.remove(d);
        }
        *self = was;
        self.digests = digests;
    }

    /// Whether the welcome of the commit at `seq` still waits for `identity`'s mailbox.
    ///
    /// Spec: M§6.5 rule 5.
    pub fn welcome_waits(&self, identity: &str, seq: i64) -> bool {
        self.welcomes.get(identity).is_some_and(|q| q.contains(&seq))
    }

    /// The identities with a leaf in the group, and how many devices there are in all.
    ///
    /// Spec: none (infrastructure).
    pub fn members(&self) -> (impl Iterator<Item = &String>, usize) {
        (self.roster.keys(), self.roster.values().map(BTreeSet::len).sum())
    }

    /// Whether `device` has a leaf here under `identity`.
    ///
    /// Spec: M§6.5 rule 1 (2.0, spec-gap 223: of the device).
    pub fn is_member(&self, identity: &str, device: &str) -> bool {
        self.roster.get(identity).is_some_and(|devs| devs.contains(device))
    }

    /// Whether a message with this digest was ordered here (M§9.3): deposited again, it is answered as a duplicate.
    pub fn has_ordered(&self, digest: &str) -> bool {
        self.digests.contains_key(digest)
    }

    /// The owner of a personal group, when the hub was told (M§7.1).
    pub fn owner(&self) -> Option<&str> {
        self.owner.as_deref()
    }

    /// The head of every unacknowledged fan-out queue, to be sent again.
    ///
    /// Spec: M§6.5 rule 5 (retry before later items). Impl (spec-gap 59): a restarted hub, or one whose retry timer
    /// fires, re-sends each queue's head; the member mailbox acknowledges a redelivery as a duplicate.
    pub fn resend_heads(&self) -> Vec<Value> {
        let items = self
            .pending
            .iter()
            .filter(|(i, _)| !self.unregistered.contains(*i))
            .filter_map(|(i, q)| q.first().map(|seq| json!({"fanout": {"to": i, "seq": seq, "class": self.seq_class[seq]}})));
        let welcomes = self
            .welcomes
            .iter()
            .filter_map(|(i, q)| q.first().map(|seq| json!({"fanout": {"to": i, "seq": seq, "class": "welcome"}})));
        items.chain(welcomes).collect()
    }

    /// Whether `view`, what was read of a GroupInfo, names a group other than this hub's. A view that names none does
    /// not; one that names a group when this hub's context named none does.
    ///
    /// Spec: M§6.5 rule 1 (2.0, spec-gap 221) — the GroupInfo's `group_id` is the deposit's `group`.
    fn names_another_group(&self, view: &Value) -> bool {
        view.get("group").is_some_and(|g| g.as_str() != self.group.as_deref())
    }

    /// The roster as `commit` (`{adds, removes}`) would leave it: its removes, then its adds, applied to the hub's.
    fn roster_with(&self, commit: &Value) -> BTreeMap<String, BTreeSet<String>> {
        let mut after = self.roster.clone();
        for r in commit["removes"].as_array().into_iter().flatten() {
            if let Some(devs) = after.get_mut(&s(&r["identity"])) {
                devs.remove(&s(&r["device"]));
            }
        }
        for a in commit["adds"].as_array().into_iter().flatten() {
            after.entry(s(&a["identity"])).or_default().insert(s(&a["device"]));
        }
        after.retain(|_, devs| !devs.is_empty());
        after
    }

    /// The roster as `commit`, a deposit's `commit` (`{adds, removes}`), would leave it, `{identity: [device]}`: what
    /// a host gives as the roster of a GroupInfo carried on that commit (`commit.group_info.roster`) when the
    /// GroupInfo has the tree hash and the confirmed transcript hash of its view after the commit.
    ///
    /// Spec: M§6.5 rule 1 (2.0, spec-gap 221) — a carried GroupInfo is checked against the view as the commit leaves it.
    pub fn roster_after(&self, commit: &Value) -> Value {
        json!(self.roster_with(commit))
    }

    /// Name the group this hub state is for: a host whose saved state predates the field sets it when it restores.
    pub fn set_group(&mut self, group: &str) {
        self.group = Some(group.to_string());
    }

    /// Whether the group moved to another hub and has not come back (M§7.4).
    pub fn is_moved(&self) -> bool {
        self.moved_to.is_some()
    }

    /// Whether the depositing device of `d` is listed under its identity in `roster`.
    ///
    /// Spec: M§6.5 rules 1 and 3 (2.0, spec-gap 223) — membership is of the device, for every class.
    fn has_leaf(roster: &BTreeMap<String, BTreeSet<String>>, d: &Value) -> bool {
        roster.get(&s(&d["identity"])).is_some_and(|devs| devs.contains(&s(&d["device"])))
    }

    fn error(d: &Value, reason: &str) -> Vec<Value> {
        vec![json!({"error": {"to": d["device"], "in_reply_to": d["id"], "reason": reason}})]
    }

    fn deposit(&mut self, d: &Value) -> Vec<Value> {
        let class = s(&d["class"]);
        let ident = s(&d["identity"]);
        if self.moved_to.is_some() && class == "group-info" && d.get("handover_seq").is_some() {
            return self.returned(d);
        }
        if self.moved_to.is_some() {
            // M§7.4: after ordering the commit that moved the group, the old hub refuses further deposits for it
            return Self::error(d, "mailbox.unknown-group");
        }
        if !matches!(class.as_str(), "handshake" | "application" | "ephemeral" | "group-info") {
            return Self::error(d, "mailbox.unsupported-class");
        }
        if class == "group-info" {
            // M§6.5 rule 6 / M§6.8: the hub keeps the latest GroupInfo so a returning device can
            // external-join, and forwards it to the members' mailboxes. Never sequenced.
            if !Self::has_leaf(&self.roster, d) {
                return Self::error(d, "policy.blocked"); // of the device (spec-gap 223); its signer is the depositor's leaf
            }
            // M§6.5 rule 1 (2.0, spec-gap 221): the GroupInfo describes the group as this hub has it. `view` is what
            // the daemon read of it: its group id, its epoch, and its leaves, which stand for the tree hash and the
            // confirmed transcript hash
            let view = &d["view"];
            if self.names_another_group(view) {
                return Self::error(d, "mailbox.unknown-group");
            }
            if view["epoch"].as_i64() != Some(self.epoch) {
                return Self::error(d, "mailbox.stale-epoch"); // another epoch, or a GroupInfo that could not be read
            }
            if roster_of(&view["roster"]) != self.roster {
                return Self::error(d, "policy.blocked");
            }
            self.group_info = true;
            let mut out = vec![json!({"accepted": {"to": d["device"], "in_reply_to": d["id"]}})];
            out.extend(self.roster.keys().map(|i| json!({"fanout": {"to": i, "class": "group-info"}})));
            return out;
        }
        if class == "ephemeral" {
            // M§11.2: never sequenced or stored; dropped once expired (from expires_at, spec-gap 141)
            if d["expires_at"].as_i64().unwrap_or(0) <= self.now {
                return vec![];
            }
            if !Self::has_leaf(&self.roster, d) {
                return Self::error(d, "policy.blocked");
            }
            return self
                .roster
                .keys()
                .filter(|i| **i != ident)
                .map(|i| json!({"forward": {"to": i, "class": "ephemeral"}}))
                .collect();
        }
        let digest = s(&d["digest"]);
        if let Some(seq) = self.digests.get(&digest) {
            // M§9.3: same MLS bytes → original seq, no second fan-out
            return vec![json!({"accepted": {"to": d["device"], "in_reply_to": d["id"], "seq": seq, "duplicate": true}})];
        }
        let commit = d.get("commit");
        let external = commit.is_some_and(|c| c["external"].as_bool().unwrap_or(false));
        if external {
            // M§6.8 (spec-gap 62): the same check every member makes
            let c = commit.cloned().unwrap_or(Value::Null);
            let v = check_external_join(&json!({"kind": self.kind, "owner": self.owner, "roster": self.roster.keys().collect::<Vec<_>>(),
                "joiner": {"identity": ident, "device": d["device"]}, "adds": c["adds"], "removes": c["removes"]}));
            if v["verdict"] != "accept" {
                return Self::error(d, "policy.blocked");
            }
        } else if !Self::has_leaf(&self.roster, d) {
            return Self::error(d, "policy.blocked"); // M§6.5 rule 1, of the device (2.0, spec-gap 223)
        }
        let e = d["epoch"].as_i64().unwrap_or(i64::MIN);
        let targets: Vec<String> = self.roster.keys().cloned().collect();
        if class == "application" {
            if e != self.epoch && e != self.epoch - 1 {
                return Self::error(d, "mailbox.stale-epoch"); // M§6.5 rule 3
            }
            // M§6.5 rule 3 (2.0, spec-gap 223): a message of the epoch before only from a device that had a leaf then
            // (that it has one now is rule 1)
            if e == self.epoch - 1 && self.previous.as_ref().is_some_and(|p| !Self::has_leaf(p, d)) {
                return Self::error(d, "policy.blocked");
            }
            return self.sequence(d, &targets);
        }
        if e != self.epoch {
            // M§6.5 rule 2
            let conflict = commit.is_some() && e == self.epoch - 1;
            return Self::error(d, if conflict { "mailbox.commit-conflict" } else { "mailbox.stale-epoch" });
        }
        let Some(commit) = commit else {
            // M§6.5 rule 2 (2.0, spec-gap 224): the one standalone proposal is a leave; a trace's deposit that
            // describes no proposal is one
            if let Some(p) = d.get("proposal").filter(|p| !p.is_null()) {
                let v = check_standalone_proposal(&json!({"proposer": {"identity": ident, "device": d["device"]}, "type": p["type"], "target": p["target"]}));
                if v["verdict"] != "accept" {
                    return Self::error(d, "policy.blocked");
                }
            }
            return self.sequence(d, &targets); // sequenced, epoch unchanged
        };
        if !commit["valid"].as_bool().unwrap_or(true) {
            return Self::error(d, "policy.blocked");
        }
        if let Some(owner) = self.owner.as_deref().filter(|_| self.kind == "personal") {
            // M§7.1 (2.0, spec-gap 225): a personal group holds its owner's devices. With no owner the test is not made
            if commit["adds"].as_array().into_iter().flatten().any(|a| a["identity"].as_str() != Some(owner)) {
                return Self::error(d, "policy.blocked");
            }
        }
        let roster: Vec<Value> = self.roster.iter().flat_map(|(i, devs)| devs.iter().map(move |dev| json!({"identity": i, "device": dev}))).collect();
        // M§6.5 rule 2 (2.0, spec-gap 261): nothing in a commit that the profile has no use for
        let form = check_commit_form(&json!({"external": commit["external"], "proposals": commit["proposals"]}));
        // M§7.2 (2.0, spec-gap 263): a direct conversation is of two identities
        let direct = check_direct_group(&json!({"kind": self.kind, "leaves": roster, "adds": commit["adds"], "removes": commit["removes"]}));
        if form["verdict"] != "accept" || direct["verdict"] != "accept" {
            return Self::error(d, "policy.blocked");
        }
        let v = check_roster_change(&json!({"committer": ident, "roster": roster, "adds": commit["adds"], "removes": commit["removes"]}));
        if v["verdict"] != "accept" {
            return Self::error(d, "policy.blocked"); // M§7.3: the rule every member checks too (spec-gap 126)
        }
        let adds: Vec<&Value> = commit["adds"].as_array().into_iter().flatten().collect();
        let removes: Vec<&Value> = commit["removes"].as_array().into_iter().flatten().collect();
        // M§6.5 rule 1 (2.0, spec-gap 221): a GroupInfo carried on a commit (`group_info` present; null is one that
        // could not be read) is of the group as the commit leaves it, or the commit is refused; nothing has changed yet
        let carried = commit.get("group_info");
        if let Some(gi) = carried {
            let after = self.roster_with(commit);
            if self.names_another_group(gi)
                || gi["epoch"].as_i64() != Some(self.epoch + 1)
                || roster_of(&gi["roster"]) != after
                || !after.get(&ident).is_some_and(|devs| devs.contains(&s(&d["device"])))
            {
                return Self::error(d, "policy.blocked");
            }
        }
        let mut out = self.sequence(d, &targets);
        let before = self.roster.clone();
        self.previous = Some(before.clone()); // spec-gap 223: every ordered commit replaces it
        for r in &removes {
            let x = s(&r["identity"]);
            if let Some(devs) = self.roster.get_mut(&x) {
                devs.remove(&s(&r["device"]));
                if devs.is_empty() {
                    self.roster.remove(&x);
                }
            }
        }
        for a in &adds {
            self.roster.entry(s(&a["identity"])).or_default().insert(s(&a["device"]));
        }
        self.epoch += 1;
        if let Some(to) = commit["moves_to"].as_str() {
            self.moved_to = Some(to.to_string()); // M§7.4: everything after this commit goes to the new hub
        }
        if !external {
            // an external joiner joined by its own commit; welcomes go only to identities others added — every identity
            // that gained a device, including a member adding its own new device (spec-gap 50)
            let gained: BTreeSet<String> = adds
                .iter()
                .filter(|a| !before.get(&s(&a["identity"])).is_some_and(|devs| devs.contains(&s(&a["device"]))))
                .map(|a| s(&a["identity"]))
                .collect();
            // spec-gap 87: only an identity the commit brought in has no registration to receive sequenced items with
            self.unregistered.extend(gained.iter().filter(|i| !before.contains_key(*i)).cloned());
            let seq = self.digests[&s(&d["digest"])];
            for i in gained {
                self.start_clock(&i); // spec-gap 119
                // spec-gap 66: a welcome is queued and retried like any fan-out, in its own queue — a member adding its
                // own device needs both the commit (for its other devices) and the welcome (for the new one)
                let q = self.welcomes.entry(i.clone()).or_default();
                q.push(seq);
                if q.len() == 1 {
                    out.push(json!({"fanout": {"to": i, "seq": seq, "class": "welcome"}}));
                }
            }
        }
        if carried.is_some() {
            // M§6.5 rule 1 (2.0, spec-gap 221): kept as the group's latest and handed on as a deposited one is, after
            // the commit: to the group as it now is
            self.group_info = true;
            out.extend(self.roster.keys().map(|i| json!({"fanout": {"to": i, "class": "group-info"}})));
        }
        out
    }

    /// The group comes back to this hub, which it left: `view` is the epoch and roster of the GroupInfo the daemon read
    /// (it names this hub); numbering goes on from `handover_seq` + 1, never reusing a seq this hub gave, and what was
    /// ordered before the group left keeps draining.
    ///
    /// Spec: M§7.4, M§12.2. Impl (spec-gap 128): the spec has the old hub refuse every later deposit and never says a
    /// group may come back; a member's handover `group-info` that names this hub again returns it.
    fn returned(&mut self, d: &Value) -> Vec<Value> {
        if self.names_another_group(&d["view"]) {
            return Self::error(d, "mailbox.unknown-group"); // spec-gap 221: the GroupInfo is of the group the deposit names
        }
        // spec-gap 223: the hub did not see the epoch before the one it is handed
        self.previous = None;
        let roster = roster_of(&d["view"]["roster"]);
        if !Self::has_leaf(&roster, d) {
            return Self::error(d, "policy.blocked"); // of the device, as everywhere (spec-gap 223)
        }
        let Some(handover) = d["handover_seq"].as_i64().filter(|h| *h >= self.next_seq) else {
            return Self::error(d, "policy.blocked"); // M§12.2: (group, seq) is unique
        };
        self.moved_to = None;
        self.epoch = d["view"]["epoch"].as_i64().unwrap_or(self.epoch);
        self.roster = roster;
        self.next_seq = handover + 1;
        self.group_info = true;
        let mut out = vec![json!({"accepted": {"to": d["device"], "in_reply_to": d["id"]}})];
        out.extend(self.roster.keys().map(|i| json!({"fanout": {"to": i, "class": "group-info"}})));
        out
    }

    fn sequence(&mut self, d: &Value, targets: &[String]) -> Vec<Value> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let class = s(&d["class"]);
        let digest = s(&d["digest"]);
        self.new_digests.push(digest.clone());
        self.digests.insert(digest, seq);
        self.seq_class.insert(seq, class.clone());
        let mut out = vec![json!({"accepted": {"to": d["device"], "in_reply_to": d["id"], "seq": seq}})];
        for i in targets {
            // M§6.5 rule 5: per-mailbox seq order; an unacknowledged item blocks later ones
            self.start_clock(i); // spec-gap 119
            let held = self.unregistered.contains(i);
            let q = self.pending.entry(i.clone()).or_default();
            q.push(seq);
            // spec-gap 66: nothing reaches a mailbox the commit brought in before it acknowledges its welcome — until then
            // it has no registration for the group and would refuse the item (M§6.6); a member that gained a device is
            // registered and gets the commit at once (spec-gap 87)
            if q.len() == 1 && !held {
                out.push(json!({"fanout": {"to": i, "seq": seq, "class": class}}));
            }
        }
        out
    }

    /// A member's mailbox answered the fan-out of `seq` with an error (`class` is `welcome` for the welcome queue).
    /// With `reason` `mailbox.object-too-large` and `seq` the head of that queue the item is dropped for that member:
    /// `{skipped: {identity, seq, class}}`, then everything an acknowledgement of it does. Anything else emits nothing
    /// and changes nothing: it is retried.
    ///
    /// Spec: M§6.5 rule 5 (2.0, spec-gap 227) — a mailbox that answers `mailbox.object-too-large` would answer every
    /// retry so; the member's devices find the missing `seq` as a gap (M§6.6).
    fn refused(&mut self, ident: &str, seq: Option<i64>, class: &str, reason: &str) -> Vec<Value> {
        let queue = if class == "welcome" { &self.welcomes } else { &self.pending };
        let head = queue.get(ident).and_then(|q| q.first()).copied();
        let Some(seq) = seq.filter(|s| reason == "mailbox.object-too-large" && head == Some(*s)) else { return vec![] };
        let item = if class.is_empty() { self.seq_class.get(&seq).cloned().unwrap_or_default() } else { class.to_string() };
        let mut out = vec![json!({"skipped": {"identity": ident, "seq": seq, "class": item}})];
        out.extend(self.ack(ident, seq, class));
        out
    }

    fn ack(&mut self, ident: &str, seq: i64, class: &str) -> Vec<Value> {
        let welcome = class == "welcome";
        // the hold behind an unacknowledged welcome applies here too: the queue moves, nothing is sent (spec-gap 87)
        let held = !welcome && self.unregistered.contains(ident);
        let next = {
            let queue = if welcome { &mut self.welcomes } else { &mut self.pending };
            let Some(q) = queue.get_mut(ident) else { return vec![] };
            if q.first() != Some(&seq) {
                return vec![];
            }
            q.remove(0);
            q.first().copied()
        };
        // spec-gap 119: progress restarts the clock; nothing left queued stops it
        let queued = self.pending.get(ident).is_some_and(|q| !q.is_empty()) || self.welcomes.get(ident).is_some_and(|q| !q.is_empty());
        if queued {
            self.waiting.insert(ident.to_string(), self.now);
        } else {
            self.waiting.remove(ident);
        }
        if held {
            return vec![];
        }
        if let Some(next) = next {
            let class = if welcome { "welcome".to_string() } else { self.seq_class[&next].clone() };
            return vec![json!({"fanout": {"to": ident, "seq": next, "class": class}})];
        }
        if welcome && self.unregistered.remove(ident) {
            // the group is registered now: whatever waited behind the welcome goes (a member that gained a device
            // waited for nothing: its head went out with the commit, spec-gap 87)
            if let Some(next) = self.pending.get(ident).and_then(|q| q.first()) {
                return vec![json!({"fanout": {"to": ident, "seq": next, "class": self.seq_class[next]}})];
            }
        }
        vec![]
    }

    /// Every seq still queued for some member mailbox, welcomes included: the payloads a host must keep for retries.
    pub fn queued_seqs(&self) -> BTreeSet<i64> {
        self.pending.values().chain(self.welcomes.values()).flatten().copied().collect()
    }

    /// Snapshot compared by the vectors: epoch, next seq, roster, non-empty pending queues.
    pub fn snapshot(&self) -> Value {
        let roster: serde_json::Map<String, Value> =
            self.roster.iter().map(|(i, d)| (i.clone(), json!(d.iter().collect::<Vec<_>>()))).collect();
        let pending: serde_json::Map<String, Value> =
            self.pending.iter().filter(|(_, q)| !q.is_empty()).map(|(i, q)| (i.clone(), json!(q))).collect();
        let welcomes: serde_json::Map<String, Value> =
            self.welcomes.iter().filter(|(_, q)| !q.is_empty()).map(|(i, q)| (i.clone(), json!(q))).collect();
        json!({"epoch": self.epoch, "next_seq": self.next_seq, "roster": roster, "pending": pending,
               "group_info": self.group_info, "moved_to": self.moved_to, "welcomes": welcomes})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_saved_before_the_retention_clock_starts_one_on_restore() {
        let ctx = json!({"now": 1000, "kind": "direct", "epoch": 1, "mls_retention_s": 100,
            "roster": {"a": ["da"], "b": ["db"]}});
        let mut h = Hub::new(&ctx);
        h.step(&json!({"deposit": {"id": "x", "device": "da", "identity": "a", "class": "application", "epoch": 1, "digest": "d1"}}));
        let mut old = h.full_state();
        old.as_object_mut().unwrap().remove("waiting");
        let mut resaved = h.full_state();
        resaved["waiting"] = json!({});
        assert_eq!(Hub::from_full_state(&resaved).unwrap().waiting, h.waiting);
        let mut r = Hub::from_full_state(&old).unwrap();
        assert!(r.step(&json!({"advance": 99})).is_empty());
        let out = r.step(&json!({"advance": 1}));
        assert!(out.iter().any(|e| e["dropped"]["identity"] == "b"), "{out:?}");
    }

    #[test]
    fn what_was_ordered_is_saved_by_itself_and_a_roll_back_undoes_it() {
        let mut h = Hub::new(&json!({"now": 1000, "kind": "group", "epoch": 1, "roster": {"a": ["da"], "b": ["db"]}}));
        let app = |n: i64| json!({"deposit": {"id": "x", "device": "da", "identity": "a", "class": "application", "epoch": 1, "digest": format!("d{n}")}});
        h.step(&app(1));
        let was = h.checkpoint();
        h.step(&app(2));
        h.roll_back(was);
        assert_eq!(h.ordered().collect::<Vec<_>>(), [(&"d1".to_string(), 1)]);
        assert_eq!(h.step(&app(1))[0]["accepted"]["duplicate"], true);
        assert_eq!(h.step(&app(2))[0], json!({"accepted": {"to": "da", "in_reply_to": "x", "seq": 2}}), "as if it had not come");
        for i in ["a", "b"] {
            h.step(&json!({"ack": {"identity": i, "seq": 1}}));
        }
        let saved = h.full_state_without_digests();
        assert_eq!((&saved["digests"], &saved["seq_class"]), (&json!({}), &json!({"2": "application"})));
        h.saved();
        assert_eq!(h.ordered().count(), 0);
        let mut again = Hub::from_full_state(&saved).unwrap();
        again.enter("d1", 1);
        assert_eq!(again.step(&app(1))[0]["accepted"]["duplicate"], true);
        again.forget("d1");
        assert_eq!(again.step(&app(1))[0]["accepted"]["seq"], 3);
    }

    #[test]
    fn the_roster_a_commit_replaced_is_kept_across_a_restart_and_is_not_in_the_snapshot() {
        let ctx = json!({"now": 1000, "kind": "group", "epoch": 1, "roster": {"a": ["da"], "b": ["db"]}});
        let mut h = Hub::new(&ctx);
        let add = json!({"deposit": {"id": "c", "device": "db", "identity": "b", "class": "handshake", "epoch": 1, "digest": "c1",
            "commit": {"adds": [{"identity": "b", "device": "db2"}], "removes": []}}});
        assert!(h.step(&add).iter().any(|e| e.get("accepted").is_some()));
        assert!(h.snapshot().get("previous_roster").is_none() && h.snapshot().get("previous").is_none());
        h.step(&json!({"restart": {}}));
        let app = |device: &str, digest: &str| {
            json!({"deposit": {"id": digest, "device": device, "identity": "b", "class": "application", "epoch": 1, "digest": digest}})
        };
        // the device the commit added had no leaf in epoch 1; its sibling had
        assert_eq!(h.step(&app("db2", "m1"))[0]["error"]["reason"], "policy.blocked");
        assert!(h.step(&app("db", "m2"))[0].get("accepted").is_some());
    }
}
