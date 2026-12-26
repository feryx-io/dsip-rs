//! A device that holds its identity's controller key renews the delegations of the identity's other devices in the
//! personal group, on real MLS with a mailbox that hands every deposit on and a clock the tests move.
//!
//! Spec: M§12.3 "Renewing another device's delegation" (2.0, spec-gap 256); M§6.2 "Renewal"; §7.4 "Lifetime".

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use dsip_core::delegation::{capabilities, delegation_payload, mls_key, names, times, DELEGATION_MAX_LIFETIME_S};
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_messaging::wire;
use dsip_messaging_device::messenger::Messenger;
use dsip_schema::own_key_agreement::{issue, replace};

/// The time these tests start at, one for all of them: MLS judges a KeyPackage's lifetime, which ends with the delegation in
/// it (M§6.7), by the system's clock.
fn today() -> i64 {
    static AT: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
    });
    *AT
}
const DAY: i64 = 86_400;
/// Not in the order an identity directory has them, and one more: a renewal names exactly these.
const CAPS: &[&str] = &["dsip.messaging", "dsip.signaling", "dsip.events"];
const MAILBOX: &str = "wss://mbx.example/dsip";

fn key(name: &str) -> KeyPair {
    KeyPair::from_fixture_name(name)
}

/// Alice's delegation of `device`, from `issued_at` for `lasts`.
fn delegation(device: &KeyPair, caps: &[&str], issued_at: i64, lasts: i64) -> Envelope {
    let alice = key("alice");
    sign(&delegation_payload(&alice.did(), &device.did(), issued_at, issued_at + lasts, caps, Some(&device.mls_public())), &alice, &alice.kid())
}

fn events(out: impl serde::Serialize) -> Vec<Value> {
    serde_json::from_value(serde_json::to_value(out).unwrap()).unwrap()
}

fn ui<'a>(events: &'a [Value], kind: &str) -> Vec<&'a Value> {
    events.iter().filter(|e| e["ui"] == kind).collect()
}

/// The epoch an MLSMessage names: after the version and the wire format, the group's id with its length, then eight bytes
/// (RFC 9420 §6; the same place in a public and in a private message).
fn epoch_of(mls: &Value) -> u64 {
    let b = dsip_core::b64::decode(mls.as_str().unwrap()).unwrap();
    let (len, at) = match b[4] >> 6 {
        0 => (b[4] as usize, 5),
        1 => ((b[4] as usize & 0x3f) << 8 | b[5] as usize, 6),
        _ => panic!("a group id of this length is not used here"),
    };
    u64::from_be_bytes(b[at + len..at + len + 8].try_into().unwrap())
}

/// One of Alice's devices, and what its host keeps of it.
struct Dev {
    m: Messenger,
    name: &'static str,
    did: String,
    holds_key: bool,
    /// The delegation its host has.
    given: Envelope,
    /// Behind (negative) or ahead of the others by this much.
    skew: i64,
    /// What it was told, sends left out.
    told: Vec<Value>,
}

/// The mailbox of every device and the hub of every group. What is for a device that is away waits for it.
struct World {
    key: KeyPair,
    now: i64,
    seqs: BTreeMap<String, i64>,
    /// The epoch of the last commit taken, by group.
    epochs: BTreeMap<String, u64>,
    cursor: u64,
    devs: Vec<Dev>,
    away: BTreeSet<usize>,
    waiting: Vec<(usize, Value)>,
    personal: String,
    /// The renewals sent, `(who sent it, the device it is for)`, as the senders said.
    renewed: Vec<(String, String)>,
    /// The next application deposit is refused for good.
    refuse: bool,
    /// The last GroupInfo of the personal group its mailbox holds, as an item.
    group_info: Value,
}

impl World {
    /// Alice's devices, each with whether it holds the controller key, all in her personal group. Each delegation was
    /// issued at `today()` for 30 days.
    fn new(devices: &[(&'static str, bool)]) -> World {
        let mut w = World { key: key("mailbox"), now: today(), seqs: BTreeMap::new(), epochs: BTreeMap::new(), cursor: 0, devs: vec![], away: BTreeSet::new(), waiting: vec![],
                            personal: String::new(), renewed: vec![], refuse: false, group_info: Value::Null };
        for (name, holds_key) in devices {
            let given = delegation(&key(name), CAPS, today(), DELEGATION_MAX_LIFETIME_S);
            let m = w.open(name, *holds_key, &given, None);
            w.devs.push(Dev { m, name, did: key(name).did(), holds_key: *holds_key, given, skew: 0, told: vec![] });
        }
        let out = w.devs[0].m.create_personal(today() as f64).unwrap();
        w.run(0, out);
        w.personal = w.devs[0].m.personal().unwrap();
        let personal = w.personal.clone();
        for i in 1..w.devs.len() {
            w.add(&personal, i);
        }
        for i in 0..w.devs.len() {
            w.caught_up(i);
        }
        w
    }

    fn open(&self, name: &str, holds_key: bool, given: &Envelope, saved: Option<String>) -> Messenger {
        let mut id = json!({"identity": key("alice").did(), "display_name": name, "device_seed_hex": key(name).secret_hex(), "delegation": given.frame()});
        if holds_key {
            id["controller_seed_hex"] = json!(key("alice").secret_hex());
        }
        Messenger::new(&id.to_string(), &self.key.did(), MAILBOX, saved, self.now as f64).unwrap()
    }

    /// Device 0 adds device `i` to `group`.
    fn add(&mut self, group: &str, i: usize) {
        let frame = self.devs[i].m.key_packages_frame(1, self.now as f64).unwrap();
        let uploaded = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap();
        self.run(i, json!([frame]));
        let answer = json!({"type": "key-packages", "key_packages": uploaded["key_packages"]});
        let did = self.devs[i].did.clone();
        let add = self.devs[0].m.add_device(group, &did, &answer, self.now as f64).unwrap();
        self.run(0, json!([add]));
    }

    /// Stop device `i` and start it again from what was saved, its host giving `given`.
    fn restart(&mut self, i: usize, given: Envelope) {
        let saved = self.devs[i].m.save();
        self.devs[i].m = self.open(self.devs[i].name, self.devs[i].holds_key, &given, Some(saved));
        self.devs[i].given = given;
    }

    /// Device `i` lost its state: it starts with what its host kept, joins the personal group again by external commit
    /// (M§6.8), and is then given what waited for it.
    fn lost_and_back(&mut self, i: usize) {
        self.devs[i].m = self.open(self.devs[i].name, self.devs[i].holds_key, &self.devs[i].given, None);
        self.devs[i].told.clear();
        self.away.remove(&i);
        self.items(i, None, vec![self.group_info.clone()]);
        let at = self.at(i);
        let out = self.devs[i].m.external_join(&self.personal, at).unwrap();
        self.run(i, out);
        assert_eq!(self.told(i, "joined").len(), 1, "{:?}", self.devs[i].told);
        self.back(i);
    }

    fn at(&self, i: usize) -> f64 {
        (self.now + self.devs[i].skew) as f64
    }

    /// Hand an `items` frame to device `i`: what it sends goes on.
    fn items(&mut self, i: usize, reply_to: Option<&str>, items: Vec<Value>) {
        let at = self.at(i);
        let frame = wire::items(&self.key, &self.devs[i].did, at as i64, reply_to, items, Value::Null).frame();
        let out = self.devs[i].m.inbound(&frame, at);
        self.run(i, out);
    }

    /// Device `i` syncs through to its end.
    fn caught_up(&mut self, i: usize) {
        self.items(i, Some("01J0000000000000000000SYNC"), vec![]);
    }

    /// Device `i` comes back: what waited for it is delivered, and it has caught up.
    fn back(&mut self, i: usize) {
        self.away.remove(&i);
        let (its, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.waiting).into_iter().partition(|(j, _)| *j == i);
        self.waiting = rest;
        for (_, item) in its {
            self.items(i, None, vec![item]);
        }
        self.caught_up(i);
    }

    /// Send what device `from` returned, answer it, hand it on, and go on until nothing more is sent.
    fn run(&mut self, from: usize, out: impl serde::Serialize) {
        let mut queue: std::collections::VecDeque<(usize, Value)> = events(out).into_iter().map(|e| (from, e)).collect();
        while let Some((i, e)) = queue.pop_front() {
            let frame = match (&e, e.get("send")) {
                (Value::String(f), _) => f.clone(),
                (_, Some(Value::String(f))) if !f.is_empty() => f.clone(),
                _ => {
                    if e["ui"] == "delegation_renewal_sent" {
                        self.renewed.push((self.devs[i].name.into(), e["device"].as_str().unwrap().into()));
                    }
                    if e["sync"] == json!(true) {
                        // everything was handed on as it came
                        let at = self.at(i);
                        let end = wire::items(&self.key, &self.devs[i].did, at as i64, Some("01J0000000000000000000SYNC"), vec![], Value::Null).frame();
                        queue.extend(events(self.devs[i].m.inbound(&end, at)).into_iter().map(|e| (i, e)));
                    }
                    self.devs[i].told.push(e);
                    continue;
                }
            };
            let p = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap();
            let (class, group) = (p["class"].as_str().unwrap_or(""), p["group"].as_str().unwrap_or("").to_string());
            if class == "application" && std::mem::take(&mut self.refuse) {
                let refused = wire::error(&self.key, &self.devs[i].did, self.now, p["id"].as_str(), "mailbox.stale-epoch", None);
                let at = self.at(i);
                queue.extend(events(self.devs[i].m.inbound(&refused.frame(), at)).into_iter().map(|e| (i, e)));
                continue;
            }
            if class == "handshake" {
                // M§6.5 rule 2: one commit an epoch; the device whose commit came second syncs and makes it again
                let epoch = epoch_of(&p["mls"]);
                if self.epochs.get(&group).is_some_and(|last| epoch <= *last) {
                    let refused = wire::error(&self.key, &self.devs[i].did, self.now, p["id"].as_str(), "mailbox.commit-conflict", None);
                    let at = self.at(i);
                    queue.extend(events(self.devs[i].m.inbound(&refused.frame(), at)).into_iter().map(|e| (i, e)));
                    continue;
                }
                self.epochs.insert(group.clone(), epoch);
            }
            let (mut extra, mut items) = (json!({}), vec![]);
            let mut item = |class: &str, mls: &Value, seq: Option<i64>| {
                self.cursor += 1;
                let mut item = json!({"cursor": format!("c{:08}", self.cursor), "stored_at": self.now, "class": class, "group": group, "mls": mls});
                if let Some(seq) = seq {
                    item["seq"] = json!(seq);
                }
                items.push(item);
            };
            if p["type"] == "deposit" && class == "group-info" {
                item("group-info", &p["mls"], None);
                if group == self.personal {
                    self.group_info = items[0].clone();
                }
            } else if p["type"] == "deposit" && matches!(class, "handshake" | "application") {
                let seq = self.seqs.entry(group.clone()).or_default();
                *seq += 1;
                let seq = *seq;
                extra = json!({"seq": seq});
                item(class, &p["mls"], Some(seq));
                if p["welcome"].is_string() {
                    item("welcome", &p["welcome"], Some(seq));
                }
            }
            let at = self.at(i);
            let reply = wire::accepted(&self.key, &self.devs[i].did, at as i64, p["id"].as_str().unwrap(), extra);
            queue.extend(events(self.devs[i].m.inbound(&reply.frame(), at)).into_iter().map(|e| (i, e)));
            for item in items {
                for j in (0..self.devs.len()).filter(|j| *j != i) {
                    if self.away.contains(&j) {
                        self.waiting.push((j, item.clone()));
                        continue;
                    }
                    let at = self.at(j);
                    let frame = wire::items(&self.key, &self.devs[j].did, at as i64, None, vec![item.clone()], Value::Null).frame();
                    queue.extend(events(self.devs[j].m.inbound(&frame, at)).into_iter().map(|e| (j, e)));
                }
            }
        }
    }

    /// Every device that is not away ticks, at `now`; and again a minute later, when a sender looks again.
    fn tick(&mut self, now: i64) {
        for at in [now, now + 61] {
            self.now = at;
            for i in 0..self.devs.len() {
                if !self.away.contains(&i) {
                    let at = self.at(i);
                    let out = self.devs[i].m.tick(at);
                    self.run(i, out);
                }
            }
        }
    }

    /// What device `i` was told of `kind` since this was last asked.
    fn told(&mut self, i: usize, kind: &str) -> Vec<Value> {
        let (these, rest) = std::mem::take(&mut self.devs[i].told).into_iter().partition(|e| e["ui"] == kind);
        self.devs[i].told = rest;
        these
    }

    /// The renewals sent for device `i`.
    fn sent_for(&self, i: usize) -> usize {
        self.renewed.iter().filter(|(_, to)| *to == self.devs[i].did).count()
    }

    /// Whether every device's copy of the personal group shows device `i`'s leaf as one that authenticates now.
    fn leaf_authenticates(&self, i: usize) -> bool {
        self.devs.iter().enumerate().filter(|(j, _)| !self.away.contains(j)).all(|(_, d)| {
            d.m.conversations(self.now as f64).iter().find(|c| c.group == self.personal).unwrap().leaves.iter().any(|l| l.device == self.devs[i].did && l.authenticated)
        })
    }
}

/// The key-holding phone's host renews its own delegation, as it does at half its lifetime.
fn phone_renews_its_own(w: &mut World, at: i64) {
    let next = delegation(&key("phone"), CAPS, at - 60, DELEGATION_MAX_LIFETIME_S);
    w.devs[0].m.set_delegation(&next.frame()).unwrap();
    w.devs[0].given = next;
}

#[test]
fn the_other_devices_are_renewed_at_half_and_every_leaf_of_theirs_follows() {
    let mut w = World::new(&[("phone", true), ("laptop", false), ("tablet", false)]);
    // a conversation with Bob, which the laptop is in too
    let (bob, bob_phone) = (key("bob"), key("bob-phone"));
    let bobs = sign(&delegation_payload(&bob.did(), &bob_phone.did(), today(), today() + 30 * DAY, CAPS, Some(&bob_phone.mls_public())), &bob, &bob.kid());
    let bobs = dsip_mls::Device::new(bob_phone, format!("{}.{}.{}", bobs.protected, bobs.payload, bobs.signature));
    let kps = |d: &dsip_mls::Device| json!({"type": "key-packages", "key_packages": [dsip_core::b64::encode(&d.key_package().unwrap())]});
    let frame = w.devs[1].m.key_packages_frame(1, today() as f64).unwrap();
    let laptops = wire::payload_of(&Envelope::from_frame(&frame).unwrap()).unwrap();
    let out = w.devs[0].m.create_direct(&bob.did(), &kps(&bobs), Some(&json!({"type": "key-packages", "key_packages": laptops["key_packages"]})), today() as f64).unwrap();
    w.run(0, out);
    assert_eq!(w.devs[1].m.conversations(today() as f64).len(), 2, "the laptop is in both");

    let half = today() + 15 * DAY;
    w.tick(half - 62);
    assert!(w.renewed.is_empty(), "not before half its lifetime: {:?}", w.renewed);
    w.tick(half);
    assert_eq!((w.sent_for(1), w.sent_for(2), w.sent_for(0)), (1, 1, 0), "one each, none for itself: {:?}", w.renewed);
    assert!(w.renewed.iter().all(|(from, _)| from == "phone"));

    for i in [1, 2] {
        let said = w.told(i, "delegation_renewed");
        assert_eq!(said.len(), 1, "{:?}", w.devs[i].told);
        assert_eq!(said[0]["from_device"], json!(w.devs[0].did));
        // M§12.3 "What": the leaf's device, capabilities and key; issued by now, later than the one before
        let held = w.devs[i].m.delegation().clone();
        assert_eq!(names(&held), Some((key("alice").did(), w.devs[i].did.clone())));
        assert_eq!(capabilities(&held), CAPS);
        assert_eq!(mls_key(&held), Some(key(w.devs[i].name).mls_public()));
        let (issued, expires) = times(&held).unwrap();
        assert!(issued > today() && issued <= half && expires - issued == DELEGATION_MAX_LIFETIME_S, "{issued} {expires}");
        assert!(w.devs[i].m.leaves_to_renew().is_empty(), "an Update in every group (M§6.2)");
        // the hello of its next binding presents it
        let hello = Envelope::from_frame(&w.devs[i].m.hello_frame(MAILBOX, w.now as f64)).unwrap();
        let header: Value = serde_json::from_slice(&dsip_core::b64::decode(&hello.protected).unwrap()).unwrap();
        assert_eq!(header["delegations"], json!([serde_json::to_value(&held).unwrap()]));
    }

    // nothing more, and past the end of the delegation they had they are members as before
    phone_renews_its_own(&mut w, half);
    w.tick(half + 5 * DAY);
    w.tick(today() + 29 * DAY);
    assert_eq!((w.sent_for(1), w.sent_for(2)), (1, 1));
    // half of the renewal is where the delegation before it ends: they are renewed again
    w.tick(today() + 31 * DAY);
    assert_eq!((w.sent_for(1), w.sent_for(2)), (2, 2));
    for i in 0..3 {
        assert!(w.leaf_authenticates(i), "{}", w.devs[i].name);
    }
    let bobs_group = w.devs[0].m.conversations(w.now as f64).into_iter().find(|c| c.kind == "direct").unwrap();
    assert!(bobs_group.leaves.iter().any(|l| l.device == w.devs[1].did && l.authenticated), "in the conversation with Bob too");
    // not a timeline entry
    assert!(w.devs[1].m.thread(&w.personal).is_empty());
}

#[test]
fn a_device_that_is_away_is_renewed_once_whichever_sibling_does_it_and_whatever_restarts() {
    let mut w = World::new(&[("phone", true), ("desk", true), ("tablet", false)]);
    w.away.insert(2);
    let half = today() + 15 * DAY;
    w.tick(half);
    assert_eq!(w.sent_for(2), 1, "one of the two that hold the key: {:?}", w.renewed);
    for i in [0, 1] {
        let held = w.devs[i].m.delegation().clone();
        assert!(times(&held).unwrap().0 > today(), "each renewed the other");
        w.restart(i, held);
        w.caught_up(i);
    }
    for days in 1..14 {
        w.tick(half + days * DAY);
    }
    assert_eq!(w.sent_for(2), 1, "what was sent, and what a sibling sent, is remembered: {:?}", w.renewed);
    // back a day before its delegation ends, it takes the one sent two weeks ago
    w.now = today() + 29 * DAY;
    w.back(2);
    assert_eq!(w.told(2, "delegation_renewed").len(), 1, "{:?}", w.devs[2].told);
    w.tick(today() + 31 * DAY);
    assert!(w.leaf_authenticates(2));
}

#[test]
fn a_device_nobody_uses_ends_with_its_delegation() {
    let mut w = World::new(&[("phone", true), ("tablet", false)]);
    w.away.insert(1);
    w.tick(today() + 15 * DAY);
    phone_renews_its_own(&mut w, today() + 15 * DAY);
    // its leaf ran out; and then so did the renewal
    for days in [31, 35, 40] {
        w.tick(today() + days * DAY);
    }
    assert_eq!(w.sent_for(1), 1, "none for a leaf that has lapsed");
}

#[test]
fn a_revoked_device_gets_none() {
    // the revocation is in the identity's document; or only the key agreement state names the device
    for by_document in [true, false] {
        let mut w = World::new(&[("phone", true), ("laptop", false), ("tablet", false)]);
        let (alice, tablet) = (key("alice"), w.devs[2].did.clone());
        w.away.insert(2);
        let half = today() + 15 * DAY;
        w.now = half - DAY;
        if by_document {
            let dsip = json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []});
            let id = dsip_core::ulid::Ulid::generate_at(w.now as u64 * 1000).as_str().to_string();
            let rev = sign(&dsip_core::delegation::revocation_payload(dsip, &id, &alice.did(), &tablet, w.now, "lost", w.now), &alice, &alice.kid());
            let compact = format!("{}.{}.{}", rev.protected, rev.payload, rev.signature);
            w.devs[0].m.add_document(dsip_core::did::DidDocument { id: alice.did(), delegation_revocations: vec![json!(compact)], ..Default::default() });
        } else {
            let first = issue(None, &alice.did(), &alice, &alice.kid(), [7; 32], today()).unwrap();
            let ka = replace(Some(&first), &alice.did(), &alice, &alice.kid(), [8; 32], &[(tablet.clone(), w.now)], w.now).unwrap();
            let out = w.devs[0].m.set_key_agreement(ka, w.now as f64);
            w.run(0, out);
        }
        w.tick(half);
        assert_eq!((w.sent_for(1), w.sent_for(2)), (1, 0), "by document: {by_document}; {:?}", w.renewed);
        w.now = half + DAY;
        w.back(2);
        assert!(w.told(2, "delegation_renewed").is_empty());
        assert_eq!(times(w.devs[2].m.delegation()).unwrap().0, today(), "it holds the one it had");
    }
}

#[test]
fn one_ahead_of_the_clock_is_kept_across_a_restart_and_taken_when_its_time_comes() {
    let mut w = World::new(&[("phone", true), ("laptop", false)]);
    // the phone's clock is ten minutes ahead
    w.devs[0].skew = 600;
    w.now = today() + 15 * DAY;
    let at = w.at(0);
    let out = w.devs[0].m.tick(at);
    w.run(0, out);
    assert_eq!(w.sent_for(1), 1);
    let kept = w.told(1, "delegation_renewal_waiting");
    assert_eq!(kept.len(), 1, "{:?}", w.devs[1].told);
    let due = kept[0]["issued_at"].as_i64().unwrap();
    assert_eq!(due, w.now + 540);
    let old = w.devs[1].given.clone();
    assert_eq!(*w.devs[1].m.delegation(), old);

    w.restart(1, old.clone());
    assert!(events(w.devs[1].m.take_kept_renewals((due - 1) as f64)).is_empty());
    assert_eq!(*w.devs[1].m.delegation(), old);
    // no connection is needed for it
    w.now = due;
    let out = events(w.devs[1].m.take_kept_renewals(due as f64));
    assert_eq!(ui(&out, "delegation_renewed").len(), 1, "{out:?}");
    assert_eq!(times(w.devs[1].m.delegation()).unwrap().0, due);
    // its host stopped before it stored the renewal: the device has it, and says which one it holds
    w.restart(1, old);
    assert_eq!(times(w.devs[1].m.delegation()).unwrap().0, due);
    w.caught_up(1);
    assert!(w.devs[1].m.leaves_to_renew().is_empty(), "and its leaf follows");
    // a host that enrolled the device again since gives a later one, which counts, whatever it grants
    let again = delegation(&key("laptop"), &["dsip.messaging"], due + DAY, DAY);
    w.restart(1, again.clone());
    assert_eq!(*w.devs[1].m.delegation(), again);
}

#[test]
fn what_a_sibling_sent_counts_only_when_the_device_would_take_it() {
    let half = today() + 15 * DAY;
    let laptop = key("laptop");
    let good = delegation(&laptop, CAPS, half - DAY, DELEGATION_MAX_LIFETIME_S);
    let less = delegation(&laptop, &["dsip.messaging"], half - DAY, DELEGATION_MAX_LIFETIME_S);
    let too_late = delegation(&laptop, CAPS, today() + 30 * DAY, DELEGATION_MAX_LIFETIME_S);
    for (what, seen, sends) in [("one it takes", good, 0), ("one with a capability less", less, 1), ("one it could take only once its own has ended", too_late, 1)] {
        let mut w = World::new(&[("phone", true), ("laptop", false)]);
        let mut saved: Value = serde_json::from_str(&w.devs[0].m.save()).unwrap();
        saved["state"]["renewals"]["sent"] = json!({laptop.did(): [{"delegation": seen, "epoch": 9}]});
        w.now = half;
        w.devs[0].m = w.open("phone", true, &w.devs[0].given, Some(saved.to_string()));
        w.caught_up(0);
        w.tick(half);
        assert_eq!(w.sent_for(1), sends, "{what}");
    }
}

#[test]
fn one_sent_before_the_device_joined_again_does_not_count() {
    for restarted in [false, true] {
        let mut w = World::new(&[("phone", true), ("desk", true), ("tablet", false)]);
        w.away.insert(2);
        let half = today() + 15 * DAY;
        w.tick(half);
        assert_eq!(w.sent_for(2), 1);
        if restarted {
            for i in [0, 1] {
                let held = w.devs[i].m.delegation().clone();
                w.restart(i, held);
                w.caught_up(i);
            }
        }
        // both that hold the key know of the first one, which the tablet cannot read now. Each sends another as soon
        // as it sees the tablet join, neither having seen the other's; the tablet takes the first
        w.now = half + DAY;
        w.lost_and_back(2);
        assert_eq!(w.sent_for(2), 3, "{:?}", w.renewed);
        let said = w.told(2, "delegation_renewed");
        assert_eq!(said.len(), 1, "{:?}", w.devs[2].told);
        assert!(said[0]["issued_at"].as_i64().unwrap() > half + 61, "the second one: {said:?}");
        for days in 3..14 {
            w.tick(half + days * DAY);
        }
        assert_eq!(w.sent_for(2), 3, "and no more: {:?}", w.renewed);
        assert!(w.leaf_authenticates(2));
    }
}

#[test]
fn one_sent_before_the_device_that_asks_joined_again_does_not_count() {
    let mut w = World::new(&[("phone", true), ("desk", true), ("tablet", false)]);
    w.away.insert(2);
    let half = today() + 15 * DAY;
    w.tick(half);
    assert_eq!(w.sent_for(2), 1);
    // the phone removes the desk and adds it back; the desk keeps its state
    let (desk, personal) = (w.devs[1].did.clone(), w.personal.clone());
    w.now = half + DAY;
    let out = w.devs[0].m.remove_device(&desk, w.now as f64).unwrap();
    w.run(0, out);
    assert_eq!(w.told(1, "removed").len(), 1);
    w.add(&personal, 1);
    w.caught_up(1);
    w.away.insert(0);
    w.tick(half + 2 * DAY);
    assert_eq!(w.sent_for(2), 2, "the desk does not know whether the tablet joined again meanwhile: {:?}", w.renewed);
    for days in 3..14 {
        w.tick(half + days * DAY);
    }
    assert_eq!(w.sent_for(2), 2, "one more, and no other: {:?}", w.renewed);
}

#[test]
fn a_renewal_the_hub_refuses_is_made_again_later() {
    let mut w = World::new(&[("phone", true), ("laptop", false)]);
    let half = today() + 15 * DAY;
    w.refuse = true;
    w.tick(half);
    assert_eq!((w.sent_for(1), w.told(1, "delegation_renewed").len()), (1, 0));
    w.tick(half + 700);
    assert_eq!((w.sent_for(1), w.told(1, "delegation_renewed").len()), (2, 1));
}

#[test]
fn a_device_without_the_key_warns_in_its_last_week() {
    let mut w = World::new(&[("phone", true), ("laptop", false)]);
    w.away.insert(0); // the one that holds the key does not come online
    w.tick(today() + 23 * DAY - 62);
    assert!(w.told(1, "delegation_expiring").is_empty());
    w.tick(today() + 23 * DAY);
    w.tick(today() + 23 * DAY + 3600);
    let said = w.told(1, "delegation_expiring");
    assert_eq!(said.len(), 1, "once a day: {said:?}");
    assert_eq!(said[0]["expires_at"], json!(today() + 30 * DAY));
    w.tick(today() + 24 * DAY + 61);
    assert_eq!(w.told(1, "delegation_expiring").len(), 1);
}

#[test]
fn a_state_saved_before_renewals_opens() {
    let mut w = World::new(&[("phone", true), ("laptop", false)]);
    for i in [0, 1] {
        let mut saved: Value = serde_json::from_str(&w.devs[i].m.save()).unwrap();
        for k in ["renewals", "delegation", "key_packages_due"] {
            assert!(saved["state"].as_object_mut().unwrap().remove(k).is_some(), "{k}");
        }
        w.devs[i].m = w.open(w.devs[i].name, w.devs[i].holds_key, &w.devs[i].given, Some(saved.to_string()));
        w.caught_up(i);
    }
    w.tick(today() + 15 * DAY);
    assert_eq!(w.told(1, "delegation_renewed").len(), 1);
}
