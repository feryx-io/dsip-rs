//! A conversation's receipts and activity: what the vector-pinned receipts machine decides, read as types, with its
//! clock moved to the host's time before every event so that nothing the clock decides is lost.
//!
//! Spec: M§10.1 (the `receipt` object), M§10.2 (delivered receipts decided once per sync batch), M§10.3 (read
//! watermarks, at most one per 5 s), M§10.4 (played), M§10.5 (an undisclosed watermark goes to the personal group,
//! spec-gap 52), M§11.2 (activity shown until it expires), M§12.2 (a receipt that changed rendering is archived,
//! spec-gap 64).
//!
//! Impl: the decisions are `dsip_messaging::client::Client`'s. Each event first advances the machine to `now`, and
//! what that advance emits (a read watermark held back by the 5 s interval) comes back with the event's own
//! decisions; a host that advanced and discarded it lost the watermark.
//!
//! Impl: a sync's content and receipts are collected in a [`Batch`], per conversation, and each conversation's
//! machine is stepped once with its share when the sync's items are done (M§10.2); a receipt received in the personal
//! group goes to the conversation it names ([`receipt_target`], spec-gap 52).

use std::collections::BTreeMap;

use dsip_messaging::client::Client;
use serde_json::{json, Value};

/// A receipt the machine decided to send (M§10.1).
#[derive(Debug, Clone, PartialEq)]
pub struct Receipt {
    /// `delivered`, `read` or `played`.
    pub kind: String,
    /// An undisclosed read watermark: sent to this identity's personal group, not the conversation (M§10.5).
    pub personal: bool,
    /// The content ids a `delivered` or `played` receipt names.
    pub targets: Option<Value>,
    /// The content id a `read` receipt names.
    pub through: Option<Value>,
}

impl Receipt {
    /// The `receipt` object for the conversation `conversation`, sent by `sender` as object `id` at `now` (M§10.1).
    pub fn object(&self, conversation: &str, sender: &str, id: &str, now: i64) -> Value {
        let mut obj = json!({"object": "receipt", "id": id, "conversation": conversation, "sender": sender, "sent_at": now,
            "kind": self.kind});
        if let Some(t) = &self.targets {
            obj["targets"] = t.clone();
        }
        if let Some(t) = &self.through {
            obj["through"] = t.clone();
        }
        obj
    }
}

/// What the receipts machine decided.
#[derive(Debug, Clone, PartialEq)]
pub enum Emission {
    /// Send this receipt.
    Receipt(Receipt),
    /// Send this activity indicator, sealed (M§11.1).
    Activity {
        /// The activity, e.g. `typing`.
        activity: String,
        /// `active` or `stopped`.
        state: String,
    },
    /// The receipts at this seq of the batch changed rendering: archive them (M§12.2, spec-gap 64).
    Archive(i64),
}

fn emissions(raw: Vec<Value>) -> Vec<Emission> {
    raw.into_iter()
        .filter_map(|e| {
            if let Some(seq) = e["archive"]["seq"].as_i64() {
                return Some(Emission::Archive(seq));
            }
            let send = e.get("send")?;
            if let Some(a) = send["activity"].as_str() {
                return Some(Emission::Activity { activity: a.to_string(), state: send["state"].as_str().unwrap_or("active").to_string() });
            }
            Some(Emission::Receipt(Receipt {
                kind: send["receipt"].as_str()?.to_string(),
                personal: send["to"] == "personal",
                targets: send.get("targets").cloned(),
                through: send.get("through").cloned(),
            }))
        })
        .collect()
}

/// One conversation's receipts machine.
pub struct Receipts(Client);

impl Receipts {
    /// A machine for the identity `me` with the disclosure `policy` (`{delivered, read, played, activity}`), at `now`.
    pub fn new(me: &str, policy: &Value, now: i64) -> Receipts {
        Receipts(Client::new(&json!({"now": now, "me": me, "member_identities": 2, "policy": policy})))
    }

    /// The machine's clock.
    pub fn now(&self) -> i64 {
        self.0.now()
    }

    /// Move the clock to `now` (never back): a read watermark held back by the interval may go out (M§10.3), and
    /// expired activity stops being shown (M§11.2).
    pub fn at(&mut self, now: i64) -> Vec<Emission> {
        let delta = now - self.0.now();
        if delta <= 0 {
            return vec![];
        }
        emissions(self.0.step(&json!({"advance": delta})))
    }

    fn event(&mut self, now: i64, ev: Value) -> Vec<Emission> {
        let mut out = self.at(now);
        out.extend(emissions(self.0.step(&ev)));
        out
    }

    /// A sync batch of this conversation, `[{seq, object, …}]` (M§10.2): delivered receipts for its fresh content, and
    /// the receipts in it that changed rendering, to archive.
    pub fn sync(&mut self, now: i64, items: Vec<Value>) -> Vec<Emission> {
        self.event(now, json!({"sync": {"items": items}}))
    }

    /// This device's own `object`, accepted at `seq` (M§10.2): content is known to the machine, so that receipts for
    /// it are booked; nothing else it sends is.
    pub fn own(&mut self, now: i64, seq: i64, object: &Value) -> Vec<Emission> {
        if object["object"] != "content" {
            return self.at(now);
        }
        self.sync(now, vec![json!({"seq": seq, "object": object})])
    }

    /// Content and receipts opened from archive (spec-gap 64): rendering state only; nothing is sent or archived for
    /// them, so what comes back is the clock's.
    pub fn restore(&mut self, now: i64, items: Vec<Value>) -> Vec<Emission> {
        self.event(now, json!({"restore": {"items": items}}))
    }

    /// The `seq` through which `who` has read (M§10.3), if they said so.
    pub fn read_seq(&self, who: &str) -> Option<i64> {
        self.0.read_marks().find(|(w, ..)| *w == who).map(|(_, _, seq)| seq)
    }

    /// Who has received and played what, and read how far, to keep across a restart ([`Receipts::restore_marks`]).
    pub fn marks(&self) -> Value {
        let s = self.0.snapshot();
        let read: serde_json::Map<String, Value> =
            self.0.read_marks().map(|(who, through, seq)| (who.to_string(), json!({"through": through, "seq": seq}))).collect();
        json!({"delivered": s["delivered"], "played": s["played"], "read": read})
    }

    /// The [`marks`](Receipts::marks) kept, booked again once the content they name is restored: as history (spec-gap
    /// 64), so nothing is sent for them.
    ///
    /// Spec: M§10.2, M§10.3 (a watermark is monotone: one kept is not gone back on), M§10.4.
    pub fn restore_marks(&mut self, now: i64, marks: &Value) {
        let mut items = vec![];
        for kind in ["delivered", "played"] {
            for (id, by) in marks[kind].as_object().into_iter().flatten() {
                for (who, at) in by.as_object().into_iter().flatten() {
                    items.push(json!({"object": {"object": "receipt", "kind": kind, "sender": who, "targets": [id], "sent_at": at}}));
                }
            }
        }
        let _ = self.restore(now, items);
        for (who, m) in marks["read"].as_object().into_iter().flatten() {
            if let (Some(through), Some(seq)) = (m["through"].as_str(), m["seq"].as_i64()) {
                self.0.restore_read(who, through, seq);
            }
        }
    }

    /// The user read through content `through` (M§10.3).
    pub fn read(&mut self, now: i64, through: &Value) -> Vec<Emission> {
        self.event(now, json!({"read": {"through": through}}))
    }

    /// The user played media content `id` (M§10.4).
    pub fn play(&mut self, now: i64, id: &str) -> Vec<Emission> {
        self.event(now, json!({"play": {"id": id}}))
    }

    /// The user's own activity `activity` is `state` (M§11.1).
    pub fn activity(&mut self, now: i64, activity: &str, state: &str) -> Vec<Emission> {
        self.event(now, json!({"activity": {"activity": activity, "state": state}}))
    }

    /// A member's activity arrived, shown until `expires_at`, the deposit's (M§11.2, spec-gap 49).
    pub fn activity_in(&mut self, now: i64, sender: &Value, activity: &Value, state: &Value, expires_at: &Value) -> Vec<Emission> {
        self.event(now, json!({"activity_in": {"sender": sender, "activity": activity, "state": state, "expires_at": expires_at}}))
    }

    /// The machine's state: `timeline`, `delivered`, `played`, `read_through`, `activity`.
    pub fn snapshot(&self) -> Value {
        self.0.snapshot()
    }
}

/// The receipt items at `seq` of a batch: what an [`Emission::Archive`] archives, each under the group it arrived in
/// (its `src`).
pub fn archived(items: &[Value], seq: i64) -> impl Iterator<Item = &Value> {
    items.iter().filter(move |it| it["seq"] == json!(seq) && it["object"]["object"] == "receipt")
}

/// What one sync brought for the receipts machines, per group: its content and the receipts addressed to it, in the
/// order received. A live push is a batch of one (M§10.2).
#[derive(Debug, Default)]
pub struct Batch(BTreeMap<String, Vec<Value>>);

impl Batch {
    /// Content received at `seq` in `group`.
    pub fn content(&mut self, group: &str, seq: i64, object: &Value) {
        self.0.entry(group.to_string()).or_default().push(json!({"seq": seq, "object": object}));
    }

    /// A receipt received at `seq` in `group` from `sender_device`, for the machine of `target` ([`receipt_target`]);
    /// an [`Emission::Archive`] of it archives it under `group`, where it arrived (spec-gap 64).
    pub fn receipt(&mut self, group: &str, target: &str, seq: i64, object: &Value, sender_device: &str) {
        self.0.entry(target.to_string()).or_default().push(json!({"seq": seq, "object": object, "src": group, "sender_device": sender_device}));
    }

    /// Whether nothing was collected.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Everything collected, per group in group order, leaving the batch empty.
    pub fn take(&mut self) -> BTreeMap<String, Vec<Value>> {
        std::mem::take(&mut self.0)
    }
}

/// The group whose receipts machine a receipt received in `group` belongs to. One received in the personal group is a
/// sibling device's undisclosed read watermark and describes the conversation it names: that conversation's group,
/// from `conversations` (`(group, conversation)`), or none if this device is not in it (M§10.5, spec-gap 52).
pub fn receipt_target<'a>(group: &str, personal: bool, object: &Value, mut conversations: impl Iterator<Item = (&'a str, &'a str)>)
    -> Option<String> {
    if !personal {
        return Some(group.to_string());
    }
    conversations.find(|(_, c)| object["conversation"] == json!(c)).map(|(g, _)| g.to_string())
}
