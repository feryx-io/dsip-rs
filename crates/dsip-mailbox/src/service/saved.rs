//! What the service saves, and when; and reading it back.
//!
//! Spec: M§9 (`accepted` is where the sender stops retrying: what it answers is durable by then), M§9.3, §12.10 "What
//! survives a restart".
//! Impl (spec-gap 59): a save writes the documents and rows that changed since the last one (`crate::db`), in one
//! transaction. Everything saved is in a [`Kept`](crate::kept::Kept) or a [`KeptMap`](crate::kept::KeptMap), or says itself
//! what changed, so that a change cannot be left out. Three things wait for the next save or the clock's: the ids seen by a
//! frame that changed nothing else (carried again after a crash within that time, such a frame changes nothing again), the
//! time an identity last said hello, and, once they are many, the first-contact counters.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use dsip_core::envelope::Envelope;
use dsip_messaging::hub::Hub;
use dsip_messaging::mailbox::Mailbox;
use dsip_mls::HubView;
use dsip_transport::now_s;
use dsip_transport::revocations::Revocations;

use super::hosting::Hosted;
use super::{bad, s_of, Owned, Result, Service, DB_FILE, SAVE_RETRY_AFTER_S, STATE_FILE};
use crate::db::{Ordered, Row, Save};
use crate::kept::Kept;
use crate::store::{Item, Store};

/// How often what may wait is written, seconds.
const LATER_S: i64 = 30;
/// How often what has ended by itself is taken out of the database, seconds.
const TIDY_S: i64 = 300;
/// With how many senders followed, the first-contact counters are written with the clock and not with each deposit. Impl:
/// they are one document, about 100 bytes a sender; a mailbox of a few thousand people has tens in an hour.
const COUNTERS_AT_ONCE: usize = 500;

/// The documents of an earlier release that held what now has a document, or a row, each.
const EARLIER: [&str; 9] =
    ["blob_owners", "trees_named", "fanout", "conversations", "hub_refs", "revocations", "welcomes_sent", "replicate_later", "seen"];

/// Whether the group of `h` has nobody left it is hubbed for here: it moved to another hub (M§7.4), or has no members. A
/// personal group with none is its owner's still, who may join it again (M§6.8).
fn over(h: &Hub) -> bool {
    h.is_moved() || (h.owner().is_none() && h.members().1 == 0)
}

fn text_of(e: &Envelope) -> String {
    format!("{}.{}.{}", e.protected, e.payload, e.signature)
}

/// What answers a deposit that was accepted, and undone since it could not be saved.
fn undone(acc: &Value) -> Vec<Value> {
    tracing::warn!("refusing deposit {}: its state could not be saved", acc["in_reply_to"]);
    vec![json!({"error": {"to": acc["to"], "in_reply_to": acc["in_reply_to"], "reason": "mailbox.quota-exceeded",
        "retry_after": SAVE_RETRY_AFTER_S}})]
}

impl Service {
    /// Save what changed (spec-gap 59). A failed write is logged, not fatal: the in-memory state is still correct, and
    /// what changed is written with the next change.
    pub(super) fn persist(&mut self) -> bool {
        self.save(false)
    }

    /// [`Service::persist`], and with `clock` also what may wait for the service's clock.
    pub(super) fn save(&mut self, clock: bool) -> bool {
        let now = now_s();
        let later = clock && now - self.saved_later >= LATER_S;
        let tidy = clock && now - self.tidied >= TIDY_S;
        if tidy {
            self.revocations.forget_ended(now); // §12.9 (2.0, spec-gap 235)
            self.seen.sweep(now);
        }
        self.unsaved_seen.extend(self.seen.take_new());
        self.unsaved_revocations.extend(self.revocations.take_changes());
        for key in &self.gone {
            self.db.forget(key); // one written again in this save is written, whatever it said before
        }
        let mut save = Save { parts: self.gone.iter().map(|k| (k.clone(), None)).collect(), ..Save::default() };
        let Service { db, owned, hubs, views, hosting, blobs, enrolment, drop_box, hub_refs, welcomes_sent, replicate_later, key, revocations,
            unsaved_revocations, unsaved_seen, mls_retention, .. } = &mut *self;
        let mut parts = vec![("service".to_string(), Some(json!(key.did())))];
        if enrolment.changed() || (later && enrolment.unsaved()) {
            parts.push(("enrolment".into(), Some(json!(enrolment.entries()))));
            parts.push(("releases".into(), Some(json!(enrolment.releases())))); // M§4.1 (2.0, spec-gap 237): a waiting release outlasts a restart
            parts.push(("admission".into(), Some(json!(enrolment.codes()))));
        }
        if drop_box.changed() || (later && drop_box.unsaved()) {
            parts.push(("drop_box".into(), Some(drop_box.full_state())));
        }
        let mut dropped_payloads = vec![];
        // each item is a row, written when stored and deleted when its machine drops it (queue-mode deletion, retention,
        // expiry), its payload with it; the owner's document keeps the rest of the machine
        for (id, o) in owned.iter_mut() {
            for ((device, n), bytes) in o.store.key_package_changes() {
                parts.push((format!("kp/{id}/{device}/{n}"), bytes.map(|b| json!(b))));
            }
            if !(o.mailbox.changed() || (later && o.mailbox.unsaved())) {
                continue;
            }
            let (stored, dropped) = o.mailbox.changes();
            let (stored, dropped) = (stored.to_vec(), dropped.to_vec());
            for c in dropped {
                dropped_payloads.push((id.clone(), c.clone()));
                save.rows.push(Row::Delete { owner: id.clone(), cursor: c });
            }
            for c in stored {
                let Some(record) = o.mailbox.record(&c) else { continue }; // stored and dropped since the last save
                let item = o.store.get(&c).map(|it| serde_json::to_string(it).unwrap_or_default());
                let n = record["n"].as_i64().unwrap_or(0);
                save.rows.push(Row::Put { owner: id.clone(), cursor: c, n, record: record.to_string(), item });
            }
            parts.push((format!("owner/{id}"), Some(json!({"mailbox": o.mailbox.quietly().full_state_without_items()}))));
        }
        for (g, h) in hubs.iter_mut().filter(|(_, h)| h.changed()) {
            // a payload is kept while its seq is queued for some mailbox; the latest GroupInfo, until there is a later one
            let queued = h.queued_seqs();
            hosting.keep_queued(g, &queued);
            if queued.is_empty() && over(h) {
                hosting.end(g);
                if h.is_moved() {
                    views.remove(g); // a group that comes back brings its own (M§7.4, spec-gap 128)
                }
            }
            save.ordered.extend(h.ordered().map(|(d, seq)| Ordered { group: g.clone(), digest: d.clone(), seq, at: now }));
            parts.push((format!("hub/{g}"), Some(h.quietly().full_state_without_digests())));
        }
        parts.extend(views.changes().map(|(g, v)| (format!("view/{g}"), v.map(|v| serde_json::from_slice(&v.save()).unwrap_or(Value::Null)))));
        parts.extend(hosting.groups.changes().map(|(g, h)| (format!("group/{g}"), h.map(|h| json!(h)))));
        parts.extend(hosting.changes().map(|((g, seq), it)| (format!("fanout/{g}/{seq}"), it.map(|it| json!(it)))));
        parts.extend(blobs.held.changes().map(|(sha, h)| (format!("blob/{sha}"), h.map(|h| json!(h)))));
        parts.extend(hub_refs.changes().map(|(id, of)| (format!("hub_refs/{id}"), of.map(|of| json!(of)))));
        parts.extend(welcomes_sent.changes().map(|(id, w)| (format!("welcome/{id}"), w.map(|w| json!(w)))));
        parts.extend(replicate_later.changes().map(|((o, sha), r)| (format!("replicate/{o}/{sha}"), r.map(|r| json!(r)))));
        for subject in unsaved_revocations.iter() {
            let of: Vec<String> = revocations.of(subject).iter().map(text_of).collect();
            parts.push((format!("revocations/{subject}"), (!of.is_empty()).then(|| json!(of))));
        }
        for (key, value) in parts {
            match value {
                Some(v) => save.parts.extend(db.part(key, &v)),
                None => save.parts.push((key, None)),
            }
        }
        if tidy {
            save.forget_seen = Some(now);
            save.forget_ordered = Some(now - *mls_retention); // M§9.3: at the least
        }
        if save.only_seen() && !clock {
            self.all_saved(later);
            return true;
        }
        save.seen = std::mem::take(unsaved_seen);
        if !save.is_empty() {
            match db.write(&save) {
                Ok(forgotten) => {
                    for o in forgotten {
                        if let Some(h) = self.hubs.get_mut(&o.group) {
                            h.quietly().forget(&o.digest);
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("saving state failed: {e}");
                    self.unsaved_seen = save.seen;
                    return false;
                }
            }
        }
        // not before: a deposit whose save fails is undone, and then what it displaced is held as it was
        for (id, c) in dropped_payloads {
            if let Some(o) = self.owned.get_mut(&id) {
                o.store.remove(&c);
            }
        }
        if later {
            self.saved_later = now;
        }
        if tidy {
            self.tidied = now;
        }
        self.all_saved(later);
        true
    }

    /// What changed is in the database; with `later`, what may wait as well.
    fn all_saved(&mut self, later: bool) {
        self.gone.clear();
        self.unsaved_revocations.clear();
        if self.enrolment.changed() || later {
            self.enrolment.saved();
        }
        if self.drop_box.changed() || later {
            self.drop_box.saved();
        }
        for o in self.owned.values_mut() {
            o.store.key_packages_saved();
            if o.mailbox.changed() || later {
                o.mailbox.quietly().saved();
                o.mailbox.saved();
            }
        }
        for h in self.hubs.values_mut().filter(|h| h.changed()) {
            h.quietly().saved();
            h.saved();
        }
        self.views.saved();
        self.hosting.saved();
        self.blobs.held.saved();
        self.hub_refs.saved();
        self.welcomes_sent.saved();
        self.replicate_later.saved();
    }

    /// One first-contact deposit at the machine that counts them all (§19.4).
    pub(super) fn count_first_contact(&mut self, event: &Value) -> Vec<Value> {
        if self.drop_box.senders_followed() < COUNTERS_AT_ONCE { self.drop_box.step(event) } else { self.drop_box.later().step(event) }
    }

    /// Absorb a storing step's emissions, then make the new item durable before acknowledging it.
    ///
    /// Spec: M§9 — `accepted` is where the sender stops retrying. Impl (spec-gap 99): a deposit that stored a new
    /// item is acknowledged only once the state is written. If the write fails (a full disk), the step is rolled
    /// back — machine and payload — and the deposit is refused `mailbox.quota-exceeded` with `retry_after`, so the
    /// sender keeps it pending and retries instead of losing it at the next restart.
    /// `before` is the machine as it was before the step — a clone, not a saved state: restoring a saved state is a
    /// restart and would also drop the live device bindings, so a rolled-back mailbox would stop pushing to them.
    pub(super) fn commit(&mut self, owner: &str, before: Mailbox, emissions: Vec<Value>, item: Item) -> Vec<Value> {
        let stored = emissions
            .iter()
            .find_map(|e| e.get("accepted"))
            .filter(|a| a["cursor"].is_string() && a["duplicate"] != json!(true))
            .cloned();
        self.absorb(owner, &emissions, item, false);
        let Some(acc) = stored else { return emissions };
        if self.persist() {
            return emissions;
        }
        if let Some(o) = self.owned.get_mut(owner) {
            *o.mailbox = before;
            if let Some(c) = acc["cursor"].as_str() {
                o.store.remove(c);
            }
        }
        undone(&acc)
    }

    /// [`Service::commit`] for a first-contact deposit from `sender` for `owner`: held or not, it is answered `accepted` only
    /// when what it changed is written, else undone. `counted`: against the sender's budget, which it then does not take.
    ///
    /// Spec: M§9; M§14.1 (2.0, spec-gap 240). Impl: one for an identity not served here is refused like the others when
    /// its count cannot be written, so that a disk that takes nothing does not tell the two apart.
    #[allow(clippy::too_many_arguments)] // the step, and what undoes it
    pub(super) fn commit_first_contact(
        &mut self,
        owner: &str,
        sender: &str,
        counted: bool,
        before: Option<Mailbox>,
        emissions: Vec<Value>,
        item: Item,
        answers: bool,
    ) -> Vec<Value> {
        self.absorb(owner, &emissions, item, answers);
        let Some(acc) = emissions.iter().find_map(|e| e.get("accepted")).cloned() else { return emissions };
        if self.persist() {
            return emissions;
        }
        if let (Some(o), Some(before)) = (self.owned.get_mut(owner), before) {
            *o.mailbox = before;
            if let Some(c) = acc["cursor"].as_str() {
                o.store.remove(c);
            }
        }
        if counted {
            self.drop_box.uncount(sender);
        }
        undone(&acc)
    }

    /// Reload what [`Service::persist`] saved: the database, or on the first start after an upgrade the state file
    /// a mailbox kept before it, imported once (written whole to the database, then renamed `….imported`). Returns
    /// false when there is nothing to reload.
    pub(super) fn restore(&mut self) -> Result<bool> {
        let path = self.state_dir.join(STATE_FILE);
        if !self.db.is_empty().map_err(|e| bad(DB_FILE, e))? {
            if path.exists() {
                tracing::warn!("{} is ignored: the state is in {DB_FILE}", path.display());
            }
            let v = self.db.load().map_err(|e| bad(DB_FILE, e))?;
            self.restore_from(&v)?;
            for o in self.db.ordered().map_err(|e| bad(DB_FILE, e))? {
                if let Some(h) = self.hubs.get_mut(&o.group) {
                    h.quietly().enter(&o.digest, o.seq);
                }
            }
            let earlier: Vec<String> = EARLIER.iter().filter(|k| v.get(**k).is_some()).map(|k| k.to_string()).collect();
            if !earlier.is_empty() {
                // the layout of an earlier release: written anew and its documents dropped, in one transaction
                self.gone.extend(earlier);
                self.all_changed();
                if !self.save(true) {
                    return Err(bad(DB_FILE, "writing the state in its new layout failed"));
                }
                tracing::info!("{DB_FILE}: the state is in this release's layout now");
            }
            return Ok(true);
        }
        if !path.exists() {
            return Ok(false);
        }
        let v: Value = serde_json::from_slice(&std::fs::read(&path)?).map_err(|e| bad("saved state", e))?;
        self.restore_from(&v)?;
        for o in self.owned.values_mut() {
            // written whole, once; payloads of items the machine had already dropped are not kept
            let m = &o.mailbox;
            o.store.retain(|c| m.record(c).is_some());
            o.mailbox.all_stored();
        }
        self.all_changed();
        if !self.save(true) {
            return Err(bad(DB_FILE, "importing the state file failed"));
        }
        let done = path.with_extension("json.imported");
        std::fs::rename(&path, &done)?;
        tracing::info!("imported {} into {DB_FILE} (kept as {})", path.display(), done.display());
        Ok(true)
    }

    /// Everything is to be saved, whatever it was loaded from.
    fn all_changed(&mut self) {
        self.enrolment.mark();
        self.drop_box.mark();
        for o in self.owned.values_mut() {
            o.mailbox.mark();
        }
        for h in self.hubs.values_mut() {
            h.all_ordered();
        }
        for g in self.views.keys().cloned().collect::<Vec<_>>() {
            self.views.mark(&g);
        }
        self.hosting.all_changed();
        self.blobs.all_changed();
        self.unsaved_seen = self.seen.entries();
        self.unsaved_revocations = self.revocations.subjects().cloned().collect();
    }

    /// Load a saved state, as [`crate::db::Db::load`] assembles it or as `mailbox-state.json` held it.
    fn restore_from(&mut self, v: &Value) -> Result<()> {
        if v["format"] != 1 && v["format"] != 2 {
            return Err(bad("saved state", format!("unknown format {}", v["format"])));
        }
        let of = |k: &str| v[k].as_object().into_iter().flatten();
        let list = |k: &str| v[k].as_array().into_iter().flatten();
        if v["format"] == 1 {
            // one owner, one store: the state a single-owner mailbox saved
            let owner = s_of(&v["owner"]);
            if self.configured.first() != Some(&owner) {
                return Err(bad("saved state", format!("it is for {owner}, not {:?}", self.configured.first())));
            }
            let mailbox = Mailbox::from_full_state(&v["mailbox"]).ok_or_else(|| bad("saved mailbox", "does not load"))?;
            let store = Store::from_saved(&v["store"]).map_err(|e| bad("saved store", e))?;
            self.owned.insert(owner, Owned { mailbox: Kept::new(mailbox), store });
        } else {
            for (id, o) in of("owners") {
                let mailbox = Mailbox::from_full_state(&o["mailbox"]).ok_or_else(|| bad(&format!("saved mailbox of {id}"), "does not load"))?;
                let store = Store::from_saved(&o["store"]).map_err(|e| bad(&format!("saved store of {id}"), e))?;
                self.owned.insert(id.clone(), Owned { mailbox: Kept::new(mailbox), store });
            }
            for (key, bytes) in of("kp/") {
                // <identity>/<device>/<n>
                let parts = key.rsplit_once('/').and_then(|(rest, n)| Some((rest.split_once('/')?, n.parse::<i64>().ok()?)));
                let Some(((id, device), n)) = parts else { continue };
                if let Some(o) = self.owned.get_mut(id) {
                    o.store.load_key_package(device, n, s_of(bytes));
                }
            }
            let entries: Vec<(String, i64)> = match v["enrolment"].as_array() {
                Some(a) => a.iter().map(|e| (s_of(&e[0]), e[1].as_i64().unwrap_or(0))).collect(),
                // a state saved before spec-gap 130 lists the enrolled identities only: each counts as seen now
                None => list("enrolled").map(|e| (s_of(e), now_s())).collect(),
            };
            self.enrolment.restore_entries(entries);
            // none in a state from before releases waited (2.0, spec-gap 237)
            self.enrolment.restore_releases(serde_json::from_value(v["releases"].clone()).unwrap_or_default());
            if let Ok(codes) = serde_json::from_value(v["admission"].clone()) {
                self.enrolment.restore_codes(codes);
            }
            if let Some(d) = Mailbox::from_full_state(&v["drop_box"]) {
                self.drop_box = Kept::new(d);
            }
        }
        for (sha, h) in of("blob/") {
            self.blobs.load(sha, serde_json::from_value(h["owners"].clone()).unwrap_or_default());
        }
        for (sha, owners) in of("blob_owners") {
            let named = v["trees_named"][sha].as_i64();
            self.blobs.load(sha, owners.as_array().into_iter().flatten().map(|o| (s_of(o), named)).collect());
        }
        // the configured quota wins over a saved one (or a state saved before quotas existed; spec-gap 99), and so does
        // every limit the operator sets (§19.4, M§7.4): the state has those it was saved under
        for id in self.owned.keys().cloned().collect::<Vec<_>>() {
            self.requota(&id);
            self.owned.get_mut(&id).expect("owner").mailbox.set_limits(&self.mailbox_ctx);
        }
        for Owned { mailbox, store } in self.owned.values_mut() {
            let held = store.keep_counted(|device| mailbox.one_time_key_packages(device));
            mailbox.quietly().key_packages_held(held); // read from what is stored: nothing to save
        }
        self.drop_box.set_limits(&self.mailbox_ctx);
        // a configured owner with no saved state starts fresh
        for id in self.configured.clone() {
            self.ensure_owner(&id);
        }
        for (g, h) in of("hubs") {
            let mut hub = Hub::from_full_state(h).ok_or_else(|| bad(&format!("saved hub of {g}"), "does not load"))?;
            hub.set_group(g); // a state saved before a hub knew its group's id (spec-gap 221)
            hub.set_retention(self.mls_retention); // the operator's too (M§6.5)
            self.hubs.insert(g.clone(), Kept::new(hub));
        }
        for (g, view) in of("views") {
            let view = HubView::load(&serde_json::to_vec(view)?).map_err(|e| bad(&format!("saved view of {g}"), e))?;
            self.views.load(g.clone(), view);
        }
        for (g, h) in of("group/") {
            self.hosting.load(g, serde_json::from_value(h.clone()).map_err(|e| bad(&format!("saved group {g}"), e))?);
        }
        for (g, conversation) in of("conversations") {
            let owner = self.hosted_before(g);
            self.hosting.load(g, Hosted { conversation: conversation.clone(), owner });
        }
        for (g, _) in self.hubs.iter().filter(|(_, h)| over(h) && h.queued_seqs().is_empty()) {
            self.hosting.end(g);
        }
        let item = |it: &Value| serde_json::from_value::<Item>(it.clone()).map_err(|e| bad("saved fan-out", e));
        for (key, it) in of("fanout/") {
            if let Some((g, seq)) = key.rsplit_once('/').and_then(|(g, seq)| Some((g, seq.parse().ok()?))) {
                self.hosting.load_item(g, seq, item(it)?);
            }
        }
        for f in list("fanout") {
            self.hosting.load_item(f[0].as_str().unwrap_or(""), f[1].as_i64().unwrap_or(-1), item(&f[2])?);
        }
        for (id, refs) in of("hub_refs/") {
            self.hub_refs.load(id.clone(), serde_json::from_value(refs.clone()).unwrap_or_default());
        }
        for (g, hub) in of("hub_refs") {
            // it was one for the whole service: it is that of each owner registered for the group with that hub
            for (id, o) in &self.owned {
                if o.mailbox.hub_of(g).is_some_and(|did| hub["did"] == did) {
                    let mut refs = self.hub_refs.get(id).cloned().unwrap_or_default();
                    refs.insert(g.clone(), hub.clone());
                    self.hub_refs.insert(id.clone(), refs);
                }
            }
        }
        let envelopes = |of: &Value| of.as_array().into_iter().flatten().filter_map(Value::as_str).filter_map(super::compact).collect::<Vec<_>>();
        let mut held: BTreeMap<String, Vec<Envelope>> = of("revocations/").map(|(s, of)| (s.clone(), envelopes(of))).collect();
        for r in envelopes(&v["revocations"]) {
            if let Some(subject) = dsip_core::delegation::revocation_unchecked(&r).map(|r| r.subject) {
                held.entry(subject).or_default().push(r);
            }
        }
        self.revocations = Revocations::restored(held.into_iter().collect(), now_s(), self.delegation_lifetime.mode);
        for (key, r) in of("replicate/") {
            if let (Some((o, sha)), Ok(r)) = (key.rsplit_once('/'), serde_json::from_value(r.clone())) {
                self.replicate_later.load((o.to_string(), sha.to_string()), r);
            }
        }
        for r in list("replicate_later") {
            // of a single-owner state: the entry first
            let (owner, r) = match r[0].as_str() {
                Some(o) => (Some(o.to_string()), [&r[1], &r[2], &r[3]]),
                None => (self.configured.first().cloned(), [&r[0], &r[1], &r[2]]),
            };
            if let Some(owner) = owner {
                self.replicate_later.insert((owner, s_of(&r[0]["sha256"])), (r[0].clone(), r[1].as_i64().unwrap_or(1), r[2].as_i64().unwrap_or(0)));
            }
        }
        for (id, w) in of("welcome/") {
            if let Ok(w) = serde_json::from_value(w.clone()) {
                self.welcomes_sent.load(id.clone(), w);
            }
        }
        for w in list("welcomes_sent") {
            self.welcomes_sent.insert(s_of(&w[0]), (s_of(&w[1]), s_of(&w[2]), w[3].as_i64().unwrap_or(0)));
        }
        let mut seen: Vec<(String, i64)> = serde_json::from_value(v["seen/"].clone()).unwrap_or_default();
        seen.extend(serde_json::from_value::<Vec<(String, i64)>>(v["seen"].clone()).unwrap_or_default());
        self.seen.restore(seen);
        self.seen.sweep(now_s());
        Ok(())
    }

    /// Whom a group of a state from before that was kept is hosted for: a personal group's owner (M§7.1), else the first
    /// of its members served here.
    fn hosted_before(&self, group: &str) -> Option<String> {
        let hub = self.hubs.get(group)?;
        let members: BTreeSet<&String> = hub.members().0.collect();
        hub.owner().map(String::from).or_else(|| members.into_iter().find(|m| self.serves(m)).cloned())
    }
}
