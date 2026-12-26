//! Renewed delegations for the other devices of this identity, in its personal group: sent by a device that holds the
//! identity's controller key, taken by the device each names.
//!
//! Spec: M§12.3 "Renewing another device's delegation" (2.0, spec-gap 256); §7.4 "Lifetime"; M§6.2 "Renewal".

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use dsip_core::delegation;
use dsip_core::envelope::Envelope;
use dsip_core::keys::KeyPair;
use dsip_messaging::delegation_renewal::{self as renewal, Sent};
use dsip_schema::own_key_agreement;

use super::{compact, Messenger, Pending};
use crate::events::{Event, Ui};
use crate::Store;

/// The store key a renewal for this device is written under in the transaction of the item that brought it, so that a
/// stop before the host writes the whole state does not lose it.
pub(super) const RECEIVED_KEY: &str = "delegation_renewal";

/// How many renewals are kept for one device: of those sent, the last ones; of those ahead of the clock, the nearest.
///
/// Impl: every one comes from a device of this identity, and one at a time is sent for a device; the bound is for a
/// sibling that does otherwise.
const KEPT_MAX: usize = 8;

/// Seconds until the siblings' leaves are looked at again when a renewal is due by the times and none was sent.
const LOOK_AGAIN_S: i64 = 60;

/// Seconds until they are looked at again after a renewal could not be made, or the hub refused it.
const RETRY_S: i64 = 600;

/// A renewal for this device, kept until its `issued_at`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Waiting {
    /// The device that sent it.
    pub(super) from: String,
    /// The delegation.
    pub(super) delegation: Envelope,
}

/// A renewal sent for a sibling, by this device or another.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Made {
    /// The delegation.
    delegation: Envelope,
    /// The epoch of the personal group it was sent in. Impl: the one it was first encrypted in, also when the outbox
    /// encrypts it again later; at worst a second renewal is sent.
    epoch: u64,
}

/// What this device knows of the renewals of its identity's delegations.
#[derive(Default)]
pub(super) struct Renewals {
    /// The identity's controller key, when this device holds it: what a sibling's renewal is signed with. Not saved
    /// here: the host gives it with the identity.
    controller: Option<KeyPair>,
    /// The renewals this device sent or saw a sibling send, by the device each is for, until each has run out (M§12.3
    /// "Once"). Impl: the delegations themselves, since whether one counts is judged against the leaf as it is then.
    sent: BTreeMap<String, Vec<Made>>,
    /// The epoch that began when a sibling joined the personal group, for those this device saw join (M§12.3 "Once").
    joined: BTreeMap<String, u64>,
    /// Renewals for this device ahead of its clock (M§12.3 "Receiving").
    waiting: Vec<Waiting>,
    /// Not before this are the siblings' leaves looked at. Not saved.
    look_at: i64,
}

impl Renewals {
    /// The identity's controller key, when this device holds it.
    pub(super) fn controller(&self) -> Option<&KeyPair> {
        self.controller.as_ref()
    }

    /// As [`Renewals::to_json`] saved them; a state from before has none.
    pub(super) fn from_json(v: &Value, controller: Option<KeyPair>) -> Renewals {
        Renewals {
            controller,
            sent: serde_json::from_value(v["sent"].clone()).unwrap_or_default(),
            joined: serde_json::from_value(v["joined"].clone()).unwrap_or_default(),
            waiting: serde_json::from_value(v["waiting"].clone()).unwrap_or_default(),
            look_at: 0,
        }
    }

    /// What survives a restart: the "once" rule depends on what was sent, and no second renewal is sent for one that
    /// waits.
    pub(super) fn to_json(&self) -> Value {
        json!({"sent": self.sent, "joined": self.joined, "waiting": self.waiting})
    }

    /// Whether this device can sign a delegation for its identity.
    pub(super) fn holds_key(&self) -> bool {
        self.controller.is_some()
    }

    /// This device has a personal group it had no state of: created, or joined by a Welcome or an external commit.
    ///
    /// Spec: M§12.3 "Once" (2.0, spec-gap 256) — it does not know who else joined while it was away, so nothing sent
    /// before counts.
    pub(super) fn joined_here(&mut self) {
        self.sent.clear();
        self.joined.clear();
    }

    /// `device` joined the personal group, by the commit that began `epoch`: it reads nothing sent before.
    ///
    /// Spec: M§12.3 "Once" (2.0, spec-gap 256).
    pub(super) fn joined(&mut self, device: &str, epoch: u64) {
        self.joined.insert(device.to_string(), epoch);
    }

    /// Remember that `d` was sent for `device`, in `epoch`.
    fn sent_for(&mut self, device: &str, d: Envelope, epoch: u64) {
        let sent = self.sent.entry(device.to_string()).or_default();
        if !sent.iter().any(|m| m.delegation == d) {
            sent.push(Made { delegation: d, epoch });
            if sent.len() > KEPT_MAX {
                sent.remove(0);
            }
        }
    }

    /// Forget the renewals that have run out.
    fn prune(&mut self, now: i64) {
        self.sent.retain(|_, sent| {
            sent.retain(|m| Sent::of(&m.delegation).is_some_and(|s| now < s.expires_at));
            !sent.is_empty()
        });
    }

    /// Keep `w` until its time comes.
    pub(super) fn wait(&mut self, w: Waiting) {
        if self.waiting.iter().any(|x| x.delegation == w.delegation) {
            return;
        }
        self.waiting.push(w);
        self.waiting.sort_by_key(|w| Sent::of(&w.delegation).map(|s| s.issued_at));
        self.waiting.truncate(KEPT_MAX);
    }
}

/// The delegation this device holds at start: the one its host gives, or the one `state` says it held, when that one
/// follows the host's.
///
/// Spec: M§12.3 "Receiving" (2.0, spec-gap 256) — a device holds the renewal from then on.
/// Impl: both the host and this device keep it, and the later one counts, so that a host that stopped before it stored a
/// renewal finds it here: no second one is sent.
pub(super) fn held_at_start(given: Envelope, state: &Value) -> Envelope {
    match state["delegation"].as_str().and_then(|f| Envelope::from_frame(f).ok()) {
        Some(kept) if delegation::names(&kept) == delegation::names(&given) && renewal::follows(&given, &kept).is_ok() => kept,
        _ => given,
    }
}

/// Whether `object` is a renewal for `device`.
pub(super) fn is_for(object: &Value, device: &str) -> bool {
    object["object"] == "delegation-renewal"
        && renewal::delegation_of(object).and_then(|d| delegation::names(&d)).is_some_and(|(_, named)| named == device)
}

impl<S: Store> Messenger<S> {
    /// The delegation this device holds and presents: the one its host gave it, or the renewal it took since from
    /// another device of the identity ([`Ui::DelegationRenewed`]). The host keeps it with the identity, and gives it to
    /// its calling engine, at that event and at every start when it is another than the host's own.
    ///
    /// Spec: M§12.3 "After" (2.0, spec-gap 256); §7.4.
    pub fn delegation(&self) -> &Envelope {
        &self.keys.delegation
    }

    /// Issue and send a renewal for each other device of this identity in the personal group whose delegation is due for
    /// one, when this device holds the controller key.
    ///
    /// Spec: M§12.3 (2.0, spec-gap 256) — "When" and "Once", the pinned `delegation-renewal-send`: the leaf's delegation
    /// valid and at least half through its lifetime, and no newer one waiting that the device can read and would take,
    /// whether this device sent it or another; "What": the leaf's device, capabilities and `mls_key`; "Sending": to the personal
    /// group and nowhere else.
    /// Impl: looked at with every frame and on every tick, once a sync has caught the device up (a sibling's renewal, or
    /// the leaf that carries one, may wait at the mailbox), and once a minute while one that is due waits; not while
    /// this device's own leaf is not valid (the siblings would not take what it sends), nor while a commit of its own is
    /// unanswered or the hub is down.
    /// Impl: a device the identity's key agreement state names as revoked (M§12.4) gets none either, whether or not a
    /// record of the revocation has reached this device. A renewal lasts D-Delegation whatever the one before lasted.
    pub(super) fn renew_siblings(&mut self, now: i64) -> Vec<Event> {
        if !self.caught_up || self.recorder || now < self.renewals.look_at {
            return vec![];
        }
        let (Some(controller), Some(personal)) = (self.renewals.controller.clone(), self.personal.clone()) else { return vec![] };
        let busy = self.leaving.contains(&personal) || self.joining.contains_key(&personal) || self.outbox.is_down(&personal)
            || self.pending.iter().any(|(_, p)| matches!(p, Pending::Commit { gid, .. } if *gid == personal));
        if busy {
            return vec![];
        }
        self.renewals.prune(now);
        let Some(c) = self.convs.get(&personal) else { return vec![] };
        let me = self.keys.device.did();
        let epoch = c.group.epoch().as_u64();
        // the times first: they cost nothing, a signature does
        let due: Vec<_> = dsip_mls::leaf_delegations(&c.group)
            .into_iter()
            .filter_map(|(index, d)| {
                let (subject, device) = delegation::names(&d)?;
                let leaf = Sent::of(&d)?;
                (subject == self.keys.identity && device != me && renewal::is_due(leaf, now)).then_some((index, d, device, leaf))
            })
            .collect();
        if due.is_empty() {
            return vec![];
        }
        self.renewals.look_at = now + LOOK_AGAIN_S;
        let mut out = vec![];
        let mut issued: Vec<(String, Envelope, Sent)> = vec![];
        {
            let ctx = self.ctx(now);
            let kept = self.verified.retired();
            if dsip_mls::leaf_standing_at(&c.group, c.group.own_leaf_index(), &ctx, kept) != "valid" {
                return vec![];
            }
            let identity = &self.keys.identity;
            // Impl: the `kid` an identity signs its own credentials with, as `dsip_transport::identity::Identity` has it
            let kid = if *identity == controller.did() { controller.kid() } else { format!("{identity}#key-1") };
            for (index, d, device, leaf) in due {
                if self.key_agreement.as_ref().is_some_and(|k| own_key_agreement::excluded(&k.withheld, &device, Some(leaf.issued_at)))
                    || issued.iter().any(|(to, ..)| *to == device)
                {
                    continue;
                }
                let sent: Vec<Sent> = self.renewals.sent.get(&device).into_iter().flatten()
                    .filter_map(|m| renewal::sent(identity, &device, &d, &m.delegation, &ctx).map(|s| Sent { epoch: Some(m.epoch), ..s })).collect();
                let joined = self.renewals.joined.get(&device).copied();
                if !renewal::may_send(dsip_mls::leaf_standing_at(&c.group, index, &ctx, kept), leaf, joined, &sent, now) {
                    continue;
                }
                let Some(next) = delegation::renewal_of(&d, &controller, &kid, now) else { continue };
                // one the sibling would refuse (signed with a key the identity's document does not name now) is not sent
                match renewal::check(identity, &device, &d, &next, &ctx) {
                    Ok(times) => issued.push((device, next, times)),
                    Err(code) => out.push(Event::refused(format!("renew the delegation of {device}: {code}"))),
                }
            }
        }
        if !out.is_empty() {
            self.renewals.look_at = now + RETRY_S;
        }
        for (device, next, times) in issued {
            // Impl: an error means a change to the group is under way: looked at again in a minute
            let Ok(frame) = self.send_object(&personal, &renewal::object(&next), now) else { continue };
            self.renewals.sent_for(&device, next, epoch);
            out.push(Event::send(frame));
            out.push(Ui::DelegationRenewalSent { group: personal.clone(), device, issued_at: times.issued_at, expires_at: times.expires_at }.into());
        }
        out
    }

    /// `object`, sent to the hub, was refused for good: a renewal in it was not sent after all.
    pub(super) fn object_refused(&mut self, object: &Value, now: i64) {
        if object["object"] != "delegation-renewal" {
            return;
        }
        let Some(d) = renewal::delegation_of(object) else { return };
        let Some((_, device)) = delegation::names(&d) else { return };
        if let Some(sent) = self.renewals.sent.get_mut(&device) {
            sent.retain(|m| m.delegation != d);
        }
        self.renewals.look_at = now + RETRY_S;
    }

    /// A `delegation-renewal` object from the personal group, its schema passed: this device's is taken, and one for a
    /// sibling is remembered with the `epoch` it was sent in, so that none is sent beside it.
    ///
    /// Spec: M§12.3 "Receiving", "Once" (2.0, spec-gap 256).
    pub(super) fn renewal_in(&mut self, object: &Value, from: &str, epoch: u64, now: i64) -> Vec<Event> {
        let Some(d) = renewal::delegation_of(object) else { return vec![] };
        match delegation::names(&d) {
            Some((_, device)) if device == self.keys.device.did() => self.take_renewal(Waiting { from: from.to_string(), delegation: d }, now),
            Some((subject, device)) => {
                if subject == self.keys.identity {
                    self.renewals.sent_for(&device, d, epoch);
                }
                vec![] // that device's
            }
            None => vec![Ui::Dropped { why: format!("delegation-renewal from {from}: delegation-invalid") }.into()],
        }
    }

    /// Take a renewal for this device, keep it when only its time has not come, or say why it is ignored.
    ///
    /// Spec: M§12.3 "Receiving" (2.0, spec-gap 256), the pinned `delegation-renewal`; "After" follows from what this
    /// device holds ([`Messenger::set_delegation`]).
    fn take_renewal(&mut self, w: Waiting, now: i64) -> Vec<Event> {
        let answer = renewal::check(&self.keys.identity, &self.keys.device.did(), &self.keys.delegation, &w.delegation, &self.ctx(now));
        match answer {
            Ok(times) => {
                self.hold_delegation(w.delegation);
                vec![Ui::DelegationRenewed { from_device: w.from, issued_at: times.issued_at, expires_at: times.expires_at }.into()]
            }
            Err(renewal::NOT_YET) => {
                let from_device = w.from.clone();
                let issued_at = Sent::of(&w.delegation).map_or(now, |s| s.issued_at);
                self.renewals.wait(w);
                vec![Ui::DelegationRenewalWaiting { from_device, issued_at }.into()]
            }
            Err(code) => vec![Ui::Dropped { why: format!("delegation-renewal from {}: {code}", w.from) }.into()],
        }
    }

    /// Look again at the renewals kept because they were ahead of this device's clock, and take one whose time has come.
    /// [`Messenger::tick`] does this too; a host that does not tick while it has no connection calls this then, so that
    /// its next `hello` presents the renewal. Events, as `inbound` returns them; the host saves after any.
    ///
    /// Spec: M§12.3 "Receiving" (2.0, spec-gap 256) — looked at again once that time has come.
    pub fn take_kept_renewals(&mut self, now: f64) -> Vec<Event> {
        let now = now as i64;
        let (due, later): (Vec<Waiting>, Vec<Waiting>) =
            std::mem::take(&mut self.renewals.waiting).into_iter().partition(|w| Sent::of(&w.delegation).is_none_or(|s| s.issued_at <= now));
        self.renewals.waiting = later;
        due.into_iter().flat_map(|w| self.take_renewal(w, now)).collect()
    }

    /// Hold `d` from now on: in what this device signs, the leaves and KeyPackages it makes, and the Updates that follow
    /// on its ticks.
    pub(super) fn hold_delegation(&mut self, d: Envelope) {
        self.mls.set_delegation(compact(&d));
        self.keys.delegation = d;
        self.key_packages_due = true;
        self.renewal_proposed.clear();
        self.expiring_said = None;
    }
}
