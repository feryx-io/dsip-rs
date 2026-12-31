//! The messaging device in the browser (client stage 6): `dsip_messaging_device::messenger::Messenger`, the device
//! side of the Messaging Profile on OpenMLS, bound for JavaScript. It takes and returns JavaScript objects typed from
//! the library's types (dsip-rs B3c) and emits frames and events, as the §12 engine is driven; every method forwards
//! to the library (dsip-rs stage 3j-2). Its save and the identity it is made from stay JSON text: storage formats.
//!
//! Spec: M§4–M§14 as the library implements them (`dsip_messaging_device::messenger`); §7.4 (a delegation re-issued
//! with `dsip.messaging`, [`redelegate`]).
//!
//! Impl: MLS state lives in OpenMLS's memory storage and is exported with the delivery state in one `save()`, which
//! the host writes as one record after each step — the atomic commit of spec-gap 44 in a browser.

use serde_json::{json, Value};
use tsify::{Ts, Tsify};
use wasm_bindgen::prelude::*;

use dsip_core::envelope::Envelope;
use dsip_core::keys::KeyPair;
use dsip_messaging_device::blob::Tried;
use dsip_messaging_device::messenger::{Error, Messenger as Inner};
use dsip_messaging_device::{ArchiveKey, Available, BlobRef, CallLeg, CallRecorded, Conversation, FetchDecision, Hub,
                            Introduction, RecordingAccepted, SealedBlob, SuccessorGrants, TreeFetch, TreeUpload};

use crate::types::{ByIdentity, Events, Grants, HeldGrantFrames, Json, Outages, RelayHello, RevokedGrants};
use crate::js;

// Errors stay the strings this binding has always thrown; only values became objects (dsip-rs B3c).

fn js_err(e: Error) -> JsValue {
    JsValue::from_str(&e.0)
}

fn ts_err(e: tsify::Error) -> JsValue {
    JsValue::from_str(&e.to_string())
}

/// The library's typed result as a JavaScript object.
fn obj<T: Tsify + serde::Serialize>(v: &T) -> Result<Ts<T>, JsValue> {
    v.into_ts().map_err(ts_err)
}

/// A list of the library's typed results.
fn list<T: Tsify + serde::Serialize>(v: &[T]) -> Result<Vec<Ts<T>>, JsValue> {
    v.iter().map(obj).collect()
}

/// JSON values the library keeps as it received or saved them, each as it is (`unknown`).
fn values(v: impl IntoIterator<Item = Value>) -> Result<Vec<Ts<Json>>, JsValue> {
    v.into_iter().map(|v| obj(&Json(v))).collect()
}

/// A parameter as the library's typed input, refused as the library refused unreadable JSON.
fn parse<T: Tsify + serde::de::DeserializeOwned>(v: &Ts<T>) -> Result<T, JsValue>
where
    T::JsType: Clone,
{
    v.to_rust().map_err(ts_err)
}

/// A parameter the library read leniently: what does not read is `T::default()`.
fn lenient<T: Tsify + serde::de::DeserializeOwned + Default>(v: &Ts<T>) -> T
where
    T::JsType: Clone,
{
    v.to_rust().unwrap_or_default()
}

/// A messaging device: this identity's device key under its delegation, its MLS groups, and the state the
/// Messaging Profile asks a device to keep (M§5.4, M§8.5). The host moves frames between it and the mailbox.
#[wasm_bindgen]
pub struct Messenger(Inner);

#[wasm_bindgen]
impl Messenger {
    /// `identity_json` as returned by `create_identity`; `mailbox_did`/`mailbox_uri` this identity's mailbox
    /// (M§4.2: the operator's, from `config.json`, or the person's); `saved_json` what [`Messenger::save`] returned,
    /// or null for a fresh device.
    #[wasm_bindgen(constructor)]
    pub fn new(identity_json: &str, mailbox_did: &str, mailbox_uri: &str, saved_json: Option<String>, now: f64) -> Result<Messenger, JsValue> {
        Inner::new(identity_json, mailbox_did, mailbox_uri, saved_json, now).map(Messenger).map_err(js_err)
    }

    /// Everything to keep: the MLS storage and this device's delivery state, as one JSON record. The host writes it
    /// after every step that returned something (spec-gap 44: MLS state and delivery state committed together).
    pub fn save(&self) -> String {
        self.0.save()
    }

    /// Whether this device's delegation carries `dsip.messaging` (M§4.3): without it the mailbox refuses the binding.
    pub fn delegation_ok(&self) -> bool {
        self.0.delegation_ok()
    }

    /// Hold `delegation` (an envelope frame), the renewal of this device's delegation, in place of the one held: every
    /// `hello`, deposit and leaf from now on carries it, and on its ticks the device commits an Update in each group
    /// whose leaf of its own carries the one before, and uploads fresh KeyPackages. The page keeps the identity JSON
    /// with the new delegation (§7.4 "Lifetime", 2.0, spec-gap 231; M§6.2 "Renewal").
    pub fn set_delegation(&mut self, delegation: &str) -> Result<(), JsValue> {
        self.0.set_delegation(delegation).map_err(js_err)
    }

    /// Whether another device's delegation that lasts longer than 30 days is refused: `required`, the rule, until this is
    /// called with `optional`, for the time clients from before the rule are in use. The page calls it at every start,
    /// before anything else (§7.4 "Lifetime"; 2.0, spec-gap 231).
    pub fn set_delegation_lifetime(&mut self, #[wasm_bindgen(unchecked_param_type = "\"required\" | \"optional\"")] lifetime: &str) {
        self.0.set_delegation_lifetime(lifetime.parse().unwrap_or_default());
    }

    /// The delegation this device holds (an envelope frame): after `{ui: "delegation_renewed"}`, and at every start, the
    /// page takes it into its identity with [`crate::adopt_delegation`] when it is another than the identity's (M§12.3;
    /// 2.0, spec-gap 256).
    pub fn delegation(&self) -> String {
        self.0.delegation().frame()
    }

    /// Take a renewal kept because it was ahead of this device's clock, when its time has come: for a page that has no
    /// connection to its mailbox, and so does not call [`Messenger::tick`]. Events, as `inbound` returns them (M§12.3;
    /// 2.0, spec-gap 256).
    pub fn take_kept_renewals(&mut self, now: f64) -> Result<Ts<Events>, JsValue> {
        obj(&Events(self.0.take_kept_renewals(now)))
    }

    /// The identity's key agreement key is the one in `identity_json` from now on (`replace_key_agreement`,
    /// `adopt_key_agreement`): introductions open with it, and one this identity's page made goes to its other devices
    /// in the personal group, at once or when no device it is withheld from has a leaf there
    /// ([`Messenger::devices_to_remove`]). Frames and events, as `inbound` returns them.
    ///
    /// Spec: core §7.3 "After a device is revoked", M§12.4 (2.0, spec-gap 236).
    pub fn set_key_agreement(&mut self, identity_json: &str, now: f64) -> Result<Ts<Events>, JsValue> {
        let id: Value = serde_json::from_str(identity_json).map_err(js)?;
        let ka: Option<dsip_messaging_device::KeyAgreement> = serde_json::from_value(id["key_agreement"].clone()).map_err(js)?;
        obj(&Events(ka.map(|k| self.0.set_key_agreement(k, now)).unwrap_or_default()))
    }

    /// The identity's key agreement key as this device holds it (JSON, private), or nothing: after
    /// `{ui: "key_agreement_key"}` the page takes it into its identity with `adopt_key_agreement` (core §7.3; 2.0,
    /// spec-gap 236).
    pub fn key_agreement(&self) -> Option<String> {
        self.0.key_agreement().and_then(|k| serde_json::to_string(k).ok())
    }

    /// The revoked devices of this identity that still have a leaf in one of its groups: the page removes each with
    /// [`Messenger::remove_device`] (M§12.4; core §7.3; 2.0, spec-gap 236).
    pub fn devices_to_remove(&self) -> Vec<String> {
        self.0.devices_to_remove()
    }

    /// Remove a device of this identity from every group it is in, and make a new archive key once the personal group no
    /// longer holds it (M§12.4). Frames and events, as `inbound` returns them; an error when no group holds it.
    pub fn remove_device(&mut self, device: &str, now: f64) -> Result<Ts<Events>, JsValue> {
        obj(&Events(self.0.remove_device(device, now).map_err(js_err)?))
    }

    /// The groups whose leaf of this device still carries another delegation than the one held (M§6.2 "Renewal").
    pub fn leaves_to_renew(&self) -> Vec<String> {
        self.0.leaves_to_renew()
    }

    /// The identity's mailbox `{did, uri}`.
    pub fn mailbox(&self) -> Result<Ts<Hub>, JsValue> {
        obj(&self.0.mailbox())
    }

    /// Grants held from others, `{identity: compact}` (from the calling engine's contact file, §19.4): what is
    /// presented to the peer's mailbox (M§14.2), beside grants that arrive through this mailbox.
    pub fn set_grants(&mut self, grants: Ts<Grants>) {
        self.0.set_grants(&lenient(&grants).0)
    }

    /// Every grant the calling engine holds, `[identity, compact]` each, the oldest first (`grant_frames` of its contact
    /// file). The device lists them at its mailbox, on its next `tick`, each once, so that the grants that follow them are
    /// not counted there as first contact (M§5.7 `grants_held`, 2.0, spec-gap 241; M§14.1). Say them at start and whenever
    /// they change; one said before costs nothing.
    pub fn note_grants(&mut self, grants: Ts<HeldGrantFrames>) {
        self.0.note_grants(&lenient(&grants).0)
    }

    /// The grants this identity withdrew and whose `valid_until` has not passed, `[id, valid_until]` each
    /// (`grant_revocations` of the calling engine's contact file). The device names them at its mailbox, on its next
    /// `tick`, each once, and the mailbox refuses them from then on (M§5.7 `revoked_grants`, M§14.2). Say them at start and
    /// whenever one is withdrawn; one said before costs nothing.
    pub fn note_revoked_grants(&mut self, grants: Ts<RevokedGrants>) {
        self.0.note_revoked_grants(&lenient(&grants).0)
    }

    /// The identities the user has dealt with on the calling side: those the engine issued a grant or sent an introduction
    /// to. A grant that came through the mailbox unasked is listed there only once its issuer is one, or the user has
    /// dealt with it through this device (M§5.7, 2.0, spec-gap 240). Say them at start and whenever they change.
    pub fn dealt_with(&mut self, identities: Vec<String>) {
        self.0.dealt_with(&identities)
    }

    /// M§10.5: disclose read watermarks to the conversation (`true`) or keep them in the personal group (`false`,
    /// the default). Applies to every conversation's receipts machine.
    pub fn set_read_disclosed(&mut self, disclosed: bool, now: f64) {
        self.0.set_read_disclosed(disclosed, now)
    }

    /// The user has read a conversation through `content_id` (M§10.3): the receipts machine decides whether a
    /// watermark goes out, to the conversation or to the personal group (M§10.5), at most one per 5 s. Frames and
    /// events, as `inbound` returns them.
    pub fn read_through(&mut self, gid: &str, content_id: &str, now: f64) -> Result<Ts<Events>, JsValue> {
        obj(&Events(self.0.read_through(gid, content_id, now)))
    }

    /// Advance every conversation's clock (M§10.3: a read held back by the 5 s interval goes out when it passes).
    pub fn tick(&mut self, now: f64) -> Result<Ts<Events>, JsValue> {
        obj(&Events(self.0.tick(now)))
    }

    /// This device's hub-outage threshold, seconds (M§9.4: the client's own; 24 h RECOMMENDED).
    pub fn set_hub_timeout(&mut self, seconds: f64) {
        self.0.set_hub_timeout(seconds)
    }

    /// Seconds a seq gap may stay open before this device re-joins the group by external commit (M§6.5, spec-gap 69;
    /// RECOMMENDED 300). Set before the device processes anything: each group's tracker takes it when made.
    pub fn set_gap_timeout(&mut self, seconds: f64) {
        self.0.set_gap_timeout(seconds as i64)
    }

    /// Groups whose hub is unreachable: `{group: {down_since, pending, abandoned}}` (M§9.4).
    pub fn outages(&self) -> Result<Ts<Outages>, JsValue> {
        obj(&Outages(self.0.outages()))
    }

    /// Create the successor of `dead` (M§7.5) once its hub has been unreachable past the threshold: a group for the
    /// same conversation hubbed at this identity's mailbox, `successor_of` naming the dead group, re-adding the dead
    /// group's last roster from `key_packages` (`{identity: key-packages answer}`, each fetched with the grant held
    /// from that member, M§7.5 spec-gap 226: [`Messenger::successor_grants`] says which are still to come). When this
    /// device already converged on a successor, that one is used. The pending items follow once the successor holds
    /// its members (M§9.4). Frames.
    pub fn create_successor(&mut self, dead: &str, key_packages: Ts<ByIdentity>, now: f64) -> Result<Vec<String>, JsValue> {
        self.0.create_successor(dead, &lenient(&key_packages).0, now).map_err(js_err)
    }

    /// The hand-over to a successor could not be done (the peers' KeyPackages could not be fetched, or their grants
    /// have not arrived): retried with the §13.2 backoff (M§9.4, spec-gap 72).
    pub fn successor_failed(&mut self, dead: &str) {
        self.0.successor_failed(dead)
    }

    /// Where the successor of `dead` stands with the members it re-adds (M§7.5, spec-gap 226): `{ask, waiting,
    /// granted, create, left_out}`. Each of `ask` is sent a sealed introduction ([`Messenger::introduce_successor`]);
    /// those of `waiting` were sent one whose grant has not arrived; a live grant is held from those of `granted`.
    /// `create`: create the successor now with the members of `granted` (every member has granted, or the wait from
    /// the first introduction is over and some have). Once this device created it, the same over `left_out`, the
    /// members it was created without: those of `granted` are added with [`Messenger::successor_add`].
    pub fn successor_grants(&mut self, dead: &str, now: f64) -> Result<Ts<SuccessorGrants>, JsValue> {
        obj(&self.0.successor_grants(dead, now))
    }

    /// Add members left out of the successor this device created for `dead` (M§7.5: "a member whose devices are all
    /// away is re-added when one returns"), from `key_packages` (`{identity: key-packages answer}`, each fetched with
    /// the grant held from that member): an ordinary Add commit in the successor. The commit to deposit.
    pub fn successor_add(&mut self, dead: &str, key_packages: Ts<ByIdentity>, now: f64) -> Result<String, JsValue> {
        self.0.successor_add(dead, &lenient(&key_packages).0, now).map_err(js_err)
    }

    /// A sealed introduction to `target`, a member of the dead group `dead`, whose sealed plaintext names that group
    /// beside `purpose` (M§7.5, M§14.1, spec-gap 226): `{id, envelope, send}`. The host sends `send` to this
    /// identity's own mailbox, then deposits `envelope` at `target`'s as an `introduction`
    /// ([`Messenger::first_contact_frame`]), and says [`Messenger::successor_ask_failed`] when it could not. It is
    /// sealed to the key agreement key held for `target` ([`Messenger::hold_key_record`],
    /// [`Messenger::hold_key_agreement`], [`Messenger::add_document`]).
    pub fn introduce_successor(&mut self, target: &str, dead: &str, purpose: &str, now: f64) -> Result<Ts<Introduction>, JsValue> {
        obj(&self.0.introduce_successor(target, dead, purpose, now).map_err(js_err)?)
    }

    /// The introduction [`Messenger::introduce_successor`] made for `target` could not be deposited: it is asked
    /// again (M§7.5, spec-gap 226).
    pub fn successor_ask_failed(&mut self, dead: &str, target: &str) {
        self.0.successor_ask_failed(dead, target)
    }

    /// The dead groups whose successor waits for a grant from `by` (M§7.5, spec-gap 226): when a grant from it
    /// arrives (`{ui: "granted", by}`), the host tries each again.
    pub fn successors_waiting_on(&self, by: &str) -> Vec<String> {
        self.0.successors_waiting_on(by)
    }

    /// The grant `{ui: "successor_vouched", to, of, envelope}` carried could not be deposited at `to`'s mailbox: its
    /// next introduction naming the dead group `of` is answered again (M§7.5, spec-gap 226).
    pub fn vouch_failed(&mut self, of: &str, to: &str) {
        self.0.vouch_failed(of, to)
    }

    /// The owner's block list, by identity, replacing the one held (M§7.5, spec-gap 226: an introduction from a
    /// blocked identity is never answered of the device's own accord).
    pub fn set_blocked(&mut self, identities: Vec<String>) {
        self.0.set_blocked(&identities)
    }

    /// A first-contact deposit of `class` `introduction` or `grant` for `recipient` (M§14.1, spec-gap 54), to send on
    /// a connection to `recipient`'s mailbox `to_mailbox`; the mailbox answers on that connection.
    pub fn first_contact_frame(&self, to_mailbox: &str, class: &str, recipient: &str, envelope: &str, now: f64) -> String {
        self.0.first_contact_frame(to_mailbox, class, recipient, envelope, now)
    }

    /// Hold a key record (§7.2), unpadded base64url, as a verified hint's credential bundle carries it (DHT Hints
    /// Profile §5): an introduction to its `did:dsip` is sealed to its `#ka` (§7.3). It counts only for the DID it
    /// hashes to. Whether it is a key record.
    pub fn hold_key_record(&mut self, record: &str) -> bool {
        self.0.hold_key_record(record)
    }

    /// Hold another identity's key agreement delegation (as its hint carries it), when it verifies: introductions to
    /// it are sealed to that key from now on (§7.3, spec-gap 179). Whether it was taken.
    pub fn hold_key_agreement(&mut self, credential: Ts<Json>, now: f64) -> bool {
        credential.to_rust().is_ok_and(|c| self.0.hold_key_agreement(&c.0, now as i64))
    }

    /// Add one device of this identity (M§12.3, M§6.7) to `gid` from its mailbox's `key-packages` answer (only the
    /// package of `device` is used): the commit to deposit. After the personal group's add is accepted, every live
    /// archive key is re-sent there ([`Messenger::resend_archive_keys`]). The groups to add it to, in order, are
    /// [`Messenger::groups_for_new_device`].
    pub fn add_device(&mut self, gid: &str, device: &str, key_packages: Ts<Json>, now: f64) -> Result<String, JsValue> {
        self.0.add_device(gid, device, &parse(&key_packages)?.0, now).map_err(js_err)
    }

    /// The groups a new device of this identity joins, in order: the personal group first (M§12.3 step 3), then
    /// every conversation it is not in yet (M§6.7); `[]` when it is everywhere already.
    pub fn groups_for_new_device(&self, device: &str, now: f64) -> Vec<String> {
        self.0.groups_for_new_device(device, now)
    }

    /// M§12.3 step 3: every live archive key, as `archive-key` objects to the personal group, so a device just added
    /// can read the archive. Frames to send.
    pub fn resend_archive_keys(&mut self, now: f64) -> Vec<String> {
        self.0.resend_archive_keys(now)
    }

    /// Archive keys this device holds, `[{akid, created_at}]`, newest current (M§12.1).
    pub fn archive_keys(&self) -> Result<Vec<Ts<ArchiveKey>>, JsValue> {
        list(&self.0.archive_keys())
    }

    /// Groups this identity's mailbox delivered a GroupInfo for that this device is not in (M§6.8), the personal group
    /// first, each as its GroupInfo describes it, unchecked. `known` says whether this device holds a `group-record`
    /// for the group: without one only the identity's personal group can be joined (M§12.3; 2.0, spec-gap 220).
    pub fn available(&self) -> Result<Vec<Ts<Available>>, JsValue> {
        list(&self.0.available())
    }

    /// Join `gid` by external commit (M§6.8): a device of an identity that has a leaf there, or the identity's own
    /// personal group, with no sibling online to add it. The commit goes to the hub; a `commit-conflict` or
    /// `stale-epoch` refusal discards the joined state, syncs and joins again from the newer GroupInfo (the pinned
    /// `CommitRetry`, spec-gap 58). No archive key comes with it: history waits for a sibling (M§12.3).
    ///
    /// The GroupInfo is first checked against what this device knows of the group (M§6.8; 2.0, spec-gap 220): one that
    /// fails is not joined from, and the event `{ui: "join_refused", group, code}` says so. The join is complete, and
    /// `joined` said, when the group's hub answers `accepted`. Frames and events, as `inbound` returns them.
    pub fn external_join(&mut self, gid: &str, now: f64) -> Result<Ts<Events>, JsValue> {
        obj(&Events(self.0.external_join(gid, now).map_err(js_err)?))
    }

    /// A callee leg of this device ended (M§13.3): whether it sends a `call-event` to the personal group, by the
    /// vector-pinned decision (spec-gap 63) — alerted here and not answered here, never `session.answered-elsewhere`;
    /// `declined` when this device ended it with `user.declined`, else `missed`. Frames to send (`[]` when none).
    pub fn call_ended(&mut self, leg: Ts<CallLeg>, now: f64) -> Result<Vec<String>, JsValue> {
        self.0.call_ended(&parse(&leg)?, now).map_err(js_err)
    }

    /// One leg's `call-record` for this identity's record-keeper `keeper` (C§9), built from what the host saw of the
    /// leg: `leg` is `{session, direction, peer, relay?, invited_at, answered, answered_at?, ended_by, reason?,
    /// media?, evidence?}`. The outcome is the pinned order (`call-record-outcome`); `answered_at` goes in exactly when
    /// it is `answered`; `ended_at` is now. A record the record-keeper would drop (`check: "object"`) is never sent.
    /// The record is held, then everything held goes to the conversation with `keeper` if it exists
    /// ([`Messenger::flush_records`]).
    ///
    /// Spec: C§9 (v0.13, spec-gaps 121 and 123).
    pub fn call_record(&mut self, keeper: &str, leg: Ts<Json>, now: f64) -> Result<Ts<CallRecorded>, JsValue> {
        obj(&self.0.call_record(keeper, &parse(&leg)?.0, now).map_err(js_err)?)
    }

    /// The held call records, sent to the direct conversation with `keeper` when there is one (C§9: the record-keeper
    /// opens it, spec-gap 123); frames to send, `[]` while there is none.
    pub fn flush_records(&mut self, keeper: &str, now: f64) -> Result<Vec<String>, JsValue> {
        self.0.flush_records(keeper, now).map_err(js_err)
    }

    /// Leave the conversation `gid` for this identity (M§7.3 "Leaving", spec-gap 125): a Remove proposal for each of
    /// its leaves goes to the hub, another member commits them, and until then nothing is sent there and it is not
    /// listed. The personal group is never left. Frames and events, as `inbound` returns them.
    pub fn leave(&mut self, gid: &str, now: f64) -> Result<Ts<Events>, JsValue> {
        obj(&Events(self.0.leave(gid, now).map_err(js_err)?))
    }

    /// The user accepted the recording of `gid` (C§5): every recorder now in it is accepted for this conversation, and
    /// a `recording-acceptance` goes to the personal group so this identity's other devices accept them too; content
    /// may then be sent there. A recorder that joins later asks again.
    ///
    /// Spec: C§5 "Acceptance is the person's, not one device's".
    pub fn accept_recording(&mut self, gid: &str, now: f64) -> Result<Ts<RecordingAccepted>, JsValue> {
        obj(&self.0.accept_recording(gid, now).map_err(js_err)?)
    }

    /// How many of this device's call records wait for the conversation with the record-keeper (C§9).
    pub fn held_records(&self) -> usize {
        self.0.held_records()
    }

    /// As a record-keeper: the records received (C§9), `[{group, from, device, received_at, record}]`.
    pub fn records(&self) -> Result<Vec<Ts<Json>>, JsValue> {
        values(self.0.records().iter().cloned())
    }

    /// Whether this device is a recorder (its delegation carries `dsip.record`, C§5).
    pub fn is_recorder(&self) -> bool {
        self.0.is_recorder()
    }

    /// The call log, one entry per session (M§13.3).
    pub fn calls(&self) -> Result<Vec<Ts<Json>>, JsValue> {
        values(serde_json::from_value::<Vec<Value>>(serde_json::to_value(self.0.calls()).map_err(js)?).map_err(js)?)
    }

    /// One conversation's timeline (M§13.3, the pinned `peer_timeline`): its messages with this identity's call events
    /// for the peer interleaved — `{"call": {…}}` or the message as [`Messenger::thread`] gives it.
    pub fn timeline(&self, gid: &str) -> Result<Vec<Ts<Json>>, JsValue> {
        values(self.0.timeline(gid))
    }

    /// Whether this device can send to `peer` (M§13.2 condition 2): a direct conversation exists, or a grant from them
    /// is held that would let one be created (M§14.2).
    pub fn can_send(&self, peer: &str) -> bool {
        self.0.can_send(peer)
    }

    /// Seal a payload for upload (M§8.4 rule 1): a fresh single-use 32-byte key, AES-256-GCM, no AAD, stored as
    /// `nonce ‖ ciphertext ‖ tag`.
    pub fn seal_blob(&self, plain_b64: &str) -> Result<Ts<SealedBlob>, JsValue> {
        obj(&self.0.seal_blob(plain_b64))
    }

    /// The `blob-put` that authorizes one upload of `sha256`/`size` to this identity's mailbox (M§5.6), as the compact
    /// envelope for `Authorization: DSIP …`, carrying the device's delegation (M§5.1).
    pub fn blob_put(&self, sha256: &str, size: f64, now: f64) -> String {
        self.0.blob_put(sha256, size, now)
    }

    /// An `audio` content object (M§8.2) for a blob already uploaded: `blob` from [`Messenger::seal_blob`] and the upload; `purpose` `voice-message` or `voicemail` (with `session`). The deposit
    /// carries the manifest without the key (M§8.4 rule 4). The frame to send.
    pub fn send_audio(&mut self, gid: &str, blob: Ts<BlobRef>, duration_ms: f64, purpose: &str, session: Option<String>, now: f64) -> Result<String, JsValue> {
        self.0.send_audio(gid, &parse(&blob)?, duration_ms, purpose, session, now).map_err(js_err)
    }

    /// Where to fetch a content's blob from, in order (M§8.4 rules 6–7, the pinned `blob_sources`): the manifest's copy
    /// at another `uri` for the same `sha256` and `size`, then the content's own. `object` is the content object,
    /// `manifest` the item's `blobs` (or null).
    pub fn blob_sources(&self, object: Ts<Json>, manifest: Ts<Json>) -> Vec<String> {
        self.0.blob_sources(&lenient(&object).0, &lenient(&manifest).0)
    }

    /// Open a fetched blob for a content object (M§8.4 rule 7): the size and SHA-256 must match the content's `blob`
    /// before it is decrypted under the key the content carries. The plaintext, base64url, or the refusal code.
    pub fn open_blob(&self, object: Ts<Json>, stored_b64: &str) -> Result<String, JsValue> {
        self.0.open_blob(&parse(&object)?.0, stored_b64).map_err(js_err)
    }

    /// One source's answer as the fetch decision takes it (`status` 0: not reached; `stored_b64`, bytes a 200 served
    /// that did not open, or empty) (M§8.4 rule 7, spec-gap 106).
    pub fn blob_tried(&self, uri: &str, status: u16, stored_b64: &str) -> Result<Ts<Tried>, JsValue> {
        obj(&self.0.blob_tried(uri, status, stored_b64))
    }

    /// Seconds before fetch `attempt` is tried again (spec-gap 67's schedule: 4 s doubling, at most 60 s).
    pub fn blob_retry_delay_s(&self, attempt: f64) -> f64 {
        self.0.blob_retry_delay_s(attempt)
    }

    /// What a device does after its blob sources answered (`tried`, from [`Messenger::blob_tried`]; the pinned
    /// `blob_fetch`, spec-gap 106).
    pub fn blob_fetch_decision(&self, object: Ts<Json>, tried: Vec<Ts<Tried>>, attempt: f64) -> Result<Ts<FetchDecision>, JsValue> {
        let tried: Vec<Tried> = tried.iter().map(Ts::to_rust).collect::<Result<_, _>>().unwrap_or_default();
        obj(&self.0.blob_fetch_decision(&lenient(&object).0, &tried, attempt))
    }

    /// This identity's mailbox's `blob_endpoint` (M§4.3), from the `capabilities.mailbox` of its `hello`
    /// ([`Messenger::relay_hello`]), said at every binding. By saying it the host takes on the uploads of
    /// [`Messenger::tree_uploads`]; until it does, a commit or a GroupInfo that needs its ratchet tree apart (M§6.4)
    /// is refused with an error that says so.
    pub fn set_blob_endpoint(&mut self, endpoint: Option<String>) {
        self.0.set_blob_endpoint(endpoint)
    }

    /// The ratchet trees to upload before the deposits that name them are sent (M§6.4, spec-gap 209: a Welcome or a
    /// GroupInfo that would pass `MAX_MLS_BYTES` with its tree inline names it as `ratchet_tree_blob`). After every
    /// call that returned frames the host `PUT`s each `tree` to its `uri`, authorized by [`Messenger::blob_put`], then
    /// calls [`Messenger::tree_uploaded`] — or [`Messenger::tree_upload_failed`], and does not send the frames of its
    /// `deposits`. There are none until the host has said [`Messenger::set_blob_endpoint`].
    pub fn tree_uploads(&self) -> Result<Vec<Ts<TreeUpload>>, JsValue> {
        list(&self.0.tree_uploads())
    }

    /// The host uploaded the ratchet tree `sha256` (M§6.4).
    pub fn tree_uploaded(&mut self, sha256: &str) {
        self.0.tree_uploaded(sha256)
    }

    /// The host could not upload the ratchet tree `sha256` and has not sent the deposits that name it: a commit among
    /// them is discarded (M§6.4, M§6.5). Events, as `inbound` returns them.
    pub fn tree_upload_failed(&mut self, sha256: &str, why: &str, now: f64) -> Result<Ts<Events>, JsValue> {
        obj(&Events(self.0.tree_upload_failed(sha256, why, now)))
    }

    /// The identities whose DID documents what is kept here waits for (M§6.2, 2.0, spec-gap 269): the host fetches each
    /// and hands it in with `add_document`, then `tick`s; it tries again for as long as one is listed.
    pub fn documents_wanted(&self) -> Vec<String> {
        self.0.documents_wanted()
    }

    /// The ratchet trees to fetch (M§6.4): a welcome, or the GroupInfo of an external join, names its tree as a blob.
    /// The host `GET`s each `uri` and hands the bytes to [`Messenger::tree_fetched`]; a fetch that finds nothing is
    /// tried again as a content blob's is ([`Messenger::blob_fetch_decision`] over `{blob: {sha256, size}}`), and
    /// [`Messenger::tree_unavailable`] says it was given up. Asked again after every `inbound` and at start.
    pub fn tree_fetches(&self) -> Result<Vec<Ts<TreeFetch>>, JsValue> {
        list(&self.0.tree_fetches())
    }

    /// The bytes a source served for the ratchet tree `sha256`, base64url: used only when their SHA-256 and size are
    /// the reference's (M§6.4). Frames and events, as `inbound` returns them.
    pub fn tree_fetched(&mut self, sha256: &str, tree_b64: &str, now: f64) -> Result<Ts<Events>, JsValue> {
        obj(&Events(self.0.tree_fetched(sha256, tree_b64, now)))
    }

    /// The ratchet tree `sha256` could not be had (`why`: `unavailable`, `mismatch`): what waited for it is given up
    /// (M§6.4, spec-gap 106). Events, as `inbound` returns them.
    pub fn tree_unavailable(&mut self, sha256: &str, why: &str, now: f64) -> Result<Ts<Events>, JsValue> {
        obj(&Events(self.0.tree_unavailable(sha256, why, now)))
    }

    /// The user played an `audio` or `video` content (M§10.4): a `played` receipt under the same opt-in as `read`
    /// (M§10.5). Frames and events, as `inbound` returns them.
    pub fn played(&mut self, gid: &str, content_id: &str, now: f64) -> Result<Ts<Events>, JsValue> {
        obj(&Events(self.0.played(gid, content_id, now)))
    }

    /// A DID document to hold (§8.1), for `did:web` peers; `false` when it is not one.
    pub fn add_document(&mut self, doc: Ts<Json>) -> bool {
        match doc.to_rust().ok().and_then(|d| serde_json::from_value(d.0).ok()) {
            Some(doc) => {
                self.0.add_document(doc);
                true
            }
            None => false,
        }
    }

    /// The client `hello` to send first on a connection to the mailbox dialled at `url`, which it names as its `uri`
    /// (§13.2, M§4.3); one per connection.
    pub fn hello_frame(&mut self, url: &str, now: f64) -> String {
        self.0.hello_frame(url, now)
    }

    /// This identity's revocations as the page holds them (`revocation_frame`s), before the first [`Messenger::hello_frame`]
    /// of each start: every `hello` to the mailbox presents them (§7.4; 2.0, spec-gap 232). One that does not parse is
    /// left out.
    pub fn set_revocations(&mut self, frames: Vec<String>) {
        self.0.set_revocations(frames.iter().filter_map(|f| dsip_core::envelope::Envelope::from_frame(f).ok()).collect());
    }

    /// Hand the mailbox the revocation just made of a device of this identity (M§12.4): events, as `inbound` returns them.
    pub fn revoke_device(&mut self, frame: &str, now: f64) -> Result<Ts<Events>, JsValue> {
        let revocation = dsip_core::envelope::Envelope::from_frame(frame).map_err(|v| JsValue::from_str(&format!("{:?}", v.code)))?;
        obj(&Events(vec![self.0.revoke_device(revocation, now)]))
    }

    /// Verify a service's `hello` (must echo one of ours, §20.5): its DID and capabilities, or the code. Named and
    /// shaped as [`crate::Endpoint::relay_hello`], so one connection class serves both.
    pub fn relay_hello(&mut self, frame: &str, now: f64) -> Result<Ts<RelayHello>, JsValue> {
        obj(&match self.0.relay_hello(frame, now) {
            Ok(h) => RelayHello::Ok { ok: true, did: h.did, capabilities: h.capabilities },
            Err(code) => RelayHello::Refused { ok: false, code: Value::String(code), detail: None },
        })
    }

    /// What this identity's mailbox said in its verified `hello` (`capabilities` of [`Messenger::relay_hello`]), at every
    /// binding and for the answer to a `hello` said again: whether a release waits (M§4.3 `release_at`; 2.0, spec-gap 237).
    /// Events, as `inbound` returns them: `release_waiting`, `release_over`.
    pub fn mailbox_hello(&mut self, capabilities: Ts<Json>, now: f64) -> Result<Ts<Events>, JsValue> {
        obj(&Events(self.0.mailbox_hello(&lenient(&capabilities).0, now)))
    }

    /// The `mailbox-config` asking the mailbox to release this identity in 604,800 s (M§4.1, M§5.7; 2.0, spec-gap 237):
    /// everything it holds for all of the identity's devices is deleted then, unless one of them cancels. The host says
    /// `hello` again after it, and [`Messenger::mailbox_hello`] says when.
    pub fn release(&mut self, now: f64) -> String {
        self.0.release(now)
    }

    /// The `mailbox-config` cancelling the release that waits, whichever device asked for it (M§5.7; 2.0, spec-gap 237).
    /// The host says `hello` again after it.
    pub fn cancel_release(&mut self, now: f64) -> String {
        self.0.cancel_release(now)
    }

    /// When the release that waits takes effect, seconds, as the mailbox last said (M§4.3; 2.0, spec-gap 237).
    pub fn release_at(&self) -> Option<f64> {
        self.0.release_at().map(|at| at as f64)
    }

    /// Whether the release that waited is due: a connection the mailbox closes now is closed because the identity is
    /// released, and one made after it would enrol the identity again (M§4.1; 2.0, spec-gap 237).
    pub fn release_due(&self, now: f64) -> bool {
        self.0.release_due(now)
    }

    /// A `sync` for this identity's mailbox (M§5.4): `since`/`ack_through` from the durable state, `live` once asked.
    pub fn sync_frame(&mut self, live: bool, now: f64) -> String {
        self.0.sync_frame(live, now)
    }

    /// A `key-packages` upload of `n` fresh KeyPackages and a last-resort one (M§5.5, M§6.7).
    pub fn key_packages_frame(&mut self, n: usize, now: f64) -> Result<String, JsValue> {
        self.0.key_packages_frame(n, now).map_err(js_err)
    }

    /// What to send on a fresh binding: pending application items again (M§9.3, the same bytes), then a sync.
    pub fn on_bound(&mut self, now: f64) -> Vec<String> {
        self.0.on_bound(now)
    }

    /// Create this identity's personal group at its mailbox (M§7.1): the `mailbox-config` that registers it and the
    /// GroupInfo deposit; the first archive key follows once the hub holds the group (M§12.1). Frames to send.
    pub fn create_personal(&mut self, now: f64) -> Result<Vec<String>, JsValue> {
        self.0.create_personal(now).map_err(js_err)
    }

    /// A `key-package-fetch` for `target` to send on a connection to `to_mailbox` (M§5.5), presenting the grant
    /// held from `target` if any (M§14.2).
    /// `successor_of` names the dead group a successor is created for; a mailbox gives it no weight (M§7.5,
    /// spec-gap 226).
    pub fn fetch_frame(&mut self, to_mailbox: &str, target: &str, now: f64, successor_of: Option<String>) -> String {
        self.0.fetch_frame(to_mailbox, target, now, successor_of)
    }

    /// Create a direct conversation with `target` from its mailbox's `key-packages` answer (M§7.2): every device of
    /// the target the vector-pinned rule picks (C§5), plus this identity's own other devices from `own` (the
    /// same answer shape, or null), in one commit once the group is hubbed. Returns the frames to send, or the refusal.
    pub fn create_direct(&mut self, target: &str, key_packages: Ts<Json>, own: Option<Ts<Json>>, now: f64) -> Result<Vec<String>, JsValue> {
        let own = own.and_then(|o| o.to_rust().ok()).map(|o| o.0);
        self.0.create_direct(target, &parse(&key_packages)?.0, own.as_ref(), now).map_err(js_err)
    }

    /// Create a group conversation (M§7.3, `kind: group`) with the identities of `targets`, `{identity: its
    /// mailbox's key-packages answer}`, plus this identity's own other devices from `own` (or null): every device
    /// the vector-pinned rule picks, added in one commit once the group is hubbed at this identity's mailbox, with the
    /// grants held from them (M§14.2). Returns the frames to send.
    pub fn create_group(&mut self, targets: Ts<ByIdentity>, own: Option<Ts<Json>>, now: f64) -> Result<Vec<String>, JsValue> {
        let own = own.and_then(|o| o.to_rust().ok()).map(|o| o.0);
        self.0.create_group(&parse(&targets)?.0, own.as_ref(), now).map_err(js_err)
    }

    /// Add `target`'s devices to the group conversation `gid` from its mailbox's `key-packages` answer (M§7.3: any
    /// member identity MAY add another, holding its grant, M§14.2): the commit to deposit.
    pub fn add_member(&mut self, gid: &str, target: &str, key_packages: Ts<Json>, now: f64) -> Result<String, JsValue> {
        self.0.add_member(gid, target, &parse(&key_packages)?.0, now).map_err(js_err)
    }

    /// Remove the member identity `target` from the conversation `gid`, every leaf of it (M§7.3: any member identity
    /// MAY remove another; this identity leaves with [`Messenger::leave`] instead): the commit to deposit.
    pub fn remove_member(&mut self, gid: &str, target: &str, now: f64) -> Result<String, JsValue> {
        self.0.remove_member(gid, target, now).map_err(js_err)
    }

    /// Move the conversation `gid` to this identity's own mailbox as its hub (M§7.4: while the hub is alive, any member
    /// MAY move the group): the commit to deposit at the current hub. On `accepted` this device's mailbox follows and
    /// the new hub is bootstrapped with the GroupInfo and `handover_seq`.
    pub fn move_hub(&mut self, gid: &str, now: f64) -> Result<String, JsValue> {
        self.0.move_hub(gid, now).map_err(js_err)
    }

    /// Refresh this device's own leaf key material in `gid` (post-compromise security): an Update commit (M§6.5). The
    /// frame to send.
    pub fn rekey(&mut self, gid: &str, now: f64) -> Result<String, JsValue> {
        self.0.rekey(gid, now).map_err(js_err)
    }

    /// The roster changes of a conversation and its predecessors, oldest first: `{group, seq, epoch, by, added,
    /// removed, left}` each (M§7.3: rendered, attributed to the committing identity).
    pub fn roster_log(&self, gid: &str) -> Result<Vec<Ts<Json>>, JsValue> {
        values(self.0.roster_log(gid))
    }

    /// A text message to a conversation (M§8.1 `content`, kind `text`): the deposit to send, pending until the hub's
    /// `accepted` (M§9.2).
    pub fn send_text(&mut self, gid: &str, text: &str, now: f64) -> Result<String, JsValue> {
        self.0.send_text(gid, text, now).map_err(js_err)
    }

    /// Conversations: members are the identities whose leaves authenticate at `now` (M§6.2), and `leaves` every leaf,
    /// `{device, identity, authenticated}`, one that does not authenticate flagged, never left out (M§6.8); `pending` counts items not yet
    /// accepted by the hub; `recorders_pending` lists the recorders the user has still to accept (C§5).
    pub fn conversations(&self, now: f64) -> Result<Vec<Ts<Conversation>>, JsValue> {
        list(&self.0.conversations(now))
    }

    /// The thread of one group in `seq` order (M§8.5): `{key, sender, sender_device, object, seq, mine, delivered,
    /// from_archive}` each; `read_through` of the whole thread is `{identity: content id}` (M§10.3), in
    /// [`Messenger::read_marks`].
    pub fn thread(&self, gid: &str) -> Result<Vec<Ts<Json>>, JsValue> {
        values(self.0.thread(gid))
    }

    /// Each identity's read watermark in a conversation, `{identity: content id}` (M§10.3; a sibling's undisclosed
    /// one reaches us through the personal group, M§10.5).
    pub fn read_marks(&self, gid: &str) -> Result<Ts<Json>, JsValue> {
        obj(&Json(self.0.read_marks(gid)))
    }

    /// Introductions delivered through the mailbox and not yet answered (M§14.1), `{id: payload}`.
    pub fn requests(&self) -> Result<Ts<ByIdentity>, JsValue> {
        obj(&ByIdentity(self.0.requests().clone()))
    }

    /// The personal group's id, once created.
    pub fn personal(&self) -> Option<String> {
        self.0.personal()
    }

    /// Process one frame from the mailbox. Returns the emissions: `{send: frame}` (to the mailbox), `{ui: …}`
    /// events, `{sync: true}` when a refused commit asks for one (spec-gap 58), `{refused: …}`, `{error: …}`.
    pub fn inbound(&mut self, frame: &str, now: f64) -> Result<Ts<Events>, JsValue> {
        obj(&Events(self.0.inbound(frame, now)))
    }

    /// A fresh ULID (§12.9: timestamp-consistent with `now`).
    pub fn new_id(&mut self, now: f64) -> String {
        self.0.new_id(now)
    }
}

/// Re-issue this identity's delegation to its device with `dsip.messaging`, and `extra` when given (`dsip.record` for
/// a record-keeper, C§9), beside the capabilities it has (M§4.3, §7.4), signed by the identity key this browser
/// holds, for D-Delegation (30 days, the longest; §7.4 "Lifetime", 2.0, spec-gap 231): this is also how a device
/// renews its own delegation ([`crate::delegation_status`] says when). The identity JSON with the new delegation, or an error when the identity key is not here (a device enrolled
/// from a file holds only its own key).
pub fn redelegate(identity_json: &str, now: i64, extra: Option<&str>) -> Result<String, JsValue> {
    let mut id: Value = serde_json::from_str(identity_json).map_err(js)?;
    let controller = id["controller_seed_hex"].as_str().and_then(KeyPair::from_hex).ok_or_else(|| JsValue::from_str("no identity key on this device"))?;
    let old = Envelope::from_frame(id["delegation"].as_str().unwrap_or("")).map_err(|v| JsValue::from_str(&format!("{:?}", v.code)))?;
    let mut caps = dsip_core::delegation::capabilities(&old);
    for c in ["dsip.messaging"].into_iter().chain(extra) {
        if !caps.iter().any(|x| x == c) {
            caps.push(c.into());
        }
    }
    let caps_ref: Vec<&str> = caps.iter().map(String::as_str).collect();
    // §7.4: a delegation granting `dsip.messaging` names the device's MLS key; the device's key is in this JSON
    let device = crate::key_of(&id, "device_seed_hex")?;
    let identity = id["identity"].as_str().unwrap_or("").to_string();
    let kid = if identity.starts_with("did:web:") { format!("{identity}#key-1") } else { controller.kid() };
    let subject = if identity.starts_with("did:web:") { identity } else { controller.did() };
    let delegation = dsip_core::delegation::issue(&controller, &kid, &subject, &device.did(), &caps_ref, Some(&device.mls_public()), now - 60, dsip_core::delegation::longest_expiry(now - 60));
    id["delegation"] = json!(delegation.frame());
    Ok(id.to_string())
}
