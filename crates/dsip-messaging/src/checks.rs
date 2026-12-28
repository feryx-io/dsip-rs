//! Stateless checks on profile messages (M§5) and decrypted content objects (M§8, M§10–M§13).
//!
//! Spec: M§5.1 (delivery-envelope lifetimes, `MAX_MLS_BYTES`, the deposit budget `MAX_DEPOSIT_BYTES`), M§5.2 (the deposit class table),
//! M§5.5, M§4.4/M§16 (mailbox modes), M§8.1–M§8.4 (content objects, kind/purpose fallback,
//! reactions, blobs), M§10.2–M§10.3 (receipt shapes), M§11.1 (activity fallback), M§12.1 and
//! M§13.3 (personal-group-only objects), M§6.3 (conversation kind fallback).

use std::collections::BTreeSet;

use serde_json::{json, Value};

use dsip_core::ulid::Ulid;

use crate::schemas::schema_ok;

/// Maximum decoded size of an `mls`, `welcome`, `group_info`, `sealed` or `archive` value.
///
/// Spec: M§5.1.
pub const MAX_MLS_BYTES: usize = 131_072;
/// The deposit budget: the most the bulk values of one `deposit` may total, in bytes of UTF-8 as they stand in its
/// payload ([`deposit_bulk`]).
///
/// Spec: M§5.1 (2.0, spec-gap 227).
pub const MAX_DEPOSIT_BYTES: usize = 294_912;
/// The most `grants`, and the most `blobs`, one deposit carries (the deposit schema's `maxItems`).
///
/// Spec: M§5.1 (2.0, spec-gap 227).
pub const MAX_DEPOSIT_LIST: usize = 16;
/// Maximum `expires_at − issued_at` of every profile message.
///
/// Spec: M§5.1 — delivery envelopes, not records.
pub const MAX_LIFETIME_S: i64 = 60;
/// Maximum lifetime of an `ephemeral` deposit.
///
/// Spec: M§11.2.
pub const EPHEMERAL_LIFETIME_S: i64 = 10;
/// Tolerance between a content id's ULID timestamp and `sent_at`.
///
/// Spec: M§8.1 (the §20.6 consistency check applied to content).
pub const ULID_TOLERANCE_S: i64 = 300;
/// Maximum UTF-8 length of a reaction's text.
///
/// Spec: M§8.2.
pub const REACTION_MAX_BYTES: usize = 32;

/// Profile message types with schemas.
pub const MESSAGE_SCHEMAS: &[&str] =
    &["deposit", "accepted", "sync", "items", "key-packages", "key-package-fetch", "blob-put", "mailbox-config", "welcome-origin"];
/// Content object types with schemas.
pub const OBJECT_SCHEMAS: &[&str] =
    &["content", "receipt", "activity", "archive-key", "call-event", "archive-record", "recording-acceptance", "call-record", "profile-card", "group-record",
      "key-agreement-key", "delegation-renewal"];

/// Registry `dsip-deposit-class` (M§17).
pub const DEPOSIT_CLASSES: &[&str] = &["handshake", "application", "welcome", "group-info", "ephemeral", "archive", "introduction", "grant"];
/// Deposit classes carrying a signed core envelope for first contact, with a recipient and no group.
///
/// Spec: M§14.1. Impl (spec-gap 54).
pub const FIRST_CONTACT_CLASSES: &[&str] = &["introduction", "grant"];
/// Registry `dsip-content-kind` (M§17).
pub const CONTENT_KINDS: &[&str] = &["text", "audio", "video", "image", "file", "contact", "location", "device-event", "alarm-ack"];
/// Registry `dsip-content-purpose` (M§17).
pub const CONTENT_PURPOSES: &[&str] =
    &["message", "voice-message", "video-message", "voicemail", "attachment", "reaction", "callback-request"];
/// Registry `dsip-receipt-kind` (M§17).
pub const RECEIPT_KINDS: &[&str] = &["delivered", "read", "played"];
/// Registry `dsip-activity` (M§17).
pub const ACTIVITIES: &[&str] = &["typing", "recording-audio", "recording-video", "uploading"];
/// Registry `dsip-mailbox-mode` (M§17).
pub const MAILBOX_MODES: &[&str] = &["sync", "queue"];
/// Registry `dsip-conversation-kind` (M§17).
pub const CONVERSATION_KINDS: &[&str] = &["personal", "direct", "group"];

const DEPOSIT_BASE: &[&str] = &["dsip", "type", "id", "from", "to", "issued_at", "expires_at", "group", "class", "recipient"];
const SIZED_FIELDS: &[&str] = &["mls", "welcome", "group_info", "sealed", "archive"];

/// Class-specific (required, permitted) fields of a deposit.
///
/// Spec: M§5.2 class table.
fn deposit_fields(class: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match class {
        "handshake" => (&["mls"], &["mls", "seq", "welcome", "group_info", "ratchet_tree_blob", "grants", "origin"]),
        "application" => (&["mls"], &["mls", "seq", "blobs"]),
        // `seq`: the adding commit's, so the new member knows where it starts counting the group (spec-gap 83)
        "welcome" => (&["mls", "hub"], &["mls", "hub", "grants", "origin", "successor_of", "ratchet_tree_blob", "seq"]),
        "group-info" => (&["mls"], &["mls", "ratchet_tree_blob", "handover_seq"]),
        "ephemeral" => (&["sealed"], &["sealed"]),
        "introduction" | "grant" => (&["envelope"], &["envelope"]),
        _ => (&["archive", "akid", "ref_group", "ref_seq"], &["archive", "akid", "ref_group", "ref_seq"]),
    }
}

/// `{"verdict": "accept"}`.
pub fn accept() -> Value {
    json!({"verdict": "accept"})
}

/// An accept carrying an `effective` interpretation.
pub fn accept_effective(effective: Value) -> Value {
    json!({"verdict": "accept", "effective": effective})
}

/// A rejection with an implementation-neutral code and, when the profile assigns one, a reason token.
pub fn reject(code: &str, reason: Option<&str>) -> Value {
    match reason {
        Some(r) => json!({"verdict": "reject", "code": code, "reason": r}),
        None => json!({"verdict": "reject", "code": code}),
    }
}

/// Decoded length of unpadded base64url from its length alone (the alphabet is a schema check).
///
/// Impl: computed arithmetically so that decoders differing on non-canonical trailing bits
/// cannot disagree about the limit.
pub fn decoded_len(b64: &str) -> usize {
    b64.len() * 3 / 4
}

fn int(v: &Value, k: &str) -> i64 {
    v[k].as_i64().unwrap_or(0)
}

/// Schema plus stateless rules for a profile message payload.
///
/// Spec: M§5.1, M§5.2, M§5.5, M§4.4.
pub fn check_message(p: &Value) -> Value {
    let t = p["type"].as_str().unwrap_or("");
    if !MESSAGE_SCHEMAS.contains(&t) {
        return reject("unknown-type", None);
    }
    if !schema_ok(t, p) {
        return reject("schema-invalid", None);
    }
    if int(p, "expires_at") - int(p, "issued_at") > MAX_LIFETIME_S {
        return reject("lifetime-exceeded", None); // M§5.1
    }
    match t {
        "deposit" => check_deposit(p),
        "mailbox-config" if p.get("mode").is_some_and(|m| !MAILBOX_MODES.contains(&m.as_str().unwrap_or(""))) => {
            reject("mailbox-mode-unsupported", Some("mailbox.unsupported-mode"))
        }
        "key-packages"
            if p["key_packages"].as_array().is_none_or(Vec::is_empty) && p.get("last_resort").is_none() =>
        {
            reject("key-packages-empty", None) // M§5.5
        }
        _ => accept(),
    }
}

/// What a deposit counts against the deposit budget: the lengths, in bytes of UTF-8, of the string values of `mls`,
/// `welcome`, `group_info`, `sealed`, `archive`, `origin` and `envelope` and of each entry of `grants`, as they stand
/// in the payload `p`.
///
/// Spec: M§5.1 "The deposit budget" (2.0, spec-gap 227) — the measure is of text a hop copies unchanged, so every hop
/// computes the same number.
pub fn deposit_bulk(p: &Value) -> usize {
    let fields = SIZED_FIELDS.iter().chain(&["origin", "envelope"]).filter_map(|f| p[*f].as_str()).map(str::len).sum::<usize>();
    fields + p["grants"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::len).sum::<usize>()
}

fn check_deposit(p: &Value) -> Value {
    let class = p["class"].as_str().unwrap_or("");
    if !DEPOSIT_CLASSES.contains(&class) {
        // M§5.2: class is structural; an unknown class is refused, never ignored
        return reject("deposit-class-unsupported", Some("mailbox.unsupported-class"));
    }
    if class == "ephemeral" && int(p, "expires_at") - int(p, "issued_at") > EPHEMERAL_LIFETIME_S {
        return reject("lifetime-exceeded", None); // M§11.2
    }
    let keys: BTreeSet<&str> = p.as_object().map(|m| m.keys().map(String::as_str).collect()).unwrap_or_default();
    let (required, allowed) = deposit_fields(class);
    let missing = required.iter().any(|f| !keys.contains(f));
    let extra = keys.iter().any(|k| !DEPOSIT_BASE.contains(k) && !allowed.contains(k));
    if missing || extra {
        return reject("deposit-fields", None);
    }
    let first_contact = FIRST_CONTACT_CLASSES.contains(&class);
    if first_contact == keys.contains("group") || (first_contact && !keys.contains("recipient")) {
        return reject("deposit-fields", None); // spec-gap 54: first-contact deposits name a recipient and no group
    }
    if class == "introduction" && p["envelope"].as_str().is_some_and(|e| e.len() > dsip_core::profile_card::introduction_cap_compact(e)) {
        // §19.4: 4,096, or 16,384 for one that carries `sealed` and lists profile-card/1.0 (spec-gap 186)
        return reject("introduction-too-large", Some("transport.envelope-too-large"));
    }
    if SIZED_FIELDS.iter().any(|f| p[*f].as_str().is_some_and(|s| decoded_len(s) > MAX_MLS_BYTES)) {
        return reject("object-too-large", Some("mailbox.object-too-large")); // M§5.1
    }
    if deposit_bulk(p) > MAX_DEPOSIT_BYTES {
        // M§5.1 (2.0, spec-gap 227): what fits here fits at every hop
        return reject("deposit-too-large", Some("mailbox.object-too-large"));
    }
    accept()
}

/// Schema plus stateless rules for a decrypted content object in its group context.
///
/// Spec: M§8.1 (sender is the MLS leaf identity, conversation matches, ULID consistency,
/// unknown objects ignored), M§10, M§11.1, M§12.1, M§12.4, M§13.3.
pub fn check_object(o: &Value, ctx: &Value) -> Value {
    if !dsip_core::wire::holds_only_integers(o) {
        // §10.3 applies inside MLS plaintext too (M§8.1). `o` is parsed already: a device reads the plaintext with
        // `dsip_core::wire::parse_payload`, which judges its numbers as written
        return reject("payload-float", None);
    }
    let name = o["object"].as_str().unwrap_or("");
    // M§7.1 (2.0, spec-gap 225): nothing in a personal group is another identity's to send. Asked only when the
    // context names the device's own identity (`self`)
    let foreign = ctx["conversation_kind"] == "personal" && ctx.get("self").is_some_and(|me| ctx["leaf_identity"] != *me);
    if !OBJECT_SCHEMAS.contains(&name) {
        if foreign {
            return reject("personal-foreign-sender", None); // of the sender, whatever the object
        }
        return accept_effective(json!({"render": "ignore"}));
    }
    if !schema_ok(name, o) {
        return reject("schema-invalid", None);
    }
    if foreign {
        return reject("personal-foreign-sender", None);
    }
    if matches!(name, "content" | "receipt" | "activity" | "profile-card") {
        if o["sender"] != ctx["leaf_identity"] {
            return reject("sender-mismatch", None);
        }
        // spec-gap 52: an undisclosed read watermark travels in the personal group (M§10.5) and names the
        // conversation it describes, not the personal group's own
        let private_read = name == "receipt" && o["kind"] == "read" && ctx["conversation_kind"] == "personal";
        if o["conversation"] != ctx["conversation"] && !private_read {
            return reject("conversation-mismatch", None);
        }
    }
    if matches!(name, "content" | "receipt" | "profile-card") {
        let ts = Ulid::parse(o["id"].as_str().unwrap_or("")).map(|u| u.timestamp_s()).unwrap_or(i64::MIN / 2);
        if (ts - int(o, "sent_at")).abs() > ULID_TOLERANCE_S {
            return reject("ulid-sent-at-mismatch", None);
        }
    }
    if matches!(name, "archive-key" | "key-agreement-key" | "delegation-renewal" | "call-event" | "recording-acceptance" | "group-record")
        && ctx["conversation_kind"].as_str() != Some("personal")
    {
        // M§12.1, M§12.4 (spec-gap 251), M§12.3 (spec-gap 256), M§13.3, Recording Profile C§5, M§6.8 (spec-gap 220)
        return reject("personal-group-only", None);
    }
    match name {
        "call-record" => check_call_record(o, ctx),
        "profile-card" => check_profile_card(o, ctx),
        "content" => check_content(o, ctx),
        "receipt" => {
            let kind = o["kind"].as_str().unwrap_or("");
            if !RECEIPT_KINDS.contains(&kind) {
                return accept_effective(json!({"render": "ignore"}));
            }
            let ok = if kind == "read" {
                o.get("through").is_some() && o.get("targets").is_none()
            } else {
                o.get("targets").is_some() && o.get("through").is_none()
            };
            if ok {
                accept_effective(json!({"receipt": kind}))
            } else {
                reject("receipt-shape", None)
            }
        }
        "activity" => {
            let a = o["activity"].as_str().unwrap_or("");
            accept_effective(json!({"activity": if ACTIVITIES.contains(&a) { a } else { "active" }}))
        }
        _ => accept(),
    }
}

/// The sender's profile card as it is now, sent in the direct conversation with it: refused in any other conversation;
/// taken (`store: profile-card`, with the card's known members) only when the receiver holds a live grant from the
/// sender (`context.grant_from_sender`) and the card is one §19.4 does not ignore; otherwise ignored. Never rendered.
///
/// Spec: M§8.6 (spec-gap 193); core §19.4 "Receiving".
fn check_profile_card(o: &Value, ctx: &Value) -> Value {
    if ctx["conversation_kind"].as_str() != Some("direct") {
        return reject("direct-conversation-only", None);
    }
    // kept as the card of the grant held from the sender: without one there is nothing to keep it with
    let card = (ctx["grant_from_sender"] == true).then(|| dsip_core::profile_card::take_card(&o["profile"])).flatten();
    match card {
        Some(card) => accept_effective(json!({"render": "ignore", "store": "profile-card", "card": card})),
        None => accept_effective(json!({"render": "ignore"})),
    }
}

/// A leg's call record at the record-keeper: from the sender leaf's own device, in a direct conversation, with times
/// that never decrease and `answered_at` exactly on an answered leg.
///
/// Spec: Recording Profile C§9 (v0.13, spec-gap 121).
fn check_call_record(o: &Value, ctx: &Value) -> Value {
    if o["device"] != ctx["leaf_device"] {
        return reject("sender-mismatch", None);
    }
    if ctx["conversation_kind"].as_str() != Some("direct") {
        return reject("recorder-conversation-only", None);
    }
    let mut times = vec![int(o, "invited_at")];
    if o.get("answered_at").is_some() {
        times.push(int(o, "answered_at"));
    }
    times.push(int(o, "ended_at"));
    if o.get("answered_at").is_some() != (o["outcome"] == "answered") || times.windows(2).any(|w| w[0] > w[1]) {
        return reject("call-record-invalid", None);
    }
    accept_effective(json!({"render": "ignore", "store": "call-record"}))
}

fn kind_body(kind: &str) -> &'static [&'static str] {
    match kind {
        "text" => &["text"],
        "audio" | "video" => &["blob", "duration_ms"],
        "image" => &["blob"],
        "file" => &["blob", "name"],
        "contact" => &["did"],
        "device-event" => &["event"],        // v0.9, E§5
        "alarm-ack" => &["alarm", "state"], // v0.9, E§5
        _ => &["lat_e7", "lon_e7"],
    }
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Bool(b)) => *b,
        Some(_) => true,
    }
}

/// A string, and, with `nonempty`, not the empty one.
fn is_str(v: &Value, nonempty: bool) -> bool {
    v.as_str().is_some_and(|s| !nonempty || !s.is_empty())
}

/// Absent, or a string.
fn opt_str(o: &Value, f: &str) -> bool {
    o.get(f).is_none_or(Value::is_string)
}

/// A `device-event`'s `event`: `source` (non-empty `address`, string `basis`) unless `heartbeat` is present; an
/// `alarm`'s `resource`, non-empty `type`, `severity` (a string or null) and boolean `cleared`; `heartbeat.interval_s`
/// an integer ≥ 1; `raw` and `syslog_gap` objects. Members not named, and token values, are not checked.
///
/// Spec: E§5 Bodies (spec-gap 166).
fn device_event_body(e: &Value) -> bool {
    if !e.is_object() {
        return false;
    }
    if let Some(h) = e.get("heartbeat") {
        if !h["interval_s"].as_i64().is_some_and(|n| n >= 1) {
            return false;
        }
    }
    if e.get("source").is_some() || e.get("heartbeat").is_none() {
        let src = &e["source"];
        if !src.is_object() || !is_str(&src["address"], true) || !is_str(&src["basis"], false) {
            return false;
        }
    }
    if let Some(a) = e.get("alarm") {
        let severity_ok = a.get("severity").is_some_and(|s| s.is_null() || s.is_string());
        if !a.is_object() || !is_str(&a["resource"], false) || !is_str(&a["type"], true) || !severity_ok
            || !a["cleared"].is_boolean() || !opt_str(a, "qualifier") || !opt_str(a, "text")
        {
            return false;
        }
    }
    ["raw", "syslog_gap"].iter().all(|f| e.get(*f).is_none_or(Value::is_object))
}

/// An `alarm-ack`: the alarm's `resource`, non-empty `type` and optional string `qualifier`, and a string `state`. An
/// unknown state is accepted; the alarm list ignores it.
///
/// Spec: E§5 Bodies (spec-gap 166).
fn alarm_ack_body(o: &Value) -> bool {
    let a = &o["alarm"];
    a.is_object() && is_str(&a["resource"], false) && is_str(&a["type"], true) && opt_str(a, "qualifier") && o["state"].is_string()
}

fn check_content(o: &Value, ctx: &Value) -> Value {
    let kind = o["kind"].as_str().unwrap_or("");
    let purpose = o["purpose"].as_str().unwrap_or("");
    let eff_kind = if CONTENT_KINDS.contains(&kind) {
        if kind_body(kind).iter().any(|f| o.get(f).is_none()) {
            return reject("content-body", None);
        }
        if kind == "device-event" && !device_event_body(&o["event"]) || kind == "alarm-ack" && !alarm_ack_body(o) {
            return reject("content-body", None);
        }
        // E§2 (spec-gap 165): only a gateway, its delegation carrying dsip.events, raises alarms
        let caps = ctx["leaf_capabilities"].as_array();
        if kind == "device-event" && !caps.is_some_and(|c| c.iter().any(|x| x == "dsip.events")) {
            return reject("delegation-capability", None);
        }
        kind
    } else if o.get("blob").is_some() {
        "file" // M§8.2: unknown kind with a blob is offered as a file
    } else {
        "unsupported"
    };
    if purpose == "reaction" {
        let text_len = o["text"].as_str().map(str::len).unwrap_or(0);
        if kind != "text" || !truthy(o.get("reply_to")) || text_len > REACTION_MAX_BYTES {
            return reject("reaction-invalid", None);
        }
    }
    if purpose == "voicemail" && (!matches!(kind, "audio" | "video") || o.get("session").is_none()) {
        return reject("content-body", None); // M§13.2
    }
    let eff_purpose = if CONTENT_PURPOSES.contains(&purpose) { purpose } else { "message" };
    accept_effective(json!({"kind": eff_kind, "purpose": eff_purpose}))
}

/// What a GroupContextExtensions commit may change in `dsip_conversation`: `effective.moves_to` names a new hub DID
/// (null when the hub is the same, possibly at a new `uri`), `effective.hub` the hub members use from then on.
///
/// Spec: M§6.3 (`conversation` is stable), M§7.4. Impl (spec-gap 60): `kind` and `successor_of` are fixed too; a commit
/// changing any of the three is `conversation-immutable`.
pub fn check_conversation_update(before: &Value, after: &Value) -> Value {
    if !schema_ok("dsip-conversation", before) || !schema_ok("dsip-conversation", after) {
        return reject("schema-invalid", None);
    }
    if ["conversation", "kind", "successor_of"].iter().any(|k| before.get(*k) != after.get(*k)) {
        return reject("conversation-immutable", None);
    }
    let moved = before["hub"]["did"] != after["hub"]["did"];
    accept_effective(json!({"moves_to": if moved { after["hub"]["did"].clone() } else { Value::Null }, "hub": after["hub"]}))
}

/// What a member's device does with an identity's pending Remove proposals: `{"action": "commit" | "wait" | "left"}`
/// or `{"action": "ignore", "reason": "not-a-leave" | "not-own-leaves"}`. A leave proposes every leaf of the
/// proposer's identity; another member commits it, and the leaving identity's own devices treat it as left.
///
/// Spec: M§7.3 "Leaving" (v0.14, spec-gap 125); RFC 9420 §12.4 (no commit removes its committer).
pub fn leave_proposals(inp: &Value) -> Value {
    if inp["others"].as_u64().unwrap_or(0) > 0 {
        return json!({"action": "ignore", "reason": "not-a-leave"});
    }
    let who = &inp["proposer"]["identity"];
    let leaves: BTreeSet<&str> =
        inp["roster"].as_array().into_iter().flatten().filter(|r| &r["identity"] == who).filter_map(|r| r["device"].as_str()).collect();
    let mut removed = BTreeSet::new();
    for r in inp["removes"].as_array().into_iter().flatten() {
        match r["device"].as_str() {
            Some(d) if &r["identity"] == who && leaves.contains(d) => {
                removed.insert(d);
            }
            _ => return json!({"action": "ignore", "reason": "not-own-leaves"}),
        }
    }
    if removed != leaves {
        return json!({"action": "wait"});
    }
    if *who == inp["me"] {
        return json!({"action": "left"});
    }
    json!({"action": "commit"})
}

/// The roster rules every member checks on a commit the hub ordered, and the hub checks as defense in depth:
/// `committer` (an identity, empty when its leaf no longer authenticates), `roster [{identity, device}]` (the leaves
/// before the commit), `adds` and `removes` (`[{identity, device, delegation_valid?}]`).
///
/// Spec: M§7.3 — adding or removing devices of an identity is reserved to that identity's own devices, except that any
/// member MAY remove a leaf whose delegation no longer verifies; members MUST enforce it themselves. Impl
/// (spec-gap 126): another identity's leaves are removed all together or each lapsed, and a member does not merge a
/// commit that fails (as M§6.8, spec-gap 62).
pub fn check_roster_change(inp: &Value) -> Value {
    let me = &inp["committer"];
    let roster: Vec<&Value> = inp["roster"].as_array().into_iter().flatten().collect();
    if inp["adds"].as_array().into_iter().flatten().any(|a| a["identity"] != *me && roster.iter().any(|r| r["identity"] == a["identity"])) {
        return reject("roster-adds-other-devices", None);
    }
    let removes: Vec<&Value> = inp["removes"].as_array().into_iter().flatten().collect();
    for who in removes.iter().map(|r| &r["identity"]).filter(|w| *w != me) {
        let rs: Vec<&&Value> = removes.iter().filter(|r| r["identity"] == *who).collect();
        let whole = roster.iter().filter(|r| r["identity"] == *who).all(|r| rs.iter().any(|x| x["device"] == r["device"]));
        let lapsed = rs.iter().all(|r| r["delegation_valid"] == Value::Bool(false));
        if !(whole || lapsed) {
            return reject("roster-removes-part-of-identity", None);
        }
    }
    accept()
}

/// What an external commit may do, checked alike by the hub and every member.
///
/// Spec: M§6.8 — a device joins by external commit only into a group its identity is already in, or its own personal
/// group, removing that identity's stale leaves it replaces. Impl (spec-gap 62): the joiner is the identity and device
/// of the commit's own leaf; the commit adds exactly that device and removes only leaves of the joiner's identity.
pub fn check_external_join(inp: &Value) -> Value {
    let j = &inp["joiner"];
    let adds: Vec<(&Value, &Value)> = inp["adds"].as_array().into_iter().flatten().map(|a| (&a["identity"], &a["device"])).collect();
    if adds != [(&j["identity"], &j["device"])] {
        return reject("external-join-adds", None);
    }
    let member = inp["roster"].as_array().into_iter().flatten().any(|i| *i == j["identity"]);
    let own_personal = inp["kind"] == "personal" && inp["owner"] == j["identity"];
    if !(member || own_personal) {
        return reject("external-join-not-member", None);
    }
    if inp["removes"].as_array().into_iter().flatten().any(|r| r["identity"] != j["identity"]) {
        return reject("external-join-removes-other", None);
    }
    accept()
}

/// The GroupInfo a device may join from by external commit, checked before it builds one.
///
/// Spec: M§6.8 (spec-gap 220) — the reference is what the device already knows of the group: the state it holds
/// (`held`) or the `group-record` one of its identity's devices wrote to the personal group (`record`), whichever is
/// at the higher epoch (`held` on a tie). With no reference only the identity's personal group is joined. The
/// GroupInfo is the reference's group, conversation, kind and hub, at no lower an epoch; every leaf's delegation is
/// `valid` or `lapsed`; in a personal group every leaf is the device's own identity; the signer is a leaf of an
/// identity in the reference's roster. Accepted, it tells the hub whose `accepted` completes the join and the
/// identities that came (`added`) and went (`removed`) since the reference, rendered as roster changes (M§7.3).
pub fn check_external_join_from(inp: &Value) -> Value {
    let (gi, me) = (&inp["group_info"], &inp["identity"]);
    let (held, record) = (inp.get("held").filter(|v| v.is_object()), inp.get("record").filter(|v| v.is_object()));
    let reference = match (held, record) {
        (Some(h), Some(r)) => Some(if int(r, "epoch") > int(h, "epoch") { r } else { h }), // held on a tie
        (h, r) => h.or(r),
    };
    let leaves: Vec<&Value> = gi["leaves"].as_array().into_iter().flatten().collect();
    if reference.is_none() && gi["kind"] != "personal" {
        return reject("external-join-from-unknown-group", None);
    }
    if let Some(r) = reference {
        if gi["group"] != r["group"] {
            return reject("external-join-from-other-group", None);
        }
        if gi["conversation"] != r["conversation"] || gi["kind"] != r["kind"] {
            return reject("external-join-from-other-conversation", None);
        }
        if gi["hub"] != r["hub"] {
            return reject("external-join-from-other-hub", None);
        }
        if int(gi, "epoch") < int(r, "epoch") {
            return reject("external-join-from-older-epoch", None);
        }
    }
    // any value but these is `invalid`: a leaf the device cannot name is never passed over
    if leaves.iter().any(|l| !matches!(l["delegation"].as_str(), Some("valid" | "lapsed" | "unresolved"))) {
        return reject("external-join-from-unauthenticated-leaf", None);
    }
    if gi["kind"] == "personal" && leaves.iter().any(|l| l["identity"] != *me) {
        return reject("external-join-from-not-personal", None);
    }
    let own = [me.clone()];
    let before: &[Value] = match reference {
        Some(r) => r["roster"].as_array().map(Vec::as_slice).unwrap_or(&[]),
        None => &own,
    };
    if !leaves.iter().any(|l| l["device"] == gi["signer"] && before.contains(&l["identity"])) {
        return reject("external-join-from-unknown-signer", None);
    }
    if leaves.iter().any(|l| l["delegation"] == "unresolved") {
        return reject("external-join-from-unresolved-leaf", None); // 2.0, spec-gap 269: not from this one yet
    }
    let mut now: Vec<&Value> = Vec::new();
    for l in &leaves {
        if !now.contains(&&l["identity"]) {
            now.push(&l["identity"]);
        }
    }
    let added: Vec<&Value> = now.iter().copied().filter(|i| !before.contains(i)).collect();
    let removed: Vec<&Value> = before.iter().filter(|i| !now.contains(i)).collect();
    json!({"verdict": "accept", "hub": gi["hub"], "added": added, "removed": removed})
}

/// Whether a device answers an introduction that names a predecessor group with a grant of its own accord:
/// `identity` (the introduction's sender, verified), `successor_of` (from its sealed plaintext), `group?
/// {roster: [identity]}` (the group of that id this device holds, with its last roster), `vouched? [identity]`
/// (identities this device already granted for this predecessor) and `blocked? [identity]` (the owner's block list).
///
/// Spec: M§7.5 "The member's device vouches" (2.0, spec-gap 226) — in order: the sender is blocked
/// (`successor-blocked`); the device holds no group of that id (`successor-unknown-group`); the sender is not in the
/// last roster held for it (`successor-not-a-member`); the device already granted that identity for that predecessor
/// (`successor-already-vouched`); else `accept`. On any refusal the device gives nothing of its own accord and the
/// introduction is treated as any other from that sender (M§14.1).
pub fn check_successor_introduction(inp: &Value) -> Value {
    let who = &inp["identity"];
    let lists = |v: &Value| v.as_array().is_some_and(|a| a.contains(who));
    if lists(&inp["blocked"]) {
        return reject("successor-blocked", None);
    }
    let Some(group) = inp.get("group").filter(|g| !g.is_null()) else {
        return reject("successor-unknown-group", None);
    };
    if !lists(&group["roster"]) {
        return reject("successor-not-a-member", None);
    }
    if lists(&inp["vouched"]) {
        return reject("successor-already-vouched", None);
    }
    accept()
}

/// Whether a proposal may travel on its own: `proposer {identity, device}`, `type` (`remove`, `add`, `update`, `psk`,
/// `reinit`, `external-init`, `group-context-extensions`, or any other name) and `target? {identity, device}` (the leaf
/// a `remove` names).
///
/// Spec: M§6.5 rule 2, M§7.3 (2.0, spec-gap 224) — the one standalone proposal is a leave: a Remove of a leaf of the
/// proposer's own identity. Any other is `proposal-not-a-leave`: a hub refuses it `policy.blocked` and sequences
/// nothing, a member's device drops it and keeps no proposal from it. Only the identity is compared; whether the
/// target has a leaf is the removing commit's question ([`leave_proposals`]).
pub fn check_standalone_proposal(inp: &Value) -> Value {
    let target = inp["target"]["identity"].as_str();
    if inp["type"] != "remove" || target.is_none() || target != inp["proposer"]["identity"].as_str() {
        return reject("proposal-not-a-leave", None);
    }
    accept()
}

/// What makes a group an identity's personal group, asked of a Welcome, of a GroupInfo a device would join from and of
/// every commit in one: `identity` (this device's), `kind`, `via` (`welcome`, `group-info` or `commit`), `group`,
/// `leaves [{identity, device}]` (of the Welcome's or the GroupInfo's tree, or before the commit), `adds?` (a
/// commit's), `held?` (the group id of the personal group the device holds) and `successor_of?`.
///
/// Spec: M§7.1 "What makes a group the personal group" (2.0, spec-gap 225) — a group of another `kind` is not judged.
/// A leaf or an add of another identity is `personal-foreign-leaf`; a Welcome or GroupInfo of a group that is neither
/// the held personal group nor its successor (M§7.5) is `personal-second-group`. A refused Welcome or GroupInfo is
/// not joined and a refused commit is not merged.
pub fn check_personal_group(inp: &Value) -> Value {
    if inp["kind"] != "personal" {
        return accept();
    }
    let me = &inp["identity"];
    let list = |k: &str| inp[k].as_array().map(Vec::as_slice).unwrap_or(&[]);
    if list("leaves").iter().chain(list("adds")).any(|l| l["identity"] != *me) {
        return reject("personal-foreign-leaf", None);
    }
    let held = inp.get("held").filter(|h| !h.is_null());
    if let Some(held) = held {
        if matches!(inp["via"].as_str(), Some("welcome" | "group-info")) && inp["group"] != *held && inp.get("successor_of") != Some(held) {
            return reject("personal-second-group", None);
        }
    }
    accept()
}

/// Whether a group that says it is a direct conversation holds two identities at most: `kind`, `leaves [{identity,
/// device}]` (of a Welcome's or a GroupInfo's tree, or before a commit), and a commit's `adds?` and `removes?`, judged as
/// the commit leaves the group. A group of another `kind` is not judged.
///
/// Spec: M§7.2 "Two identities, and no third" (2.0, spec-gap 263) — `direct-third-identity`: the hub refuses the commit
/// `policy.blocked`, a member does not merge it, a device joins no such group.
pub fn check_direct_group(inp: &Value) -> Value {
    if inp["kind"] != "direct" {
        return accept();
    }
    let list = |k: &str| inp[k].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let gone = |l: &Value| list("removes").iter().any(|r| r["identity"] == l["identity"] && r["device"] == l["device"]);
    let who: std::collections::BTreeSet<&str> =
        list("leaves").iter().filter(|l| !gone(l)).chain(list("adds")).map(|l| l["identity"].as_str().unwrap_or("")).collect();
    if who.len() > 2 {
        return reject("direct-third-identity", None);
    }
    accept()
}

/// What a commit may carry: `proposals [{type, changes?}]`, `type` as for [`check_standalone_proposal`] and `changes` the
/// group extensions a `group-context-extensions` adds, removes or alters, by name; and `external?`.
///
/// Spec: M§6.5 rule 2 "What a commit carries is a closed list" (2.0, spec-gap 261) — a type the profile has no use for is
/// `commit-proposal-type`, a change of an extension other than `dsip-conversation` is `commit-context-extension`. The hub
/// refuses `policy.blocked`; a member does not judge an ordered commit by it.
pub fn check_commit_form(inp: &Value) -> Value {
    let proposals = inp["proposals"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let external = inp["external"] == true;
    let used = |t: &str| matches!(t, "add" | "remove" | "update" | "group-context-extensions") || (t == "external-init" && external);
    if proposals.iter().any(|p| !p["type"].as_str().is_some_and(used)) {
        return reject("commit-proposal-type", None);
    }
    let changes = proposals.iter().filter(|p| p["type"] == "group-context-extensions").flat_map(|p| p["changes"].as_array().into_iter().flatten());
    if changes.into_iter().any(|c| c != "dsip-conversation") {
        return reject("commit-context-extension", None);
    }
    accept()
}

/// Whether a device joins the group of a Welcome by its `leaves [{delegation}]`, each as [`leaf_delegation`] says it stands.
///
/// Spec: M§6.2 "The leaves of a Welcome" (2.0, spec-gap 265) — an `invalid` one is `welcome-unauthenticated-leaf`; a
/// `lapsed` one is in the group, unauthenticated. With no `invalid` one, an `unresolved` one is `welcome-leaf-unresolved`:
/// the Welcome is kept until the document is held (2.0, spec-gap 269).
pub fn check_welcome_leaves(inp: &Value) -> Value {
    let leaves = || inp["leaves"].as_array().into_iter().flatten();
    if leaves().any(|l| !matches!(l["delegation"].as_str(), Some("valid" | "lapsed" | "unresolved"))) {
        return reject("welcome-unauthenticated-leaf", None);
    }
    if leaves().any(|l| l["delegation"] == "unresolved") {
        return reject("welcome-leaf-unresolved", None);
    }
    accept()
}

/// How long a device keeps what needs a DID document it cannot have, seconds.
///
/// Spec: M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269), RECOMMENDED.
pub const DOCUMENT_WAIT_S: i64 = 86_400;

/// What becomes of the items kept for a DID document: `{then}`, from `since` (when the first was kept), `now`, `resolved`
/// (every document they wait for is held) and `max_wait_s?`. `process`; `wait`; or `judge`, without the document.
///
/// Spec: M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269).
pub fn document_wait(inp: &Value) -> Value {
    let waited = int(inp, "now").saturating_sub(int(inp, "since"));
    let then = if inp["resolved"] == json!(true) {
        "process"
    } else if waited < inp["max_wait_s"].as_i64().unwrap_or(DOCUMENT_WAIT_S) {
        "wait"
    } else {
        "judge"
    };
    json!({"then": then})
}

/// Which `group-record` of a group counts: of `records [{device, epoch}]`, each with the device that sent it, the one at
/// the highest epoch whose device is in `leaves [device]`, the personal group's now. `{record}`, `null` for none.
///
/// Spec: M§6.8 (2.0, spec-gap 264).
pub fn group_records(inp: &Value) -> Value {
    let there = |r: &&Value| inp["leaves"].as_array().is_some_and(|l| l.contains(&r["device"]));
    let mut best: Option<&Value> = None;
    for r in inp["records"].as_array().into_iter().flatten().filter(there) {
        if best.is_none_or(|b| r["epoch"].as_u64() > b["epoch"].as_u64()) {
            best = Some(r);
        }
    }
    json!({"record": best.map(|r| json!({"device": r["device"], "epoch": r["epoch"]}))})
}

/// Whether an item is of the form its class has: `at` (`hub`, or anything else for a member's device), `class`, `wire`
/// (`public` or `private`, the MLS wire format of the item's `mls`) and `content?` (`proposal`, `commit` or
/// `application`: what it holds, when the checker can read it).
///
/// Spec: M§6.4 (2.0, spec-gap 223) — a `handshake` item is a PublicMessage (`item-wire-form`) holding a proposal or a
/// commit (`item-content`); an `application` item is a PrivateMessage (`item-wire-form`) and, at a member, holds
/// application content (`item-content`): a hub cannot open one. Any other class is not tested. The hub refuses
/// `policy.blocked`; a member drops the item without processing it.
pub fn check_item_form(inp: &Value) -> Value {
    let (wire, content) = (inp["wire"].as_str(), inp["content"].as_str());
    match inp["class"].as_str() {
        Some("handshake") if wire != Some("public") => reject("item-wire-form", None),
        Some("handshake") if !matches!(content, Some("proposal" | "commit")) => reject("item-content", None),
        Some("application") if wire != Some("private") => reject("item-wire-form", None),
        Some("application") if inp["at"] != "hub" && content != Some("application") => reject("item-content", None),
        _ => accept(),
    }
}

/// Whose an application message is: `epoch` (the device's), `message_epoch`, `sender_index`, `leaves` (the tree now,
/// `{identity, device}` or `null` per index) and `previous_leaves?` (the tree of `epoch` − 1). Accepts with the
/// sender's `identity` and `device`.
///
/// Spec: M§6.5 rule 3 (2.0, spec-gap 223) — the sender is the leaf at the sender index in the tree of the message's own
/// epoch. A message of the epoch before is dropped when that tree is not held (`epoch-sender-tree-not-held`) and when
/// its sender's device has no leaf now (`epoch-sender-removed`); one of any other epoch is `stale-epoch`; an index
/// with no leaf is `epoch-sender-no-leaf`.
pub fn epoch_sender(inp: &Value) -> Value {
    let (Some(e), Some(me)) = (inp["epoch"].as_i64(), inp["message_epoch"].as_i64()) else { return reject("stale-epoch", None) };
    let now = inp["leaves"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let tree = if me == e {
        now
    } else if Some(me) == e.checked_sub(1) {
        match inp["previous_leaves"].as_array() {
            Some(t) => t.as_slice(),
            None => return reject("epoch-sender-tree-not-held", None),
        }
    } else {
        return reject("stale-epoch", None);
    };
    let leaf = inp["sender_index"].as_u64().and_then(|i| tree.get(usize::try_from(i).ok()?)).filter(|l| l.is_object());
    let Some(leaf) = leaf else { return reject("epoch-sender-no-leaf", None) };
    if me != e && !now.iter().any(|l| l.is_object() && l["device"] == leaf["device"] && l["identity"] == leaf["identity"]) {
        return reject("epoch-sender-removed", None);
    }
    json!({"verdict": "accept", "identity": leaf["identity"], "device": leaf["device"]})
}

/// Seconds after its delegation expired at which a member's device proposes a leaf's removal.
///
/// Spec: M§6.2 (2.0, spec-gap 222) — 7 days.
pub const LAPSED_LEAF_REMOVAL_S: i64 = 604_800;

/// The leaves a member commit brings and the leaf it is sent from, checked by the hub before it orders the commit
/// (`at: "hub"`) and by every member before it merges it (any other `at`): `sender {identity, device, delegation}` (the
/// committing leaf before the commit), `path?` (its new leaf, when the commit has an update path), `updates?
/// [{before {identity, device}, after {identity, device, delegation}}]`, `adds? [{identity, device, delegation}]` and
/// `removes?`. A `delegation` is `valid`, `lapsed` (signed by its subject for this device and key, no longer live) or,
/// `unresolved` (its subject's document is not held) or, for any other value, `invalid`.
///
/// Spec: M§6.2 "Leaves a commit brings, and the leaf it comes from" (2.0, spec-gap 222), M§7.3 — a leaf passes at the
/// hub when `valid`, at a member when `valid` or `lapsed` (members share no clock). The first that applies, each rule
/// over every leaf before the next: an add that does not pass (`commit-add-unauthenticated`); a path or an update of
/// another identity or device than the leaf it replaces (`commit-leaf-replaced`); a path or an update that does not
/// pass (`commit-leaf-unauthenticated`); an `invalid` sender (`commit-sender-unauthenticated`); at the hub, a `lapsed`
/// sender unless the commit has a path and no adds, removes or updates (`commit-sender-lapsed`): the renewal, late.
/// An `unresolved` leaf passes all of these, and a commit with one that nothing else refuses is
/// `commit-leaf-unresolved`: a member keeps it, and the hub refuses it for now (2.0, spec-gap 269).
/// Not for an external commit, which has no sender leaf ([`check_external_join`]).
pub fn check_commit_leaves(inp: &Value) -> Value {
    let hub = inp["at"] == "hub";
    let passes = |l: &Value| matches!(l["delegation"].as_str(), Some("valid" | "unresolved")) || (!hub && l["delegation"] == "lapsed");
    let list = |k: &str| inp[k].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let sender = &inp["sender"];
    if list("adds").iter().any(|a| !passes(a)) {
        return reject("commit-add-unauthenticated", None);
    }
    let path = inp.get("path").filter(|p| p.is_object());
    // every leaf that replaces one: the committer's own, then each Update's
    let replaced: Vec<(&Value, &Value)> =
        path.map(|p| (sender, p)).into_iter().chain(list("updates").iter().map(|u| (&u["before"], &u["after"]))).collect();
    if replaced.iter().any(|(before, after)| after["identity"] != before["identity"] || after["device"] != before["device"]) {
        return reject("commit-leaf-replaced", None);
    }
    if replaced.iter().any(|(_, after)| !passes(after)) {
        return reject("commit-leaf-unauthenticated", None);
    }
    if !matches!(sender["delegation"].as_str(), Some("valid" | "lapsed" | "unresolved")) {
        return reject("commit-sender-unauthenticated", None); // at the hub and at a member alike: no clock is involved
    }
    if hub && sender["delegation"] == "lapsed" {
        let renewal = path.is_some() && ["adds", "removes", "updates"].iter().all(|k| list(k).is_empty());
        if !renewal {
            return reject("commit-sender-lapsed", None);
        }
    }
    if list("adds").iter().chain(replaced.iter().map(|(_, after)| *after)).chain([sender]).any(|l| l["delegation"] == "unresolved") {
        return reject("commit-leaf-unresolved", None);
    }
    accept()
}

/// Whether a member's device proposes the removal of a leaf that is no longer live: `{propose}`, from `state` (`live`,
/// `expired`, `revoked` or `rotated`), for an expired leaf `expired_for_s`, and for one whose delegation is under a
/// key its subject retired `reason` and `rotated_for_s`.
///
/// Spec: M§6.2 (2.0, spec-gaps 222, 228) — a leaf of a revoked device (§7.5) is removed at once; one whose delegation
/// expired [`LAPSED_LEAF_REMOVAL_S`] ago or more SHOULD be. A leaf whose delegation is under a key its subject retired
/// is removed at once when the rotation's reason is `compromised` or `lost`, and otherwise as an expired one, counted
/// from the rotation. An expiry or a rotation of unknown age is not yet that old; any other reason, or none, counts.
pub fn lapsed_leaf(inp: &Value) -> Value {
    let aged = |k: &str| inp[k].as_i64().unwrap_or(0) >= LAPSED_LEAF_REMOVAL_S;
    let propose = match inp["state"].as_str() {
        Some("revoked") => true,
        Some("expired") => aged("expired_for_s"),
        Some("rotated") => matches!(inp["reason"].as_str(), Some("compromised" | "lost")) || aged("rotated_for_s"),
        _ => false,
    };
    json!({"propose": propose})
}

/// How a leaf's delegation stands: `{delegation}`, `valid`, `lapsed` or `invalid`, the value [`check_commit_leaves`]
/// and [`check_external_join_from`] take. From `binds` (the delegation is a valid compact envelope naming the leaf's
/// device, carrying `dsip.messaging`, its `mls_key` the leaf's signature key), `signed_by` (`current`: its signature
/// verifies under the key the subject's document names now; `retired`: under a key this device verified as the
/// subject's earlier and kept; `unresolved`: the subject's method has a document and this device does not hold it;
/// `unknown`: under neither), `expired` and `revoked`.
///
/// Spec: M§6.2 "How a delegation stands" (2.0, spec-gap 228) — the first that applies: `binds` not true → `invalid`;
/// `signed_by` `unresolved` → `unresolved`, whatever else is said (2.0, spec-gap 269);
/// `signed_by` neither `current` nor `retired` → `invalid`; `retired` → `lapsed`, whatever the rotation's reason;
/// `expired` or `revoked` → `lapsed`; else `valid`. `binds`, `expired` and `revoked` are true only as the JSON value
/// `true`.
pub fn leaf_delegation(inp: &Value) -> Value {
    let is = |k: &str| inp[k] == json!(true);
    let delegation = match inp["signed_by"].as_str() {
        _ if !is("binds") => "invalid",
        Some("unresolved") => "unresolved",
        Some("retired") => "lapsed",
        Some("current") if is("expired") || is("revoked") => "lapsed",
        Some("current") => "valid",
        _ => "invalid",
    };
    json!({"delegation": delegation})
}

/// Schema plus kind fallback for the `dsip_conversation` GroupContext extension.
///
/// Spec: M§6.3 — an unknown conversation kind is handled as `group`.
pub fn check_conversation_ext(ext: &Value) -> Value {
    if !schema_ok("dsip-conversation", ext) {
        return reject("schema-invalid", None);
    }
    let k = ext["kind"].as_str().unwrap_or("");
    accept_effective(json!({"kind": if CONVERSATION_KINDS.contains(&k) { k } else { "group" }}))
}
