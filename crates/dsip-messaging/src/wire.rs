//! Building the profile's envelopes.
//!
//! Spec: M§5 (every profile message is a DSIP-JOSE envelope whose `dsip` block names
//! `messaging/2.0`, with the device or service key as signer and a lifetime inside M§5.1's bound),
//! §10.2 (signature over the payload bytes), §13.2 (`hello`).

use serde_json::{json, Value};

use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;

/// Profile identifier (M§1).
pub const PROFILE: &str = "messaging/2.0";
/// Lifetime of a profile envelope, seconds (M§5.1: ≤ 60).
pub const TTL_S: i64 = 30;
/// Lifetime of an `ephemeral` deposit, seconds (M§11.2: ≤ 10).
pub const EPHEMERAL_TTL_S: i64 = 10;

/// The `dsip` version block of a profile message.
pub fn version_block() -> Value {
    json!({"core": "2.0", "min_core": "2.0", "profiles": [PROFILE], "extensions": [], "critical": []})
}

/// A fresh ULID for `now` (seconds).
pub fn new_id(now: i64) -> String {
    Ulid::generate_at(now.max(0) as u64 * 1000).as_str().to_string()
}

/// Build and sign a profile payload: `{dsip, type, id, from, to, …fields, issued_at, expires_at}`.
pub fn message(key: &KeyPair, msg_type: &str, to: &str, now: i64, ttl: i64, fields: Value) -> Envelope {
    message_delegated(key, vec![], msg_type, to, now, ttl, fields)
}

/// [`message`] with delegations in the protected header, for a receiver that does not hold them —
/// a hub reached through the device's own mailbox (M§5.1).
pub fn message_delegated(
    key: &KeyPair,
    delegations: Vec<Envelope>,
    msg_type: &str,
    to: &str,
    now: i64,
    ttl: i64,
    fields: Value,
) -> Envelope {
    let mut p = json!({"dsip": version_block(), "type": msg_type, "id": new_id(now), "from": key.did(), "to": to});
    for (k, v) in fields.as_object().into_iter().flatten() {
        p[k.as_str()] = v.clone();
    }
    p["issued_at"] = json!(now);
    p["expires_at"] = json!(now + ttl);
    dsip_core::envelope::sign_bytes(&dsip_core::envelope::encode_payload(&p), key, &key.kid(), delegations)
}

/// The decoded payload of an envelope.
pub fn payload_of(env: &Envelope) -> Option<Value> {
    serde_json::from_slice(&dsip_core::b64::decode(&env.payload)?).ok()
}

/// The payload of an envelope of another party's that is acted on before, or without, the pipeline (an answer read on a
/// connection to the service that gave it): `None` also for one the payload parse refuses.
///
/// Spec: §10.3 (2.0, spec-gap 247).
pub fn read_payload(env: &Envelope) -> Option<Value> {
    dsip_core::wire::parse_payload(&dsip_core::b64::decode(&env.payload)?, false).ok()
}

/// A signed `accepted` (M§5.3): the service's claim that it took responsibility.
pub fn accepted(key: &KeyPair, to: &str, now: i64, in_reply_to: &str, extra: Value) -> Envelope {
    let mut fields = json!({"in_reply_to": in_reply_to});
    for (k, v) in extra.as_object().into_iter().flatten() {
        fields[k.as_str()] = v.clone();
    }
    message(key, "accepted", to, now, TTL_S, fields)
}

/// A signed `error` carrying a reason token (M§16).
pub fn error(key: &KeyPair, to: &str, now: i64, in_reply_to: Option<&str>, reason: &str, detail: Option<&str>) -> Envelope {
    let mut fields = json!({"reason": reason});
    if let Some(id) = in_reply_to {
        fields["in_reply_to"] = json!(id);
    }
    if let Some(d) = detail {
        fields["detail"] = json!(d);
    }
    message(key, "error", to, now, TTL_S, fields)
}

/// The service's `hello` answering a client's (§13.2, M§4.3).
pub fn service_hello(key: &KeyPair, to_hello_id: &str, now: i64, capabilities: Value) -> Envelope {
    let p = json!({
        "dsip": {"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []},
        "type": "hello", "id": new_id(now), "from": key.did(), "in_reply_to": to_hello_id,
        "capabilities": capabilities, "issued_at": now, "expires_at": now + TTL_S});
    sign(&p, key, &key.kid())
}

/// The `capabilities.mailbox` object a mailbox advertises (M§4.3).
pub fn mailbox_capabilities(hub: bool, blob_endpoint: &str, max_blob_bytes: i64) -> Value {
    json!({
        "max_envelope_bytes": dsip_core::WS_MAX_ENVELOPE_BYTES,
        "store_and_forward": true,
        // §19.4 (profile-card/1.0): this mailbox takes the larger introductions
        "introduction_max_bytes": dsip_core::profile_card::INTRODUCTION_CARD_MAX_BYTES,
        "mailbox": {
            "profiles": [PROFILE],
            "modes": ["sync", "queue"],
            "hub": hub,
            "ciphersuites": [crate::MLS_CIPHERSUITE],
            "max_mls_bytes": crate::checks::MAX_MLS_BYTES,
            "mls_retention_s": 2_592_000,
            "blob_endpoint": blob_endpoint,
            "max_blob_bytes": max_blob_bytes,
        }
    })
}

/// The time a release waiting for the client's identity takes effect, as the mailbox's `hello` says it in its
/// `capabilities` (`mailbox.release_at`): `None` when no release waits.
///
/// Spec: M§4.3 (2.0, spec-gap 237) — integer seconds.
pub fn release_at(capabilities: &Value) -> Option<i64> {
    capabilities["mailbox"]["release_at"].as_i64()
}

/// A `deposit` (M§5.2).
pub fn deposit(key: &KeyPair, to: &str, now: i64, group: &str, class: &str, fields: Value) -> Envelope {
    deposit_delegated(key, vec![], to, now, group, class, fields)
}

/// A `deposit` carrying the device's delegation in its header, as a hub reached by forwarding needs it
/// (M§5.1, M§5.2).
pub fn deposit_delegated(
    key: &KeyPair,
    delegations: Vec<Envelope>,
    to: &str,
    now: i64,
    group: &str,
    class: &str,
    fields: Value,
) -> Envelope {
    let mut f = json!({"group": group, "class": class});
    for (k, v) in fields.as_object().into_iter().flatten() {
        f[k.as_str()] = v.clone();
    }
    let ttl = if class == "ephemeral" { EPHEMERAL_TTL_S } else { TTL_S };
    message_delegated(key, delegations, "deposit", to, now, ttl, f)
}

/// An `items` response or live push (M§5.4).
pub fn items(key: &KeyPair, to: &str, now: i64, in_reply_to: Option<&str>, items: Vec<Value>, next: Value) -> Envelope {
    let mut fields = json!({"items": items, "next": next});
    if let Some(id) = in_reply_to {
        fields["in_reply_to"] = json!(id);
    }
    message(key, "items", to, now, TTL_S, fields)
}

/// Whether a stored item's members keep the lengths of M§5.1, by the schema of `items`; one stored before they applied may
/// not.
///
/// Spec: M§5.1 "The other members have lengths too", M§5.4 (2.0, spec-gap 258).
/// Impl: only those members are judged, with the rest of the item as it is: an item the schema refuses for another reason
/// was sent before and still is.
pub fn within_limits(item: &Value) -> bool {
    let long = |v: &Value, max: usize| v.as_str().is_some_and(|s| s.len() > max);
    let uri_bad = |v: &Value| v.as_str().is_some_and(|s| s.len() > MAX_URI_CHARS || !s.bytes().all(is_uri_byte));
    let blobs = item["blobs"].as_array().into_iter().flatten();
    !(long(&item["group"], MAX_GROUP_CHARS)
        || long(&item["source"], MAX_DID_CHARS)
        || long(&item["recipient"], MAX_DID_CHARS)
        || uri_bad(&item["ratchet_tree_blob"]["uri"])
        || uri_bad(&item["hub"]["uri"])
        || long(&item["hub"]["did"], MAX_DID_CHARS)
        || blobs.into_iter().any(|b| uri_bad(&b["uri"])))
}

/// Whether the binding can carry `env`, a deposit made here for another mailbox, and that mailbox take it: its frame fits
/// the cap and it is what the schema of `deposit` allows.
///
/// Spec: M§6.5 rule 5, M§5.1 (2.0, spec-gap 258), §13.2 (524,288 bytes).
pub fn deliverable(env: &Envelope) -> bool {
    env.frame().len() <= dsip_core::WS_MAX_ENVELOPE_BYTES && payload_of(env).is_some_and(|p| crate::schemas::schema_ok("deposit", &p))
}

/// The most characters of a URI in a message of this profile (M§5.1; 2.0, spec-gap 258).
pub const MAX_URI_CHARS: usize = 2_048;
/// The most characters of a DID in a message of this profile (M§5.1; 2.0, spec-gap 258).
pub const MAX_DID_CHARS: usize = 2_048;
/// The most characters of a group id (M§5.1; 2.0, spec-gap 258).
pub const MAX_GROUP_CHARS: usize = 128;

/// Whether RFC 3986 allows the character in a URI (unreserved, reserved, or the `%` of an encoded one).
fn is_uri_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b)
}

/// The `items` envelope `build` makes of the longest prefix of `items` whose frame fits the `ws/2.0` cap, `next` the
/// last cursor it carries when any are left out (`next` as the page had it otherwise). The page the mailbox machine
/// chose bounds the count (`limit`); this bounds the bytes, which the machine does not see. A device follows `next`
/// with another sync, as it does for a page `limit` cut short. Found on a phone whose 54 items (44,756 bytes, about 80 KB as one frame) were sent as one page: it refused the
/// frame, reconnected and synced from the start again, every second.
///
/// Spec: M§5.4 ("A mailbox MUST paginate so every `items` envelope fits the transport cap"), §13.2 (524,288 bytes).
/// Impl: the prefix is found by measuring the signed frame (a binary search over the prefix's length), not estimated
/// from the items' sizes. The mailbox machine pages by count; this is the paging by bytes the `items-pages` vectors test
/// (spec-gap 180). An item that fits no envelope by itself, or that breaks the lengths of M§5.1 ([`within_limits`]), is left
/// out and the page goes on with the next (2.0, spec-gap 258): no page with it could be read.
pub fn fit_items(items: Vec<Value>, next: Value, build: impl Fn(Vec<Value>, Value) -> Envelope) -> Envelope {
    let mut items: Vec<Value> = items.into_iter().filter(within_limits).collect();
    let fits = |env: &Envelope| env.frame().len() <= dsip_core::WS_MAX_ENVELOPE_BYTES;
    loop {
        let whole = build(items.clone(), next.clone());
        if items.is_empty() || fits(&whole) {
            return whole;
        }
        if fits(&build(items[..1].to_vec(), items[0]["cursor"].clone())) {
            break;
        }
        items.remove(0);
    }
    let page = |k: usize| build(items[..k].to_vec(), items[k - 1]["cursor"].clone());
    // the first item fits and all of them do not: the longest k in 1..items.len() that fits
    let (mut lo, mut hi) = (1, items.len() - 1);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if fits(&page(mid)) { lo = mid } else { hi = mid - 1 }
    }
    page(lo)
}
