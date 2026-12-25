//! A renewed delegation for another device of the same identity, in the personal group: when a device that holds the
//! identity's controller key sends one, and when the device it names takes it.
//!
//! Spec: M§12.3 "Renewing another device's delegation" (2.0, spec-gap 256), the pinned checks `delegation-renewal` and
//! `delegation-renewal-send`; §7.4 "Lifetime".

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use dsip_core::delegation::{capabilities, mls_key, renewal_due_at, times, verify_delegation_at, MESSAGING_CAPABILITY};
use dsip_core::did::KeyRecords;
use dsip_core::envelope::{Context, Envelope};
use dsip_core::verdict::Verdict;

use crate::checks::reject;

/// The code of a renewal that only the clock keeps from being taken.
///
/// Spec: M§12.3 "Receiving" (2.0, spec-gap 256) — it MUST be kept and looked at again once its `issued_at` has come.
pub const NOT_YET: &str = "renewal-not-yet";

/// The times of a delegation, and, for a renewal this device sent or saw a sibling send, whether it counts.
///
/// Spec: M§12.3 "Once" (2.0, spec-gap 256).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sent {
    /// When it was issued.
    pub issued_at: i64,
    /// When it ends.
    pub expires_at: i64,
    /// The device it is for refuses it, for another reason than its time ([`NOT_YET`]).
    #[serde(default)]
    pub refused: bool,
    /// The epoch of the personal group it was sent in, when that is known.
    #[serde(default)]
    pub epoch: Option<u64>,
}

impl Sent {
    /// The times of `delegation`, unverified; `None` when they cannot be read.
    pub fn of(delegation: &Envelope) -> Option<Sent> {
        times(delegation).map(|(issued_at, expires_at)| Sent { issued_at, expires_at, refused: false, epoch: None })
    }
}

/// Whether a leaf's delegation is at least half through its lifetime.
///
/// Spec: M§12.3 "When" (2.0, spec-gap 256).
pub fn is_due(leaf: Sent, now: i64) -> bool {
    now >= renewal_due_at(leaf.issued_at, leaf.expires_at)
}

/// Whether a renewal newer than the leaf's delegation has been sent, has not run out, and is one its device takes while
/// that delegation lasts: one issued at or after its end, by a clock far ahead, comes too late, and one sent in an epoch
/// before `joined`, the first the device can read, never comes.
///
/// Spec: M§12.3 "Once" (2.0, spec-gap 256).
fn one_waits(leaf: Sent, joined: Option<u64>, sent: &[Sent], now: i64) -> bool {
    let unread = |s: &Sent| s.epoch.zip(joined).is_some_and(|(epoch, joined)| epoch < joined);
    sent.iter().any(|s| !s.refused && !unread(s) && s.issued_at > leaf.issued_at && s.issued_at < leaf.expires_at && now < s.expires_at)
}

/// Whether a device that holds the controller key sends a renewal for the device of a leaf whose delegation stands as
/// `delegation` says (`valid`, `lapsed` or `invalid`, the pinned `leaf-delegation`'s answer). `joined` is the epoch that
/// began when that device, or the one that asks, last joined the group, the later of the two; `None` when neither is known.
///
/// Spec: M§12.3 "When", "Once" (2.0, spec-gap 256) — the pinned `delegation-renewal-send`: none for a leaf that is
/// lapsed, revoked or invalid.
pub fn may_send(delegation: &str, leaf: Sent, joined: Option<u64>, sent: &[Sent], now: i64) -> bool {
    delegation == "valid" && is_due(leaf, now) && !one_waits(leaf, joined, sent, now)
}

/// Whether `offered` may take the place of `held`, going by their payloads alone: the same `mls_key`, at least the
/// capabilities, a greater `issued_at`; else the code that says why not. Neither is verified here.
///
/// Spec: M§12.3 "Receiving" (2.0, spec-gap 256).
pub fn follows(held: &Envelope, offered: &Envelope) -> Result<(), &'static str> {
    if mls_key(held) != mls_key(offered) {
        return Err("renewal-key-mismatch");
    }
    let has = capabilities(offered);
    if capabilities(held).iter().any(|c| !has.contains(c)) {
        return Err("renewal-capability");
    }
    // Impl: a held delegation whose times cannot be read is older than any
    match (times(held), times(offered)) {
        (Some((held, _)), Some((new, _))) if new <= held => Err("renewal-not-newer"),
        _ => Ok(()),
    }
}

/// Whether `device` of `identity`, which holds `held`, takes `offered` in its place at `ctx.now`: the times of `offered`,
/// or the code it is refused with. [`NOT_YET`] alone means that the device keeps it and asks again at its `issued_at`.
///
/// Spec: M§12.3 "Receiving" (2.0, spec-gap 256), the pinned `delegation-renewal` — `offered` verifies as a leaf's
/// delegation does (M§6.2), judged at the later of `ctx.now` and its `issued_at`; then it follows `held` ([`follows`]),
/// which was verified when it was taken; last, its `issued_at` is not ahead of the clock.
pub fn check(identity: &str, device: &str, held: &Envelope, offered: &Envelope, ctx: &Context) -> Result<Sent, &'static str> {
    let offer = Sent::of(offered);
    let at = offer.map_or(ctx.now, |s| s.issued_at.max(ctx.now));
    if let Some(code) = leaf_code(&verify_delegation_at(offered, identity, device, MESSAGING_CAPABILITY, ctx, &KeyRecords::new(), at)) {
        return Err(code);
    }
    follows(held, offered)?;
    match offer {
        Some(s) if s.issued_at > ctx.now => Err(NOT_YET),
        Some(s) => Ok(s),
        None => Err("delegation-invalid"),
    }
}

/// `offered`, a renewal sent for `device`, as [`may_send`] takes it: whether the device refuses it for good is judged
/// against `leaf`, the delegation its leaf carries. `None` when its times cannot be read.
///
/// Spec: M§12.3 "Once" (2.0, spec-gap 256) — a renewal the device would not take is waited for in vain and does not
/// count; one whose time has not come does.
pub fn sent(identity: &str, device: &str, leaf: &Envelope, offered: &Envelope, ctx: &Context) -> Option<Sent> {
    let refused = check(identity, device, leaf, offered, ctx).is_err_and(|code| code != NOT_YET);
    Sent::of(offered).map(|s| Sent { refused, ..s })
}

/// The code a delegation that does not verify gives as a leaf's (`mls-credential`); `None` when it verifies.
///
/// Spec: M§6.2.
pub(crate) fn leaf_code(v: &Verdict) -> Option<&'static str> {
    Some(match serde_json::to_value(v.code.as_ref()?).ok().as_ref().and_then(Value::as_str) {
        Some("delegation-capability") => "delegation-capability",
        Some("delegation-expired") => "delegation-expired",
        Some("delegation-revoked") => "delegation-revoked",
        _ => "delegation-invalid",
    })
}

/// The object that carries `delegation` to the personal group.
///
/// Spec: M§8.1, M§12.3 (2.0, spec-gap 256).
pub fn object(delegation: &Envelope) -> Value {
    json!({"object": "delegation-renewal", "delegation": delegation})
}

/// The delegation a `delegation-renewal` object carries, unverified; `None` when it is no envelope object.
pub fn delegation_of(object: &Value) -> Option<Envelope> {
    Envelope::from_value(&object["delegation"]).ok()
}

/// Run `delegation-renewal` or `delegation-renewal-send`; `None` for any other check.
///
/// Spec: none (infrastructure) — the vector shape of the two checks (`impl/vectors/README.md`).
pub(crate) fn run_check(name: &str, v: &Value) -> Option<Value> {
    let inp = &v["input"];
    match name {
        "delegation-renewal" => {
            let resolver = Context::resolver_from_vector(&v["context"]);
            let ctx = Context::from_vector(&v["context"], &resolver);
            let (Ok(held), Ok(offered)) = (Envelope::from_value(&inp["held"]), Envelope::from_value(&inp["offered"])) else {
                return Some(json!({"error": "held and offered are envelope objects"}));
            };
            let answer = check(inp["identity"].as_str().unwrap_or(""), inp["device"].as_str().unwrap_or(""), &held, &offered, &ctx);
            Some(match answer {
                Ok(s) => json!({"verdict": "accept", "issued_at": s.issued_at, "expires_at": s.expires_at}),
                Err(code) => reject(code, None),
            })
        }
        "delegation-renewal-send" => {
            let sent: Vec<Sent> = serde_json::from_value(inp.get("sent").cloned().unwrap_or(json!([]))).unwrap_or_default();
            let leaf: Option<Sent> = serde_json::from_value(inp["leaf"].clone()).ok();
            let now = v["context"]["now"].as_i64().unwrap_or(0);
            let send = leaf.is_some_and(|l| may_send(inp["leaf"]["delegation"].as_str().unwrap_or(""), l, inp["leaf"]["joined"].as_u64(), &sent, now));
            Some(json!({"verdict": "accept", "send": send}))
        }
        _ => None,
    }
}
