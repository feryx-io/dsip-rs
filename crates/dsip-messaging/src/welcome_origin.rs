//! `welcome-origin`: the adder device's proof for a Welcome it made, which a hub forwards with the welcome.
//!
//! Spec: M§14.2, M§5.2 — the device that commits an add signs a `welcome-origin` naming the group and the SHA-256
//! of the Welcome's bytes, and deposits it compact in `origin` beside `welcome`; the hub copies it unchanged onto
//! the `welcome` it forwards, and the new member's mailbox verifies it as a credential.
//! Impl (spec-gap 208): 1.0 carried the adder's whole `handshake` deposit here, which no longer fits an envelope.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use dsip_core::b64;
use dsip_core::delegation::{check_binding_for, Candidates};
use dsip_core::envelope::{self, Context, Envelope};
use dsip_core::keys::KeyPair;

use crate::checks::{accept, reject};
use crate::schemas::schema_ok;
use crate::wire;

/// Lifetime of a `welcome-origin` on the wire (M§5.1: a profile message is valid for at most 60 s). A mailbox
/// does not judge an origin by it (M§14.2).
const TTL_S: i64 = 30;

/// Lowercase hex SHA-256 of a Welcome's bytes.
///
/// Spec: M§14.2 (`welcome_sha256`).
pub fn welcome_sha256(welcome: &[u8]) -> String {
    hex::encode(Sha256::digest(welcome))
}

/// Sign the `welcome-origin` for `welcome`, as the device `key` acting for `identity`, presenting `delegations`.
/// Returns the compact form a deposit carries in `origin`.
///
/// Spec: M§14.2 — `from` is the device, `on_behalf_of` the adder identity, `to` the hub.
pub fn sign(key: &KeyPair, delegations: Vec<Envelope>, identity: &str, hub: &str, group: &str, welcome: &[u8], now: i64) -> String {
    let fields = json!({"on_behalf_of": identity, "group": group, "welcome_sha256": welcome_sha256(welcome)});
    let e = wire::message_delegated(key, delegations, "welcome-origin", hub, now, TTL_S, fields);
    format!("{}.{}.{}", e.protected, e.payload, e.signature)
}

/// What a verified origin proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The adder identity: the origin's `on_behalf_of`.
    pub identity: String,
    /// The adder device: the origin's `from`.
    pub device: String,
    /// The origin's `issued_at`, whose age the mailbox bounds against the hub deposit (M§14.2, spec-gap 118).
    pub issued_at: i64,
}

/// Verify a hub-forwarded welcome's `origin` for that welcome's `group` and `mls`.
///
/// Spec: M§14.2 — verified as a credential: the envelope pipeline through the binding of its signer (stages 2 to 7,
/// the key bound to `from` and `from` to `on_behalf_of` as for a `hello`, by a delegation for `dsip.messaging`), with
/// no replay window and no expiry; then
/// a `welcome-origin` for this group, for this Welcome. The errors are the vector codes `origin-invalid`,
/// `origin-group` and `origin-welcome`, checked in that order; a mailbox refuses each with `policy.blocked`.
pub fn verify(origin: &str, group: &str, mls: &str, ctx: &Context) -> Result<Origin, &'static str> {
    const INVALID: &str = "origin-invalid";
    let env = Envelope::from_compact(origin).ok_or(INVALID)?;
    let ver = envelope::verify_raw(&env, ctx, true).map_err(|_| INVALID)?;
    let p = &ver.payload;
    if p["type"] != "welcome-origin" || !schema_ok("welcome-origin", p) {
        return Err(INVALID);
    }
    let (from, identity) = (p["from"].as_str().ok_or(INVALID)?, p["on_behalf_of"].as_str().ok_or(INVALID)?);
    // §7.2: the key records the origin presents also serve the delegations checked for it
    let carried = ver.header.key_records();
    let candidates = Candidates { held: &ctx.delegations, header: &ver.header.delegations, beside: &[], carried: &carried, now: ctx.now, shown: &[] };
    // M§6.2: the adder is an MLS member, so the delegation that binds its device is one for messaging
    let bound = |subject: &str, device: &str| check_binding_for(subject, device, "dsip.messaging", &candidates, ctx).ok();
    if !bound(from, &ver.signer_did) || !bound(identity, from) {
        return Err(INVALID);
    }
    if p["group"] != group {
        return Err("origin-group");
    }
    // an `mls` that is not base64url decodes to no bytes, so it is no Welcome an origin could name
    if b64::decode(mls).map(|w| welcome_sha256(&w)).as_deref() != p["welcome_sha256"].as_str() {
        return Err("origin-welcome");
    }
    Ok(Origin { identity: identity.to_string(), device: from.to_string(), issued_at: p["issued_at"].as_i64().ok_or(INVALID)? })
}

/// The `welcome-origin` vector check (kind `messaging`).
///
/// Spec: none (infrastructure) — runs [`verify`] on a vector's input.
pub fn run_check(v: &Value) -> Value {
    let inp = &v["input"];
    let resolver = Context::resolver_from_vector(&v["context"]);
    let ctx = Context::from_vector(&v["context"], &resolver);
    let s = |k: &str| inp[k].as_str().unwrap_or("");
    match inp["origin"].as_str().ok_or("origin-invalid").and_then(|o| verify(o, s("group"), s("mls"), &ctx)) {
        Ok(o) => {
            let mut out = accept();
            out["identity"] = json!(o.identity);
            out["device"] = json!(o.device);
            out["issued_at"] = json!(o.issued_at);
            out
        }
        Err(code) => reject(code, None),
    }
}
