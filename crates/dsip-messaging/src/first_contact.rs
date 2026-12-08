//! First contact for messaging: sealed introductions (HPKE) and how introductions and grants reach a mailbox.
//!
//! Spec: M§6.9 (HPKE base mode, X-Wing / HKDF-SHA256 / AES-256-GCM; the recipient key is the identity's X-Wing key
//! agreement key, core §7.3),
//! M§14.1 (`sealed` replaces `purpose`, `info` = `"dsip sealed introduction v1"`, AAD `id ‖ 0 ‖ from ‖ 0 ‖ to`,
//! never both — [`check_introduction`], [`seal_introduction`], [`open_sealed_introduction`]), core §19.4
//! (and its extension `profile-card/1.0`: a card beside the sealed purpose, a grant's `profile`, and whether one may
//! be sent — [`seal_introduction_with_card`], [`seal_grant_profile`], [`open_grant_profile`], [`profile_card_send`]).
//!
//! Impl: the HPKE is `dsip_core::hpke` (single-shot base mode, sequence 0), anchored by
//! `messaging/hpke-open-xwing-known-answer`. Introductions and grants for messaging identities travel as mailbox
//! deposits (spec-gap 54, [`crate::mailbox`]); an identity's devices hold its key agreement seed (spec-gap 55).

use serde_json::{json, Value};

pub use dsip_core::hpke::{fresh_eseed, hpke_open, hpke_seal, xwing_public};

use dsip_core::profile_card::{lists_profile_card, take_card, PROFILE_CARD_EXT};

use crate::checks::{accept_effective, reject};

/// The only sealing algorithm of 2.0.
///
/// Spec: M§6.9, M§14.1.
pub const SEALED_ALG: &str = dsip_core::hpke::ALG;
/// HPKE `info` for sealed introductions.
///
/// Spec: M§14.1.
pub const SEALED_INFO: &[u8] = b"dsip sealed introduction v1";
/// `purpose` length bound, in characters.
///
/// Spec: §19.4.
pub const PURPOSE_MAX_CHARS: usize = 280;


/// The AAD binding a sealed body to its introduction: `id ‖ 0x00 ‖ from ‖ 0x00 ‖ to`.
///
/// Spec: M§14.1.
pub fn sealed_aad(p: &Value) -> Vec<u8> {
    let s = |k: &str| p[k].as_str().unwrap_or("").as_bytes().to_vec();
    [s("id"), vec![0], s("from"), vec![0], s("to")].concat()
}

/// An introduction under the profile: the core §19.4 shape plus `sealed`, never both `purpose` and `sealed`.
///
/// Spec: M§14.1.
pub fn check_introduction(p: &Value) -> Value {
    // The core v0.8 introduction schema carries `sealed` (§19.4).
    if dsip_schema::validate::validate_against("introduction", p).is_err() {
        return reject("schema-invalid", None);
    }
    if p.get("purpose").is_some() && p.get("sealed").is_some() {
        return reject("introduction-purpose-and-sealed", None);
    }
    if p.get("sealed").is_some_and(|s| s["alg"] != SEALED_ALG) {
        return reject("sealed-alg-unsupported", None);
    }
    accept_effective(json!({"sealed": p.get("sealed").is_some()}))
}

/// Seal `purpose` into an introduction payload for the recipient's X-Wing key (M§14.1). `false`, and the payload
/// unchanged, when `pk_r` is not an X-Wing key.
pub fn seal_introduction(p: &mut Value, purpose: &str, pk_r: &[u8], eseed: &[u8; 64]) -> bool {
    let pt = serde_json::to_vec(&json!({"purpose": purpose})).expect("json");
    let Some((enc, ct)) = hpke_seal(pk_r, SEALED_INFO, &sealed_aad(p), &pt, eseed) else { return false };
    if let Some(m) = p.as_object_mut() {
        m.remove("purpose");
    }
    p["sealed"] = json!({"alg": SEALED_ALG, "enc": dsip_core::b64::encode(&enc), "ct": dsip_core::b64::encode(&ct)});
    true
}

/// Check an introduction and, if sealed, open it with the recipient identity's X-Wing seed (its record's, or a key
/// agreement delegation's: core §7.3): `accept` with `purpose`.
///
/// Spec: M§14.1, M§6.9, §7.3.
pub fn open_sealed_introduction(p: &Value, sk: &[u8; 32]) -> Value {
    let v = check_introduction(p);
    if v["verdict"] != "accept" {
        return v;
    }
    let Some(sealed) = p.get("sealed") else {
        return json!({"verdict": "accept", "purpose": p.get("purpose").cloned().unwrap_or(Value::Null)});
    };
    let d = |k: &str| sealed[k].as_str().and_then(dsip_core::b64::decode).unwrap_or_default();
    let Some(pt) = hpke_open(&d("enc"), sk, SEALED_INFO, &sealed_aad(p), &d("ct")) else {
        return reject("sealed-open-failed", None);
    };
    // §10.3: UTF-8, a JSON object, no floats
    let Ok(Value::Object(body)) = dsip_core::wire::parse_payload(&pt, false) else {
        return reject("sealed-plaintext-invalid", None);
    };
    // §19.4: exactly `purpose`, optionally with `profile` (profile-card/1.0, spec-gap 186)
    let Some(purpose) = body.get("purpose").and_then(Value::as_str) else {
        return reject("sealed-plaintext-invalid", None);
    };
    if body.keys().any(|k| k != "purpose" && k != "profile") {
        return reject("sealed-plaintext-invalid", None);
    }
    if purpose.chars().count() > PURPOSE_MAX_CHARS {
        return reject("purpose-too-long", None);
    }
    let Some(card) = body.get("profile") else {
        return json!({"verdict": "accept", "purpose": purpose});
    };
    // A card that fails, or one on an introduction that does not list the extension, leaves the purpose as it is.
    match lists_profile_card(p).then(|| take_card(card)).flatten() {
        Some(card) => json!({"verdict": "accept", "purpose": purpose, "profile": card}),
        None => json!({"verdict": "accept", "purpose": purpose, "profile_ignored": true}),
    }
}

pub use dsip_core::profile_card::{seal_grant_profile, PROFILE_INFO};

/// Seal `purpose` and the introducer's `card` into an introduction payload for the recipient's X-Wing key, and list
/// `profile-card/1.0`. Only for a recipient known to support the extension ([`profile_card_send`]). `false`, and the
/// payload unchanged, when `pk_r` is not an X-Wing key.
///
/// Spec: §19.4, M§14.1.
pub fn seal_introduction_with_card(p: &mut Value, purpose: &str, card: &Value, pk_r: &[u8], eseed: &[u8; 64]) -> bool {
    let mut q = p.clone();
    dsip_core::profile_card::list_profile_card(&mut q);
    let pt = serde_json::to_vec(&json!({"purpose": purpose, "profile": card})).expect("json");
    let Some((enc, ct)) = hpke_seal(pk_r, SEALED_INFO, &sealed_aad(&q), &pt, eseed) else { return false };
    if let Some(m) = q.as_object_mut() {
        m.remove("purpose");
    }
    q["sealed"] = json!({"alg": SEALED_ALG, "enc": dsip_core::b64::encode(&enc), "ct": dsip_core::b64::encode(&ct)});
    *p = q;
    true
}

/// The card a grant's `profile` carries, opened with the grantee identity's X-Wing seed: `accept` with `profile`
/// (`null` for a grant without one), or why the card is ignored. The grant stands either way.
///
/// Spec: §19.4, §7.3.
pub fn open_grant_profile(g: &Value, sk: &[u8; 32]) -> Value {
    match dsip_core::profile_card::open_grant_profile(g, sk) {
        Ok(card) => json!({"verdict": "accept", "profile": card}),
        Err(why) => reject(why.code(), None),
    }
}

/// Whether a card goes with an introduction or a grant: only by the user's standing choice, only to an identity
/// known to support the extension (it listed it on a message to us, its DID document lists it in `dsipExtensions`, or
/// it said so out of band), and on an introduction only through a service that takes an envelope of that size.
///
/// Spec: §19.4, §11.4.
pub fn profile_card_send(inp: &Value) -> Value {
    if inp["sharing"] != true {
        return json!({"card": false, "why": "sharing-off"});
    }
    let has = |v: &Value| v.as_array().is_some_and(|a| a.iter().any(|x| x == PROFILE_CARD_EXT));
    let peer = &inp["peer"];
    if !(has(&peer["listed"]) || has(&peer["document"]["dsipExtensions"]) || has(&peer["out_of_band"])) {
        return json!({"card": false, "why": "peer-unsupported"});
    }
    if inp["carrier"] == "introduction" {
        let cap = inp["service_introduction_max_bytes"].as_u64().unwrap_or(dsip_core::INTRODUCTION_MAX_BYTES as u64);
        if inp["encoded_size"].as_u64().unwrap_or(u64::MAX) > cap {
            return json!({"card": false, "why": "service-cap"});
        }
    }
    json!({"card": true})
}

fn hex_in(v: &Value) -> Vec<u8> {
    v.as_str().and_then(|s| hex::decode(s).ok()).unwrap_or_default()
}

fn arr32(v: &Value) -> [u8; 32] {
    hex_in(v).try_into().unwrap_or([0; 32])
}

/// Run one first-contact vector check; `None` when `check` is not one of them.
///
/// Spec: none (infrastructure).
pub fn run_check(check: &str, inp: &Value) -> Option<Value> {
    Some(match check {
        "hpke-open" => match hpke_open(&hex_in(&inp["enc_hex"]), &arr32(&inp["sk_r_hex"]), &hex_in(&inp["info_hex"]), &hex_in(&inp["aad_hex"]), &hex_in(&inp["ct_hex"])) {
            Some(pt) => json!({"verdict": "accept", "plaintext_hex": hex::encode(pt)}),
            None => reject("hpke-open-failed", None),
        },
        "xwing-public" => json!({"pk_hex": hex::encode(xwing_public(&arr32(&inp["seed_hex"])))}),
        "introduction" => check_introduction(&inp["payload"]),
        "sealed-introduction-open" => open_sealed_introduction(&inp["payload"], &arr32(&inp["recipient_seed_hex"])),
        "grant-profile-open" => open_grant_profile(&inp["grant"], &arr32(&inp["recipient_seed_hex"])),
        "profile-card-send" => profile_card_send(inp),
        _ => return None,
    })
}
