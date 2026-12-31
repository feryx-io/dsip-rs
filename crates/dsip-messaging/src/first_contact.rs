//! First contact for messaging: sealed introductions (HPKE) and how introductions and grants reach a mailbox.
//!
//! Spec: M§6.9 (HPKE base mode, X-Wing / HKDF-SHA256 / AES-256-GCM; the recipient key is the identity's X-Wing key
//! agreement key, core §7.3),
//! M§14.1 (`sealed` replaces `purpose`, `info` = `"dsip sealed introduction v1"`, AAD `id ‖ 0 ‖ from ‖ 0 ‖ to`,
//! never both — [`check_introduction`], [`seal_introduction`], [`open_sealed_introduction`]), M§7.5 (the sealed
//! plaintext of a successor's creator names the dead group, spec-gap 226 — [`seal_successor_introduction`]), core §19.4
//! (and its extension `profile-card/1.0`: a card beside the sealed purpose, a grant's `profile`, and whether one may
//! be sent — [`seal_introduction_with_card`], [`seal_grant_profile`], [`open_grant_profile`], [`profile_card_send`]).
//!
//! Impl: the HPKE is `dsip_core::hpke` (single-shot base mode, sequence 0), anchored by
//! `messaging/hpke-open-xwing-known-answer`. Introductions and grants for messaging identities travel as mailbox
//! deposits (spec-gap 54, [`crate::mailbox`]); an identity's devices hold its key agreement seed (spec-gap 55).

use serde_json::{json, Value};

pub use dsip_core::hpke::{fresh_eseed, hpke_open, hpke_seal, xwing_public};

use dsip_core::profile_card::{lists_profile_card, take_introduction_card, PROFILE_CARD_EXT};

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
    seal_plaintext(p, &json!({"purpose": purpose}), pk_r, eseed)
}

/// Seal `purpose` and `successor_of`, the id of the dead group the sender re-forms, into an introduction payload for
/// the recipient's X-Wing key. `false`, and the payload unchanged, when `pk_r` is not an X-Wing key.
///
/// Spec: M§7.5, M§14.1 (2.0, spec-gap 226: the plaintext is `{"purpose": …, "successor_of": "<group id>"}`).
pub fn seal_successor_introduction(p: &mut Value, purpose: &str, successor_of: &str, pk_r: &[u8], eseed: &[u8; 64]) -> bool {
    seal_plaintext(p, &json!({"purpose": purpose, "successor_of": successor_of}), pk_r, eseed)
}

fn seal_plaintext(p: &mut Value, plaintext: &Value, pk_r: &[u8], eseed: &[u8; 64]) -> bool {
    let pt = serde_json::to_vec(plaintext).expect("json");
    let Some((enc, ct)) = hpke_seal(pk_r, SEALED_INFO, &sealed_aad(p), &pt, eseed) else { return false };
    if let Some(m) = p.as_object_mut() {
        m.remove("purpose");
    }
    p["sealed"] = json!({"alg": SEALED_ALG, "enc": dsip_core::b64::encode(&enc), "ct": dsip_core::b64::encode(&ct)});
    true
}

/// Check an introduction and, if sealed, open it with the recipient identity's X-Wing seed (its record's, or a key
/// agreement delegation's: core §7.3): `accept` with `purpose`, and with `successor_of` when the sealed plaintext
/// names a dead group (M§7.5).
///
/// Spec: M§14.1, M§6.9, §7.3.
///
/// Impl (DSIP spec-gap 226): `successor_of` is read only from a sealed plaintext and must be a string there; one that
/// is not makes the plaintext `sealed-plaintext-invalid`, as any member the plaintext does not define does. The
/// member is not vectored.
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
    // §10.3: UTF-8, a JSON object, no number but a wire-format integer
    let Ok(Value::Object(body)) = dsip_core::wire::parse_payload(&pt, false) else {
        return reject("sealed-plaintext-invalid", None);
    };
    // §19.4: exactly `purpose`, optionally with `profile` (profile-card/1.0, spec-gap 186)
    let Some(purpose) = body.get("purpose").and_then(Value::as_str) else {
        return reject("sealed-plaintext-invalid", None);
    };
    // M§7.5 (2.0, spec-gap 226): `successor_of` beside it when the sender re-forms a group
    if body.keys().any(|k| k != "purpose" && k != "profile" && k != "successor_of") || body.get("successor_of").is_some_and(|g| !g.is_string()) {
        return reject("sealed-plaintext-invalid", None);
    }
    if purpose.chars().count() > PURPOSE_MAX_CHARS {
        return reject("purpose-too-long", None);
    }
    let mut out = json!({"verdict": "accept", "purpose": purpose});
    if let Some(pred) = body.get("successor_of") {
        out["successor_of"] = pred.clone();
    }
    if let Some(card) = body.get("profile") {
        // A card that fails, or one on an introduction that does not list the extension, leaves the purpose as it is.
        match lists_profile_card(p).then(|| take_introduction_card(card)).flatten() {
            Some(card) => out["profile"] = card,
            None => out["profile_ignored"] = json!(true),
        }
    }
    out
}

pub use dsip_core::profile_card::{seal_grant_profile, PROFILE_INFO};

/// Seal `purpose` and the introducer's `card` into an introduction payload for the recipient's X-Wing key, and list
/// `profile-card/1.0`; the card's `greeting`, if it has one, stays behind (spec-gap 276). Only for a recipient known to support the extension ([`profile_card_send`]). `false`, and the
/// payload unchanged, when `pk_r` is not an X-Wing key.
///
/// Spec: §19.4, M§14.1.
pub fn seal_introduction_with_card(p: &mut Value, purpose: &str, card: &Value, pk_r: &[u8], eseed: &[u8; 64]) -> bool {
    let mut q = p.clone();
    dsip_core::profile_card::list_profile_card(&mut q);
    let mut card = card.clone();
    if let Some(members) = card.as_object_mut() {
        members.remove("greeting"); // §19.4: for those who were accepted
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use dsip_core::keys::KeyPair;

    /// Spec: §19.4 (2.0, spec-gap 276): a sender MUST NOT put a greeting on an introduction.
    #[test]
    fn a_greeting_stays_off_an_introduction() {
        let bob = KeyPair::from_fixture_name("bob");
        let mut p = json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []},
            "type": "introduction", "id": "01M6CNVZ51GZPHFE0WD2FGDNNC", "from": KeyPair::from_fixture_name("alice").did(), "to": bob.did(),
            "identity": {"display_name": "Alice"}, "issued_at": 1_790_000_000, "expires_at": 1_790_000_600});
        let card = json!({"display_name": "Alice", "greeting": {"text": "Text me."}});
        assert!(seal_introduction_with_card(&mut p, "lunch?", &card, bob.ka_public(), &[7; 64]));
        let sealed = &p["sealed"];
        let d = |k: &str| dsip_core::b64::decode(sealed[k].as_str().unwrap()).unwrap();
        let plaintext: Value = serde_json::from_slice(&hpke_open(&d("enc"), &bob.ka_seed(), SEALED_INFO, &sealed_aad(&p), &d("ct")).unwrap()).unwrap();
        assert_eq!(plaintext, json!({"purpose": "lunch?", "profile": {"display_name": "Alice"}}));
    }

    /// Spec: M§14.1, M§7.5 (2.0, spec-gap 226).
    #[test]
    fn a_sealed_plaintext_may_name_the_dead_group_beside_the_purpose() {
        let bob = KeyPair::from_fixture_name("bob");
        let intro = || json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []},
            "type": "introduction", "id": "01M6CNVZ51GZPHFE0WD2FGDNNC", "from": KeyPair::from_fixture_name("alice").did(), "to": bob.did(),
            "identity": {"display_name": "Alice"}, "purpose": "x", "issued_at": 1_790_000_000, "expires_at": 1_790_000_600});
        let mut p = intro();
        assert!(seal_successor_introduction(&mut p, "re-forming", "Z3JvdXA", bob.ka_public(), &[7; 64]));
        assert!(p.get("purpose").is_none());
        assert_eq!(open_sealed_introduction(&p, &bob.ka_seed()), json!({"verdict": "accept", "purpose": "re-forming", "successor_of": "Z3JvdXA"}));
        // without it the answer is as it was
        let mut q = intro();
        assert!(seal_introduction(&mut q, "lunch?", bob.ka_public(), &[7; 64]));
        assert_eq!(open_sealed_introduction(&q, &bob.ka_seed()), json!({"verdict": "accept", "purpose": "lunch?"}));
        // a `successor_of` that is not a string, or any other member, is not a sealed plaintext
        for plaintext in [json!({"purpose": "x", "successor_of": 7}), json!({"purpose": "x", "successor": "Z3JvdXA"})] {
            let mut r = intro();
            assert!(seal_plaintext(&mut r, &plaintext, bob.ka_public(), &[7; 64]));
            assert_eq!(open_sealed_introduction(&r, &bob.ka_seed())["code"], "sealed-plaintext-invalid", "{plaintext}");
        }
    }
}
