//! `dsip-wasm` — the same verifier and engine, compiled for the browser.
//!
//! Spec: none (infrastructure) — every normative behavior comes from
//! `dsip-core`, `dsip-schema`, `dsip-session`, and `dsip-endpoint`; this crate
//! only marshals values across the wasm-bindgen boundary, as JavaScript objects
//! typed by the declarations in [`types`]. Saved records (the identity, the
//! contact file) cross as the JSON text that is stored. The browser supplies
//! the clock (`Date.now()/1000`), the WebSocket, WebRTC, and storage.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

pub mod messaging;
pub mod types;

/// What this client's device delegation carries (§7.4): signaling and interactive media for calls, and
/// `dsip.messaging` for the mailbox (M§4.3).
const DEVICE_CAPABILITIES: &[&str] = &["dsip.signaling", "dsip.media.interactive", "dsip.messaging"];

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Context, Envelope};
use dsip_core::keys::KeyPair;
use dsip_schema::own_key_agreement::{self, KeyAgreement};
use dsip_endpoint::hello::{client_hello_presenting, verify_relay_hello};
use dsip_endpoint::verify::SeenIds;
use dsip_endpoint::calls::AcceptPolicy;
use dsip_endpoint::{AnswerPolicy, CallCommand, Calls, CallsConfig, ContactFile, Core, CoreConfig, CoreEvent, IdentityKeys, Invite,
                    MediaResult, PresenceSealing, RecipientKey};
use tsify::{Ts, Tsify as _};
use types::{CallOuts, Consent, Contacts, EndpointConfig, HintEndpoints, HintSelection, Json, LocalCommand, Mailbox, Notified, NumberContacts,
            OwnPresence, Placed, SealingStatus, Presence, PresenceStates, PresenceSubscription, Presences, RelayHello, Requests,
            SelectedHint, Sessions, Verdict, Voicemail, Whoami};

/// The key an identity JSON keeps under `member` (`controller_seed_hex`, `device_seed_hex`).
///
/// Impl: a key is kept as the hex of its 128 secret bytes ([`KeyPair::secret_hex`]) under the member's 1.0 name; one
/// 32-byte seed (64 hex characters) is read too and expanded as [`KeyPair::from_seed`] does.
pub(crate) fn key_of(id: &Value, member: &str) -> Result<KeyPair, JsValue> {
    id[member].as_str().and_then(KeyPair::from_hex).ok_or_else(|| JsValue::from_str(&format!("{member} is not a key")))
}

pub(crate) fn js<E: std::fmt::Display>(e: E) -> JsValue {
    JsValue::from_str(&e.to_string())
}

/// Install the panic hook (better errors in the browser console).
#[wasm_bindgen(start)]
pub fn start() {
    console_error_panic_hook::set_once();
}

/// Create an identity: the controller and device keys are generated when absent; one given is a kept key (256 hex
/// characters) or one 32-byte seed (64) to make it from. Returns JSON with the keys (keep private; each the hex of
/// its 128 secret bytes), DIDs (`did:dsip`, §7.2), kid, and the signed delegation frame (§7.4), which names the
/// device's MLS key (`mls_key`) since it grants `dsip.messaging`.
#[wasm_bindgen]
pub fn create_identity(controller_seed_hex: Option<String>, device_seed_hex: Option<String>, display_name: &str, now: f64) -> Result<String, JsValue> {
    let given = |h: Option<String>, what: &str| match h {
        Some(h) => KeyPair::from_hex(&h).ok_or_else(|| JsValue::from_str(&format!("{what} is not a key or a seed"))),
        None => Ok(KeyPair::generate()),
    };
    let controller = given(controller_seed_hex, "controller_seed_hex")?;
    let device = given(device_seed_hex, "device_seed_hex")?;
    let now = now as i64;
    let delegation = dsip_core::delegation::issue(
        &controller,
        &controller.kid(),
        &controller.did(),
        &device.did(),
        DEVICE_CAPABILITIES,
        Some(&device.mls_public()),
        now - 60,
        // §7.4 "Lifetime" (2.0, spec-gap 231): for D-Delegation, the longest
        dsip_core::delegation::longest_expiry(now - 60),
    );
    Ok(json!({
        "controller_seed_hex": controller.secret_hex(), "device_seed_hex": device.secret_hex(),
        "identity": controller.did(), "device": device.did(), "kid": device.kid(),
        "display_name": display_name, "delegation": delegation.frame(),
    })
    .to_string())
}

/// How the delegation in `identity_json` stands at `now`, as JSON: `{issued_at, expires_at, renew_at, due, over_bound,
/// warn_at,
/// can_renew}`. `renew_at` is half its lifetime after `issued_at`, `warn_at` its last week, from which on a device that
/// cannot renew tells its user (M§12.3; 2.0, spec-gap 256); `due` says `now` has reached it or the delegation
/// lasts longer than D-Delegation (`over_bound`: one issued before the bound, which verifiers refuse); `can_renew`
/// says the identity key is here, so [`redelegate`] renews it. A delegation whose times cannot be read is due.
///
/// Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — a delegation lasts 2,592,000 s at most; renewal at half its lifetime is
/// RECOMMENDED; a device that holds its identity's controller key renews its own.
#[wasm_bindgen]
pub fn delegation_status(identity_json: &str, now: f64) -> Result<String, JsValue> {
    let id: Value = serde_json::from_str(identity_json).map_err(js)?;
    let d = Envelope::from_frame(id["delegation"].as_str().unwrap_or("")).map_err(|v| JsValue::from_str(&format!("{:?}", v.code)))?;
    let can_renew = id["controller_seed_hex"].as_str().and_then(KeyPair::from_hex).is_some();
    let out = match dsip_core::delegation::times(&d) {
        Some((issued, expires)) => {
            let renew_at = dsip_core::delegation::renewal_due_at(issued, expires);
            let over_bound = expires > dsip_core::delegation::longest_expiry(issued);
            json!({"issued_at": issued, "expires_at": expires, "renew_at": renew_at, "due": over_bound || now as i64 >= renew_at,
                   "over_bound": over_bound, "warn_at": dsip_core::delegation::renewal_warning_at(issued, expires), "can_renew": can_renew})
        }
        None => json!({"issued_at": null, "expires_at": null, "renew_at": null, "warn_at": null, "due": true, "over_bound": false, "can_renew": can_renew}),
    };
    Ok(out.to_string())
}

/// The identity JSON with `delegation` (an envelope frame) in place of the one it holds: the renewal its messaging device
/// took from another device of the identity ([`messaging::Messenger::delegation`]), which verified it. An error when it
/// names another identity or device, or does not follow the one held; the JSON as it is when it is the one held.
///
/// Spec: M§12.3 "Receiving" (2.0, spec-gap 256) — the later `issued_at` decides.
#[wasm_bindgen]
pub fn adopt_delegation(identity_json: &str, delegation: &str) -> Result<String, JsValue> {
    let mut id: Value = serde_json::from_str(identity_json).map_err(js)?;
    let read = |f: &str| Envelope::from_frame(f).map_err(|v| JsValue::from_str(&format!("{:?}", v.code)));
    let (held, new) = (read(id["delegation"].as_str().unwrap_or(""))?, read(delegation)?);
    if new == held {
        return Ok(id.to_string());
    }
    if dsip_core::delegation::names(&new) != dsip_core::delegation::names(&held) {
        return Err(JsValue::from_str("the delegation names another identity or device"));
    }
    dsip_messaging::delegation_renewal::follows(&held, &new).map_err(JsValue::from_str)?;
    id["delegation"] = json!(new.frame());
    Ok(id.to_string())
}

/// Sign a `delegation-revocation` for `device` with the identity key in `identity_json` (§7.4, v0.8; spec-gap 57):
/// `id` a fresh ULID, `reason` a `dsip-revocation-reason` token. Returns the frame: hand it to the relay (which ends
/// the device's binding and refuses its next `hello`) and hold it ([`Endpoint::hold_revocation`]). An error when `device`
/// is not a DID.
#[wasm_bindgen]
pub fn revocation_frame(identity_json: &str, id: &str, device: &str, reason: &str, now: f64) -> Result<String, JsValue> {
    let idj: Value = serde_json::from_str(identity_json).map_err(js)?;
    let controller = key_of(&idj, "controller_seed_hex")?;
    if !dsip_core::did::is_schema_did(device) {
        return Err(JsValue::from_str(&format!("not the DID of a device: {device:?}")));
    }
    let now = now as i64;
    let dsip = dsip_core::version::version_block(&dsip_core::version::Supported::all_known(), &[]);
    let p = dsip_core::delegation::revocation_payload(dsip, id, &controller.did(), device, now, reason, now);
    Ok(sign(&p, &controller, &controller.kid()).frame())
}

/// The key agreement state an identity JSON keeps under `key_agreement`; none when the identity delegated none.
fn key_agreement_of(id: &Value) -> Result<Option<KeyAgreement>, JsValue> {
    match id.get("key_agreement") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => serde_json::from_value(v.clone()).map(Some).map_err(js),
    }
}

/// The identity's own key and its `kid` (§7.2): `<did>#key-1` for a `did:web` identity.
fn controller_of(id: &Value) -> Result<(KeyPair, String), JsValue> {
    let controller = key_of(id, "controller_seed_hex")?;
    let kid = match id["identity"].as_str() {
        Some(did) if did.starts_with("did:web:") => format!("{did}#key-1"),
        _ => controller.kid(),
    };
    Ok((controller, kid))
}

/// Replace the identity's key agreement key with a new random one, named by a delegation the identity key signs and
/// issued later than every one before: the identity JSON with it (`key_agreement`; keep private). `revoked` is
/// `{device: revoked_at}`, the devices whose revocation this answers: the key is withheld from them, and an error when
/// one is not a DID. The keys replaced
/// stay, to open what was sealed to them. The host stores the JSON before anything else, then gives it to
/// [`Endpoint::set_key_agreement`] and [`messaging::Messenger::set_key_agreement`], publishes the hint again
/// ([`hint_frame`]), and for a `did:web` identity hosts [`did_document`] again.
///
/// Spec: §7.3 "A sender never goes back", "After a device is revoked" (2.0, spec-gap 236).
/// Impl (DSIP spec-gap 236): the key is random and never derived from the identity key, which the revoked device may
/// hold.
#[wasm_bindgen]
pub fn replace_key_agreement(identity_json: &str, revoked: Ts<Json>, now: f64) -> Result<String, JsValue> {
    let mut id: Value = serde_json::from_str(identity_json).map_err(js)?;
    let (controller, kid) = controller_of(&id)?;
    let revoked: std::collections::BTreeMap<String, i64> = serde_json::from_value(revoked.to_rust().map_err(js)?.0).map_err(js)?;
    let revoked: Vec<(String, i64)> = revoked.into_iter().collect();
    let secret = KeyPair::generate().ka_seed();
    let identity = id["identity"].as_str().unwrap_or("").to_string();
    let ka = own_key_agreement::replace(key_agreement_of(&id)?.as_ref(), &identity, &controller, &kid, secret, &revoked, now as i64)
        .map_err(js)?;
    id["key_agreement"] = serde_json::to_value(ka).map_err(js)?;
    Ok(id.to_string())
}

/// Whether the page replaces the identity's key agreement key once more ([`replace_key_agreement`], with no device): the
/// identity JSON holds the identity key, and its `key_agreement` does not account for a device another one revoked.
/// Asked after [`adopt_key_agreement`] and at the start, for a page that stopped before it did.
///
/// Spec: M§12.4 "Two devices that revoke at once" (2.0, spec-gap 251).
#[wasm_bindgen]
pub fn key_agreement_due(identity_json: &str, now: f64) -> Result<bool, JsValue> {
    let id: Value = serde_json::from_str(identity_json).map_err(js)?;
    Ok(controller_of(&id).is_ok() && key_agreement_of(&id)?.is_some_and(|k| k.is_due(now as i64)))
}

/// Hold `key_agreement` (JSON, as [`messaging::Messenger::key_agreement`] gives it), which another device of the
/// identity passed on: the identity JSON with it. The later of the two keys is current and the other only opens what
/// was sealed to it; when [`key_agreement_due`] then says so, the page replaces it once more. An error when its delegation does not verify or is not this identity's. `document` is the
/// identity's own DID document when it is a `did:web`.
///
/// Spec: M§12.4 "Receiving", "Two devices that revoke at once" (2.0, spec-gap 251).
#[wasm_bindgen]
pub fn adopt_key_agreement(identity_json: &str, key_agreement: &str, document: Ts<Json>, now: f64) -> Result<String, JsValue> {
    let mut id: Value = serde_json::from_str(identity_json).map_err(js)?;
    let new: KeyAgreement = serde_json::from_str(key_agreement).map_err(js)?;
    let identity = id["identity"].as_str().unwrap_or("").to_string();
    let mut resolver = StaticResolver::default();
    if let Ok(doc) = serde_json::from_value::<dsip_core::did::DidDocument>(document.to_rust().map_err(js)?.0) {
        resolver.insert(doc);
    }
    let delegation = Envelope::from_frame(id["delegation"].as_str().unwrap_or("")).map_err(|v| JsValue::from_str(&format!("{:?}", v.code)))?;
    let mut held = key_agreement_of(&id)?;
    own_key_agreement::adopt(&mut held, new, &identity, &resolver, &own_key_agreement::presented_records(&delegation), now as i64)
        .map_err(JsValue::from_str)?;
    id["key_agreement"] = serde_json::to_value(held).map_err(js)?;
    Ok(id.to_string())
}

/// Rehome an identity to `did:web` (§7.2, §8.4): the same keys, the identity named by the DID, the device delegation
/// re-signed under `<did>#key-1`. Returns the identity JSON; [`did_document`] gives the document to host at the
/// DID's URL (`https://<host>/.well-known/did.json`, or `/<path>/did.json`).
#[wasm_bindgen]
pub fn rehome(identity_json: &str, did_web: &str, now: f64) -> Result<String, JsValue> {
    if !did_web.starts_with("did:web:") {
        return Err(JsValue::from_str("not a did:web DID"));
    }
    let mut id: Value = serde_json::from_str(identity_json).map_err(js)?;
    let controller = key_of(&id, "controller_seed_hex")?;
    let device = key_of(&id, "device_seed_hex")?;
    let now = now as i64;
    let delegation = dsip_core::delegation::issue(
        &controller,
        &format!("{did_web}#key-1"),
        did_web,
        &device.did(),
        DEVICE_CAPABILITIES,
        Some(&device.mls_public()),
        now - 60,
        // §7.4 "Lifetime" (2.0, spec-gap 231): for D-Delegation, the longest
        dsip_core::delegation::longest_expiry(now - 60),
    );
    id["identity"] = json!(did_web);
    id["delegation"] = json!(delegation.frame());
    // §7.3: a key agreement key is delegated by the identity it is of: the same key, named by the new identity
    if let Some(mut ka) = key_agreement_of(&id)? {
        let kid = format!("{did_web}#key-1");
        let named = own_key_agreement::issue(None, did_web, &controller, &kid, ka.secret, now).ok_or_else(|| JsValue::from_str("the key agreement key could not be named"))?;
        ka.delegation = named.delegation;
        id["key_agreement"] = serde_json::to_value(ka).map_err(js)?;
    }
    Ok(id.to_string())
}

/// The DID document of a `did:web` identity (§7.2; the shape `dsip identity init --did-web` writes): one `JsonWebKey`
/// verification method for the identity key and one `keyAgreement` method for its X-Wing key, each an AKP JWK, and
/// `alsoKnownAs` (`tel:+…` claims the number of a binding, N§3.3). An identity that replaced its key agreement key names
/// the new one (§7.3: the document is read first; 2.0, spec-gap 236), so the document is hosted again after a change.
/// Returns the document's text, to host as it is.
#[wasm_bindgen]
pub fn did_document(identity_json: &str, also_known_as: Vec<String>) -> Result<String, JsValue> {
    let id: Value = serde_json::from_str(identity_json).map_err(js)?;
    let did = id["identity"].as_str().unwrap_or("").to_string();
    if !did.starts_with("did:web:") {
        return Err(JsValue::from_str("not a did:web identity"));
    }
    let controller = key_of(&id, "controller_seed_hex")?;
    let kid = format!("{did}#key-1");
    let aka = also_known_as;
    let mut doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"],
        "id": did,
        "verificationMethod": [{"id": kid, "type": "JsonWebKey", "controller": did, "publicKeyJwk": dsip_core::did::jwk_sig(controller.public())}],
        "authentication": [kid],
        "assertionMethod": [kid],
        "keyAgreement": [{"id": format!("{did}#key-agreement-1"), "type": "JsonWebKey", "controller": did,
                          "publicKeyJwk": dsip_core::did::jwk_ka(controller.ka_public())}],
    });
    if !aka.is_empty() {
        doc["alsoKnownAs"] = json!(aka);
    }
    if let Some(ka) = key_agreement_of(&id)? {
        dsip_core::did::set_key_agreement(&mut doc, &did, &ka.public());
    }
    serde_json::to_string_pretty(&doc).map_err(js)
}

/// The X-Wing secrets sealed bodies addressed to this identity and this device open with (§10.4): the identity's key
/// agreement key and those it replaced (§7.3), its own `#ka` when its key is on this device, and the device's.
fn unseal_keys(id: &Value, keys: &IdentityKeys) -> Result<Vec<(String, [u8; 32])>, JsValue> {
    let mut out: Vec<(String, [u8; 32])> = key_agreement_of(id)?.iter().flat_map(|k| k.secrets()).map(|s| (keys.identity.clone(), s)).collect();
    if id["controller_seed_hex"].as_str().is_some_and(|s| !s.is_empty()) {
        out.push((keys.identity.clone(), key_of(id, "controller_seed_hex")?.ka_seed()));
    }
    out.push((keys.device.did(), keys.device.ka_seed()));
    Ok(out)
}

fn policy_of(policy: Json) -> dsip_number::Policy {
    dsip_number::Policy::from_json(&if policy.0.is_null() { json!({}) } else { policy.0 })
}

/// N§4: check a `tel` claim from an invite's `identity.claims` against the envelope's verified signing identity and
/// that identity's DID document (`null` when none is held), under a `tn-binding` policy (the vectors' context shape:
/// `trust_anchors`, `certificates`, …; `{}` for none). Returns the outcome: the lines the `tn-binding/claim-*`
/// vectors pin.
#[wasm_bindgen]
pub fn check_claim(claim: Ts<Json>, identity: &str, did_document: Ts<Json>, now: f64, policy: Ts<Json>) -> Result<Ts<dsip_number::ClaimOutcome>, JsError> {
    let out = dsip_number::check_claim(&claim.to_rust()?.0, identity, &did_document.to_rust()?.0, now as i64, &policy_of(policy.to_rust()?));
    Ok(out.into_ts()?)
}

/// N§5: the warning when a verified number now belongs to another identity than a stored contact listing it.
/// Returns the warning, or nothing when none is due.
#[wasm_bindgen]
pub fn identity_change(contacts: Ts<NumberContacts>, tn: &str, did: &str, attested_by: Option<String>, issued: f64) -> Result<Option<String>, JsError> {
    Ok(dsip_number::identity_change(&contacts.to_rust()?.0, tn, did, attested_by.as_deref(), issued as i64))
}

/// N§6, N§7: the DID a number resolves to, from the bindings a lookup returned (compact JWS strings; anything else
/// is passed over), each verified in full against its own DID's document (`documents`: `{did: document}`), the newest
/// winning. Returns nothing when no binding verifies.
#[wasm_bindgen]
pub fn tn_select(tn: &str, bindings: Ts<Json>, documents: Ts<Json>, now: f64, policy: Ts<Json>) -> Result<Option<Ts<dsip_number::Selected>>, JsError> {
    let bindings: Vec<Value> = serde_json::from_value(bindings.to_rust()?.0).unwrap_or_default();
    let docs: serde_json::Map<String, Value> = serde_json::from_value(documents.to_rust()?.0).unwrap_or_default();
    Ok(dsip_number::select(tn, &bindings, &docs, now as i64, &policy_of(policy.to_rust()?)).map(|s| s.into_ts()).transpose()?)
}

/// A signed reachability hint for this identity (DHT Hints Profile §2; §8.3: the higher `seq` wins), issued at `now`,
/// which is its `seq` (2.0, spec-gap 233): a hint that is to replace one published before is issued later:
/// the frame to `POST /dsip/v1/hints` on a node (§10). `endpoints` are `{uri, bindings?, service?, …}`: the
/// signaling relay (`service` absent) and, with `"service": "DSIPMailbox"`, the mailbox entry a `did:dsip` identity
/// advertises this way (Messaging Profile M§4.2). Signed by the device, as the CLI's `--publish-hint` signs; it
/// names the credential bundle [`hint_credentials`] returns, which the host posts to a node that answers `424`
/// (`POST /dsip/v1/credentials`) before it posts the hint again. `ttl_s` is clamped to the profile's maximum (§12.9,
/// spec-gap 96). `revocations` are the `delegation-revocation` frames this identity issued, as the host holds them:
/// the bundle carries the newest two still within D-Delegation of their `revoked_at` (DHT Hints Profile §2.1; 2.0,
/// spec-gap 232), and [`hint_credentials`] is then given the same ones and the same `now`.
#[wasm_bindgen]
pub fn hint_frame(identity_json: &str, id: &str, endpoints: Ts<HintEndpoints>, ttl_s: f64, now: f64, revocations: Option<Vec<String>>) -> Result<String, JsValue> {
    let id_v: Value = serde_json::from_str(identity_json).map_err(js)?;
    let device = key_of(&id_v, "device_seed_hex")?;
    let delegation = Envelope::from_frame(id_v["delegation"].as_str().unwrap_or("")).map_err(|v| JsValue::from_str(&format!("{:?}", v.code)))?;
    let subject = id_v["identity"].as_str().unwrap_or("");
    let ttl = (ttl_s as i64).clamp(3, dsip_core::HINT_MAX_VALIDITY_S);
    let endpoints: Vec<dsip_dht::record::Endpoint> = serde_json::from_value::<Vec<Value>>(endpoints.to_rust().map_err(js)?.0)
        .map_err(js)?
        .into_iter()
        .map(|mut e| {
            if e.get("bindings").is_none() {
                e["bindings"] = json!(["ws/2.0"]);
            }
            serde_json::from_value(e).map_err(js)
        })
        .collect::<Result<_, _>>()?;
    let revocations = presentable(subject, revocations, Some(now));
    let credentials = dsip_dht::record::bundle_name(&credential_bundle(subject, &device, &delegation, key_agreement_of(&id_v)?.as_ref(), &revocations));
    let payload = dsip_dht::record::hint_payload_with_id(subject, subject, &endpoints, now as i64, ttl, Some(&credentials), id);
    Ok(dsip_dht::record::sign_hint(&payload, &device).frame())
}

/// The credential bundle of this device's hints (DHT Hints Profile §2.1): the identity's key record (a `did:dsip`
/// identity's, which its delegation presents), the device's, the delegation, and the identity's key agreement
/// delegation when it has one (§7.3, spec-gap 179).
///
/// Impl: as `dsip_transport::hints::credentials` makes it, the delegation goes in as the device holds it.
/// Spec: DHT Hints Profile §2.1 (2.0, spec-gap 232) — with the identity's `revocations`, newest first.
fn credential_bundle(subject: &str, device: &KeyPair, delegation: &Envelope, key_agreement: Option<&KeyAgreement>, revocations: &[Envelope]) -> Vec<u8> {
    let presented = dsip_core::b64::decode(&delegation.protected)
        .and_then(|raw| dsip_core::envelope::ProtectedHeader::parse(&raw).ok())
        .map(|h| h.key_records())
        .unwrap_or_default();
    let mut keys: Vec<String> = presented.get_b64(subject).into_iter().collect();
    keys.push(device.record_b64());
    let key_agreement = key_agreement.and_then(|k| serde_json::to_value(&k.delegation).ok());
    dsip_dht::record::bundle_bytes_with(subject, &keys, Some(delegation), key_agreement.as_ref(), revocations)
}

/// Of the revocation frames a host gives, those `subject` presents at `now` (all of its own, with no `now`), the
/// newest first (`dsip_endpoint::core::presentable_revocations`).
///
/// Spec: §7.4 "Presented alongside", DHT Hints Profile §2.1 (2.0, spec-gap 232).
fn presentable(subject: &str, frames: Option<Vec<String>>, now: Option<f64>) -> Vec<Envelope> {
    let held: Vec<Envelope> = frames.unwrap_or_default().iter().filter_map(|f| Envelope::from_frame(f).ok()).collect();
    dsip_endpoint::core::presentable_revocations(subject, &held, now.map_or(i64::MIN, |n| n as i64))
}

/// The credential bundle the hints of [`hint_frame`] name, as its text (DHT Hints Profile §2.1, §10): what the host
/// posts to `POST /dsip/v1/credentials` on a node that answered a hint with `424`. It changes only when the
/// identity's delegation to this device does, or the revocations it carries. `revocations` and `now` are those
/// [`hint_frame`] was given (DHT Hints Profile §2.1; 2.0, spec-gap 232).
#[wasm_bindgen]
pub fn hint_credentials(identity_json: &str, revocations: Option<Vec<String>>, now: Option<f64>) -> Result<String, JsValue> {
    let id_v: Value = serde_json::from_str(identity_json).map_err(js)?;
    let device = key_of(&id_v, "device_seed_hex")?;
    let delegation = Envelope::from_frame(id_v["delegation"].as_str().unwrap_or("")).map_err(|v| JsValue::from_str(&format!("{:?}", v.code)))?;
    let subject = id_v["identity"].as_str().unwrap_or("");
    let revocations = presentable(subject, revocations, now);
    String::from_utf8(credential_bundle(subject, &device, &delegation, key_agreement_of(&id_v)?.as_ref(), &revocations)).map_err(js)
}

/// The setting a page gives: the rule, unless it says `optional` (§7.4 "Lifetime"; 2.0, spec-gap 231).
fn lifetime_of(s: Option<&str>) -> dsip_core::delegation::DelegationLifetime {
    s.and_then(|s| s.parse().ok()).unwrap_or_default()
}

/// Fold the hint frames a node (or several) returned for `did` down to the winner (§8.3: verified against the
/// subject DID or its delegation, unexpired, highest `seq`), with every candidate's verdict. `credentials` are the
/// credential bundles the nodes returned beside the hints (`GET /dsip/v1/hints/<did>`, profile §10): each hint is
/// verified with the one it names, found by its hash. `documents` is `{did: document}` for `did:web` subjects. What
/// it returns is a hint: never authority (§8.1 rule 6). `delegation_lifetime` is as in the endpoint's configuration.
#[wasm_bindgen]
pub fn hint_select(did: &str, frames: Vec<String>, credentials: Vec<String>, documents: Ts<Json>, now: f64, delegation_lifetime: Option<String>) -> Result<Ts<HintSelection>, JsError> {
    let mut resolver = StaticResolver::default();
    for d in documents.to_rust()?.0.as_object().map(|o| o.values().cloned().collect::<Vec<_>>()).unwrap_or_default() {
        if let Ok(doc) = serde_json::from_value::<dsip_core::did::DidDocument>(d) {
            resolver.insert(doc);
        }
    }
    let ctx = Context::new(now as i64, &resolver).with_delegation_lifetime(lifetime_of(delegation_lifetime.as_deref()));
    // each hint with the bundle it names, found by its hash, and the revocations of every bundle returned (profile §4
    // step 2; 2.0, spec-gap 232)
    let held: Vec<Vec<u8>> = credentials.iter().map(|c| c.clone().into_bytes()).collect();
    let (winner, report) = dsip_dht::record::select_held(&frames, &ctx, held.as_slice());
    let hint = winner.filter(|h| h.subject == did).map(|h| {
        // `uri` is the signaling endpoint's (profile §2: `service` absent); every endpoint is in `endpoints`
        let signaling = h.endpoints.iter().find(|e| e.service() == "DSIPSignaling").or(h.endpoints.first());
        SelectedHint { uri: signaling.map(|e| e.uri.clone()), bindings: signaling.map(|e| e.bindings.clone()), endpoints: h.endpoints.clone(),
                       seq: h.seq, issued_at: h.issued_at, expires_at: h.expires_at, signer: h.signer, keys: h.keys, key_agreement: h.key_agreement }
    });
    Ok(HintSelection { hint, report: report.into_iter().map(|(_, v)| v).collect() }.into_ts()?)
}

/// Verify a frame standalone (stages 1–14) with a vector-style context. Returns the `expect` projection.
#[wasm_bindgen]
pub fn verify_frame(frame: &str, context: Ts<Json>) -> Result<Ts<Verdict>, JsError> {
    Ok(Verdict(verify_expect(frame, context.to_rust()?.0)).into_ts()?)
}

fn verify_expect(frame: &str, ctx: Value) -> Value {
    let ctx = if ctx.is_null() { json!({}) } else { ctx };
    let resolver = Context::resolver_from_vector(&ctx);
    let c = Context::from_vector(&ctx, &resolver);
    let env = match Envelope::from_frame(frame) {
        Ok(e) => e,
        Err(v) => return v.to_expect(),
    };
    match dsip_core::envelope::verify(&env, &c, Some(frame)) {
        Ok(ver) => {
            // §19.4: an introduction's cap is of the text received (2.0, spec-gap 255)
            let sem_ctx = dsip_schema::SemanticContext { encoded_size: Some(frame.len()), ..dsip_schema::SemanticContext::from_vector(&ctx) };
            let sem = dsip_schema::check_payload(&ver.payload, &sem_ctx);
            if !sem.ok() {
                return sem.to_expect();
            }
            let mut out = dsip_core::envelope::accept_verdict(&ver).to_expect();
            for (k, v) in sem.extra {
                out[k] = v;
            }
            out["payload"] = ver.payload;
            out
        }
        Err(v) => v.to_expect(),
    }
}

/// §18.1 verification basis for an identity + its `identity.claims` (anything but an array counts as none). The
/// browser renders exactly what the CLI does, through the one canonical `dsip_core::trust` function.
#[wasm_bindgen]
pub fn verification_basis(identity_did: &str, claims: Ts<Json>) -> Result<String, JsError> {
    let claims: Vec<Value> = serde_json::from_value(claims.to_rust()?.0).unwrap_or_default();
    Ok(dsip_core::trust::verification_basis(identity_did, &claims))
}

/// The `tel` caller headline for a call surface, or `""` if the claim is not a `tel` claim of the gateway `identity_did`,
/// who signed what it came in (G§5).
#[wasm_bindgen]
pub fn tel_caller_line(identity_did: &str, claim: Ts<Json>) -> Result<String, JsError> {
    Ok(dsip_core::trust::tel_caller_line(identity_did, &claim.to_rust()?.0).unwrap_or_default())
}

/// A human summary of a `gateway.downgraded` error's losses.
#[wasm_bindgen]
pub fn downgrade_summary(losses: Vec<String>) -> String {
    dsip_core::trust::downgrade_summary(&losses.iter().map(String::as_str).collect::<Vec<_>>())
}

/// A watched identity's presence, as the page shows it: sealed records opened with the keys `core` holds, and the
/// devices whose records it cannot read listed as `unreadable`. Spec: P§4, P§12.4.
fn presence_of(core: &Core, w: &dsip_broadcast::presence::Watch, now: i64) -> Presence {
    let (c, unreadable) = w.view(now, |kid| core.presence_key(w.target(), kid));
    Presence { target: w.target().to_string(), state: c.state, token: c.token, source: c.source.to_string(), records: w.records().len(),
               unreadable, terminated: w.terminated() }
}

/// A browser endpoint: the engine + verifier + builder behind a JSON API, with the call glue
/// ([`dsip_endpoint::calls`]): the page is the media host, doing the media work the glue asks for.
#[wasm_bindgen]
pub struct Endpoint {
    core: Core,
    calls: Calls,
    supported: dsip_core::version::Supported,
    resolver: StaticResolver,
    seen: SeenIds,
    hello_id: Option<String>,
    presence: Option<dsip_broadcast::presence::Publisher>,
    /// The states picked, by audience (`None`: no audience), kept for the publisher created at the first binding.
    presence_states: std::collections::BTreeMap<Option<String>, String>,
    watches: std::collections::BTreeMap<String, dsip_broadcast::presence::Watch>,
    /// The labels of the audiences sealed, to their wire tags (P§12.1: a label never leaves this device).
    audience_tags: std::collections::BTreeMap<String, String>,
    /// [`ContactFile::presence_secret`] from before a change of the key agreement key whose grants the page has not
    /// said it sent ([`Endpoint::presence_change_sent`]).
    change_unsent: Option<Option<String>>,
}

#[wasm_bindgen]
impl Endpoint {
    /// `identity_json` as returned by [`create_identity`], with its configuration. Sealed bodies addressed to this
    /// identity or device open with their keys (§10.4); `did:web` signers whose documents are not held are asked for
    /// (`resolve` events, answered with [`Endpoint::resolved`]). `seal_presence` seals this device's presence records
    /// (P§12), those with no audience and those of each label in `presence_audiences` (a label goes on the wire as its
    /// tag): it needs the identity's key agreement secret, so a device that has none publishes in clear
    /// ([`Endpoint::presence_sealing`] says which).
    #[wasm_bindgen(constructor)]
    pub fn new(identity_json: &str, config: Ts<EndpointConfig>, now: f64) -> Result<Endpoint, JsValue> {
        let id: Value = serde_json::from_str(identity_json).map_err(js)?;
        let cfgv = config.to_rust().map_err(js)?;
        let device = key_of(&id, "device_seed_hex")?;
        let delegation = Envelope::from_frame(id["delegation"].as_str().unwrap_or("")).map_err(|v| JsValue::from_str(&format!("{:?}", v.code)))?;
        let keys = IdentityKeys {
            identity: id["identity"].as_str().unwrap_or("").to_string(),
            device,
            delegation,
            display_name: id["display_name"].as_str().unwrap_or("").to_string(),
        };
        let unseal = unseal_keys(&id, &keys)?;
        // P§12.1, P§12.6: sealing is per audience; here `main` and every audience the user named, or none
        let secret = unseal.iter().find(|(did, _)| *did == keys.identity).map(|(_, sk)| *sk);
        let mut audience_tags = std::collections::BTreeMap::new();
        let presence = match (cfgv.seal_presence.unwrap_or(false), secret) {
            (true, Some(sk)) => {
                for l in &cfgv.presence_audiences {
                    audience_tags.insert(l.to_string(), dsip_core::presence_seal::audience_tag(&sk, &keys.identity, l));
                }
                Some(PresenceSealing {
                    sealed: std::iter::once(dsip_core::presence_seal::MAIN.to_string()).chain(audience_tags.values().cloned()).collect(),
                    t_rotate: cfgv.t_presence_rotate,
                    audiences: cfgv.presence_audiences.iter().map(|l| l.to_string()).collect(),
                })
            }
            _ => None,
        };
        let cfg = CoreConfig {
            video: cfgv.video.unwrap_or(false),
            t_establish: cfgv.t_establish,
            t_ring: cfgv.t_ring,
            t_ring_local: cfgv.t_ring_local,
            first_contact_required: cfgv.first_contact_required.unwrap_or(false),
            // B§7.1: a browser's WebRTC stack does not let a page replace SRTP keys: no contribution is offered
            pq_media: false,
            resolve_on_demand: true,
            unseal_keys: unseal,
            presence,
            grant_claims: cfgv.grant_claims.as_deref().and_then(|s| s.parse().ok()).unwrap_or_default(),
            delegation_lifetime: lifetime_of(cfgv.delegation_lifetime.as_deref()),
        };
        let calls = CallsConfig {
            media: true,
            answer: match cfgv.answer.as_deref().unwrap_or("ring") {
                "accept" => AnswerPolicy::Accept,
                "screen" => AnswerPolicy::Screen,
                "decline" => AnswerPolicy::Decline,
                "silent" => AnswerPolicy::Silent,
                _ => AnswerPolicy::Ring,
            },
            recording: match cfgv.recording.as_deref().unwrap_or("ask") {
                "always" => AcceptPolicy::Always,
                "never" => AcceptPolicy::Never,
                _ => AcceptPolicy::Ask,
            },
            one_call: cfgv.one_call.unwrap_or(false),
        };
        let resolver = StaticResolver::default();
        Ok(Endpoint {
            core: Core::new(keys, cfg, resolver.clone(), now as i64),
            calls: Calls::new(calls),
            supported: dsip_core::version::Supported::all_known(),
            resolver,
            seen: SeenIds::default(),
            hello_id: None,
            presence: None,
            presence_states: Default::default(),
            watches: Default::default(),
            audience_tags,
            change_unsent: None,
        })
    }

    /// The identity's key agreement key is the one in `identity_json` from now on ([`replace_key_agreement`],
    /// [`adopt_key_agreement`]). What was sealed to the keys before still opens. Every presence key changes, sealed
    /// audiences go on under new tags ([`Endpoint::presence_sealing`]), and the grants that carry their keys are
    /// followed: the events, driven like [`Endpoint::local`]'s, have them. Once they have gone to a bound relay the page
    /// says [`Endpoint::presence_change_sent`]; until then [`Endpoint::contacts_json`] keeps the state in which the
    /// change is made again. Nothing happens when the key is the current one.
    ///
    /// Spec: §7.3 "After a device is revoked", P§12.5 "A new key agreement key" (2.0, spec-gap 236).
    pub fn set_key_agreement(&mut self, identity_json: &str, now: f64) -> Result<Ts<CallOuts>, JsError> {
        let id: Value = serde_json::from_str(identity_json)?;
        let ka: Option<KeyAgreement> = serde_json::from_value(id["key_agreement"].clone())?;
        let Some(ka) = ka else { return self.observe_ts(vec![], now) };
        let before = self.change_unsent.clone().unwrap_or_else(|| self.core.contacts().presence_secret);
        self.core.hold_earlier_secrets(ka.retired.iter().copied());
        let out = self.core.set_key_agreement(ka.secret, now as i64)?;
        self.change_unsent = Some(before);
        self.audience_tags = self.core.sealed_audience_tags();
        if let Some(p) = self.presence.as_mut() {
            p.rename(&self.core.replaced_audience_tags(), now as i64);
        }
        self.observe_ts(out, now)
    }

    /// Whether the grants that follow a change of the key agreement key have not been sent, as far as the page said:
    /// once its relay has bound it, it drives [`Endpoint::repeat_presence_change`]. Spec: P§12.5 (2.0, spec-gap 236).
    pub fn presence_change_unsent(&self) -> bool {
        self.change_unsent.is_some()
    }

    /// Make an unsent change of the presence keys again, with later epochs, or for the first time when the state loaded
    /// was from before it. Spec: P§12.5 (2.0, spec-gap 236).
    pub fn repeat_presence_change(&mut self, now: f64) -> Result<Ts<CallOuts>, JsError> {
        let out = if self.core.presence_change_waits() { self.core.tick(now as i64)? } else { self.core.repeat_presence_change(now as i64)? };
        self.observe_ts(out, now)
    }

    /// The grant `id` has gone out on a bound connection. The page says so of every grant it sends: the next one to its
    /// grantee follows it, where one that was lost is passed over. Spec: §19.4, P§12.5 (2.0, spec-gap 236).
    pub fn grant_sent(&mut self, id: &str) {
        self.core.grant_sent(id);
    }

    /// The events of a change have been driven: with every grant of it sent ([`Endpoint::grant_sent`]) the contact file
    /// is kept as changed, else the change stays unsent. Spec: P§12.5 (2.0, spec-gap 236).
    pub fn presence_change_sent(&mut self) {
        if self.core.unsent_grants().is_empty() && !self.core.presence_change_waits() {
            self.change_unsent = None;
        }
    }

    /// Bound to the relay `authority` (its DID, from its `hello`): our presence records go there, and ending or changing
    /// a share sends its `grant-revocation`s there (they come back as `send` events of the `local` that ends it).
    /// Returns the first signed record to send now, or `null`; [`Endpoint::presence_tick`] returns the rest.
    /// Spec: P§3, P§6, P§7, P§12.5.
    pub fn presence_bound(&mut self, authority: &str, now: f64) -> Result<Option<String>, JsValue> {
        let now = now as i64;
        self.core.set_authority(Some(authority.to_string()));
        let out = match self.presence.as_mut() {
            Some(p) => p.rebind(authority, now),
            None => {
                let k = self.core.keys();
                let mut p = dsip_broadcast::presence::Publisher::new(&k.identity, &k.device.did(), authority, 300);
                for (audience, state) in &self.presence_states {
                    p.set_for(self.wire_audience(audience.as_deref()).as_deref(), Some(state), now);
                }
                let out = p.rebind(authority, now);
                self.presence = Some(p);
                out
            }
        };
        self.sign_presence(out, now)
    }

    /// The signed `grant-revocation`s to send again, right after [`Endpoint::presence_bound`]: of the grants this
    /// device withdrew whose `valid_until` has not come. Sending one again changes nothing at a relay that holds it.
    /// Spec: §12.9 "What survives a restart" (2.0, spec-gap 235), §19.4.
    pub fn grant_revocations_again(&mut self, now: f64) -> Result<Vec<String>, JsValue> {
        self.core.grant_revocations_again(now as i64).map_err(js)
    }

    /// The connection to our relay closed: a share ended now is ended here only (§19.4), as nothing reaches the
    /// authority. Spec: P§7.
    pub fn presence_unbound(&mut self) {
        self.core.set_authority(None);
    }

    /// Whether this device seals its presence records, the sealed audiences' tags, and when sealing was asked for but
    /// cannot be done, why. Spec: P§12.1, P§12.6.
    pub fn presence_sealing(&self) -> Result<Ts<SealingStatus>, JsError> {
        let sealed = self.core.presence_sealed(None);
        let reason = (!sealed && self.core.audience_tag("").is_none())
            .then(|| "this device does not hold the identity's key agreement secret (P§12.1)".to_string());
        Ok(SealingStatus { sealed, audiences: self.audience_tags.clone(), reason }.into_ts()?)
    }

    /// The `audience` (or `presence_audience` of a grant) that goes on the wire for the audience labelled `label`: its
    /// tag when the audience is sealed, else the label. Spec: P§12.1.
    pub fn presence_wire_audience(&self, label: &str) -> String {
        self.audience_tags.get(label).cloned().unwrap_or_else(|| label.to_string())
    }

    /// The label of a wire `audience`: the one whose tag it is, or was under an earlier key agreement key, else the
    /// audience itself. Spec: P§12.1, P§12.5.
    pub fn presence_audience_label(&self, audience: &str) -> String {
        let tags = self.core.replaced_audience_tags();
        let audience_now = tags.get(audience).map_or(audience, String::as_str);
        self.audience_tags.iter().find(|(_, t)| *t == audience_now).map_or_else(|| audience.to_string(), |(l, _)| l.clone())
    }

    fn wire_audience(&self, label: Option<&str>) -> Option<String> {
        label.map(|l| self.presence_wire_audience(l))
    }

    /// The user picked a presence state with no audience (`null` stops publishing). See [`Endpoint::presence_set_for`].
    /// Spec: P§3, P§5, P§8.
    pub fn presence_set(&mut self, state: Option<String>, now: f64) -> Result<Option<String>, JsValue> {
        self.presence_set_for(None, state, now)
    }

    /// The user picked a presence state for `audience` (`null`: the record with no audience; a state of `null` stops
    /// publishing that record). Returns the signed record to send now, or `null` (not bound yet, or P§8's publish
    /// interval holds it back: [`Endpoint::presence_tick`] returns it then). An audience that is not a P§6 token
    /// (`[a-z][a-z0-9-]*`, at most 64 characters) is an error.
    /// Spec: P§3, P§5, P§6, P§8.
    pub fn presence_set_for(&mut self, audience: Option<String>, state: Option<String>, now: f64) -> Result<Option<String>, JsValue> {
        if let Some(a) = &audience {
            if !dsip_broadcast::presence::is_audience(a) {
                return Err(JsValue::from_str(&format!("not an audience token (P§6): {a}")));
            }
            // P§12.6: a sealed subject never sends an audience it did not seal in clear (the label would leak)
            if self.core.presence_sealed(None) && !self.audience_tags.contains_key(a) {
                return Err(JsValue::from_str(&format!("audience {a} is not sealed yet: restart the engine with it in presence_audiences")));
            }
        }
        match &state {
            Some(st) => self.presence_states.insert(audience.clone(), st.clone()),
            None => self.presence_states.remove(&audience),
        };
        let wire = self.wire_audience(audience.as_deref());
        let out = self.presence.as_mut().and_then(|p| p.set_for(wire.as_deref(), state.as_deref(), now as i64));
        self.sign_presence(out, now as i64)
    }

    /// The states being published, by audience (`""`: no audience). Spec: P§6.
    pub fn presence_states(&self) -> Result<Ts<PresenceStates>, JsError> {
        Ok(PresenceStates(self.presence_states.iter().map(|(a, s)| (a.clone().unwrap_or_default(), s.clone())).collect()).into_ts()?)
    }

    /// One presence record due at `now` (a refresh, or one held back), signed, or `null`: call until `null`. Spec: P§8.
    pub fn presence_tick(&mut self, now: f64) -> Result<Option<String>, JsValue> {
        let out = self.presence.as_mut().and_then(|p| p.tick(now as i64));
        self.sign_presence(out, now as i64)
    }

    /// The epoch of `scope` (`main`, or an audience tag) rose: a `keys` emission. Returns its record, sealed at the new
    /// epoch, to send now, or `null` (none published for it, or P§8's interval holds it back: [`Endpoint::presence_tick`]
    /// returns it then). Spec: P§12.5, P§8. Impl: sent at once, not at the next refresh, so the grantees re-granted the
    /// new key read this device without waiting for it.
    pub fn presence_rekeyed(&mut self, scope: &str, now: f64) -> Result<Option<String>, JsValue> {
        let audience = (scope != dsip_core::presence_seal::MAIN).then(|| scope.to_string());
        let out = self.presence.as_mut().and_then(|p| {
            let state = p.state_for(audience.as_deref())?.to_string();
            p.set_for(audience.as_deref(), Some(&state), now as i64)
        });
        self.sign_presence(out, now as i64)
    }

    /// The authority refused our record for `audience` (`null`: no audience; the refused record's wire `audience`) with
    /// `reason` (an `error` whose `in_reply_to` is the record). Spec: P§9.
    pub fn presence_refused(&mut self, reason: &str, retry_after: Option<f64>, now: f64, audience: Option<String>) {
        if let Some(p) = self.presence.as_mut() {
            p.refused_for(audience.as_deref(), reason, retry_after.map(|r| r as i64), now as i64);
        }
    }

    fn sign_presence(&mut self, out: Option<Value>, now: i64) -> Result<Option<String>, JsValue> {
        let Some(p) = out else { return Ok(None) };
        let lifetime = self.presence.as_ref().map_or(300, |p| p.lifetime());
        // P§12.2: a sealed scope's record is sealed at its current epoch
        self.core.sign_presence(p, now, lifetime).map(Some).map_err(js)
    }

    /// A signed `subscribe` to `target`'s presence at its authority `authority` (the relay that answers for it,
    /// §9.3), for `expires_in` seconds (at most 3,600 for presence; a renewal replaces). Returns the frame, the
    /// subscription's id and how many grants it presents; the host sends the frame on its connection to that relay. It lists `presence/0.2`,
    /// so sealed records come too and are opened with the keys our grants carried. With `target` our own identity it
    /// is our own watch (P§6 rule 1), from which a sibling's higher epoch is adopted ([`Endpoint::presence_notify`]).
    /// Spec: §9.3, P§3, P§12.4, P§12.5.
    pub fn presence_subscribe(&mut self, target: &str, authority: &str, expires_in: f64, now: f64) -> Result<Ts<PresenceSubscription>, JsError> {
        // P§13.2 (2.0, spec-gap 275): resting records too: a phone that sleeps is reachable
        let profiles = [dsip_broadcast::PROFILE, dsip_core::presence_seal::PROFILE, dsip_core::PRESENCE_RESTING_PROFILE];
        let mut p = json!({"dsip": dsip_core::version::version_block(&self.supported, &profiles),
                           "type": "subscribe", "to": authority, "target": target, "events": ["presence"], "expires_in": expires_in as i64});
        // P§6: presence is private by default; the grants we hold from the target admit us
        let claims = self.core.presence_claims(target, now as i64);
        let presented = claims.len();
        if presented > 0 {
            p["claims"] = Value::Array(claims);
        }
        let frame = self.core.sign_payload(p, now as i64, 30)?;
        let sub = Envelope::from_frame(&frame)
            .ok()
            .and_then(|e| dsip_core::b64::decode(&e.payload))
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v["id"].as_str().map(String::from))
            .unwrap_or_default();
        // §9.3: a renewal replaces the subscription; the watch follows the new one
        self.watches.retain(|_, w| w.target() != target);
        self.watches.insert(sub.clone(), dsip_broadcast::presence::Watch::new(target));
        Ok(PresenceSubscription { frame, subscription: sub, grants: presented }.into_ts()?)
    }

    /// A verified presence `notify` payload (from a `received` event). Each carried record is verified here, independently
    /// of the authority, and a sealed one opened with the keys our grants from the target carried. Returns the
    /// target's presence (P§4: `source` is `record`, `assertion` — the authority's claim — or `none`; P§12.4:
    /// `unreadable` lists the devices whose records we hold no key for), or nothing when it is for no presence watch
    /// of ours or out of order.
    ///
    /// On our own watch it returns `{own: true, events}` instead: each record of a sibling device may carry a higher
    /// epoch, which this device adopts, re-granting the grants that carry it; the events are driven like
    /// [`Endpoint::local`]'s. Spec: §9.3, P§3, P§4, P§12.4, P§12.5.
    pub fn presence_notify(&mut self, payload: Ts<Json>, now: f64) -> Result<Option<Ts<Notified>>, JsError> {
        let payload = payload.to_rust()?.0;
        let Some(sub) = payload["subscription"].as_str().map(String::from) else { return Ok(None) };
        let core = &self.core;
        let Some(w) = self.watches.get_mut(&sub) else { return Ok(None) };
        if !w.notify(&payload, |f| core.verify_record(f, now as i64)) {
            return Ok(None);
        }
        let terminated = w.terminated();
        let out = if w.target() == core.keys().identity {
            let me = core.keys().identity.clone();
            let mut events = vec![];
            for f in payload["body"]["records"].as_array().into_iter().flatten().filter_map(|r| r["frame"].as_str()) {
                if let Some((rec, identity)) = self.core.verify_record(f, now as i64) {
                    if identity == me && rec["device"] == rec["from"] {
                        events.extend(self.core.own_record(&rec, now as i64)?);
                    }
                }
            }
            let events = self.calls.observe(&mut self.core, events, now as i64)?;
            Notified::Own(OwnPresence { own: true, target: me, events, terminated })
        } else {
            Notified::Presence(presence_of(&self.core, w, now as i64))
        };
        if terminated {
            self.watches.remove(&sub);
        }
        Ok(Some(out.into_ts()?))
    }

    /// The authority refused the subscription `subscription` (a `reject`, §9.3): its watch is dropped, so nothing is
    /// shown for a target we may not watch.
    pub fn presence_rejected(&mut self, subscription: &str) {
        self.watches.remove(subscription);
    }

    /// Every watched identity's presence at `now`, as [`Endpoint::presence_notify`] gives it (records expire, P§4); our
    /// own watch, and a watch the authority has not answered yet, are not listed.
    pub fn presence_all(&self, now: f64) -> Result<Ts<Presences>, JsError> {
        let me = &self.core.keys().identity;
        let all = self.watches.values().filter(|w| w.target() != me && w.notified()).map(|w| presence_of(&self.core, w, now as i64));
        Ok(Presences(all.collect()).into_ts()?)
    }

    /// Present `delegation` (an envelope frame), the renewal of this device's delegation, in every header from now on
    /// and in the next `hello`; `false`, and nothing changes, unless it names this identity and device (§7.4
    /// "Lifetime", 2.0, spec-gap 231).
    pub fn set_delegation(&mut self, delegation: &str) -> bool {
        Envelope::from_frame(delegation).is_ok_and(|d| self.core.set_delegation(d))
    }

    /// The client `hello` frame to send first on the connection dialled at `url`, which it names as its `uri` (§13.2).
    pub fn hello_frame(&mut self, url: &str, now: f64) -> String {
        let id = self.core.new_id(now as i64);
        self.hello_id = Some(id.clone());
        // §7.4 "Presented alongside" (2.0, spec-gap 232): with the identity's revocations this engine holds
        let revocations = self.core.presented_revocations(now as i64);
        client_hello_presenting(self.core.keys(), &self.supported, &id, url, now as i64, &revocations).frame()
    }

    /// Verify the relay's `hello` (must echo our id, §20.5): its DID and capabilities, or the verdict's code.
    pub fn relay_hello(&mut self, frame: &str, now: f64) -> Result<Ts<RelayHello>, JsError> {
        let sent = self.hello_id.clone().unwrap_or_default();
        let out = match verify_relay_hello(frame, &sent, now as i64, &self.resolver, &mut self.seen, &self.supported) {
            Ok(r) => RelayHello::Ok { ok: true, did: r.did, capabilities: r.capabilities },
            Err(v) => RelayHello::Refused { ok: false, code: v.to_expect()["code"].clone(), detail: v.detail },
        };
        Ok(out.into_ts()?)
    }

    /// Our DIDs and display name.
    pub fn whoami(&self) -> Result<Ts<Whoami>, JsError> {
        let k = self.core.keys();
        Ok(Whoami { identity: k.identity.clone(), device: k.device.did(), display_name: k.display_name.clone() }.into_ts()?)
    }

    /// A fresh ULID.
    pub fn new_id(&mut self, now: f64) -> String {
        self.core.new_id(now as i64)
    }

    /// Whether the next `invite`/`update` offers video (its descriptors must match the SDP that rides with it, B§2.1).
    pub fn set_video(&mut self, video: bool) {
        self.core.set_video(video);
    }

    /// Video codec registry ids the next offer lists; they must appear as `rtpmap`s in the SDP (B§3.4).
    pub fn set_video_codecs(&mut self, ids: Vec<String>) {
        self.core.set_video_codecs(ids);
    }

    /// A local event (README vocabulary), with what the host supplies for its message beside it: `sdp` on
    /// `place_call`, `accept`, `update` and `answer_update`; `claims` (§18.1) and `patch` (`{direction?,
    /// recording_session?, destination?}`, C§6, N§4.1) and `clear_without_key` (§10.4) on `place_call`; `data` on `info` (B§4).
    pub fn local(&mut self, event: Ts<LocalCommand>, now: f64) -> Result<Ts<CallOuts>, JsError> {
        let out = self.core.command(event.to_rust()?.into_command(), now as i64)?;
        self.observe_ts(out, now)
    }

    /// An inbound frame.
    pub fn inbound(&mut self, frame: &str, now: f64) -> Result<Ts<CallOuts>, JsError> {
        let out = self.core.inbound(frame, now as i64)?;
        self.observe_ts(out, now)
    }

    /// Advance the clock; due timers fire.
    pub fn tick(&mut self, now: f64) -> Result<Ts<CallOuts>, JsError> {
        let out = self.core.tick(now as i64)?;
        self.observe_ts(out, now)
    }

    fn observe_ts(&mut self, events: Vec<CoreEvent>, now: f64) -> Result<Ts<CallOuts>, JsError> {
        let out = self.calls.observe(&mut self.core, events, now as i64)?;
        Ok(CallOuts(out).into_ts()?)
    }

    /// What is known of the key agreement key of `did`: `held`, `none` (its DID document is held and names none), or
    /// `not-found`: the page then looks it up, and asks its user before it places a call without it.
    ///
    /// Spec: §10.4 "A key that was not found" (2.0, spec-gap 257).
    pub fn recipient_key(&self, did: &str, now: f64) -> String {
        match self.core.recipient_key(did, now as i64) {
            RecipientKey::Held(_) => "held",
            RecipientKey::None => "none",
            RecipientKey::NotFound => "not-found",
        }
        .into()
    }

    /// Whether the bodies of `session` are sealed, as the last `bodies` event said: `undefined` before the first. Spec:
    /// §10.4 "Who seals" (2.0, spec-gap 257).
    pub fn bodies_sealed(&self, session: &str) -> Option<bool> {
        self.core.bodies_sealed(session)
    }

    /// Place a call to `to` with what the invite carries beside its SDP (`{claims?, patch?, clear_without_key?}`, as
    /// `place_call` takes them). The events ask for the SDP offer (`media_request` `offer`), and the invite goes out once
    /// [`Endpoint::media`] hands it back (§16.3). An error, with nothing sent and no media asked for, when the callee's key
    /// was not found and `clear_without_key` does not say that the user chose to call all the same (§10.4; 2.0, spec-gap
    /// 257).
    pub fn place(&mut self, to: &str, invite: Ts<Invite>, now: f64) -> Result<Ts<Placed>, JsError> {
        let invite = Invite { sdp: None, ..invite.to_rust()? };
        let (session, events) = self.calls.place(&mut self.core, to, invite, now as i64)?;
        Ok(Placed { session, events }.into_ts()?)
    }

    /// What the user asks of a call.
    pub fn call(&mut self, command: Ts<CallCommand>, now: f64) -> Result<Ts<CallOuts>, JsError> {
        let out = self.calls.command(&mut self.core, command.to_rust()?, now as i64)?;
        Ok(CallOuts(out).into_ts()?)
    }

    /// The page's answer to a `media_request` (`offer`, `answer`), or a local ICE candidate (`candidate`: `null` at
    /// the end).
    pub fn media(&mut self, result: Ts<MediaResult>, now: f64) -> Result<Ts<CallOuts>, JsError> {
        let out = self.calls.media(&mut self.core, result.to_rust()?, now as i64)?;
        Ok(CallOuts(out).into_ts()?)
    }

    /// The outcome of a `resolve` event: the DID document fetched for `did` (JSON), or `""` when the fetch failed
    /// (`error` says why). A document is held from now on, for calls and for relay `hello`s alike (§8.1, §8.4); the
    /// frames that waited for it are verified.
    pub fn resolved(&mut self, did: &str, doc_json: &str, error: &str, now: f64) -> Result<Ts<CallOuts>, JsError> {
        let result = match serde_json::from_str::<dsip_core::did::DidDocument>(doc_json) {
            Ok(d) if d.id == did => {
                self.resolver.insert(d.clone());
                Ok(d)
            }
            Ok(d) => Err(dsip_core::did::ResolveError::Fetch { did: did.into(), detail: format!("the document is for {}", d.id) }),
            Err(e) => Err(dsip_core::did::ResolveError::Fetch { did: did.into(), detail: if error.is_empty() { e.to_string() } else { error.into() } }),
        };
        let out = self.core.resolved(did, result, now as i64)?;
        self.observe_ts(out, now)
    }

    /// The other side's recording in `session` (C§4), or nothing for a session that is not a call.
    pub fn recording(&self, session: &str) -> Result<Option<Ts<Consent>>, JsError> {
        Ok(self.calls.consent(session).map(|c| Consent(c).into_ts()).transpose()?)
    }

    /// Whether the other side's recording holds our media in `session` (C§4).
    pub fn holds_media(&self, session: &str) -> bool {
        self.calls.holds_media(session)
    }

    /// Seconds until the next timer, or -1.
    pub fn next_deadline(&self) -> f64 {
        self.core.endpoint().next_deadline().map(|d| d as f64).unwrap_or(-1.0)
    }

    /// Session snapshot (README shape) for one session id.
    pub fn session(&self, id: &str) -> Result<Ts<Sessions>, JsError> {
        Ok(Sessions(self.core.endpoint().snapshot([id.to_string()])).into_ts()?)
    }

    /// Contacts snapshot (README shape).
    pub fn contacts_snapshot(&self) -> Result<Ts<Contacts>, JsError> {
        Ok(Contacts(self.core.endpoint().contacts.snapshot()).into_ts()?)
    }

    /// Pending introductions, `[id, identity]` each.
    pub fn requests(&self) -> Result<Ts<Requests>, JsError> {
        Ok(Requests(self.core.requests()).into_ts()?)
    }

    /// Export persisted first-contact state (store it; reload with [`Endpoint::load_contacts`]).
    pub fn contacts_json(&self) -> String {
        let mut file = self.core.contacts();
        if let Some(before) = &self.change_unsent {
            file.presence_secret = before.clone();
        }
        serde_json::to_string(&file).unwrap_or_else(|_| "{}".into())
    }

    /// Import persisted first-contact state.
    pub fn load_contacts(&mut self, json_text: &str) {
        if let Ok(f) = serde_json::from_str::<ContactFile>(json_text) {
            self.core.load_contacts(&f);
            // P§12.5: the key agreement key changed after this was stored
            self.change_unsent = self.core.presence_change_waits().then_some(f.presence_secret);
        }
    }

    /// Hold a DID document for resolution (§8.1: the document is the authority for its DID; the host obtained it, as
    /// the CLI's `--did-document`): `did:web` signers verify against it. Returns false for a value that is not a
    /// document.
    pub fn add_document(&mut self, doc: Ts<Json>) -> Result<bool, JsError> {
        Ok(match serde_json::from_value::<dsip_core::did::DidDocument>(doc.to_rust()?.0) {
            Ok(d) => {
                self.resolver.insert(d.clone());
                self.core.add_document(d);
                true
            }
            Err(_) => false,
        })
    }

    /// Hold key records (§7.2), unpadded base64url, as a verified hint's credential bundle carries them (DHT Hints
    /// Profile §5): what their `did:dsip`s sign then verifies here, and what is sealed to one goes to its `#ka`
    /// (§10.4 rule 3). A record counts only for the DID it hashes to. Returns how many were records.
    pub fn hold_key_records(&mut self, records: Vec<String>) -> usize {
        self.core.hold_key_records(&records)
    }

    /// Hold another identity's key agreement delegation (as its hint carries it), when it verifies: sealing to that
    /// identity uses its key from now on (§7.3, spec-gap 179). Whether it was taken.
    pub fn hold_key_agreement(&mut self, credential: Ts<Json>, now: f64) -> Result<bool, JsError> {
        Ok(self.core.hold_key_agreement(&credential.to_rust()?.0, now as i64))
    }

    /// Hold a `delegation-revocation` frame (one we signed, or one handed to us): every later verification applies
    /// it (§7.4, v0.8: "any store they hold"). Returns false for text that is not a frame.
    pub fn hold_revocation(&mut self, frame: &str) -> bool {
        match Envelope::from_frame(frame) {
            Ok(e) => {
                self.core.hold_revocation(e);
                true
            }
            Err(_) => false,
        }
    }
}

/// Choose a peer's mailbox (M§4.2, §8.1): its DID document's `DSIPMailbox` entries when it has a document held here,
/// else the `DSIPMailbox` endpoints of its reachability hint (`hint_select`'s `endpoints`), through the vector-pinned
/// `select_mailbox`, with the selected entry and its URI.
#[wasm_bindgen]
pub fn mailbox_select(document: Ts<Json>, hint_endpoints: Ts<Json>) -> Result<Ts<Mailbox>, JsError> {
    let doc = document.to_rust()?.0;
    let document_entries: Vec<Value> = doc["service"].as_array().into_iter().flatten()
        .filter(|s| s["type"] == "DSIPMailbox").map(|s| s["serviceEndpoint"].clone()).collect();
    let hint_entries: Vec<Value> = serde_json::from_value::<Vec<Value>>(hint_endpoints.to_rust()?.0).unwrap_or_default().into_iter()
        .filter(|e| e["service"] == "DSIPMailbox")
        .map(|mut e| { if let Some(m) = e.as_object_mut() { m.remove("service"); } e }).collect();
    let all: Vec<Value> = document_entries.iter().chain(hint_entries.iter()).cloned().collect();
    let mut out = dsip_messaging::client::select_mailbox(&json!({"document_entries": document_entries, "hint_entries": hint_entries}));
    let entry = all.iter().find(|e| e["mailbox"] == out["selected"]).cloned().unwrap_or(Value::Null);
    out["uri"] = entry["uri"].clone();
    out["entry"] = entry; // M§4.2: `accepts` and `voicemail` are read from the selected entry
    Ok(Mailbox(out).into_ts()?)
}

/// Whether the caller may offer to record a voicemail after an attempt ended (M§13.2, the pinned rule), and its kind:
/// `entry_json` the callee's selected `DSIPMailbox` entry, `can_send` from [`messaging::Messenger::can_send`],
/// `outcome_type` `reject` or `cancel` (our own), `reason` its token, `call_video` whether the attempt offered video
/// (spec-gap 184; absent is false).
#[wasm_bindgen]
pub fn voicemail_offer(entry: Ts<Json>, can_send: bool, outcome_type: &str, reason: &str, call_video: Option<bool>)
                       -> Result<Ts<Voicemail>, JsError> {
    let entry = entry.to_rust()?.0;
    let out = dsip_messaging::client::voicemail_offer(&json!({"voicemail": entry["voicemail"], "can_send": can_send,
        "outcome": {"type": outcome_type, "reason": reason}, "call_video": call_video.unwrap_or(false),
        "accepts": entry["accepts"]}));
    Ok(Voicemail(out).into_ts()?)
}

/// Re-issue this identity's delegation with `dsip.messaging` (M§4.3), and `extra` when given (`dsip.record` for a
/// record-keeper, C§9), when the identity key is on this device: the identity JSON with the new delegation (see
/// [`messaging::redelegate`]).
#[wasm_bindgen]
pub fn redelegate(identity_json: &str, now: f64, extra: Option<String>) -> Result<String, JsValue> {
    messaging::redelegate(identity_json, now as i64, extra.as_deref())
}
