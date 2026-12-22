//! Hint records: key derivation, construction, verification, and §8.3 conflict resolution.
//!
//! Spec: §8.3 (conflict rules), §8.5 (hints, not authority), §7.4 (delegated
//! signers), §12.9 (the envelope replay window applies to hints too); DHT Hints Profile §2 (the thin hint), §2.1
//! (the credential bundle and its check), §4 (verification).
//!
//! A hint is a DSIP-JOSE envelope whose payload is
//! `{"type":"reachability-hint","subject":DID,"endpoints":[{uri,bindings}],"seq":N,"credentials":…}`. It presents
//! nothing in its protected header: what verifies it is the credential bundle its payload names by SHA-256
//! ([`check_bundle`]). The DHT key is the SHA-256 multihash of the normalized subject DID.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use dsip_core::b64;
use dsip_core::did::{record_keys, KeyRecords};
use dsip_core::envelope::{self, Context, Envelope, Presented};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_core::version::check_version;
use dsip_core::{RejectCode, Verdict};
use dsip_schema::validate_against;

/// Payload `type` of a hint.
pub const HINT_TYPE: &str = "reachability-hint";

/// The most bytes a hint's encoded envelope may have.
///
/// Spec: DHT Hints Profile §2.
pub const HINT_MAX_BYTES: usize = 8_192;

/// The most bytes a credential bundle may have.
///
/// Spec: DHT Hints Profile §2.1.
pub const BUNDLE_MAX_BYTES: usize = 32_768;

/// What a hint's `credentials` holds: the unpadded base64url of SHA-256 of the bundle's bytes.
///
/// Spec: DHT Hints Profile §2, §2.1.
pub fn bundle_name(bundle: &[u8]) -> String {
    b64::encode(&Sha256::digest(bundle))
}

/// The overlay key of a credential bundle: the `sha2-256` multihash (`0x12 0x20` ‖ digest) of its bytes.
///
/// Spec: DHT Hints Profile §3.
pub fn bundle_key(bundle: &[u8]) -> Vec<u8> {
    let mut key = vec![0x12, 0x20];
    key.extend_from_slice(&Sha256::digest(bundle));
    key
}

/// The overlay key of the bundle a hint names in `credentials` ([`bundle_name`]); `None` when `name` is not the
/// unpadded base64url of 32 bytes.
///
/// Spec: DHT Hints Profile §2, §3.
pub fn bundle_key_of_name(name: &str) -> Option<Vec<u8>> {
    let digest = b64::decode(name).filter(|d| d.len() == 32 && b64::encode(d) == name)?;
    let mut key = vec![0x12, 0x20];
    key.extend_from_slice(&digest);
    Some(key)
}

/// Check a credential bundle that arrives by itself (a node asked to store one, DHT Hints Profile §3, §10): the
/// [`check_bundle`] checks with `subject` the bundle's own. A hint that names it is still checked against its own
/// subject when it is verified.
///
/// Spec: DHT Hints Profile §2.1, §3.
pub fn check_bundle_alone(bundle: &[u8], ctx: &Context) -> Result<Bundle, Verdict> {
    let bad = || Verdict::reject(RejectCode::CredentialsInvalid);
    if bundle.len() > BUNDLE_MAX_BYTES {
        return Err(bad());
    }
    let b = dsip_core::wire::parse_payload(bundle, false).map_err(|_| bad())?;
    let subject = b.get("subject").and_then(Value::as_str).ok_or_else(bad)?.to_string();
    check_bundle(bundle, &subject, ctx)
}

/// A checked credential bundle.
///
/// Spec: DHT Hints Profile §2.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// The identity it is of.
    pub subject: String,
    /// Its key records: the subject's and the delegated device's.
    pub keys: KeyRecords,
    /// The signing device's delegation, if it carries one.
    pub delegation: Option<Envelope>,
    /// The subject's key agreement delegation, if it carries one (core §7.3).
    pub key_agreement: Option<Value>,
}

/// Check a credential bundle for a hint of `subject`, in the profile's order, refusing it as a whole on the first
/// failure: `credentials-invalid` unless it is at most 32,768 bytes, parses as a §10.3 JSON object valid against
/// `credential-bundle`, its `subject` is the hint's, and every entry of `keys` is a key record of that subject or of
/// the `device` its `delegation` names; `delegation-invalid` unless `delegation`, when present, passes stages 2–6
/// with the bundle's `keys` presented, is a `DeviceDelegation` for the subject signed by a key of the subject, and
/// keeps §7.4's `mls_key` rule and its lifetime rule (2.0, spec-gap 231); `key-agreement-invalid` unless `key_agreement`, when present, verifies as a key
/// agreement delegation of the subject with the clock at its own `issued_at`. Capability, expiry and revocation of
/// the delegation are judged when a hint binds.
///
/// Spec: DHT Hints Profile §2.1.
pub fn check_bundle(bundle: &[u8], subject: &str, ctx: &Context) -> Result<Bundle, Verdict> {
    let bad = || Verdict::reject(RejectCode::CredentialsInvalid);
    if bundle.len() > BUNDLE_MAX_BYTES {
        return Err(bad());
    }
    let b = dsip_core::wire::parse_payload(bundle, false).map_err(|_| bad())?;
    if validate_against("credential-bundle", &b).is_err() || b["subject"].as_str() != Some(subject) {
        return Err(bad());
    }
    let delegation = b.get("delegation");
    let device = delegation
        .and_then(|d| b64::decode(d.get("payload")?.as_str()?))
        .and_then(|raw| dsip_core::wire::parse_payload(&raw, false).ok())
        .and_then(|p| p.get("device")?.as_str().map(String::from));
    let mut keys = KeyRecords::new();
    for r in b["keys"].as_array().into_iter().flatten() {
        let raw = r.as_str().and_then(b64::decode).ok_or_else(bad)?;
        if record_keys(subject, &raw).is_none() && !device.as_deref().is_some_and(|d| record_keys(d, &raw).is_some()) {
            return Err(bad());
        }
        keys.insert(&raw);
    }
    let delegation = match delegation {
        None => None,
        Some(d) => {
            let invalid = || Verdict::reject(RejectCode::DelegationInvalid);
            let env = Envelope::from_value(d).map_err(|_| invalid())?;
            let ver = envelope::verify_raw_with(&env, ctx, &keys, false).map_err(|_| invalid())?;
            let p = &ver.payload;
            if p["type"] != "DeviceDelegation"
                || p["subject"].as_str() != Some(subject)
                || !p["device"].is_string()
                || ver.signer_did != subject
                || !dsip_core::delegation::mls_key_rule_holds(p)
                // §7.4 "Lifetime" (2.0, spec-gap 231): one that lasts longer than D-Delegation is no delegation
                || !ctx.delegation_lifetime.admits(p)
            {
                return Err(invalid());
            }
            Some(env)
        }
    };
    let key_agreement = b.get("key_agreement").cloned();
    if let Some(ka) = &key_agreement {
        // the credential's own checks with the clock where its times cannot fail: expiry is not a bundle check
        let at = ka
            .get("payload")
            .and_then(Value::as_str)
            .and_then(b64::decode)
            .and_then(|raw| dsip_core::wire::parse_payload(&raw, false).ok())
            .and_then(|p| p.get("issued_at")?.as_i64());
        if let Err(why) = dsip_schema::key_agreement::verify_with(ka, ctx, &keys, at, Some(subject)) {
            return Err(Verdict::reject(RejectCode::KeyAgreementInvalid).detail(why));
        }
    }
    Ok(Bundle { subject: subject.to_string(), keys, delegation, key_agreement })
}

/// Normalize a DID for keying: the `did:` prefix and method are case-folded;
/// the method-specific id is left as-is (a `did:dsip` is written in lower case, §7.2; other methods' ids may be
/// case-sensitive).
pub fn normalize_did(did: &str) -> String {
    match did.splitn(3, ':').collect::<Vec<_>>().as_slice() {
        [scheme, method, rest] => format!("{}:{}:{}", scheme.to_ascii_lowercase(), method.to_ascii_lowercase(), rest),
        _ => did.to_string(),
    }
}

/// DHT key for a subject DID: multihash `sha2-256` (`0x12 0x20` ‖ digest) of the normalized DID.
pub fn key_for(did: &str) -> Vec<u8> {
    let digest = Sha256::digest(normalize_did(did).as_bytes());
    let mut out = Vec::with_capacity(34);
    out.extend_from_slice(&[0x12, 0x20]);
    out.extend_from_slice(&digest);
    out
}

/// An advertised endpoint: a signaling relay (`service` absent, `DSIPSignaling`), or another DID service type the
/// hint stands in for — `DSIPMailbox` carries that service entry's fields (`mailbox`, `profiles`, `priority`, …;
/// Messaging Profile M§4.2), kept in `extra` exactly as published (profile §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    /// `wss://…` URI.
    pub uri: String,
    /// Bindings, e.g. `["ws/2.0"]`.
    pub bindings: Vec<String>,
    /// Every other field of the endpoint object (`service`, and the service entry's fields).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl Endpoint {
    /// A signaling endpoint (`service` absent).
    pub fn signaling(uri: &str) -> Endpoint {
        Endpoint { uri: uri.to_string(), bindings: vec!["ws/2.0".into()], extra: Default::default() }
    }

    /// The DID service type this endpoint stands in for: `DSIPSignaling` when `service` is absent (profile §2).
    pub fn service(&self) -> &str {
        self.extra.get("service").and_then(|s| s.as_str()).unwrap_or("DSIPSignaling")
    }
}

/// Build a hint payload with a fresh id. `credentials` is the name of the bundle that verifies it
/// ([`bundle_name`]); `None` for a `did:web` subject's hint signed by a key of its document, which needs none.
pub fn hint_payload(subject: &str, from: &str, endpoints: &[Endpoint], seq: i64, issued_at: i64, ttl_s: i64, credentials: Option<&str>) -> Value {
    hint_payload_with_id(subject, from, endpoints, seq, issued_at, ttl_s, credentials, Ulid::generate().as_str())
}

/// Build a hint payload under a caller-supplied id (a host whose clock and randomness are its own, such as wasm).
#[allow(clippy::too_many_arguments)]
pub fn hint_payload_with_id(
    subject: &str,
    from: &str,
    endpoints: &[Endpoint],
    seq: i64,
    issued_at: i64,
    ttl_s: i64,
    credentials: Option<&str>,
    id: &str,
) -> Value {
    let mut p = json!({
        "dsip": {"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []},
        "type": HINT_TYPE,
        "id": id,
        "from": from,
        "subject": subject,
        "endpoints": endpoints,
    });
    if let Some(c) = credentials {
        p["credentials"] = json!(c);
    }
    p["seq"] = seq.into();
    p["issued_at"] = issued_at.into();
    p["expires_at"] = (issued_at + ttl_s).into();
    p
}

/// A credential bundle's bytes (DHT Hints Profile §2.1): the subject's key record (a `did:dsip` subject's), the
/// signing device's record and its delegation, and the subject's key agreement delegation. Publish it once; every
/// hint signed with these credentials names it.
pub fn bundle_bytes(subject: &str, keys: &[String], delegation: Option<&Envelope>, key_agreement: Option<&Value>) -> Vec<u8> {
    let mut b = json!({"subject": subject, "keys": keys});
    if let Some(d) = delegation {
        b["delegation"] = serde_json::to_value(d).expect("envelope serializes");
    }
    if let Some(k) = key_agreement {
        b["key_agreement"] = k.clone();
    }
    serde_json::to_vec(&b).expect("json")
}

/// Sign a hint. Its protected header carries `alg` and `kid` and nothing else (DHT Hints Profile §2): what verifies
/// it is the bundle its payload names.
pub fn sign_hint(payload: &Value, signer: &KeyPair) -> Envelope {
    envelope::sign_presenting(&serde_json::to_vec(payload).expect("json"), signer, &signer.kid(), vec![], vec![])
}

/// A verified hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hint {
    /// Subject DID.
    pub subject: String,
    /// Endpoints.
    pub endpoints: Vec<Endpoint>,
    /// Sequence number.
    pub seq: i64,
    /// Issued at.
    pub issued_at: i64,
    /// Expires at.
    pub expires_at: i64,
    /// Signing DID (device or subject).
    pub signer: String,
    /// The exact frame (for forwarding and storage).
    pub frame: String,
    /// The subject's key agreement delegation in the hint's bundle, verified expiry aside (DHT Hints Profile §2.1;
    /// core §7.3).
    pub key_agreement: Option<Value>,
    /// The name of the credential bundle the hint is verified with, if it names one (DHT Hints Profile §2).
    #[serde(default)]
    pub credentials: Option<String>,
    /// The key records of that bundle, unpadded base64url, each checked to be the subject's or the signing device's
    /// (DHT Hints Profile §2.1, §5): where a reader takes the subject's key record from.
    #[serde(default)]
    pub keys: Vec<String>,
    /// The extensions the hint's own `dsip.extensions` lists (DHT Hints Profile §3): while the hint is verified and
    /// unexpired, its subject saying it supports them (core §19.4, spec-gap 189).
    #[serde(default)]
    pub extensions: Vec<String>,
}

/// Outcome of comparing a verified input against an existing record (§8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Conflict {
    /// No existing live record, or identical record.
    None,
    /// Input has the higher `seq`; it wins.
    NewerSeq,
    /// Input has the lower `seq`; existing wins.
    OlderSeq,
    /// Same key, same `seq`, different content, both live: warn; existing kept.
    SameSeqLive,
}

/// Result of [`evaluate`].
#[derive(Debug)]
pub struct Evaluation {
    /// Verification verdict (accept ⇒ `hint` is `Some`).
    pub verdict: Verdict,
    /// The verified hint.
    pub hint: Option<Hint>,
    /// `input` or `existing`.
    pub winner: &'static str,
    /// Conflict classification.
    pub conflict: Conflict,
}

impl Evaluation {
    /// The vector `expect` projection.
    pub fn to_expect(&self) -> Value {
        if !self.verdict.ok() {
            return self.verdict.to_expect();
        }
        let mut v = self.verdict.to_expect();
        v["winner"] = self.winner.into();
        v["conflict"] = serde_json::to_value(self.conflict).expect("enum");
        v
    }
}

fn payload_of(frame_or_env: &Envelope) -> Option<Value> {
    serde_json::from_slice(&b64::decode(&frame_or_env.payload)?).ok()
}

/// Verify a hint frame with no bundle held, and resolve it against an optional existing record: see
/// [`evaluate_with`].
pub fn evaluate(frame: &str, ctx: &Context, existing: Option<&Envelope>) -> Evaluation {
    evaluate_with(frame, ctx, existing, &|_| None)
}

/// Verify a hint frame and resolve it against an optional existing record. `bundle` gives the bytes of a held
/// credential bundle by its name.
///
/// Pipeline (DHT Hints Profile §4 steps 1–2; the first failure is the verdict): envelope stages 2–3 → `hint-header`
/// when the protected header carries `delegations` or `dsip_keys` → the payload parse, here before the signature
/// because the payload names what the signature is checked with → `hint-too-large` → `credentials-missing` and the
/// bundle check → the envelope pipeline from stage 4, with the bundle's keys and delegation presented and the
/// delegation's time judged at the hint's own `issued_at` → `identity == subject` → §11 version → hint schema →
/// §8.3 conflict. `existing` is assumed to have been accepted earlier; only its liveness and `seq` are consulted.
pub fn evaluate_with(frame: &str, ctx: &Context, existing: Option<&Envelope>, bundle: &dyn Fn(&str) -> Option<Vec<u8>>) -> Evaluation {
    let reject = |v: Verdict| Evaluation { verdict: v, hint: None, winner: "existing", conflict: Conflict::None };
    let env = match Envelope::from_frame(frame) {
        Ok(e) => e,
        Err(v) => return reject(v),
    };
    let (header, pay, _) = match envelope::verify_shape_and_header(&env) {
        Ok(x) => x,
        Err(v) => return reject(v),
    };
    let header_json: Value = b64::decode(&env.protected).and_then(|raw| serde_json::from_slice(&raw).ok()).unwrap_or_default();
    if header_json.get("delegations").is_some() || header_json.get("dsip_keys").is_some() || header.dsip_keys.is_some() {
        return reject(Verdict::reject(RejectCode::HintHeader));
    }
    let unverified = match dsip_core::wire::parse_payload(&pay, true) {
        Ok(p) => p,
        Err(v) => return reject(v),
    };
    if env.frame().len() > HINT_MAX_BYTES {
        return reject(Verdict::reject(RejectCode::HintTooLarge));
    }
    let mut checked: Option<Bundle> = None;
    if let Some(name) = unverified.get("credentials") {
        let Some(bytes) = name.as_str().and_then(bundle) else {
            return reject(Verdict::reject(RejectCode::CredentialsMissing));
        };
        match check_bundle(&bytes, unverified["subject"].as_str().unwrap_or_default(), ctx) {
            Ok(b) => checked = Some(b),
            Err(v) => return reject(v),
        }
    }
    let none = KeyRecords::new();
    let delegations: Vec<Envelope> = checked.iter().filter_map(|b| b.delegation.clone()).collect();
    let beside = Presented {
        records: checked.as_ref().map_or(&none, |b| &b.keys),
        delegations: &delegations,
        binding_now: unverified["issued_at"].as_i64(),
    };
    let ver = match envelope::verify_presented(&env, ctx, None, &beside) {
        Ok(v) => v,
        Err(v) => return reject(v),
    };
    let p = &ver.payload;
    if p.get("subject").and_then(Value::as_str) != Some(ver.identity.as_str()) {
        // A hint binds to its subject: the signer must be (or be delegated by) the subject.
        return reject(Verdict::reject(RejectCode::HintSubjectMismatch));
    }
    let vv = check_version(p, &ctx.supported);
    if !vv.ok() {
        return reject(vv);
    }
    if let Err(e) = validate_against(HINT_TYPE, p) {
        return reject(Verdict::reject(RejectCode::SchemaInvalid).detail(e));
    }
    let hint = Hint {
        subject: ver.identity.clone(),
        endpoints: serde_json::from_value(p["endpoints"].clone()).unwrap_or_default(),
        seq: p["seq"].as_i64().unwrap_or(0),
        issued_at: p["issued_at"].as_i64().unwrap_or(0),
        expires_at: p["expires_at"].as_i64().unwrap_or(0),
        signer: ver.signer_did.clone(),
        frame: frame.to_string(),
        key_agreement: checked.as_ref().and_then(|b| b.key_agreement.clone()),
        credentials: p.get("credentials").and_then(Value::as_str).map(String::from),
        keys: {
            let mut keys: Vec<String> = checked.iter().flat_map(|b| b.keys.dids().filter_map(|d| b.keys.get_b64(d))).collect();
            keys.sort();
            keys
        },
        extensions: serde_json::from_value(p["dsip"]["extensions"].clone()).unwrap_or_default(),
    };
    let (mut winner, mut conflict) = ("input", Conflict::None);
    if let Some(ex_env) = existing {
        if let Some(ex) = payload_of(ex_env) {
            let ex_seq = ex["seq"].as_i64().unwrap_or(0);
            if ex["expires_at"].as_i64().unwrap_or(0) <= ctx.now {
                // §8.3: records past expiration (from expires_at, spec-gap 141) are invalid — the existing one carries no weight
            } else if hint.seq > ex_seq {
                (winner, conflict) = ("input", Conflict::NewerSeq);
            } else if hint.seq < ex_seq {
                (winner, conflict) = ("existing", Conflict::OlderSeq);
            } else if ex_env.payload == env.payload {
                (winner, conflict) = ("existing", Conflict::None);
            } else {
                (winner, conflict) = ("existing", Conflict::SameSeqLive);
            }
        }
    }
    Evaluation { verdict: envelope::accept_verdict(&ver), hint: Some(hint), winner, conflict }
}

/// Fold a set of candidate frames (e.g. every record a GET returned) down to the winning hint.
///
/// Returns the winner and, per candidate, its verdict and conflict classification.
pub fn select(frames: &[String], ctx: &Context) -> (Option<Hint>, Vec<(String, Value)>) {
    select_with(frames, ctx, &|_| None)
}

/// [`select`] with the credential bundles the reader was given or holds: `bundle` gives a bundle's bytes by its
/// name. Each record is verified with the bundle it names, and the winner's is where the reader takes the subject's
/// key records and key agreement delegation from ([`Hint::keys`], [`Hint::key_agreement`]).
///
/// Spec: DHT Hints Profile §5.
pub fn select_with(frames: &[String], ctx: &Context, bundle: &dyn Fn(&str) -> Option<Vec<u8>>) -> (Option<Hint>, Vec<(String, Value)>) {
    let mut best: Option<(Hint, Envelope)> = None;
    let mut report = vec![];
    for f in frames {
        let ev = evaluate_with(f, ctx, best.as_ref().map(|(_, e)| e), bundle);
        report.push((f.clone(), ev.to_expect()));
        if let Some(h) = ev.hint {
            if ev.winner == "input" {
                let env = Envelope::from_frame(f).expect("verified");
                best = Some((h, env));
            }
        }
    }
    (best.map(|(h, _)| h), report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_multihash_of_normalized_did() {
        let k = key_for("DID:KEY:z6MkABC");
        assert_eq!(&k[..2], &[0x12, 0x20]);
        assert_eq!(k, key_for("did:key:z6MkABC"));
        assert_ne!(k, key_for("did:key:z6mkabc"), "method-specific id stays case-sensitive");
    }
}
