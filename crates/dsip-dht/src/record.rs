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
    /// The `delegation-revocation` records it carries, at most [`BUNDLE_MAX_REVOCATIONS`], as presented: the bundle
    /// check holds them to the schema alone, and one that does not verify as a revocation by the subject is
    /// ignored when a hint binds.
    ///
    /// Spec: DHT Hints Profile §2.1 (2.0, spec-gap 232).
    pub revocations: Vec<Envelope>,
}

/// The most `delegation-revocation` records a credential bundle may carry.
///
/// Spec: DHT Hints Profile §2.1 (2.0, spec-gap 232); the `credential-bundle` schema enforces it.
pub const BUNDLE_MAX_REVOCATIONS: usize = 2;

/// The bundles a node or a reader holds, as hint verification asks for them.
///
/// Spec: DHT Hints Profile §4 steps 1–2 — a hint is verified with the bundle it names, and (2.0, spec-gap 232) with
/// the revocations of every bundle held for its subject.
pub trait HeldBundles {
    /// The bytes of the bundle named `name` (a hint's `credentials`, [`bundle_name`]), if held.
    fn named(&self, name: &str) -> Option<Vec<u8>>;
    /// The bytes of the bundles held that may be of `subject`: every one held for it. One of another subject, or
    /// one that does not pass its check, is not read.
    fn of_subject(&self, subject: &str) -> Vec<Vec<u8>>;
}

/// A set of bundles held together: what a reader was given with the records of one DID, or a waker holds for a
/// device.
impl HeldBundles for [Vec<u8>] {
    fn named(&self, name: &str) -> Option<Vec<u8>> {
        self.iter().find(|b| bundle_name(b) == name).cloned()
    }

    fn of_subject(&self, _subject: &str) -> Vec<Vec<u8>> {
        self.to_vec()
    }
}

/// Bundles found by name alone: the holder cannot say which others are of a subject.
struct ByName<'f>(&'f dyn Fn(&str) -> Option<Vec<u8>>);

impl HeldBundles for ByName<'_> {
    fn named(&self, name: &str) -> Option<Vec<u8>> {
        (self.0)(name)
    }

    fn of_subject(&self, _subject: &str) -> Vec<Vec<u8>> {
        vec![]
    }
}

/// Check a credential bundle for a hint of `subject`, in the profile's order, refusing it as a whole on the first
/// failure: `credentials-invalid` unless it is at most 32,768 bytes, parses as a §10.3 JSON object valid against
/// `credential-bundle`, its `subject` is the hint's, and every entry of `keys` is a key record of that subject or of
/// the `device` its `delegation` names; `delegation-invalid` unless `delegation`, when present, passes stages 2–6
/// with the bundle's `keys` presented, is a `DeviceDelegation` for the subject signed by a key of the subject, and
/// keeps §7.4's `mls_key` rule and its lifetime rule (2.0, spec-gap 231); `key-agreement-invalid` unless `key_agreement`, when present, verifies as a key
/// agreement delegation of the subject with the clock at its own `issued_at`. Capability, expiry and revocation of
/// the delegation are judged when a hint binds. `revocations` (2.0, spec-gap 232) is held to the schema alone, at
/// most [`BUNDLE_MAX_REVOCATIONS`] envelope objects: an entry that does not verify is ignored when a hint binds
/// and refuses nothing here.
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
    // the schema held each entry to an envelope object
    let revocations = b["revocations"].as_array().into_iter().flatten().filter_map(|r| Envelope::from_value(r).ok()).collect();
    Ok(Bundle { subject: subject.to_string(), keys, delegation, key_agreement, revocations })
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

/// Which record a [`Put`] puts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutKind {
    /// The credential bundle a hint names.
    Bundle,
    /// The hint.
    Hint,
}

/// One put on the overlay: a record is stored under `key` at the nodes closest to `near`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Put {
    /// The record.
    pub record: PutKind,
    /// The key it is stored under.
    pub key: Vec<u8>,
    /// The key whose closest nodes store it.
    pub near: Vec<u8>,
}

/// What putting a hint of `subject` that names the bundle `credentials` on the overlay puts, in order: the bundle at
/// the nodes closest to its key; the hint, under its own key, at the nodes closest to that key, and at the nodes
/// closest to the bundle's, so that a node that holds the bundle holds what names it. Without `credentials` (or with
/// something that is no bundle's name, which no hint that verifies has): the hint, near its own key.
///
/// Spec: DHT Hints Profile §3 "Where a record is put" (2.0, spec-gap 252).
pub fn puts(subject: &str, credentials: Option<&str>) -> Vec<Put> {
    let of_subject = key_for(subject);
    let hint = |near: &[u8]| Put { record: PutKind::Hint, key: of_subject.clone(), near: near.to_vec() };
    match credentials.and_then(bundle_key_of_name) {
        Some(of_bundle) => {
            vec![Put { record: PutKind::Bundle, key: of_bundle.clone(), near: of_bundle.clone() }, hint(&of_subject), hint(&of_bundle)]
        }
        None => vec![hint(&of_subject)],
    }
}

/// Run a conformance vector of kind `dht` with `check: "puts"`.
///
/// Spec: DHT Hints Profile §3 (2.0, spec-gap 252); vectors README, kind `dht`, "Where a record is put".
pub fn run_puts_vector(v: &Value) -> Value {
    let hint = &v["input"]["hint"];
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let puts: Vec<Value> = puts(hint["subject"].as_str().unwrap_or(""), hint["credentials"].as_str())
        .iter()
        .map(|p| json!({"record": if p.record == PutKind::Bundle { "bundle" } else { "hint" }, "key": hex(&p.key), "near": hex(&p.near)}))
        .collect();
    json!({"verdict": "accept", "puts": puts})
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

/// Build a hint payload with a fresh id, issued at `issued_at`, which is also its `seq`. `credentials` is the name of
/// the bundle that verifies it ([`bundle_name`]); `None` for a `did:web` subject's hint signed by a key of its
/// document, which needs none.
///
/// Spec: DHT Hints Profile §2 (2.0, spec-gap 233) — a hint's `seq` is its `issued_at`: a publisher orders its hints by
/// the time it issues them.
pub fn hint_payload(subject: &str, from: &str, endpoints: &[Endpoint], issued_at: i64, ttl_s: i64, credentials: Option<&str>) -> Value {
    hint_payload_with_id(subject, from, endpoints, issued_at, ttl_s, credentials, Ulid::generate().as_str())
}

/// Build a hint payload under a caller-supplied id (a host whose clock and randomness are its own, such as wasm); its
/// `seq` is `issued_at`.
///
/// Spec: DHT Hints Profile §2 (2.0, spec-gap 233).
pub fn hint_payload_with_id(
    subject: &str,
    from: &str,
    endpoints: &[Endpoint],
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
    // Hints Profile §2 (2.0, spec-gap 233): `seq` is `issued_at`
    p["seq"] = issued_at.into();
    p["issued_at"] = issued_at.into();
    p["expires_at"] = (issued_at + ttl_s).into();
    p
}

/// A credential bundle's bytes (DHT Hints Profile §2.1): the subject's key record (a `did:dsip` subject's), the
/// signing device's record and its delegation, and the subject's key agreement delegation. Publish it once; every
/// hint signed with these credentials names it.
pub fn bundle_bytes(subject: &str, keys: &[String], delegation: Option<&Envelope>, key_agreement: Option<&Value>) -> Vec<u8> {
    bundle_bytes_with(subject, keys, delegation, key_agreement, &[])
}

/// [`bundle_bytes`], also carrying `revocations`: the subject's `delegation-revocation` records, the first
/// [`BUNDLE_MAX_REVOCATIONS`] of them (a caller with more gives the newest first).
///
/// Spec: DHT Hints Profile §2.1 (2.0, spec-gap 232) — a publisher whose identity has revoked a device SHOULD carry
/// them, newest first, until D-Delegation after each one's `revoked_at`.
pub fn bundle_bytes_with(subject: &str, keys: &[String], delegation: Option<&Envelope>, key_agreement: Option<&Value>, revocations: &[Envelope]) -> Vec<u8> {
    let mut b = json!({"subject": subject, "keys": keys});
    if let Some(d) = delegation {
        b["delegation"] = serde_json::to_value(d).expect("envelope serializes");
    }
    if let Some(k) = key_agreement {
        b["key_agreement"] = k.clone();
    }
    if !revocations.is_empty() {
        b["revocations"] = revocations.iter().take(BUNDLE_MAX_REVOCATIONS).map(|r| serde_json::to_value(r).expect("envelope serializes")).collect();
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
    /// The revocations of the hint's subject that the bundles held for it carry and that verify as the subject's,
    /// with the key records the hint is verified with. Set whenever the hint got as far as its binding, also when
    /// it was then refused.
    ///
    /// Spec: DHT Hints Profile §4 step 2 (2.0, spec-gap 232) — a node SHOULD keep the revocations it has verified
    /// for as long as it holds any hint of their subject.
    pub revocations: Vec<Envelope>,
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

/// [`evaluate_held`] for a holder that finds a bundle by its name and cannot say which others it holds for a
/// subject: `bundle` gives the bytes of a held credential bundle by its name, and the revocations counted are those
/// of the bundle the hint names.
pub fn evaluate_with(frame: &str, ctx: &Context, existing: Option<&Envelope>, bundle: &dyn Fn(&str) -> Option<Vec<u8>>) -> Evaluation {
    evaluate_held(frame, ctx, existing, &ByName(bundle))
}

/// Verify a hint frame and resolve it against an optional existing record, with the credential bundles `held`.
///
/// Pipeline (DHT Hints Profile §4 steps 1–2; the first failure is the verdict): envelope stages 2–3 → `hint-header`
/// when the protected header carries `delegations`, `dsip_keys` or `revocations` → the payload parse, here before
/// the signature because the payload names what the signature is checked with → `hint-too-large` →
/// `credentials-missing` and the bundle check → the envelope pipeline from stage 4, with the bundle's keys and
/// delegation presented, the delegation's time judged at the hint's own `issued_at`, and the revocations of every
/// held bundle that passes its check for the hint's subject counted (whichever bundle the hint names, and also
/// when it names none; each verified with the key records the hint itself is verified with: the holder's own and
/// the named bundle's `keys`) → `identity == subject` → §11 version → hint schema → §8.3 conflict. `existing` is
/// assumed to have been accepted earlier; only its liveness and `seq` are consulted.
///
/// Spec: DHT Hints Profile §4 steps 1–2 (2.0, spec-gaps 205 and 232).
pub fn evaluate_held(frame: &str, ctx: &Context, existing: Option<&Envelope>, held: &(impl HeldBundles + ?Sized)) -> Evaluation {
    let bundle = |name: &str| held.named(name);
    let reject = |v: Verdict| Evaluation { verdict: v, hint: None, winner: "existing", conflict: Conflict::None, revocations: vec![] };
    let env = match Envelope::from_frame(frame) {
        Ok(e) => e,
        Err(v) => return reject(v),
    };
    let (header, pay, _) = match envelope::verify_shape_and_header(&env) {
        Ok(x) => x,
        Err(v) => return reject(v),
    };
    let header_json: Value = b64::decode(&env.protected).and_then(|raw| serde_json::from_slice(&raw).ok()).unwrap_or_default();
    if ["delegations", "dsip_keys", "revocations"].iter().any(|member| header_json.get(member).is_some()) || header.dsip_keys.is_some() {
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
    // §4 step 2 (2.0, spec-gap 232): the revocations of every held bundle of this subject that passes its check,
    // the named one among them
    let subject = unverified["subject"].as_str().unwrap_or_default();
    let mut revocations: Vec<Envelope> = checked.iter().flat_map(|b| b.revocations.clone()).collect();
    let named = unverified.get("credentials").and_then(Value::as_str);
    for other in held.of_subject(subject) {
        if named.is_some_and(|name| bundle_name(&other) == name) {
            continue; // read above
        }
        if let Ok(b) = check_bundle(&other, subject, ctx) {
            revocations.extend(b.revocations.into_iter().filter(|r| !revocations.contains(r)).collect::<Vec<_>>());
        }
    }
    let beside = Presented {
        records: checked.as_ref().map_or(&none, |b| &b.keys),
        delegations: &delegations,
        binding_now: unverified["issued_at"].as_i64(),
        revocations: &revocations,
    };
    // those that are the subject's own, for a holder that keeps them
    let verified = |ctx: &Context| -> Vec<Envelope> {
        revocations
            .iter()
            .filter(|r| dsip_core::delegation::revocation_of(r, ctx, beside.records).is_some_and(|rev| rev.subject == subject))
            .cloned()
            .collect()
    };
    let ver = match envelope::verify_presented(&env, ctx, None, &beside) {
        Ok(v) => v,
        Err(v) => {
            let kept = if v.code == Some(RejectCode::DelegationRevoked) { verified(ctx) } else { vec![] };
            return Evaluation { revocations: kept, ..reject(v) };
        }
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
    Evaluation { verdict: envelope::accept_verdict(&ver), hint: Some(hint), winner, conflict, revocations: verified(ctx) }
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
    select_held(frames, ctx, &ByName(bundle))
}

/// [`select`] with the credential bundles `held`: each record is verified with the bundle it names and with the
/// revocations of every bundle held for its subject ([`evaluate_held`]). The winner's bundle is where the reader
/// takes the subject's key records and key agreement delegation from ([`Hint::keys`], [`Hint::key_agreement`]).
///
/// Spec: DHT Hints Profile §5; §4 step 2 (2.0, spec-gap 232) — a reader counts the verified revocations of every
/// bundle it holds for the subject.
pub fn select_held(frames: &[String], ctx: &Context, held: &(impl HeldBundles + ?Sized)) -> (Option<Hint>, Vec<(String, Value)>) {
    let mut best: Option<(Hint, Envelope)> = None;
    let mut report = vec![];
    for f in frames {
        let ev = evaluate_held(f, ctx, best.as_ref().map(|(_, e)| e), held);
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
