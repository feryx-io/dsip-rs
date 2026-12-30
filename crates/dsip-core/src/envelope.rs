//! The DSIP-JOSE envelope: construction, signing, and verification stages 1–11.
//!
//! Spec: §10.2 — the signature covers the exact payload bytes; the `kid` is a
//! DID URL resolved through the DID document and delegation credentials
//! (§7.4), or for a `did:dsip` through a key record held or presented in `dsip_keys` (§7.2); `ML-DSA-65-Ed25519`
//! is the one algorithm, everything else rejected. §12.9 — replay window and
//! id deduplication. §20.6 — ULID/`issued_at` consistency. §13.2 — size cap.
//!
//! The payload is carried as bytes through signature verification and only
//! then decoded. Nothing on the verify path re-serializes JSON.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::b64;
use crate::delegation::{binding_until, Candidates};
use crate::did::{resolve_kid, split_did_url, KeyRecords, Resolver, StaticResolver};
use crate::keys::{self, KeyPair};
use crate::ulid::Ulid;
use crate::verdict::{RejectCode, Verdict};
use crate::version::Supported;
use crate::wire::parse_payload;
use crate::{
    GRANT_MAX_VALIDITY_S, HINT_MAX_VALIDITY_S, INTRODUCTION_MAX_VALIDITY_S, PRESENCE_MAX_VALIDITY_S, REPLAY_WINDOW_S, RESTING_MAX_VALIDITY_S, ULID_TOLERANCE_S,
    WS_MAX_ENVELOPE_BYTES,
};

/// The three-member JWS envelope.
///
/// Spec: §10.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// base64url(protected header JSON).
    pub protected: String,
    /// base64url(payload bytes).
    pub payload: String,
    /// base64url(composite signature over `protected.payload`).
    pub signature: String,
}

impl Envelope {
    /// The `ws/2.0` text frame for this envelope (compact JSON).
    ///
    /// Spec: §13.2 framing — one envelope per text frame.
    pub fn frame(&self) -> String {
        serde_json::to_string(self).expect("envelope serializes")
    }

    /// Parse an envelope from its text: a frame, or a body carried over HTTP. Shape errors become `envelope-shape`, and
    /// so does a text that names a member twice ([`crate::wire::members_once`]), before any signature is computed.
    ///
    /// Spec: §10.2 (2.0, spec-gap 255) — a UTF-8 JSON object of exactly these three members, each named once.
    pub fn from_frame(text: &str) -> Result<Envelope, Verdict> {
        Envelope::of(crate::wire::members_once(text).map_err(|_| Verdict::reject(RejectCode::EnvelopeShape))?)
    }

    /// Parse from a JSON value (the vector `input.envelope` shape), already read from a text that names each member once.
    pub fn from_value(v: &Value) -> Result<Envelope, Verdict> {
        Envelope::of(v.clone())
    }

    /// Spec: §10.2 — an object: serde would take an array of three strings for the three members.
    fn of(v: Value) -> Result<Envelope, Verdict> {
        let shape = || Verdict::reject(RejectCode::EnvelopeShape);
        if !v.is_object() {
            return Err(shape());
        }
        serde_json::from_value(v).map_err(|_| shape())
    }

    /// Parse the compact form, `protected.payload.signature`; `None` unless it has exactly three parts.
    pub fn from_compact(text: &str) -> Option<Envelope> {
        let mut parts = text.split('.');
        let env = Envelope { protected: parts.next()?.to_string(), payload: parts.next()?.to_string(), signature: parts.next()?.to_string() };
        parts.next().is_none().then_some(env)
    }

    /// A credential a verifier holds or a document publishes, in either form: the envelope object or its compact
    /// text.
    ///
    /// Spec: §7.4 (spec-gap 207: a revocation is read in either form wherever it is).
    pub fn from_either(v: &Value) -> Option<Envelope> {
        match v {
            Value::String(s) => Envelope::from_compact(s),
            Value::Object(_) => Envelope::from_value(v).ok(),
            _ => None,
        }
    }
}

/// The most key records a protected header may carry in `dsip_keys`.
///
/// Spec: §7.2.
pub const MAX_DSIP_KEYS: usize = 4;

/// The most `delegation-revocation` records a protected header may carry in `revocations`.
///
/// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232).
pub const MAX_HEADER_REVOCATIONS: usize = 4;

/// Protected header fields DSIP reads.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectedHeader {
    /// MUST be `ML-DSA-65-Ed25519`.
    pub alg: String,
    /// DID URL of the verification method.
    pub kid: String,
    /// Media type hint; `dsip+json` when emitted by this crate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    /// Optional delegation credentials presented inline (Impl, spec-gap 8). Kept as received: an entry that is not
    /// an envelope object links nothing (§7.4), it does not make the header invalid.
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "lenient_array")]
    pub delegations: Vec<Value>,
    /// Key records presented with the envelope, unpadded base64url, at most [`MAX_DSIP_KEYS`].
    ///
    /// Spec: §7.2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsip_keys: Option<Vec<String>>,
    /// `delegation-revocation` records presented with the envelope, each an envelope object, at most
    /// [`MAX_HEADER_REVOCATIONS`]. Kept as received: an object that is no revocation by its subject revokes
    /// nothing and is ignored, it does not make the header invalid.
    ///
    /// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232).
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "lenient_array")]
    pub revocations: Vec<Value>,
}

fn lenient_array<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Value>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Array(a) => a,
        _ => vec![],
    })
}

impl ProtectedHeader {
    /// The presented delegations that are envelope objects.
    pub fn delegation_envelopes(&self) -> Vec<Envelope> {
        self.delegations.iter().filter_map(|d| Envelope::from_value(d).ok()).collect()
    }

    /// The key records the header presents.
    ///
    /// Spec: §7.2.
    pub fn key_records(&self) -> KeyRecords {
        KeyRecords::from_b64(self.dsip_keys.iter().flatten().map(String::as_str))
    }

    /// The presented revocations that are envelope objects, in the order presented.
    ///
    /// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232).
    pub fn revocation_envelopes(&self) -> Vec<Envelope> {
        self.revocations.iter().filter_map(|r| Envelope::from_value(r).ok()).collect()
    }

    /// Parse the protected header bytes: a JSON object with string `alg` and `kid`, whose `dsip_keys`, when present,
    /// is an array of at most [`MAX_DSIP_KEYS`] strings (`null` is not one), and whose `revocations`, when present,
    /// is an array of at most [`MAX_HEADER_REVOCATIONS`] JSON objects (of any content), and which holds no number but
    /// a wire-format integer ([`crate::wire::numbers_are_integers`]), read or not, and no member twice, at any depth
    /// ([`crate::wire::members_once`]). Anything else is
    /// `header-invalid`. The rule is of every protected header parsed, a credential's own included.
    ///
    /// Spec: §10.2, §7.2, §7.4 "Presented alongside" (2.0, spec-gap 232), §10.3 (2.0, spec-gaps 247 and 255).
    pub fn parse(raw: &[u8]) -> Result<ProtectedHeader, Verdict> {
        let bad = || Verdict::reject(RejectCode::HeaderInvalid);
        let h = std::str::from_utf8(raw).ok().and_then(|t| crate::wire::members_once(t).ok()).ok_or_else(bad)?;
        if !crate::wire::numbers_are_integers(raw) {
            return Err(bad()); // §10.3 (2.0, spec-gap 247): the rule of a payload's numbers, for a header
        }
        if !(h.get("alg").is_some_and(Value::is_string) && h.get("kid").is_some_and(Value::is_string)) {
            return Err(bad());
        }
        if let Some(keys) = h.get("dsip_keys") {
            if !keys.as_array().is_some_and(|a| a.len() <= MAX_DSIP_KEYS && a.iter().all(Value::is_string)) {
                return Err(bad());
            }
        }
        if let Some(revocations) = h.get("revocations") {
            // §7.4 (2.0, spec-gap 232): more than 4, a value that is not an array, or an entry that is not an object
            if !revocations.as_array().is_some_and(|a| a.len() <= MAX_HEADER_REVOCATIONS && a.iter().all(Value::is_object)) {
                return Err(bad());
            }
        }
        // `typ` is a hint nothing reads: one that is not a string is dropped, not refused
        let mut h = h;
        if h.get("typ").is_some_and(|t| !t.is_string()) {
            h.as_object_mut().expect("object").remove("typ");
        }
        serde_json::from_value(h).map_err(|_| bad())
    }
}

/// Compact-encode a JSON payload. Field order is whatever the value holds; the
/// signature covers these bytes, and the receiver never re-derives them.
pub fn encode_payload(payload: &Value) -> Vec<u8> {
    serde_json::to_vec(payload).expect("json serializes")
}

/// Sign raw payload bytes, presenting `delegations` and the key records `dsip_keys` in the protected header.
///
/// Spec: §10.2. The signing input is the ASCII `protected + "." + payload`. §7.2 — a sender presents the key
/// records a receiver needs and may not hold.
pub fn sign_presenting(payload: &[u8], signer: &KeyPair, kid: &str, delegations: Vec<Envelope>, dsip_keys: Vec<String>) -> Envelope {
    sign_presenting_with(payload, signer, kid, delegations, dsip_keys, &[])
}

/// [`sign_presenting`], also presenting `revocations` in the protected header: the signer's identity's
/// `delegation-revocation` records, at most [`MAX_HEADER_REVOCATIONS`] (the first that many are carried; a caller
/// with more gives the newest first).
///
/// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232) — a device of a `did:dsip` identity SHOULD present its
/// identity's revocations in every `hello` and in every `invite` and `grant` it sends.
pub fn sign_presenting_with(payload: &[u8], signer: &KeyPair, kid: &str, delegations: Vec<Envelope>, dsip_keys: Vec<String>, revocations: &[Envelope]) -> Envelope {
    let header = ProtectedHeader {
        alg: keys::ALG.into(),
        kid: kid.into(),
        typ: Some("dsip+json".into()),
        delegations: delegations.iter().map(|d| serde_json::to_value(d).expect("envelope serializes")).collect(),
        dsip_keys: (!dsip_keys.is_empty()).then_some(dsip_keys),
        revocations: revocations.iter().take(MAX_HEADER_REVOCATIONS).map(|r| serde_json::to_value(r).expect("envelope serializes")).collect(),
    };
    let protected = b64::encode(&serde_json::to_vec(&header).expect("header"));
    let payload = b64::encode(payload);
    let sig = signer.sign(format!("{protected}.{payload}").as_bytes());
    Envelope { protected, payload, signature: b64::encode(&sig) }
}

/// Sign raw payload bytes, presenting `delegations`, and the signer's own key record when `kid` is its `did:dsip`
/// `#sig` (none for a key of a DID document, which the verifier resolves).
///
/// Spec: §10.2, §7.2 — what can be held or forwarded always carries the records that verify it.
/// Impl: a `did:dsip` signer presents its record with everything it signs through here, and never leaves it out
/// within a connection or session, as §7.2 would let it: this code does not track what each receiver holds.
/// [`sign_presenting`] says exactly what is presented (a reachability hint presents nothing, DHT Hints Profile §2).
pub fn sign_bytes(payload: &[u8], signer: &KeyPair, kid: &str, delegations: Vec<Envelope>) -> Envelope {
    let own = if kid == signer.kid() { vec![signer.record_b64()] } else { vec![] };
    sign_presenting(payload, signer, kid, delegations, own)
}

/// Sign a JSON payload, presenting the signer's own key record as [`sign_bytes`] does.
pub fn sign(payload: &Value, signer: &KeyPair, kid: &str) -> Envelope {
    sign_bytes(&encode_payload(payload), signer, kid, vec![])
}

/// A receiver's store of the ids seen within the replay window ([`Context::seen`]).
///
/// Spec: §12.9.
pub trait SeenStore: Sync {
    /// Whether `id` was seen and is still tracked.
    fn contains(&self, id: &str) -> bool;
}

/// Receiver-side verification context.
///
/// Spec: §8.1 (resolver is the authority), §7.2 (key record store), §7.4 (delegation store), §12.9
/// (clock and seen ids), §11 (supported versions).
pub struct Context<'a> {
    /// Receiver clock, integer seconds.
    pub now: i64,
    /// DID resolver (authoritative).
    pub resolver: &'a dyn Resolver,
    /// Delegations the receiver already holds.
    pub delegations: Vec<Envelope>,
    /// Ids seen within the replay window.
    pub seen_ids: HashSet<String>,
    /// The receiver's own store of such ids, asked in place, so that verifying a frame costs the same however many
    /// ids are tracked; an id in either is a duplicate.
    pub seen: Option<&'a dyn SeenStore>,
    /// Supported versions/profiles/extensions.
    pub supported: Supported,
    /// `delegation-revocation` records the receiver holds (v0.8 draft, spec-gap 57); the subject's DID document is
    /// consulted too.
    pub revocations: Vec<Envelope>,
    /// Key records the receiver holds: its own store (§7.2).
    pub key_records: KeyRecords,
    /// The DIDs this receiver acts on envelopes for (§10.2, stage 7b; spec-gap 219): a service's own DID, an
    /// endpoint's device and the identity it acts for. `None`: not stated, and the stage does not run.
    pub addressed_as: Option<Vec<String>>,
    /// This receiver routes what is not addressed to it (§13.3): stage 7b does not concern it (§10.2).
    pub router: bool,
    /// How the lifetime rule of §7.4 is applied (2.0, spec-gap 231). The default refuses a delegation over the bound;
    /// a component in transition may let it through (`dsip_core::delegation::DelegationLifetime`).
    pub delegation_lifetime: crate::delegation::LifetimePolicy,
}

/// Credentials presented beside an envelope and not in its header: a reachability hint's credential bundle.
///
/// Spec: DHT Hints Profile §2.1, §4.
#[derive(Debug, Clone, Copy)]
pub struct Presented<'p> {
    /// Key records, presented as `dsip_keys` are.
    pub records: &'p KeyRecords,
    /// Delegations, presented as header delegations are.
    pub delegations: &'p [Envelope],
    /// The clock a delegation's time is judged at when it is not the receiver's: a hint's own `issued_at`.
    pub binding_now: Option<i64>,
    /// `delegation-revocation` records presented beside the envelope: those of the credential bundles held for a
    /// hint's subject. They count like any held; one that does not verify as its subject's revokes nothing.
    ///
    /// Spec: DHT Hints Profile §4 step 2 (2.0, spec-gap 232).
    pub revocations: &'p [Envelope],
}

impl<'a> Context<'a> {
    /// A context over a resolver with no delegations and nothing seen.
    pub fn new(now: i64, resolver: &'a dyn Resolver) -> Context<'a> {
        Context {
            now,
            resolver,
            delegations: vec![],
            seen_ids: HashSet::new(),
            seen: None,
            supported: Supported::default(),
            revocations: vec![],
            key_records: KeyRecords::new(),
            addressed_as: None,
            router: false,
            delegation_lifetime: Default::default(),
        }
    }

    /// The same context with the lifetime rule of §7.4 applied as `mode` says ([`crate::delegation::DelegationLifetime`]).
    ///
    /// Spec: §7.4 "Lifetime" (2.0, spec-gap 231).
    pub fn with_delegation_lifetime(mut self, mode: crate::delegation::DelegationLifetime) -> Context<'a> {
        self.delegation_lifetime = mode.into();
        self
    }

    /// The same context for a receiver that acts only on envelopes addressed to one of `dids` (stage 7b).
    ///
    /// Spec: §10.2 ("Addressed to the receiver").
    pub fn addressed_as<I, S>(mut self, dids: I) -> Context<'a>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.addressed_as = Some(dids.into_iter().map(Into::into).collect());
        self
    }

    /// Build the resolver and context from a vector's `context` object.
    /// Returns the resolver separately because the context borrows it.
    pub fn resolver_from_vector(ctx: &Value) -> StaticResolver {
        StaticResolver::from_json_map(ctx.get("did_documents").unwrap_or(&Value::Null))
    }

    /// Build from a vector's `context` object over a resolver.
    pub fn from_vector(ctx: &Value, resolver: &'a dyn Resolver) -> Context<'a> {
        let delegations = ctx
            .get("delegations")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|d| Envelope::from_value(d).ok()).collect())
            .unwrap_or_default();
        let seen_ids = ctx
            .get("seen_ids")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
            .unwrap_or_default();
        Context {
            now: ctx.get("now").and_then(Value::as_i64).unwrap_or(0),
            resolver,
            delegations,
            seen_ids,
            seen: None,
            supported: Supported::from_json(ctx.get("supported")),
            revocations: ctx
                .get("revocations")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Envelope::from_either).collect())
                .unwrap_or_default(),
            key_records: KeyRecords::from_b64(ctx.get("key_records").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str)),
            addressed_as: ctx
                .get("addressed_as")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()),
            router: ctx.get("router").and_then(Value::as_bool).unwrap_or(false),
            delegation_lifetime: Default::default(),
        }
    }
}

/// Output of a successful verification.
#[derive(Debug, Clone)]
pub struct Verified {
    /// Parsed protected header.
    pub header: ProtectedHeader,
    /// Decoded payload.
    pub payload: Value,
    /// The exact payload bytes that were signed.
    pub payload_bytes: Vec<u8>,
    /// DID part of `kid`.
    pub signer_did: String,
    /// The DID the signer acts for (`from`, or `on_behalf_of` on `hello`). Set by [`verify`].
    pub identity: String,
    /// When the link from the signer to [`Verified::identity`] ends: the `expires_at` of the delegation that made it
    /// (of the earlier, when a `hello` needed one for `from` and one for `on_behalf_of`). `None` when no delegation
    /// was needed: the signer acts for itself. Set by [`verify`].
    ///
    /// Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234) — a receiver that
    /// goes on acting on the link (a binding, a record of whose device a peer is) keeps this with it.
    pub link_until: Option<i64>,
    /// The revocations the protected header presented that verify as a `delegation-revocation` by their subject,
    /// with the key records the receiver holds and the envelope presents, in the order presented. They counted
    /// for this envelope's own verification. Set by [`verify`].
    ///
    /// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232) — a receiver SHOULD keep them, for the subjects it has
    /// dealings with, for every later verification.
    pub revocations: Vec<Envelope>,
}

impl Verified {
    /// The payload `type`.
    pub fn msg_type(&self) -> &str {
        self.payload.get("type").and_then(Value::as_str).unwrap_or("")
    }
}

/// Stages 2–3: `envelope-shape`, `header-invalid`, `alg-unsupported`, `kid-invalid`. On accept, the header, the
/// payload bytes and the signature bytes.
///
/// Spec: §10.2.
pub fn verify_shape_and_header(env: &Envelope) -> Result<(ProtectedHeader, Vec<u8>, Vec<u8>), Verdict> {
    let shape = || Verdict::reject(RejectCode::EnvelopeShape);
    let prot = b64::decode(&env.protected).ok_or_else(shape)?;
    let pay = b64::decode(&env.payload).ok_or_else(shape)?;
    let sig = b64::decode(&env.signature).ok_or_else(shape)?;
    let header = ProtectedHeader::parse(&prot)?;
    if header.alg != keys::ALG {
        // §10.2: ML-DSA-65-Ed25519 is the one algorithm; everything else MUST be rejected.
        return Err(Verdict::reject(RejectCode::AlgUnsupported));
    }
    if split_did_url(&header.kid).is_none() {
        return Err(Verdict::reject(RejectCode::KidInvalid));
    }
    Ok((header, pay, sig))
}

/// Stages 2–6: shape, header, kid resolution, signature, payload parse. No binding, no timing.
///
/// `core_shape=false` is for delegation credentials.
pub fn verify_raw(env: &Envelope, ctx: &Context, core_shape: bool) -> Result<Verified, Verdict> {
    verify_raw_with(env, ctx, &KeyRecords::new(), core_shape)
}

/// [`verify_raw`] with `carried`, the key records of whatever carries this envelope (§7.2): the `dsip_keys` of the
/// envelope a delegation is presented with, or a bundle's `keys`. The envelope's own `dsip_keys` serve it too, and
/// it alone.
pub fn verify_raw_with(env: &Envelope, ctx: &Context, carried: &KeyRecords, core_shape: bool) -> Result<Verified, Verdict> {
    let (header, pay, sig) = verify_shape_and_header(env)?;
    let signer_did = split_did_url(&header.kid).map(|(d, _)| d.to_string()).ok_or_else(|| Verdict::reject(RejectCode::KidInvalid))?;
    let own = header.key_records();
    let pk = [&own, carried, &ctx.key_records]
        .into_iter()
        .find_map(|records| resolve_kid(&header.kid, ctx.resolver, records))
        .ok_or_else(|| Verdict::reject(RejectCode::KidUnresolvable))?;
    let signing_input = format!("{}.{}", env.protected, env.payload);
    if !keys::verify(&pk, signing_input.as_bytes(), &sig) {
        return Err(Verdict::reject(RejectCode::SignatureInvalid));
    }
    let payload = parse_payload(&pay, core_shape)?;
    Ok(Verified { header, payload, payload_bytes: pay, signer_did: signer_did.clone(), identity: signer_did, link_until: None, revocations: vec![] })
}

/// Stages 1–11 of the pipeline (see `impl/vectors/README.md`).
///
/// `frame` is the text frame when the envelope arrived over `ws/2.0` (size cap, §13.2).
pub fn verify(env: &Envelope, ctx: &Context, frame: Option<&str>) -> Result<Verified, Verdict> {
    verify_presented(env, ctx, frame, &Presented { records: &KeyRecords::new(), delegations: &[], binding_now: None, revocations: &[] })
}

/// [`verify`] with credentials presented beside the envelope: a hint's credential bundle.
///
/// Spec: DHT Hints Profile §4.
pub fn verify_presented(env: &Envelope, ctx: &Context, frame: Option<&str>, beside: &Presented) -> Result<Verified, Verdict> {
    if let Some(f) = frame {
        if f.len() > WS_MAX_ENVELOPE_BYTES {
            return Err(Verdict::reject_with(RejectCode::FrameTooLarge, "transport.envelope-too-large"));
        }
    }
    let mut ver = verify_raw_with(env, ctx, beside.records, true)?;
    let p = &ver.payload;
    let msg_type = ver.msg_type().to_string();
    // Stage 4 (core shape, `verify_raw` above) guarantees these fields; a payload without them is refused, never a panic.
    let shape = |what: &str| Verdict::reject(RejectCode::PayloadShape).detail(what.to_string());
    let from = p["from"].as_str().ok_or_else(|| shape("from"))?.to_string();
    let hello = msg_type == "hello";
    let with_hello_reason = |v: Verdict| if hello { Verdict { reason: Some("transport.hello-rejected"), ..v } } else { v };

    // Stage 7: bind kid → from (→ on_behalf_of on hello)
    // §7.2: the key records this envelope presents, or its bundle does, also serve the delegations checked for it
    // and the revocations the receiver holds
    let carried = ver.header.key_records().with(beside.records);
    // §7.4 "Presented alongside" (2.0, spec-gap 232): the revocations this envelope presents, in its header or
    // beside it, count like any held; one that does not verify as its subject's is ignored
    let mut shown = ver.header.revocation_envelopes();
    ver.revocations = shown.iter().filter(|r| crate::delegation::revocation_of(r, ctx, &carried).is_some()).cloned().collect();
    shown.extend(beside.revocations.iter().cloned());
    let candidates = Candidates {
        held: &ctx.delegations,
        header: &ver.header.delegations,
        beside: beside.delegations,
        carried: &carried,
        now: beside.binding_now.unwrap_or(ctx.now),
        shown: &shown,
    };
    // §7.4 (2.0, spec-gap 234): the link lasts as long as the delegation that made it
    let mut link_until = binding_until(&from, &ver.signer_did, &candidates, ctx).map_err(with_hello_reason)?;
    let mut identity = from.clone();
    if hello {
        if let Some(obo) = p.get("on_behalf_of").and_then(Value::as_str) {
            let end = binding_until(obo, &from, &candidates, ctx).map_err(with_hello_reason)?;
            link_until = match (link_until, end) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            identity = obo.to_string();
        }
    }

    // Stage 7b (§10.2, spec-gap 219): an envelope the receiver would act on is addressed to it. It follows the
    // signer's binding and precedes the expiry and replay stages. A router passes on what is addressed elsewhere; a
    // `to` that is absent or not a string is left for the schema (stage 13).
    if let (Some(own), false, Some(to)) = (&ctx.addressed_as, ctx.router, p.get("to").and_then(Value::as_str)) {
        if !own.iter().any(|d| d == to) {
            // §13.2: a `hello` with another server's `to` is refused with the `hello`'s own token
            return Err(Verdict::reject_with(RejectCode::Misdirected, if hello { "transport.hello-rejected" } else { "transport.misdirected" }));
        }
    }

    // Stages 8–9: expiry ordering, replay window, expiry
    let (ia, ea) = match (p["issued_at"].as_i64(), p["expires_at"].as_i64()) {
        (Some(ia), Some(ea)) => (ia, ea),
        _ => return Err(shape("timestamps")),
    };
    if ea <= ia {
        return Err(Verdict::reject(RejectCode::ExpiryOrder));
    }
    if msg_type == "introduction" {
        // Spec: §19.4 — introductions are held for offline recipients for up to 7 days.
        // Impl (spec-gap 31): the cap is enforced, the 300 s age bound gives way to
        // `expires_at` (checked next), and the future bound stays.
        if ea - ia > INTRODUCTION_MAX_VALIDITY_S {
            return Err(Verdict::reject(RejectCode::IntroductionValidity));
        }
        if ia > ctx.now + REPLAY_WINDOW_S {
            return Err(Verdict::reject(RejectCode::ReplayWindow));
        }
    } else if msg_type == "grant" {
        // Spec: §12.9, §19.4 (2.0, spec-gap 254) — a grant is held for an offline grantee as an introduction is for its
        // recipient: the same cap, its age bounded by `expires_at` (checked next), and the future bound stays.
        if ea - ia > GRANT_MAX_VALIDITY_S {
            return Err(Verdict::reject(RejectCode::GrantValidity));
        }
        if ia > ctx.now + REPLAY_WINDOW_S {
            return Err(Verdict::reject(RejectCode::ReplayWindow));
        }
    } else if msg_type == "reachability-hint" {
        // Spec: §12.9 (v0.8, spec-gap 96) — a hint is stored, replicated and read for its
        // whole lifetime, so the age bound is `expires_at` (checked next) under the 3,600 s
        // cap; the future bound stays. No id dedup: §8.3 decides a re-observed hint.
        if ea - ia > HINT_MAX_VALIDITY_S {
            return Err(Verdict::reject(RejectCode::HintValidity));
        }
        // Spec: DHT Hints Profile §2 (2.0, spec-gap 233) — `seq` is the hint's `issued_at`; a `seq` that is absent
        // or no integer is left to the schema
        if p.get("seq").filter(|s| s.is_i64() || s.is_u64()).is_some_and(|s| s.as_i64() != Some(ia)) {
            return Err(Verdict::reject(RejectCode::HintSeq));
        }
        if ia > ctx.now + REPLAY_WINDOW_S {
            return Err(Verdict::reject(RejectCode::ReplayWindow));
        }
    } else if msg_type == "presence" {
        // Spec: §12.9 (v0.17, spec-gap 134) — the authority keeps a record and forwards it in notify bodies for its
        // whole lifetime (P§3), so as for a hint the age bound is `expires_at` under a cap, 3,600 s or a
        // resting record's 86,400 s (P§13; 2.0, spec-gap 275); the future bound stays.
        let cap = if p.get("resting") == Some(&Value::Bool(true)) { RESTING_MAX_VALIDITY_S } else { PRESENCE_MAX_VALIDITY_S };
        if ea - ia > cap {
            return Err(Verdict::reject(RejectCode::PresenceValidity));
        }
        if ia > ctx.now + REPLAY_WINDOW_S {
            return Err(Verdict::reject(RejectCode::ReplayWindow));
        }
    } else if ia < ctx.now - REPLAY_WINDOW_S || ia > ctx.now + REPLAY_WINDOW_S {
        // Impl (spec-gap 7): symmetric window
        return Err(Verdict::reject(RejectCode::ReplayWindow));
    }
    // §12.9 (spec-gap 141): expires_at is the first instant the message is no longer valid
    if ea <= ctx.now {
        return Err(if msg_type == "invite" {
            Verdict::reject_with(RejectCode::Expired, "session.expired")
        } else {
            Verdict::reject(RejectCode::Expired)
        });
    }
    // Stage 10: dedup. Not for a record kept and forwarded for its lifetime (§12.9, spec-gap 141): §8.3 decides a
    // re-observed hint, `seq` a re-observed presence record (P§3)
    let id = p["id"].as_str().ok_or_else(|| shape("id"))?;
    let kept = matches!(msg_type.as_str(), "reachability-hint" | "presence");
    if !kept && (ctx.seen_ids.contains(id) || ctx.seen.is_some_and(|s| s.contains(id))) {
        return Err(Verdict::reject(RejectCode::DuplicateId));
    }
    // Stage 11: ULID timestamp vs issued_at (§20.6)
    let ulid = Ulid::parse(id).ok_or_else(|| shape("id"))?;
    if (ulid.timestamp_s() - ia).abs() > ULID_TOLERANCE_S {
        return Err(Verdict::reject(RejectCode::UlidIssuedAtMismatch));
    }
    ver.identity = identity;
    ver.link_until = link_until;
    Ok(ver)
}

/// The accept-side `expect` extras for a verified envelope (`type`, `signer`, `identity`).
pub fn accept_verdict(ver: &Verified) -> Verdict {
    Verdict::accept()
        .with("type", ver.msg_type())
        .with("signer", ver.signer_did.as_str())
        .with("identity", ver.identity.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_holds_no_number_but_a_wire_integer() {
        let parse = |more: &str| ProtectedHeader::parse(format!(r#"{{"alg":"ML-DSA-65-Ed25519","kid":"did:web:a.example#k"{more}}}"#).as_bytes());
        // read or not, at any depth: in a member of ours, in one nobody knows, in a dropped `typ`
        for n in ["1.0", "1e3", "-0", "9007199254740992", "18446744073709551616", "1e400"] {
            for more in [format!(r#","x":{n}"#), format!(r#","x":[{{"y":{n}}}]"#), format!(r#","typ":{n}"#), format!(r#","delegations":[{n}]"#),
                         format!(r#","revocations":[{{"a":{n}}}]"#)] {
                assert_eq!(parse(&more).unwrap_err().code, Some(RejectCode::HeaderInvalid), "{more}");
            }
        }
        assert!(parse(r#","x":[9007199254740991,-9007199254740991,0],"y":"1.5 \" 1e3""#).is_ok());
    }

    #[test]
    fn a_header_and_an_envelope_name_each_member_once() {
        let header = |more: &str| ProtectedHeader::parse(format!(r#"{{"alg":"ML-DSA-65-Ed25519","kid":"did:web:a.example#k"{more}}}"#).as_bytes());
        for more in [r#","kid":"did:web:b.example#k""#, r#","\u0061lg":"ML-DSA-65-Ed25519""#, r#","x":{"y":1,"y":1}"#, r#","delegations":[{"payload":"a","payload":"b"}]"#] {
            assert_eq!(header(more).unwrap_err().code, Some(RejectCode::HeaderInvalid), "{more}");
        }
        assert!(header(r#","Kid":1,"x":{"kid":1}"#).is_ok());

        assert_eq!(Envelope::from_frame(r#" {"payload": "b", "protected": "a", "signature": "c"} "#).unwrap().payload, "b");
        for bad in [r#"{"protected":"a","payload":"b","signature":"c","payload":"d"}"#, r#"{"protected":"a","payload":"b","signature":"c","signature":"c"}"#,
                    r#"{"p\u0061yload":"d","protected":"a","payload":"b","signature":"c"}"#, r#"{"protected":"a","payload":"b"}"#,
                    // an array of three strings is no object
                    r#"["a","b","c"]"#] {
            assert_eq!(Envelope::from_frame(bad).unwrap_err().code, Some(RejectCode::EnvelopeShape), "{bad}");
        }
        assert!(Envelope::from_value(&serde_json::json!(["a", "b", "c"])).is_err());
    }

    #[test]
    fn sign_verify_round_trip_did_dsip() {
        let k = KeyPair::from_fixture_name("alice-phone");
        let id = Ulid::from_parts(1_760_000_000_000, [0; 10]);
        let payload = serde_json::json!({
            "dsip": {"core":"2.0","min_core":"2.0","profiles":[],"extensions":[],"critical":[]},
            "type": "hello", "id": id.as_str(), "from": k.did(), "uri": "wss://relay.example.com/dsip", "bindings": ["ws/2.0"],
            "issued_at": 1_760_000_000, "expires_at": 1_760_000_030,
        });
        let env = sign_presenting(&encode_payload(&payload), &k, &k.kid(), vec![], vec![k.record_b64()]);
        let resolver = StaticResolver::default();
        let ctx = Context::new(1_760_000_001, &resolver);
        let ver = verify(&env, &ctx, Some(&env.frame())).expect("valid");
        assert_eq!(ver.identity, k.did());
        // without the record the kid does not resolve; a receiver that holds it needs none presented
        let bare = sign_presenting(&encode_payload(&payload), &k, &k.kid(), vec![], vec![]);
        assert_eq!(verify(&bare, &ctx, None).unwrap_err().code, Some(RejectCode::KidUnresolvable));
        let mut holding = Context::new(1_760_000_001, &resolver);
        holding.key_records.insert(k.record());
        assert!(verify(&bare, &holding, None).is_ok());
        let mut bad = env.clone();
        bad.payload.push_str("AAAA");
        assert_eq!(verify(&bad, &ctx, None).unwrap_err().code, Some(RejectCode::SignatureInvalid));
    }
}
