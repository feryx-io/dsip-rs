//! DID syntax, `did:dsip` (native), DID documents, and the resolver trait.
//!
//! Spec: §7.2 (DID usage: `did:dsip`, the hash of a key record, and `did:web`), §8.1 (the DID document is
//! authoritative for keys and endpoints), §13.2 (endpoint advertisement).
//!
//! Impl: `did:dsip` is implemented outright: a key record that hashes to the DID resolves it, whoever carried the
//! record ([`KeyRecords`]). `did:web` resolution is behind [`Resolver`]; the core crate ships only
//! [`StaticResolver`] (a document map, which is what the vector suite supplies). Network fetching lives in
//! `dsip-transport`. `did:key` is not a 2.0 method: nothing resolves it.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{b64, hpke, keys};

/// The prefix of the native method.
///
/// Spec: §7.2.
pub const DID_DSIP: &str = "did:dsip:";

/// Length of a key record: version, signing key, key agreement key, `next`.
///
/// Spec: §7.2.
pub const KEY_RECORD_LEN: usize = 1 + keys::SIG_PUB_LEN + hpke::KA_PUB_LEN + 32;

/// The `next` of a key record that commits to no successor: 2.0 defines no succession.
///
/// Spec: §7.2.
pub const NO_NEXT: [u8; 32] = [0u8; 32];

const KEY_RECORD_VERSION: u8 = 0x02;

/// A key record: `0x02 ‖ sig_pub ‖ ka_pub ‖ next`, 3,233 bytes; `None` when a part has the wrong length.
///
/// Spec: §7.2.
pub fn key_record(sig_pub: &[u8], ka_pub: &[u8], next: &[u8; 32]) -> Option<Vec<u8>> {
    if sig_pub.len() != keys::SIG_PUB_LEN || ka_pub.len() != hpke::KA_PUB_LEN {
        return None;
    }
    Some([&[KEY_RECORD_VERSION][..], sig_pub, ka_pub, next].concat())
}

/// `did:dsip:` and the unpadded lowercase base32 of SHA-256 of the record: 52 characters.
///
/// Spec: §7.2.
pub fn did_from_record(record: &[u8]) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let (mut out, mut acc, mut bits) = (String::from(DID_DSIP), 0u32, 0);
    for b in Sha256::digest(record) {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Whether `bytes` have the form of a key record: the length and the version octet.
///
/// Spec: §7.2.
pub fn is_key_record(bytes: &[u8]) -> bool {
    bytes.len() == KEY_RECORD_LEN && bytes[0] == KEY_RECORD_VERSION
}

/// The signing key of a key record (not checked to be one: see [`is_key_record`]).
fn record_sig_pub(record: &[u8]) -> &[u8] {
    &record[1..1 + keys::SIG_PUB_LEN]
}

/// The key agreement key of a key record.
fn record_ka_pub(record: &[u8]) -> &[u8] {
    &record[1 + keys::SIG_PUB_LEN..1 + keys::SIG_PUB_LEN + hpke::KA_PUB_LEN]
}

/// `(sig_pub, ka_pub)` when `record` is a key record of `did`, else `None`. `next` is not read (2.0 defines no
/// succession).
///
/// Spec: §7.2 (spec-gap 246) — a record is a DID's when the base32 computed from it equals the DID as a string:
/// nothing is decoded and nothing is folded.
pub fn record_keys<'a>(did: &str, record: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    if !is_key_record(record) || did != did_from_record(record) {
        return None;
    }
    Some((record_sig_pub(record), record_ka_pub(record)))
}

/// Key records, by the DID each hashes to: a verifier's own store, or what an envelope or a bundle presents.
///
/// Spec: §7.2 — whatever carried it, a record counts for a DID when it hashes to it; nothing else is read from it
/// but its two keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyRecords {
    by_did: HashMap<String, Vec<u8>>,
}

impl KeyRecords {
    /// An empty store.
    pub fn new() -> KeyRecords {
        KeyRecords::default()
    }

    /// Add a record; the DID it hashes to, or `None` (and nothing added) when the bytes are not a key record.
    pub fn insert(&mut self, record: &[u8]) -> Option<String> {
        if !is_key_record(record) {
            return None;
        }
        let did = did_from_record(record);
        self.by_did.entry(did.clone()).or_insert_with(|| record.to_vec());
        Some(did)
    }

    /// Add a record in the form `dsip_keys` carries (unpadded base64url). An entry that is not one is ignored, like
    /// any record that serves nothing.
    pub fn insert_b64(&mut self, record: &str) -> Option<String> {
        self.insert(&b64::decode(record)?)
    }

    /// A store of the given base64url records, ignoring entries that are not records.
    pub fn from_b64<'a>(records: impl IntoIterator<Item = &'a str>) -> KeyRecords {
        let mut out = KeyRecords::new();
        for r in records {
            out.insert_b64(r);
        }
        out
    }

    /// Add every record of `other`.
    pub fn extend(&mut self, other: &KeyRecords) {
        for (did, r) in &other.by_did {
            self.by_did.entry(did.clone()).or_insert_with(|| r.clone());
        }
    }

    /// This store and `other` together.
    pub fn with(&self, other: &KeyRecords) -> KeyRecords {
        let mut out = self.clone();
        out.extend(other);
        out
    }

    /// How many records are held.
    pub fn len(&self) -> usize {
        self.by_did.len()
    }

    /// Hold the record of `did` no longer.
    pub fn remove(&mut self, did: &str) {
        self.by_did.remove(did);
    }

    /// The record of `did`, if held. The DID is looked up as the string it is (§7.2, spec-gap 246).
    pub fn get(&self, did: &str) -> Option<&[u8]> {
        self.by_did.get(did).map(Vec::as_slice)
    }

    /// The record of `did` as unpadded base64url, if held.
    pub fn get_b64(&self, did: &str) -> Option<String> {
        self.get(did).map(b64::encode)
    }

    /// The composite signing key of `did`, if its record is held.
    pub fn sig_public(&self, did: &str) -> Option<&[u8]> {
        self.get(did).map(record_sig_pub)
    }

    /// The X-Wing key agreement key of `did` (`#ka`), if its record is held.
    pub fn ka_public(&self, did: &str) -> Option<&[u8]> {
        self.get(did).map(record_ka_pub)
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.by_did.is_empty()
    }

    /// The DIDs held.
    pub fn dids(&self) -> impl Iterator<Item = &str> {
        self.by_did.keys().map(String::as_str)
    }
}

/// The key of an AKP JWK DSIP reads, or `None` for any other `kty`, `alg` or length, or a `pub` that is not exactly
/// the unpadded base64url of the key (a last character holding stray bits is not it).
///
/// Spec: §7.2 (spec-gap 198).
pub fn jwk_public(jwk: &Value, alg: &str, len: usize) -> Option<Vec<u8>> {
    if jwk.get("kty")?.as_str()? != "AKP" || jwk.get("alg")?.as_str()? != alg {
        return None;
    }
    let text = jwk.get("pub")?.as_str()?;
    let raw = b64::decode(text)?;
    (raw.len() == len && b64::encode(&raw) == text).then_some(raw)
}

/// The AKP JWK of a composite signing key: `{kty: "AKP", alg: "ML-DSA-65-Ed25519", pub}`.
///
/// Spec: §7.2.
pub fn jwk_sig(public: &[u8]) -> Value {
    serde_json::json!({"kty": "AKP", "alg": keys::ALG, "pub": b64::encode(public)})
}

/// The AKP JWK of an X-Wing key agreement key: `{kty: "AKP", alg: "X-Wing", pub}`.
///
/// Spec: §7.2.
pub fn jwk_ka(ka_public: &[u8]) -> Value {
    serde_json::json!({"kty": "AKP", "alg": "X-Wing", "pub": b64::encode(ka_public)})
}

/// Make `ka_public` the X-Wing key agreement key of the DID document `doc` of `did`: the only one it names, in place of
/// any it named before. Everything else in the document stays.
///
/// Spec: §7.2, §7.3 "After a device is revoked" (2.0, spec-gap 236), §8.1 (a document's key is authoritative).
pub fn set_key_agreement(doc: &mut Value, did: &str, ka_public: &[u8]) {
    let method = serde_json::json!({"id": format!("{did}#key-agreement-1"), "type": "JsonWebKey", "controller": did, "publicKeyJwk": jwk_ka(ka_public)});
    let mut methods: Vec<Value> = doc["keyAgreement"].as_array().cloned().unwrap_or_default();
    methods.retain(|m| m["publicKeyJwk"]["alg"] != "X-Wing");
    methods.insert(0, method);
    doc["keyAgreement"] = methods.into();
}

/// Publish `revocation`, a `delegation-revocation`, in the DID document `doc`, unless it is there.
///
/// Spec: §7.4 "Revocation" (`dsipDelegationRevocations`).
pub fn add_revocation(doc: &mut Value, revocation: &crate::envelope::Envelope) {
    let compact = Value::from(format!("{}.{}.{}", revocation.protected, revocation.payload, revocation.signature));
    let mut held: Vec<Value> = doc["dsipDelegationRevocations"].as_array().cloned().unwrap_or_default();
    if !held.contains(&compact) {
        held.push(compact);
    }
    doc["dsipDelegationRevocations"] = held.into();
}

/// Is this string syntactically a DID (`did:method:method-specific-id`)?
///
/// Mirrors the schema `did` pattern: `^did:[a-z0-9]+:[A-Za-z0-9.%_:-]+$`.
/// This is the syntax of any DID. A `did:dsip`'s one spelling is [`did_dsip_spelling_holds`]: the `kid` is held to
/// it at the envelope and every DID-valued member by the schemas (§7.2).
pub fn is_did(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("did:") else { return false };
    let Some((method, id)) = rest.split_once(':') else { return false };
    !method.is_empty()
        && method.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && !id.is_empty()
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b".%_:-".contains(&b))
}

/// Whether `did` is spelled as a `did:dsip` is: `did:dsip:`, 52 characters of `a`–`z` and `2`–`7`, then any number
/// of `:`-separated extensions (§22), each one or more of `A`–`Z`, `a`–`z`, `0`–`9`, `.`, `%`, `_`, `-`. A string that
/// does not begin `did:dsip:` is not judged here (`true`): other methods have their own rules.
///
/// Spec: §7.2 (spec-gap 246) — a `did:dsip` has one spelling, and a receiver refuses any other wherever a DID is
/// carried. The test is of the string as written; nothing is decoded and nothing is folded. This is the schemas'
/// `did` rule for the method.
pub fn did_dsip_spelling_holds(did: &str) -> bool {
    let Some(rest) = did.strip_prefix("did:dsip:") else { return true };
    let mut parts = rest.split(':');
    let id = parts.next().unwrap_or("");
    id.len() == 52
        && id.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        && parts.all(|ext| !ext.is_empty() && ext.bytes().all(|b| b.is_ascii_alphanumeric() || b".%_-".contains(&b)))
}

/// Whether `s` is a DID as the schemas' `did` rule has it: the syntax of one ([`is_did`]), a `did:dsip` in its one
/// spelling ([`did_dsip_spelling_holds`]).
///
/// Spec: §7.2 (spec-gap 246).
pub fn is_schema_did(s: &str) -> bool {
    is_did(s) && did_dsip_spelling_holds(s)
}

/// Split a DID URL `did#fragment` into (did, fragment). `None` unless both halves are valid and non-empty, and a
/// `did:dsip` is in its one spelling.
///
/// Spec: §10.2 — `kid` MUST be a DID URL identifying the verification method; §7.2 (spec-gap 246) — a `kid` whose
/// DID begins `did:dsip:` in another spelling is `kid-invalid`. The fragment is not part of the spelling.
pub fn split_did_url(kid: &str) -> Option<(&str, &str)> {
    let (did, frag) = kid.split_once('#')?;
    if is_schema_did(did) && !frag.is_empty() {
        Some((did, frag))
    } else {
        None
    }
}

/// A verification method entry of a DID document. DSIP reads the `JsonWebKey` form.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerificationMethod {
    /// Absolute (`did#frag`) or relative (`#frag`) id.
    pub id: String,
    /// `JsonWebKey` for a method DSIP reads; anything else names no DSIP key.
    #[serde(rename = "type")]
    pub vm_type: String,
    /// Controller DID; MUST equal the document id when present.
    #[serde(default)]
    pub controller: Option<String>,
    /// The key as a JWK: `{kty: "AKP", alg: "ML-DSA-65-Ed25519", pub}` for a signing key (§7.2, spec-gap 198).
    #[serde(rename = "publicKeyJwk", default, skip_serializing_if = "Option::is_none")]
    pub public_key_jwk: Option<Value>,
    /// Multibase public key: the form of other methods' own keys (a `did:webvh` log's), never a DSIP key.
    #[serde(rename = "publicKeyMultibase", default, skip_serializing_if = "Option::is_none")]
    pub public_key_multibase: Option<String>,
}

/// A DSIP signaling service entry.
///
/// Spec: §13.2 endpoint advertisement — `type: DSIPSignaling`, `serviceEndpoint.uri` (wss), `bindings`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Service {
    /// Service id.
    pub id: String,
    /// Service type.
    #[serde(rename = "type")]
    pub service_type: String,
    /// Endpoint object (or string for non-DSIP services).
    #[serde(rename = "serviceEndpoint")]
    pub service_endpoint: Value,
}

/// The subset of a DID document DSIP reads.
///
/// Spec: §8.1 rule 4 — authoritative for verification keys and DSIP service endpoints.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DidDocument {
    /// The DID.
    pub id: String,
    /// Verification methods.
    #[serde(rename = "verificationMethod", default)]
    pub verification_method: Vec<VerificationMethod>,
    /// Services.
    #[serde(default)]
    pub service: Vec<Service>,
    /// Key agreement methods, embedded (§7.3 reads an X-Wing key here); references are not followed.
    #[serde(rename = "keyAgreement", default, skip_serializing_if = "Vec::is_empty")]
    pub key_agreement: Vec<Value>,
    /// `delegation-revocation` records the subject publishes (§7.4): authoritative (§8.1). Each is the compact text
    /// or the envelope object; a verifier reads either (spec-gap 207).
    #[serde(rename = "dsipDelegationRevocations", default, skip_serializing_if = "Vec::is_empty")]
    pub delegation_revocations: Vec<Value>,
    /// Extensions the subject says it supports (§19.4 reads `profile-card/1.0` here): authoritative (§8.1).
    #[serde(rename = "dsipExtensions", default, skip_serializing_if = "Vec::is_empty")]
    pub dsip_extensions: Vec<String>,
}

impl DidDocument {
    /// Resolve a fragment to a composite signing key within this document: a `JsonWebKey` method holding an
    /// `ML-DSA-65-Ed25519` key. A method of another type or `alg`, or a key of another length, is not one DSIP reads.
    ///
    /// Spec: §7.2, §8.1 (the document is authoritative for verification keys); §7.5 — after key rotation a retired
    /// fragment names no verification method and resolves to nothing.
    pub fn signing_key(&self, kid: &str, frag: &str) -> Option<Vec<u8>> {
        let vm = self
            .verification_method
            .iter()
            .find(|vm| vm.id == kid || vm.id == format!("#{frag}"))?;
        if let Some(c) = &vm.controller {
            if c != &self.id {
                return None;
            }
        }
        if vm.vm_type != "JsonWebKey" {
            return None;
        }
        jwk_public(vm.public_key_jwk.as_ref()?, keys::ALG, keys::SIG_PUB_LEN)
    }

    /// The first embedded X-Wing key agreement key, if any: a method whose `publicKeyJwk` is an `X-Wing` AKP JWK.
    ///
    /// Spec: §7.3, §10.4, M§6.9 — sealed values are encrypted to it.
    pub fn xwing_key_agreement(&self) -> Option<Vec<u8>> {
        self.key_agreement.iter().find_map(|k| jwk_public(k.get("publicKeyJwk")?, "X-Wing", hpke::KA_PUB_LEN))
    }

    /// First `DSIPSignaling` service endpoint `uri` advertising `ws/2.0`, if any.
    ///
    /// Spec: §13.2 — the URI scheme MUST be `wss`.
    pub fn signaling_uri(&self) -> Option<String> {
        self.service.iter().filter(|s| s.service_type == "DSIPSignaling").find_map(|s| {
            let uri = s.service_endpoint.get("uri")?.as_str()?;
            let bindings = s.service_endpoint.get("bindings")?.as_array()?;
            if uri.starts_with("wss://") && bindings.iter().any(|b| b == "ws/2.0") {
                Some(uri.to_string())
            } else {
                None
            }
        })
    }

    /// Build a minimal document for a `did:web` identity with one signing key and a signaling endpoint.
    pub fn minimal_web(did: &str, public: &[u8], signaling_uri: Option<&str>) -> DidDocument {
        DidDocument {
            id: did.to_string(),
            verification_method: vec![VerificationMethod {
                id: format!("{did}#key-1"),
                vm_type: "JsonWebKey".into(),
                controller: Some(did.to_string()),
                public_key_jwk: Some(jwk_sig(public)),
                public_key_multibase: None,
            }],
            service: signaling_uri
                .map(|u| {
                    vec![Service {
                        id: format!("{did}#dsip-signaling"),
                        service_type: "DSIPSignaling".into(),
                        service_endpoint: serde_json::json!({"uri": u, "bindings": ["ws/2.0"]}),
                    }]
                })
                .unwrap_or_default(),
            key_agreement: vec![],
            delegation_revocations: vec![],
            dsip_extensions: vec![],
        }
    }
}

/// DID resolution.
///
/// Spec: §8.1 — step 2: if the input is a DID, resolve it using the DID method;
/// the DID document is authoritative. Implementations of this trait MUST NOT
/// consult caches, DHTs, or relays as if they were authoritative.
pub trait Resolver: Send + Sync {
    /// Resolve a DID to its document. `did:dsip` needs no document and is handled by [`resolve_kid`].
    fn resolve(&self, did: &str) -> Option<DidDocument>;

    /// The key record this resolver holds for a `did:dsip` (§7.2), if any: a verifier's store of the records it
    /// was presented. The caller checks that it hashes to the DID, so a resolver cannot make one up.
    fn key_record(&self, _did: &str) -> Option<Vec<u8>> {
        None
    }
}

/// A resolver over a fixed document map (test vectors, local fixtures).
#[derive(Debug, Default, Clone)]
pub struct StaticResolver {
    docs: HashMap<String, DidDocument>,
    records: KeyRecords,
}

impl StaticResolver {
    /// Build from a `{did: document}` JSON map (the vector `context.did_documents` shape).
    pub fn from_json_map(map: &Value) -> StaticResolver {
        let mut docs = HashMap::new();
        if let Some(obj) = map.as_object() {
            for (did, doc) in obj {
                if let Ok(d) = serde_json::from_value::<DidDocument>(doc.clone()) {
                    docs.insert(did.clone(), d);
                }
            }
        }
        StaticResolver { docs, records: KeyRecords::new() }
    }

    /// Hold a key record (§7.2); the DID it hashes to, or `None` when the bytes are not one.
    pub fn insert_record(&mut self, record: &[u8]) -> Option<String> {
        self.records.insert(record)
    }

    /// Hold every record of `records`.
    pub fn insert_records(&mut self, records: &KeyRecords) {
        self.records.extend(records);
    }

    /// Hold the key record of `did` no longer.
    pub fn remove_record(&mut self, did: &str) {
        self.records.remove(did);
    }

    /// The key records held.
    pub fn records(&self) -> &KeyRecords {
        &self.records
    }

    /// Insert a document.
    pub fn insert(&mut self, doc: DidDocument) {
        self.docs.insert(doc.id.clone(), doc);
    }

    /// Hold `did`'s document no longer.
    pub fn remove(&mut self, did: &str) -> Option<DidDocument> {
        self.docs.remove(did)
    }
}

impl Resolver for StaticResolver {
    fn resolve(&self, did: &str) -> Option<DidDocument> {
        self.docs.get(did).cloned()
    }

    fn key_record(&self, did: &str) -> Option<Vec<u8>> {
        self.records.get(did).map(<[u8]>::to_vec)
    }
}

/// Why a DID could not be resolved by a resolver that fetches (an async resolver in a host).
///
/// Spec: §8.1 — the DID document is authoritative, fetched by the DID method; §8.4 — `did:web` depends on DNS and
/// Web PKI, so a fetch can fail for reasons that say nothing about the identity.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ResolveError {
    /// The resolver holds no document for the DID, and has no way to fetch one.
    #[error("no document for {0}")]
    NotFound(String),
    /// The DID's method is not one this resolver fetches.
    #[error("{0}: method not supported by this resolver")]
    Unsupported(String),
    /// The fetch failed: DNS, TLS, HTTP status or timeout.
    #[error("{did}: {detail}")]
    Fetch {
        /// The DID.
        did: String,
        /// What failed.
        detail: String,
    },
    /// The fetched document is not a DID document.
    #[error("{did}: not a DID document: {detail}")]
    Invalid {
        /// The DID.
        did: String,
        /// The parse failure.
        detail: String,
    },
    /// The fetched document's `id` names another DID.
    #[error("document id {got} does not match {did}")]
    Mismatch {
        /// The DID asked for.
        did: String,
        /// The document's `id`.
        got: String,
    },
}

/// The longest `did:web` a document is fetched for. Impl: longer than any host name with a port and a path in use; what is
/// remembered per DID (a document, a failure) is bounded with it.
pub const DID_WEB_MAX_CHARS: usize = 1024;

/// The HTTPS URL a `did:web`'s document is served at; `None` when the DID is not one that maps to a URL.
///
/// `did:web:example.com` → `https://example.com/.well-known/did.json`;
/// `did:web:example.com:users:bob` → `https://example.com/users/bob/did.json`; `%3A` in the first part separates a port.
///
/// Spec: §7.2, §8.4 (`did:web`; the method's own specification maps the DID to the URL).
/// Impl: the parts are read strictly, so that the URL names the host the DID names and nothing else. The host is a DNS
/// name of letters, digits and hyphens whose last label is no number: an IP address is none (the method excludes them).
/// The port is 1–65535, written without leading zeros. A path segment is not empty and is no dot segment, and an escape
/// in it is of a printable character other than `.`, `/` and `\`. Nothing but the port's `%3A` is decoded.
pub fn did_web_url(did: &str) -> Option<String> {
    let mut parts = did.strip_prefix("did:web:").filter(|_| did.len() <= DID_WEB_MAX_CHARS)?.split(':');
    let authority = parts.next()?;
    let (host, port) = authority.split_once("%3A").map_or((authority, None), |(h, p)| (h, Some(p)));
    if !is_dns_name(host) {
        return None;
    }
    let mut url = format!("https://{}", host.to_ascii_lowercase());
    if let Some(port) = port {
        let n = port.parse::<u16>().ok().filter(|n| *n > 0 && n.to_string() == port)?;
        if n != 443 {
            url.push_str(&format!(":{n}"));
        }
    }
    let path: Vec<&str> = parts.collect();
    if !path.iter().all(|s| is_path_segment(s)) {
        return None;
    }
    for segment in if path.is_empty() { &[".well-known"][..] } else { &path } {
        url.push('/');
        url.push_str(segment);
    }
    Some(url + "/did.json")
}

/// Whether `host` is a DNS host name, and not a form a URL reads as an IPv4 address (one whose last label is a number).
fn is_dns_name(host: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let last = host.rsplit('.').next().unwrap_or("");
    let hex = last.strip_prefix("0x").or(last.strip_prefix("0X"));
    let number = last.bytes().all(|b| b.is_ascii_digit()) || hex.is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
    host.len() <= 253 && host.split('.').all(label) && !number
}

fn is_path_segment(s: &str) -> bool {
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        let ok = if b == b'%' {
            let mut digit = || bytes.next().and_then(|c| (c as char).to_digit(16));
            match (digit(), digit()) {
                (Some(a), Some(b)) => !matches!((a * 16 + b) as u8, 0..=0x20 | 0x7f | b'.' | b'/' | b'\\'),
                _ => false,
            }
        } else {
            b.is_ascii_alphanumeric() || b"._-".contains(&b)
        };
        if !ok {
            return false;
        }
    }
    !s.is_empty() && s != "." && s != ".."
}

/// The DIDs a frame needs documents for and `resolver` does not hold, `did:web` only (`did:dsip` needs no document):
/// the signer of the envelope, and the subject of each delegation in its header that names that signer as its device and
/// is signed under its subject's DID; one that maps to no URL ([`did_web_url`]) has no document to miss. Empty when the
/// frame does not parse, and when no document could make it verify: its signer's key is known without
/// one and the signature does not hold.
///
/// Spec: §10.2 (the verifier resolves `kid`), §7.4 (a delegation is verified against its subject's key, and links only
/// the device it names).
/// Impl: a document costs a fetch from a host the frame names, so what can be judged without it is judged first. Only the
/// signature is: the later stages (expiry, replay) depend on what the frame is presented as, and are the caller's.
pub fn missing_web_dids(frame: &str, resolver: &dyn Resolver) -> Vec<String> {
    let Ok(env) = crate::envelope::Envelope::from_frame(frame) else { return vec![] };
    let header = |e: &crate::envelope::Envelope| crate::envelope::ProtectedHeader::parse(&crate::b64::decode(&e.protected)?).ok();
    let Some(h) = header(&env) else { return vec![] };
    let Some((signer, _)) = split_did_url(&h.kid) else { return vec![] };
    let missing = |did: &str| did_web_url(did).is_some() && resolver.resolve(did).is_none();
    let mut out: Vec<String> = vec![];
    if missing(signer) {
        out.push(signer.to_string());
    }
    for d in h.delegation_envelopes() {
        let Some((subject, device)) = crate::delegation::names(&d) else { continue };
        if device != signer || !missing(&subject) || out.contains(&subject) {
            continue;
        }
        if header(&d).is_some_and(|dh| split_did_url(&dh.kid).is_some_and(|(did, _)| did == subject)) {
            out.push(subject);
        }
    }
    if out.is_empty() || missing(signer) {
        return out;
    }
    let holds = resolve_kid(&h.kid, resolver, &h.key_records()).zip(crate::b64::decode(&env.signature)).is_some_and(|(key, signature)| {
        crate::keys::verify(&key, format!("{}.{}", env.protected, env.payload).as_bytes(), &signature)
    });
    if holds { out } else { vec![] }
}

/// The X-Wing key agreement key of a `did:dsip` (`#ka`), from a key record in `records` or one `resolver` holds.
///
/// Spec: §7.2, §7.3.
pub fn record_ka_public(did: &str, resolver: &dyn Resolver, records: &KeyRecords) -> Option<Vec<u8>> {
    if !did.starts_with(DID_DSIP) {
        return None;
    }
    records.ka_public(did).map(<[u8]>::to_vec).or_else(|| {
        let held = resolver.key_record(did)?;
        record_keys(did, &held).map(|(_, ka)| ka.to_vec())
    })
}

/// Resolve a `kid` DID URL to a composite signing key.
///
/// Spec: §10.2 — verifiers resolve `kid` through the DID document, or for a `did:dsip` through a key record that
/// hashes to it (§7.2): `#sig` is the signing key, `#ka` signs nothing and no other fragment resolves. A `did:key`
/// is unresolvable. §7.5 — rotation without destroying identity: the same DID resolves to its current key set.
pub fn resolve_kid(kid: &str, resolver: &dyn Resolver, records: &KeyRecords) -> Option<Vec<u8>> {
    let (did, frag) = split_did_url(kid)?;
    if did.starts_with(DID_DSIP) {
        if frag != "sig" {
            return None;
        }
        return records.sig_public(did).map(<[u8]>::to_vec).or_else(|| {
            let held = resolver.key_record(did)?;
            record_keys(did, &held).map(|(sig, _)| sig.to_vec())
        });
    }
    if did.starts_with("did:key:") {
        return None;
    }
    resolver.resolve(did)?.signing_key(kid, frag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;

    #[test]
    fn did_dsip_resolves_by_its_record() {
        let k = KeyPair::from_fixture_name("alice");
        let did = k.did();
        assert_eq!(did.len(), DID_DSIP.len() + 52);
        assert!(is_did(&did));
        let mut records = KeyRecords::new();
        assert_eq!(records.insert_b64(&k.record_b64()), Some(did.clone()));
        assert_eq!(records.insert_b64("bm90IGEgcmVjb3Jk"), None);
        let none = StaticResolver::default();
        assert_eq!(resolve_kid(&k.kid(), &none, &records).as_deref(), Some(k.public()));
        assert_eq!(resolve_kid(&format!("{did}#ka"), &none, &records), None);
        assert_eq!(resolve_kid(&k.kid(), &none, &KeyRecords::new()), None);
        assert_eq!(records.ka_public(&did), Some(k.ka_public()));
    }

    #[test]
    fn a_did_web_maps_to_one_url() {
        let url = |rest: &str| did_web_url(&format!("did:web:{rest}"));
        for (rest, want) in [
            ("example.com", "https://example.com/.well-known/did.json"),
            ("Example.COM", "https://example.com/.well-known/did.json"),
            ("example.com:users:bob", "https://example.com/users/bob/did.json"),
            ("localhost%3A8443", "https://localhost:8443/.well-known/did.json"),
            ("example.com%3A443:bob", "https://example.com/bob/did.json"),
            ("xn--bcher-kva.example:%C3%BC:a.b_c-d:%7Ebob", "https://xn--bcher-kva.example/%C3%BC/a.b_c-d/%7Ebob/did.json"),
        ] {
            assert_eq!(url(rest).as_deref(), Some(want), "{rest}");
        }
        for rest in ["", ":bob", "example.com:", "example.com::bob", "-a.example", "a-.example", "a..example", "example.com.", "a_b.example", "user@example.com",
                     "example.com/x", "example.com?x", "example.com#x", "example.com%2Fx", "example.com%40other.example", "192.0.2.1", "192.0.2.1%3A8443", "127.1",
                     "2130706433", "0x7f.1", "example.0x7f", "example.0x", "[::1]", "example.com%3A", "example.com%3A0", "example.com%3A08443", "example.com%3A65536",
                     "example.com%3A+80", "example.com%3A80%3A81", "example.com%3a80", "example.com:.", "example.com:..", "example.com:%2E%2e", "example.com:a%2Fb",
                     "example.com:a%5Cb", "example.com:a%00", "example.com:a%2", "example.com:a%zz", "example.com:a%", "example.com:a/b", "example.com:a?b", "example.com:a#b"] {
            assert_eq!(url(rest), None, "{rest}");
        }
        assert_eq!(url(&format!("{}.example", "a".repeat(64))), None);
        assert_eq!(url(&format!("example.com:{}", "a".repeat(DID_WEB_MAX_CHARS))), None);
        assert_eq!(did_web_url("did:dsip:example.com"), None);
    }

    #[test]
    fn a_document_is_missing_only_when_it_could_make_the_frame_verify() {
        let (identity, device, other) = (KeyPair::from_seed([1; 32]), KeyPair::from_seed([2; 32]), KeyPair::from_seed([3; 32]));
        let web = "did:web:alice.example";
        let delegation = |subject: &str, kid_of: &str, device: &KeyPair| {
            crate::delegation::issue(&identity, &format!("{kid_of}#key-1"), subject, &device.did(), &["dsip.signaling"], None, 100, 200)
        };
        let frame = |delegations: Vec<crate::envelope::Envelope>| {
            crate::envelope::sign_bytes(br#"{"type":"hello"}"#, &device, &device.kid(), delegations)
        };
        let mut held = StaticResolver::default();
        let missing = |e: &crate::envelope::Envelope, r: &StaticResolver| missing_web_dids(&e.frame(), r);

        assert_eq!(missing(&frame(vec![delegation(web, web, &device)]), &held), [web]);
        assert!(missing(&frame(vec![]), &held).is_empty(), "a did:dsip needs no document");
        assert!(missing(&frame(vec![delegation(web, web, &other)]), &held).is_empty(), "a delegation of another device links nothing here");
        assert!(missing(&frame(vec![delegation(web, "did:web:other.example", &device)]), &held).is_empty(), "nor does one its subject did not sign");
        let mut unsigned = frame(vec![delegation(web, web, &device)]);
        unsigned.signature = frame(vec![]).signature;
        assert!(missing(&unsigned, &held).is_empty(), "no document makes this signature hold");
        // a signer that is a did:web itself: its key is in the document
        let own = crate::envelope::sign(&serde_json::json!({"type": "hello"}), &identity, &format!("{web}#key-1"));
        assert_eq!(missing(&own, &held), [web]);
        held.insert(DidDocument::minimal_web(web, identity.public(), None));
        assert!(missing(&own, &held).is_empty());
        assert!(held.remove(web).is_some());
        assert_eq!(missing(&own, &held), [web]);
    }

    #[test]
    fn a_did_dsip_has_one_spelling() {
        // §7.2 (spec-gap 246): 52 characters of a-z and 2-7, then any `:`-separated extensions; nothing is folded
        let k = KeyPair::from_fixture_name("alice");
        let did = k.did();
        let id = &did[DID_DSIP.len()..];
        let upper = format!("{DID_DSIP}{}", id.to_uppercase());
        let one_upper = format!("{DID_DSIP}{}{}", id[..1].to_uppercase(), &id[1..]);
        assert!(did_dsip_spelling_holds(&did));
        assert!(did_dsip_spelling_holds(&format!("{did}:radio:Main.1")), "extensions keep their own alphabet");
        for other in [upper.clone(), one_upper, format!("{DID_DSIP}{}", &id[..51]), format!("{did}a"), format!("{did}:"), format!("{did}::x"),
                      format!("{DID_DSIP}{}", id.replacen(&id[..1], "1", 1)), DID_DSIP.to_string()] {
            assert!(!did_dsip_spelling_holds(&other), "{other}");
            assert_eq!(split_did_url(&format!("{other}#sig")), None, "{other}");
        }
        // other methods are not judged by this rule
        assert!(did_dsip_spelling_holds("did:web:Example.COM"));
        assert!(split_did_url("did:web:Example.COM#key-1").is_some());
        // a record is a DID's when its base32 equals the DID as a string: resolution folds nothing
        let record = crate::b64::decode(&k.record_b64()).unwrap();
        assert!(record_keys(&did, &record).is_some());
        assert!(record_keys(&upper, &record).is_none());
        let mut records = KeyRecords::new();
        records.insert(&record);
        assert!(records.get(&did).is_some());
        assert!(records.get(&upper).is_none());
        let none = StaticResolver::default();
        assert_eq!(resolve_kid(&format!("{upper}#sig"), &none, &records), None);
        // an extended DID is well spelled, and no record hashes to it
        assert_eq!(resolve_kid(&format!("{did}:radio#sig"), &none, &records), None);
        assert_eq!(resolve_kid(&format!("{did}#ka"), &none, &records), None);
        assert_eq!(resolve_kid(&k.kid(), &none, &KeyRecords::new()), None);
        assert_eq!(records.ka_public(&did), Some(k.ka_public()));
    }
}
