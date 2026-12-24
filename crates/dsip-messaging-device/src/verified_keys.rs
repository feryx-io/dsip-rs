//! The verification keys a device has verified for the identities of its groups: the keys each identity's document
//! named when the device last held it, and the keys an earlier document named that the current one names no longer.
//!
//! Spec: M§6.2 "How a delegation stands" (2.0, spec-gap 228) — a delegation is judged against the key the subject's
//! document names now and any key the device itself verified as the subject's earlier and has kept; a device SHOULD
//! keep those keys for as long as it holds a group the identity is in. §7.5 — a `key-rotation` record gives the
//! rotation's reason and time. §8.1 — a key is kept only from a document the device resolved: nothing a peer presents
//! adds one, and a `key-rotation` record adds none (it describes a key the device already holds).

use std::collections::{BTreeMap, BTreeSet};

use dsip_core::did::DidDocument;
use dsip_core::envelope::Envelope;
use dsip_mls::{KeptKey, KeptKeys};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What a `key-rotation` record says of a key the document still named when the device took the record.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Rotation {
    reason: String,
    issued_at: i64,
}

/// The keys a device has verified, by identity. Kept with the device's state ([`VerifiedKeys::snapshot`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerifiedKeys {
    /// The signing keys the document last held for an identity names: verification method (a DID URL) to key
    /// (base64url). What a newer document is compared with.
    #[serde(default)]
    current: BTreeMap<String, BTreeMap<String, String>>,
    /// The keys an identity's document named earlier and names no longer.
    #[serde(default)]
    retired: KeptKeys,
    /// `key-rotation` records held for keys the document still names, by identity and verification method.
    #[serde(default)]
    rotations: BTreeMap<String, BTreeMap<String, Rotation>>,
}

/// The signing keys a document names, by verification method as a DID URL.
fn signing_keys(doc: &DidDocument) -> BTreeMap<String, String> {
    doc.verification_method
        .iter()
        .filter_map(|vm| {
            let kid = if vm.id.starts_with('#') { format!("{}{}", doc.id, vm.id) } else { vm.id.clone() };
            let (did, frag) = dsip_core::did::split_did_url(&kid)?;
            let key = (did == doc.id).then(|| doc.signing_key(&kid, frag)).flatten()?;
            Some((kid, dsip_core::b64::encode(&key)))
        })
        .collect()
}

impl VerifiedKeys {
    /// The state [`VerifiedKeys::snapshot`] gave; anything else is an empty store.
    pub fn restore(snapshot: &Value) -> VerifiedKeys {
        serde_json::from_value(snapshot.clone()).unwrap_or_default()
    }

    /// The store to keep with the device's state: what is held for the identities of `members`.
    ///
    /// Spec: M§6.2 (2.0, spec-gap 228) — kept for as long as the device holds a group the identity is in.
    pub fn snapshot(&self, members: &BTreeSet<String>) -> Value {
        let mut kept = self.clone();
        kept.current.retain(|identity, _| members.contains(identity));
        kept.forget_but(members);
        serde_json::to_value(kept).unwrap_or(Value::Null)
    }

    /// Drop the retired keys, and the rotation records, of every identity that is not one of `members`.
    pub fn forget_but(&mut self, members: &BTreeSet<String>) {
        self.retired.retain(|identity| members.contains(identity));
        self.rotations.retain(|identity, _| members.contains(identity));
    }

    /// The retired keys kept.
    pub fn retired(&self) -> &KeptKeys {
        &self.retired
    }

    /// A document the device resolved and is about to hold for its subject. A signing key the document held before
    /// named, and this one names no longer (or names another key under the same method), is kept as retired, with the
    /// reason and time of the `key-rotation` record held for it, if any.
    ///
    /// Spec: M§6.2 (2.0, spec-gap 228), §7.5.
    pub fn document(&mut self, doc: &DidDocument) {
        let now_named = signing_keys(doc);
        let before = self.current.insert(doc.id.clone(), now_named.clone()).unwrap_or_default();
        let mut records = self.rotations.remove(&doc.id).unwrap_or_default();
        for (kid, key) in before {
            if now_named.get(&kid) == Some(&key) {
                continue;
            }
            let record = records.remove(&kid);
            let (reason, since) = (record.as_ref().map(|r| r.reason.clone()), record.map(|r| r.issued_at));
            self.retired.keep(&doc.id, KeptKey { kid, key, reason, since });
        }
        // a record for a key the document still names waits for the document that retires it
        records.retain(|kid, _| now_named.contains_key(kid));
        if !records.is_empty() {
            self.rotations.insert(doc.id.clone(), records);
        }
    }

    /// The time for every retired key that has none yet: `now`, the first time the device had a clock after it found
    /// the subject's document without the key.
    ///
    /// Spec: M§6.2 (2.0, spec-gap 228) — counted from the time the device first found the subject's document without
    /// that key, when it holds no `key-rotation` record.
    pub fn stamp(&mut self, now: i64) {
        for k in self.retired.iter_mut().filter(|k| k.since.is_none()) {
            k.since = Some(now);
        }
    }

    /// Hold a `key-rotation` record: whether it was taken. It is taken when it is signed by the key it retires, and
    /// that key is one this device verified for the subject: the one its document names now under `previous`, or one
    /// kept as retired. Its `reason` and `issued_at` then say why and when the key was retired.
    ///
    /// Spec: §7.5 — `from` equals `subject`, the envelope is signed by `previous`, `next` differs from it; M§6.2 (2.0,
    /// spec-gap 228) — the rotation's reason, and its `issued_at` as the time removal is counted from. The signature is
    /// over the bytes received (§10.2).
    /// Impl: the record is read as a credential, whenever the device comes to hold it: §12.9's delivery window is not
    /// applied (as for a `delegation-revocation`). A record signed by a recovery key (`recovery: true`, §7.6) is not
    /// taken: this store holds no recovery designation to check it against.
    pub fn rotation(&mut self, record: &Envelope) -> bool {
        let Ok((header, payload, sig)) = dsip_core::envelope::verify_shape_and_header(record) else { return false };
        let Ok(p) = dsip_core::wire::parse_payload(&payload, false) else { return false };
        let s = |k: &str| p[k].as_str();
        let (Some(subject), Some(previous), Some(reason), Some(issued_at)) = (s("subject"), s("previous"), s("reason"), p["issued_at"].as_i64()) else {
            return false;
        };
        let shaped = p["type"] == "key-rotation" && dsip_schema::validate(&p).ok();
        let own = s("from") == Some(subject) && dsip_core::did::split_did_url(previous).is_some_and(|(did, _)| did == subject);
        if !shaped || !own || header.kid != previous || s("next") == Some(previous) || p["recovery"] == true {
            return false;
        }
        let input = format!("{}.{}", record.protected, record.payload);
        let verifies = |key: &str| dsip_core::b64::decode(key).is_some_and(|pk| dsip_core::keys::verify(&pk, input.as_bytes(), &sig));
        let mut taken = false;
        for k in self.retired.of_mut(subject).iter_mut().filter(|k| k.kid == previous) {
            if verifies(&k.key) {
                (k.reason, k.since, taken) = (Some(reason.to_string()), Some(issued_at), true);
            }
        }
        if self.current.get(subject).and_then(|keys| keys.get(previous)).is_some_and(|key| verifies(key)) {
            self.rotations.entry(subject.to_string()).or_default().insert(previous.to_string(), Rotation { reason: reason.to_string(), issued_at });
            taken = true;
        }
        taken
    }
}
