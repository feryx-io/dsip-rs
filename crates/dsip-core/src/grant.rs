//! A presented grant, verified as a credential (§19.4): the grantee holds the signed grant and presents it where a
//! grant is checked — a mailbox's `key-package-fetch` (M§14.2), a presence `subscribe` (P§6), an `invite` at
//! a relay that wakes its callee (W§5.1).
//!
//! Spec: §19.4, §7.4, M§14.2, P§6, W§5.1.

use serde_json::Value;

use crate::envelope::{self, Context, Envelope};

/// Verify a presented grant: its signature, and the binding of the signing device to the grant's `from` through a
/// delegation in its header (§7.4). Its replay window and delivery expiry do not apply — it is presented long after its
/// delivery (§19.4) — and liveness (`valid_until`, revocation) is the caller's rule. Returns the payload with `from`
/// set to the granting identity, or `None`.
///
/// Spec: §19.4, §7.4, M§14.2, P§6. Impl: a core endpoint names its device in `from` and acts for the identity its
/// delegation binds it to (§13.2, §7.4); the granter is that identity, taken from the delegation presented in the
/// header, so the grant reads the same as one whose `from` is the identity (the console's).
pub fn credential(env: &Envelope, ctx: &Context) -> Option<Value> {
    let ver = envelope::verify_raw(env, ctx, false).ok()?;
    let from = ver.payload.get("from")?.as_str()?;
    // §7.2: the key records the grant presents also serve the delegations in its header
    let carried = ver.header.key_records();
    let candidates =
        crate::delegation::Candidates { held: &[], header: &ver.header.delegations, beside: &[], carried: &carried, now: ctx.now, shown: &[] };
    if !crate::delegation::check_binding(from, &ver.signer_did, &candidates, ctx).ok() {
        return None;
    }
    let mut payload = ver.payload.clone();
    if from == ver.signer_did {
        let identity = ver.header.delegation_envelopes().iter().find_map(|d| {
            let (subject, device) = crate::delegation::names(d)?;
            let v = crate::delegation::verify_delegation_at(d, &subject, &device, crate::delegation::SIGNALING_CAPABILITY, ctx, &carried, ctx.now);
            (device == ver.signer_did && v.ok()).then_some(subject)
        });
        if let Some(id) = identity {
            payload["from"] = Value::String(id);
        }
    }
    (payload.get("type")? == "grant").then_some(payload)
}

/// Verify a presented grant as one from `identity`: its signature, and that its signer acts for `identity` — `identity`
/// itself, a device a delegation in its header binds to it (§7.4), or a device `acts_for` says the verifier already
/// knows to. Its replay window and delivery expiry do not apply, and liveness (`valid_until`, revocation of the grant) is
/// the caller's rule, as with [`credential`]. Returns the payload with `from` set to `identity`, or `None`.
///
/// Spec: W§5.1 "Whose call" (2.0, spec-gap 242) — "signed by a device the relay knows to act for the invited identity
/// (core §7.4, with what the relay holds)"; §10.2 (a `from` that is the device's or its identity's reads the same).
/// Impl: a grant can live longer than the 30 days a delegation can (§7.4), so the one in its header may have run out
/// while the device goes on acting for `identity` under a later one the verifier has seen in a `hello`. `acts_for` is
/// asked then, and never when the verifier holds a revocation of the delegation the grant presents, or the grant
/// itself presents one.
pub fn credential_of(env: &Envelope, identity: &str, ctx: &Context, acts_for: impl Fn(&str) -> bool) -> Option<Value> {
    let ver = envelope::verify_raw(env, ctx, false).ok()?;
    let from = ver.payload.get("from")?.as_str()?;
    if ver.payload.get("type")? != "grant" || (from != identity && from != ver.signer_did) {
        return None;
    }
    let carried = ver.header.key_records();
    let shown = ver.header.revocation_envelopes();
    let candidates =
        crate::delegation::Candidates { held: &[], header: &ver.header.delegations, beside: &[], carried: &carried, now: ctx.now, shown: &shown };
    if !crate::delegation::check_binding(identity, &ver.signer_did, &candidates, ctx).ok() {
        // a revocation is looked for here and not read from the verdict: a delegation that has ended says that first
        let mut revocations = crate::delegation::revocations_for(identity, ctx);
        revocations.extend(shown.iter().cloned());
        let revoked = ver.header.delegation_envelopes().iter().any(|d| {
            crate::delegation::names(d).is_some_and(|(s, dev)| s == identity && dev == ver.signer_did)
                && crate::delegation::times(d).is_some_and(|(issued_at, _)| {
                    revocations.iter().any(|r| crate::delegation::revokes(r, identity, &ver.signer_did, issued_at, ctx, &carried))
                })
        });
        if revoked || !acts_for(&ver.signer_did) {
            return None;
        }
    }
    let mut payload = ver.payload;
    payload["from"] = Value::String(identity.to_string());
    Some(payload)
}

/// [`credential`] for a compact serialization (`protected.payload.signature`), as a grantee keeps its grants.
pub fn credential_compact(compact: &str, ctx: &Context) -> Option<Value> {
    credential(&Envelope::from_compact(compact)?, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did::StaticResolver;
    use crate::envelope::{encode_payload, sign_bytes};
    use crate::keys::KeyPair;
    use serde_json::json;

    const NOW: i64 = 1_800_000_000;

    /// A delegation of `identity` to `device` that ends at `until`.
    fn delegated(identity: &KeyPair, device: &KeyPair, until: i64) -> Envelope {
        let caps = [crate::delegation::SIGNALING_CAPABILITY];
        crate::delegation::issue(identity, &identity.kid(), &identity.did(), &device.did(), &caps, None, until - 86_400, until)
    }

    fn grant(from: &str, signer: &KeyPair, delegations: Vec<Envelope>) -> Envelope {
        let p = json!({"type": "grant", "from": from, "to": "did:web:alice.example", "scope": ["dsip.invite"], "valid_until": NOW + 9_000_000});
        sign_bytes(&encode_payload(&p), signer, &signer.kid(), delegations)
    }

    #[test]
    fn a_grant_is_the_identitys_when_its_signer_acts_for_it() {
        let (bob, phone, other) = (KeyPair::from_seed([1; 32]), KeyPair::from_seed([2; 32]), KeyPair::from_seed([3; 32]));
        let resolver = StaticResolver::default();
        let ctx = Context::new(NOW, &resolver);
        let nobody = |_: &str| false;
        let is = |g: &Envelope, identity: &KeyPair| credential_of(g, &identity.did(), &ctx, nobody).map(|p| p["from"].clone());
        let live = delegated(&bob, &phone, NOW + 60);
        // the two forms of `from` (§10.2), and the identity's own key
        for from in [phone.did(), bob.did()] {
            assert_eq!(is(&grant(&from, &phone, vec![live.clone()]), &bob), Some(json!(bob.did())));
        }
        assert_eq!(is(&grant(&bob.did(), &bob, vec![]), &bob), Some(json!(bob.did())));
        // of a device that acts for two, the identity asked for
        let two = grant(&phone.did(), &phone, vec![delegated(&other, &phone, NOW + 60), live.clone()]);
        assert_eq!((is(&two, &bob), is(&two, &other)), (Some(json!(bob.did())), Some(json!(other.did()))));
        // a signer nothing binds to the identity, another device's delegation, another identity's grant
        assert_eq!(is(&grant(&phone.did(), &phone, vec![]), &bob), None);
        assert_eq!(is(&grant(&bob.did(), &other, vec![live.clone()]), &bob), None);
        assert_eq!(is(&grant(&phone.did(), &phone, vec![live]), &other), None);
        // a payload changed after it was signed
        let mut changed = grant(&bob.did(), &bob, vec![]);
        changed.payload = crate::b64::encode(&encode_payload(&json!({"type": "grant", "from": bob.did(), "to": other.did(), "scope": ["dsip.invite"], "valid_until": NOW + 60})));
        assert_eq!(is(&changed, &bob), None);
    }

    #[test]
    fn a_grant_outlives_the_delegation_it_presents_while_its_device_is_known() {
        let (bob, phone) = (KeyPair::from_seed([1; 32]), KeyPair::from_seed([2; 32]));
        let resolver = StaticResolver::default();
        let mut ctx = Context::new(NOW, &resolver);
        let g = grant(&phone.did(), &phone, vec![delegated(&bob, &phone, NOW - 10)]);
        assert!(credential_of(&g, &bob.did(), &ctx, |_| false).is_none(), "its delegation has ended, and nothing else says so");
        let known = |d: &str| d == phone.did();
        assert!(credential_of(&g, &bob.did(), &ctx, known).is_some(), "the device goes on acting for Bob");
        // a revocation held of the delegation it presents: whatever the device is now, it is not admitted by this grant
        let rev = crate::envelope::sign(&json!({"type": "delegation-revocation", "from": bob.did(), "subject": bob.did(), "device": phone.did(), "revoked_at": NOW - 5}), &bob, &bob.kid());
        ctx.revocations = vec![rev];
        assert!(credential_of(&g, &bob.did(), &ctx, known).is_none(), "ended since, and revoked before");
        let live = grant(&phone.did(), &phone, vec![delegated(&bob, &phone, NOW + 60)]);
        assert!(credential_of(&live, &bob.did(), &ctx, known).is_none());
    }
}
