//! Introductions and grants delivered through the mailbox: verified as credentials, an introduction checked and its
//! sealed purpose opened, a grant kept for the `dsip.message` scope.
//!
//! Spec: M§7.5 (the dead group a successor's creator names in its sealed plaintext, spec-gap 226), M§14.1 (an introduction under the profile, `sealed` or `purpose` and never both; the purpose sealed to the
//! identity's key agreement key, M§6.9), core §19.4 (an introduction lives until its `expires_at`; a grant until its
//! `valid_until`; the inbox is the identity's, whichever of its devices `to` names — 2.0, spec-gap 240), §7.4 (the signer bound to `from`), spec-gap 54 (they travel as mailbox deposits, held since they
//! were checked fresh), core §7.3 (the identity's X-Wing key agreement key: its key record's, its document's, or one
//! it delegated).
//!
//! Impl: a device that does not hold the identity key (a browser device linked without it) still keeps a checked
//! sealed introduction as a request, its purpose unread ([`Request::purpose`] is `None`); M§6.9 leaves which devices
//! hold the key to the identity.

use dsip_core::envelope::{verify_raw, Context, Envelope};
use dsip_messaging::first_contact::open_sealed_introduction;
use serde_json::{json, Value};

/// An introduction this device holds as a request (M§14.1: requests, never messages).
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    /// The introduction's `id`.
    pub id: String,
    /// Who asks.
    pub from: String,
    /// What they ask for: `None` when it is sealed and this device holds no key agreement key.
    pub purpose: Option<String>,
    /// Whether the purpose was sealed.
    pub sealed: bool,
    /// The dead group the sender re-forms, from the sealed plaintext this device opened (M§7.5, spec-gap 226).
    pub successor_of: Option<String>,
    /// The introducer's profile card, as taken (§19.4, `profile-card/1.0`): its own unverified claim. `None` when it
    /// sent none, the card was ignored, or this device cannot open the seal.
    pub profile: Option<Value>,
    /// Whether the introducer lists `profile-card/1.0`: the grant answering it may carry the grantor's card (§19.4).
    pub profile_cards: bool,
    /// The verified payload.
    pub payload: Value,
}

/// A grant this device holds, letting it message `from` (§19.4).
#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    /// Who granted.
    pub from: String,
    /// Whom it is addressed to: this identity, or one of its devices (M§14.1).
    pub to: String,
    /// The grant envelope, compact, as delivered: what a KeyPackage fetch presents (M§14.2).
    pub envelope: String,
    /// The granted scope.
    pub scope: Value,
    /// The introduction it answers (`session`).
    pub request: String,
    /// The grantor's profile card, as taken (§19.4, `profile-card/1.0`): its own unverified claim. `None` when the
    /// grant carries none, the card is ignored, or this device cannot open it.
    pub profile: Option<Value>,
    /// Whether the grant carries a `profile` at all: one without leaves what the receiver holds (§19.4).
    pub profile_sent: bool,
    /// Whether the grantor lists `profile-card/1.0`: it may be sent a card from now on (§19.4).
    pub profile_cards: bool,
}

/// What a delivered introduction or grant is to this device.
#[derive(Debug, Clone, PartialEq)]
pub enum Received {
    /// An introduction, checked and its purpose opened.
    Request(Request),
    /// A grant with the `dsip.message` scope.
    Grant(Grant),
    /// Its signature, type, recipient, lifetime or signer binding does not verify, or it is an introduction over its
    /// cap.
    DoesNotVerify,
    /// An introduction that verifies but is not one under the profile (M§14.1), or whose seal does not open: the
    /// introduction's `id`, `from` and the refusal code.
    BadIntroduction {
        /// The introduction's `id`.
        id: String,
        /// Who sent it.
        from: String,
        /// The refusal code of `check_introduction` or the opening.
        code: String,
    },
    /// A grant without the `dsip.message` scope: its `id` and `from`.
    NoMessageScope {
        /// The grant's `id`.
        id: String,
        /// Who granted.
        from: String,
    },
}

/// A mailbox item of class `introduction` or `grant` for identity `to`, at `now`: verified as a credential (its
/// signature, and its signer bound to `from`, §7.4), then read. `secret` is the identity's X-Wing key agreement seed
/// (its key record's `#ka`, core §7.2), when this device holds it, which the sealed purpose opens with (M§6.9).
pub fn received(item: &Value, to: &str, ctx: &Context, now: i64, secret: Option<&[u8; 32]>) -> Received {
    let secrets: Vec<[u8; 32]> = secret.copied().into_iter().collect();
    received_with(item, to, ctx, now, &secrets)
}

/// As [`received`], with the identity's X-Wing key agreement secrets (none: this device opens no sealed purpose): a
/// sealed introduction opens with the first that opens it, the delegated key before the key record's own (core
/// §7.3, spec-gap 179).
pub fn received_with(item: &Value, to: &str, ctx: &Context, now: i64, secrets: &[[u8; 32]]) -> Received {
    received_by(item, |addressed| addressed == to, ctx, now, secrets)
}

/// As [`received_with`], for a device that is reached by more than one DID: `mine` says whether the `to` of an envelope
/// is one of them. It is asked with what the envelope says before anything else about it is known.
///
/// Spec: M§14.1 (2.0, spec-gap 240) — "a device takes a delivered one that is `to` its identity, `to` itself, or `to`
/// another device it can verify as its identity's"; §19.4 (they are one inbox).
pub fn received_by(item: &Value, mine: impl Fn(&str) -> bool, ctx: &Context, now: i64, secrets: &[[u8; 32]]) -> Received {
    let class = item["class"].as_str().unwrap_or("");
    let compact = item["envelope"].as_str().unwrap_or("");
    // §19.4 "Size", M§14.1: the cap is every receiver's, not only the mailbox's that took it (2.0, spec-gap 255)
    if class == "introduction" && compact.len() > dsip_core::profile_card::introduction_cap_compact(compact) {
        return Received::DoesNotVerify;
    }
    let mut parts = compact.split('.');
    let mut next = || parts.next().unwrap_or("").to_string();
    let env = Envelope { protected: next(), payload: next(), signature: next() };
    let checked = verify_raw(&env, ctx, false).ok().filter(|ver| {
        let from = ver.payload["from"].as_str().unwrap_or("");
        ver.payload["type"] == class
            && ver.payload["to"].as_str().is_some_and(&mine)
            // an introduction lives until its expires_at; a grant's delivery expiry may have passed since it was
            // received, its valid_until has not (§19.4, M§14.1)
            && ver.payload[if class == "grant" { "valid_until" } else { "expires_at" }].as_i64().unwrap_or(0) > now
            && {
                // §7.2: the key records the envelope presents serve its delegations too
                let carried = ver.header.key_records();
                // §7.4 "Presented alongside" (2.0, spec-gap 232): the revocations a grant presents count for it
                let shown = ver.header.revocation_envelopes();
                let candidates = dsip_core::delegation::Candidates {
                    held: &ctx.delegations,
                    header: &ver.header.delegations,
                    beside: &[],
                    carried: &carried,
                    now: ctx.now,
                    shown: &shown,
                };
                dsip_core::delegation::check_binding(from, &ver.signer_did, &candidates, ctx).ok()
            }
    });
    let Some(ver) = checked else { return Received::DoesNotVerify };
    let mut p = ver.payload;
    if class == "grant" && p["from"] == json!(ver.signer_did) {
        // §7.4: a grant a calling engine signs names its device in `from`; the granter is the identity the device's
        // delegation binds it to, as wherever the grant is checked as a credential (dsip_core::grant)
        if let Some(g) = dsip_core::grant::credential(&env, ctx) {
            p["from"] = g["from"].clone();
        }
    }
    let s = |k: &str| p[k].as_str().unwrap_or("").to_string();
    let (id, from) = (s("id"), s("from"));
    if class == "introduction" {
        let sealed = p.get("sealed").is_some();
        // M§14.1: checked whether or not this device can open it
        let checked = dsip_messaging::first_contact::check_introduction(&p);
        let opened = match secrets.split_first() {
            Some((first, rest)) if checked["verdict"] == "accept" => {
                let try_one = |sk: &[u8; 32]| open_sealed_introduction(&p, sk);
                let attempt = try_one(first);
                if attempt["verdict"] == "accept" || !sealed {
                    attempt
                } else {
                    rest.iter().map(try_one).find(|o| o["verdict"] == "accept").unwrap_or(attempt)
                }
            }
            _ => checked,
        };
        if opened["verdict"] != "accept" {
            return Received::BadIntroduction { id, from, code: opened["code"].as_str().unwrap_or("").to_string() };
        }
        let purpose = match (sealed, secrets.is_empty()) {
            (true, true) => None,
            _ => Some(opened["purpose"].as_str().or(p["purpose"].as_str()).unwrap_or("").to_string()),
        };
        let profile = opened.get("profile").filter(|c| c.is_object()).cloned();
        let profile_cards = dsip_core::profile_card::lists_profile_card(&p);
        // M§7.5: it has no meaning on an introduction that is not sealed
        let successor_of = opened["successor_of"].as_str().filter(|_| sealed).map(String::from);
        Received::Request(Request { id, from, purpose, sealed, successor_of, profile, profile_cards, payload: p })
    } else {
        let scope = p["scope"].clone();
        if !scope.as_array().is_some_and(|s| s.iter().any(|x| x == "dsip.message")) {
            return Received::NoMessageScope { id, from };
        }
        let envelope = format!("{}.{}.{}", env.protected, env.payload, env.signature);
        // §19.4: a card that does not open or fails its rules is ignored; the grant stands. The card is bound to the
        // grant as signed, so it is opened over the verified payload, not the one renamed to the identity above.
        let signed: Value = dsip_core::b64::decode(&env.payload).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
        let profile = secrets.iter().find_map(|sk| dsip_core::profile_card::open_grant_profile(&signed, sk).ok().flatten());
        let profile_cards = dsip_core::profile_card::lists_profile_card(&signed);
        Received::Grant(Grant { from, to: s("to"), envelope, scope, request: s("session"), profile, profile_sent: signed.get("profile").is_some(), profile_cards })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dsip_core::envelope::{encode_payload, sign_bytes};
    use dsip_core::keys::KeyPair;

    const NOW: i64 = 1_790_000_000;

    #[test]
    fn a_grant_a_device_signs_in_its_own_name_is_the_identitys() {
        // §7.4: a calling engine names its device in `from`; its delegation binds it to the identity that grants
        let (identity, device) = (KeyPair::from_seed([1; 32]), KeyPair::from_seed([2; 32]));
        let deleg = dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), NOW - 60, NOW + 86_400, &["dsip.signaling"], Some(&device.mls_public()));
        let deleg = sign_bytes(&encode_payload(&deleg), &identity, &identity.kid(), vec![]);
        let grantee = KeyPair::from_seed([3; 32]).did();
        let p = json!({"type": "grant", "id": "01M6CNVZ51GZPHFE0WD2FGDNNC", "from": device.did(), "to": grantee, "session": "01M6CNVZ52H17DM49J4SAQPFW0",
                       "scope": ["dsip.invite", "dsip.message", "dsip.subscribe"], "valid_until": NOW + 3600, "issued_at": NOW - 600, "expires_at": NOW - 570});
        let env = sign_bytes(&encode_payload(&p), &device, &device.kid(), vec![deleg]);
        let item = json!({"class": "grant", "envelope": format!("{}.{}.{}", env.protected, env.payload, env.signature)});
        let resolver = dsip_core::did::StaticResolver::default();
        match received(&item, &grantee, &Context::new(NOW, &resolver), NOW, None) {
            Received::Grant(g) => {
                assert_eq!((g.from, g.request), (identity.did(), "01M6CNVZ52H17DM49J4SAQPFW0".to_string()));
                assert_eq!((g.profile, g.profile_sent, g.profile_cards), (None, false, false));
            }
            _ => panic!("not read as a grant"),
        }
    }

    #[test]
    fn an_introduction_over_its_cap_is_none() {
        // §19.4 "Size" (2.0, spec-gap 255): the device holds to it also when the mailbox did not
        let (from, to) = (KeyPair::from_seed([1; 32]), KeyPair::from_seed([3; 32]).did());
        let read = |padding: usize| {
            let p = json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": []}, "type": "introduction",
                           "id": "01M6CNVZ51GZPHFE0WD2FGDNNC", "from": from.did(), "to": to, "purpose": "hello", "x-pad": "a".repeat(padding),
                           "issued_at": NOW, "expires_at": NOW + 600});
            let env = sign_bytes(&encode_payload(&p), &from, &from.kid(), vec![]);
            let compact = format!("{}.{}.{}", env.protected, env.payload, env.signature);
            let resolver = dsip_core::did::StaticResolver::default();
            let item = json!({"class": "introduction", "envelope": compact});
            (compact.len(), received(&item, &to, &Context::new(NOW, &resolver), NOW, None))
        };
        let room = dsip_core::INTRODUCTION_MAX_BYTES - read(0).0;
        let (size, under) = read(room / 4 * 3 - 3);
        assert!(size <= dsip_core::INTRODUCTION_MAX_BYTES && under != Received::DoesNotVerify, "{size}");
        let (size, over) = read(room / 4 * 3 + 6);
        assert!(size > dsip_core::INTRODUCTION_MAX_BYTES && over == Received::DoesNotVerify, "{size}");
    }

    #[test]
    fn a_grants_profile_card_opens_for_the_grantee_and_a_bad_one_leaves_the_grant() {
        // §19.4 (profile-card/1.0): the card is sealed to the grantee identity and bound to the grant as signed
        let (identity, device, grantee) = (KeyPair::from_seed([1; 32]), KeyPair::from_seed([2; 32]), KeyPair::from_seed([3; 32]));
        let deleg = dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), NOW - 60, NOW + 86_400, &["dsip.signaling"], Some(&device.mls_public()));
        let deleg = sign_bytes(&encode_payload(&deleg), &identity, &identity.kid(), vec![]);
        let pk = grantee.ka_public().to_vec();
        let card = json!({"display_name": "Bob"});
        let read = |card: &Value, opener: Option<&[u8; 32]>| {
            let mut p = json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []},
                               "type": "grant", "id": "01M6CNVZ51GZPHFE0WD2FGDNNC", "from": device.did(), "to": grantee.did(),
                               "session": "01M6CNVZ52H17DM49J4SAQPFW0", "scope": ["dsip.message"], "valid_until": NOW + 3600,
                               "issued_at": NOW - 600, "expires_at": NOW - 570});
            assert!(dsip_core::profile_card::seal_grant_profile(&mut p, card, &pk, &[7; 64]));
            let env = sign_bytes(&encode_payload(&p), &device, &device.kid(), vec![deleg.clone()]);
            let item = json!({"class": "grant", "envelope": format!("{}.{}.{}", env.protected, env.payload, env.signature)});
            let resolver = dsip_core::did::StaticResolver::default();
            match received(&item, &grantee.did(), &Context::new(NOW, &resolver), NOW, opener) {
                Received::Grant(g) => (g.from, g.profile, g.profile_sent, g.profile_cards),
                other => panic!("not read as a grant: {other:?}"),
            }
        };
        assert_eq!(read(&card, Some(&grantee.ka_seed())), (identity.did(), Some(card.clone()), true, true));
        // a card that fails its rules, or a device without the key: the grant is held as if it carried none
        assert_eq!(read(&json!({"display_name": ""}), Some(&grantee.ka_seed())), (identity.did(), None, true, true));
        assert_eq!(read(&card, None), (identity.did(), None, true, true));
    }
}
