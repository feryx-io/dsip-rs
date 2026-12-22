//! `hello` construction and relay-`hello` verification, shared by native and browser endpoints.
//!
//! Spec: §13.2 — the first envelope on a connection MUST be a client `hello`, which carries `uri`, the `wss` URI it is
//! sent to (§20.5; 2.0, spec-gap 219);
//! the relay's `hello` MUST echo the client id in `in_reply_to` (§20.5) and
//! carry `capabilities.max_envelope_bytes = 524288`.

use serde_json::{json, Value};

use dsip_core::did::Resolver;
use dsip_core::envelope::{sign_presenting_with, Envelope};
use dsip_core::version::{version_block, Supported};
use dsip_core::Verdict;
use dsip_schema::SemanticContext;

use crate::core::IdentityKeys;
use crate::verify::{verify_frame, SeenIds};

/// The binding identifier.
pub const BINDING: &str = "ws/2.0";

/// Build and sign a client `hello` (`on_behalf_of` = our identity, delegation inline) for the server dialled at `url`.
///
/// Spec: §13.2 — `uri` is the `wss` URI the `hello` is sent to, with no query and no fragment.
/// Impl (DSIP spec-gap 219): a query or fragment in `url` is left out of `uri` (`dsip_core::hello_uri::dialled_uri`).
pub fn client_hello(keys: &IdentityKeys, supported: &Supported, id: &str, url: &str, now: i64) -> Envelope {
    client_hello_presenting(keys, supported, id, url, now, &[])
}

/// [`client_hello`], presenting `revocations` in its protected header: the identity's `delegation-revocation`
/// records (`Core::presented_revocations`), so the server ends the bindings they cover and refuses those devices.
///
/// Spec: §7.4 "Presented alongside" (2.0, spec-gap 232) — a device of a `did:dsip` identity SHOULD present its
/// identity's revocations in every `hello`; §13.2.
pub fn client_hello_presenting(keys: &IdentityKeys, supported: &Supported, id: &str, url: &str, now: i64, revocations: &[Envelope]) -> Envelope {
    let hello = json!({
        "dsip": version_block(supported, &[]),
        "type": "hello", "id": id, "from": keys.device.did(), "on_behalf_of": keys.identity,
        "uri": dsip_core::hello_uri::dialled_uri(url),
        "bindings": [BINDING], "issued_at": now, "expires_at": now + 30,
    });
    sign_presenting_with(&serde_json::to_vec(&hello).expect("json"), &keys.device, &keys.device.kid(), vec![keys.delegation.clone()],
        vec![keys.device.record_b64()], revocations)
}

/// What a verified relay `hello` tells us.
#[derive(Debug, Clone)]
pub struct RelayHello {
    /// Relay identity DID.
    pub did: String,
    /// Advertised capabilities.
    pub capabilities: Value,
}

/// Verify the relay's `hello` against the client hello id we sent (anti-splicing, §20.5).
pub fn verify_relay_hello(
    frame: &str,
    sent_id: &str,
    now: i64,
    resolver: &dyn Resolver,
    seen: &mut SeenIds,
    supported: &Supported,
) -> Result<RelayHello, Verdict> {
    let sem = SemanticContext { supported: supported.clone(), sent_hello_id: Some(sent_id.to_string()), ..Default::default() };
    let inbound = verify_frame(frame, now, resolver, &[], seen, &sem)?;
    if inbound.verified.msg_type() != "hello" {
        return Err(Verdict::reject_with(dsip_core::RejectCode::HelloRequired, "transport.hello-required"));
    }
    Ok(RelayHello { did: inbound.verified.identity.clone(), capabilities: inbound.verified.payload["capabilities"].clone() })
}
