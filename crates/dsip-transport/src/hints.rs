//! The hints tier, through the hints nodes' HTTP API (DHT Hints Profile §10): a device publishes its signed
//! reachability hint (its relay, and for a `did:dsip` identity its mailbox, M§4.2) and the credential bundle the hint
//! names, and looks up another identity's, the winner of every node's records chosen as §8.3 says. What it finds is
//! a hint, never authority (§8.1 rule 6): an identity's DID document, when it has one, decides, and a hint is used
//! only for one that has none.
//!
//! Spec: §8.1 (the authority order; hints last), §8.3 (signed, expiring records; the winner), §8.5, DHT Hints Profile
//! §2 (the thin hint; endpoints, `DSIPMailbox` carrying the service entry's fields), §2.1 (the credential bundle),
//! §5 (reading), §10 (`GET /dsip/v1/hints/{did}`, `POST /dsip/v1/hints`, `POST /dsip/v1/credentials`, `424`), M§4.2
//! (a mailbox found through a hint).
//! Impl: a node may be plain `http` (one on the same host, or behind the relay's proxy): the records are signed, and the
//! transport is not what is trusted. Nodes are asked in turn; one that does not answer is skipped.

use std::time::Duration;

use serde_json::{json, Value};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{Context, Envelope};
use dsip_core::keys::KeyPair;
use dsip_dht::record::{Endpoint, Hint};

use crate::error::{Error, Result};

/// What a node said to a published hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Published {
    /// Stored (`202`), and acknowledged by this many peers of the node's overlay.
    Accepted {
        /// Peers that acknowledged it, when the node says.
        acknowledged: Option<i64>,
    },
    /// The node holds a record that wins over it (`409`, §8.3: a higher `seq`, or the same `seq` live).
    Superseded,
    /// Refused, or not answered: why.
    Failed(String),
}

/// A credential bundle (DHT Hints Profile §2.1): what verifies the hints that name it.
///
/// Spec: DHT Hints Profile §2.1 — a bundle is its bytes: it is kept, posted and compared as the text its publisher
/// made, never parsed and written again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    /// The bundle's bytes (UTF-8 JSON).
    pub text: String,
    /// Its name: the unpadded base64url of SHA-256 of those bytes, what a hint's `credentials` holds.
    pub name: String,
}

impl Credentials {
    /// The bundle with the bytes `text`.
    pub fn of(text: String) -> Credentials {
        let name = dsip_dht::record::bundle_name(text.as_bytes());
        Credentials { text, name }
    }
}

/// The credential bundle of `device`'s hints for `identity`: the identity's key record (a `did:dsip` identity's,
/// taken from the header of `delegation`, where the identity presented it), the device's, the delegation, and the
/// identity's key agreement delegation when it has one (core §7.3).
///
/// Spec: DHT Hints Profile §2.1. Impl: the delegation goes in as the device holds it, and a `did:dsip` identity's
/// delegation presents the identity's key record in its own header ([`dsip_core::delegation::issue`]), which the
/// profile describes a bundle's delegation as not doing. A device cannot sign another form of it, the bundle verifies
/// either way, and it stays inside the 32,768-byte cap (about 29 KB with a key agreement delegation).
pub fn credentials(identity: &str, device: &KeyPair, delegation: &Envelope, key_agreement: Option<&Envelope>) -> Credentials {
    credentials_presenting(identity, device, delegation, key_agreement, &[])
}

/// [`credentials`], also carrying `revocations`: the identity's `delegation-revocation` records, the newest first
/// (`dsip_endpoint::core::presentable_revocations`); the first [`dsip_dht::record::BUNDLE_MAX_REVOCATIONS`] go in.
///
/// Spec: DHT Hints Profile §2.1 (2.0, spec-gap 232) — a publisher whose identity has revoked a device SHOULD carry
/// them, newest first, until D-Delegation after each one's `revoked_at`.
pub fn credentials_presenting(identity: &str, device: &KeyPair, delegation: &Envelope, key_agreement: Option<&Envelope>, revocations: &[Envelope]) -> Credentials {
    let presented = dsip_core::b64::decode(&delegation.protected)
        .and_then(|raw| dsip_core::envelope::ProtectedHeader::parse(&raw).ok())
        .map(|h| h.key_records())
        .unwrap_or_default();
    let mut keys: Vec<String> = presented.get_b64(identity).into_iter().collect();
    keys.push(device.record_b64());
    let ka = key_agreement.map(|ka| json!({"protected": ka.protected, "payload": ka.payload, "signature": ka.signature}));
    let bytes = dsip_dht::record::bundle_bytes_with(identity, &keys, Some(delegation), ka.as_ref(), revocations);
    Credentials::of(String::from_utf8(bytes).expect("JSON is UTF-8"))
}

/// A signed hint and the credential bundle it names, as a publisher holds them.
///
/// Spec: DHT Hints Profile §2, §2.1.
#[derive(Debug, Clone)]
pub struct Signed {
    /// The hint.
    pub hint: Envelope,
    /// The bundle its `credentials` names.
    pub credentials: Credentials,
}

impl Signed {
    /// The hint's text frame, as it is published (DHT Hints Profile §3).
    pub fn frame(&self) -> String {
        self.hint.frame()
    }
}

/// What the nodes hold for a DID: the hint records, and the credential bundles they name.
///
/// Spec: DHT Hints Profile §10 (`GET /dsip/v1/hints/<did>`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Records {
    /// Every record, each frame once.
    pub hints: Vec<String>,
    /// Every bundle, each once, as its bytes.
    pub credentials: Vec<String>,
}

impl Records {
    /// The bundle named `name` among those the nodes returned: found by hashing what was received, so a node cannot
    /// pass one bundle off as another.
    pub fn bundle(&self, name: &str) -> Option<Vec<u8>> {
        self.credentials.iter().find(|c| dsip_dht::record::bundle_name(c.as_bytes()) == name).map(|c| c.clone().into_bytes())
    }

    /// The winning hint for `did` at `now` (§8.3; DHT Hints Profile §5: every record verified with the bundle it
    /// names, and with the revocations of every bundle returned, §4 step 2), or `None`. `documents` resolves a
    /// `did:web` subject or signer.
    pub fn winner(&self, did: &str, documents: &StaticResolver, now: i64) -> Option<Hint> {
        let ctx = Context::new(now, documents);
        let held: Vec<Vec<u8>> = self.credentials.iter().map(|c| c.clone().into_bytes()).collect();
        let (winner, _) = dsip_dht::record::select_held(&self.hints, &ctx, held.as_slice());
        winner.filter(|h| h.subject == did)
    }
}

/// A client of the hints nodes.
#[derive(Debug, Clone)]
pub struct HintsClient {
    nodes: Vec<String>,
    http: reqwest::Client,
}

impl HintsClient {
    /// Seconds a node may take to answer.
    pub const TIMEOUT_S: u64 = 5;
    /// The longest answer read. Impl: a credential bundle has 32,768 bytes at most and a hint a few KB, so this is some
    /// thirty of each; the browser client reads as much.
    pub const MAX_ANSWER_BYTES: usize = 1_048_576;

    /// The nodes at `nodes` (`https://host:port`, or `http://` for one on this host), trusting `ca_pem` besides the
    /// platform's roots.
    pub fn new(nodes: Vec<String>, ca_pem: Option<&[u8]>) -> Result<HintsClient> {
        // a node is asked where it is configured to be, and nowhere it sends us
        let mut b = crate::tls::https().use_rustls_tls().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(Self::TIMEOUT_S));
        if let Some(pem) = ca_pem {
            for cert in reqwest::Certificate::from_pem_bundle(pem).map_err(|e| Error::Io(std::io::Error::other(format!("hints CA: {e}"))))? {
                b = b.add_root_certificate(cert);
            }
        }
        let http = b.build().map_err(|e| Error::Io(std::io::Error::other(format!("hints client: {e}"))))?;
        Ok(HintsClient { nodes: nodes.into_iter().map(|n| n.trim_end_matches('/').to_string()).collect(), http })
    }

    /// The nodes asked.
    pub fn nodes(&self) -> &[String] {
        &self.nodes
    }

    /// Every record the nodes hold for `did`, each frame once, and the bundles they name.
    pub async fn records(&self, did: &str) -> Records {
        let mut out = Records::default();
        for n in &self.nodes {
            match self.http.get(format!("{n}/dsip/v1/hints/{did}")).send().await {
                Ok(r) if r.status().as_u16() == 200 => {
                    let v = answer(r).await;
                    for (member, into) in [("hints", &mut out.hints), ("credentials", &mut out.credentials)] {
                        for f in v[member].as_array().into_iter().flatten().filter_map(Value::as_str) {
                            if !into.iter().any(|x| x == f) {
                                into.push(f.to_string());
                            }
                        }
                    }
                }
                Ok(r) => tracing::debug!("hints for {did} at {n}: {}", r.status()),
                Err(e) => tracing::debug!("hints for {did} at {n}: {e}"),
            }
        }
        out
    }

    /// Every record the nodes hold for `did`, each frame once.
    pub async fn frames(&self, did: &str) -> Vec<String> {
        self.records(did).await.hints
    }

    /// The winning hint for `did` at `now` (§8.3: verified against the subject or its delegation with the bundle it
    /// names, unexpired, the highest `seq`), or `None`. `documents` resolves a `did:web` subject; a `did:dsip` needs
    /// none: its key record is in the bundle ([`Hint::keys`]).
    pub async fn lookup(&self, did: &str, documents: &StaticResolver, now: i64) -> Option<Hint> {
        self.records(did).await.winner(did, documents, now)
    }

    /// Publish `hint` on every node, with the bundle it names where a node lacks it.
    pub async fn publish(&self, hint: &Signed) -> Vec<(String, Published)> {
        self.publish_frame(&hint.frame(), Some(&hint.credentials.text)).await
    }

    /// Publish the hint `frame` on every node. A node that answers `424` does not hold the bundle the hint names: it
    /// is posted `credentials`, when given, and then the hint again. No node is assumed to hold a bundle still.
    ///
    /// Spec: DHT Hints Profile §10.
    pub async fn publish_frame(&self, frame: &str, credentials: Option<&str>) -> Vec<(String, Published)> {
        let mut out = vec![];
        for n in &self.nodes {
            let mut p = self.post_hint(n, frame).await;
            if let (Err(424), Some(bundle)) = (&p, credentials) {
                let r = self.http.post(format!("{n}/dsip/v1/credentials")).header("content-type", "application/json").body(bundle.to_string()).send().await;
                p = match r {
                    Ok(r) if r.status().as_u16() == 204 => self.post_hint(n, frame).await,
                    Ok(r) => Ok(Published::Failed(format!("credentials: {}", r.status()))),
                    Err(e) => Ok(Published::Failed(format!("credentials: {e}"))),
                };
            }
            out.push((n.clone(), p.unwrap_or_else(|status| Published::Failed(format!("{status} the node lacks the credential bundle")))));
        }
        out
    }

    /// One `POST /dsip/v1/hints`: what the node said, or `Err(424)` when it lacks the hint's bundle.
    async fn post_hint(&self, node: &str, frame: &str) -> std::result::Result<Published, u16> {
        let r = self.http.post(format!("{node}/dsip/v1/hints")).header("content-type", "text/plain").body(frame.to_string()).send().await;
        Ok(match r {
            Ok(r) if r.status().as_u16() == 202 => {
                let v = answer(r).await;
                Published::Accepted { acknowledged: v["acknowledged"].as_i64() }
            }
            Ok(r) if r.status().as_u16() == 409 => Published::Superseded,
            Ok(r) if r.status().as_u16() == 424 => return Err(424),
            Ok(r) => {
                let status = r.status();
                let body = crate::outbound::read_any(r, HintsClient::MAX_ANSWER_BYTES).await.unwrap_or_default();
                Published::Failed(format!("{status} {}", String::from_utf8_lossy(&body).chars().take(80).collect::<String>()))
            }
            Err(e) => Published::Failed(e.to_string()),
        })
    }
}

/// A node's answer as JSON; null when it is not, or longer than what is read.
async fn answer(r: reqwest::Response) -> Value {
    let body = crate::outbound::read_any(r, HintsClient::MAX_ANSWER_BYTES).await.unwrap_or_default();
    serde_json::from_slice(&body).unwrap_or(Value::Null)
}

/// The mailbox endpoint a `did:dsip` identity's hint carries for it (M§4.2, DHT Hints Profile §2): the fields of the
/// `DSIPMailbox` service entry it would have in a document.
pub fn mailbox_endpoint(mailbox_did: &str, uri: &str) -> Endpoint {
    let mut e = Endpoint::signaling(uri);
    for (k, v) in [
        ("service", json!("DSIPMailbox")),
        ("mailbox", json!(mailbox_did)),
        ("priority", json!(0)),
        ("profiles", json!(["messaging/2.0"])),
        ("accepts", json!(["text", "audio"])),
    ] {
        e.extra.insert(k.into(), v);
    }
    e
}

/// The endpoints a device advertises: `relay` (its signaling endpoint) and `mailbox` (`(DID, URI)`).
pub fn endpoints(relay: Option<&str>, mailbox: Option<(&str, &str)>) -> Vec<Endpoint> {
    let mut out = vec![];
    if let Some(r) = relay {
        out.push(Endpoint::signaling(r));
    }
    if let Some((did, uri)) = mailbox {
        out.push(mailbox_endpoint(did, uri));
    }
    out
}

/// How far apart scheduled hints are issued: ⅔ of a hint's lifetime, so each is published before the one before it
/// expires. Spec: Wake Profile W§4.5, DHT Hints Profile §2
pub const SCHEDULE_STEP_S: i64 = dsip_core::HINT_MAX_VALIDITY_S * 2 / 3;

/// The hints of the time this device will be asleep, for a waker to publish at their times (Wake Profile W§4.5):
/// `count` hints as [`reachability_listing`] makes them, the first issued [`SCHEDULE_STEP_S`] after `now` and each
/// that long after the one before, every one living [`dsip_core::HINT_MAX_VALIDITY_S`] with its `issued_at` as its
/// `seq`, all naming `credentials` ([`credentials`]), which goes to the waker with them. None is issued at or after
/// `until` (the device's delegation's end: a hint past it would not verify).
#[allow(clippy::too_many_arguments)] // a hint's fields, as `reachability`'s
pub fn schedule(identity: &str, device: &KeyPair, credentials: &Credentials, endpoints: &[Endpoint], now: i64, count: usize, until: i64, extensions: &[&str]) -> Vec<Envelope> {
    (1..=count as i64)
        .map(|k| now + k * SCHEDULE_STEP_S)
        .take_while(|at| at + dsip_core::HINT_MAX_VALIDITY_S <= until)
        .map(|at| sign_naming(identity, device, &credentials.name, endpoints, at, dsip_core::HINT_MAX_VALIDITY_S, extensions))
        .collect()
}

/// This device's reachability hint for `identity`, advertising `endpoints` ([`endpoints`]), signed by `device`, issued
/// at `now`, which is its `seq`, valid `ttl_s` from then (at most [`dsip_core::HINT_MAX_VALIDITY_S`]); with the
/// credential bundle it names, made of `delegation`. A hint that is to replace one published before is issued later.
///
/// Spec: DHT Hints Profile §2 (2.0, spec-gap 233) — a hint's `seq` is its `issued_at`.
pub fn reachability(identity: &str, device: &KeyPair, delegation: &Envelope, endpoints: &[Endpoint], now: i64, ttl_s: i64) -> Signed {
    reachability_with(identity, device, delegation, endpoints, now, ttl_s, None)
}

/// As [`reachability`], with the identity's key agreement delegation in the bundle (`key_agreement`, DHT Hints
/// Profile §2.1; core §7.3, spec-gap 179), so that senders find the key they seal to where they find the identity's
/// devices.
#[allow(clippy::too_many_arguments)] // a hint's fields, as `reachability`'s
pub fn reachability_with(
    identity: &str,
    device: &KeyPair,
    delegation: &Envelope,
    endpoints: &[Endpoint],
    now: i64,
    ttl_s: i64,
    key_agreement: Option<&Envelope>,
) -> Signed {
    reachability_listing(identity, device, delegation, endpoints, now, ttl_s, key_agreement, &[])
}

/// As [`reachability_with`], listing `extensions` in the hint's own `dsip.extensions` (DHT Hints Profile §3): the
/// identity saying it supports them, to whoever verifies the hint while it lasts. An identity with no document
/// says it supports `profile-card/1.0` this way (core §19.4, spec-gap 189).
#[allow(clippy::too_many_arguments)] // a hint's fields, as `reachability`'s
pub fn reachability_listing(
    identity: &str,
    device: &KeyPair,
    delegation: &Envelope,
    endpoints: &[Endpoint],
    now: i64,
    ttl_s: i64,
    key_agreement: Option<&Envelope>,
    extensions: &[&str],
) -> Signed {
    reachability_presenting(identity, device, delegation, endpoints, now, ttl_s, key_agreement, extensions, &[])
}

/// As [`reachability_listing`], its credential bundle carrying the identity's `revocations`
/// ([`credentials_presenting`]).
///
/// Spec: DHT Hints Profile §2.1 (2.0, spec-gap 232).
#[allow(clippy::too_many_arguments)] // a hint's fields, as `reachability`'s
pub fn reachability_presenting(
    identity: &str,
    device: &KeyPair,
    delegation: &Envelope,
    endpoints: &[Endpoint],
    now: i64,
    ttl_s: i64,
    key_agreement: Option<&Envelope>,
    extensions: &[&str],
    revocations: &[Envelope],
) -> Signed {
    let credentials = credentials_presenting(identity, device, delegation, key_agreement, revocations);
    let hint = sign_naming(identity, device, &credentials.name, endpoints, now, ttl_s, extensions);
    Signed { hint, credentials }
}

/// A hint of `identity` signed by `device`, naming the credential bundle `credentials` by its name. Its protected
/// header carries `alg` and `kid` and nothing else, and its `seq` is `now`, its `issued_at` (DHT Hints Profile §2;
/// 2.0, spec-gap 233).
fn sign_naming(identity: &str, device: &KeyPair, credentials: &str, endpoints: &[Endpoint], now: i64, ttl_s: i64, extensions: &[&str]) -> Envelope {
    let ttl = ttl_s.clamp(3, dsip_core::HINT_MAX_VALIDITY_S);
    // its id's time is its issue time (§12.9: a ULID consistent with `issued_at`)
    let id = dsip_core::ulid::Ulid::generate_at((now.max(0) as u64) * 1000);
    let mut payload = dsip_dht::record::hint_payload_with_id(identity, identity, endpoints, now, ttl, Some(credentials), id.as_str());
    if !extensions.is_empty() {
        payload["dsip"]["extensions"] = json!(extensions);
    }
    dsip_dht::record::sign_hint(&payload, device)
}

/// The `DSIPMailbox` entries a hint carries, as service entries (`service` dropped), for M§4.2's selection.
pub fn mailbox_entries(hint: &Hint) -> Vec<Value> {
    hint.endpoints
        .iter()
        .filter(|e| e.service() == "DSIPMailbox")
        .map(|e| {
            let mut v = json!(e);
            if let Some(m) = v.as_object_mut() {
                m.remove("service");
            }
            v
        })
        .collect()
}

/// The relay a hint names (its first signaling endpoint).
pub fn relay_of(hint: &Hint) -> Option<String> {
    hint.endpoints.iter().find(|e| e.service() == "DSIPSignaling").map(|e| e.uri.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reachability_hint_verifies_and_carries_the_mailbox() {
        let (controller, device) = (KeyPair::generate(), KeyPair::generate());
        let now = 1_790_000_000;
        let p = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), now - 60, now + 86_400, &["dsip.signaling", "dsip.messaging"], Some(&device.mls_public()));
        let delegation = dsip_core::envelope::sign(&p, &controller, &controller.kid());
        let mailbox = KeyPair::generate().did();
        let advertised = endpoints(Some("wss://relay.test/dsip"), Some((&mailbox, "wss://mbx.test/dsip")));
        let hint = reachability(&controller.did(), &device, &delegation, &advertised, now, 99_999);
        let resolver = StaticResolver::default();
        // DHT Hints Profile §2: the hint is thin and presents nothing; its bundle verifies it
        assert!(hint.frame().len() <= dsip_dht::record::HINT_MAX_BYTES && hint.credentials.text.len() <= dsip_dht::record::BUNDLE_MAX_BYTES);
        let records = Records { hints: vec![hint.frame()], credentials: vec![hint.credentials.text.clone()] };
        assert!(Records { hints: vec![hint.frame()], credentials: vec![] }.winner(&controller.did(), &resolver, now).is_none(), "not without its bundle");
        let h = records.winner(&controller.did(), &resolver, now).expect("it verifies with its bundle");
        assert_eq!(h.credentials.as_deref(), Some(hint.credentials.name.as_str()));
        assert_eq!(h.keys.len(), 2, "the identity's and the device's key records");
        assert_eq!((h.subject.as_str(), h.seq, h.expires_at - h.issued_at), (controller.did().as_str(), now, dsip_core::HINT_MAX_VALIDITY_S));
        assert_eq!(relay_of(&h).as_deref(), Some("wss://relay.test/dsip"));
        let entries = mailbox_entries(&h);
        assert_eq!(entries.len(), 1);
        assert!(entries[0].get("service").is_none());
        let choice = dsip_messaging_select(&entries);
        assert_eq!(choice, Some(mailbox));
    }

    #[tokio::test]
    async fn a_nodes_answer_is_read_up_to_its_bound_and_a_redirect_is_not_followed() {
        use crate::outbound::testing::{ok, Server};
        let good = br#"{"hints": ["a"], "credentials": ["b"]}"#;
        let s = Server::start(Duration::ZERO, move |path, _| match path.rsplit('/').next() {
            Some("good") => ok(good),
            Some("long") => ok(&[good.as_slice(), &vec![b' '; HintsClient::MAX_ANSWER_BYTES]].concat()),
            _ => b"HTTP/1.1 302 Found\r\nlocation: /good\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
        })
        .await;
        let node = HintsClient::new(vec![format!("https://localhost:{}", s.port)], Some(&s.ca)).unwrap();
        assert_eq!(node.records("good").await, Records { hints: vec!["a".into()], credentials: vec!["b".into()] });
        assert_eq!(node.records("long").await, Records::default());
        assert_eq!(node.records("moved").await, Records::default());
        assert_eq!(s.asked(), 3);
    }

    #[test]
    fn a_hint_lists_the_extensions_its_subject_supports() {
        let (controller, device) = (KeyPair::generate(), KeyPair::generate());
        let now = 1_790_000_000;
        let p = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), now - 60, now + 86_400, &["dsip.signaling"], Some(&device.mls_public()));
        let delegation = dsip_core::envelope::sign(&p, &controller, &controller.kid());
        let advertised = endpoints(Some("wss://relay.test/dsip"), None);
        let resolver = StaticResolver::default();
        let listed = |hint: &Signed| {
            Records { hints: vec![hint.frame()], credentials: vec![hint.credentials.text.clone()] }.winner(&controller.did(), &resolver, now).expect("it verifies").extensions
        };
        let with = reachability_listing(&controller.did(), &device, &delegation, &advertised, now, 3600, None, &["profile-card/1.0"]);
        assert_eq!(listed(&with), ["profile-card/1.0"]);
        let without = reachability(&controller.did(), &device, &delegation, &advertised, now, 3600);
        assert!(listed(&without).is_empty());
    }

    /// M§4.2's selection, as dsip-messaging makes it, reduced to what this test needs (the crate is not a dependency).
    fn dsip_messaging_select(entries: &[Value]) -> Option<String> {
        entries.iter().find(|e| e["profiles"].as_array().is_some_and(|p| p.iter().any(|x| x == "messaging/2.0"))).and_then(|e| e["mailbox"].as_str().map(String::from))
    }
}
