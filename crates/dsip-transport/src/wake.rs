//! Talking to a push gateway: one signed envelope POSTed to its `DSIPWake` endpoint, one signed envelope back.
//! A waker (relay, mailbox) sends `wake` with it; a device sends `wake-enrol` ([`enrol`]) and `wake-revoke`
//! ([`revoke`]). A waker's own answer to a
//! device's `wake-register` is read the same way ([`read_reply`]).
//!
//! Spec: W§2.1 (the endpoint in the gateway's DID document, `POST` with `application/dsip+json`, a `200` answered with
//! `wake-accepted` or a core `error` naming the request in `in_reply_to`; any other status is a transport failure),
//! W§3, W§5.2, W§5.3 (`wake-revoke`), §8.1 (the gateway's document is authoritative for its endpoint and its keys).

use std::sync::Arc;
use std::time::Duration;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{self, Context, Envelope};

use crate::outbound::{Addresses, Client, Places};
use crate::resolver::DidResolver;

/// What a gateway answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// `wake-accepted`; `handle` only in answer to `wake-enrol` (W§3).
    Accepted {
        /// The handle the gateway issued.
        handle: Option<String>,
    },
    /// A core `error`: its `reason` (a W§8.1 token, `transport.rate-limited`, …) and `retry_after` when given.
    Refused {
        /// The reason token.
        reason: String,
        /// Seconds to wait, with `transport.rate-limited`.
        retry_after: Option<i64>,
    },
}

/// Why a request got no answer to act on: a transport failure (W§2.1), which a waker MAY retry once (W§5.2).
#[derive(Debug, thiserror::Error)]
pub enum WakeError {
    /// The gateway's DID document could not be resolved.
    #[error("resolving {did}: {detail}")]
    Resolve {
        /// The gateway DID.
        did: String,
        /// Why.
        detail: String,
    },
    /// The document names no `DSIPWake` https endpoint.
    #[error("{0} names no DSIPWake https endpoint (W§2)")]
    NoEndpoint(String),
    /// The HTTP exchange failed, or the status was not 200.
    #[error("POST {url}: {detail}")]
    Http {
        /// The endpoint.
        url: String,
        /// Why.
        detail: String,
    },
    /// The gateway refused the enrolment ([`enrol`]) or the revocation ([`revoke`]): its reason.
    #[error("refused: {0}")]
    Refused(String),
    /// The answer was not a signed envelope from the gateway answering this request.
    #[error("answer from {did}: {detail}")]
    BadAnswer {
        /// The gateway DID.
        did: String,
        /// Why.
        detail: String,
    },
}

/// A client for push gateways, resolving each gateway's document with `resolver`.
///
/// Impl: a device's registration names the gateway, and the gateway's document its endpoint, so a service asks as it does
/// for the documents ([`crate::outbound`]): `https`, no user information, no redirect, only the addresses it is told to,
/// an answer of at most [`WakeClient::MAX_ANSWER_BYTES`], and so many requests at once ([`WakeClient::CONCURRENT`],
/// [`WakeClient::PER_HOST`]). Clones share these places.
#[derive(Clone)]
pub struct WakeClient {
    /// `None` when no HTTPS client could be made: then nothing is sent.
    http: Option<Client>,
    addresses: Addresses,
    roots: Vec<reqwest::Certificate>,
    resolver: Arc<dyn DidResolver>,
    places: Arc<Places>,
}

impl WakeClient {
    /// Seconds a request may take.
    pub const TIMEOUT_S: u64 = 10;
    /// The longest answer read. Impl: a signed `wake-accepted` or `error` with its signer's key record is under 12 KB.
    pub const MAX_ANSWER_BYTES: usize = 65_536;
    /// Requests under way at once.
    pub const CONCURRENT: usize = 128;
    /// Of those, the ones to one gateway: one that answers slowly does not hold up the others' wakes.
    pub const PER_HOST: usize = 16;
    /// Requests waiting for a place at once; past it one is not sent.
    pub const WAITING: usize = 1024;

    /// A client resolving gateway documents with `resolver`, asking any address (a service narrows it with
    /// [`WakeClient::with_addresses`]).
    pub fn new(resolver: Arc<dyn DidResolver>) -> WakeClient {
        let (addresses, places) = (Addresses::default(), Places::new(Self::CONCURRENT, Self::PER_HOST, Self::WAITING));
        WakeClient { http: Self::client(addresses, &[]).ok(), addresses, roots: vec![], resolver, places: Arc::new(places) }
    }

    /// The client of a service that wakes devices through `gateways` (`None`: any its devices name): a gateway's document is
    /// one of `files`, or with `fetch` its `did:web` document; `ca` (PEM) is trusted besides the public web PKI.
    ///
    /// Impl: gateways the operator lists are the operator's own choice and may be on a private network, so `addresses`
    /// holds only for those that devices name (a [`crate::waker::Wakes`] with a list uses no other).
    pub fn of_service(files: StaticResolver, fetch: bool, ca: Option<&std::path::Path>, gateways: Option<&[String]>, addresses: Addresses) -> crate::Result<WakeClient> {
        let addresses = if gateways.is_some() { Addresses::Any } else { addresses };
        let pem = ca.map(|ca| crate::error::file(ca, std::fs::read(ca))).transpose()?;
        let files: Arc<dyn DidResolver> = Arc::new(files);
        let documents = if fetch {
            let mut web = crate::DidWebResolver::new().with_addresses(addresses)?;
            if let Some(pem) = &pem {
                web = web.with_ca(pem)?;
            }
            Arc::new(crate::Chain(files, Arc::new(web)))
        } else {
            files
        };
        let mut client = WakeClient::new(documents);
        client.addresses = addresses;
        client.roots = pem.map(|pem| reqwest::Certificate::from_pem_bundle(&pem)).transpose().map_err(crate::Error::FetchClient)?.unwrap_or_default();
        client.http = Some(Self::client(addresses, &client.roots).map_err(crate::Error::FetchClient)?);
        Ok(client)
    }

    /// This client, also trusting the certificates in `pem` for gateway hosts (a private CA, a test's self-signed one).
    pub fn with_ca(mut self, pem: &[u8]) -> Result<WakeClient, WakeError> {
        let bad = |e: reqwest::Error| WakeError::Http { url: String::new(), detail: e.to_string() };
        self.roots = reqwest::Certificate::from_pem_bundle(pem).map_err(bad)?;
        self.http = Some(Self::client(self.addresses, &self.roots).map_err(bad)?);
        Ok(self)
    }

    /// This client, asking only gateways at `addresses`. Their documents are the resolver's: it has its own
    /// ([`crate::DidWebResolver::with_addresses`]).
    pub fn with_addresses(mut self, addresses: Addresses) -> Result<WakeClient, WakeError> {
        self.http = Some(Self::client(addresses, &self.roots).map_err(|e| WakeError::Http { url: String::new(), detail: e.to_string() })?);
        self.addresses = addresses;
        Ok(self)
    }

    fn client(addresses: Addresses, roots: &[reqwest::Certificate]) -> Result<Client, reqwest::Error> {
        Client::new(addresses, Duration::from_secs(Self::TIMEOUT_S), roots)
    }

    /// Send the signed `request` (its `to` is `gateway`) and read the gateway's signed answer.
    ///
    /// Spec: W§2.1. The answer is verified against the gateway's document (§8.1): signed by a key of `gateway`,
    /// addressed in reply to `request`'s id.
    pub async fn send(&self, gateway: &str, request: &Envelope) -> Result<Answer, WakeError> {
        self.send_within(gateway, request, Duration::from_secs(Self::TIMEOUT_S)).await
    }

    /// [`WakeClient::send`], waiting no longer than `wait` for a place among the requests under way.
    pub async fn send_within(&self, gateway: &str, request: &Envelope, wait: Duration) -> Result<Answer, WakeError> {
        let doc = self.resolver.resolve(gateway).await.map_err(|e| WakeError::Resolve { did: gateway.to_string(), detail: e.to_string() })?;
        let url = dsip_wake::wake_endpoint(&doc).ok_or_else(|| WakeError::NoEndpoint(gateway.to_string()))?;
        let http = |detail: String| WakeError::Http { url: url.clone(), detail };
        let client = self.http.as_ref().ok_or_else(|| http("no HTTPS client".into()))?;
        client.url(&url).map_err(|e| http(e.to_string()))?;
        let _place = self.places.take(&crate::outbound::destination(&url), wait).await.ok_or_else(|| http("not sent: too many requests are under way".into()))?;
        let body = client.post(&url, "application/dsip+json", request.frame(), Self::MAX_ANSWER_BYTES).await.map_err(|e| http(e.to_string()))?;
        let body = String::from_utf8(body).map_err(|_| http("the answer is not text".into()))?;
        let request_id = dsip_core::b64::decode(&request.payload)
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|p| p["id"].as_str().map(String::from))
            .unwrap_or_default();
        read_answer(gateway, &doc, &body, &request_id, crate::now_s())
    }
}

/// Verify and read a gateway's answer `body` to the request `request_id`, against the gateway's document.
///
/// Spec: W§2.1, §10.2 (stages 1–11; the answer is a fresh message, so the replay window applies).
pub fn read_answer(gateway: &str, doc: &dsip_core::did::DidDocument, body: &str, request_id: &str, now: i64) -> Result<Answer, WakeError> {
    let mut resolver = StaticResolver::default();
    resolver.insert(doc.clone());
    read_reply(gateway, &resolver, body, request_id, now)
}

/// Verify and read `frame`, an answer from `from` (a gateway, or the waker a device sent `wake-register`, W§4.2) to the
/// request `request_id`, against the documents in `resolver`: `wake-accepted` or a core `error`.
///
/// Spec: W§2.1, W§4.2, §10.2 (stages 1–11; the answer is a fresh message, so the replay window applies). Impl: read
/// apart from the endpoint's pipeline, whose schemas are the core's and drop the profile's `wake-accepted`.
pub fn read_reply(from: &str, resolver: &StaticResolver, frame: &str, request_id: &str, now: i64) -> Result<Answer, WakeError> {
    let bad = |detail: &str| WakeError::BadAnswer { did: from.to_string(), detail: detail.to_string() };
    let env = Envelope::from_frame(frame.trim()).map_err(|_| bad("not an envelope"))?;
    let ver = envelope::verify(&env, &Context::new(now, resolver), None).map_err(|v| bad(&format!("{:?}", v.code)))?;
    let p = &ver.payload;
    if ver.signer_did != from || p["from"] != from {
        return Err(bad("not signed by the one asked"));
    }
    if p["in_reply_to"] != request_id {
        return Err(bad("in_reply_to does not name the request"));
    }
    match ver.msg_type() {
        "wake-accepted" => Ok(Answer::Accepted { handle: p["handle"].as_str().map(String::from) }),
        "error" => Ok(Answer::Refused {
            reason: p["reason"].as_str().unwrap_or("transport.routing-refused").to_string(),
            retry_after: p["retry_after"].as_i64(),
        }),
        other => Err(bad(&format!("unexpected {other}"))),
    }
}

/// Enrol at `gateway` (W§3): `wake_key`, a key made for this enrolment and nothing else, sends `wake-enrol` with the
/// platform `token` of `provider` (`apns`, `fcm`) for `app`; returns the handle the gateway issued, or the refusal's
/// reason (`wake.unsupported-app`, …) as [`WakeError::Refused`]. The gateway never learns the device's DID.
///
/// Spec: W§3 (spec-gap 175).
pub async fn enrol(client: &WakeClient, gateway: &str, wake_key: &dsip_core::keys::KeyPair, provider: &str, app: &str, token: &str,
                   environment: Option<&str>) -> Result<String, WakeError> {
    let msg = dsip_wake::enrol_message(&wake_key.did(), gateway, provider, app, token, environment, crate::now_s());
    match client.send(gateway, &envelope::sign(&msg, wake_key, &wake_key.kid())).await? {
        Answer::Accepted { handle: Some(h) } => Ok(h),
        Answer::Accepted { handle: None } => Err(WakeError::BadAnswer { did: gateway.into(), detail: "wake-accepted with no handle".into() }),
        Answer::Refused { reason, .. } => Err(WakeError::Refused(reason)),
    }
}

/// End a waker's permission to wake `handle`, at the `gateway` that issued it (W§5.3): `wake_key`, the key the handle was
/// enrolled with, sends `wake-revoke` for `waker` (a relay's or a mailbox's DID), or for every waker of the handle with
/// `None`. Once this returns `Ok` the gateway refuses that waker's wakes for this handle with `wake.registration-ended`,
/// whatever the waker did with a `remove`, for 30 days and 5 minutes (W-Registration + 300 s), after a restart of the gateway too.
///
/// That holds for a registration signed afterwards as well: **a device that returns to a waker it revoked enrols again**
/// ([`enrol`], under a new wake key) and registers the new handle. A registration for the old handle is accepted by the
/// waker, which cannot know, and ends at its first wake.
///
/// A device sends this when it sends `remove`, when it stops using a waker, and when a `remove` is not acknowledged;
/// `Phone::wake_stop` and `Messenger::wake_stop` send both. The refusal's reason comes as [`WakeError::Refused`]:
/// `wake.not-authorized` (the handle is not this gateway's, or not this key's), `transport.rate-limited` (the gateway has
/// no place for another revocation of this key: revoke the handle for every waker, which takes the place of the others),
/// and `transport.routing-refused` from a gateway from before `wake-revoke`, where only `remove` ends a registration. Any
/// other error says nothing of what the gateway did: send it again.
///
/// Spec: W§5.3 (2.0, spec-gap 243).
pub async fn revoke(client: &WakeClient, gateway: &str, wake_key: &dsip_core::keys::KeyPair, handle: &str, waker: Option<&str>) -> Result<(), WakeError> {
    let msg = dsip_wake::revoke_message(&wake_key.did(), gateway, handle, waker, crate::now_s());
    match client.send(gateway, &envelope::sign(&msg, wake_key, &wake_key.kid())).await? {
        Answer::Accepted { .. } => Ok(()),
        Answer::Refused { reason, .. } => Err(WakeError::Refused(reason)),
    }
}

/// What came of ending a waker's permission in both places: `remove` at the waker and `wake-revoke` at the gateway
/// (`Phone::wake_stop`, `Messenger::wake_stop`). Once the gateway holds the revocation the waker cannot wake this device
/// through the handle, whatever it does; an accepted `remove` alone is the waker's word. A part that failed is sent
/// again.
///
/// Spec: W§4.2, W§5.3 (2.0, spec-gap 243).
#[derive(Debug)]
#[must_use = "a part that failed is sent again"]
pub struct Stopped<E> {
    /// The waker's answer to `remove`, or why there was none.
    pub removed: Result<Answer, E>,
    /// Whether the gateway holds the revocation ([`revoke`]).
    pub revoked: Result<(), WakeError>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::testing::{ok, Server};
    use dsip_core::did::DidDocument;
    use dsip_core::keys::KeyPair;

    const GATEWAY: &str = "did:web:push.example";

    fn document(key: &KeyPair, endpoint: &str) -> StaticResolver {
        let mut doc = serde_json::to_value(DidDocument::minimal_web(GATEWAY, key.public(), None)).unwrap();
        doc["service"] = serde_json::json!([{"id": format!("{GATEWAY}#wake"), "type": "DSIPWake", "serviceEndpoint": endpoint}]);
        let mut r = StaticResolver::default();
        r.insert(serde_json::from_value(doc).unwrap());
        r
    }

    /// A gateway that answers each request `wake-accepted` after `slow`; on `/long` with an answer that does not end.
    async fn gateway(slow: Duration, key: KeyPair) -> Server {
        Server::start(slow, move |path, body| {
            let request = Envelope::from_frame(body).unwrap();
            let id = serde_json::from_slice::<serde_json::Value>(&dsip_core::b64::decode(&request.payload).unwrap()).unwrap()["id"].clone();
            let accepted = dsip_wake::accepted_message(GATEWAY, "did:dsip:any", id.as_str().unwrap(), Some("h"), crate::now_s());
            let mut frame = envelope::sign(&accepted, &key, &format!("{GATEWAY}#key-1")).frame();
            if path == "/long" {
                frame.push_str(&" ".repeat(WakeClient::MAX_ANSWER_BYTES));
            }
            ok(frame.as_bytes())
        })
        .await
    }

    fn request() -> Envelope {
        let key = KeyPair::generate();
        envelope::sign(&dsip_wake::enrol_message(&key.did(), GATEWAY, "fcm", "app", "token", None, crate::now_s()), &key, &key.kid())
    }

    #[tokio::test]
    async fn a_gateway_is_asked_at_the_endpoint_its_document_names_and_nowhere_else() {
        let key = KeyPair::generate();
        let s = gateway(Duration::ZERO, KeyPair::from_hex(&key.secret_hex()).unwrap()).await;
        let at = |url: String| WakeClient::new(Arc::new(document(&key, &url))).with_ca(&s.ca).unwrap();
        let here = format!("https://localhost:{}", s.port);
        assert_eq!(at(format!("{here}/wake")).send(GATEWAY, &request()).await.unwrap(), Answer::Accepted { handle: Some("h".into()) });
        let refused = |r: Result<Answer, WakeError>, why: &str| match r {
            Err(WakeError::Http { detail, .. }) => assert!(detail.contains(why), "{detail}"),
            other => panic!("{other:?}"),
        };
        refused(at(format!("{here}/long")).send(GATEWAY, &request()).await, "over 65536 bytes");
        let asked = s.asked();
        refused(at(format!("https://user:pass@localhost:{}/wake", s.port)).send(GATEWAY, &request()).await, "user information");
        for host in ["localhost", "127.0.0.1"] {
            let public = at(format!("https://{host}:{}/wake", s.port)).with_addresses(Addresses::Public).unwrap();
            refused(public.send(GATEWAY, &request()).await, "public address");
        }
        assert_eq!(s.asked(), asked);
    }

    #[tokio::test]
    async fn a_service_asks_the_gateways_its_operator_lists_wherever_they_are() {
        let dir = std::env::temp_dir().join(format!("dsip-wake-client-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = KeyPair::generate();
        let s = gateway(Duration::ZERO, KeyPair::from_hex(&key.secret_hex()).unwrap()).await;
        std::fs::write(dir.join("ca.pem"), &s.ca).unwrap();
        let files = || document(&key, &format!("https://localhost:{}/wake", s.port));
        let listed = [GATEWAY.to_string()];
        let of = |gateways: Option<&[String]>| WakeClient::of_service(files(), true, Some(&dir.join("ca.pem")), gateways, Addresses::Public).unwrap();
        assert!(of(Some(&listed)).send(GATEWAY, &request()).await.is_ok());
        assert!(of(None).send(GATEWAY, &request()).await.is_err());
        assert_eq!(s.asked(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn one_gateway_has_so_many_requests_at_once() {
        let key = KeyPair::generate();
        let s = gateway(Duration::from_millis(200), KeyPair::from_hex(&key.secret_hex()).unwrap()).await;
        let client = WakeClient::new(Arc::new(document(&key, &format!("https://localhost:{}/wake", s.port)))).with_ca(&s.ca).unwrap();
        let requests: Vec<Envelope> = (0..WakeClient::PER_HOST + 8).map(|_| request()).collect();
        let sent = futures_util::future::join_all(requests.iter().map(|r| client.clone().send_owned(r))).await;
        assert!(sent.iter().all(Result::is_ok), "{sent:?}");
        assert!(s.busiest.load(std::sync::atomic::Ordering::SeqCst) <= WakeClient::PER_HOST);
    }

    impl WakeClient {
        /// [`WakeClient::send`] by a clone, as a service's tasks have it.
        async fn send_owned(self, request: &Envelope) -> Result<Answer, WakeError> {
            self.send(GATEWAY, request).await
        }
    }
}
