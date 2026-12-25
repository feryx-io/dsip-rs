//! A client `ws/2.0` connection: dial, `hello` exchange, framed send/receive.
//!
//! Spec: §13.2 — connections are client-initiated over `wss`; the first
//! envelope MUST be a `hello`; the relay's `hello` MUST echo our id in
//! `in_reply_to` (close on mismatch, §20.5) and carry `capabilities` with
//! `max_envelope_bytes = 524288`; one envelope per text frame; frames over
//! 524,288 bytes are rejected (close 1009); Ping/Pong keepalive.
//!
//! Impl: a connection runs over a TLS socket ([`Connection::connect`]) or over any byte stream the host already holds
//! ([`Connection::over`]): an in-process pipe to an embedded relay, which is how `dsip-testkit` runs a network
//! without sockets. The `wss` rule is the dialer's; a stream handed in is the host's to secure.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::Connector;

use dsip_core::did::Resolver;
use dsip_core::envelope::{sign_presenting_with, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_core::version::Supported;
use dsip_core::WS_MAX_ENVELOPE_BYTES;

/// What [`Error::PeerViolation`] says of a received frame over the cap (§13.2), closed with 1009; a caller that must act
/// on it (a device whose mailbox sent it, M§5.4) matches this.
pub const OVERSIZE_FRAME: &str = "an oversize frame";
use dsip_schema::SemanticContext;

use crate::error::{Error, HelloFailure, Result};
use crate::outbound::Addresses;
use crate::verify::{verify_frame, SeenIds};
use crate::{now_s, BINDING, PING_IDLE_S};

/// WebSocket configuration enforcing the §13.2 size cap at the framing layer.
pub fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(WS_MAX_ENVELOPE_BYTES))
        .max_frame_size(Some(WS_MAX_ENVELOPE_BYTES))
}

/// What we learned from the relay's `hello`.
#[derive(Debug, Clone)]
pub struct RelayInfo {
    /// Relay identity DID (from the verified `hello`).
    pub did: String,
    /// Advertised capabilities object.
    pub capabilities: Value,
}

/// Parameters for dialing a relay.
pub struct ConnectParams<'a> {
    /// `wss://host:port/path`.
    pub url: String,
    /// Explicit trust anchor (self-signed relay); `None` = native roots.
    pub tls: Option<Arc<rustls::ClientConfig>>,
    /// Device key that signs `hello` and all session messages.
    pub device: &'a KeyPair,
    /// Identity the device acts for (`on_behalf_of`), if different from the device.
    pub on_behalf_of: Option<String>,
    /// Delegations to present inline in the `hello` header (so the relay can verify `on_behalf_of`).
    pub delegations: Vec<Envelope>,
    /// `delegation-revocation` records of the identity to present in the `hello` header, the newest first (at most
    /// [`dsip_core::envelope::MAX_HEADER_REVOCATIONS`] are carried): the relay ends the bindings they cover and
    /// refuses those devices. Spec: §7.4 "Presented alongside" (2.0, spec-gap 232) — a device of a `did:dsip`
    /// identity SHOULD present its identity's revocations in every `hello`.
    pub revocations: Vec<Envelope>,
    /// Supported versions.
    pub supported: Supported,
}

/// A byte stream a connection can run over: anything async, readable and writable, such as
/// `tokio::io::DuplexStream`.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for T {}

/// What a [`Dialer`] returns: a fresh stream to the relay.
pub type DialFuture = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Box<dyn Io>>> + Send>>;

/// How a host reaches its relay when the connection does not dial `wss` itself: each call opens one fresh stream,
/// for the first connection and for every reconnect (§13.2). `dsip-testkit` dials an embedded relay over a pipe.
pub trait Dialer: Send + Sync {
    /// Open a stream to the relay.
    fn dial(&self) -> DialFuture;
}

/// A WebSocket, whatever it runs over.
trait Socket:
    futures_util::Stream<Item = std::result::Result<WsMessage, tokio_tungstenite::tungstenite::Error>>
    + futures_util::Sink<WsMessage, Error = tokio_tungstenite::tungstenite::Error>
    + Unpin
    + Send
{
}
impl<T> Socket for T where
    T: futures_util::Stream<Item = std::result::Result<WsMessage, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<WsMessage, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin
        + Send
{
}

/// A bound client connection.
pub struct Connection {
    ws: Box<dyn Socket>,
    /// Relay identity and capabilities.
    pub relay: RelayInfo,
    last_activity: tokio::time::Instant,
    /// When this side first sent a Ping that nothing has come back after; `None` once anything arrives.
    unanswered: Option<tokio::time::Instant>,
}

impl Connection {
    /// Dial, send `hello`, verify the relay's `hello`. Fails closed on any binding error.
    pub async fn connect(p: &ConnectParams<'_>, resolver: &dyn Resolver, seen: &mut SeenIds) -> Result<Connection> {
        if !p.url.starts_with("wss://") {
            return Err(Error::NotWss(p.url.clone()));
        }
        let connector = p.tls.clone().map(Connector::Rustls);
        let (ws, _) = Self::in_time(&p.url, tokio_tungstenite::connect_async_tls_with_config(p.url.as_str(), Some(ws_config()), false, connector))
            .await?
            .map_err(|e| Error::Connect { url: p.url.clone(), source: Box::new(e) })?;
        Self::bind(Box::new(ws), p, resolver, seen).await
    }

    /// [`Connection::connect`], to one of the `addresses` a service asks: `p.url` is one that somebody else named.
    ///
    /// Impl: the connection is made to an address that was judged, as [`crate::outbound::Client`] makes its own.
    pub async fn connect_to(addresses: Addresses, p: &ConnectParams<'_>, resolver: &dyn Resolver, seen: &mut SeenIds) -> Result<Connection> {
        if addresses == Addresses::Any {
            return Self::connect(p, resolver, seen).await;
        }
        let refused = |e: std::io::Error| Error::Connect { url: p.url.clone(), source: Box::new(e.into()) };
        let invalid = || refused(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a wss URL"));
        let url = reqwest::Url::parse(&p.url).ok().filter(|u| u.scheme() == "wss").ok_or_else(|| Error::NotWss(p.url.clone()))?;
        let host = url.host_str().ok_or_else(invalid)?.trim_start_matches('[').trim_end_matches(']').to_string();
        let port = url.port_or_known_default().ok_or_else(invalid)?;
        let dial = async {
            let admitted: Vec<_> = tokio::net::lookup_host((host.as_str(), port)).await?.filter(|a| addresses.admits(a.ip())).collect();
            if admitted.is_empty() {
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "no public address"));
            }
            tokio::net::TcpStream::connect(admitted.as_slice()).await
        };
        let tcp = Self::in_time(&p.url, dial).await?.map_err(refused)?;
        let connector = p.tls.clone().map(Connector::Rustls);
        let upgrade = tokio_tungstenite::client_async_tls_with_config(p.url.as_str(), tcp, Some(ws_config()), connector);
        let (ws, _) = Self::in_time(&p.url, upgrade).await?.map_err(|e| Error::Connect { url: p.url.clone(), source: Box::new(e) })?;
        Self::bind(Box::new(ws), p, resolver, seen).await
    }

    /// Connect through `dialer`'s stream ([`Connection::over`]), or dial `p.url` over `wss` when there is none
    /// ([`Connection::connect`]).
    pub async fn dial(dialer: Option<&dyn Dialer>, p: &ConnectParams<'_>, resolver: &dyn Resolver, seen: &mut SeenIds) -> Result<Connection> {
        match dialer {
            None => Self::connect(p, resolver, seen).await,
            Some(d) => Self::over(d.dial().await?, p, resolver, seen).await,
        }
    }

    /// Run the WebSocket handshake for `p.url` over `stream`, send `hello`, verify the relay's `hello`. Fails closed on
    /// any binding error. `p.tls` is not used: the stream is the host's.
    pub async fn over<S: Io>(stream: S, p: &ConnectParams<'_>, resolver: &dyn Resolver, seen: &mut SeenIds) -> Result<Connection> {
        let (ws, _) = Self::in_time(&p.url, tokio_tungstenite::client_async_with_config(p.url.as_str(), stream, Some(ws_config())))
            .await?
            .map_err(|e| Error::Connect { url: p.url.clone(), source: Box::new(e) })?;
        Self::bind(Box::new(ws), p, resolver, seen).await
    }

    /// `dial`, given [`crate::CONNECT_TIMEOUT_S`]: the steps before `hello` (TCP, TLS, the WebSocket upgrade) wait on
    /// the far end with no bound of their own.
    async fn in_time<T>(url: &str, dial: impl std::future::Future<Output = T>) -> Result<T> {
        tokio::time::timeout(Duration::from_secs(crate::CONNECT_TIMEOUT_S), dial)
            .await
            .map_err(|_| Error::ConnectTimeout { url: url.to_string(), seconds: crate::CONNECT_TIMEOUT_S })
    }

    async fn bind(mut ws: Box<dyn Socket>, p: &ConnectParams<'_>, resolver: &dyn Resolver, seen: &mut SeenIds) -> Result<Connection> {

        // Client hello (§13.2). It names the URI it is sent to (spec-gap 219): `p.url`, the configured or resolved URL,
        // also when a `Dialer` supplied the stream; without a query or a fragment (`dialled_uri`).
        let (id, env) = Self::client_hello(p)?;
        ws.send(WsMessage::Text(env.frame().into())).await?;

        // Relay hello: first text frame, verified, bound via in_reply_to (§20.5)
        let frame = loop {
            match tokio::time::timeout(Duration::from_secs(crate::HELLO_TIMEOUT_S), ws.next()).await {
                Ok(Some(Ok(WsMessage::Text(t)))) => break t.to_string(),
                Ok(Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_)))) => continue,
                Ok(Some(Ok(WsMessage::Close(c)))) => return Err(Error::Hello(HelloFailure::Closed(format!("{c:?}")))),
                Ok(Some(Ok(_))) => return Err(Error::Hello(HelloFailure::NonText)),
                Ok(Some(Err(e))) => return Err(e.into()),
                Ok(None) => return Err(Error::Hello(HelloFailure::Ended)),
                Err(_) => return Err(Error::Hello(HelloFailure::Timeout)),
            }
        };
        let sem = SemanticContext { supported: p.supported.clone(), sent_hello_id: Some(id.to_string()), ..Default::default() };
        let inbound = verify_frame(&frame, now_s(), resolver, &[], seen, &sem).map_err(|v| {
            Error::Hello(HelloFailure::Rejected { code: v.code, detail: v.detail.unwrap_or_default() })
        })?;
        if inbound.verified.msg_type() != "hello" {
            let _ = ws.send(WsMessage::Close(None)).await;
            let p = &inbound.verified.payload;
            if inbound.verified.msg_type() == "error" {
                return Err(Error::Hello(HelloFailure::Refused {
                    reason: p["reason"].as_str().unwrap_or("").to_string(),
                    detail: p["detail"].as_str().unwrap_or("").to_string(),
                }));
            }
            return Err(Error::Hello(HelloFailure::NotHello(inbound.verified.msg_type().to_string())));
        }
        // The schema enforces relay form (in_reply_to ⇔ capabilities, max_envelope_bytes const).
        let caps = inbound.verified.payload["capabilities"].clone();
        Ok(Connection {
            ws,
            relay: RelayInfo { did: inbound.verified.identity.clone(), capabilities: caps },
            last_activity: tokio::time::Instant::now(),
            unanswered: None,
        })
    }

    /// A client `hello` for `p`, signed now: its id and the envelope (§13.2).
    fn client_hello(p: &ConnectParams<'_>) -> Result<(Ulid, Envelope)> {
        let now = now_s();
        let id = Ulid::generate();
        let mut hello = json!({
            "dsip": dsip_core::version::version_block(&p.supported, &[]),
            "type": "hello", "id": id.as_str(), "from": p.device.did(), "uri": dsip_core::hello_uri::dialled_uri(&p.url),
            "bindings": [BINDING], "issued_at": now, "expires_at": now + 30,
        });
        if let Some(obo) = &p.on_behalf_of {
            hello["on_behalf_of"] = obo.clone().into();
        }
        // §7.2: the device's own key record, as `sign_bytes` presents it; §7.4 (2.0, spec-gap 232): and the revocations
        let own = vec![p.device.record_b64()];
        Ok((id, sign_presenting_with(&serde_json::to_vec(&hello)?, p.device, &p.device.kid(), p.delegations.clone(), own, &p.revocations)))
    }

    /// Say `hello` again on this established connection, presenting `p.delegations`: the server replaces the binding,
    /// which then lasts as long as the delegation presented now. Returns the `hello`'s id. The answer, when one
    /// comes, arrives among the frames of [`Connection::recv`] and is the caller's to pick out by `in_reply_to` and
    /// to check with [`Connection::hello_answer`]; a server from before this rule sends none.
    ///
    /// Spec: §7.4 "What a delegation made lasts as long as the delegation" (2.0, spec-gap 234) — a device renews by
    /// sending `hello` again with its new delegation; §13.2 (a `hello` on an established connection replaces the
    /// prior binding).
    pub async fn hello_again(&mut self, p: &ConnectParams<'_>) -> Result<String> {
        let (id, env) = Self::client_hello(p)?;
        self.send(&env).await?;
        Ok(id.to_string())
    }

    /// Whether `frame` is this server's `hello` answering the one sent again with id `sent`: verified like the first
    /// (it echoes the id, §20.5) and from the same server. One that is replaces the first: what it says of the server is
    /// in [`Connection::relay`] from then on.
    ///
    /// Spec: §13.2, §20.5.
    pub fn hello_answer(&mut self, frame: &str, sent: &str, resolver: &dyn Resolver, supported: &Supported) -> bool {
        let sem = SemanticContext { supported: supported.clone(), sent_hello_id: Some(sent.to_string()), ..Default::default() };
        match verify_frame(frame, now_s(), resolver, &[], &mut SeenIds::default(), &sem) {
            Ok(inbound) if inbound.verified.msg_type() == "hello" && inbound.verified.identity == self.relay.did => {
                self.relay.capabilities = inbound.verified.payload["capabilities"].clone();
                true
            }
            _ => false,
        }
    }

    /// Send one envelope as one text frame. Enforces the size cap before sending.
    pub async fn send(&mut self, env: &Envelope) -> Result<()> {
        let frame = env.frame();
        if frame.len() > WS_MAX_ENVELOPE_BYTES {
            return Err(Error::Oversize { len: frame.len(), cap: WS_MAX_ENVELOPE_BYTES });
        }
        self.ws.send(WsMessage::Text(frame.into())).await?;
        self.last_activity = tokio::time::Instant::now();
        Ok(())
    }

    /// Receive the next text frame (handles Ping/Pong and idle keepalive). `None` when closed.
    pub async fn recv(&mut self) -> Result<Option<String>> {
        loop {
            let idle = Duration::from_secs(PING_IDLE_S).saturating_sub(self.last_activity.elapsed());
            tokio::select! {
                msg = self.ws.next() => { if matches!(msg, Some(Ok(_))) { self.unanswered = None; } match msg {
                    Some(Ok(WsMessage::Text(t))) => {
                        self.last_activity = tokio::time::Instant::now();
                        if t.len() > WS_MAX_ENVELOPE_BYTES {
                            self.close(CloseCode::Size, "envelope too large").await;
                            return Err(Error::PeerViolation(OVERSIZE_FRAME));
                        }
                        return Ok(Some(t.to_string()));
                    }
                    Some(Ok(WsMessage::Binary(_))) => {
                        // §13.2: text frames only
                        self.close(CloseCode::Unsupported, "text frames only").await;
                        return Err(Error::PeerViolation("a binary frame"));
                    }
                    Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_) | WsMessage::Frame(_))) => {
                        self.last_activity = tokio::time::Instant::now();
                    }
                    Some(Ok(WsMessage::Close(_))) | None => return Ok(None),
                    Some(Err(tokio_tungstenite::tungstenite::Error::Capacity(_))) => {
                        self.close(CloseCode::Size, "envelope too large").await;
                        return Err(Error::PeerViolation(OVERSIZE_FRAME));
                    }
                    Some(Err(e)) => return Err(e.into()),
                } },
                _ = tokio::time::sleep(idle) => {
                    // §13.2: 90 s with no traffic and no Pong. Counted from this side's first Ping left unanswered, so
                    // from 30 s of silence: a far end that vanished without closing (the network gone, the computer
                    // asleep and awake again) is found out, and the caller dials again.
                    let dead = Duration::from_secs(crate::DEAD_AFTER_S.saturating_sub(PING_IDLE_S));
                    if self.unanswered.is_some_and(|since| since.elapsed() >= dead) {
                        return Err(Error::Silent(crate::DEAD_AFTER_S));
                    }
                    self.ws.send(WsMessage::Ping(Vec::new().into())).await?;
                    self.last_activity = tokio::time::Instant::now();
                    self.unanswered.get_or_insert(self.last_activity);
                }
            }
        }
    }

    /// Close with a status code.
    pub async fn close(&mut self, code: CloseCode, reason: &str) {
        let _ = self.ws.send(WsMessage::Close(Some(CloseFrame { code, reason: reason.to_string().into() }))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dial whose far end takes the bytes and never answers (the machine slept in the middle of it, and the relay's
    /// close was never heard) ends, so that the next attempt is made (§13.2).
    #[tokio::test(start_paused = true)]
    async fn a_dial_never_answered_ends() {
        let (ours, _theirs) = tokio::io::duplex(1 << 17);
        let device = KeyPair::generate();
        let params = ConnectParams {
            url: "wss://relay.example:8443/dsip".into(),
            tls: None,
            device: &device,
            on_behalf_of: None,
            delegations: vec![],
            revocations: vec![],
            supported: Supported::default(),
        };
        let started = tokio::time::Instant::now();
        let dialled = Connection::over(ours, &params, &dsip_core::did::StaticResolver::default(), &mut SeenIds::default()).await;
        assert!(matches!(dialled, Err(Error::ConnectTimeout { seconds: crate::CONNECT_TIMEOUT_S, .. })), "the dial ended some other way");
        assert_eq!(started.elapsed(), Duration::from_secs(crate::CONNECT_TIMEOUT_S));
    }
}
