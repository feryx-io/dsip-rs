//! The gateway over HTTPS: `POST` of one envelope at the `DSIPWake` endpoint's path, and the gateway's own `did:web`
//! document at the path its DID maps to, so that the DID resolves to the endpoint it serves.
//!
//! Spec: W§2 (the `DSIPWake` service entry), W§2.1 (`POST`, `application/dsip+json`, `200` with one signed envelope;
//! any other status is a transport failure), §7.2 (the `did:web` document at `/.well-known/did.json`, or at the DID's
//! path), §13.2 (TLS 1.3, as every DSIP endpoint).
//! Impl: HTTP/1.1, which is what a waker and a device send. What a connection may hold and for how long is bounded
//! ([`Bounds`]): a request's body by the envelope cap and by a total for all of them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::limits::counted_as;
use crate::{Gateway, Reply, MAX_REQUEST_BYTES};

/// What the server holds at once, and for how long. Spec: none (infrastructure)
#[derive(Debug, Clone, Copy)]
pub struct Bounds {
    /// Connections open at once.
    pub connections: usize,
    /// Of those, the ones from one public address ([`counted_as`]). Impl: a relay keeps up to 16 open, a mailbox as many;
    /// a device has one, for a request.
    pub per_address: usize,
    /// How long a TLS handshake may take.
    pub handshake: Duration,
    /// How long a request's head may take, which is also how long a connection is kept with no request on it. Impl: longer
    /// than the 90 s a waker's client keeps an idle connection, so that it is the client that closes.
    pub head: Duration,
    /// How long a request's body may take.
    pub body: Duration,
}

impl Default for Bounds {
    fn default() -> Bounds {
        Bounds { connections: 4096, per_address: 64, handshake: Duration::from_secs(10), head: Duration::from_secs(100), body: Duration::from_secs(10) }
    }
}

/// KiB of request bodies held at once.
const BODIES_KIB: usize = 65_536;

/// The address a connection comes from.
#[derive(Debug, Clone, Copy)]
struct Peer(IpAddr);

/// The address a request is counted as: the connection's, or on a loopback connection, that of a proxy on this host, the last
/// `X-Forwarded-For` entry: the one the proxy wrote itself.
fn sender(peer: Option<IpAddr>, headers: &HeaderMap) -> Option<IpAddr> {
    let forwarded = || headers.get_all("x-forwarded-for").iter().next_back()?.to_str().ok()?.rsplit(',').next()?.trim().parse().ok();
    match peer {
        Some(p) if p.to_canonical().is_loopback() => forwarded().or(peer),
        _ => peer,
    }
}

/// The path a `did:web` DID's document is served at (§7.2): `/.well-known/did.json`, or `/<path>/did.json`.
pub fn document_path(did: &str) -> Option<String> {
    let url = dsip_transport::resolver::did_web_url(did).ok()?;
    let rest = url.strip_prefix("https://")?;
    rest.find('/').map(|i| rest[i..].to_string())
}

struct Shared {
    gateway: Arc<Gateway>,
    document: serde_json::Value,
    bodies: Semaphore,
    body_time: Duration,
}

/// The routes: `POST` at `endpoint`'s path, `GET` of the document at the DID's path.
pub fn router(gateway: Arc<Gateway>, endpoint: &str) -> Router {
    router_within(Bounds::default(), gateway, endpoint)
}

fn router_within(bounds: Bounds, gateway: Arc<Gateway>, endpoint: &str) -> Router {
    let wake_path = endpoint.strip_prefix("https://").and_then(|r| r.find('/').map(|i| r[i..].to_string())).unwrap_or_else(|| "/".into());
    let doc_path = document_path(gateway.did()).unwrap_or_else(|| "/.well-known/did.json".into());
    let document = serde_json::to_value(gateway.document(endpoint)).unwrap_or_default();
    let shared = Arc::new(Shared { gateway, document, bodies: Semaphore::new(BODIES_KIB), body_time: bounds.body });
    Router::new().route(&wake_path, post(request)).route(&doc_path, get(document_route)).with_state(shared)
}

async fn request(State(s): State<Arc<Shared>>, peer: Option<Extension<Peer>>, req: Request) -> Response {
    let from = sender(peer.map(|p| p.0 .0), req.headers());
    let length = req.headers().get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<usize>().ok());
    if length.is_some_and(|n| n > MAX_REQUEST_BYTES) {
        return (StatusCode::PAYLOAD_TOO_LARGE, "request over the envelope cap").into_response();
    }
    let kib = length.unwrap_or(MAX_REQUEST_BYTES).div_ceil(1024) as u32;
    let body = tokio::time::timeout(s.body_time, async {
        let held = s.bodies.acquire_many(kib).await.ok()?;
        Some((held, axum::body::to_bytes(req.into_body(), MAX_REQUEST_BYTES).await))
    });
    let (_held, body) = match body.await {
        Ok(Some((held, Ok(body)))) => (held, body),
        Ok(Some((_, Err(_)))) => return (StatusCode::PAYLOAD_TOO_LARGE, "request over the envelope cap, or cut short").into_response(),
        Ok(None) | Err(_) => return (StatusCode::REQUEST_TIMEOUT, "the request took too long").into_response(),
    };
    let Ok(text) = std::str::from_utf8(&body) else { return (StatusCode::BAD_REQUEST, "not UTF-8").into_response() };
    match s.gateway.handle_from(text, dsip_transport::now_s(), from).await {
        Reply::Answer(frame) => ([(header::CONTENT_TYPE, "application/dsip+json")], frame).into_response(),
        Reply::Status(code, why) => (StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST), why).into_response(),
    }
}

async fn document_route(State(s): State<Arc<Shared>>) -> Response {
    ([(header::CONTENT_TYPE, "application/did+json")], s.document.to_string()).into_response()
}

/// How many connections each public address has open.
#[derive(Default)]
struct Open(Mutex<HashMap<IpAddr, usize>>);

/// One connection of an address, until it is dropped.
struct Counted(Arc<Open>, IpAddr);

impl Open {
    /// `None` when `ip` has `max` open already.
    fn count(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<Counted> {
        let mut open = self.0.lock().expect("open");
        let n = open.entry(ip).or_default();
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(Counted(self.clone(), ip))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut open = self.0 .0.lock().expect("open");
        if let Some(n) = open.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.1);
            }
        }
    }
}

/// Serve `gateway` on `tcp` through `acceptor`, its endpoint being `endpoint`, for ever.
pub async fn serve(gateway: Arc<Gateway>, endpoint: &str, tcp: TcpListener, acceptor: TlsAcceptor) -> std::io::Result<()> {
    serve_within(Bounds::default(), gateway, endpoint, tcp, acceptor).await
}

/// [`serve`], within `bounds`. A connection past them is closed before its TLS handshake; the client's one retry (W§5.2) finds
/// a place or does not.
pub async fn serve_within(bounds: Bounds, gateway: Arc<Gateway>, endpoint: &str, tcp: TcpListener, acceptor: TlsAcceptor) -> std::io::Result<()> {
    let app = router_within(bounds, gateway, endpoint);
    let (places, open) = (Arc::new(Semaphore::new(bounds.connections)), Arc::new(Open::default()));
    loop {
        let (stream, peer) = match tcp.accept().await {
            Ok(c) => c,
            Err(e) => {
                // out of file descriptors, or a connection gone before it was taken
                tracing::debug!("accepting: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(place) = places.clone().try_acquire_owned() else {
            tracing::debug!("{peer}: closed, {} connections are open", bounds.connections);
            continue;
        };
        let counted = match counted_as(peer.ip()).map(|ip| open.count(ip, bounds.per_address)) {
            Some(None) => {
                tracing::debug!("{peer}: closed, its address has {} connections open", bounds.per_address);
                continue;
            }
            counted => counted.flatten(),
        };
        let (acceptor, app) = (acceptor.clone(), app.clone().layer(Extension(Peer(peer.ip()))));
        tokio::spawn(async move {
            let _held = (place, counted);
            let tls = match tokio::time::timeout(bounds.handshake, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(e)) => return tracing::debug!("{peer}: TLS handshake failed: {e}"),
                Err(_) => return tracing::debug!("{peer}: TLS handshake timed out"),
            };
            let mut http = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new()).http1_only();
            http.http1().timer(TokioTimer::new()).header_read_timeout(bounds.head);
            if let Err(e) = http.serve_connection(TokioIo::new(tls), TowerToHyperService::new(app)).await {
                tracing::debug!("{peer}: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_did_web_document_path() {
        assert_eq!(document_path("did:web:push.dsip.example").as_deref(), Some("/.well-known/did.json"));
        assert_eq!(document_path("did:web:localhost%3A8445").as_deref(), Some("/.well-known/did.json"));
        assert_eq!(document_path("did:web:example.com:push").as_deref(), Some("/push/did.json"));
    }

    #[test]
    fn a_proxied_request_is_the_senders_and_a_direct_one_is_the_connections() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let headers = |v: &[&'static str]| {
            let mut h = HeaderMap::new();
            for v in v {
                h.append("x-forwarded-for", header::HeaderValue::from_static(v));
            }
            h
        };
        let local = Some(ip("127.0.0.1"));
        assert_eq!(sender(local, &headers(&["10.9.9.9, 1.1.1.1"])), Some(ip("1.1.1.1")), "what the proxy added, not what it was sent");
        assert_eq!(sender(local, &headers(&["10.9.9.9", "1.1.1.1"])), Some(ip("1.1.1.1")));
        assert_eq!(sender(local, &headers(&[])), local);
        assert_eq!(sender(local, &headers(&["unknown"])), local);
        assert_eq!(sender(Some(ip("9.9.9.9")), &headers(&["1.1.1.1"])), Some(ip("9.9.9.9")));
    }

    #[test]
    fn an_address_has_so_many_connections_open() {
        let (open, ip) = (Arc::new(Open::default()), "1.1.1.1".parse().unwrap());
        let one = open.count(ip, 2).unwrap();
        let _two = open.count(ip, 2).unwrap();
        assert!(open.count(ip, 2).is_none() && open.count("1.0.0.1".parse().unwrap(), 2).is_some());
        drop(one);
        assert!(open.count(ip, 2).is_some());
        assert_eq!(open.0.lock().unwrap().len(), 1);
    }

    /// A gateway served within `bounds`: its port, and a connector that trusts it.
    async fn served(bounds: Bounds) -> (u16, tokio_rustls::TlsConnector) {
        let dir = std::env::temp_dir().join(format!("dsip-push-server-{}-{}", std::process::id(), rand::random::<u32>()));
        let (cert, key) = dsip_transport::tls::ensure_self_signed(&dir, &["localhost".into()]).unwrap();
        let acceptor = dsip_transport::tls::acceptor(&cert, &key).unwrap();
        let connector = tokio_rustls::TlsConnector::from(dsip_transport::tls::client_config(Some(&cert)).unwrap().unwrap());
        let _ = std::fs::remove_dir_all(dir);
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let gateway = Arc::new(crate::tests::gateway());
        tokio::spawn(async move { serve_within(bounds, gateway, "https://push.test/wake", tcp, acceptor).await });
        (port, connector)
    }

    /// What comes back for `sent`, up to the end of the connection.
    async fn exchange(port: u16, tls: &tokio_rustls::TlsConnector, sent: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let Ok(mut s) = tls.connect("localhost".try_into().unwrap(), tcp).await else { return "closed".into() };
        s.write_all(sent.as_bytes()).await.unwrap();
        let mut got = vec![];
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await.expect("the server ends it");
        String::from_utf8_lossy(&got).to_string()
    }

    #[tokio::test]
    async fn a_request_has_its_size_and_its_time() {
        let short = Duration::from_millis(300);
        let (port, tls) = served(Bounds { connections: 2, head: short, body: short, ..Bounds::default() }).await;
        let post = |rest: &str| format!("POST /wake HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n{rest}");
        assert!(exchange(port, &tls, &post("content-length: 2\r\n\r\n{}")).await.starts_with("HTTP/1.1 400"));
        assert!(exchange(port, &tls, &post(&format!("content-length: {}\r\n\r\n", MAX_REQUEST_BYTES + 1))).await.starts_with("HTTP/1.1 413"));
        assert!(exchange(port, &tls, &post("content-length: 20\r\n\r\n{")).await.starts_with("HTTP/1.1 408"), "a body that does not come");
        assert!(!exchange(port, &tls, "POST /wake HTTP/1.1\r\nhost:").await.contains("200"), "a head that does not end");
        assert!(exchange(port, &tls, "GET /.well-known/did.json HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n").await.contains("DSIPWake"));
    }

    #[tokio::test]
    async fn a_connection_past_the_bound_is_closed() {
        let (port, tls) = served(Bounds { connections: 1, ..Bounds::default() }).await;
        let get = "GET /.well-known/did.json HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n";
        let held = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exchange(port, &tls, get).await, "closed");
        drop(held);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(exchange(port, &tls, get).await.starts_with("HTTP/1.1 200"));
    }
}
