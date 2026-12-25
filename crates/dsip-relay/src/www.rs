//! Static file serving on the relay's TLS port, so the browser client and the
//! `wss` signaling share one origin and one certificate, plus what a deployed
//! client needs from its origin: the operator's defaults (`/config.json`),
//! short-lived TURN credentials (`/turn`) and the co-located hints node
//! (`/dsip/v1/*`, proxied), so a page served over `https` reaches a node that
//! itself speaks plain HTTP on the loopback.
//!
//! Spec: none (infrastructure). A connection's first bytes are peeked: an
//! HTTP `Upgrade: websocket` request is handed to the WebSocket acceptor with
//! the bytes replayed; any other request is answered here and closed. Impl:
//! ICE servers and node addresses reach the client from the origin that served
//! it, not from the protocol: `hello` capabilities are untouched (spec-gap 114).
//! TURN credentials follow the TURN REST API convention coturn implements
//! (`use-auth-secret`): username `<expiry>:<name>`, password
//! `base64(HMAC-SHA1(secret, username))`. Impl: `<name>` is `dsip-` and a tag of the client's address, so that
//! coturn's `user-quota`, which counts by that name, holds for each client and not for all of them together; the tag
//! is keyed, so coturn's log does not name the address by it.
//! Impl: every answer carries the same headers for the browser ([`BROWSER_POLICY`]): what the client's page may load and
//! run, and that no other page may frame it. They fit the page of `web/`; a page of the operator's own in the same
//! directory is under them too.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// TURN credential minting: the shared secret coturn holds as `static-auth-secret`.
pub struct Turn {
    /// `turn:` / `turns:` / `stun:` URIs handed to the client as one ICE server.
    pub uris: Vec<String>,
    /// The secret shared with the TURN server.
    pub secret: String,
    /// Credential lifetime in seconds.
    pub ttl_s: i64,
}

impl Turn {
    /// HMAC-SHA1 under the shared secret, as coturn computes it.
    fn mac(&self, text: &str) -> Option<[u8; 20]> {
        let mut mac = Hmac::<sha1::Sha1>::new_from_slice(self.secret.as_bytes()).ok()?;
        mac.update(text.as_bytes());
        Some(mac.finalize().into_bytes().into())
    }

    /// One client's tag: the same for every request from its IPv4 address or its IPv6 /64 (one host picks freely
    /// within a /64). Half of a MAC over a text that is no username (those begin with the expiry), so a tag is never
    /// a credential.
    fn client_tag(&self, client: std::net::IpAddr) -> Option<String> {
        let net = match client.to_canonical() {
            std::net::IpAddr::V4(a) => a.to_string(),
            std::net::IpAddr::V6(a) => format!("{:x}", u128::from(a) >> 64),
        };
        Some(self.mac(&format!("client {net}"))?[..10].iter().map(|b| format!("{b:02x}")).collect())
    }
}

/// What every answer of this origin tells a browser. The page runs its own script and its own WebAssembly, nothing
/// inline and nothing from elsewhere; it has no plugin, worker, frame or `<base>`, sends no form (its forms are handled by
/// the script), and is framed by nobody. What it connects to is not known here: any relay and mailbox over `wss:`, and
/// over `https:` a hints node, a mailbox's blobs, another relay's `/turn`, and `did:web` documents wherever their
/// identities host them. TURN and media are WebRTC's, which this does not govern; `blob:` is a voice message once opened.
/// The camera, the microphone and the screen are for this origin only.
///
/// Spec: none (infrastructure).
pub const BROWSER_POLICY: &str = concat!(
    "Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' https: wss:; ",
    "media-src blob:; object-src 'none'; worker-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'; ",
    "frame-ancestors 'none'\r\n",
    "X-Content-Type-Options: nosniff\r\n",
    "Referrer-Policy: no-referrer\r\n",
    "Cross-Origin-Opener-Policy: same-origin\r\n",
    "Permissions-Policy: camera=(self), microphone=(self), display-capture=(self), geolocation=(), payment=(), usb=()\r\n",
);

/// What the origin answers besides the WebSocket.
#[derive(Default)]
pub struct Routes {
    /// Static files (the client).
    pub www: Option<PathBuf>,
    /// `/config.json`: the operator's defaults for the client (relay, nodes, gateway, policy, ICE), as given.
    pub client_config: Option<Value>,
    /// `/turn`: short-lived TURN credentials.
    pub turn: Option<Turn>,
    /// `/dsip/v1/*` is forwarded to this hints node (`host:port`, plain HTTP).
    pub node_proxy: Option<String>,
    /// Seconds of `Strict-Transport-Security` in every answer: how long a browser that has seen it reaches this host over
    /// TLS only, on every port, and accepts no certificate it cannot check. 0 sends none. Impl: the operator's to turn
    /// on, since the relay cannot tell whether all that runs under its name is ready for it, nor take it back.
    pub hsts_max_age_s: u64,
}

impl Routes {
    /// The headers of every answer: [`BROWSER_POLICY`], and `Strict-Transport-Security` when the operator asked for it.
    fn browser_headers(&self) -> String {
        match self.hsts_max_age_s {
            0 => BROWSER_POLICY.to_string(),
            s => format!("{BROWSER_POLICY}Strict-Transport-Security: max-age={s}\r\n"),
        }
    }

    /// Short-lived TURN credentials for the client at `client`:
    /// `{"iceServers":[{urls, username, credential}], "ttl": s}`.
    pub fn turn_credentials(&self, now: i64, client: std::net::IpAddr) -> Option<Value> {
        let t = self.turn.as_ref()?;
        let username = format!("{}:dsip-{}", now + t.ttl_s, t.client_tag(client)?);
        let credential = base64::engine::general_purpose::STANDARD.encode(t.mac(&username)?);
        Some(json!({"iceServers": [{"urls": t.uris, "username": username, "credential": credential}], "ttl": t.ttl_s}))
    }
}

/// A stream with already-read bytes replayed before the inner stream.
pub struct Prefixed<S> {
    inner: S,
    buf: Vec<u8>,
    pos: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.pos < self.buf.len() {
            let n = (self.buf.len() - self.pos).min(out.remaining());
            let (pos, buf) = (self.pos, &self.buf);
            out.put_slice(&buf[pos..pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// What the first request on a connection is.
pub enum First<S> {
    /// A WebSocket upgrade; hand this to the WS acceptor.
    WebSocket(Prefixed<S>),
    /// A plain HTTP request that was answered (static file or 404); the connection is done.
    Served,
}

/// The most a request head may have.
const HEAD_MAX: usize = 16_384;
/// The time a client has to send the body its head announced.
const BODY_WITHIN: Duration = Duration::from_secs(30);
/// The time a client has to take each piece of an answer ([`PIECE`] bytes at most).
const PIECE_WITHIN: Duration = Duration::from_secs(30);
const PIECE: usize = 65_536;
/// The time the hints node has to accept a connection. It is on the loopback, or near.
const NODE_CONNECT: Duration = Duration::from_secs(5);
/// The time the hints node has for each step of its answer: a lookup in the overlay takes seconds.
const NODE_ANSWER: Duration = Duration::from_secs(60);

fn too_late(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, what.to_string())
}

/// `f`, for as long as `limit`.
async fn within<T>(limit: Duration, what: &str, f: impl std::future::Future<Output = std::io::Result<T>>) -> std::io::Result<T> {
    tokio::time::timeout(limit, f).await.unwrap_or_else(|_| Err(too_late(what)))
}

/// Write `bytes`, each piece of them within [`PIECE_WITHIN`].
async fn send<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> std::io::Result<()> {
    for piece in bytes.chunks(PIECE) {
        within(PIECE_WITHIN, "the answer is not read", stream.write_all(piece)).await?;
    }
    Ok(())
}

/// Answer `status` with a line of text and be done. Any origin may read it, as with everything a node answers (DHT Hints
/// Profile §10), so that a page can tell what went wrong.
async fn answer<S: AsyncWrite + Unpin>(stream: &mut S, routes: &Routes, status: &str, body: &str) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\n{}Connection: close\r\n\r\n",
        body.len(),
        routes.browser_headers()
    );
    send(stream, head.as_bytes()).await?;
    send(stream, body.as_bytes()).await?;
    let _ = within(PIECE_WITHIN, "", stream.shutdown()).await;
    Ok(())
}

/// Answer with the file at `path`, read piece by piece off the async workers.
async fn file<S: AsyncWrite + Unpin>(stream: &mut S, routes: &Routes, path: PathBuf, ctype: &str) -> std::io::Result<()> {
    let blocking = |e: tokio::task::JoinError| std::io::Error::other(e);
    let open = move || {
        let f = std::fs::File::open(path)?;
        let m = f.metadata()?;
        if m.is_file() { Ok((f, m.len())) } else { Err(std::io::Error::from(std::io::ErrorKind::NotFound)) }
    };
    let Ok((mut f, len)) = tokio::task::spawn_blocking(open).await.map_err(blocking)? else {
        return answer(stream, routes, "404 Not Found", "not found").await;
    };
    let policy = routes.browser_headers();
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {len}\r\nCache-Control: no-store\r\n{policy}Connection: close\r\n\r\n");
    send(stream, head.as_bytes()).await?;
    let mut left = len;
    while left > 0 {
        let read = move || {
            use std::io::Read as _;
            let mut piece = vec![0; (PIECE as u64).min(left) as usize];
            f.read_exact(&mut piece).map(|()| (f, piece))
        };
        let (again, piece) = tokio::task::spawn_blocking(read).await.map_err(blocking)??;
        f = again;
        left -= piece.len() as u64;
        send(stream, &piece).await?;
    }
    let _ = within(PIECE_WITHIN, "", stream.shutdown()).await;
    Ok(())
}

/// Peek the request head and either wrap for WebSocket or answer the request here. `client` is the connection's
/// address, passed to the hints node as `X-Forwarded-For` on a proxied request.
pub async fn dispatch<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, routes: &Routes, client: std::net::IpAddr) -> std::io::Result<First<S>> {
    let mut head = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    // The whole request head has ten seconds: a connection that sends none, or sends it a byte at a time, is closed.
    let read = async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed before request head"));
            }
            head.extend_from_slice(&chunk[..n]);
            if let Some(at) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some(at + 4));
            }
            if head.len() > HEAD_MAX {
                return Ok(None);
            }
        }
    };
    let Some(body_at) = within(Duration::from_secs(10), "no request head in time", read).await? else {
        return answer(&mut stream, routes, "431 Request Header Fields Too Large", "request head too large").await.map(|()| First::Served);
    };
    let text = String::from_utf8_lossy(&head[..body_at]).to_string();
    let is_ws = text.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("upgrade:") && l.contains("websocket")
    });
    if is_ws {
        return Ok(First::WebSocket(Prefixed { inner: stream, buf: head, pos: 0 }));
    }
    let target = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/").to_string();
    let path = target.split('?').next().unwrap_or("/");
    if path.starts_with("/dsip/v1/") {
        if let Some(upstream) = &routes.node_proxy {
            return proxy(&mut stream, routes, upstream, &text, &head[body_at..], client).await.map(|()| First::Served);
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (status, ctype, body): (&str, &str, Vec<u8>) = match path {
        "/config.json" => match &routes.client_config {
            Some(c) => ("200 OK", "application/json", c.to_string().into_bytes()),
            None => ("404 Not Found", "text/plain", b"no client config".to_vec()),
        },
        "/turn" => match routes.turn_credentials(now, client) {
            Some(c) => ("200 OK", "application/json", c.to_string().into_bytes()),
            None => ("404 Not Found", "text/plain", b"no turn".to_vec()),
        },
        _ => match routes.www.as_deref().and_then(|w| resolve(w, path)) {
            Some((p, ct)) => return file(&mut stream, routes, p, ct).await.map(|()| First::Served),
            None => ("404 Not Found", "text/plain", b"not found".to_vec()),
        },
    };
    // a page served by another relay may ask this origin for credentials or defaults: answered to any origin, as a
    // node answers (profile §10); the files are the page itself and need no CORS
    let cors = if matches!(path, "/config.json" | "/turn") { "Access-Control-Allow-Origin: *\r\n" } else { "" };
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{cors}{}Connection: close\r\n\r\n",
        body.len(),
        routes.browser_headers()
    );
    send(&mut stream, hdr.as_bytes()).await?;
    send(&mut stream, &body).await?;
    let _ = within(PIECE_WITHIN, "", stream.shutdown()).await;
    Ok(First::Served)
}

/// The request head sent to the hints node: the client's request line and headers, with `Host` and `Connection` ours,
/// and `X-Forwarded-For` set to the connection's address — replacing any the client sent, so a client cannot name
/// someone else's address to the node's per-client limit (the node trusts the header only from loopback).
///
/// Spec: none (infrastructure).
fn upstream_head(head: &str, upstream: &str, client: std::net::IpAddr) -> String {
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("GET / HTTP/1.1");
    let mut out = format!("{request_line}\r\nHost: {upstream}\r\nConnection: close\r\nX-Forwarded-For: {client}\r\n");
    for l in lines {
        let k = l.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        if l.is_empty() || matches!(k.as_str(), "host" | "connection" | "keep-alive" | "upgrade" | "x-forwarded-for" | "forwarded") {
            continue;
        }
        out.push_str(l);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out
}

/// What a hints node serves (DHT Hints Profile §10, N§6): the methods of `path`, each with the most its body may have;
/// `None` for a path it does not serve. Impl: the sizes are the node's own bounds (`dsip-dht`: a hint, a credential
/// bundle), so a body beyond them would be refused there; a number binding has none of its own, and 64 KiB is many times
/// what one takes.
fn node_methods(path: &str) -> Option<&'static [(&'static str, usize)]> {
    let under = |prefix: &str| path.strip_prefix(prefix).is_some_and(|name| !name.is_empty() && !name.contains('/'));
    match path {
        "/dsip/v1/node" => Some(&[("GET", 0), ("HEAD", 0)]),
        "/dsip/v1/hints" => Some(&[("POST", 8_192)]),
        "/dsip/v1/credentials" => Some(&[("POST", 32_768)]),
        _ if under("/dsip/v1/hints/") => Some(&[("GET", 0), ("HEAD", 0)]),
        _ if under("/dsip/v1/tn/") => Some(&[("GET", 0), ("HEAD", 0), ("PUT", 65_536)]),
        _ => None,
    }
}

/// The length of the body a request head announces, or the status it is refused with. Impl: exactly one well-formed
/// `Content-Length`, or none: a length that two readers could read in two ways is not passed on, and neither is a
/// chunked body, whose length is not known beforehand.
fn body_length(head: &str) -> Result<usize, &'static str> {
    let mut length = None;
    for (name, value) in head.lines().skip(1).filter_map(|l| l.split_once(':')) {
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("411 Length Required");
        }
        if name.eq_ignore_ascii_case("content-length") {
            let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
            let n = value.parse().ok().filter(|_| digits && length.is_none());
            length = Some(n.ok_or("400 Bad Request")?);
        }
    }
    Ok(length.unwrap_or(0))
}

/// Forward one request (`text` its head, `body` what was read past it) to the hints node, if it is one the node serves,
/// and copy the answer back, with this origin's headers for the browser added.
///
/// Impl: HTTP/1.1 with `Connection: close` both ways, so neither side needs to parse past the headers: the node
/// answers one request and closes, and the client sees the answer end with the connection. The node is sent a head made
/// here, with the few headers that can matter to it, and exactly the body announced.
async fn proxy<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    routes: &Routes,
    upstream: &str,
    text: &str,
    body: &[u8],
    client: std::net::IpAddr,
) -> std::io::Result<()> {
    let mut line = text.lines().next().unwrap_or("").split_whitespace();
    let (method, target) = (line.next().unwrap_or(""), line.next().unwrap_or(""));
    let Some(methods) = node_methods(target.split('?').next().unwrap_or("")) else {
        return answer(stream, routes, "404 Not Found", "not found").await;
    };
    let Some((method, most)) = methods.iter().find(|(m, _)| *m == method) else {
        return answer(stream, routes, "405 Method Not Allowed", "method not allowed").await;
    };
    let length = match body_length(text) {
        Ok(n) => n,
        Err(status) => return answer(stream, routes, status, "the length of the body is not clear").await,
    };
    if length > *most {
        return answer(stream, routes, "413 Content Too Large", &format!("a body here has at most {most} bytes")).await;
    }
    let mut body = body[..body.len().min(length)].to_vec();
    let have = body.len();
    body.resize(length, 0);
    within(BODY_WITHIN, "no request body in time", stream.read_exact(&mut body[have..])).await?;

    let mut head = format!("{method} {target} HTTP/1.1\r\n");
    for l in text.lines().skip(1).filter(|l| !l.chars().any(char::is_control)) {
        let name = l.split(':').next().unwrap_or("").to_ascii_lowercase();
        if matches!(name.as_str(), "content-type" | "accept" | "user-agent") {
            head += &format!("{l}\r\n");
        }
    }
    if *most > 0 {
        head += &format!("Content-Length: {length}\r\n");
    }
    let mut request = upstream_head(&head, upstream, client).into_bytes();
    request.extend_from_slice(&body);
    let mut up = match within(NODE_CONNECT, "no connection in time", tokio::net::TcpStream::connect(upstream)).await {
        Ok(s) => s,
        Err(e) => return answer(stream, routes, "502 Bad Gateway", &format!("hints node unreachable: {e}")).await,
    };
    let mut buf = vec![0u8; 16_384];
    // the answer's first line, and what was read with it: this origin's headers go in after it
    let mut first = Vec::new();
    let line = async {
        within(NODE_ANSWER, "the hints node takes nothing", up.write_all(&request)).await?;
        loop {
            let n = within(NODE_ANSWER, "the hints node does not answer", up.read(&mut buf)).await?;
            first.extend_from_slice(&buf[..n]);
            if let Some(at) = first.windows(2).position(|w| w == b"\r\n") {
                return Ok(Some(at + 2));
            }
            if n == 0 || first.len() > HEAD_MAX {
                return Ok(None);
            }
        }
    };
    let line: std::io::Result<Option<usize>> = line.await;
    let at = match line {
        Ok(Some(at)) => at,
        Ok(None) => return answer(stream, routes, "502 Bad Gateway", "the hints node closed without an answer").await,
        Err(e) => return answer(stream, routes, "504 Gateway Timeout", &e.to_string()).await,
    };
    send(stream, &first[..at]).await?;
    send(stream, routes.browser_headers().as_bytes()).await?;
    send(stream, &first[at..]).await?;
    loop {
        let n = within(NODE_ANSWER, "the hints node stopped answering", up.read(&mut buf)).await?;
        if n == 0 {
            break;
        }
        send(stream, &buf[..n]).await?;
    }
    let _ = within(PIECE_WITHIN, "", stream.shutdown()).await;
    Ok(())
}

fn resolve(www: &Path, path: &str) -> Option<(PathBuf, &'static str)> {
    let rel = if path == "/" { "index.html" } else { path.trim_start_matches('/') };
    if rel.contains("..") {
        return None;
    }
    let full = www.join(rel);
    let ct = match full.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        _ => "application/octet-stream",
    };
    Some((full, ct))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_credentials_name_the_client_they_are_for() {
        let turn = Turn { uris: vec!["turn:t.example:3478".into()], secret: "s".into(), ttl_s: 600 };
        let routes = Routes { turn: Some(turn), ..Routes::default() };
        let at = |now: i64, ip: &str| {
            let c = routes.turn_credentials(now, ip.parse().unwrap()).unwrap();
            let s = c["iceServers"][0].clone();
            let username = s["username"].as_str().unwrap().to_string();
            let mac = routes.turn.as_ref().unwrap().mac(&username).unwrap();
            assert_eq!(s["credential"], base64::engine::general_purpose::STANDARD.encode(mac));
            let (expiry, name) = username.split_once(':').unwrap();
            assert_eq!(expiry, (now + 600).to_string());
            assert!(name.starts_with("dsip-") && name.len() == 25 && !name.contains("203.0"), "{name}");
            name.to_string()
        };
        // one name for one client, however often it asks
        assert_eq!(at(1000, "203.0.113.9"), at(2000, "203.0.113.9"));
        assert_eq!(at(1000, "203.0.113.9"), at(1000, "::ffff:203.0.113.9"));
        assert_eq!(at(1000, "2001:db8:1:2::1"), at(1000, "2001:db8:1:2:ffff::9"));
        // and another for another
        assert_ne!(at(1000, "203.0.113.9"), at(1000, "203.0.113.10"));
        assert_ne!(at(1000, "2001:db8:1:2::1"), at(1000, "2001:db8:1:3::1"));
    }

    #[test]
    fn the_node_sees_the_connections_address_never_the_clients_claim() {
        let head = "POST /dsip/v1/hints HTTP/1.1\r\nHost: relay.example\r\nX-Forwarded-For: 203.0.113.9\r\nForwarded: for=203.0.113.9\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\n";
        let out = upstream_head(head, "127.0.0.1:8090", "192.0.2.1".parse().unwrap());
        assert!(out.starts_with("POST /dsip/v1/hints HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: close\r\nX-Forwarded-For: 192.0.2.1\r\n"), "{out}");
        assert!(out.contains("Content-Length: 4\r\n"), "{out}");
        assert!(!out.contains("203.0.113.9") && !out.contains("keep-alive") && !out.contains("relay.example"), "{out}");
        assert!(out.ends_with("\r\n\r\n"));
    }
    const CLIENT: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

    /// What the origin with `routes` answers to `request`.
    async fn ask(routes: &Routes, request: &[u8]) -> String {
        let (mut ours, theirs) = tokio::io::duplex(1 << 20);
        ours.write_all(request).await.unwrap();
        assert!(matches!(dispatch(theirs, routes, CLIENT).await, Ok(First::Served)));
        let mut answer = String::new();
        ours.read_to_string(&mut answer).await.unwrap();
        answer
    }

    /// A hints node that answers every request `200` with the request it read; how many connections it had.
    async fn node() -> (Routes, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut got = vec![];
                let mut buf = [0u8; 4096];
                loop {
                    let n = s.read(&mut buf).await.unwrap();
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got).to_string();
                    if let Some(at) = text.find("\r\n\r\n") {
                        if n == 0 || got.len() - at - 4 >= body_length(&text[..at + 4]).unwrap() {
                            break;
                        }
                    }
                }
                s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n").await.unwrap();
                s.write_all(&got).await.unwrap();
            }
        });
        (Routes { node_proxy: Some(addr.to_string()), ..Routes::default() }, count)
    }

    #[tokio::test]
    async fn the_node_is_sent_what_it_serves_and_nothing_else() {
        let (routes, connections) = node().await;
        let got = ask(&routes, b"POST /dsip/v1/hints HTTP/1.1\r\nContent-Type: a/b\r\nCookie: c=1\r\nContent-Length: 4\r\n\r\nbodyGET / HTTP/1.1\r\n\r\n").await;
        assert!(got.starts_with("HTTP/1.1 200") && got.contains("POST /dsip/v1/hints HTTP/1.1\r\n") && got.contains("Content-Type: a/b\r\n"), "{got}");
        assert!(got.ends_with("\r\n\r\nbody") && !got.contains("Cookie"), "exactly the body announced: {got}");
        assert!(ask(&routes, b"GET /dsip/v1/hints/did:dsip:x HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 200"));
        assert!(ask(&routes, b"GET /dsip/v1/tn/%2B15551234 HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 200"));
        let served = connections.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(served, 3);
        for (request, status) in [
            ("GET /dsip/v1/other HTTP/1.1\r\n\r\n", "404"),
            ("GET /dsip/v1/hints/a/b HTTP/1.1\r\n\r\n", "404"),
            ("GET /dsip/v1/hints/ HTTP/1.1\r\n\r\n", "404"),
            ("DELETE /dsip/v1/hints HTTP/1.1\r\n\r\n", "405"),
            ("POST /dsip/v1/hints HTTP/1.1\r\nContent-Length: 8193\r\n\r\n", "413"),
            ("POST /dsip/v1/credentials HTTP/1.1\r\nContent-Length: 32769\r\n\r\n", "413"),
            ("GET /dsip/v1/node HTTP/1.1\r\nContent-Length: 1\r\n\r\nx", "413"),
            ("POST /dsip/v1/hints HTTP/1.1\r\nContent-Length: four\r\n\r\nbody", "400"),
            ("POST /dsip/v1/hints HTTP/1.1\r\nContent-Length: +4\r\n\r\nbody", "400"),
            ("POST /dsip/v1/hints HTTP/1.1\r\nContent-Length: 99999999999999999999999\r\n\r\nbody", "400"),
            ("POST /dsip/v1/hints HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nbody", "400"),
            ("POST /dsip/v1/hints HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "411"),
        ] {
            let got = ask(&routes, request.as_bytes()).await;
            assert!(got.starts_with(&format!("HTTP/1.1 {status} ")) && got.contains("Access-Control-Allow-Origin: *"), "{request}: {got}");
        }
        assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), served, "none of those reached it");
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_send_its_body_or_read_its_answer_is_given_up() {
        let routes = Routes { node_proxy: Some("127.0.0.1:9".into()), ..Routes::default() };
        let (mut ours, theirs) = tokio::io::duplex(1 << 10);
        ours.write_all(b"POST /dsip/v1/hints HTTP/1.1\r\nContent-Length: 4\r\n\r\nbo").await.unwrap();
        assert_eq!(dispatch(theirs, &routes, CLIENT).await.err().unwrap().kind(), std::io::ErrorKind::TimedOut);

        let routes = Routes { client_config: Some(json!("x".repeat(100_000))), ..Routes::default() };
        let (mut ours, theirs) = tokio::io::duplex(1 << 10);
        ours.write_all(b"GET /config.json HTTP/1.1\r\n\r\n").await.unwrap();
        assert_eq!(dispatch(theirs, &routes, CLIENT).await.err().unwrap().kind(), std::io::ErrorKind::TimedOut);
        drop(ours);
    }

    #[tokio::test]
    async fn a_node_that_never_answers_is_a_502_or_a_504() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let routes = Routes { node_proxy: Some(listener.local_addr().unwrap().to_string()), ..Routes::default() };
        tokio::spawn(async move {
            let mut held = vec![];
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                if held.is_empty() {
                    tokio::time::pause(); // the request is with the node: from here the time runs by itself
                }
                held.push(s);
            }
        });
        assert!(ask(&routes, b"GET /dsip/v1/node HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 504 "));
        let routes = Routes { node_proxy: Some("127.0.0.1:1".into()), ..Routes::default() };
        assert!(ask(&routes, b"GET /dsip/v1/node HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 502 "));
    }

    /// The headers of an answer, by lower-case name.
    fn headers(answer: &str) -> std::collections::HashMap<String, String> {
        let head = answer.split("\r\n\r\n").next().unwrap();
        head.lines().skip(1).filter_map(|l| l.split_once(": ")).map(|(k, v)| (k.to_ascii_lowercase(), v.to_string())).collect()
    }

    #[tokio::test]
    async fn every_answer_tells_the_browser_what_the_page_may_do() {
        let dir = std::env::temp_dir().join(format!("dsip-relay-policy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), "page").unwrap();
        std::fs::write(dir.join("app.js"), "script").unwrap();
        let (mut routes, _) = node().await;
        routes.www = Some(dir.clone());
        routes.client_config = Some(json!({}));
        routes.turn = Some(Turn { uris: vec!["turn:t.example:3478".into()], secret: "s".into(), ttl_s: 600 });
        for hsts in [0, 86_400] {
            routes.hsts_max_age_s = hsts;
            for (path, status) in [
                ("/", 200),
                ("/app.js", 200),
                ("/config.json", 200),
                ("/turn", 200),
                ("/none", 404),
                ("/dsip/v1/node", 200),
                ("/dsip/v1/none", 404),
            ] {
                let got = ask(&routes, format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes()).await;
                assert!(got.starts_with(&format!("HTTP/1.1 {status} ")), "{path}: {got}");
                let h = headers(&got);
                let csp: Vec<&str> = h["content-security-policy"].split("; ").collect();
                for d in ["default-src 'self'", "script-src 'self' 'wasm-unsafe-eval'", "object-src 'none'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'"] {
                    assert!(csp.contains(&d), "{path}: {d} in {csp:?}");
                }
                assert!(!h["content-security-policy"].contains("'unsafe-inline'") && !h["content-security-policy"].contains("'unsafe-eval'"));
                assert_eq!(h["x-content-type-options"], "nosniff", "{path}");
                assert_eq!(h["referrer-policy"], "no-referrer", "{path}");
                assert_eq!(h["cross-origin-opener-policy"], "same-origin", "{path}");
                assert!(h["permissions-policy"].contains("camera=(self), microphone=(self), display-capture=(self)"), "{path}");
                // off unless the operator turned it on
                assert_eq!(h.get("strict-transport-security").map(String::as_str), (hsts > 0).then_some("max-age=86400"), "{path}");
            }
        }
        let long = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "x".repeat(20_000));
        assert!(headers(&ask(&routes, long.as_bytes()).await).contains_key("content-security-policy"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn files_are_served_whole_and_a_head_has_a_bound() {
        let dir = std::env::temp_dir().join(format!("dsip-relay-www-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let page = "page ".repeat(40_000); // some pieces of it
        std::fs::write(dir.join("index.html"), &page).unwrap();
        let routes = Routes { www: Some(dir.clone()), ..Routes::default() };
        let got = ask(&routes, b"GET / HTTP/1.1\r\n\r\n").await;
        assert!(got.starts_with("HTTP/1.1 200 OK\r\nContent-Type: text/html") && got.contains(&format!("Content-Length: {}\r\n", page.len())));
        assert!(got.ends_with(&page));
        for missing in ["/none.js", "/sub", "/../etc/passwd"] {
            assert!(ask(&routes, format!("GET {missing} HTTP/1.1\r\n\r\n").as_bytes()).await.starts_with("HTTP/1.1 404 "), "{missing}");
        }
        assert!(ask(&routes, format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "x".repeat(20_000)).as_bytes()).await.starts_with("HTTP/1.1 431 "));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
