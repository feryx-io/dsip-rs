//! The blob endpoint on the mailbox's TLS port, beside `ws/2.0`.
//!
//! Spec: M§5.6 (`PUT {blob_endpoint}/{sha256}` with `Authorization: DSIP <compact envelope>`, answered
//! with a signed `accepted` as the JSON body), M§8.4 (`GET {blob_endpoint}/{sha256}` as a capability URL).
//!
//! Impl: one listener serves both. A connection's request head is read first: a WebSocket upgrade is
//! handed to the `ws/2.0` acceptor with the bytes replayed ([`Prefixed`]); anything else is one HTTP/1.1
//! request, answered and closed. Decisions come from `dsip_messaging::mailbox::{blob_put, blob_get}`.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Path prefix of the blob endpoint.
pub const BLOB_PATH: &str = "/blobs/";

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

/// One plain HTTP request head, with whatever body bytes arrived alongside it.
pub struct Request<S> {
    /// Method, upper case.
    pub method: String,
    /// Request target.
    pub path: String,
    /// Header names lower-cased.
    pub headers: Vec<(String, String)>,
    /// Body bytes already read past the head.
    pub body_start: Vec<u8>,
    /// The connection.
    pub stream: S,
}

impl<S> Request<S> {
    /// A header value by lower-case name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// What the first request on a connection is.
pub enum First<S> {
    /// A WebSocket upgrade, to hand to the `ws/2.0` acceptor.
    WebSocket(Prefixed<S>),
    /// A plain HTTP request.
    Http(Request<S>),
}

/// Read the request head and classify the connection.
pub async fn classify<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) -> std::io::Result<First<S>> {
    let mut head = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed before request head"));
        }
        head.extend_from_slice(&chunk[..n]);
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if head.len() > 32_768 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "request head too large"));
        }
    };
    let text = String::from_utf8_lossy(&head[..end]).to_string();
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("").to_ascii_uppercase();
    let path = first.next().unwrap_or("/").to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    if headers.iter().any(|(k, v)| k == "upgrade" && v.to_ascii_lowercase().contains("websocket")) {
        return Ok(First::WebSocket(Prefixed { inner: stream, buf: head, pos: 0 }));
    }
    let body_start = head[end..].to_vec();
    Ok(First::Http(Request { method, path, headers, body_start, stream }))
}

/// `io`, given up with an error when it takes longer than `time`.
async fn within<T>(time: Duration, io: impl std::future::Future<Output = std::io::Result<T>>) -> std::io::Result<T> {
    tokio::time::timeout(time, io).await.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
}

/// Read exactly `len` body bytes, starting from those that came with the head, and hand them on in pieces. An error when
/// nothing comes for as long as `still`.
pub async fn read_body<S: AsyncRead + Unpin>(
    req: &mut Request<S>,
    len: u64,
    still: Duration,
    mut take: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut start = std::mem::take(&mut req.body_start);
    start.truncate(usize::try_from(len).unwrap_or(usize::MAX));
    take(&start)?;
    let mut left = len - start.len() as u64;
    let mut piece = vec![0u8; PIECE];
    while left > 0 {
        let most = piece.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let n = within(still, req.stream.read(&mut piece[..most])).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        take(&piece[..n])?;
        left -= n as u64;
    }
    Ok(())
}

/// The CORS headers every blob-endpoint response carries (a page served by a relay fetches across origins).
pub const CORS: &str = "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, PUT, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type\r\nAccess-Control-Max-Age: 600\r\n";

/// Answer a CORS preflight (`OPTIONS`) with the headers above and no body.
pub async fn preflight<S: AsyncWrite + Unpin>(stream: &mut S) -> std::io::Result<()> {
    stream.write_all(format!("HTTP/1.1 204 No Content\r\n{CORS}Content-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await?;
    stream.shutdown().await
}

/// Write one response and close the connection.
pub async fn respond<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, content_type: &str, body: &[u8]) -> std::io::Result<()> {
    within(WRITE_TIME, async {
        stream.write_all(head(status, content_type, body.len() as u64).as_bytes()).await?;
        stream.write_all(body).await?;
        stream.shutdown().await
    })
    .await
}

/// Answer `200` with the bytes of `file`, a piece at a time, and close the connection. An error when the far end takes
/// nothing for as long as `still`.
pub async fn respond_file<S: AsyncWrite + Unpin>(stream: &mut S, mut file: std::fs::File, still: Duration) -> std::io::Result<()> {
    let mut left = file.metadata()?.len();
    within(still, stream.write_all(head(200, "application/octet-stream", left).as_bytes())).await?;
    let mut piece = vec![0u8; PIECE];
    while left > 0 {
        let n = std::io::Read::read(&mut file, &mut piece)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        within(still, stream.write_all(&piece[..n])).await?;
        left = left.saturating_sub(n as u64);
    }
    within(still, stream.shutdown()).await
}

/// How much of a body is held in memory at a time.
const PIECE: usize = 65_536;
/// How long the far end may take over an answer.
const WRITE_TIME: Duration = Duration::from_secs(30);

fn head(status: u16, content_type: &str, len: u64) -> String {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Error",
    };
    // A browser client is served from another origin (its relay's); the blob endpoint answers it (M§5.6, M§8.4 rule 5:
    // a capability URL, the ciphertext useless without the key the content carries), so CORS allows every origin.
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\nCache-Control: no-store\r\n{CORS}Connection: close\r\n\r\n"
    )
}
