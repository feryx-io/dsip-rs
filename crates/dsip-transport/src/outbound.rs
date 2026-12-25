//! HTTPS requests to hosts that someone else named: the host of a `did:web`, the endpoint in a push gateway's document.
//! What such a request may reach and how much of it is read is bounded here, once for all of them.
//!
//! Spec: §8.4 (a `did:web` depends on DNS and Web PKI), W§2.1 (a gateway's `https` endpoint); the bounds are this
//! implementation's own.
//! Impl: a request goes to the host that was named and nowhere else: redirects are not followed, and no proxy is taken
//! from the environment (the connection would then be the proxy's, to an address this module never sees). A service asks
//! only hosts on the public internet ([`Addresses::Public`]); the addresses a name resolves to are judged as they are
//! handed to the connection, so that the connection goes to an address that was judged.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Which addresses a host may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Addresses {
    /// Any, private and loopback ones included.
    ///
    /// Impl: the default, and a client's. The person's own servers and their organisation's are often on the network the
    /// device is on, and their names resolve to private addresses there: refusing those would leave a device at home or
    /// at work unable to verify the people it calls. What a client fetches is a document at a fixed path, over TLS with a
    /// certificate for the name, and nobody but its user learns what came of it.
    #[default]
    Any,
    /// Only addresses that are reachable on the public internet ([`is_public`]).
    ///
    /// Impl: a service's default. It fetches for people it does not know, and it often shares a host or a network with
    /// other services that expect only their neighbours.
    Public,
}

impl Addresses {
    /// What a service asks: its operator's `private_addresses` key when set. Unset, private addresses are asked where the
    /// operator gave a CA of their own for such hosts, `own_ca`, and nowhere else.
    ///
    /// Impl: a CA of its own is what a private network or a test has; such a deployment works as it did before the key
    /// existed. One whose private hosts have public certificates sets the key.
    pub fn of_service(private_addresses: Option<PrivateAddresses>, own_ca: bool) -> Addresses {
        match private_addresses {
            Some(PrivateAddresses::Allow) => Addresses::Any,
            Some(PrivateAddresses::Refuse) => Addresses::Public,
            None if own_ca => Addresses::Any,
            None => Addresses::Public,
        }
    }

    /// Whether a host may have the address `ip`.
    pub fn admits(self, ip: IpAddr) -> bool {
        self == Addresses::Any || is_public(ip)
    }
}

/// The `private_addresses` key of a service: whether the hosts that others name to it, a `did:web`'s and a push gateway's,
/// may be on a private network or on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum PrivateAddresses {
    /// They may.
    Allow,
    /// Only public addresses are asked.
    Refuse,
}

/// Whether `ip` is one that hosts on the public internet have.
///
/// Spec: none (infrastructure).
/// Impl: from IANA's special-purpose address registries. An IPv6 address that carries an IPv4 one for a translator
/// (`64:ff9b::/96`, as DNS64 gives) or for the socket API (`::ffff:0:0/96`) is judged by that one. Of the rest of IPv6
/// only `2000::/3` is in public use; the tunnels in it (6to4, Teredo) are not asked.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => v4_is_public(a),
        IpAddr::V6(a) => v6_is_public(a),
    }
}

fn v4_is_public(a: Ipv4Addr) -> bool {
    let [x, y, z, _] = a.octets();
    !(x == 0
        || a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_documentation()
        || (x == 100 && (64..128).contains(&y)) // shared address space, carrier NAT
        || (x == 192 && y == 0 && z == 0) // protocol assignments
        || (x == 192 && y == 88 && z == 99) // 6to4 relays
        || (x == 198 && (y == 18 || y == 19)) // benchmarking
        || x >= 224) // multicast, reserved, broadcast
}

fn v6_is_public(a: Ipv6Addr) -> bool {
    let s = a.segments();
    if let Some(v4) = a.to_ipv4_mapped() {
        return v4_is_public(v4);
    }
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let [.., w, x, y, z] = a.octets();
        return v4_is_public(Ipv4Addr::new(w, x, y, z));
    }
    s[0] & 0xe000 == 0x2000
        && !(s[0] == 0x2001 && s[1] < 0x200) // protocol assignments, Teredo among them
        && !(s[0] == 0x2001 && s[1] == 0xdb8) // documentation
        && s[0] != 0x2002 // 6to4
        && !(s[0] == 0x3fff && s[1] < 0x1000) // documentation
}

/// The system's resolver, less the addresses that are not admitted: the connection is made to one of what is left.
struct Lookup(Addresses);

impl Resolve for Lookup {
    fn resolve(&self, name: Name) -> Resolving {
        let addresses = self.0;
        Box::pin(async move {
            let all: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            let admitted: Vec<SocketAddr> = all.into_iter().filter(|a| addresses.admits(a.ip())).collect();
            if admitted.is_empty() {
                return Err(format!("{} has no public address", name.as_str()).into());
            }
            Ok(Box::new(admitted.into_iter()) as Addrs)
        })
    }
}

/// Why a request came to nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Failure {
    /// The URL is not one that is asked: not `https`, with user information in it, or an address that is not admitted.
    #[error("{0}")]
    Url(&'static str),
    /// The exchange failed: DNS, the connection, TLS, or no answer in time.
    #[error("{0}")]
    Exchange(String),
    /// Answered with a status other than `200`; a redirect is one.
    #[error("status {0}")]
    Status(u16),
    /// The answer is longer than what is read.
    #[error("the answer is over {0} bytes")]
    TooLong(usize),
}

impl From<reqwest::Error> for Failure {
    /// With its causes: reqwest's own message names none of them.
    fn from(e: reqwest::Error) -> Failure {
        let mut text = e.to_string();
        let mut cause = std::error::Error::source(&e);
        while let Some(c) = cause {
            text = format!("{text}: {c}");
            cause = c.source();
        }
        Failure::Exchange(text)
    }
}

/// An HTTPS client for hosts someone else named.
#[derive(Debug, Clone)]
pub struct Client {
    http: reqwest::Client,
    addresses: Addresses,
}

impl Client {
    /// Seconds a connection may take, of the request's time.
    pub const CONNECT_S: u64 = 5;

    /// A client giving each request `timeout`, its answer included, trusting `roots` besides the public web PKI.
    pub fn new(addresses: Addresses, timeout: Duration, roots: &[reqwest::Certificate]) -> Result<Client, reqwest::Error> {
        let mut b = crate::tls::https()
            .use_rustls_tls()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(Lookup(addresses)))
            .connect_timeout(timeout.min(Duration::from_secs(Self::CONNECT_S)))
            .timeout(timeout);
        for root in roots {
            b = b.add_root_certificate(root.clone());
        }
        Ok(Client { http: b.build()?, addresses })
    }

    /// `url`, when it is one this client asks. An address written in it never comes to the resolver, so it is judged here.
    pub fn url(&self, url: &str) -> Result<reqwest::Url, Failure> {
        let url = reqwest::Url::parse(url).map_err(|_| Failure::Url("not a URL"))?;
        if url.scheme() != "https" {
            return Err(Failure::Url("not an https URL"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Failure::Url("a URL with user information"));
        }
        // the parser writes an IPv4 address in its dotted form, whatever form it had
        let host = url.host_str().unwrap_or("").trim_start_matches('[').trim_end_matches(']');
        if host.parse::<IpAddr>().is_ok_and(|ip| !self.addresses.admits(ip)) {
            return Err(Failure::Url("not a public address"));
        }
        Ok(url)
    }

    /// `GET url`: the body of a `200`, of at most `max` bytes.
    pub async fn get(&self, url: &str, max: usize) -> Result<Vec<u8>, Failure> {
        read(self.http.get(self.url(url)?).send().await?, max).await
    }

    /// `POST body` as `content_type` to `url`: the body of a `200`, of at most `max` bytes.
    pub async fn post(&self, url: &str, content_type: &str, body: String, max: usize) -> Result<Vec<u8>, Failure> {
        read(self.http.post(self.url(url)?).header(reqwest::header::CONTENT_TYPE, content_type).body(body).send().await?, max).await
    }

    /// `PUT body` to `url` with `authorization`: the status, whichever it is, and the answer, of at most `max` bytes.
    pub async fn put(&self, url: &str, authorization: &str, body: Vec<u8>, max: usize) -> Result<(u16, Vec<u8>), Failure> {
        let resp = self.http.put(self.url(url)?).header(reqwest::header::AUTHORIZATION, authorization).body(body).send().await?;
        Ok((resp.status().as_u16(), read_any(resp, max).await?))
    }
}

/// The body of `resp`, a `200`, as [`read_any`] takes it.
async fn read(resp: reqwest::Response, max: usize) -> Result<Vec<u8>, Failure> {
    if resp.status() != reqwest::StatusCode::OK {
        return Err(Failure::Status(resp.status().as_u16()));
    }
    read_any(resp, max).await
}

/// The body of `resp`, taken in pieces and given up at the first that goes past `max`.
pub(crate) async fn read_any(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, Failure> {
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(Failure::TooLong(max));
    }
    let mut body = vec![];
    while let Some(piece) = resp.chunk().await? {
        if body.len() + piece.len() > max {
            return Err(Failure::TooLong(max));
        }
        body.extend_from_slice(&piece);
    }
    Ok(body)
}

/// Places for requests under way: so many in all, and so many to one destination, so that one that answers slowly does not
/// hold every place. What finds none waits; so many may wait at once.
///
/// Spec: none (infrastructure).
#[derive(Debug)]
pub struct Places {
    all: Arc<Semaphore>,
    waiting: Arc<Semaphore>,
    each: usize,
    of: Mutex<HashMap<String, Arc<Semaphore>>>,
}

/// A place taken, given back when it is dropped.
#[derive(Debug)]
pub struct Place {
    _all: OwnedSemaphorePermit,
    _one: OwnedSemaphorePermit,
}

impl Places {
    /// `all` places, `each` of them at most for one destination, and `waiting` requests waiting for one.
    pub fn new(all: usize, each: usize, waiting: usize) -> Places {
        Places { all: Arc::new(Semaphore::new(all)), waiting: Arc::new(Semaphore::new(waiting)), each, of: Mutex::default() }
    }

    /// A place for a request to `destination`, waited for no longer than `wait`; `None` when there is none by then, or too
    /// many are waiting.
    pub async fn take(&self, destination: &str, wait: Duration) -> Option<Place> {
        let one = {
            let mut of = self.of.lock().unwrap_or_else(|e| e.into_inner());
            // a destination nothing is under way to needs no entry: there are as many as requests, waiting ones included
            of.retain(|_, s| Arc::strong_count(s) > 1 || s.available_permits() < self.each);
            of.entry(destination.to_string()).or_insert_with(|| Arc::new(Semaphore::new(self.each))).clone()
        };
        let taking = async {
            // its destination's first: a request that waits for that holds none of the places the others need
            let one = match one.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    let _waiting = self.waiting.clone().try_acquire_owned().ok()?;
                    one.acquire_owned().await.ok()?
                }
            };
            let all = match self.all.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    let _waiting = self.waiting.clone().try_acquire_owned().ok()?;
                    self.all.clone().acquire_owned().await.ok()?
                }
            };
            Some(Place { _all: all, _one: one })
        };
        tokio::time::timeout(wait, taking).await.ok().flatten()
    }
}

/// The host and port a URL names, by which requests to one destination are counted.
pub fn destination(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| Some(format!("{}:{}", u.host_str()?, u.port_or_known_default()?)))
        .unwrap_or_default()
}

/// An HTTPS server for tests: self-signed for `localhost` and `127.0.0.1`, answering each request by its path.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub(crate) struct Server {
        pub port: u16,
        pub ca: Vec<u8>,
        pub asked: Arc<AtomicUsize>,
        /// The most requests under way at once.
        pub busiest: Arc<AtomicUsize>,
    }

    impl Server {
        /// `answer` gives, for a request's path and body, the bytes to send back; each after `slow`.
        pub async fn start(slow: std::time::Duration, answer: impl Fn(&str, &str) -> Vec<u8> + Send + Sync + 'static) -> Server {
            let dir = std::env::temp_dir().join(format!("dsip-outbound-{}-{}", std::process::id(), rand::random::<u32>()));
            let (cert, key) = crate::tls::ensure_self_signed(&dir, &["localhost".into(), "127.0.0.1".into()]).unwrap();
            let (ca, acceptor) = (std::fs::read(&cert).unwrap(), crate::tls::acceptor(&cert, &key).unwrap());
            let _ = std::fs::remove_dir_all(&dir);
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = tcp.local_addr().unwrap().port();
            let (asked, busiest, busy) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let (n, most, answer) = (asked.clone(), busiest.clone(), Arc::new(answer));
            tokio::spawn(async move {
                while let Ok((s, _)) = tcp.accept().await {
                    let (acceptor, answer, n, most, busy) = (acceptor.clone(), answer.clone(), n.clone(), most.clone(), busy.clone());
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(s).await else { return };
                        let (mut got, mut buf) = (vec![], [0u8; 4096]);
                        let (path, body) = loop {
                            match tls.read(&mut buf).await {
                                Ok(k) if k > 0 => got.extend_from_slice(&buf[..k]),
                                _ => return,
                            }
                            let text = String::from_utf8_lossy(&got).to_string();
                            let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                            let length = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")?.trim().parse().ok()).unwrap_or(0);
                            if body.len() >= length {
                                break (head.split(' ').nth(1).unwrap_or("").to_string(), body.to_string());
                            }
                        };
                        n.fetch_add(1, Ordering::SeqCst);
                        most.fetch_max(busy.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                        tokio::time::sleep(slow).await;
                        let _ = tls.write_all(&answer(&path, &body)).await;
                        busy.fetch_sub(1, Ordering::SeqCst);
                        let _ = tls.shutdown().await;
                    });
                }
            });
            Server { port, ca, asked, busiest }
        }

        pub fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
    }

    /// A `200` with `body`.
    pub(crate) fn ok(body: &[u8]) -> Vec<u8> {
        [format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len()).as_bytes(), body].concat()
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{ok, Server};
    use super::*;

    const SOON: Duration = Duration::from_secs(5);

    fn client(addresses: Addresses, s: &Server) -> Client {
        Client::new(addresses, SOON, &reqwest::Certificate::from_pem_bundle(&s.ca).unwrap()).unwrap()
    }

    #[test]
    fn public_addresses_are_told_from_the_others() {
        for ip in ["1.1.1.1", "100.63.255.255", "100.128.0.1", "172.15.0.1", "172.32.0.1", "192.0.1.1", "198.17.0.1", "223.255.255.255", "2600::1", "2a00:1450::1",
                   "2001:200::1", "::ffff:1.1.1.1", "64:ff9b::1.1.1.1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["0.0.0.0", "0.1.2.3", "10.0.0.5", "100.64.0.1", "100.127.255.255", "127.0.0.1", "127.9.9.9", "169.254.169.254", "172.16.0.1", "172.31.255.255",
                   "192.0.0.8", "192.0.2.1", "192.88.99.1", "192.168.1.1", "198.18.0.1", "198.19.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1",
                   "255.255.255.255", "::", "::1", "::7f00:1", "::ffff:127.0.0.1", "::ffff:10.0.0.5", "64:ff9b::10.0.0.5", "64:ff9b:1::1", "100::1", "2001::1",
                   "2001:db8::1", "2002:0a00:0005::1", "3fff::1", "fc00::1", "fd12::1", "fe80::1", "fec0::1", "ff02::1"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn a_service_asks_private_addresses_when_told_or_when_it_has_a_ca_of_its_own() {
        use Addresses::{Any, Public};
        for (key, own_ca, want) in [(None, false, Public), (None, true, Any), (Some(PrivateAddresses::Allow), false, Any), (Some(PrivateAddresses::Refuse), true, Public)] {
            assert_eq!(Addresses::of_service(key, own_ca), want, "{key:?} {own_ca}");
        }
    }

    #[tokio::test]
    async fn an_address_in_a_url_is_judged_in_whatever_form_it_is_written() {
        let c = Client::new(Addresses::Public, SOON, &[]).unwrap();
        for url in ["https://127.0.0.1/", "https://127.1/", "https://2130706433/", "https://0x7f.0.0.1/", "https://10.0.0.5:8443/x", "https://[::1]/", "https://[::ffff:10.0.0.5]/"] {
            assert_eq!(c.url(url), Err(Failure::Url("not a public address")), "{url}");
        }
        for url in ["http://example.com/", "https://user@example.com/", "https://user:pass@example.com/", "https://:pass@example.com/", "example.com", "https://"] {
            assert!(matches!(c.url(url), Err(Failure::Url(_))), "{url}");
        }
        assert!(c.url("https://1.1.1.1/x").is_ok() && c.url("https://example.com:8443/wake?a=b").is_ok());
        assert!(Client::new(Addresses::Any, SOON, &[]).unwrap().url("https://10.0.0.5/").is_ok());
    }

    #[tokio::test]
    async fn a_name_is_judged_by_the_addresses_it_resolves_to() {
        let s = Server::start(Duration::ZERO, |_, _| ok(b"hello")).await;
        let url = format!("https://localhost:{}/", s.port);
        assert_eq!(client(Addresses::Any, &s).get(&url, 100).await.unwrap(), b"hello");
        let e = client(Addresses::Public, &s).get(&url, 100).await.unwrap_err();
        assert!(matches!(&e, Failure::Exchange(why) if why.contains("localhost has no public address")), "{e}");
        assert_eq!(s.asked(), 1);
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        let s = Server::start(Duration::ZERO, |path, _| match path {
            "/there" => ok(b"there"),
            _ => b"HTTP/1.1 302 Found\r\nlocation: /there\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
        })
        .await;
        assert_eq!(client(Addresses::Any, &s).get(&format!("https://localhost:{}/here", s.port), 100).await, Err(Failure::Status(302)));
        assert_eq!(s.asked(), 1);
    }

    #[tokio::test]
    async fn an_answer_is_read_up_to_the_cap_whether_or_not_it_says_how_long_it_is() {
        let s = Server::start(Duration::ZERO, |path, _| {
            let body = vec![b'x'; if path.contains("over") { 1001 } else { 1000 }];
            match path.contains("unsaid") {
                true => [b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n".as_slice(), &body].concat(),
                false => ok(&body),
            }
        })
        .await;
        let c = client(Addresses::Any, &s);
        let url = |p: &str| format!("https://localhost:{}/{p}", s.port);
        assert_eq!(c.get(&url("said"), 1000).await.unwrap().len(), 1000);
        assert_eq!(c.get(&url("unsaid"), 1000).await.unwrap().len(), 1000);
        assert_eq!(c.get(&url("said-over"), 1000).await, Err(Failure::TooLong(1000)));
        assert_eq!(c.post(&url("unsaid-over"), "text/plain", "x".into(), 1000).await, Err(Failure::TooLong(1000)));
    }

    #[tokio::test]
    async fn one_destination_does_not_take_every_place() {
        let p = Places::new(3, 2, 1);
        let now = Duration::from_millis(20);
        let a = p.take("a", now).await.unwrap();
        let _b = p.take("a", now).await.unwrap();
        assert!(p.take("a", now).await.is_none(), "a has its two");
        let c = p.take("b", now).await.unwrap();
        assert!(p.take("c", now).await.is_none(), "three in all");
        drop(c);
        let _d = p.take("c", now).await.unwrap();
        // one may wait; the next is turned away at once
        let waits = p.take("a", SOON);
        tokio::pin!(waits);
        assert!(futures_util::poll!(&mut waits).is_pending());
        let started = std::time::Instant::now();
        assert!(p.take("a", SOON).await.is_none());
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(a);
        assert!(waits.await.is_some());
        assert!(p.of.lock().unwrap().len() <= 3);
        assert_eq!(destination("https://Example.com/x"), "example.com:443");
    }
}
