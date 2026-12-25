//! What one sender, one address and one identity may take of a service that devices bind to, a relay or a mailbox: how
//! fast a device may send, how many connections are open at once. A normal client meets none of these.
//!
//! Spec: §13.2 (`rate_limit` in the relay's `hello`: the relay enforces it, "MAY apply stricter limits per identity", and
//! answers what it refuses, `transport.rate-limited`), M§14.3 (a mailbox and a hub limit each sending identity). How the
//! limits are counted is these services' choice (Impl lines below).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::time::Instant;

/// How much a bound device may send, advertised in the relay's `hello` as `rate_limit`.
///
/// Spec: §13.2. Impl: each limit is a bucket that holds one minute's worth and fills at the advertised rate, so that a
/// burst (the candidates of a call, a group call, everything a device says when it comes back) passes at once, and a
/// device that sends steadily gets the advertised rate. Every frame after the first `hello` counts as an envelope before
/// it is verified, whatever it turns out to be; the `hello` that binds counts too, once it is verified and names its
/// device. An `invite` counts as one once it is verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimits {
    /// Envelopes a minute from one device; 0: no limit, and none is advertised.
    pub envelopes_per_minute: u32,
    /// `invite`s a minute from one device; 0: no limit, and none is advertised.
    pub invites_per_minute: u32,
    /// How many devices' worth of either all the devices of one identity may send together; 0: no such limit.
    pub identity_factor: u32,
}

impl Default for RateLimits {
    fn default() -> RateLimits {
        RateLimits { envelopes_per_minute: 600, invites_per_minute: 30, identity_factor: 4 }
    }
}

impl RateLimits {
    /// The `rate_limit` capability: the limits that are on; `None` when neither is.
    ///
    /// Spec: §13.2 (every capability but `max_envelope_bytes` is optional).
    pub fn advertised(&self) -> Option<Value> {
        let on: serde_json::Map<String, Value> = [("envelopes_per_minute", self.envelopes_per_minute), ("invites_per_minute", self.invites_per_minute)]
            .into_iter()
            .filter(|(_, n)| *n > 0)
            .map(|(k, n)| (k.to_string(), json!(n)))
            .collect();
        (!on.is_empty()).then_some(Value::Object(on))
    }
}

/// How many connections may be open at once. In each, 0 turns the limit off.
///
/// Spec: none (infrastructure).
/// Impl: an address is an IPv4 address or an IPv6 /64, since one host picks freely within a /64. Only a public address
/// counts by itself. Behind a loopback, private, shared (100.64/10) or link-local one there may be a proxy or a container
/// host with every client behind it, so those are bounded by [`ConnectionLimits::total`] alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Connections of any kind, in all.
    pub total: usize,
    /// Connections from one address that have not bound a device: in the TLS handshake, before their `hello`, or asking
    /// for a file.
    pub unbound_per_address: usize,
    /// Bound connections from one address. Many people share the address of a carrier's NAT.
    pub bound_per_address: usize,
    /// Devices bound at once for one identity.
    pub devices_per_identity: usize,
}

impl Default for ConnectionLimits {
    fn default() -> ConnectionLimits {
        ConnectionLimits { total: 20_000, unbound_per_address: 256, bound_per_address: 2_000, devices_per_identity: 256 }
    }
}

/// The time a [`RateLimits`] is given for.
const MINUTE: Duration = Duration::from_secs(60);

/// A limit of so many a minute, as what is used of it: nothing at first, and it drains at the limit's rate.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    used: f64,
    at: Instant,
}

impl Bucket {
    fn new(now: Instant) -> Bucket {
        Bucket { used: 0.0, at: now }
    }

    /// Seconds until one more fits under `per_minute`; 0: now. A limit of 0 is none.
    fn wait(&mut self, per_minute: u32, now: Instant) -> i64 {
        self.wait_in(per_minute, MINUTE, now)
    }

    /// As [`Bucket::wait`], for a limit of so many in `period`.
    fn wait_in(&mut self, limit: u32, period: Duration, now: Instant) -> i64 {
        if limit == 0 {
            return 0;
        }
        let (limit, period) = (f64::from(limit), period.as_secs_f64());
        self.used = (self.used - now.saturating_duration_since(self.at).as_secs_f64() * limit / period).max(0.0);
        self.at = now;
        let over = self.used + 1.0 - limit;
        if over <= 1e-6 { 0 } else { ((over * period / limit).ceil() as i64).max(1) }
    }
}

/// What a device, or an identity, has used.
#[derive(Debug, Clone, Copy)]
struct Used {
    envelopes: Bucket,
    invites: Bucket,
    refused: Bucket,
    last: Instant,
}

impl Used {
    fn new(now: Instant) -> Used {
        Used { envelopes: Bucket::new(now), invites: Bucket::new(now), refused: Bucket::new(now), last: now }
    }
}

/// Whether a frame may be looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rate {
    /// Within the limits, and counted.
    Within,
    /// Over: it is refused, and may be sent again in so many seconds.
    Over(i64),
    /// Over, and so far that the connection is closed.
    FarOver,
}

/// What every device and identity has sent lately. The clock is an argument.
#[derive(Debug)]
pub struct Rates {
    limits: RateLimits,
    devices: HashMap<String, Used>,
    identities: HashMap<String, Used>,
    /// What has a limit of its own ([`Rates::one_more`]): what it has used, and when all of it has drained.
    others: HashMap<String, (Bucket, Instant)>,
    swept: Instant,
}

impl Rates {
    /// Nobody has sent anything yet.
    pub fn new(limits: RateLimits, now: Instant) -> Rates {
        Rates { limits, devices: HashMap::new(), identities: HashMap::new(), others: HashMap::new(), swept: now }
    }

    /// The limits.
    pub fn limits(&self) -> RateLimits {
        self.limits
    }

    /// How many refusals a minute a device is answered. Impl: a quarter of what it may send, and at least 10; each costs
    /// the relay a signature, so one that goes on past them is closed.
    fn answered(&self) -> u32 {
        (self.limits.envelopes_per_minute / 4).max(10)
    }

    /// A frame came from `device`, bound for `identity`.
    pub fn envelope(&mut self, device: &str, identity: &str, now: Instant) -> Rate {
        let per_minute = self.limits.envelopes_per_minute;
        let wait = self.take(device, identity, per_minute, |u| &mut u.envelopes, now);
        if wait == 0 {
            return Rate::Within;
        }
        let answered = self.answered();
        let refused = &mut self.devices.entry(device.to_string()).or_insert_with(|| Used::new(now)).refused;
        if refused.wait(answered, now) > 0 {
            return Rate::FarOver;
        }
        refused.used += 1.0;
        Rate::Over(wait)
    }

    /// A verified `invite` came from `device`: 0 when it may be routed, else seconds until one may. What is refused here
    /// was an envelope within that limit, which bounds the refusals.
    pub fn invite(&mut self, device: &str, identity: &str, now: Instant) -> i64 {
        self.take(device, identity, self.limits.invites_per_minute, |u| &mut u.invites, now)
    }

    /// One more under a limit of its own, `limit` in `period` for `key`: 0 when it fits, and it is counted then, else the
    /// seconds until it does. As with the others, all of it may come at once. A limit of 0 is none.
    pub fn one_more(&mut self, key: &str, limit: u32, period: Duration, now: Instant) -> i64 {
        self.sweep(now);
        if limit == 0 {
            return 0;
        }
        let (bucket, drained) = self.others.entry(key.to_string()).or_insert_with(|| (Bucket::new(now), now));
        let wait = bucket.wait_in(limit, period, now);
        if wait == 0 {
            bucket.used += 1.0;
            *drained = now + period;
        }
        wait
    }

    /// One more in a bucket of the device and in the same one of its identity, or in neither.
    fn take(&mut self, device: &str, identity: &str, per_minute: u32, of: fn(&mut Used) -> &mut Bucket, now: Instant) -> i64 {
        self.sweep(now);
        if per_minute == 0 {
            return 0;
        }
        let d = self.devices.entry(device.to_string()).or_insert_with(|| Used::new(now));
        let i = self.identities.entry(identity.to_string()).or_insert_with(|| Used::new(now));
        (d.last, i.last) = (now, now);
        let (d, i) = (of(d), of(i));
        let wait = d.wait(per_minute, now).max(i.wait(per_minute.saturating_mul(self.limits.identity_factor), now));
        if wait == 0 {
            d.used += 1.0;
            i.used += 1.0;
        }
        wait
    }

    /// Once a minute, forget who has sent nothing for a minute: all of it has drained by then.
    fn sweep(&mut self, now: Instant) {
        if now.saturating_duration_since(self.swept) < MINUTE {
            return;
        }
        self.swept = now;
        for of in [&mut self.devices, &mut self.identities] {
            of.retain(|_, u| now.saturating_duration_since(u.last) < MINUTE);
        }
        self.others.retain(|_, (_, drained)| *drained > now);
    }
}

/// The address a connection counts under; `None` for one that says nothing of who is behind it ([`ConnectionLimits`]).
fn counted_as(ip: IpAddr) -> Option<IpAddr> {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let [x, y, ..] = a.octets();
            let shared = x == 100 && (64..128).contains(&y);
            (!(a.is_loopback() || a.is_private() || a.is_link_local() || a.is_unspecified() || shared)).then_some(IpAddr::V4(a))
        }
        IpAddr::V6(a) => {
            let first = a.segments()[0];
            let local = first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80;
            (!(a.is_loopback() || a.is_unspecified() || local)).then(|| IpAddr::V6((u128::from(a) >> 64 << 64).into()))
        }
    }
}

/// The connections open now.
#[derive(Debug, Default)]
struct Open {
    total: usize,
    unbound: HashMap<IpAddr, usize>,
    bound: HashMap<IpAddr, usize>,
    /// Refused so far, by which limit.
    refused: BTreeMap<&'static str, u64>,
    /// When the log last said that connections are being refused.
    said: Option<Instant>,
}

impl Open {
    fn refuse(&mut self, limit: &'static str) -> &'static str {
        *self.refused.entry(limit).or_default() += 1;
        if self.said.is_none_or(|t| t.elapsed() >= MINUTE) {
            self.said = Some(Instant::now());
            tracing::warn!("connections are refused: {limit} is reached ({} open; at most one such line a minute)", self.total);
        }
        limit
    }
}

fn one_less(of: &mut HashMap<IpAddr, usize>, ip: IpAddr) {
    if let Some(n) = of.get_mut(&ip) {
        *n -= 1;
        if *n == 0 {
            of.remove(&ip);
        }
    }
}

/// Counts the connections against [`ConnectionLimits`]. Clones share the count.
#[derive(Debug, Clone)]
pub struct Connections {
    limits: ConnectionLimits,
    open: Arc<Mutex<Open>>,
}

impl Connections {
    /// None is open.
    pub fn new(limits: ConnectionLimits) -> Connections {
        Connections { limits, open: Arc::default() }
    }

    /// The limits.
    pub fn limits(&self) -> ConnectionLimits {
        self.limits
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Open now, and refused so far by which limit.
    pub fn count(&self) -> (usize, BTreeMap<&'static str, u64>) {
        let open = self.open();
        (open.total, open.refused.clone())
    }

    /// A connection from `ip` (`None`: not over the network) is there: its place, or the limit that leaves it none.
    pub fn enter(&self, ip: Option<IpAddr>) -> Result<Place, &'static str> {
        let ip = ip.and_then(counted_as);
        let mut open = self.open();
        if self.limits.total > 0 && open.total >= self.limits.total {
            return Err(open.refuse("max_connections"));
        }
        if let Some(ip) = ip {
            let unbound = open.unbound.get(&ip).copied().unwrap_or(0);
            if self.limits.unbound_per_address > 0 && unbound >= self.limits.unbound_per_address {
                return Err(open.refuse("max_unbound_per_address"));
            }
            open.unbound.insert(ip, unbound + 1);
        }
        open.total += 1;
        Ok(Place { of: self.clone(), ip, bound: false })
    }

    /// Whether an identity with `devices` others bound may bind one more; it is counted as refused when not.
    pub fn one_more_device(&self, devices: usize) -> Result<(), &'static str> {
        if self.limits.devices_per_identity > 0 && devices >= self.limits.devices_per_identity {
            return Err(self.open().refuse("max_devices_per_identity"));
        }
        Ok(())
    }
}

/// A connection's place among those open: given up when it is dropped.
#[derive(Debug)]
pub struct Place {
    of: Connections,
    ip: Option<IpAddr>,
    bound: bool,
}

impl Place {
    /// The connection binds a device: it counts among its address's bound ones, if there is room.
    pub fn bind(&mut self) -> Result<(), &'static str> {
        if let (false, Some(ip)) = (self.bound, self.ip) {
            let mut open = self.of.open();
            let bound = open.bound.get(&ip).copied().unwrap_or(0);
            if self.of.limits.bound_per_address > 0 && bound >= self.of.limits.bound_per_address {
                return Err(open.refuse("max_bound_per_address"));
            }
            open.bound.insert(ip, bound + 1);
            one_less(&mut open.unbound, ip);
        }
        self.bound = true;
        Ok(())
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self.of.open();
        open.total -= 1;
        if let Some(ip) = self.ip {
            one_less(if self.bound { &mut open.bound } else { &mut open.unbound }, ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rates(envelopes_per_minute: u32, invites_per_minute: u32, identity_factor: u32) -> (Rates, Instant) {
        let now = Instant::now();
        (Rates::new(RateLimits { envelopes_per_minute, invites_per_minute, identity_factor }, now), now)
    }

    #[test]
    fn a_minutes_worth_passes_at_once_and_then_the_rate() {
        let (mut r, t) = rates(60, 30, 0);
        for _ in 0..60 {
            assert_eq!(r.envelope("d", "i", t), Rate::Within);
        }
        assert_eq!(r.envelope("d", "i", t), Rate::Over(1));
        assert_eq!(r.envelope("d", "i", t + Duration::from_secs(1)), Rate::Within, "one a second comes back");
        assert_eq!(r.envelope("d", "i", t + Duration::from_secs(1)), Rate::Over(1));
        assert_eq!(r.envelope("other", "other", t), Rate::Within, "another device is not concerned");
        let later = t + Duration::from_secs(3600);
        for _ in 0..60 {
            assert_eq!(r.envelope("d", "i", later), Rate::Within);
        }
        assert_eq!(r.envelope("d", "i", later), Rate::Over(1), "an hour of silence saves up no more than a minute's worth");
    }

    #[test]
    fn invites_have_their_own_limit() {
        let (mut r, t) = rates(600, 2, 0);
        assert_eq!((r.invite("d", "i", t), r.invite("d", "i", t)), (0, 0));
        assert_eq!(r.invite("d", "i", t), 30, "two a minute: the next in thirty seconds");
        assert_eq!(r.envelope("d", "i", t), Rate::Within);
        assert_eq!(r.invite("d", "i", t + Duration::from_secs(30)), 0);
    }

    #[test]
    fn an_identitys_devices_share_a_limit_and_one_that_is_refused_takes_nothing_of_it() {
        let (mut r, t) = rates(10, 10, 2);
        for d in ["a", "b"] {
            for _ in 0..10 {
                assert_eq!(r.envelope(d, "i", t), Rate::Within);
            }
        }
        assert_eq!(r.envelope("c", "i", t), Rate::Over(3), "twenty a minute between them");
        assert_eq!(r.envelope("c", "j", t), Rate::Within, "the device itself had sent nothing");
    }

    #[test]
    fn one_that_goes_on_far_beyond_is_closed() {
        let (mut r, t) = rates(100, 30, 4);
        let all: Vec<Rate> = (0..200).map(|_| r.envelope("d", "i", t)).collect();
        assert!(all[..100].iter().all(|x| *x == Rate::Within));
        assert!(all[100..125].iter().all(|x| *x == Rate::Over(1)), "a quarter as many refusals are answered");
        assert!(all[125..].iter().all(|x| *x == Rate::FarOver));
    }

    #[test]
    fn a_limit_of_zero_is_none_and_is_not_advertised() {
        let (mut r, t) = rates(0, 0, 4);
        assert!((0..10_000).all(|_| r.envelope("d", "i", t) == Rate::Within && r.invite("d", "i", t) == 0));
        assert_eq!(r.limits().advertised(), None);
        let one = RateLimits { invites_per_minute: 0, ..RateLimits::default() };
        assert_eq!(one.advertised(), Some(json!({"envelopes_per_minute": 600})));
    }

    #[test]
    fn who_has_sent_nothing_for_a_minute_is_forgotten() {
        let (mut r, t) = rates(600, 30, 4);
        for i in 0..100 {
            r.envelope(&format!("d{i}"), &format!("i{i}"), t);
        }
        r.envelope("d", "i", t + Duration::from_secs(61));
        assert_eq!((r.devices.len(), r.identities.len()), (1, 1));
    }

    #[test]
    fn what_has_a_limit_of_its_own_is_counted_by_itself_and_forgotten_when_it_has_drained() {
        let (mut r, t) = rates(1, 1, 1);
        let hour = Duration::from_secs(3600);
        assert_eq!([(); 3].map(|()| r.one_more("a", 2, hour, t)), [0, 0, 1800], "two an hour: the next in half of one");
        assert_eq!((r.one_more("b", 2, hour, t), r.one_more("a", 0, hour, t)), (0, 0));
        assert_eq!(r.one_more("a", 2, hour, t + hour / 2), 0);
        r.one_more("c", 1, MINUTE, t + hour);
        assert_eq!(r.others.len(), 2, "b's has drained, a's has not");
    }

    #[test]
    fn an_address_is_an_ipv4_address_or_an_ipv6_64_and_only_a_public_one_counts() {
        let c = |s: &str| counted_as(s.parse().unwrap()).map(|a| a.to_string());
        assert_eq!(c("203.0.113.9").as_deref(), Some("203.0.113.9"));
        assert_eq!(c("::ffff:203.0.113.9").as_deref(), Some("203.0.113.9"));
        assert_eq!(c("2001:db8:1:2:3::4").as_deref(), Some("2001:db8:1:2::"));
        for local in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "10.1.2.3", "172.17.0.1", "192.168.1.1", "169.254.1.1", "100.64.0.1", "fd00::1", "fe80::1", "::"] {
            assert_eq!(c(local), None, "{local}");
        }
        assert!(c("100.128.0.1").is_some() && c("172.32.0.1").is_some());
    }

    #[test]
    fn connections_count_by_address_unbound_and_bound_apart() {
        let limits = ConnectionLimits { total: 6, unbound_per_address: 2, bound_per_address: 1, devices_per_identity: 1 };
        let all = Connections::new(limits);
        let ip = |s: &str| Some(s.parse().unwrap());
        let (mut a, mut b) = (all.enter(ip("203.0.113.9")).unwrap(), all.enter(ip("::ffff:203.0.113.9")).unwrap());
        assert_eq!(all.enter(ip("203.0.113.9")).unwrap_err(), "max_unbound_per_address");
        a.bind().unwrap();
        assert_eq!(b.bind().unwrap_err(), "max_bound_per_address");
        let _c = all.enter(ip("203.0.113.9")).expect("a bound one is not among the unbound");
        drop(a);
        b.bind().expect("the bound one is gone");
        let _private: Vec<Place> = (0..4).map(|_| all.enter(ip("192.168.1.1")).unwrap()).collect();
        assert_eq!(all.enter(None).unwrap_err(), "max_connections");
        assert_eq!(all.count(), (6, BTreeMap::from([("max_bound_per_address", 1), ("max_connections", 1), ("max_unbound_per_address", 1)])));
        assert_eq!((all.one_more_device(0), all.one_more_device(1)), (Ok(()), Err("max_devices_per_identity")));
        drop((b, _c, _private));
        let open = all.open();
        assert!(open.total == 0 && open.unbound.is_empty() && open.bound.is_empty());
    }

    #[test]
    fn a_connection_limit_of_zero_is_none() {
        let all = Connections::new(ConnectionLimits { total: 0, unbound_per_address: 0, bound_per_address: 0, devices_per_identity: 0 });
        let mut places: Vec<Place> = (0..500).map(|_| all.enter(Some("203.0.113.9".parse().unwrap())).unwrap()).collect();
        assert!(places.iter_mut().all(|p| p.bind().is_ok()));
        assert!(all.one_more_device(1_000_000).is_ok());
    }
}
