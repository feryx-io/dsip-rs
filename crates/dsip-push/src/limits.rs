//! What the gateway does for one sender within a minute: sliding windows per handle, per platform token, per waker and
//! per address, and the address a request is counted as.
//!
//! Spec: W§5.3 ("it bounds wakes per handle and per waker, answering `transport.rate-limited` with `retry_after`"); the
//! values, and the bounds per token and per address, are this gateway's own.
//! Impl: anyone can make a wake key, a handle and a `did:dsip` waker, so the bounds on those do not hold a sender that makes
//! new ones. A platform token and a public address are not made at will, so they are counted too.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};

/// Keys one window follows at once.
const KEYS_MAX: usize = 200_000;

/// Requests within [`Limits::window_s`].
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Wakes for one handle in a window.
    pub per_handle: usize,
    /// Wakes for one platform token in a window, whichever of its handles they name. Impl: a device enrols a handle for
    /// each waker or for all, so twice [`Limits::per_handle`]'s: a relay's calls and a mailbox's messages.
    pub per_token: usize,
    /// Wakes from one waker in a window.
    pub per_waker: usize,
    /// Requests of any kind from one public address in a window. Impl: a relay and a mailbox on one host, each at
    /// [`Limits::per_waker`].
    pub per_address: usize,
    /// Of those, `wake-enrol` and `wake-revoke`. Impl: many devices share the address of a carrier's or an office's NAT.
    pub enrolments_per_address: usize,
    /// The window, seconds.
    pub window_s: i64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { per_handle: 30, per_token: 60, per_waker: 3000, per_address: 6000, enrolments_per_address: 300, window_s: 60 }
    }
}

/// `did:web` documents fetched for one address's requests in a window. Impl: a relay's or a mailbox's is reused for five
/// minutes.
pub(crate) const FETCHES_PER_ADDRESS: usize = 30;
/// Documents fetched in a window, for all senders together, for wakes whose registration does not hold: the sender is owed the
/// refusal that ends it (W§4.3), but not at the cost of the others.
pub(crate) const FETCHES_UNPROVEN: usize = 60;

/// What an address is counted as: an IPv4 address, or the /64 an IPv6 one is in. `None` for one that is not public: a proxy
/// on this host, or the operator's own services on a private network, whose senders cannot be told apart.
pub fn counted_as(ip: IpAddr) -> Option<IpAddr> {
    let ip = ip.to_canonical();
    if !dsip_transport::outbound::is_public(ip) {
        return None;
    }
    Some(match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(a) => {
            let s = a.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    })
}

/// A sliding window per key.
#[derive(Debug, Default)]
pub(crate) struct Window {
    log: HashMap<String, VecDeque<i64>>,
    swept: i64,
}

impl Window {
    /// Seconds until `key` is under `max` in the last `window_s`; `0` when it is now.
    pub(crate) fn wait(&mut self, key: &str, now: i64, max: usize, window_s: i64) -> i64 {
        let Some(q) = self.log.get_mut(key) else { return if max == 0 { window_s } else { 0 } };
        while q.front().is_some_and(|t| *t + window_s <= now) {
            q.pop_front();
        }
        if q.len() < max {
            return 0;
        }
        q.front().map_or(window_s, |t| (t + window_s - now).max(1))
    }

    /// Count one for `key`. Keys with nothing in the window are let go once a window. Impl: past [`KEYS_MAX`] a new key is
    /// not followed, and its requests count in the other windows alone.
    pub(crate) fn count(&mut self, key: &str, now: i64, window_s: i64) {
        if now >= self.swept + window_s || now < self.swept {
            self.log.retain(|_, q| q.back().is_some_and(|t| *t + window_s > now));
            self.swept = now;
        }
        if let Some(q) = self.log.get_mut(key) {
            q.push_back(now);
        } else if self.log.len() < KEYS_MAX {
            self.log.insert(key.to_string(), [now].into());
        }
    }

    /// [`Window::wait`], counting one when it is `0`.
    pub(crate) fn take(&mut self, key: &str, now: i64, max: usize, window_s: i64) -> i64 {
        let wait = self.wait(key, now, max, window_s);
        if wait == 0 {
            self.count(key, now, window_s);
        }
        wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_counts_and_frees() {
        let mut w = Window::default();
        assert_eq!(w.take("h", 100, 2, 60), 0);
        assert_eq!(w.take("h", 110, 2, 60), 0);
        assert_eq!(w.take("h", 120, 2, 60), 40);
        assert_eq!(w.take("other", 120, 2, 60), 0);
        assert_eq!(w.take("h", 160, 2, 60), 0);
        assert_eq!(w.take("later", 300, 2, 60), 0);
        assert_eq!(w.log.len(), 1, "what is past the window is let go");
        assert_eq!(w.take("none", 300, 0, 60), 60);
    }

    #[test]
    fn a_public_address_is_counted_and_a_private_one_is_not() {
        let counted = |ip: &str| counted_as(ip.parse().unwrap()).map(|a| a.to_string());
        assert_eq!(counted("1.1.1.1").as_deref(), Some("1.1.1.1"));
        assert_eq!(counted("::ffff:1.1.1.1").as_deref(), Some("1.1.1.1"));
        assert_eq!(counted("2600:1:2:3:4:5:6:7").as_deref(), Some("2600:1:2:3::"));
        for ip in ["127.0.0.1", "::1", "10.0.0.5", "::ffff:10.0.0.5", "fd00::1"] {
            assert_eq!(counted(ip), None, "{ip}");
        }
    }
}
