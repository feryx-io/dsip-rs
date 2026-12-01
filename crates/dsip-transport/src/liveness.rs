//! Connection liveness: when to ping an idle connection, and when one that stays silent is dead.
//!
//! Spec: §13.2 (idle connections are kept alive with WebSocket Ping/Pong; RECOMMENDED a client Ping after 30 s of
//! inactivity; a relay SHOULD send a Ping of its own after 30 s without a frame from a client and SHOULD close a
//! connection from which nothing arrived for 90 s, its binding ending with it; a client SHOULD treat 90 s of silence
//! as loss), W§5.1 (a relay or mailbox that wakes MUST ping and close so: W-Ping, W-Silent). DSIP spec-gap 195.
//!
//! A connection whose far end vanished without closing it (a phone that lost its network, a computer put to sleep, a
//! NAT that forgot the flow) stays open for ever unless someone looks: a relay or a mailbox then keeps a binding for a
//! device that is gone, delivers to nothing, and never wakes it (W§5.1: no wake while bound). [`Liveness`] is the
//! clock both sides run. The service pings because a browser cannot (its WebSocket answers a Ping and offers no way
//! to send one): it stays connected by answering.

use std::time::Duration;

use tokio::time::Instant;

use crate::{DEAD_AFTER_S, PING_IDLE_S};

/// How long a connection may be silent. Spec: §13.2
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LivenessConfig {
    /// Silence after which a Ping is sent.
    pub ping_after: Duration,
    /// Silence after which the connection is dead.
    pub dead_after: Duration,
}

impl Default for LivenessConfig {
    /// §13.2's numbers: [`PING_IDLE_S`] and [`DEAD_AFTER_S`].
    fn default() -> LivenessConfig {
        LivenessConfig { ping_after: Duration::from_secs(PING_IDLE_S), dead_after: Duration::from_secs(DEAD_AFTER_S) }
    }
}

/// What is due on a connection now ([`Liveness::due`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Nothing yet.
    Nothing,
    /// Send a Ping: it has been silent for [`LivenessConfig::ping_after`].
    Ping,
    /// Close it: nothing came for [`LivenessConfig::dead_after`], not even a Pong.
    Dead,
}

/// One connection's liveness clock: told of every frame that arrives ([`Liveness::heard`]), it says when to look
/// again ([`Liveness::wait`]) and what is due then ([`Liveness::due`]). Spec: §13.2
#[derive(Debug, Clone)]
pub struct Liveness {
    cfg: LivenessConfig,
    heard: Instant,
    /// When a Ping was last sent, or anything else that asks for no more Pings until then plus `ping_after`.
    pinged: Instant,
}

impl Liveness {
    /// A connection heard from now.
    pub fn new(cfg: LivenessConfig) -> Liveness {
        let now = Instant::now();
        Liveness { cfg, heard: now, pinged: now }
    }

    /// A frame arrived, of any kind (a Pong too): the far end is there.
    pub fn heard(&mut self) {
        self.heard = Instant::now();
        self.pinged = self.heard;
    }

    /// A Ping was sent: the next one is due `ping_after` from now.
    pub fn pinged(&mut self) {
        self.pinged = Instant::now();
    }

    /// How long until something may be due.
    pub fn wait(&self) -> Duration {
        let now = Instant::now();
        let ping = (self.pinged + self.cfg.ping_after).saturating_duration_since(now);
        let dead = (self.heard + self.cfg.dead_after).saturating_duration_since(now);
        ping.min(dead)
    }

    /// What is due now. A [`Due::Ping`] is to be sent and told with [`Liveness::pinged`].
    pub fn due(&self) -> Due {
        if self.heard.elapsed() >= self.cfg.dead_after {
            Due::Dead
        } else if self.pinged.elapsed() >= self.cfg.ping_after {
            Due::Ping
        } else {
            Due::Nothing
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(ping_ms: u64, dead_ms: u64) -> LivenessConfig {
        LivenessConfig { ping_after: Duration::from_millis(ping_ms), dead_after: Duration::from_millis(dead_ms) }
    }

    #[test]
    fn the_spec_numbers_are_the_default() {
        assert_eq!(LivenessConfig::default(), LivenessConfig { ping_after: Duration::from_secs(30), dead_after: Duration::from_secs(90) });
    }

    #[test]
    fn a_silent_connection_is_pinged_then_dead_and_one_heard_from_is_neither() {
        let mut l = Liveness::new(cfg(40, 120));
        assert_eq!(l.due(), Due::Nothing);
        assert!(l.wait() <= Duration::from_millis(40));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(l.due(), Due::Ping);
        l.pinged();
        assert_eq!(l.due(), Due::Nothing, "one Ping, then the next after ping_after");
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(l.due(), Due::Ping);
        l.pinged();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(l.due(), Due::Dead, "nothing came for dead_after, Pings or not");

        l.heard();
        assert_eq!(l.due(), Due::Nothing, "a frame of any kind: alive again");
        assert!(l.wait() > Duration::from_millis(20));
    }
}
