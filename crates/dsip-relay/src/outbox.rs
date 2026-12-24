//! What waits to be written to one bound device, counted in bytes.
//!
//! Spec: §13.2 (an envelope handed to a live connection is delivered or the connection fails), §13.3 (what is held for a
//! device goes to it when it binds). How much may wait is this relay's choice
//! ([`crate::RelayConfig::send_queue_bytes`]).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use dsip_session::fork::Queued;
use tokio::sync::Notify;

/// The bytes that came out of the store for a device that bound and are not written to it yet, by the identity that sent
/// them. They still count as held, for everyone and for their sender, so that a device which binds and does not read
/// makes no room in the store. Clones share the count.
#[derive(Debug, Clone, Default)]
pub(crate) struct Unsent(Arc<Mutex<BTreeMap<String, usize>>>);

impl Unsent {
    fn with<T>(&self, f: impl FnOnce(&mut BTreeMap<String, usize>) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Of every sender together.
    pub(crate) fn total(&self) -> usize {
        self.with(|m| m.values().sum())
    }

    /// Of `identity`.
    pub(crate) fn of(&self, identity: &str) -> usize {
        self.with(|m| m.get(identity).copied().unwrap_or(0))
    }
}

/// An envelope that was held for a device and is on its way to it: what it takes to hold it again.
#[derive(Debug, Clone)]
pub(crate) struct Stored {
    /// The recipient whose queue it was in.
    pub(crate) to: String,
    /// Its place there.
    pub(crate) queued: Queued,
    /// The identity that sent it.
    pub(crate) identity: String,
}

#[derive(Debug)]
enum Counted {
    /// In its device's bound.
    Live(Arc<AtomicUsize>),
    /// In the store's budget.
    Stored(Unsent, Box<Stored>),
}

/// A frame waiting to be written. It counts until it is dropped: written, or gone with its connection.
#[derive(Debug)]
pub(crate) struct Waiting {
    /// The frame.
    pub(crate) frame: String,
    counted: Counted,
}

impl Waiting {
    /// For a frame that was held: what it takes to hold it again.
    pub(crate) fn stored(&self) -> Option<&Stored> {
        match &self.counted {
            Counted::Live(_) => None,
            Counted::Stored(_, s) => Some(s),
        }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let len = self.frame.len();
        match &self.counted {
            Counted::Live(n) => {
                n.fetch_sub(len, Ordering::Relaxed);
            }
            Counted::Stored(unsent, s) => unsent.with(|m| {
                if let Some(n) = m.get_mut(&s.identity) {
                    *n -= len;
                    if *n == 0 {
                        m.remove(&s.identity);
                    }
                }
            }),
        }
    }
}

/// How far a connection's end has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// It takes frames.
    Open,
    /// It writes what waits and takes no more.
    Drains,
    /// It is over.
    Over,
}

#[derive(Debug)]
struct Shared {
    waiting: Mutex<(VecDeque<Waiting>, End)>,
    /// There is something to look at.
    changed: Notify,
    /// The connection is to end now, whatever it is writing.
    over: Notify,
}

impl Shared {
    fn waiting(&self) -> MutexGuard<'_, (VecDeque<Waiting>, End)> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn end(&self) -> Vec<Waiting> {
        let left = {
            let mut w = self.waiting();
            w.1 = End::Over;
            w.0.drain(..).collect()
        };
        self.over.notify_one();
        self.changed.notify_one();
        left
    }
}

/// The sending end of a bound connection. Dropping it lets the connection write what waits, and close.
#[derive(Debug)]
pub(crate) struct Outbox {
    /// Which binding this is: a device's later connection has another.
    pub(crate) binding: u64,
    shared: Arc<Shared>,
    live: Arc<AtomicUsize>,
}

/// The connection's end of an [`Outbox`]. Dropping it ends the outbox too.
#[derive(Debug)]
pub(crate) struct Outgoing {
    shared: Arc<Shared>,
}

impl Outbox {
    pub(crate) fn new(binding: u64) -> (Outbox, Outgoing) {
        let shared = Arc::new(Shared { waiting: Mutex::new((VecDeque::new(), End::Open)), changed: Notify::new(), over: Notify::new() });
        (Outbox { binding, shared: shared.clone(), live: Arc::default() }, Outgoing { shared })
    }

    /// Bytes waiting that count in the device's bound.
    pub(crate) fn waiting(&self) -> usize {
        self.live.load(Ordering::Relaxed)
    }

    /// Whether the connection is there and `len` more bytes may wait for it under `bound` (0: any). One frame always may,
    /// however small the bound.
    pub(crate) fn takes(&self, len: usize, bound: usize) -> bool {
        let waiting = self.waiting();
        self.shared.waiting().1 == End::Open && (bound == 0 || waiting == 0 || waiting + len <= bound)
    }

    fn push(&self, frame: String, counted: Counted) {
        let w = Waiting { frame, counted };
        let mut waiting = self.shared.waiting();
        if waiting.1 == End::Open {
            waiting.0.push_back(w);
        }
        drop(waiting);
        self.shared.changed.notify_one();
    }

    /// Hand `frame` to the connection.
    pub(crate) fn send(&self, frame: String) {
        self.live.fetch_add(frame.len(), Ordering::Relaxed);
        self.push(frame, Counted::Live(self.live.clone()));
    }

    /// Hand over a frame that was held for the device: it counts in `unsent` and not in the device's bound, so that
    /// whatever was held fits.
    pub(crate) fn send_stored(&self, frame: String, stored: Stored, unsent: &Unsent) {
        unsent.with(|m| *m.entry(stored.identity.clone()).or_default() += frame.len());
        self.push(frame, Counted::Stored(unsent.clone(), Box::new(stored)));
    }

    /// Close the connection now: what waited, unwritten.
    pub(crate) fn close(self) -> Vec<Waiting> {
        self.shared.end()
    }
}

impl Drop for Outbox {
    fn drop(&mut self) {
        let mut w = self.shared.waiting();
        if w.1 == End::Open {
            w.1 = End::Drains;
        }
        drop(w);
        self.shared.changed.notify_one();
    }
}

impl Outgoing {
    /// The next frame to write; `None` when the connection is to close.
    pub(crate) async fn next(&self) -> Option<Waiting> {
        loop {
            {
                let mut w = self.shared.waiting();
                if let Some(next) = w.0.pop_front() {
                    return Some(next);
                }
                if w.1 != End::Open {
                    return None;
                }
            }
            self.shared.changed.notified().await;
        }
    }

    /// Resolves when the connection is to end whatever it is writing.
    pub(crate) async fn over(&self) {
        self.shared.over.notified().await;
    }

    /// Take no more: what waited, unwritten.
    pub(crate) fn end(&self) -> Vec<Waiting> {
        self.shared.end()
    }
}

impl Drop for Outgoing {
    fn drop(&mut self) {
        self.shared.end();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(identity: &str) -> Stored {
        let message = serde_json::json!({"type": "introduction", "id": "x", "from": identity});
        let queued = Queued { message: dsip_session::Message::from_payload(&message).unwrap(), deadline: 0, arrival: 1 };
        Stored { to: "bob".into(), queued, identity: identity.into() }
    }

    #[tokio::test]
    async fn a_frame_counts_until_it_is_written_or_its_connection_is_gone() {
        let unsent = Unsent::default();
        let (out, end) = Outbox::new(1);
        assert!(out.takes(1_000, 10), "one frame, whatever the bound");
        out.send("12345".into());
        out.send("678".into());
        assert_eq!(out.waiting(), 8);
        assert!(out.takes(2, 10) && !out.takes(3, 10) && out.takes(3, 0));
        let first = end.next().await.unwrap();
        assert_eq!(out.waiting(), 8, "being written is waiting");
        drop(first);
        assert_eq!(out.waiting(), 3);
        out.send_stored("a long frame".into(), stored("alice"), &unsent);
        out.send_stored("x".into(), stored("carol"), &unsent);
        assert_eq!((out.waiting(), unsent.total(), unsent.of("alice")), (3, 13, 12), "what was held is counted apart");
        drop(end);
        assert_eq!((out.waiting(), unsent.total(), unsent.of("alice")), (0, 0, 0));
        assert!(!out.takes(1, 0), "and nothing more is taken");
        out.send("more".into());
        assert_eq!(out.waiting(), 0);
    }

    #[tokio::test]
    async fn a_dropped_outbox_drains_and_a_closed_one_does_not() {
        let (out, end) = Outbox::new(1);
        out.send("last".into());
        drop(out);
        assert_eq!(end.next().await.unwrap().frame, "last");
        assert!(end.next().await.is_none());

        let (out, end) = Outbox::new(2);
        out.send("unwritten".into());
        assert_eq!(out.close().len(), 1);
        end.over().await;
        assert!(end.next().await.is_none());
    }
}
