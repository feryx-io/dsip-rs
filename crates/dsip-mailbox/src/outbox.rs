//! What waits to be written to one connection, counted in bytes.
//!
//! Spec: §13.2 (what is handed to a live connection is delivered or the connection fails). How much may wait is this
//! mailbox's choice ([`crate::MailboxConfig::send_queue_bytes`]).
//! Impl: a connection whose far end does not read is closed when more waits than that. Nothing is lost with it: what a
//! mailbox pushes is stored, and the device gets it when it syncs again (M§5.4).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::Notify;

/// How far a connection's end has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum End {
    /// It takes frames.
    #[default]
    Open,
    /// It writes what waits, and the answers to the frame being dealt with, takes no more and closes.
    Drains,
    /// It is over; what waited is gone.
    Over,
    /// As [`End::Over`], because too much waited.
    NotRead,
}

#[derive(Debug, Default)]
struct Waiting {
    frames: VecDeque<String>,
    /// Of the frames, and of the one being written.
    bytes: usize,
    end: End,
    /// A frame of the connection is being dealt with, and its answers are to come.
    answering: bool,
}

#[derive(Debug)]
struct Shared {
    waiting: Mutex<Waiting>,
    /// How many bytes may wait; 0: any number.
    bound: usize,
    changed: Notify,
    /// The connection is to end now, whatever it is writing.
    over: Notify,
}

impl Shared {
    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The sending end. Clones are the same connection's.
#[derive(Debug, Clone)]
pub(crate) struct Outbox(Arc<Shared>);

/// The connection's end of an [`Outbox`]. Dropping it ends the outbox.
#[derive(Debug)]
pub(crate) struct Outgoing(Arc<Shared>);

/// The outbox of one connection, for `bound` bytes.
pub(crate) fn outbox(bound: usize) -> (Outbox, Outgoing) {
    let shared = Arc::new(Shared { waiting: Mutex::default(), bound, changed: Notify::new(), over: Notify::new() });
    (Outbox(shared.clone()), Outgoing(shared))
}

impl Outbox {
    /// Hand `frame` to the connection. One frame may always wait, however small the bound; one more than may wait ends
    /// the connection.
    pub(crate) fn send(&self, frame: String) {
        let mut w = self.0.waiting();
        if w.end != End::Open {
            return;
        }
        if self.0.bound > 0 && w.bytes > 0 && w.bytes + frame.len() > self.0.bound {
            w.end = End::NotRead;
            w.frames.clear();
            drop(w);
            self.0.over.notify_one();
            return;
        }
        w.bytes += frame.len();
        w.frames.push_back(frame);
        drop(w);
        self.0.changed.notify_one();
    }

    /// A frame of the connection is dealt with from now until [`Outbox::answer`]: what ends the connection meanwhile, that
    /// frame itself perhaps (M§12.4), waits for its answers.
    pub(crate) fn answering(&self) {
        self.0.waiting().answering = true;
    }

    /// Hand over the answers to the frame dealt with.
    pub(crate) fn answer(&self, frames: Vec<String>) {
        {
            let mut w = self.0.waiting();
            w.answering = false;
            if w.end == End::Drains {
                w.bytes += frames.iter().map(String::len).sum::<usize>();
                w.frames.extend(frames);
                drop(w);
                self.0.changed.notify_one();
                return;
            }
        }
        for f in frames {
            self.send(f);
        }
    }

    /// End the connection once what waits is written.
    pub(crate) fn close(&self) {
        let mut w = self.0.waiting();
        if w.end == End::Open {
            w.end = End::Drains;
        }
        drop(w);
        self.0.changed.notify_one();
    }

    /// Whether the connection takes nothing more.
    pub(crate) fn is_closed(&self) -> bool {
        self.0.waiting().end != End::Open
    }

    /// Whether the connection was ended because its far end does not read.
    pub(crate) fn not_read(&self) -> bool {
        self.0.waiting().end == End::NotRead
    }

    /// Whether `other` is the same connection's.
    pub(crate) fn same(&self, other: &Outbox) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Bytes that wait.
    pub(crate) fn waiting(&self) -> usize {
        self.0.waiting().bytes
    }
}

impl Outgoing {
    /// The next frame to write; `None` when the connection is to close.
    pub(crate) async fn next(&self) -> Option<String> {
        loop {
            {
                let mut w = self.0.waiting();
                if let Some(frame) = w.frames.pop_front() {
                    return Some(frame);
                }
                if w.end != End::Open && !(w.end == End::Drains && w.answering) {
                    return None;
                }
            }
            self.0.changed.notified().await;
        }
    }

    /// A frame of `len` bytes from [`Outgoing::next`] is written.
    pub(crate) fn written(&self, len: usize) {
        let mut w = self.0.waiting();
        w.bytes = w.bytes.saturating_sub(len);
    }

    /// Resolves when the connection is to end because its far end does not read.
    pub(crate) async fn over(&self) {
        while self.0.waiting().end != End::NotRead {
            self.0.over.notified().await;
        }
    }
}

impl Drop for Outgoing {
    fn drop(&mut self) {
        let mut w = self.0.waiting();
        if w.end != End::NotRead {
            w.end = End::Over;
        }
        w.frames.clear();
        w.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_frame_waits_until_it_is_written_and_too_much_waiting_ends_the_connection() {
        let (out, end) = outbox(10);
        out.send("a frame longer than the bound".into());
        assert!(!out.is_closed(), "one frame may always wait");
        let f = end.next().await.unwrap();
        assert_eq!(out.waiting(), f.len(), "being written is waiting");
        end.written(f.len());
        out.send("12345".into());
        out.send("67890".into());
        assert_eq!((out.waiting(), out.is_closed()), (10, false));
        out.send("1".into());
        assert!(out.is_closed());
        end.over().await;
        assert!(end.next().await.is_none() && out.not_read(), "nothing more to write, and not an ordinary close");
    }

    #[tokio::test]
    async fn a_closed_one_writes_what_waits_first() {
        let (out, end) = outbox(0);
        out.send("last".into());
        out.close();
        out.send("too late".into());
        assert_eq!(end.next().await.as_deref(), Some("last"));
        assert_eq!(end.next().await, None);
        // the frame that ends its own connection is answered first
        let (out, end) = outbox(0);
        out.answering();
        out.close();
        assert!(tokio::time::timeout(std::time::Duration::from_millis(20), end.next()).await.is_err());
        out.answer(vec!["because".into()]);
        assert_eq!((end.next().await.as_deref(), end.next().await), (Some("because"), None));
        let (out, end) = outbox(0);
        assert!(out.same(&out.clone()));
        drop(end);
        assert!(out.is_closed());
    }
}
