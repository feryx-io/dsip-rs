//! The testkit's own checks, each a small multi-party scenario run in-process: a call answered and hung up, a forked
//! call answered on one device while the other stops ringing, a call to an identity never seen, and a device that
//! binds again on a second connection.
//!
//! Spec: §12.4 (invite, answer, bye), §12.7 (forking to every bound device; the losing legs are cancelled), §13.2
//! (a new `hello` from a bound device replaces its connection, `transport.replaced`), §13.3 (an identity never seen is refused `transport.unknown-recipient`).

use dsip_session::SessionState;
use dsip_testkit::Network;
use dsip_transport::agent::AgentEvent;
use dsip_transport::{CallCommand, CallEvent};

fn ringing(e: &AgentEvent) -> Option<String> {
    match e {
        AgentEvent::Call(CallEvent::Ringing { session }) => Some(session.clone()),
        _ => None,
    }
}

#[tokio::test]
async fn a_call_is_answered_and_hung_up() {
    let net = Network::new();
    let mut alice = net.device("Alice").await;
    let mut bob = net.device("Bob").await;

    let sid = alice.call(&bob.identity()).await;
    assert_eq!(bob.expect("ringing", ringing).await, sid);
    bob.command(CallCommand::Accept { session: sid.clone() }).await;
    alice.until(&sid, SessionState::Active).await;

    alice.command(CallCommand::Hangup { session: sid.clone() }).await;
    bob.until(&sid, SessionState::Ended).await;
}

#[tokio::test]
async fn a_forked_call_stops_ringing_on_the_device_that_did_not_answer() {
    let net = Network::new();
    let mut alice = net.device("Alice").await;
    let bob_phone = net.identity("Bob");
    let bob_laptop = net.device_of(&bob_phone, "Bob");
    let mut phone = net.connect(bob_phone, net.config()).await;
    let mut laptop = net.connect(bob_laptop, net.config()).await;

    let sid = alice.call(&phone.identity()).await;
    assert_eq!(phone.expect("ringing on the phone", ringing).await, sid);
    assert_eq!(laptop.expect("ringing on the laptop", ringing).await, sid);
    phone.command(CallCommand::Accept { session: sid.clone() }).await;
    alice.until(&sid, SessionState::Active).await;
    // §12.7: the relay cancels the leg that lost; the laptop's call ends without being answered
    laptop.until(&sid, SessionState::Ended).await;
}

#[tokio::test]
async fn a_call_to_an_identity_never_seen_is_refused() {
    let net = Network::new();
    let mut alice = net.device("Alice").await;
    let nobody = net.identity("Nobody");

    alice.call(&nobody.meta.identity).await;
    let reason = alice
        .expect("the refusal", |e| match e {
            AgentEvent::Received { payload, .. } if payload["type"] == "error" => payload["reason"].as_str().map(String::from),
            _ => None,
        })
        .await;
    assert_eq!(reason, "transport.unknown-recipient");
}

#[tokio::test]
async fn a_device_bound_again_replaces_its_connection() {
    let net = Network::new();
    let alice = net.identity("Alice");
    let dir = alice.dir.clone();
    let mut first = net.connect(alice, net.config()).await;
    let mut second = net.connect(dsip_transport::identity::Identity::load(&dir).unwrap(), net.config()).await;

    // §13.2: the relay tells the first connection it was replaced, and the agent does not reconnect
    let replaced = tokio::time::timeout(dsip_testkit::TIMEOUT, async {
        loop {
            if let Err(e) = first.agent.next().await {
                return e;
            }
        }
    })
    .await
    .expect("the first connection ends");
    assert!(matches!(replaced, dsip_transport::Error::Replaced { .. }), "{replaced}");

    // the second still takes calls
    let mut bob = net.device("Bob").await;
    let sid = bob.call(&second.identity()).await;
    assert_eq!(second.expect("ringing", ringing).await, sid);
}

/// A dialer whose first connection can be cut as a phone's is while it sleeps: writes fail, and reads never return.
struct Cuttable {
    dialer: std::sync::Arc<dyn dsip_transport::conn::Dialer>,
    cut: std::sync::Arc<std::sync::atomic::AtomicBool>,
    dials: std::sync::atomic::AtomicU32,
}

struct Cut {
    io: Box<dyn dsip_transport::conn::Io>,
    cut: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl Cut {
    fn is_cut(&self) -> bool {
        self.cut.as_ref().is_some_and(|c| c.load(std::sync::atomic::Ordering::SeqCst))
    }
}

impl tokio::io::AsyncRead for Cut {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.is_cut() {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Cut {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.is_cut() {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        if self.is_cut() {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl dsip_transport::conn::Dialer for Cuttable {
    fn dial(&self) -> dsip_transport::conn::DialFuture {
        let first = self.dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
        let (dial, cut) = (self.dialer.dial(), first.then(|| self.cut.clone()));
        Box::pin(async move { Ok(Box::new(Cut { io: dial.await?, cut }) as Box<dyn dsip_transport::conn::Io>) })
    }
}

/// Found on a phone: locked, its connection was closed by the system, unnoticed until the next call's invite failed
/// to send, and that failure stopped the agent. A send that fails is a connection lost (§13.2): the agent connects
/// again and sends it there, as its host goes on taking its events ([`Agent::next`]).
#[tokio::test]
async fn a_send_on_a_connection_that_died_unnoticed_goes_on_a_new_one() {
    let net = Network::new();
    let cut = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut cfg = net.config();
    cfg.dialer = Some(std::sync::Arc::new(Cuttable { dialer: net.dialer(), cut: cut.clone(), dials: Default::default() }));
    let mut alice = net.connect(net.identity("Alice"), cfg).await;
    let mut bob = net.device("Bob").await;

    cut.store(true, std::sync::atomic::Ordering::SeqCst);
    let sid = alice.call(&bob.identity()).await;
    alice.expect("the connection again", |e| matches!(e, AgentEvent::Reconnected { .. }).then_some(())).await;
    assert_eq!(bob.expect("ringing", ringing).await, sid, "the invite went on the new connection");
    bob.command(CallCommand::Accept { session: sid.clone() }).await;
    alice.until(&sid, SessionState::Active).await;
}

/// A host that wakes its agent often (a phone publishing presence does, every second) still has the engine's timers
/// run: a wake returns from `Agent::next` after the clock was advanced, not instead of it. Here the caller's
/// T-Establish (§12.10) ends a call that gets no response, while nothing arrives for it: the callee's device is bound
/// and never driven.
#[tokio::test]
async fn a_timer_fires_in_an_agent_that_is_woken_all_the_time() {
    let net = Network::new();
    let mut alice = net.connect(net.identity("Alice"), dsip_transport::agent::AgentConfig { t_establish: Some(5), ..net.config() }).await;
    let bob = net.device("Bob").await;
    let wake = alice.waker();
    let waking = tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            wake.notify_one();
        }
    });

    let sid = alice.call(&bob.identity()).await;
    let placed = std::time::Instant::now();
    tokio::time::timeout(std::time::Duration::from_secs(9), async {
        while alice.endpoint().session(&sid).map(|s| s.state) != Some(SessionState::Ended) {
            alice.agent.next().await.expect("next");
        }
    })
    .await
    .unwrap_or_else(|_| panic!("T-Establish had not fired {:?} on", placed.elapsed()));
    assert!(placed.elapsed() >= std::time::Duration::from_secs(4), "T-Establish fired {:?} on", placed.elapsed());
    waking.abort();
}

/// A dialer whose relay can go away: the streams it gave are cut, and it refuses to dial until the relay is back.
struct Away {
    to: std::sync::Arc<dyn dsip_transport::conn::Dialer>,
    down: std::sync::Arc<std::sync::atomic::AtomicBool>,
    cut: std::sync::Arc<tokio::sync::Notify>,
}

impl dsip_transport::conn::Dialer for Away {
    fn dial(&self) -> dsip_transport::conn::DialFuture {
        if self.down.load(std::sync::atomic::Ordering::Relaxed) {
            return Box::pin(async { Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)) });
        }
        let (dial, cut) = (self.to.dial(), std::sync::Arc::clone(&self.cut));
        Box::pin(async move {
            let mut far = dial.await?;
            let (ours, mut near) = tokio::io::duplex(1 << 17);
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut far, &mut near) => {}
                    _ = cut.notified() => {}
                }
            });
            Ok(Box::new(ours) as Box<dyn dsip_transport::conn::Io>)
        })
    }
}

/// The engine's timers run while the relay is away (§13.2: the agent redials; §12.10): a call placed just before the
/// connection was lost ends at T-Establish, not when the relay is back.
#[tokio::test]
async fn a_timer_fires_while_the_relay_is_away() {
    let net = Network::new();
    let (down, cut) = (std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)), std::sync::Arc::new(tokio::sync::Notify::new()));
    let dialer = Away { to: net.dialer(), down: std::sync::Arc::clone(&down), cut: std::sync::Arc::clone(&cut) };
    let cfg = dsip_transport::agent::AgentConfig { t_establish: Some(5), dialer: Some(std::sync::Arc::new(dialer)), ..net.config() };
    let mut alice = net.connect(net.identity("Alice"), cfg).await;
    let bob = net.device("Bob").await;

    let sid = alice.call(&bob.identity()).await;
    let placed = std::time::Instant::now();
    down.store(true, std::sync::atomic::Ordering::Relaxed);
    cut.notify_waiters();
    tokio::time::timeout(std::time::Duration::from_secs(9), async {
        while alice.endpoint().session(&sid).map(|s| s.state) != Some(SessionState::Ended) {
            alice.agent.next().await.expect("next");
        }
    })
    .await
    .unwrap_or_else(|_| panic!("T-Establish had not fired {:?} on, the relay away", placed.elapsed()));

    // the relay is back: the agent binds again and says so, and calls go through as before
    down.store(false, std::sync::atomic::Ordering::Relaxed);
    // the next dial is as far off as the backoff has grown while the relay was away (§13.2: up to 8 s by now, and
    // the wait above may have been 9 s): longer than `Device::expect` waits
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let events = alice.agent.next().await.expect("next");
            if events.iter().any(|e| matches!(e, AgentEvent::Reconnected { .. })) {
                break;
            }
        }
    })
    .await
    .expect("the connection again");
    let mut bob = bob;
    let again = alice.call(&bob.identity()).await;
    // (the first call's invite may have reached Bob before the relay went, and rings there too)
    bob.expect("the new call ringing", |e| ringing(e).filter(|s| *s == again)).await;
}
