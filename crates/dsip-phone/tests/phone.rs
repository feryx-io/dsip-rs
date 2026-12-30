//! Phones on the testkit's in-process network: a call answered and hung up from either side, a call declined, a call
//! cancelled while it rings, a phone that answers by policy, a call to nobody, and two phones calling with native
//! audio, whose media starts on the signed answer.
//!
//! Spec: §12.4, §12.11 (cancel before the answer, bye after), §14.1, §14.3 (`answered_by`), §14.4 (screening).

use std::time::Duration;

use dsip_phone::{AddedMedia, AnswerPolicy, CallState, Outcome, Phone, VideoAsk};
use dsip_testkit::Network;

async fn phone(net: &Network, name: &str, answer: AnswerPolicy) -> Phone {
    Phone::builder().identity(net.identity(name)).relay(net.url()).dialer(net.dialer()).answer(answer).build().await.expect("phone")
}

async fn within<T>(what: &str, f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(dsip_testkit::TIMEOUT, f).await.unwrap_or_else(|_| panic!("no {what} within {:?}", dsip_testkit::TIMEOUT))
}

#[tokio::test]
async fn a_call_is_answered_then_hung_up_by_the_caller() {
    let net = Network::new();
    let alice = phone(&net, "Alice", AnswerPolicy::Ring).await;
    let bob = phone(&net, "Bob", AnswerPolicy::Ring).await;

    alice.hold_key_records(net.key_records());
    let mut call = alice.call(bob.identity()).await.unwrap();
    let incoming = within("incoming call", bob.incoming()).await.unwrap();
    assert_eq!(incoming.from, alice.identity());
    assert_eq!(incoming.display_name.as_deref(), Some("Alice"));
    let mut theirs = incoming.accept();

    assert_eq!(within("answer", call.outcome()).await, Outcome::Answered { answered_by: "user".into() });
    call.hang_up();
    assert_eq!(within("bye", theirs.ended()).await, "user.hangup");
    assert!(matches!(call.state(), CallState::Ended { .. }) || within("our end", call.ended()).await == "user.hangup");
}

#[tokio::test]
async fn the_callee_hangs_up() {
    let net = Network::new();
    let alice = phone(&net, "Alice", AnswerPolicy::Ring).await;
    let bob = phone(&net, "Bob", AnswerPolicy::Accept).await;

    alice.hold_key_records(net.key_records());
    let mut call = alice.call(bob.identity()).await.unwrap();
    let mut theirs = within("incoming call", bob.incoming()).await.unwrap().call;
    assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
    within("answered on Bob's side", async {
        while !matches!(theirs.state(), CallState::Answered { .. }) {
            theirs.changed().await;
        }
    })
    .await;
    theirs.hang_up();
    assert_eq!(within("bye", call.ended()).await, "user.hangup");
}

#[tokio::test]
async fn a_declined_call_ends_with_the_callees_reason() {
    let net = Network::new();
    let alice = phone(&net, "Alice", AnswerPolicy::Ring).await;
    let bob = phone(&net, "Bob", AnswerPolicy::Ring).await;

    alice.hold_key_records(net.key_records());
    let mut call = alice.call(bob.identity()).await.unwrap();
    within("incoming call", bob.incoming()).await.unwrap().decline();
    match within("rejection", call.outcome()).await {
        Outcome::Ended { reason } => assert!(reason.starts_with("user."), "{reason}"),
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn a_ringing_call_is_cancelled() {
    let net = Network::new();
    let alice = phone(&net, "Alice", AnswerPolicy::Ring).await;
    let bob = phone(&net, "Bob", AnswerPolicy::Ring).await;

    alice.hold_key_records(net.key_records());
    let mut call = alice.call(bob.identity()).await.unwrap();
    let mut theirs = within("incoming call", bob.incoming()).await.unwrap().call;
    within("ringing", async {
        while call.state() != CallState::Ringing {
            call.changed().await;
        }
    })
    .await;
    call.hang_up();
    within("cancel on Bob's side", theirs.ended()).await;
    within("our end", call.ended()).await;
}

#[tokio::test]
async fn a_screening_phone_answers_as_screening() {
    let net = Network::new();
    let alice = phone(&net, "Alice", AnswerPolicy::Ring).await;
    let bob = phone(&net, "Bob", AnswerPolicy::Screen).await;

    alice.hold_key_records(net.key_records());
    let mut call = alice.call(bob.identity()).await.unwrap();
    assert_eq!(within("answer", call.outcome()).await, Outcome::Answered { answered_by: "screening".into() });
}

#[tokio::test]
async fn a_call_to_nobody_says_why_and_ends_by_its_timer() {
    let net = Network::new();
    // T-Establish at its 5 s floor (§12.9): the relay's refusal changes no state (§12.7 rule 6), the timer ends it
    let alice = Phone::builder().identity(net.identity("Alice")).relay(net.url()).dialer(net.dialer()).configure(|c| c.t_establish = Some(5))
        .build().await.unwrap();
    let nobody = net.identity("Nobody");

    alice.hold_key_records(net.key_records());
    let mut call = alice.call(&nobody.meta.identity).await.unwrap();
    assert!(matches!(within("the call's end", call.outcome()).await, Outcome::Ended { .. }));
    assert_eq!(call.error().as_deref(), Some("transport.unknown-recipient"));
}

#[tokio::test]
async fn closing_a_phone_ends_its_calls() {
    let net = Network::new();
    let alice = phone(&net, "Alice", AnswerPolicy::Ring).await;
    let bob = phone(&net, "Bob", AnswerPolicy::Accept).await;

    alice.hold_key_records(net.key_records());
    let mut call = alice.call(bob.identity()).await.unwrap();
    assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
    alice.close().await.unwrap();
    assert_eq!(within("end", call.ended()).await, "transport.closed");
    tokio::time::sleep(Duration::from_millis(10)).await;
}

#[tokio::test]
async fn two_phones_with_native_audio_hear_each_other() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let net = Network::new();
    let media = || {
        dsip_phone::Media::Native(dsip_media::MediaConfig { source: dsip_media::Source::Tone { hz: 440.0 }, ..Default::default() })
    };
    let alice = Phone::builder().identity(net.identity("Alice")).relay(net.url()).dialer(net.dialer()).media(media()).build().await.unwrap();
    let bob = Phone::builder().identity(net.identity("Bob")).relay(net.url()).dialer(net.dialer()).media(media()).answer(AnswerPolicy::Accept)
        .build().await.unwrap();

    alice.hold_key_records(net.key_records());
    let mut call = alice.call(bob.identity()).await.unwrap();
    let theirs = within("incoming call", bob.incoming()).await.unwrap().call;
    assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
    for c in [&call, &theirs] {
        within("the media path", c.connected().wait_for(|c| *c)).await.unwrap();
    }
    // §14.1: both sides send once the answer is signed; each hears the other
    within("media both ways", async {
        while !(call.media_received() && theirs.media_received()) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    call.hang_up();
}

/// A phone with a tone for media, with or without B§7.1's contributions.
async fn tone_phone(net: &Network, id: dsip_transport::identity::Identity, pq: bool, answer: AnswerPolicy) -> Phone {
    let media = dsip_phone::Media::Native(dsip_media::MediaConfig { source: dsip_media::Source::Tone { hz: 440.0 }, ..Default::default() });
    let b = Phone::builder().identity(id).relay(net.url()).dialer(net.dialer()).media(media).answer(answer);
    let b = if pq { b.post_quantum_media() } else { b };
    b.build().await.unwrap()
}

/// Both sides hear the other within the test's patience.
async fn hear_each_other(call: &dsip_phone::Call, theirs: &dsip_phone::Call) {
    within("media both ways", async {
        while !(call.media_received() && theirs.media_received()) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}

/// What both sides say protects the call's media (B§7), once both know: the same.
async fn negotiated(call: &dsip_phone::Call, theirs: &dsip_phone::Call) -> dsip_phone::MediaSecurity {
    within("what the media stacks negotiated", async {
        loop {
            if let (Some(ours), Some(theirs)) = (call.media_security(), theirs.media_security()) {
                assert_eq!(ours, theirs);
                return ours;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
}

/// B§7.1 (spec-gap 214): two phones that both ask for it seal their offer and answer, each carries a contribution,
/// and the SRTP keys both derive from them and from what DTLS exports are the same keys: each hears the other.
#[tokio::test]
async fn two_phones_mix_sealed_contributions_into_their_media_keys() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let net = Network::new();
    let (a, b) = (net.identity("Alice"), net.identity("Bob"));
    let bobs = b.key_records();
    let alice = tone_phone(&net, a, true, AnswerPolicy::Ring).await;
    let bob = tone_phone(&net, b, true, AnswerPolicy::Accept).await;
    // §10.4: Alice seals to the key in Bob's key record, which she holds before she calls (a contact's, or a hint's)
    alice.hold_key_records(bobs);

    alice.hold_key_records(net.key_records());
    let mut call = alice.call(bob.identity()).await.unwrap();
    let theirs = within("incoming call", bob.incoming()).await.unwrap().call;
    assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
    hear_each_other(&call, &theirs).await;
    assert!(call.post_quantum_media(), "the caller's keys take both contributions");
    assert!(theirs.post_quantum_media(), "the callee's keys take both contributions");
    // B§7: both say what their media stacks negotiated, and say the same
    let security = negotiated(&call, &theirs).await;
    assert_eq!((security.dtls_version.as_str(), security.srtp_profile.as_str()), ("DTLSv1.2", "SRTP_AEAD_AES_256_GCM"));
    assert!(security.dtls_cipher.starts_with("ECDHE-"), "{security:?}");
    assert!(security.post_quantum);
    call.hang_up();
}

/// B§7.1: a contribution is offered and none comes back (the callee's media stack does not derive keys so), or none
/// is offered: the call is keyed by DTLS alone, on both sides, and is a call as before.
#[tokio::test]
async fn a_call_with_one_side_contributing_is_keyed_by_dtls_alone() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    for (caller_pq, callee_pq) in [(true, false), (false, true)] {
        let net = Network::new();
        let (a, b) = (net.identity("Alice"), net.identity("Bob"));
        let bobs = b.key_records();
        let alice = tone_phone(&net, a, caller_pq, AnswerPolicy::Ring).await;
        let bob = tone_phone(&net, b, callee_pq, AnswerPolicy::Accept).await;
        alice.hold_key_records(bobs);

        alice.hold_key_records(net.key_records());
        let mut call = alice.call(bob.identity()).await.unwrap();
        let theirs = within("incoming call", bob.incoming()).await.unwrap().call;
        assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
        hear_each_other(&call, &theirs).await;
        assert!(!call.post_quantum_media() && !theirs.post_quantum_media(), "caller {caller_pq}, callee {callee_pq}");
        assert!(!negotiated(&call, &theirs).await.post_quantum);
        call.hang_up();
    }
}

/// B§7.1: a caller that does not hold the callee's key agreement key cannot seal, so it offers no contribution
/// (one in clear is refused): a call placed in clear by choice is keyed by DTLS alone.
#[tokio::test]
async fn without_the_callees_key_nothing_is_sealed_and_no_contribution_is_offered() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let net = Network::new();
    let alice = tone_phone(&net, net.identity("Alice"), true, AnswerPolicy::Ring).await;
    let bob = tone_phone(&net, net.identity("Bob"), true, AnswerPolicy::Accept).await;

    let mut call = alice.call_in_clear(bob.identity(), false).await.unwrap();
    let theirs = within("incoming call", bob.incoming()).await.unwrap().call;
    assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
    hear_each_other(&call, &theirs).await;
    assert!(!call.post_quantum_media() && !theirs.post_quantum_media());
    call.hang_up();
}

/// A relay's `/turn` on a local port: what it answers, and how many times it was asked.
async fn turn_endpoint(body: Option<&'static str>) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/turn", listener.local_addr().unwrap());
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (status, body) = match body {
                Some(b) => ("200 OK", b),
                None => ("404 Not Found", "no turn"),
            };
            let reply = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = s.write_all(reply.as_bytes()).await;
        }
    });
    (url, asked)
}

#[tokio::test]
async fn calls_go_on_without_turn_when_the_relay_has_none_or_its_server_is_down() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let net = Network::new();
    let media = || {
        dsip_phone::Media::Native(dsip_media::MediaConfig { source: dsip_media::Source::Tone { hz: 440.0 }, ..Default::default() })
    };
    // Alice's relay gives credentials for a TURN server that is not there; Bob's has none (404)
    let (alice_url, alice_asked) =
        turn_endpoint(Some(r#"{"iceServers":[{"urls":["turn:127.0.0.1:9"],"username":"9999999999:dsip","credential":"x"}],"ttl":3600}"#)).await;
    let (bob_url, bob_asked) = turn_endpoint(None).await;
    let turn = |url: &str| dsip_transport::turn::TurnClient::new(url, None).unwrap();
    let alice = Phone::builder().identity(net.identity("Alice")).relay(net.url()).dialer(net.dialer()).media(media()).turn(turn(&alice_url))
        .build().await.unwrap();
    let bob = Phone::builder().identity(net.identity("Bob")).relay(net.url()).dialer(net.dialer()).media(media()).answer(AnswerPolicy::Accept)
        .turn(turn(&bob_url)).build().await.unwrap();

    for n in 0..2 {
        let started = std::time::Instant::now();
        alice.hold_key_records(net.key_records());
        let mut call = alice.call(bob.identity()).await.unwrap();
        let theirs = within("incoming call", bob.incoming()).await.unwrap().call;
        assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
        // the direct path still carries the call: an unreachable TURN server, or none, takes nothing away
        within("media both ways", async {
            while !(call.media_received() && theirs.media_received()) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        call.hang_up();
        within("the end", call.ended()).await;
        // the first waits for the TURN server a few seconds and goes on without it; the second does not wait
        if n == 1 {
            assert!(started.elapsed() < Duration::from_secs(3), "the second call waited {:?}", started.elapsed());
        }
    }
    use std::sync::atomic::Ordering::SeqCst;
    assert_eq!(alice_asked.load(SeqCst), 1, "asked once: the second call skips a TURN server that did not answer");
    assert_eq!(bob_asked.load(SeqCst), 2, "a relay with no TURN is asked again for each call");
}

#[tokio::test]
async fn a_did_key_bound_elsewhere_is_called_through_the_relay_its_hint_names() {
    // §8.1: Bob has no document; his hint on the hints node names his relay, which is not Alice's
    let (mine, theirs) = (Network::new(), Network::new());
    let node = dsip_testkit::hints_node().await;
    let hints = dsip_transport::hints::HintsClient::new(vec![node.clone()], None).unwrap();
    let bob_id = theirs.identity("Bob");
    let now = dsip_transport::now_s();
    let endpoints = dsip_transport::hints::endpoints(Some(theirs.url()), None);
    let hint = dsip_transport::hints::reachability(&bob_id.meta.identity, &bob_id.device, &bob_id.delegation, &endpoints, now, 3600);
    hints.publish(&hint).await;
    let bob = Phone::builder().identity(bob_id).relay(theirs.url()).dialer(theirs.dialer()).answer(AnswerPolicy::Ring).build().await.unwrap();

    let peers = Network::peers(&[&mine, &theirs]);
    let alice = Phone::builder()
        .identity(mine.identity("Alice"))
        .relay(mine.url())
        .dialer(mine.dialer())
        .hints(hints)
        .configure(move |c| c.peer_dialer = Some(peers))
        .build()
        .await
        .unwrap();
    let mut call = alice.call(bob.identity()).await.unwrap();
    assert_eq!(call.via(), Some(theirs.url()), "through Bob's relay, as his hint says");
    let incoming = within("incoming call at Bob", bob.incoming()).await.unwrap();
    assert_eq!(incoming.from, alice.identity());
    let mut theirs_call = incoming.accept();
    assert_eq!(within("answer", call.outcome()).await, Outcome::Answered { answered_by: "user".into() });
    call.hang_up();
    assert_eq!(within("bye at Bob", theirs_call.ended()).await, "user.hangup");
}

#[tokio::test]
async fn a_did_web_bound_elsewhere_is_called_through_the_relay_its_document_names() {
    // §8.1 rule 4: Bob's document names his relay, which is not Alice's; the hints tier is not asked
    let did = "did:web:bob.example";
    let folder = Network::new();
    let mut bob_id = folder.identity("Bob");
    bob_id.rehome_did_web(did, &[]).unwrap();
    let document = |relay: Option<&str>| serde_json::from_value(bob_id.did_web_document(relay, None, &[]).unwrap()).unwrap();
    let holding = |relay: Option<&str>| {
        let mut r = dsip_core::did::StaticResolver::default();
        r.insert(document(relay));
        r
    };
    let (mine, theirs) = (Network::new(), Network::with_documents(Default::default(), holding(None)));
    let documents = std::sync::Arc::new(holding(Some(theirs.url())));
    // one that names no relay is asked for at the caller's own
    let bare = dsip_transport::callee::look_up(did, true, None, &holding(None)).await;
    assert!(bare.document.is_some() && bare.relay().is_none());

    let his = documents.clone();
    let key = bob_id.key_agreement.clone();
    let bob = Phone::builder().identity(bob_id).relay(theirs.url()).dialer(theirs.dialer()).answer(AnswerPolicy::Ring)
        .configure(move |c| c.did_resolver = Some(his)).build().await.unwrap();
    // what his other devices pass on is verified with his own document, which this phone had no need of yet
    if let Some(key) = key {
        assert!(bob.adopt_key_agreement(key).await.is_ok());
    }

    let peers = Network::peers(&[&mine, &theirs]);
    let alice = Phone::builder().identity(mine.identity("Alice")).relay(mine.url()).dialer(mine.dialer()).answer(AnswerPolicy::Ring)
        .configure(move |c| {
            c.peer_dialer = Some(peers);
            c.did_resolver = Some(documents);
        }).build().await.unwrap();
    // the second time his key is held, and he is still where his document says
    for _ in 0..2 {
        let mut call = within("the call", alice.call(did)).await.unwrap();
        assert_eq!(call.via(), Some(theirs.url()), "through Bob's relay, as his document says");
        let incoming = within("incoming call at Bob", bob.incoming()).await.unwrap();
        assert_eq!(incoming.from, alice.identity());
        let mut theirs_call = incoming.accept();
        assert_eq!(within("answer", call.outcome()).await, Outcome::Answered { answered_by: "user".into() });
        call.hang_up();
        assert_eq!(within("bye at Bob", theirs_call.ended()).await, "user.hangup");
    }
}

/// A phone whose media has video: the sender its encoder writes to, and what its decoder is given.
struct VideoPhone {
    phone: Phone,
    frames: tokio::sync::mpsc::UnboundedSender<dsip_media::VideoFrame>,
    received: tokio::sync::mpsc::UnboundedReceiver<dsip_media::VideoFrame>,
}

async fn video_phone(net: &Network, name: &str, answer: AnswerPolicy) -> VideoPhone {
    // both ways and without asking: what a phone with nobody at it may be told to do
    video_phone_with(net, name, answer, AddedMedia::Exchange).await
}

async fn video_phone_with(net: &Network, name: &str, answer: AnswerPolicy, added: AddedMedia) -> VideoPhone {
    let (frames, feed) = dsip_media::VideoFeed::channel();
    let (sink, received) = tokio::sync::mpsc::unbounded_channel();
    let media = dsip_phone::Media::Native(dsip_media::MediaConfig {
        source: dsip_media::Source::Tone { hz: 440.0 },
        video: Some(dsip_media::VideoConfig { source: Some(feed), sink: Some(sink), ..Default::default() }),
        ..Default::default()
    });
    let phone = Phone::builder().identity(net.identity(name)).relay(net.url()).dialer(net.dialer()).media(media).answer(answer).added_media(added).build().await.unwrap();
    VideoPhone { phone, frames, received }
}

/// A video phone, and the feed its legs are made with: each leg holds a copy, so its count says how many legs live.
async fn counted_phone(net: &Network, name: &str, answer: AnswerPolicy) -> (Phone, std::sync::Weak<tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<dsip_media::VideoFrame>>>) {
    let (_, feed) = dsip_media::VideoFeed::channel();
    let count = std::sync::Arc::downgrade(&feed.0);
    let media = dsip_phone::Media::Native(dsip_media::MediaConfig {
        source: dsip_media::Source::Tone { hz: 440.0 },
        video: Some(dsip_media::VideoConfig { source: Some(feed), sink: Some(tokio::sync::mpsc::unbounded_channel().0), ..Default::default() }),
        ..Default::default()
    });
    let phone = Phone::builder().identity(net.identity(name)).relay(net.url()).dialer(net.dialer()).media(media).answer(answer).build().await.unwrap();
    (phone, count)
}

#[tokio::test]
async fn a_call_that_ends_unanswered_leaves_no_media_leg() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if !dsip_media::Backend::available().contains(&dsip_media::Backend::Forge) {
        return;
    }
    let net = Network::new();
    let (alice, legs) = counted_phone(&net, "Alice", AnswerPolicy::Ring).await;
    let bob = phone(&net, "Bob", AnswerPolicy::Ring).await;
    let idle = legs.strong_count();
    // declined
    alice.hold_key_records(net.key_records());
    let mut call = alice.video_call(bob.identity()).await.unwrap();
    let incoming = within("incoming call", bob.incoming()).await.unwrap();
    assert!(legs.strong_count() > idle, "a leg was made for the offer: {:?}", call.state());
    incoming.decline();
    within("rejection", call.ended()).await;
    until("the declined call's leg is gone", || legs.strong_count() == idle).await;
    // cancelled
    let mut call = alice.video_call(bob.identity()).await.unwrap();
    let _ringing = within("incoming call", bob.incoming()).await.unwrap();
    call.hang_up();
    within("our end", call.ended()).await;
    until("the cancelled call's leg is gone", || legs.strong_count() == idle).await;
    // the phone closed while it rings
    alice.hold_key_records(net.key_records());
    let mut call = alice.video_call(bob.identity()).await.unwrap();
    let _ringing = within("incoming call", bob.incoming()).await.unwrap();
    alice.close().await.unwrap();
    within("our end", call.ended()).await;
    until("a closed phone's legs are gone", || legs.strong_count() == 0).await;
}

/// An H.264 keyframe (SPS, PPS, IDR), `n` in its bytes.
fn keyframe(n: u32) -> dsip_media::VideoFrame {
    let mut f = vec![0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0xda, 0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80, 0, 0, 0, 1, 0x65];
    f.extend((0..3_000u32).map(|i| ((n + i) % 250 + 1) as u8));
    dsip_media::VideoFrame { data: f.into(), keyframe: true, timestamp: n * 3_000 }
}

/// Feed `frames` a keyframe every 33 ms until the returned task is aborted.
fn camera(frames: tokio::sync::mpsc::UnboundedSender<dsip_media::VideoFrame>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for n in 0.. {
            if frames.send(keyframe(n)).is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(33)).await;
        }
    })
}

#[tokio::test]
async fn a_video_call_carries_video_both_ways() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if !dsip_media::Backend::available().contains(&dsip_media::Backend::Forge) {
        return; // video is the forge backend's for now
    }
    let net = Network::new();
    let mut alice = video_phone(&net, "Alice", AnswerPolicy::Ring).await;
    let mut bob = video_phone(&net, "Bob", AnswerPolicy::Accept).await;
    let (ca, cb) = (camera(alice.frames.clone()), camera(bob.frames.clone()));

    alice.phone.hold_key_records(net.key_records());
    let mut call = alice.phone.video_call(bob.phone.identity()).await.unwrap();
    let theirs = within("incoming call", bob.phone.incoming()).await.unwrap().call;
    assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
    within("both sides know it is a video call", async {
        while !(call.video() && theirs.video()) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    // B§3.4: each side's frames reach the other's decoder, whole
    let a = within("video at Alice", alice.received.recv()).await.unwrap();
    let b = within("video at Bob", bob.received.recv()).await.unwrap();
    assert!(a.keyframe && b.keyframe && a.data.len() > 3_000 && b.data.len() > 3_000);
    call.hang_up();
    ca.abort();
    cb.abort();
}

#[tokio::test]
async fn a_plain_call_between_video_phones_offers_no_video() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if !dsip_media::Backend::available().contains(&dsip_media::Backend::Forge) {
        return;
    }
    let net = Network::new();
    let alice = video_phone(&net, "Alice", AnswerPolicy::Ring).await;
    let mut bob = video_phone(&net, "Bob", AnswerPolicy::Accept).await;
    let ca = camera(alice.frames.clone());

    // video is per call (Phone::video_call): a plain call is audio only, so a callee whose answer to video its
    // caller would refuse (dsip-rs before 2026-11-14) is never offered it
    alice.phone.hold_key_records(net.key_records());
    let mut call = alice.phone.call(bob.phone.identity()).await.unwrap();
    let theirs = within("incoming call", bob.phone.incoming()).await.unwrap().call;
    assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
    within("audio both ways", async {
        while !(call.media_received() && theirs.media_received()) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(bob.received.try_recv().is_err(), "a plain call carried video");
    assert!(!call.video() && !theirs.video());
    call.hang_up();
    ca.abort();
}

/// Wait until `want` holds.
async fn until(what: &str, want: impl Fn() -> bool) {
    within(what, async {
        while !want() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn video_is_added_to_an_audio_call_under_way() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if !dsip_media::Backend::available().contains(&dsip_media::Backend::Forge) {
        return; // video is the forge backend's for now
    }
    let net = Network::new();
    let mut alice = video_phone(&net, "Alice", AnswerPolicy::Ring).await;
    let mut bob = video_phone(&net, "Bob", AnswerPolicy::Accept).await;
    let (ca, cb) = (camera(alice.frames.clone()), camera(bob.frames.clone()));

    alice.phone.hold_key_records(net.key_records());
    let mut call = alice.phone.call(bob.phone.identity()).await.unwrap();
    let theirs = within("incoming call", bob.phone.incoming()).await.unwrap().call;
    assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
    until("audio both ways", || call.media_received() && theirs.media_received()).await;
    assert!(!call.video() && !theirs.video());

    // §12.8, B§5.3: the callee adds video; its update appends a video section, and the caller's answer takes it
    theirs.add_video();
    until("both sides know the call has video", || call.video() && theirs.video()).await;
    assert_eq!(theirs.video_ask(), dsip_phone::VideoAsk::No, "asked and taken");
    // on the transport the call already had: each side's frames reach the other's decoder
    let a = within("video at Alice", alice.received.recv()).await.unwrap();
    let b = within("video at Bob", bob.received.recv()).await.unwrap();
    assert!(a.keyframe && b.keyframe && a.data.len() > 3_000 && b.data.len() > 3_000);
    // and the sound goes on
    assert!(matches!(call.state(), dsip_phone::CallState::Answered { .. }));
    call.hang_up();
    ca.abort();
    cb.abort();
}

/// An audio call from Alice, a phone as builders make it, to Bob, one that answers by itself; both with a camera on.
async fn audio_call(net: &Network) -> (VideoPhone, VideoPhone, dsip_phone::Call, dsip_phone::Call, [tokio::task::JoinHandle<()>; 2]) {
    let alice = video_phone_with(net, "Alice", AnswerPolicy::Ring, AddedMedia::default()).await;
    let bob = video_phone_with(net, "Bob", AnswerPolicy::Accept, AddedMedia::default()).await;
    let cameras = [camera(alice.frames.clone()), camera(bob.frames.clone())];
    alice.phone.hold_key_records(net.key_records());
    let mut call = alice.phone.call(bob.phone.identity()).await.unwrap();
    let incoming = within("incoming call", bob.phone.incoming()).await.unwrap();
    assert!(!incoming.video(), "an audio call: {:?}", incoming.media);
    assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
    until("audio both ways", || call.media_received() && incoming.call.media_received()).await;
    (alice, bob, call, incoming.call, cameras)
}

#[tokio::test]
async fn added_video_waits_for_the_persons_yes_and_starts_no_camera_of_theirs() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if !dsip_media::Backend::available().contains(&dsip_media::Backend::Forge) {
        return;
    }
    let net = Network::new();
    let (mut alice, mut bob, call, theirs, cameras) = audio_call(&net).await;
    let mut asked = theirs.added_media();
    call.add_video();
    within("Bob is asked", asked.wait_for(|a| !a.is_empty())).await.unwrap();
    assert_eq!(asked.borrow().iter().map(|m| m.media.as_str()).collect::<Vec<_>>(), vec!["video"]);
    // nothing said, nothing taken; and his own asking sends nothing meanwhile (§12.8 rule 2)
    theirs.add_video();
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(!call.video() && !theirs.video() && !theirs.sends_video());
    assert_eq!((call.video_ask(), theirs.video_ask()), (VideoAsk::Asked, VideoAsk::No));
    assert!(alice.received.try_recv().is_err() && bob.received.try_recv().is_err());
    // yes: he sees her video, and sends none of his
    theirs.accept_media();
    within("video at Bob", bob.received.recv()).await.unwrap();
    until("both know", || call.video() && theirs.video()).await;
    assert!(asked.borrow().is_empty(), "nothing is asked any more");
    assert_eq!((call.sends_video(), theirs.sends_video()), (true, false));
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(alice.received.try_recv().is_err(), "Bob's camera was never turned on");
    // his camera is his to turn on; she offered video both ways, and is not asked
    let her = call.added_media();
    theirs.add_video();
    within("video at Alice", alice.received.recv()).await.unwrap();
    assert!(theirs.sends_video() && her.borrow().is_empty());
    call.hang_up();
    cameras.iter().for_each(|c| c.abort());
}

#[tokio::test]
async fn video_asked_for_by_both_at_once_is_on_both_ways() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if !dsip_media::Backend::available().contains(&dsip_media::Backend::Forge) {
        return;
    }
    let net = Network::new();
    let (mut alice, mut bob, call, theirs, cameras) = audio_call(&net).await;
    // §12.8 rule 3: the two updates cross and one is refused `session.glare`; each asked for what the other did
    call.add_video();
    theirs.add_video();
    until("both cameras are on", || call.sends_video() && theirs.sends_video()).await;
    within("video at Alice", alice.received.recv()).await.unwrap();
    within("video at Bob", bob.received.recv()).await.unwrap();
    assert_eq!((call.video_ask(), theirs.video_ask()), (VideoAsk::No, VideoAsk::No), "nobody was refused");
    assert!(call.added_media().borrow().is_empty() && theirs.added_media().borrow().is_empty(), "nobody is asked for what they asked for");
    call.hang_up();
    cameras.iter().for_each(|c| c.abort());
}

#[tokio::test]
async fn added_video_declined_leaves_the_call_as_it_was() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if !dsip_media::Backend::available().contains(&dsip_media::Backend::Forge) {
        return;
    }
    let net = Network::new();
    let (mut alice, mut bob, call, theirs, cameras) = audio_call(&net).await;
    let mut asked = theirs.added_media();
    call.add_video();
    within("Bob is asked", asked.wait_for(|a| !a.is_empty())).await.unwrap();
    theirs.decline_media();
    until("Alice is refused", || call.video_ask() == VideoAsk::Refused).await;
    assert!(!call.video() && !theirs.video() && !call.sends_video());
    assert!(alice.received.try_recv().is_err() && bob.received.try_recv().is_err());
    assert!(matches!(call.state(), CallState::Answered { .. }) && matches!(theirs.state(), CallState::Answered { .. }));
    // asked again, and this time taken with his camera on
    call.add_video();
    within("Bob is asked again", asked.wait_for(|a| !a.is_empty())).await.unwrap();
    theirs.accept_media_with_video();
    within("video at Bob", bob.received.recv()).await.unwrap();
    within("video at Alice", alice.received.recv()).await.unwrap();
    call.hang_up();
    cameras.iter().for_each(|c| c.abort());
}

#[tokio::test]
async fn a_video_call_says_so_and_answering_it_starts_the_camera_only_when_told() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if !dsip_media::Backend::available().contains(&dsip_media::Backend::Forge) {
        return;
    }
    let net = Network::new();
    let mut alice = video_phone_with(&net, "Alice", AnswerPolicy::Ring, AddedMedia::default()).await;
    let mut bob = video_phone_with(&net, "Bob", AnswerPolicy::Ring, AddedMedia::default()).await;
    let cameras = [camera(alice.frames.clone()), camera(bob.frames.clone())];
    for with_video in [false, true] {
        alice.phone.hold_key_records(net.key_records());
        let mut call = alice.phone.video_call(bob.phone.identity()).await.unwrap();
        let incoming = within("incoming call", bob.phone.incoming()).await.unwrap();
        assert!(incoming.video());
        let mut theirs = if with_video { incoming.accept_with_video() } else { incoming.accept() };
        assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
        within("video at Bob", bob.received.recv()).await.unwrap();
        if with_video {
            within("video at Alice", alice.received.recv()).await.unwrap();
        } else {
            tokio::time::sleep(Duration::from_millis(700)).await;
            assert!(alice.received.try_recv().is_err(), "Bob only answered");
        }
        assert_eq!(theirs.sends_video(), with_video);
        call.hang_up();
        within("bye", theirs.ended()).await;
        while bob.received.try_recv().is_ok() {}
    }
    cameras.iter().for_each(|c| c.abort());
}

#[tokio::test]
async fn video_asked_of_a_phone_without_it_is_refused_and_the_call_goes_on() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if !dsip_media::Backend::available().contains(&dsip_media::Backend::Forge) {
        return;
    }
    let net = Network::new();
    let alice = video_phone(&net, "Alice", AnswerPolicy::Ring).await;
    let bob = Phone::builder().identity(net.identity("Bob")).relay(net.url()).dialer(net.dialer())
        .media(dsip_phone::Media::Native(dsip_media::MediaConfig { source: dsip_media::Source::Tone { hz: 440.0 }, ..Default::default() }))
        .answer(AnswerPolicy::Accept).build().await.unwrap();

    alice.phone.hold_key_records(net.key_records());
    let mut call = alice.phone.call(bob.identity()).await.unwrap();
    let mut theirs = within("incoming call", bob.incoming()).await.unwrap().call;
    assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
    until("audio both ways", || call.media_received() && theirs.media_received()).await;

    call.add_video();
    // B§2.1: Bob's answer refuses the section it has no video for (port 0); the call is as it was
    until("the asking is settled", || call.video_ask() == dsip_phone::VideoAsk::Refused).await;
    assert!(!call.video() && !theirs.video());
    assert!(matches!(call.state(), dsip_phone::CallState::Answered { .. }));
    // a phone without video asks for none
    theirs.add_video();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(theirs.video_ask(), dsip_phone::VideoAsk::No, "nothing was sent");
    call.hang_up();
    assert_eq!(within("bye at Bob", theirs.ended()).await, "user.hangup");
}

/// A dialer whose relay can go away: the streams it gave are cut, and it refuses to dial.
struct Cut {
    to: std::sync::Arc<dyn dsip_transport::conn::Dialer>,
    down: std::sync::Arc<std::sync::atomic::AtomicBool>,
    cut: std::sync::Arc<tokio::sync::Notify>,
}

impl dsip_transport::conn::Dialer for Cut {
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

#[tokio::test]
async fn a_phone_whose_relay_is_gone_still_closes() {
    let net = Network::new();
    let (down, cut) = (std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)), std::sync::Arc::new(tokio::sync::Notify::new()));
    let dialer = Cut { to: net.dialer(), down: std::sync::Arc::clone(&down), cut: std::sync::Arc::clone(&cut) };
    let alice = Phone::builder().identity(net.identity("Alice")).relay(net.url()).dialer(std::sync::Arc::new(dialer)).build().await.expect("phone");
    // the relay goes: the connection is lost, and no new one can be made
    down.store(true, std::sync::atomic::Ordering::Relaxed);
    cut.notify_waiters();
    tokio::time::sleep(Duration::from_millis(500)).await;
    // §13.2: the phone redials with backoff for as long as it runs; closing it ends that
    tokio::time::timeout(Duration::from_secs(2), alice.close()).await.expect("the phone closes while its relay is away").expect("closed");
}

/// A call is hung up while the relay is away (§13.2: the connection is redialled, sessions are unaffected): the call
/// ends here at once, and the `bye` reaches the far end when the relay is back.
#[tokio::test]
async fn a_call_is_hung_up_while_the_relay_is_away() {
    let net = Network::new();
    let (down, cut) = (std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)), std::sync::Arc::new(tokio::sync::Notify::new()));
    let dialer = Cut { to: net.dialer(), down: std::sync::Arc::clone(&down), cut: std::sync::Arc::clone(&cut) };
    let alice = Phone::builder().identity(net.identity("Alice")).relay(net.url()).dialer(std::sync::Arc::new(dialer)).build().await.expect("phone");
    let bob = phone(&net, "Bob", AnswerPolicy::Accept).await;
    alice.hold_key_records(net.key_records());
    let mut call = alice.call(bob.identity()).await.unwrap();
    let mut theirs = within("incoming call", bob.incoming()).await.unwrap().call;
    assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));

    down.store(true, std::sync::atomic::Ordering::Relaxed);
    cut.notify_waiters();
    tokio::time::sleep(Duration::from_millis(500)).await;
    call.hang_up();
    tokio::time::timeout(Duration::from_secs(2), call.ended()).await.expect("the call ends here while the relay is away");
    assert!(matches!(theirs.state(), dsip_phone::CallState::Answered { .. }), "Bob has not heard yet");

    // the relay is back: the phone binds again, and what it held is sent
    down.store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(within("bye at Bob", theirs.ended()).await, "user.hangup");
    // and the phone works as before
    alice.hold_key_records(net.key_records());
    let mut again = alice.call(bob.identity()).await.unwrap();
    assert!(matches!(within("answer", again.outcome()).await, Outcome::Answered { .. }));
    again.hang_up();
}

/// The host says the network is back (`Phone::reconnect_now`): the relay is dialled at once, not after what is left
/// of a backoff that had grown while there was no network (§13.2).
#[tokio::test]
async fn a_phone_told_the_network_is_back_dials_its_relay_at_once() {
    let net = Network::new();
    let (down, cut) = (std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)), std::sync::Arc::new(tokio::sync::Notify::new()));
    let dialer = Cut { to: net.dialer(), down: std::sync::Arc::clone(&down), cut: std::sync::Arc::clone(&cut) };
    let alice = Phone::builder().identity(net.identity("Alice")).relay(net.url()).dialer(std::sync::Arc::new(dialer)).build().await.expect("phone");
    let bob = phone(&net, "Bob", AnswerPolicy::Accept).await;
    // said while the relay is connected: nothing happens
    alice.reconnect_now();

    // no network for long enough that the backoff has grown to many seconds
    down.store(true, std::sync::atomic::Ordering::Relaxed);
    cut.notify_waiters();
    tokio::time::sleep(Duration::from_secs(8)).await;

    down.store(false, std::sync::atomic::Ordering::Relaxed);
    alice.reconnect_now();
    alice.hold_key_records(net.key_records());
    let mut call = alice.call(bob.identity()).await.unwrap();
    let answered = tokio::time::timeout(Duration::from_secs(1), call.outcome()).await.expect("bound again within a second of the word");
    assert!(matches!(answered, Outcome::Answered { .. }));
    call.hang_up();
}
