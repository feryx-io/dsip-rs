//! Two phones with native media, one of which holds the call: what each hears, in silence and with something played, and
//! what becomes of a camera.
//!
//! Spec: §12.8 "Hold", B§5.3 (spec-gap 270).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dsip_media::{Backend, MediaConfig, Source, VideoConfig, VideoFeed, VideoFrame};
use dsip_phone::{AddedMedia, AnswerPolicy, Call, HoldState, Media, Outcome, Phone};
use dsip_testkit::Network;
use tokio::sync::mpsc;

/// A phone that sends a tone, and counts the audio and video that reach it.
struct Side {
    phone: Phone,
    camera: mpsc::UnboundedSender<VideoFrame>,
    audio: Arc<AtomicU64>,
    video: Arc<AtomicU64>,
}

fn count<T: Send + 'static>(mut rx: mpsc::UnboundedReceiver<T>) -> Arc<AtomicU64> {
    let n = Arc::new(AtomicU64::new(0));
    let seen = n.clone();
    tokio::spawn(async move {
        while rx.recv().await.is_some() {
            seen.fetch_add(1, Ordering::Relaxed);
        }
    });
    n
}

async fn side(net: &Network, name: &str, answer: AnswerPolicy, video: bool) -> Side {
    let ((tap, heard), (sink, seen)) = (mpsc::unbounded_channel(), mpsc::unbounded_channel());
    let (camera, feed) = VideoFeed::channel();
    let media = MediaConfig {
        source: Source::Tone { hz: 440.0 },
        tap_in: Some(tap),
        video: video.then(|| VideoConfig { source: Some(feed), sink: Some(sink), ..Default::default() }),
        ..Default::default()
    };
    let phone = Phone::builder().identity(net.identity(name)).relay(net.url()).dialer(net.dialer()).media(Media::Native(media)).answer(answer)
        .added_media(AddedMedia::Exchange).build().await.unwrap();
    let frames = camera.clone();
    tokio::spawn(async move {
        for n in 0u32.. {
            let mut f = vec![0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0xda, 0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80, 0, 0, 0, 1, 0x65];
            f.extend((0..900u32).map(|i| ((n + i) % 250 + 1) as u8));
            if frames.send(VideoFrame { data: f.into(), keyframe: true, timestamp: n * 3_000 }).is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(33)).await;
        }
    });
    Side { phone, camera, audio: count(heard), video: count(seen) }
}

async fn until(what: &str, want: impl Fn() -> bool) {
    let wait = async {
        while !want() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(dsip_testkit::TIMEOUT, wait).await.unwrap_or_else(|_| panic!("not in time: {what}"));
}

/// `n` goes on rising.
async fn flows(what: &str, n: &AtomicU64) {
    let from = n.load(Ordering::Relaxed);
    until(what, || n.load(Ordering::Relaxed) > from + 10).await;
}

/// `n` stands still, once what was on its way has come.
async fn still(what: &str, n: &AtomicU64) {
    tokio::time::sleep(Duration::from_millis(300)).await;
    let from = n.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(n.load(Ordering::Relaxed), from, "{what}");
}

fn holds(call: &Call, ours: bool, theirs: bool) -> bool {
    *call.hold_state().borrow() == HoldState { ours, theirs }
}

async fn call(net: &Network, video: bool) -> (Side, Side, Call, Call) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (alice, bob) = (side(net, "Alice", AnswerPolicy::Ring, video).await, side(net, "Bob", AnswerPolicy::Ring, video).await);
    alice.phone.hold_key_records(net.key_records());
    let to = bob.phone.identity();
    let mut call = if video { alice.phone.video_call(to).await.unwrap() } else { alice.phone.call(to).await.unwrap() };
    let incoming = tokio::time::timeout(dsip_testkit::TIMEOUT, bob.phone.incoming()).await.unwrap().unwrap();
    let theirs = if video { incoming.accept_with_video() } else { incoming.accept() };
    assert!(matches!(call.outcome().await, Outcome::Answered { .. }));
    flows("audio at Alice", &alice.audio).await;
    flows("audio at Bob", &bob.audio).await;
    (alice, bob, call, theirs)
}

#[tokio::test]
async fn a_held_call_is_silent_both_ways_until_it_is_resumed() {
    let net = Network::new();
    let (alice, bob, call, theirs) = call(&net, false).await;
    call.hold();
    until("both know", || holds(&call, true, false) && holds(&theirs, false, true)).await;
    tokio::join!(still("Alice hears nothing", &alice.audio), still("Bob hears nothing", &bob.audio));
    // the held party holds too: the call goes on only when both have resumed
    theirs.hold();
    until("both hold", || holds(&call, true, true) && holds(&theirs, true, true)).await;
    call.resume();
    until("Bob still holds", || holds(&call, false, true) && holds(&theirs, true, false)).await;
    tokio::join!(still("Alice hears nothing yet", &alice.audio), still("Bob hears nothing yet", &bob.audio));
    theirs.resume();
    until("nobody holds", || holds(&call, false, false) && holds(&theirs, false, false)).await;
    flows("audio at Alice again", &alice.audio).await;
    flows("audio at Bob again", &bob.audio).await;
    call.hang_up();
}

#[tokio::test]
async fn the_held_party_hears_what_the_holder_plays() {
    let net = Network::new();
    let (alice, bob, call, theirs) = call(&net, false).await;
    alice.phone.set_hold_audio(Source::Tone { hz: 880.0 });
    call.hold();
    until("both know", || holds(&call, true, false) && holds(&theirs, false, true)).await;
    flows("what Alice plays, at Bob", &bob.audio).await;
    still("Alice hears nothing", &alice.audio).await;
    call.resume();
    until("nobody holds", || holds(&call, false, false) && holds(&theirs, false, false)).await;
    flows("audio at Alice again", &alice.audio).await;
    flows("audio at Bob again", &bob.audio).await;
    // one tone, not the played one beside it: 50 frames a second
    let from = bob.audio.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let n = bob.audio.load(Ordering::Relaxed) - from;
    assert!((30..70).contains(&n), "{n} frames in a second");
    call.hang_up();
}

#[tokio::test]
async fn a_hold_and_a_resume_at_once_from_both_sides_agree_in_the_end() {
    let net = Network::new();
    let (alice, bob, call, theirs) = call(&net, false).await;
    call.hold();
    theirs.hold();
    until("both hold", || holds(&call, true, true) && holds(&theirs, true, true)).await;
    call.resume();
    theirs.resume();
    until("nobody holds", || holds(&call, false, false) && holds(&theirs, false, false)).await;
    // a hold and its end, asked for at once
    call.hold();
    call.resume();
    until("the end of it", || holds(&call, false, false) && holds(&theirs, false, false)).await;
    flows("audio at Alice", &alice.audio).await;
    flows("audio at Bob", &bob.audio).await;
    call.hang_up();
}

#[tokio::test]
async fn cameras_stay_off_after_a_hold_until_their_users_turn_them_on() {
    if !Backend::available().contains(&Backend::Forge) {
        return; // video is the forge backend's for now
    }
    let net = Network::new();
    let (alice, bob, call, theirs) = call(&net, true).await;
    flows("video at Alice", &alice.video).await;
    flows("video at Bob", &bob.video).await;
    call.hold();
    until("both know", || holds(&call, true, false) && holds(&theirs, false, true)).await;
    assert!(!call.sends_video() && !theirs.sends_video());
    tokio::join!(still("no video at Alice", &alice.video), still("no video at Bob", &bob.video));
    call.resume();
    until("nobody holds", || holds(&call, false, false) && holds(&theirs, false, false)).await;
    flows("audio at Alice again", &alice.audio).await;
    tokio::join!(still("no video at Alice yet", &alice.video), still("no video at Bob yet", &bob.video));
    call.add_video();
    flows("Alice's camera, at Bob", &bob.video).await;
    assert!(call.sends_video());
    call.hang_up();
    drop((alice.camera, bob.camera));
}
