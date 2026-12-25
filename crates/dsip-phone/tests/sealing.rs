//! A phone whose callee's key is not found places no call; the user may choose to call in clear, for that call only; a key
//! that the hints node gives after a refusal is used; and both sides' applications can show whether a call is sealed.
//!
//! Spec: §10.4 "Who seals", "A key that was not found" (2.0, spec-gap 257).

use std::time::{Duration, Instant};

use dsip_phone::{AnswerPolicy, Error, Outcome, Phone, PhoneBuilder};
use dsip_testkit::Network;
use dsip_transport::hints::HintsClient;

fn builder(net: &Network, name: &str) -> PhoneBuilder {
    Phone::builder().identity(net.identity(name)).relay(net.url()).dialer(net.dialer()).answer(AnswerPolicy::Ring)
}

async fn within<T>(what: &str, f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(dsip_testkit::TIMEOUT, f).await.unwrap_or_else(|_| panic!("no {what} within {:?}", dsip_testkit::TIMEOUT))
}

fn not_found(r: dsip_phone::Result<dsip_phone::Call>, who: &str) -> bool {
    matches!(r, Err(Error::KeyNotFound(did)) if did == who)
}

/// Wait until `call` says whether its bodies are sealed; what it says.
async fn sealed(call: &dsip_phone::Call) -> bool {
    within("a word on the bodies", async { call.bodies_sealed().wait_for(Option::is_some).await.unwrap().unwrap() }).await
}

#[tokio::test]
async fn a_callee_whose_key_was_not_found_is_called_only_by_choice_and_for_one_call() {
    let net = Network::new();
    let (alice, bob) = (builder(&net, "Alice").build().await.unwrap(), builder(&net, "Bob").build().await.unwrap());
    assert!(not_found(alice.call(bob.identity()).await, bob.identity()));
    assert!(not_found(alice.video_call(bob.identity()).await, bob.identity()));

    let mut call = alice.call_in_clear(bob.identity(), false).await.unwrap();
    // the first call Bob hears of is this one: the relay delivers in order, and nothing went out before it
    let incoming = within("the call", bob.incoming()).await.unwrap();
    assert_eq!(incoming.call.session(), call.session());
    assert!(!sealed(&call).await && !sealed(&incoming.call).await, "both sides can show it");
    let mut theirs = incoming.accept();
    assert!(matches!(within("answer", call.outcome()).await, Outcome::Answered { .. }));
    assert!(!sealed(&call).await, "to the end of the call");
    call.hang_up();
    within("the end", theirs.ended()).await;
    // Bob's identity's key came with his answer or it did not; it is not the choice that decides the next call
    let next = alice.call(bob.identity()).await;
    match next {
        Err(Error::KeyNotFound(_)) => {}
        Ok(call) => assert!(sealed(&call).await, "a call without the choice is sealed"),
        Err(e) => panic!("{e}"),
    }
}

#[tokio::test]
async fn a_key_held_seals_the_call_and_a_hints_node_that_is_away_does_not_hold_it_up() {
    let net = Network::new();
    // nothing listens there
    let gone = format!("http://{}", tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap());
    let alice = builder(&net, "Alice").hints(HintsClient::new(vec![gone], None).unwrap()).build().await.unwrap();
    let bob = builder(&net, "Bob").build().await.unwrap();
    alice.hold_key_records(bob.key_records());
    let started = Instant::now();
    let call = alice.call(bob.identity()).await.unwrap();
    assert!(started.elapsed() < Duration::from_millis(900), "asked once: {:?}", started.elapsed());
    assert!(sealed(&call).await);
    assert!(sealed(&within("the call", bob.incoming()).await.unwrap().call).await);
    // the choice, when there is a key, changes nothing
    assert!(sealed(&alice.call_in_clear(bob.identity(), false).await.unwrap()).await);
}

/// A server before the hints node at `node` that refuses the first `n` questions with `429`.
async fn refusing(node: String, n: usize) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", tcp.local_addr().unwrap());
    tokio::spawn(async move {
        let mut asked = 0;
        while let Ok((mut s, _)) = tcp.accept().await {
            asked += 1;
            let mut buf = vec![0u8; 16_384];
            if asked <= n {
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 429 Too Many Requests\r\nretry-after: 1\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
                continue;
            }
            let mut up = tokio::net::TcpStream::connect(node.trim_start_matches("http://")).await.unwrap();
            tokio::spawn(async move { tokio::io::copy_bidirectional(&mut s, &mut up).await });
        }
    });
    url
}

#[tokio::test]
async fn a_hints_node_that_refuses_at_first_is_asked_again_and_the_call_is_sealed() {
    let net = Network::new();
    let node = dsip_testkit::hints_node().await;
    let bob_id = net.identity("Bob");
    let endpoints = dsip_transport::hints::endpoints(Some(net.url()), None);
    let hint = dsip_transport::hints::reachability(&bob_id.meta.identity, &bob_id.device, &bob_id.delegation, &endpoints, dsip_transport::now_s(), 3600);
    HintsClient::new(vec![node.clone()], None).unwrap().publish(&hint).await;
    let bob = Phone::builder().identity(bob_id).relay(net.url()).dialer(net.dialer()).answer(AnswerPolicy::Ring).build().await.unwrap();

    let hints = HintsClient::new(vec![refusing(node, 1).await], None).unwrap();
    let alice = builder(&net, "Alice").hints(hints).build().await.unwrap();
    let call = within("the call", alice.call(bob.identity())).await.unwrap();
    assert!(sealed(&call).await);
    assert!(sealed(&within("the call", bob.incoming()).await.unwrap().call).await);
}
