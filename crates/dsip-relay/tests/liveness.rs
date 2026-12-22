//! A relay ends the binding of a device that vanished without closing its connection, and keeps one that is there.
//! Found on the public relays: connections silent for more than two weeks, each still a binding.
//!
//! Spec: §13.2 (Ping/Pong keepalive; either side MAY close after 90 s with no traffic and no Pong).

use std::time::Duration;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::sign;
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_relay::{RelayConfig, RelayServer};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::liveness::LivenessConfig;
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

/// Bind a device to `relay` over a pipe; returns its connection and the relay's task for it.
async fn bind(relay: &RelayServer, seed: u8) -> (Connection, tokio::task::JoinHandle<()>) {
    let now = now_s();
    let (identity, device) = (KeyPair::from_seed([seed; 32]), KeyPair::from_seed([seed.wrapping_add(100); 32]));
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), now - 60, now + 86_400, &["dsip.signaling"], Some(&device.mls_public()));
    let (ours, theirs) = tokio::io::duplex(1 << 17);
    let r = relay.clone();
    let served = tokio::spawn(async move {
        let _ = r.accept(theirs, "device").await;
    });
    let params = ConnectParams {
        url: "wss://relay.test/dsip".into(),
        tls: None,
        device: &device,
        on_behalf_of: Some(identity.did()),
        delegations: vec![sign(&p, &identity, &identity.kid())],
        revocations: vec![],
        supported: Supported::all_known(),
    };
    let conn = Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound");
    (conn, served)
}

fn relay() -> RelayServer {
    let liveness = LivenessConfig { ping_after: Duration::from_millis(100), dead_after: Duration::from_millis(400) };
    RelayServer::new(KeyPair::generate(), StaticResolver::default(), RelayConfig { liveness, ..RelayConfig::default() })
}

#[tokio::test]
async fn a_connection_that_says_nothing_is_closed_as_dead() {
    let relay = relay();
    // the connection stays open, and nothing reads it: no frame, no Pong to the relay's Pings
    let (conn, served) = bind(&relay, 1).await;
    tokio::time::timeout(Duration::from_secs(3), served).await.expect("the relay ended the binding").unwrap();
    drop(conn);
}

#[tokio::test]
async fn a_quiet_connection_that_answers_pings_stays() {
    let relay = relay();
    let (mut conn, served) = bind(&relay, 2).await;
    // the device reads, and has nothing to say: its WebSocket answers the relay's Pings
    let reading = tokio::spawn(async move {
        let _ = conn.recv().await;
    });
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(!served.is_finished(), "three times dead_after, and still bound");
    reading.abort();
}

/// The client's half: a relay that vanished without closing (the network gone, the computer asleep and awake again)
/// is found out by the Pings it does not answer, and the connection ends with an error its owner dials again on.
#[tokio::test(start_paused = true)]
async fn a_client_whose_relay_went_silent_gives_the_connection_up() {
    let relay = RelayServer::new(KeyPair::generate(), StaticResolver::default(), RelayConfig::default());
    let now = now_s();
    let (identity, device) = (KeyPair::from_seed([3; 32]), KeyPair::from_seed([103; 32]));
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), now - 60, now + 86_400, &["dsip.signaling"], Some(&device.mls_public()));
    // the path between them, which stops carrying anything when told to and closes neither end
    let (ours, mut path_a) = tokio::io::duplex(1 << 17);
    let (mut path_b, theirs) = tokio::io::duplex(1 << 17);
    let cut = std::sync::Arc::new(tokio::sync::Notify::new());
    let cut_ = cut.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut path_a, &mut path_b) => {}
            _ = cut_.notified() => {}
        }
        std::future::pending::<()>().await;
    });
    let r = relay.clone();
    tokio::spawn(async move {
        let _ = r.accept(theirs, "device").await;
    });
    let params = ConnectParams {
        url: "wss://relay.test/dsip".into(),
        tls: None,
        device: &device,
        on_behalf_of: Some(identity.did()),
        delegations: vec![sign(&p, &identity, &identity.kid())],
        revocations: vec![],
        supported: Supported::all_known(),
    };
    let mut conn = Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound");

    // quiet, and the relay there: Pings answered, the connection stays
    assert!(tokio::time::timeout(Duration::from_secs(200), conn.recv()).await.is_err(), "nothing to receive, and no error");

    cut.notify_one();
    let began = tokio::time::Instant::now();
    let ended = tokio::time::timeout(Duration::from_secs(300), conn.recv()).await.expect("the connection was given up");
    assert!(matches!(ended, Err(dsip_transport::Error::Silent(90))), "{ended:?}");
    assert!(began.elapsed() <= Duration::from_secs(95), "within §13.2's 90 s: {:?}", began.elapsed());
}
