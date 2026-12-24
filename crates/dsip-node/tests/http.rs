//! The HTTP hints API end to end (DHT Hints Profile §10): every route, over real HTTP, against a node whose overlay
//! is a real one-node Kademlia.

use std::sync::Arc;

use dsip_core::keys::KeyPair;
use dsip_dht::record::{bundle_bytes, bundle_name, hint_payload, sign_hint, Endpoint};

fn now_s() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

async fn serve(node: dsip_node::Node) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = dsip_node::router(Arc::new(node));
    tokio::spawn(async move { axum::serve(l, app).await });
    base
}

#[tokio::test]
async fn overlay_routes_verify_before_store() {
    let (h, id) = dsip_dht::node::start(Default::default()).await.unwrap();
    let base = serve(dsip_node::Node::new(Some(h), id.to_string(), None)).await;
    let http = reqwest::Client::new();
    let k = KeyPair::from_seed([9; 32]);
    let did = k.did();
    let ep = [Endpoint::signaling("wss://relay.example/dsip")];
    let now = now_s();
    // a thin hint names its credential bundle (profile §2, §2.1): here the subject's key record alone
    let bundle = String::from_utf8(bundle_bytes(&did, &[k.record_b64()], None, None)).unwrap();
    let frame = |at: i64| sign_hint(&hint_payload(&did, &did, &ep, at, 1800, Some(&bundle_name(bundle.as_bytes()))), &k).frame();
    let post_bundle = |body: String| http.post(format!("{base}/dsip/v1/credentials")).body(body).send();

    // the node lacks the bundle: 424, and nothing is stored
    let r = http.post(format!("{base}/dsip/v1/hints")).body(frame(now)).send().await.unwrap();
    assert_eq!(r.status(), 424, "{}", r.text().await.unwrap());
    let r: serde_json::Value = http.get(format!("{base}/dsip/v1/hints/{did}")).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["hints"].as_array().map(Vec::len), Some(0), "{r}");
    // a bundle that fails its check is refused: another identity's key record, bytes that are no bundle
    let foreign = String::from_utf8(bundle_bytes(&did, &[KeyPair::from_seed([8; 32]).record_b64()], None, None)).unwrap();
    assert_eq!(post_bundle(foreign).await.unwrap().status(), 400);
    assert_eq!(post_bundle("not a bundle".into()).await.unwrap().status(), 400);
    // §10.3 (2.0, spec-gap 255): one that names a member twice is none, equal values included
    assert_eq!(post_bundle(format!(r#"{{"subject":"{did}",{}"#, &bundle[1..])).await.unwrap().status(), 400);
    // the publisher posts the bundle, then the hint again
    let r = post_bundle(bundle.clone()).await.unwrap();
    assert_eq!(r.status(), 204, "{}", r.text().await.unwrap());
    assert_eq!(post_bundle(bundle.clone()).await.unwrap().status(), 204, "held already");
    // nor is a body an envelope that names a member twice (§10.2; 2.0, spec-gap 255)
    let twice = format!(r#"{{"payload":"e30",{}"#, &frame(now)[1..]);
    assert_eq!(http.post(format!("{base}/dsip/v1/hints")).body(twice).send().await.unwrap().status(), 400);
    let r = http.post(format!("{base}/dsip/v1/hints")).body(frame(now)).send().await.unwrap();
    assert_eq!(r.status(), 202, "{}", r.text().await.unwrap());
    let r = http.get(format!("{base}/dsip/v1/hints/{did}")).send().await.unwrap();
    assert_eq!(r.headers()["access-control-allow-origin"], "*");
    let r: serde_json::Value = r.json().await.unwrap();
    assert_eq!(r["hints"].as_array().map(Vec::len), Some(1), "{r}");
    assert_eq!(r["credentials"], serde_json::json!([bundle]), "the bundle the hint names, as a JSON string of its bytes");
    assert_eq!(http.post(format!("{base}/dsip/v1/hints")).body("not a frame").send().await.unwrap().status(), 400);
    assert_eq!(http.post(format!("{base}/dsip/v1/hints")).body(frame(now - 10)).send().await.unwrap().status(), 409,
               "§8.3: a lower seq loses to the held record");
    // a hint that presents credentials in its header is not a 2.0 hint (profile §2)
    let fat = dsip_core::envelope::sign(&hint_payload(&did, &did, &ep, now + 5, 1800, Some(&bundle_name(bundle.as_bytes()))), &k, &k.kid()).frame();
    assert_eq!(http.post(format!("{base}/dsip/v1/hints")).body(fat).send().await.unwrap().status(), 400);
    let info: serde_json::Value = http.get(format!("{base}/dsip/v1/node")).send().await.unwrap().json().await.unwrap();
    assert_eq!(info["peer_id"], id.to_string());
    // Pkarr's relay interface is withdrawn (profile §9, §10)
    assert_eq!(http.get(format!("{base}/{}", "y".repeat(52))).send().await.unwrap().status(), 404);
}

/// A hint signed by a device whose delegation lasts `lasts` seconds, with its credential bundle.
fn delegated_hint(lasts: i64) -> (String, String, String) {
    let (identity, device) = (KeyPair::generate(), KeyPair::generate());
    let now = now_s();
    let d = dsip_core::delegation::issue(&identity, &identity.kid(), &identity.did(), &device.did(), &["dsip.signaling"], None, now - 60, now - 60 + lasts);
    let bundle = String::from_utf8(bundle_bytes(&identity.did(), &[identity.record_b64(), device.record_b64()], Some(&d), None)).unwrap();
    let ep = [Endpoint::signaling("wss://relay.example/dsip")];
    let frame = sign_hint(&hint_payload(&identity.did(), &identity.did(), &ep, now, 1800, Some(&bundle_name(bundle.as_bytes()))), &device).frame();
    (identity.did(), bundle, frame)
}

#[tokio::test]
async fn a_bundle_whose_delegation_lasts_too_long_is_refused_unless_the_node_is_in_transition() {
    // §7.4 "Lifetime" (2.0, spec-gap 231), DHT Hints Profile §2.1; Impl (DSIP spec-gap 231): the transition setting
    use dsip_core::delegation::{DelegationLifetime, LifetimePolicy, DELEGATION_MAX_LIFETIME_S};
    let http = reqwest::Client::new();
    let post = |base: &str, path: &str, body: String| http.post(format!("{base}/dsip/v1/{path}")).body(body).send();

    let (h, id) = dsip_dht::node::start(Default::default()).await.unwrap();
    let required = serve(dsip_node::Node::new(Some(h), id.to_string(), None)).await;
    let (_, bundle, frame) = delegated_hint(DELEGATION_MAX_LIFETIME_S);
    assert_eq!(post(&required, "credentials", bundle).await.unwrap().status(), 204, "30 days: held");
    let r = post(&required, "hints", frame).await.unwrap();
    assert_eq!(r.status(), 202, "{}", r.text().await.unwrap());
    let (_, bundle, _) = delegated_hint(DELEGATION_MAX_LIFETIME_S + 1);
    assert_eq!(post(&required, "credentials", bundle).await.unwrap().status(), 400, "a second more: refused");
    let (did, a_year, frame) = delegated_hint(365 * 86_400);
    assert_eq!(post(&required, "credentials", a_year.clone()).await.unwrap().status(), 400);
    assert_eq!(post(&required, "hints", frame.clone()).await.unwrap().status(), 424, "and its hint has no bundle here");

    let seen = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counter = Arc::clone(&seen);
    let cfg = dsip_dht::node::NodeConfig {
        delegation_lifetime: LifetimePolicy::counting(DelegationLifetime::Optional, move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }),
        ..Default::default()
    };
    let (h, id) = dsip_dht::node::start(cfg).await.unwrap();
    let optional = serve(dsip_node::Node::new(Some(h), id.to_string(), None)).await;
    assert_eq!(post(&optional, "credentials", a_year.clone()).await.unwrap().status(), 204, "optional: taken as before the rule");
    assert_eq!(post(&optional, "hints", frame).await.unwrap().status(), 202);
    let r: serde_json::Value = http.get(format!("{optional}/dsip/v1/hints/{did}")).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["hints"].as_array().map(Vec::len), Some(1), "and served: {r}");
    assert_eq!(r["credentials"], serde_json::json!([a_year]));
    assert!(seen.load(std::sync::atomic::Ordering::Relaxed) >= 1, "each one let through is counted");
}

#[tokio::test]
async fn a_scheduled_hint_is_found_after_the_node_dropped_its_bundle() {
    // DHT Hints Profile §4 "Which bundles a node keeps" (2.0, spec-gap 244), §10; W§4.5: a waker posts the bundle a
    // scheduled hint names where a node lacks it, and so does every publisher
    use dsip_transport::hints::{endpoints, reachability, HintsClient, Published};
    use dsip_transport::waker::{publish_scheduled, DueHint};
    let (h, id) = dsip_dht::node::start(Default::default()).await.unwrap();
    let base = serve(dsip_node::Node::new(Some(h), id.to_string(), None)).await;
    let client = HintsClient::new(vec![base.clone()], None).unwrap();
    let identity = KeyPair::generate();
    let relay = endpoints(Some("wss://relay.example/dsip"), None);
    let documents = dsip_core::did::StaticResolver::default();
    let device = || {
        let (device, now) = (KeyPair::generate(), now_s());
        let d = dsip_core::delegation::issue(&identity, &identity.kid(), &identity.did(), &device.did(), &["dsip.signaling"], None, now - 60, now + 86_400);
        (device, d)
    };
    let signed = |(device, d): &(KeyPair, dsip_core::envelope::Envelope), at: i64, ttl: i64| reachability(&identity.did(), device, d, &relay, at, ttl);
    let sleeper = device();
    let first = signed(&sleeper, now_s(), 3);
    assert!(matches!(client.publish(&first).await[0].1, Published::Accepted { .. }), "424, the bundle, and the hint again");
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    assert!(client.lookup(&identity.did(), &documents, now_s()).await.is_none(), "expired: a gap");
    // four other devices' bundles come: the sleeper's, named by nothing, makes room
    let http = reqwest::Client::new();
    for _ in 0..4 {
        let other = signed(&device(), now_s(), 600).credentials.text;
        assert_eq!(http.post(format!("{base}/dsip/v1/credentials")).body(other).send().await.unwrap().status(), 204);
    }
    let next = signed(&sleeper, now_s(), 600);
    assert_eq!(next.credentials, first.credentials);
    assert_eq!(http.post(format!("{base}/dsip/v1/hints")).body(next.frame()).send().await.unwrap().status(), 424, "dropped");
    // the waker's turn
    let hint = dsip_wake::ScheduledHint { issued_at: now_s(), seq: now_s(), expires_at: now_s() + 600, frame: next.frame() };
    publish_scheduled(client.clone(), vec![DueHint { device: sleeper.0.did(), hint, credentials: Some(next.credentials.text.clone()) }]).await;
    let found = client.lookup(&identity.did(), &documents, now_s()).await.expect("found again");
    assert_eq!(found.credentials, Some(next.credentials.name.clone()));
    // and two devices that publish in turn are each found after their own turn
    let other = device();
    for turn in 1..=6 {
        let hint = signed(if turn % 2 == 0 { &sleeper } else { &other }, now_s() + turn, 600);
        assert!(matches!(client.publish(&hint).await[0].1, Published::Accepted { .. }));
        let found = client.lookup(&identity.did(), &documents, now_s()).await.expect("found");
        assert_eq!(found.credentials, Some(hint.credentials.name));
    }
}
