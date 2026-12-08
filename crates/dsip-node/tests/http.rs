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
    let frame = |seq: i64| sign_hint(&hint_payload(&did, &did, &ep, seq, now, 1800, Some(&bundle_name(bundle.as_bytes()))), &k).frame();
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
    // the publisher posts the bundle, then the hint again
    let r = post_bundle(bundle.clone()).await.unwrap();
    assert_eq!(r.status(), 204, "{}", r.text().await.unwrap());
    assert_eq!(post_bundle(bundle.clone()).await.unwrap().status(), 204, "held already");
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
    let fat = dsip_core::envelope::sign(&hint_payload(&did, &did, &ep, now + 5, now, 1800, Some(&bundle_name(bundle.as_bytes()))), &k, &k.kid()).frame();
    assert_eq!(http.post(format!("{base}/dsip/v1/hints")).body(fat).send().await.unwrap().status(), 400);
    let info: serde_json::Value = http.get(format!("{base}/dsip/v1/node")).send().await.unwrap().json().await.unwrap();
    assert_eq!(info["peer_id"], id.to_string());
    // Pkarr's relay interface is withdrawn (profile §9, §10)
    assert_eq!(http.get(format!("{base}/{}", "y".repeat(52))).send().await.unwrap().status(), 404);
}
