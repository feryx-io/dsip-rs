//! HTTP limits and metrics: the per-IP token bucket answers 429 (profile §10), `/metrics` is never limited and counts it.

use std::net::SocketAddr;
use std::sync::Arc;

async fn serve(node: dsip_node::Node) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = dsip_node::router(Arc::new(node)).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(l, app).await });
    base
}

fn limited(per_min: u32, trust: bool) -> dsip_node::Node {
    let mut n = dsip_node::Node::new(None, "-".into(), None);
    n.limits = dsip_node::Limits { http_per_ip_per_min: per_min, trust_forwarded_for: trust, ..Default::default() };
    n
}

#[tokio::test]
async fn the_sixth_request_in_a_minute_is_429_and_metrics_count_it() {
    let base = serve(limited(5, false)).await;
    let http = reqwest::Client::new();
    // a route that answers 404 on this node (it serves no numbers): what is counted is the request, not its answer
    let url = format!("{base}/dsip/v1/tn/%2B15551234567");
    for i in 0..5 {
        assert_eq!(http.get(&url).send().await.unwrap().status(), 404, "request {i} is admitted");
    }
    let r = http.get(&url).send().await.unwrap();
    assert_eq!(r.status(), 429);
    assert_eq!(r.headers()["retry-after"], "60");
    // metrics are never limited, and count both outcomes
    let m = http.get(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(m.status(), 200);
    let text = m.text().await.unwrap();
    assert!(text.contains("dsip_node_http_requests_total{route=\"/dsip/v1/tn/{tn}\",status=\"404\"} 5"), "{text}");
    assert!(text.contains("dsip_node_http_requests_total{route=\"/dsip/v1/tn/{tn}\",status=\"429\"} 1"), "{text}");
    assert!(text.contains("# TYPE dsip_node_http_requests_total counter"), "{text}");
    assert!(!text.contains("pkarr"), "Pkarr is withdrawn in 2.0 (Hints Profile §9): {text}");
}

#[tokio::test]
async fn forwarded_clients_get_their_own_buckets_only_when_trusted() {
    let http = reqwest::Client::new();
    for (trust, second) in [(true, 404), (false, 429)] {
        let base = serve(limited(1, trust)).await;
        let get = |ip: &'static str| http.get(format!("{base}/dsip/v1/tn/%2B15551234567")).header("x-forwarded-for", ip).send();
        assert_eq!(get("192.0.2.1").await.unwrap().status(), 404);
        assert_eq!(get("192.0.2.2").await.unwrap().status().as_u16(), second,
                   "trusted: another client; untrusted: the same socket address, already spent");
    }
}

#[test]
fn forwarded_for_is_honoured_only_from_loopback() {
    use std::net::IpAddr;
    let lo: IpAddr = "127.0.0.1".parse().unwrap();
    let far: IpAddr = "198.51.100.7".parse().unwrap();
    let client: IpAddr = "192.0.2.1".parse().unwrap();
    // the co-located relay: its client's address
    assert_eq!(dsip_node::client_ip(true, Some(lo), Some("192.0.2.1, 10.0.0.1")), Some(client));
    // anyone else naming an address: limited as itself
    assert_eq!(dsip_node::client_ip(true, Some(far), Some("192.0.2.1")), Some(far));
    // not trusted, or no header, or a header that is not an address: the connection's
    assert_eq!(dsip_node::client_ip(false, Some(lo), Some("192.0.2.1")), Some(lo));
    assert_eq!(dsip_node::client_ip(true, Some(lo), None), Some(lo));
    assert_eq!(dsip_node::client_ip(true, Some(lo), Some("nonsense")), Some(lo));
}

/// A hint of a new identity, and its credential bundle.
fn hint() -> (String, String) {
    use dsip_dht::record::{bundle_bytes, bundle_name, hint_payload, sign_hint, Endpoint};
    let k = dsip_core::keys::KeyPair::generate();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let bundle = String::from_utf8(bundle_bytes(&k.did(), &[k.record_b64()], None, None)).unwrap();
    let ep = [Endpoint::signaling("wss://relay.example/dsip")];
    (sign_hint(&hint_payload(&k.did(), &k.did(), &ep, now, 1800, Some(&bundle_name(bundle.as_bytes()))), &k).frame(), bundle)
}

#[tokio::test]
async fn a_client_is_limited_in_what_is_accepted_from_it_and_a_proxy_that_names_none_is_not() {
    // DHT Hints Profile §4 "A full store" (2.0, spec-gap 245)
    for trust in [true, false] {
        let (h, id) = dsip_dht::node::start(Default::default()).await.unwrap();
        let mut node = dsip_node::Node::new(Some(h), id.to_string(), None);
        node.limits = dsip_node::Limits { http_per_ip_per_min: 0, accepted_per_ip: 2, trust_forwarded_for: trust };
        let base = serve(node).await;
        let http = reqwest::Client::new();
        let post = |route: &'static str, body: String, ip: &'static str| http.post(format!("{base}/dsip/v1/{route}")).header("x-forwarded-for", ip).body(body).send();
        let (frame, bundle) = hint();
        // what is not accepted does not count
        for _ in 0..3 {
            assert_eq!(post("hints", frame.clone(), "192.0.2.1").await.unwrap().status(), 424);
        }
        assert_eq!(post("credentials", bundle, "192.0.2.1").await.unwrap().status(), 204);
        assert_eq!(post("hints", frame, "192.0.2.1").await.unwrap().status(), 202);
        let (_, another) = hint();
        let r = post("credentials", another.clone(), "192.0.2.1").await.unwrap();
        assert_eq!(r.status(), if trust { 429 } else { 204 }, "untrusted, the address is the proxy's own");
        if trust {
            assert_eq!(r.headers()["retry-after"], "1200");
            assert_eq!(post("hints", "x".into(), "192.0.2.1").await.unwrap().status(), 429);
        }
        assert_eq!(post("credentials", another, "192.0.2.2").await.unwrap().status(), 204);
    }
}

#[tokio::test]
async fn a_full_node_answers_503_for_a_hint_that_nobody_holds() {
    let cfg = dsip_dht::node::NodeConfig { max_records: Some(2), ..Default::default() };
    let (h, id) = dsip_dht::node::start(cfg).await.unwrap();
    let base = serve(dsip_node::Node::new(Some(h), id.to_string(), None)).await;
    let http = reqwest::Client::new();
    let mut answers = vec![];
    for _ in 0..12 {
        let (frame, bundle) = hint();
        // a bundle finds no place either once those of four nearer subjects wait for their hints
        let r = http.post(format!("{base}/dsip/v1/credentials")).body(bundle).send().await.unwrap();
        if r.status() == 503 {
            assert_eq!(r.headers()["retry-after"], "300");
            answers.push(503);
            continue;
        }
        assert_eq!(r.status(), 204);
        let r = http.post(format!("{base}/dsip/v1/hints")).body(frame).send().await.unwrap();
        answers.push(r.status().as_u16());
        if r.status() == 503 {
            assert_eq!(r.headers()["retry-after"], "300");
        } else {
            assert_eq!(r.json::<serde_json::Value>().await.unwrap()["held"], true);
        }
    }
    assert!(answers[0] == 202 && answers.contains(&503) && answers.iter().all(|a| [202, 503].contains(a)), "{answers:?}");
    let info: serde_json::Value = http.get(format!("{base}/dsip/v1/node")).send().await.unwrap().json().await.unwrap();
    assert_eq!(info["overlay"]["no_room"].as_u64().unwrap() as usize, answers.iter().filter(|a| **a == 503).count(), "{info}");
    let m = http.get(format!("{base}/metrics")).send().await.unwrap().text().await.unwrap();
    assert!(m.contains("dsip_node_overlay_max_bytes 4294967296") && m.contains("dsip_node_overlay_shed_total"), "{m}");
}
