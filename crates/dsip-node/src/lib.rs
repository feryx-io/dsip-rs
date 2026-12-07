//! `dsip-node` — a deployable DSIP hints node: a member of DSIP's own overlay, and an HTTP hints API for clients
//! that do not join it (browsers, light clients).
//!
//! Spec: sections owned by this crate — DHT Reachability Hints Profile §10 (HTTP access, v0.11; 2.0, spec-gap 205):
//! the routes, their answers, and verify-before-store on each (the overlay's own evaluation for §2 records and
//! §2.1 credential bundles, `424` for a hint whose bundle the node lacks), and Number Attestation Profile N§6 route
//! 1 (number bindings at `/dsip/v1/tn/<tn>`, checked by [`dsip_number::store`]). It is a hints tier only (§8.1): it
//! never answers with authority, and every client verifies what it receives, so withholding is its only power.
//! Pkarr and the Mainline DHT are withdrawn in 2.0 (Hints Profile §9, spec-gap 201): the `/<z32>` interface is gone.
//! Plan: `impl/docs/dsip-node-plan.md`.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod config;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, MatchedPath, Path, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::sync::Mutex;

/// The node's shared state: the overlay handle, the HTTP limits and counters, and the number bindings it holds.
///
/// Spec: none (infrastructure).
pub struct Node {
    /// The DSIP overlay (libp2p Kademlia), when this node is a member.
    pub overlay: Option<dsip_dht::node::Handle>,
    /// This node's overlay PeerId, for `/dsip/v1/node`.
    pub peer_id: String,
    /// The state directory, when the node has one (the overlay keeps its identity, peers and records there).
    pub state: Option<config::StateDir>,
    /// HTTP limits.
    pub limits: Limits,
    /// Counters for `/metrics`.
    pub metrics: Metrics,
    buckets: std::sync::Mutex<HashMap<IpAddr, (f64, std::time::Instant)>>,
    /// Number bindings (N§6 route 1), when this node serves them.
    pub numbers: Option<Numbers>,
}

/// Number bindings held, and the policy they are verified against before they are stored.
///
/// Spec: Number Attestation Profile N§6 (route 1); README `tn-binding` `check: "store"`.
/// Impl: held in memory only; publishers re-`PUT` as they renew, which a binding's ≤ 7-day life requires anyway.
pub struct Numbers {
    /// The STI-CA trust list and the x5u chains this node can fetch.
    pub policy: dsip_number::Policy,
    /// Bindings held, by E.164 number.
    pub held: Mutex<HashMap<String, Vec<String>>>,
}

/// HTTP limits (profile §10: a node MAY limit request rates, answering 429).
///
/// Spec: DHT Reachability Hints Profile §10.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Requests per client IP per minute (a token bucket of this size, refilled evenly); 0 turns it off.
    pub http_per_ip_per_min: u32,
    /// Take the client IP from the first `X-Forwarded-For` entry on loopback connections (the co-located relay's
    /// proxy sets it, replacing any the client sent); other connections are limited by their own address.
    pub trust_forwarded_for: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { http_per_ip_per_min: 120, trust_forwarded_for: false }
    }
}

/// Counters exposed at `/metrics`.
///
/// Spec: none (infrastructure).
#[derive(Debug, Default)]
pub struct Metrics {
    /// HTTP requests by (route, status).
    pub http: std::sync::Mutex<BTreeMap<(String, u16), u64>>,
}

impl Node {
    /// A node with default limits and empty counters.
    pub fn new(overlay: Option<dsip_dht::node::Handle>, peer_id: String, state: Option<config::StateDir>) -> Node {
        Node { overlay, peer_id, state, limits: Limits::default(), metrics: Metrics::default(), buckets: Default::default(), numbers: None }
    }

    /// Take one token from `ip`'s bucket; `false` when it is empty.
    fn admit(&self, ip: IpAddr) -> bool {
        let per_min = self.limits.http_per_ip_per_min as f64;
        if per_min == 0.0 {
            return true;
        }
        let now = std::time::Instant::now();
        let mut b = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if b.len() > 100_000 {
            // full buckets carry no information: drop them before the map grows without bound
            b.retain(|_, (tokens, at)| *tokens + now.duration_since(*at).as_secs_f64() * per_min / 60.0 < per_min);
        }
        let (tokens, at) = b.entry(ip).or_insert((per_min, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * per_min / 60.0).min(per_min);
        *at = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn now_s() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// The HTTP hints API (profile §10), with `Access-Control-Allow-Origin: *` on every answer.
///
/// Spec: DHT Reachability Hints Profile §10.
pub fn router(node: Arc<Node>) -> Router {
    Router::new()
        .route("/dsip/v1/node", get(node_info))
        .route("/dsip/v1/hints/{did}", get(overlay_get))
        .route("/dsip/v1/hints", post(overlay_post))
        .route("/dsip/v1/credentials", post(credentials_post))
        .route("/dsip/v1/tn/{tn}", get(tn_get).put(tn_put))
        .route("/metrics", get(metrics))
        .layer(axum::middleware::from_fn_with_state(node.clone(), limit_and_count))
        .layer(axum::middleware::map_response(|mut r: Response| async move {
            r.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
            r
        }))
        .with_state(node)
}

/// The address a request is limited as: the connection's, or with `trust` the first `X-Forwarded-For` entry — but only
/// on a loopback connection, the co-located relay that proxies `/dsip/v1/` and sets the header. Honouring it from
/// anyone else would let a client name any address and dodge its bucket.
///
/// Spec: none (infrastructure).
pub fn client_ip(trust: bool, peer: Option<IpAddr>, forwarded_for: Option<&str>) -> Option<IpAddr> {
    let forwarded = forwarded_for.and_then(|v| v.split(',').next()).and_then(|v| v.trim().parse::<IpAddr>().ok());
    match (trust, peer) {
        (true, Some(p)) if p.is_loopback() => forwarded.or(Some(p)),
        _ => peer,
    }
}

/// The per-IP rate limit (429) and the request counters, around every route.
///
/// Spec: DHT Reachability Hints Profile §10 (a node MAY limit request rates, answering 429).
async fn limit_and_count(State(node): State<Arc<Node>>, req: Request, next: axum::middleware::Next) -> Response {
    let route = req.extensions().get::<MatchedPath>().map(|m| m.as_str().to_string()).unwrap_or_else(|| "other".into());
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let header = req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok());
    let ip = client_ip(node.limits.trust_forwarded_for, peer, header);
    let resp = if route != "/metrics" && ip.is_some_and(|ip| !node.admit(ip)) {
        (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "60")], "rate-limited").into_response()
    } else {
        next.run(req).await
    };
    *node.metrics.http.lock().unwrap_or_else(|e| e.into_inner()).entry((route, resp.status().as_u16())).or_default() += 1;
    resp
}

/// `GET /dsip/v1/tn/<tn>`: `{"bindings": [...]}`, the unexpired bindings held for the number, newest first; 404 when
/// this node serves no numbers. Readers verify every one and choose (N§7).
///
/// Spec: Number Attestation Profile N§6 (route 1).
async fn tn_get(State(node): State<Arc<Node>>, Path(tn): Path<String>) -> Response {
    let Some(n) = &node.numbers else { return (StatusCode::NOT_FOUND, "numbers not served").into_response() };
    let held = n.held.lock().await.get(&tn).cloned().unwrap_or_default();
    Json(json!({"bindings": dsip_number::live(&held, now_s())})).into_response()
}

/// `PUT /dsip/v1/tn/<tn>`: steps 1–5, the path's number, then the held-set rules: 204 stored or the same binding,
/// 409 older or full, 400 rejected.
///
/// Spec: Number Attestation Profile N§6 (route 1); README `tn-binding` `check: "store"`.
async fn tn_put(State(node): State<Arc<Node>>, Path(tn): Path<String>, body: Bytes) -> Response {
    let Some(n) = &node.numbers else { return (StatusCode::NOT_FOUND, "numbers not served").into_response() };
    let Ok(binding) = std::str::from_utf8(&body) else { return (StatusCode::BAD_REQUEST, "malformed").into_response() };
    let mut held = n.held.lock().await;
    let current = held.get(&tn).cloned().unwrap_or_default();
    match dsip_number::store(&tn, binding.trim(), &current, now_s(), &n.policy) {
        dsip_number::StoreOutcome::Stored(set) => {
            held.insert(tn, set);
            StatusCode::NO_CONTENT.into_response()
        }
        dsip_number::StoreOutcome::Kept("same") => StatusCode::NO_CONTENT.into_response(),
        dsip_number::StoreOutcome::Kept(r) => (StatusCode::CONFLICT, r).into_response(),
        dsip_number::StoreOutcome::Rejected(r) => (StatusCode::BAD_REQUEST, r).into_response(),
    }
}

/// `GET /metrics`: Prometheus text exposition.
///
/// Spec: none (infrastructure).
async fn metrics(State(node): State<Arc<Node>>) -> Response {
    let mut out = String::new();
    let mut gauge = |name: &str, help: &str, kind: &str, lines: Vec<(String, f64)>| {
        out += &format!("# HELP {name} {help}\n# TYPE {name} {kind}\n");
        for (labels, v) in lines {
            out += &format!("{name}{labels} {v}\n");
        }
    };
    if let Some(h) = &node.overlay {
        if let Ok(s) = h.stats().await {
            gauge("dsip_node_overlay_peers", "Peers in the overlay routing table.", "gauge", vec![(String::new(), s.routing_peers as f64)]);
            gauge("dsip_node_overlay_records", "Overlay records held.", "gauge", vec![(String::new(), s.stored as f64)]);
            gauge("dsip_node_overlay_max_records", "The bound on overlay records held (max_records).", "gauge", vec![(String::new(), s.max_records as f64)]);
            gauge("dsip_node_overlay_replicated_total", "Records the paced pass re-announced.", "counter", vec![(String::new(), s.replicated as f64)]);
            gauge("dsip_node_overlay_pruned_total", "Records the paced pass deleted because they no longer verify.", "counter", vec![(String::new(), s.pruned as f64)]);
            gauge("dsip_node_overlay_puts_accepted_total", "Inbound overlay PUTs stored.", "counter", vec![(String::new(), s.puts_accepted as f64)]);
            gauge("dsip_node_overlay_puts_rejected_total", "Inbound overlay PUTs refused, by reason.", "counter",
                  s.puts_rejected.iter().map(|(r, n)| (format!("{{reason=\"{r}\"}}"), *n as f64)).collect());
            gauge("dsip_node_overlay_bans_total", "Peers banned after spending their rejection budget.", "counter", vec![(String::new(), s.bans as f64)]);
            gauge("dsip_node_overlay_banned", "Peers banned now.", "gauge", vec![(String::new(), s.banned as f64)]);
            gauge("dsip_node_overlay_refused_connections_total", "Connections refused from banned IPs.", "counter",
                  vec![(String::new(), s.refused_connections as f64)]);
        }
    }
    let http = node.metrics.http.lock().unwrap_or_else(|e| e.into_inner()).clone();
    gauge("dsip_node_http_requests_total", "HTTP requests by route and status.", "counter",
          http.iter().map(|((r, c), n)| (format!("{{route=\"{r}\",status=\"{c}\"}}"), *n as f64)).collect());
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], out).into_response()
}

/// `GET /dsip/v1/hints/<did>`: the overlay records for a DID that verify and are unexpired, and the credential
/// bundles they name, each as a JSON string of its bytes.
///
/// Spec: DHT Reachability Hints Profile §10, §2, §2.1, §4.
async fn overlay_get(State(node): State<Arc<Node>>, Path(did): Path<String>) -> Response {
    let Some(h) = &node.overlay else { return StatusCode::NOT_FOUND.into_response() };
    match h.get(did).await {
        Ok(out) => {
            // each peer holding the record returns its copy: one entry per distinct verified record
            let mut hints: Vec<&String> = vec![];
            for (frame, v) in &out.candidates {
                if v["verdict"] == "accept" && !hints.contains(&frame) {
                    hints.push(frame);
                }
            }
            // the bundles those records name, and no other
            let named: Vec<String> = hints.iter().filter_map(|f| credentials_named(f)).collect();
            let credentials: Vec<&String> = out.credentials.iter().filter(|b| named.contains(&dsip_dht::record::bundle_name(b.as_bytes()))).collect();
            Json(json!({"hints": hints, "credentials": credentials})).into_response()
        }
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()).into_response(),
    }
}

/// The name of the credential bundle a hint's frame names, unverified.
fn credentials_named(frame: &str) -> Option<String> {
    let env = dsip_core::envelope::Envelope::from_frame(frame).ok()?;
    let p: Value = serde_json::from_slice(&dsip_core::b64::decode(&env.payload)?).ok()?;
    p["credentials"].as_str().map(String::from)
}

/// `POST /dsip/v1/hints`: a §2 record, verified before it is stored and put on the overlay: 202 stored; 409 a held
/// record wins (§8.3); 424 the node does not hold the bundle it names; 400 rejected.
///
/// Spec: DHT Reachability Hints Profile §10, §4.
async fn overlay_post(State(node): State<Arc<Node>>, body: String) -> Response {
    let Some(h) = &node.overlay else { return StatusCode::NOT_FOUND.into_response() };
    // the overlay verifies before it stores: `Ok` is stored (here, and on the peers that acknowledged), an error
    // is a refusal (§4: unverifiable, or its bundle is not held; §8.3: superseded by a held record) or a stopped node
    match h.publish(body.trim().to_string()).await {
        Ok(out) => (StatusCode::ACCEPTED, Json(json!({"key": out.key, "acknowledged": out.acknowledged}))).into_response(),
        Err(e) => {
            let status = match &e {
                dsip_dht::error::Error::Unverifiable(_) => StatusCode::BAD_REQUEST,
                dsip_dht::error::Error::Superseded(_) => StatusCode::CONFLICT,
                dsip_dht::error::Error::CredentialsMissing => StatusCode::FAILED_DEPENDENCY,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            (status, e.to_string()).into_response()
        }
    }
}

/// `POST /dsip/v1/credentials`: a §2.1 bundle, as its bytes, checked before it is stored and put on the overlay
/// under its own key: 204 stored, or held already; 400 rejected.
///
/// Spec: DHT Reachability Hints Profile §10, §2.1, §3. The body is taken as it was sent: a bundle is its bytes.
async fn credentials_post(State(node): State<Arc<Node>>, body: Bytes) -> Response {
    let Some(h) = &node.overlay else { return StatusCode::NOT_FOUND.into_response() };
    if body.len() > dsip_dht::record::BUNDLE_MAX_BYTES {
        return (StatusCode::BAD_REQUEST, "credentials-invalid").into_response();
    }
    match h.publish_bundle(body.to_vec()).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e @ dsip_dht::error::Error::Unverifiable(_)) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()).into_response(),
    }
}

/// `GET /dsip/v1/node`: what this node is, for operators and directories.
///
/// Spec: none (infrastructure).
async fn node_info(State(node): State<Arc<Node>>) -> Json<Value> {
    let overlay = match &node.overlay {
        Some(h) => h.stats().await.ok().map(|s| json!({"peers": s.routing_peers, "records": s.stored, "max_records": s.max_records,
                                                        "replicated": s.replicated, "pruned": s.pruned})),
        None => None,
    };
    Json(json!({"peer_id": node.peer_id, "overlay": overlay, "version": env!("CARGO_PKG_VERSION")}))
}
