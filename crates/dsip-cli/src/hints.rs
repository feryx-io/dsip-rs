//! The hints tier of discovery, as seen from the CLI.
//!
//! Spec: §8.1 — authority order is DID document > alias > cache > hints; this
//! module is the *last* tier and labels everything it returns as hint-sourced.
//! §8.5 — experimental. Plan §10.4 deliverable 1: `dsip resolve` consults the
//! DHT as the hints tier; `answer --publish-hint` publishes signed
//! reachability; `call --dht` discovers a peer's relay with no DNS or Web PKI.

use std::time::Duration;

use anyhow::{Context as _, Result};
use libp2p::Multiaddr;

use dsip_dht::node::{start, Handle, NodeConfig};
use dsip_dht::record::{Endpoint, Hint};
use dsip_transport::identity::Identity;
use dsip_transport::now_s;

/// Start an in-process DHT client bootstrapped to `bootstrap` and give the routing table a moment.
///
/// Impl: the client runs in Kademlia client mode, so it never lingers in other nodes' routing
/// tables after it exits, and it reports how many peers it actually reached: a dead bootstrap
/// otherwise looks exactly like "no hint published".
pub async fn join(bootstrap: &[Multiaddr]) -> Result<Handle> {
    let cfg = NodeConfig { bootstrap: bootstrap.to_vec(), server: false, ..NodeConfig::default() };
    let (handle, peer) = start(cfg).await.context("starting DHT node")?;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let reached = handle.stats().await.map(|s| s.routing_peers).unwrap_or(0);
    println!("dht        joined as {peer} via {} configured bootstrap node(s); {reached} peer(s) reached   §8.5 (experimental; bootstrap is configuration)",
             bootstrap.len());
    if reached == 0 {
        println!("dht        ✗ no bootstrap node answered — the hints tier is unavailable, not empty");
    }
    Ok(handle)
}

/// Query the hints tier for `did` and print what came back, clearly labeled.
pub async fn discover(handle: &Handle, did: &str) -> Result<Option<Hint>> {
    let out = handle.get(did.to_string()).await?;
    println!("hints      {} record(s) returned for {}", out.returned, did);
    for (i, (_, verdict)) in out.candidates.iter().enumerate() {
        println!("           [{i}] {verdict}");
    }
    match &out.winner {
        Some(h) => {
            let via = if h.signer == h.subject { "subject key".to_string() } else { format!("delegated device {}", h.signer) };
            println!("hint       {}  seq {}  expires in {} s  signed by {via}", h.endpoints.first().map(|e| e.uri.as_str()).unwrap_or("-"),
                     h.seq, h.expires_at - now_s());
            println!("           ✓ verified against the subject DID — HINT-SOURCED, NOT AUTHORITATIVE (§8.1 rule 6, §8.3)");
        }
        None => println!("hint       none verified"),
    }
    Ok(out.winner.clone())
}

/// Sign and publish a reachability hint for this identity at `relay_uri`, the credential bundle it names first
/// (DHT Hints Profile §3: a publisher puts the bundle before the first hint that names it), with the identity's key
/// agreement delegation when it has one.
///
/// `seq` is the issue time, which is monotonic per publisher clock; `ttl` bounds the record's life.
pub async fn publish(handle: &Handle, id: &Identity, relay_uri: &str, ttl_s: i64) -> Result<()> {
    let now = now_s();
    let ka = id.key_agreement.as_ref().map(|k| &k.delegation);
    // §7.4 "Presented alongside", Hints Profile §2.1 (2.0, spec-gap 232): the bundle carries the identity's revocations
    // this device holds (its contacts file)
    let file: dsip_endpoint::ContactFile =
        std::fs::read(id.dir.join("contacts.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let revocations = file.presented_revocations(&id.meta.identity, now);
    let signed = dsip_transport::hints::reachability_presenting(&id.meta.identity, &id.device, &id.delegation, &[Endpoint::signaling(relay_uri)], now, now, ttl_s, ka, &[], &revocations);
    handle.publish_bundle(signed.credentials.text.clone().into_bytes()).await?;
    let out = handle.publish(signed.frame()).await?;
    println!("hint       published {} → {relay_uri}  seq {now}  ttl {ttl_s} s  acknowledged by {} peer(s)   §8.3 signed, expiring",
             &out.key[..16], out.acknowledged);
    Ok(())
}
