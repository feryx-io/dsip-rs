//! What a frame costs a mailbox that serves many identities: frames per second of a few devices that are busy at once,
//! at growing numbers of identities served, each with KeyPackages held. Ignored: a measurement, not a test.
//!
//! `cargo test -p dsip-mailbox --test many_tenants -- --ignored --nocapture`.
//!
//! Spec: none (infrastructure).

use std::time::Instant;

use serde_json::{json, Value};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

/// Devices sending at once.
const BUSY: usize = 8;
/// Frames each of them sends in one run.
const FRAMES: usize = 40;
/// KeyPackages each identity has here.
const KEY_PACKAGES: usize = 20;

struct Dev {
    identity: String,
    key: KeyPair,
    mls: dsip_mls::Device,
    conn: Connection,
}

async fn dev(server: &MailboxServer) -> Dev {
    let (identity, key) = (KeyPair::generate(), KeyPair::generate());
    let caps = &["dsip.signaling", "dsip.messaging"];
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &key.did(), now_s() - 60, now_s() + 86_400, caps, Some(&key.mls_public()));
    let delegation = sign(&p, &identity, &identity.kid());
    let mls = dsip_mls::Device::new(key.clone(), format!("{}.{}.{}", delegation.protected, delegation.payload, delegation.signature));
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let params = ConnectParams { url: "wss://mailbox.invalid/dsip".into(), tls: None, device: &key, on_behalf_of: Some(identity.did()),
        delegations: vec![delegation], revocations: vec![], supported: Supported::all_known() };
    let conn = Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound");
    Dev { identity: identity.did(), key, mls, conn }
}

/// Send `env` and wait for its answer.
async fn answer(d: &mut Dev, env: &Envelope) -> Value {
    let id = wire::payload_of(env).unwrap()["id"].clone();
    d.conn.send(env).await.unwrap();
    loop {
        let p = wire::payload_of(&Envelope::from_frame(&d.conn.recv().await.unwrap().expect("open")).unwrap()).unwrap();
        if p["in_reply_to"] == id {
            return p;
        }
        assert_ne!(p["type"], "error", "{p}");
    }
}

/// An archive record of 4 KB for the device's own mailbox.
fn archive(key: &KeyPair, hub: &str, n: usize) -> Envelope {
    let fields = json!({"group": "R1JPVVA", "class": "archive", "akid": "01K0000000000000000000000A", "ref_group": "R1JPVVA", "ref_seq": n, "archive": "A".repeat(4_000)});
    wire::message(key, "deposit", hub, now_s(), wire::TTL_S, fields)
}

/// Every busy device sends its frames, one after another, each once the one before is answered: frames per second.
async fn run(busy: Vec<Dev>, make: impl Fn(&KeyPair, usize) -> Envelope, answered: &'static str) -> (Vec<Dev>, f64) {
    // signed before the clock starts: the devices' work is not the mailbox's
    let work: Vec<(Dev, Vec<Envelope>)> = busy.into_iter().map(|d| {
        let frames = (1..=FRAMES).map(|n| make(&d.key, n)).collect();
        (d, frames)
    }).collect();
    let start = Instant::now();
    let tasks: Vec<_> = work.into_iter().map(|(mut d, frames)| tokio::spawn(async move {
        for f in &frames {
            assert_eq!(answer(&mut d, f).await["type"], answered);
        }
        d
    })).collect();
    let mut back = vec![];
    for t in tasks {
        back.push(t.await.unwrap());
    }
    (back, (BUSY * FRAMES) as f64 / start.elapsed().as_secs_f64())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn frames_a_second_with_many_identities_served() {
    let dir = std::env::temp_dir().join(format!("dsip-mailbox-many-tenants-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = MailboxConfig::new(dir.clone(), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(10_000);
    let server = MailboxServer::open(cfg).unwrap();
    let hub = server.did().to_string();
    let mut held = vec![];
    println!("{BUSY} busy devices, {KEY_PACKAGES} KeyPackages held for each identity");
    let mut seq = 0;
    for tenants in [10, 50, 200] {
        while held.len() < tenants {
            let mut d = dev(&server).await;
            let packages: Vec<String> = (0..KEY_PACKAGES).map(|_| dsip_core::b64::encode(&d.mls.key_package().unwrap())).collect();
            let env = wire::message(&d.key, "key-packages", &hub, now_s(), wire::TTL_S, json!({"subject": d.identity, "key_packages": packages}));
            assert_eq!(answer(&mut d, &env).await["type"], "accepted");
            held.push(d);
        }
        let busy: Vec<Dev> = held.drain(..BUSY).collect();
        let base = seq;
        let (busy, deposits) = run(busy, |k, n| archive(k, &hub, base + n), "accepted").await;
        seq += FRAMES;
        let sync = |k: &KeyPair, _| wire::message(k, "sync", &hub, now_s(), wire::TTL_S, json!({"since": null, "limit": 1}));
        let (busy, syncs) = run(busy, sync, "items").await;
        held.extend(busy);
        println!("{tenants:>5} identities: {deposits:>7.1} deposits/s, {syncs:>7.1} syncs/s");
    }
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
