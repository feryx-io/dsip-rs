//! `wake-revoke` at a gateway as it is run: the `dsip-push` binary over HTTPS, recording what it would push. A device
//! ends one waker of a handle, or every one; the gateway is killed and started again; and what it refuses. The relay's
//! and the mailbox's side is in `tests/relay_wake.rs` and in `dsip-mailbox`'s `tests/wake.rs`.
//!
//! Spec: W§5.3 (step 1's times and `wake-revoke`: 2.0, spec-gap 243), W§2.1, W§3, §12.9 "What survives a restart".

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use dsip_core::envelope::sign;
use dsip_core::keys::KeyPair;
use dsip_transport::now_s;
use dsip_transport::wake::{enrol, revoke, Answer, WakeClient, WakeError};
use serde_json::Value;

const LIFE: i64 = dsip_wake::W_REGISTRATION_S;

struct Gateway {
    child: Child,
    port: u16,
    did: String,
    client: WakeClient,
    dir: PathBuf,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn command(dir: &Path, port: u16) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_dsip-push"));
    c.args(["--did", &format!("did:web:localhost%3A{port}"), "--listen", &format!("127.0.0.1:{port}"), "--app", "fcm:dsip-test", "--no-fetch-did-web", "--log", "stderr"])
        .arg("--state")
        .arg(dir.join("state"))
        .arg("--record-to")
        .arg(dir.join("pushes.jsonl"))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

impl Gateway {
    async fn start(tag: &str) -> Gateway {
        let dir = std::env::temp_dir().join(format!("dsip-push-revoke-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (child, port) = loop {
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            if let Some(child) = running(&dir, port).await {
                break (child, port);
            }
        };
        // the document it serves, fetched as any device does (§7.2)
        let ca = std::fs::read(dir.join("state/cert.pem")).unwrap();
        let docs = dsip_transport::DidWebResolver::new().with_ca(&ca).unwrap();
        let client = WakeClient::new(Arc::new(docs)).with_ca(&ca).unwrap();
        Gateway { child, port, did: format!("did:web:localhost%3A{port}"), client, dir }
    }

    /// Killed (`SIGKILL`: nothing is written on the way out) and started again over the same state.
    async fn restart(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        // what was issued before it starts is refused for 300 s (§12.9): what is sent from here on is issued after
        // its port is in its DID: another socket that took it meanwhile (a client's, for one request) is waited out
        self.child = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(child) = running(&self.dir, self.port).await {
                    break child;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the gateway gets its port back");
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }

    async fn enrol(&self) -> (KeyPair, String) {
        let key = KeyPair::generate();
        let handle = enrol(&self.client, &self.did, &key, "fcm", "dsip-test", "fcm-token", None).await.expect("enrolled");
        (key, handle)
    }

    /// `waker` asks for a wake under `key`'s registration for it, signed at `issued_at` for `life`; `None` for one that
    /// was taken, else the reason it was refused.
    async fn wake_under(&self, waker: &KeyPair, key: &KeyPair, handle: &str, issued_at: i64, life: i64) -> Option<String> {
        let reg = dsip_wake::registration_payload(&key.did(), &waker.did(), &self.did, handle, issued_at, issued_at + life);
        let reg = serde_json::to_value(sign(&reg, key, &key.kid())).unwrap();
        let now = now_s();
        let emit = dsip_wake::Emit::Wake { device: String::new(), kind: "message", session: None, deliver_by: now + 60 };
        let p = dsip_wake::wake_message(&waker.did(), &self.did, &reg, &emit, None, now).unwrap();
        match self.client.send(&self.did, &sign(&p, waker, &waker.kid())).await.expect("an answer") {
            Answer::Accepted { .. } => None,
            Answer::Refused { reason, .. } => Some(reason),
        }
    }

    async fn wake(&self, waker: &KeyPair, key: &KeyPair, handle: &str) -> Option<String> {
        self.wake_under(waker, key, handle, now_s(), LIFE).await
    }

    fn pushed(&self) -> Vec<Value> {
        let text = std::fs::read_to_string(self.dir.join("pushes.jsonl")).unwrap_or_default();
        text.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }
}

/// The gateway started and listening; `None` when it ended first, as when another socket had taken the port meanwhile.
/// What it logs once it has the port says so: something else may answer there.
async fn running(dir: &Path, port: u16) -> Option<Child> {
    let log = dir.join("log");
    let out = std::fs::File::create(&log).unwrap();
    let mut child = command(dir, port).stdout(out.try_clone().unwrap()).stderr(out).env("RUST_LOG", "info").spawn().unwrap();
    let up = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if child.try_wait().unwrap().is_some() {
                return false;
            }
            if std::fs::read_to_string(&log).unwrap_or_default().contains("(listening on ") {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    up.await.expect("the gateway listens").then_some(child)
}

fn refused(r: Result<(), WakeError>) -> String {
    match r {
        Err(WakeError::Refused(reason)) => reason,
        other => panic!("not refused: {other:?}"),
    }
}

const ENDED: Option<&str> = Some("wake.registration-ended");

#[tokio::test]
async fn a_revoked_waker_is_refused_across_a_restart_and_the_others_are_not() {
    let mut g = Gateway::start("one").await;
    let (relay, mailbox) = (KeyPair::generate(), KeyPair::generate());
    let (key, handle) = g.enrol().await;
    assert_eq!(g.wake(&relay, &key, &handle).await, None);
    assert_eq!(g.pushed().len(), 1);

    revoke(&g.client, &g.did, &key, &handle, Some(&relay.did())).await.expect("revoked");
    g.restart().await;
    // under a registration signed before it, and under one signed since
    assert_eq!(g.wake_under(&relay, &key, &handle, now_s() - 3600, LIFE).await.as_deref(), ENDED);
    assert_eq!(g.wake(&relay, &key, &handle).await.as_deref(), ENDED);
    assert_eq!(g.pushed().len(), 1, "nothing reached the provider");
    assert_eq!(g.wake(&mailbox, &key, &handle).await, None, "another waker of the handle");
    assert_eq!(g.pushed().len(), 2);

    // none named: every waker of this handle, and of no other
    let (key2, handle2) = g.enrol().await;
    revoke(&g.client, &g.did, &key, &handle, None).await.expect("revoked");
    g.restart().await;
    assert_eq!(g.wake(&mailbox, &key, &handle).await.as_deref(), ENDED);
    assert_eq!(g.wake(&relay, &key, &handle).await.as_deref(), ENDED);
    assert_eq!(g.pushed().len(), 2);
    // the device enrolled again: a new handle, for the same relay
    assert_eq!(g.wake(&relay, &key2, &handle2).await, None);
    assert_eq!(g.pushed().len(), 3);
}

#[tokio::test]
async fn only_the_handles_wake_key_revokes_and_only_a_handle_issued_here() {
    let g = Gateway::start("refused").await;
    let relay = KeyPair::generate();
    let (key, handle) = g.enrol().await;
    let (other, _) = g.enrol().await;
    assert_eq!(refused(revoke(&g.client, &g.did, &other, &handle, Some(&relay.did())).await), "wake.not-authorized");
    assert_eq!(refused(revoke(&g.client, &g.did, &key, "bm90LWEtaGFuZGxlLWlzc3VlZC1oZXJlLWF0LWFsbA", None).await), "wake.not-authorized");
    // a payload outside the schema has no token of its own (W§8.1)
    let mut p = dsip_wake::revoke_message(&key.did(), &g.did, &handle, None, now_s());
    p["waker"] = serde_json::json!("not a did");
    let a = g.client.send(&g.did, &sign(&p, &key, &key.kid())).await.unwrap();
    assert_eq!(a, Answer::Refused { reason: "transport.routing-refused".into(), retry_after: None });
    assert_eq!(g.wake(&relay, &key, &handle).await, None, "none of them ended anything");
}

/// Repeating a revocation takes no more room; wakers beyond the gateway's bound for one key are refused, with when to
/// come again, and what it holds stays. The whole handle can still be ended.
#[tokio::test]
async fn a_key_has_so_many_revocations_and_none_is_dropped_for_another() {
    let g = Gateway::start("bound").await;
    let (relay, one_more) = (KeyPair::generate(), KeyPair::generate());
    let (key, handle) = g.enrol().await;
    for _ in 0..3 {
        revoke(&g.client, &g.did, &key, &handle, Some(&relay.did())).await.expect("revoked");
    }
    for i in 1..dsip_push::revocations::PER_KEY {
        revoke(&g.client, &g.did, &key, &handle, Some(&format!("did:web:relay-{i}.example"))).await.expect("revoked");
    }
    let p = dsip_wake::revoke_message(&key.did(), &g.did, &handle, Some(&one_more.did()), now_s());
    let a = g.client.send(&g.did, &sign(&p, &key, &key.kid())).await.unwrap();
    assert!(matches!(&a, Answer::Refused { reason, retry_after: Some(s) } if reason == "transport.rate-limited" && (1..=dsip_wake::REVOCATION_S).contains(s)), "{a:?}");
    assert_eq!(g.wake(&relay, &key, &handle).await.as_deref(), ENDED);
    assert_eq!(g.wake(&one_more, &key, &handle).await, None);
    revoke(&g.client, &g.did, &key, &handle, None).await.expect("revoked for every waker");
    assert_eq!(g.wake(&one_more, &key, &handle).await.as_deref(), ENDED);
}

#[tokio::test]
async fn the_gateway_holds_a_registration_to_the_times_a_waker_asks_for() {
    let g = Gateway::start("times").await;
    let relay = KeyPair::generate();
    let (key, handle) = g.enrol().await;
    let denied = Some("wake.not-authorized");
    let now = now_s();
    assert_eq!(g.wake_under(&relay, &key, &handle, now, LIFE + 1).await.as_deref(), denied, "longer than 30 days");
    assert_eq!(g.wake_under(&relay, &key, &handle, now + 400, 3600).await.as_deref(), denied, "issued ahead");
    assert_eq!(g.wake_under(&relay, &key, &handle, now + 100, 0).await.as_deref(), denied, "no life at all");
    assert!(g.pushed().is_empty());
    assert_eq!(g.wake_under(&relay, &key, &handle, now, LIFE).await, None, "30 days, as devices sign them");
    assert_eq!(g.wake_under(&relay, &key, &handle, now + 200, 3600).await, None, "a clock a little ahead");
    assert_eq!(g.pushed().len(), 2);
}

#[tokio::test]
async fn a_gateway_that_cannot_read_its_revocations_does_not_start() {
    let mut g = Gateway::start("unreadable").await;
    let (key, handle) = g.enrol().await;
    revoke(&g.client, &g.did, &key, &handle, None).await.expect("revoked");
    g.child.kill().unwrap();
    g.child.wait().unwrap();
    let file = g.dir.join("state/revoked.redb");
    let kept = std::fs::read(&file).unwrap();
    std::fs::write(&file, vec![0x5a; kept.len()]).unwrap();
    let mut child = command(&g.dir, g.port).spawn().unwrap();
    let ended = tokio::task::spawn_blocking(move || child.wait().unwrap());
    let status = tokio::time::timeout(Duration::from_secs(20), ended).await.expect("it stops").unwrap();
    assert!(!status.success());
    // the file put back, it starts, and refuses what it did
    std::fs::write(&file, kept).unwrap();
    g.restart().await;
    assert_eq!(g.wake(&KeyPair::generate(), &key, &handle).await.as_deref(), ENDED);
}
