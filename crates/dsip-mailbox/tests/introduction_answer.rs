//! Whose grant answers an introduction, at a mailbox service: the owner's device lists the introduction with the
//! identity it was sent to, and only that identity's grant naming it is the answer asked for. It is stored whatever
//! the first-contact budgets have taken, and consumes the entry; a grant naming it from another identity is an
//! unsolicited grant, counted and limited, and leaves the entry for the answer.
//!
//! Spec: §19.4 "Outcomes" (the answer to an introduction is the introduced identity's), M§5.7 (`mailbox-config`
//! `introductions`), M§14.1 (a solicited grant is not counted and not limited; one introduction, one answer); DSIP
//! spec-gap 239.

use std::time::Duration;

use serde_json::{json, Value};

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::version::Supported;
use dsip_mailbox::{wire, MailboxConfig, MailboxServer};
use dsip_transport::conn::{ConnectParams, Connection};
use dsip_transport::now_s;
use dsip_transport::verify::SeenIds;

const CAPS: &[&str] = &["dsip.signaling", "dsip.messaging"];

/// One identity with one device, bound to the mailbox.
struct Dev {
    identity: KeyPair,
    key: KeyPair,
    conn: Connection,
}

async fn dev(server: &MailboxServer) -> Dev {
    let (identity, key) = (KeyPair::generate(), KeyPair::generate());
    let p = dsip_core::delegation::delegation_payload(&identity.did(), &key.did(), now_s() - 60, now_s() + 86_400, CAPS, Some(&key.mls_public()));
    let bound = sign(&p, &identity, &identity.kid());
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let s = server.clone();
    tokio::spawn(async move {
        let _ = s.accept(theirs).await;
    });
    let params = ConnectParams { url: "wss://mailbox.invalid/dsip".into(), tls: None, device: &key, on_behalf_of: Some(identity.did()),
        delegations: vec![bound], revocations: vec![], supported: Supported::all_known() };
    let conn = Connection::over(ours, &params, &StaticResolver::default(), &mut SeenIds::default()).await.expect("bound");
    Dev { identity, key, conn }
}

/// Send `env` and wait for its answer.
async fn answer(d: &mut Dev, env: Envelope) -> Value {
    let id = wire::payload_of(&env).unwrap()["id"].as_str().unwrap().to_string();
    d.conn.send(&env).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let p = wire::payload_of(&Envelope::from_frame(&d.conn.recv().await.unwrap().expect("open")).unwrap()).unwrap();
            if p["in_reply_to"] == id {
                return p;
            }
        }
    })
    .await
    .expect("answered")
}

/// `d` deposits a grant of its identity's for `recipient`, naming `session`, at the mailbox `hub`: the answer's type
/// and reason.
async fn grant(d: &mut Dev, hub: &str, recipient: &str, session: &str) -> (String, String) {
    let now = now_s();
    let p = json!({"dsip": wire::version_block(), "type": "grant", "id": wire::new_id(now), "from": d.identity.did(), "to": recipient,
        "session": session, "scope": ["dsip.message"], "valid_until": now + 86_400, "issued_at": now, "expires_at": now + 30});
    let g = sign(&p, &d.identity, &d.identity.kid());
    let envelope = format!("{}.{}.{}", g.protected, g.payload, g.signature);
    let deposit = wire::message(&d.key, "deposit", hub, now, wire::TTL_S, json!({"class": "grant", "recipient": recipient, "envelope": envelope}));
    let a = answer(d, deposit).await;
    (a["type"].as_str().unwrap_or("").to_string(), a["reason"].as_str().unwrap_or("").to_string())
}

#[tokio::test]
async fn only_the_introduced_identitys_grant_is_the_answer_asked_for() {
    let dir = std::env::temp_dir().join(format!("dsip-introduction-answer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = MailboxConfig::new(dir.clone(), "https://mailbox.invalid/blobs".into());
    cfg.serve_any = Some(8);
    cfg.intro_limit = 2;
    let server = MailboxServer::open(cfg).unwrap();
    let hub = server.did().to_string();
    let (mut alice, mut carol, mut mallory) = (dev(&server).await, dev(&server).await, dev(&server).await);
    let me = alice.identity.did();
    let (accepted, limited) = (("accepted".to_string(), String::new()), ("error".to_string(), "policy.rate-limited".to_string()));

    // Alice introduced herself to Carol, and her device listed the introduction with the identity it went to
    let intro = wire::new_id(now_s());
    let listed = wire::message(&alice.key, "mailbox-config", &hub, now_s(), wire::TTL_S,
                               json!({"subject": me, "introductions": [{"id": intro, "to": carol.identity.did()}]}));
    assert_eq!(answer(&mut alice, listed).await["type"], "accepted");

    // a grant naming it from another identity is an unsolicited grant: counted, and limited at the third
    assert_eq!(grant(&mut mallory, &hub, &me, &intro).await, accepted);
    assert_eq!(grant(&mut mallory, &hub, &me, &intro).await, accepted);
    assert_eq!(grant(&mut mallory, &hub, &me, &intro).await, limited);
    // the entry stayed: Carol's grant is the answer, taken though her own budget is spent
    let nobody = KeyPair::generate().did();
    for _ in 0..2 {
        assert_eq!(grant(&mut carol, &hub, &nobody, &intro).await, accepted);
    }
    assert_eq!(grant(&mut carol, &hub, &me, &intro).await, accepted);
    // one introduction, one answer: her next grant naming it is unsolicited, and she is over her budget
    assert_eq!(grant(&mut carol, &hub, &me, &intro).await, limited);

    // an introduction listed by its bare id is answered by whoever names it first (a device that does not send `to`)
    let bare = wire::new_id(now_s());
    let listed = wire::message(&alice.key, "mailbox-config", &hub, now_s(), wire::TTL_S, json!({"subject": me, "introductions_sent": [bare]}));
    assert_eq!(answer(&mut alice, listed).await["type"], "accepted");
    assert_eq!(grant(&mut carol, &hub, &me, &bare).await, accepted);
    assert_eq!(grant(&mut carol, &hub, &me, &bare).await, limited);
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
