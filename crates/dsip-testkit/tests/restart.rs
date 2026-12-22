//! An agent that ends without its host saving anything, and starts again from its identity directory: what it received
//! once it refuses a second time, and what it held it still holds.
//!
//! Spec: §12.9 "What survives a restart" (2.0, spec-gap 235), §19.4. The frames come again through another relay, which
//! has not seen them: the refusals here are the endpoint's own.

use dsip_session::LocalEvent;
use dsip_testkit::{Device, Network};
use dsip_transport::agent::AgentEvent;
use dsip_transport::identity::Identity;
use serde_json::{json, Value};

fn payload(frame: &str) -> Value {
    let env = dsip_core::envelope::Envelope::from_frame(frame).unwrap();
    serde_json::from_slice(&dsip_core::b64::decode(&env.payload).unwrap()).unwrap()
}

fn introduction(from: &mut Device, to: &str) -> String {
    let dsip = json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []});
    let body = json!({"dsip": dsip, "type": "introduction", "to": to, "identity": {"display_name": "Alice", "claims": []}});
    from.agent.sign(body, 86_400).expect("signed")
}

fn received(id: &Value) -> impl FnMut(&AgentEvent) -> Option<()> + '_ {
    move |e| matches!(e, AgentEvent::Received { payload, .. } if payload["id"] == *id).then_some(())
}

#[tokio::test]
async fn an_introduction_received_before_a_restart_is_not_received_again() {
    let (first, second) = (Network::new(), Network::new());
    let alice_id = first.identity("Alice");
    let alice_dir = alice_id.dir.clone();
    let mut alice = first.connect(alice_id, first.config()).await;
    let id = first.identity("Bob");
    let dir = id.dir.clone();
    let mut bob = first.connect(id, first.config()).await;
    let bob_did = bob.identity();
    let intro = introduction(&mut alice, &bob_did);
    let intro_id = payload(&intro)["id"].clone();
    alice.agent.send_frame(&intro, None).await.unwrap();
    bob.expect("the introduction", received(&intro_id)).await;
    drop(bob); // no save_contacts, no close

    let mut bob = second.connect(Identity::load(&dir).unwrap(), second.config()).await;
    assert_eq!(bob.agent.requests().iter().map(|(i, _)| json!(i)).collect::<Vec<_>>(), vec![intro_id.clone()], "the request is still there to grant");
    let known = &bob.agent.endpoint().contacts.introductions_seen;
    assert_eq!(known.get(intro_id.as_str().unwrap()).copied(), payload(&intro)["expires_at"].as_i64());
    let mut again = second.connect(Identity::load(&alice_dir).unwrap(), second.config()).await;
    again.agent.send_frame(&intro, None).await.unwrap();
    let code = bob.expect("a refusal", |e| if let AgentEvent::Rejected(code, _) = e { Some(code.clone()) } else { None }).await;
    assert!(code.contains("duplicate"), "{code}");
    // one it has not had is taken
    let fresh = introduction(&mut again, &bob_did);
    again.agent.send_frame(&fresh, None).await.unwrap();
    bob.expect("the new introduction", received(&payload(&fresh)["id"])).await;
}

#[tokio::test]
async fn files_from_an_older_release_open_and_one_that_cannot_be_read_is_set_aside() {
    let net = Network::new();
    let id = net.identity("Bob");
    let dir = id.dir.clone();
    // contacts.json as releases before DSIP spec-gap 235 wrote it, and no seen.json
    std::fs::write(dir.join("contacts.json"), r#"{"allow":["did:web:example.com"],"grants_issued":{},"grants_held":{}}"#).unwrap();
    let bob = net.connect(id, net.config()).await;
    assert!(bob.agent.endpoint().contacts.allow.contains("did:web:example.com"));
    drop(bob);

    std::fs::write(dir.join("contacts.json"), "{\"allow\":[").unwrap();
    std::fs::write(dir.join("seen.json"), "[[").unwrap();
    let mut bob = net.connect(Identity::load(&dir).unwrap(), net.config()).await;
    for f in ["contacts.json.unreadable", "seen.json.unreadable"] {
        assert!(dir.join(f).exists(), "{f} is kept for whoever looks into it");
    }
    // the ids it kept are lost: what was issued before it started is not taken for a while, what comes now is
    let mut alice = net.device("Alice").await;
    let bob_did = bob.identity();
    let now = introduction(&mut alice, &bob_did);
    alice.agent.send_frame(&now, None).await.unwrap();
    bob.expect("an introduction issued after the start", received(&payload(&now)["id"])).await;
}

#[tokio::test]
async fn a_grant_withdrawn_before_a_restart_is_withdrawn_at_the_relay_bound_next() {
    // §12.9: a device sends its grant revocations again when it binds to an authority, here one that never had them
    let (first, second) = (Network::new(), Network::new());
    let (alice_id, bob_id) = (first.identity("Alice"), first.identity("Bob"));
    let (alice_dir, bob_dir) = (alice_id.dir.clone(), bob_id.dir.clone());
    let mut alice = first.connect(alice_id, first.config()).await;
    let mut bob = first.connect(bob_id, first.config()).await;
    let (alice_did, bob_did) = (alice.identity(), bob.identity());
    let intro_id = alice.agent.new_id();
    alice.agent.local(LocalEvent::Introduce { id: intro_id.clone(), to: bob_did.clone(), purpose: None, contact_token: None }).await.unwrap();
    bob.expect("the introduction", received(&json!(intro_id))).await;
    let until = dsip_transport::now_s() + 3_600;
    let sent = bob.agent.grant_request(&intro_id, &alice_did, vec!["dsip.subscribe".into()], until, None).await.unwrap().expect("the grant");
    assert!(alice.agent.hold_grant(&sent).await.unwrap(), "as from her mailbox (M§14.1)");
    let grant = bob.agent.endpoint().contacts.grants_issued.keys().next().unwrap().clone();
    let claims = alice.agent.presence_claims(&bob_did);
    assert_eq!(claims.len(), 1);
    bob.agent.save_contacts().unwrap();
    let granted = std::fs::read(bob_dir.join("contacts.json")).unwrap();
    assert!(bob.agent.revoke_grant(&grant).await.unwrap());
    drop((alice, bob));

    for (withdrawn, answer) in [(true, "reject"), (false, "notify")] {
        let net = if withdrawn { &second } else { &Network::new() };
        if !withdrawn {
            std::fs::write(bob_dir.join("contacts.json"), &granted).unwrap(); // as if it had not been revoked
        }
        let bob = net.connect(Identity::load(&bob_dir).unwrap(), net.config()).await;
        let mut alice = net.connect(Identity::load(&alice_dir).unwrap(), net.config()).await;
        let relay = net.relay().did().to_string();
        let dsip = json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []});
        alice.agent.send_payload(json!({"dsip": dsip, "type": "subscribe", "to": relay, "target": bob_did, "events": ["presence"],
                                        "expires_in": 600, "claims": claims}), 30).await.unwrap();
        let got = alice.expect("an answer", |e| match e {
            AgentEvent::Received { payload, .. } if ["reject", "notify"].iter().any(|t| payload["type"] == *t) => Some(payload["type"].clone()),
            _ => None,
        }).await;
        assert_eq!(got, answer);
        drop(bob);
    }
}
