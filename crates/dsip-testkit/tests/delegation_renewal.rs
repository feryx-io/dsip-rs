//! Renewal of a device's delegation by the agent that holds its identity's key, against a relay that applies the
//! lifetime rule.
//!
//! Spec: §7.4 "Lifetime" (2.0, spec-gap 231) — a delegation lasts 2,592,000 s at most; a device that holds its
//! identity's controller key renews its own, at half its lifetime (RECOMMENDED); one that does not needs a renewal
//! from one that does.

use dsip_core::delegation::{issue, times, DELEGATION_MAX_LIFETIME_S};
use dsip_core::did::StaticResolver;
use dsip_testkit::Network;
use dsip_transport::agent::{Agent, AgentEvent};
use dsip_transport::identity::Identity;
use dsip_transport::now_s;

const CAPS: &[&str] = &["dsip.signaling", "dsip.media.interactive", "dsip.messaging"];

/// `id`'s delegation as its identity issued it at `issued_at` for `lasts` seconds, held and kept in its directory.
fn reissued(mut id: Identity, issued_at: i64, lasts: i64) -> Identity {
    let key = id.identity_key().unwrap().clone();
    let d = issue(&key, &key.kid(), &id.meta.identity, &id.device.did(), CAPS, Some(&id.device.mls_public()), issued_at, issued_at + lasts);
    std::fs::write(id.dir.join("delegation.json"), d.frame()).unwrap();
    id.delegation = d;
    id
}

#[tokio::test]
async fn an_agent_renews_a_delegation_past_half_its_lifetime_before_it_binds() {
    let net = Network::new();
    let now = now_s();
    // issued sixteen days ago for thirty: past half its lifetime, and live
    let id = reissued(net.identity("Alice"), now - 16 * 86_400, DELEGATION_MAX_LIFETIME_S);
    let (dir, old) = (id.dir.clone(), id.delegation.frame());
    let mut alice = net.connect(id, net.config()).await;
    let renewed = alice.agent.delegation().clone();
    assert_ne!(renewed.frame(), old, "renewed before the hello");
    let (issued, expires) = times(&renewed).unwrap();
    assert!((now - 61..=now_s()).contains(&issued) && expires - issued == DELEGATION_MAX_LIFETIME_S, "issued now, for D-Delegation");
    assert_eq!(Identity::load(&dir).unwrap().delegation.frame(), renewed.frame(), "kept in the identity directory");
    // the host is told, with the delegation to publish again where it carries it
    let told = alice
        .expect("the renewal", |e| match e {
            AgentEvent::DelegationRenewed { delegation } => Some(delegation.frame()),
            _ => None,
        })
        .await;
    assert_eq!(told, renewed.frame());

    // what it signs presents the renewed delegation: a callee verifies the invite under it
    let mut bob = net.device("Bob").await;
    let session = alice.call(&bob.identity()).await;
    let invite = bob
        .expect("the invite", |e| match e {
            AgentEvent::Received { message, identity, .. } if message.msg_type == "invite" => Some((message.session_id().to_string(), identity.clone())),
            _ => None,
        })
        .await;
    assert_eq!(invite, (session, alice.identity()));

    // with the clock half a lifetime on, it renews again; not before
    assert!(alice.agent.renew_delegation(issued + 15 * 86_400 - 1).unwrap().is_none());
    let next = alice.agent.renew_delegation(issued + 15 * 86_400).unwrap().expect("due at half its lifetime");
    assert_eq!(alice.agent.delegation().frame(), next.frame());
    assert_eq!(times(&next).map(|(i, _)| i), Some(issued + 15 * 86_400 - 60));
    assert_eq!(Identity::load(&dir).unwrap().delegation.frame(), next.frame());
}

#[tokio::test]
async fn a_delegation_issued_for_a_year_is_renewed_by_its_holder_and_refused_from_a_device_that_cannot() {
    // the relay applies the rule (the default): a delegation that lasts a year is `delegation-invalid`
    let net = Network::new();
    let now = now_s();
    let first = reissued(net.identity("Alice"), now - 60, 365 * 86_400);
    // a second device of the identity, which holds no identity key, under a delegation that lasts a year
    let second = {
        let mut made = reissued(net.device_of(&first, "Alice's laptop"), now - 120, 365 * 86_400);
        std::fs::remove_file(made.dir.join("controller.key")).unwrap();
        made.controller = None;
        made
    };
    let (first_dir, second_dir) = (first.dir.clone(), second.dir.clone());

    // the device that holds the key renews before its hello, and binds
    let alice = net.connect(first, net.config()).await;
    assert_eq!(times(alice.agent.delegation()).map(|(i, e)| e - i), Some(DELEGATION_MAX_LIFETIME_S));

    // the one that does not is refused by the relay, as it is by every verifier
    let refused = Agent::connect(second, net.config(), StaticResolver::default()).await;
    let why = refused.err().expect("refused").to_string();
    assert!(why.contains("delegation-invalid"), "{why}");

    // until a device that holds the key issues it a delegation within the bound
    let mut second = Identity::load(&second_dir).unwrap();
    let given = Identity::load(&first_dir).unwrap().delegate_device(&second.device.did(), Some(&second.device.mls_public()), now_s()).unwrap();
    // M§12.3 (2.0, spec-gap 256): the one issued later takes the place of the one held, although it ends sooner
    second.adopt_delegation(given.clone()).unwrap();
    let second = Identity::load(&second_dir).unwrap();
    let laptop = net.connect(second, net.config()).await;
    assert_eq!(laptop.agent.delegation().frame(), given.frame());
}

#[tokio::test]
async fn a_renewal_is_said_to_the_relay_on_the_connection_it_has() {
    // §7.4 (2.0, spec-gap 234): a binding lasts as long as the delegation its hello presented, and a device renews
    // by sending hello again with its new delegation; §13.2: that hello replaces the prior binding
    let net = Network::new();
    let now = now_s();
    // half a minute short of half its lifetime: not renewed before the hello
    let id = reissued(net.identity("Alice"), now - 15 * 86_400 + 30, DELEGATION_MAX_LIFETIME_S);
    let mut alice = net.connect(id, net.config()).await;
    let device = alice.device();
    let (_, expires) = times(alice.agent.delegation()).unwrap();
    assert_eq!(net.relay().binding_until(&device).await, Some(expires), "bound until its delegation ends");

    // half a lifetime on the device renews; the relay hears of it on the same connection
    let renewed = alice.agent.renew_delegation(now + 60).unwrap().expect("due");
    let (_, later) = times(&renewed).unwrap();
    assert!(later > expires);
    alice.pump(std::time::Duration::from_millis(500)).await;
    assert_eq!(net.relay().binding_until(&device).await, Some(later), "the binding lasts as long as the renewal");
    assert!(!alice.backlog_has(|e| matches!(e, AgentEvent::Reconnected { .. })), "said on the connection it had");

    // and the connection is as it was: a call goes through it
    let mut bob = net.device("Bob").await;
    let session = alice.call(&bob.identity()).await;
    let got = bob
        .expect("the invite", |e| match e {
            AgentEvent::Received { message, .. } if message.msg_type == "invite" => Some(message.session_id().to_string()),
            _ => None,
        })
        .await;
    assert_eq!(got, session);
}

#[tokio::test]
async fn a_device_without_the_key_takes_a_renewal_and_stays_bound_on_the_connection_it_has() {
    // M§12.3 "After" (2.0, spec-gap 256): what its messaging device took from the personal group, given to its agent
    let net = Network::new();
    let now = now_s();
    let first = net.identity("Alice");
    let mut made = reissued(net.device_of(&first, "Alice's laptop"), now - 20 * 86_400, DELEGATION_MAX_LIFETIME_S);
    std::fs::remove_file(made.dir.join("controller.key")).unwrap();
    made.controller = None;
    let dir = made.dir.clone();
    let mut laptop = net.connect(made, net.config()).await;
    let device = laptop.device();
    laptop.pump(std::time::Duration::from_millis(300)).await;
    assert!(!laptop.backlog_has(|e| matches!(e, AgentEvent::DelegationExpiring { .. })), "ten days to go: nothing to tell its user yet");
    let next = first.delegate_device(&device, Some(&Identity::load(&dir).unwrap().device.mls_public()), now_s()).unwrap();
    let old = laptop.agent.delegation().clone();
    laptop.agent.adopt_delegation(next.clone()).unwrap();
    let told = laptop
        .expect("the renewal", |e| match e {
            AgentEvent::DelegationRenewed { delegation } => Some(delegation.frame()),
            _ => None,
        })
        .await;
    assert_eq!(told, next.frame(), "for the host to publish in its hint");
    laptop.pump(std::time::Duration::from_millis(500)).await;
    assert_eq!(net.relay().binding_until(&device).await, times(&next).map(|(_, e)| e), "hello again: bound as long as the renewal lasts");
    assert!(!laptop.backlog_has(|e| matches!(e, AgentEvent::Reconnected { .. })));
    assert_eq!(Identity::load(&dir).unwrap().delegation.frame(), next.frame(), "and kept");
    // the same again is nothing new, and one issued before is refused
    laptop.agent.adopt_delegation(next).unwrap();
    laptop.pump(std::time::Duration::from_millis(300)).await;
    assert!(!laptop.backlog_has(|e| matches!(e, AgentEvent::DelegationRenewed { .. })));
    assert!(laptop.agent.adopt_delegation(old).is_err());
}
