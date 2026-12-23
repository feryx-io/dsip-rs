//! A device of an identity is revoked: the identity's key agreement key is replaced, its presence keys with it, and the
//! device that is gone reads nothing of what is sealed afterwards.
//!
//! Spec: §7.3 "After a device is revoked", "A sender never goes back"; §7.4; P§12.5 "A new key agreement key" (2.0,
//! spec-gap 236).

use dsip_core::did::StaticResolver;
use dsip_session::LocalEvent;
use dsip_testkit::{Device, Network};
use dsip_transport::agent::{AgentConfig, AgentEvent};
use dsip_transport::identity::{Adopted, Identity, KeyAgreement};
use dsip_transport::{now_s, PresenceSealing};
use serde_json::Value;

fn payload(e: &dsip_core::envelope::Envelope) -> Value {
    serde_json::from_slice(&dsip_core::b64::decode(&e.payload).unwrap()).unwrap()
}

/// Seals `main` and the audience labelled `work`.
fn sealing(net: &Network) -> AgentConfig {
    AgentConfig { presence: Some(PresenceSealing { sealed: ["main".to_string()].into(), audiences: ["work".to_string()].into(), t_rotate: None }), ..net.config() }
}

/// `alice` grants `bob` her audience `work`, delivered.
async fn share(alice: &mut Device, bob: &mut Device) {
    let (alice_did, bob_did, id) = (alice.identity(), bob.identity(), bob.agent.new_id());
    bob.agent.local(LocalEvent::Introduce { id: id.clone(), to: alice_did, purpose: None, contact_token: None }).await.unwrap();
    alice.expect("the introduction", |e| matches!(e, AgentEvent::Received { payload, .. } if payload["id"] == *id).then_some(())).await;
    let tag = alice.agent.audience_tag("work");
    let grant = alice.agent.grant_request(&id, &bob_did, vec!["dsip.subscribe".into()], now_s() + 86_400, Some(tag)).await.unwrap().expect("the grant");
    assert!(bob.agent.hold_grant(&grant).await.unwrap());
}

/// The grants `d` issued since they were last asked for, as compact serializations.
async fn issued(d: &mut Device) -> Vec<String> {
    d.pump(std::time::Duration::from_millis(300)).await;
    let mut out = vec![];
    while d.backlog_has(|e| matches!(e, AgentEvent::GrantIssued { .. })) {
        out.push(d.expect("a grant", |e| if let AgentEvent::GrantIssued { grant, .. } = e { Some(grant.clone()) } else { None }).await);
    }
    out
}

fn stored(dir: &std::path::Path) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join("contacts.json")).unwrap()).unwrap()
}

#[tokio::test]
async fn a_revoked_device_reads_nothing_sealed_after_its_revocation_and_the_others_go_on() {
    let net = Network::new();
    let mut id = net.identity("Alice");
    id.issue_key_agreement([7; 32], now_s()).unwrap();
    let mut lost = net.device_of(&id, "Alice's laptop");
    lost.key_agreement = id.key_agreement.clone();
    let mut tablet = net.device_of(&id, "Alice's tablet");
    tablet.key_agreement = id.key_agreement.clone();
    let dir = id.dir.clone();
    let mut alice = net.connect(id, sealing(&net)).await;
    let mut bob = net.device("Bob").await;
    share(&mut alice, &mut bob).await;
    let (alice_did, old_tag) = (alice.identity(), alice.agent.audience_tag("work"));
    issued(&mut alice).await;

    let revocation = alice.agent.revoke_device(&lost.device.did(), "lost").await.unwrap();
    assert_eq!(payload(&revocation)["reason"], "lost");
    let delegation = alice.expect("the change", |e| if let AgentEvent::KeyAgreementChanged { delegation } = e { Some(delegation.clone()) } else { None }).await;
    let tag = alice.agent.audience_tag("work");
    assert_eq!(alice.agent.replaced_audience_tags().get(&old_tag), Some(&tag));
    assert_ne!(tag, old_tag);

    // the grantee is given the new keys, under the audience's new tag
    let grants = issued(&mut alice).await;
    assert_eq!(grants.len(), 1);
    let kid = format!("{tag}.1");
    bob.agent.hold_grant(&grants[0]).await.unwrap();
    assert_eq!(bob.agent.presence_key(&alice_did, &kid), alice.agent.presence_key(&alice_did, &kid));
    assert!(bob.agent.presence_key(&alice_did, &kid).is_some());

    // the revoked device: neither its secrets nor what it can derive open what is sealed to the new key
    let ka = Identity::load(&dir).unwrap().key_agreement.unwrap();
    assert_eq!(ka.delegation.frame(), delegation.frame());
    assert!(!lost.key_agreement_secrets().contains(&ka.secret));
    assert!((0..4).all(|n| lost.derived_key_agreement_secret(n).unwrap() != ka.secret), "it may hold the identity key: the new key is not derived from it");
    assert_eq!(ka.withheld.keys().collect::<Vec<_>>(), vec![&lost.device.did()]);

    // what was sealed before still opens on the devices that stay
    assert_eq!(ka.secrets().collect::<Vec<_>>(), vec![ka.secret, [7; 32]]);

    // the tablet is given the key: it is current there, and its audience has the same tag
    let given = tablet.adopt_key_agreement(KeyAgreement { retired: vec![], ..ka.clone() }, &StaticResolver::default(), now_s()).unwrap();
    assert_eq!(given, Adopted::Current);
    assert_eq!(dsip_transport::agent::audience_tag(&tablet, "work"), tag);
    // a device that has only its own delegation, not the identity key, takes it as well
    tablet.controller = None;
    assert_eq!(tablet.adopt_key_agreement(ka, &StaticResolver::default(), now_s()).unwrap(), Adopted::Same);
}

#[tokio::test]
async fn a_change_that_stopped_before_its_grants_went_out_is_made_at_the_next_start() {
    let net = Network::new();
    let mut id = net.identity("Alice");
    id.issue_key_agreement([7; 32], now_s()).unwrap();
    let lost = net.device_of(&id, "Alice's laptop").device.did();
    let dir = id.dir.clone();
    let mut alice = net.connect(id, sealing(&net)).await;
    let mut bob = net.device("Bob").await;
    share(&mut alice, &mut bob).await;
    let alice_did = alice.identity();
    drop(alice);
    let before = stored(&dir)["presence_secret"].clone();

    // stopped right after the key was kept: nothing else was done
    Identity::load(&dir).unwrap().revoke_device(&lost, "compromised", now_s()).unwrap();
    let mut alice = net.connect(Identity::load(&dir).unwrap(), sealing(&net)).await;
    let grants = issued(&mut alice).await;
    assert_eq!(grants.len(), 1);
    // the contact was away meanwhile and is given the grant later, from its mailbox
    assert!(bob.agent.hold_grant(&grants[0]).await.unwrap());
    let kid = format!("{}.1", alice.agent.audience_tag("work"));
    assert!(bob.agent.presence_key(&alice_did, &kid).is_some());
    assert_ne!(stored(&dir)["presence_secret"], before, "done");
    drop(alice);

    // and once: the next start is quiet
    let mut alice = net.connect(Identity::load(&dir).unwrap(), sealing(&net)).await;
    assert_eq!(issued(&mut alice).await, Vec::<String>::new());
}

/// A dialer whose relay can go away: the streams it gave are cut, and it refuses to dial until the relay is back.
struct Away {
    to: std::sync::Arc<dyn dsip_transport::conn::Dialer>,
    down: std::sync::Arc<std::sync::atomic::AtomicBool>,
    cut: std::sync::Arc<tokio::sync::Notify>,
}

impl dsip_transport::conn::Dialer for Away {
    fn dial(&self) -> dsip_transport::conn::DialFuture {
        if self.down.load(std::sync::atomic::Ordering::Relaxed) {
            return Box::pin(async { Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)) });
        }
        let (dial, cut) = (self.to.dial(), std::sync::Arc::clone(&self.cut));
        Box::pin(async move {
            let mut far = dial.await?;
            let (ours, mut near) = tokio::io::duplex(1 << 17);
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut far, &mut near) => {}
                    _ = cut.notified() => {}
                }
            });
            Ok(Box::new(ours) as Box<dyn dsip_transport::conn::Io>)
        })
    }
}

#[tokio::test]
async fn a_change_stopped_while_the_relay_was_away_follows_the_grant_the_contact_holds() {
    let net = Network::new();
    let mut id = net.identity("Alice");
    id.issue_key_agreement([7; 32], now_s()).unwrap();
    let lost = net.device_of(&id, "Alice's laptop").device.did();
    let dir = id.dir.clone();
    let (down, cut) = (std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)), std::sync::Arc::new(tokio::sync::Notify::new()));
    let dialer = Away { to: net.dialer(), down: down.clone(), cut: cut.clone() };
    let mut alice = net.connect(id, AgentConfig { dialer: Some(std::sync::Arc::new(dialer)), ..sealing(&net) }).await;
    let mut bob = net.device("Bob").await;
    share(&mut alice, &mut bob).await;
    let alice_did = alice.identity();
    issued(&mut alice).await;

    // the relay goes away, the device is revoked, and the agent stops before the relay is back: the grants that carry
    // the new keys are kept as issued, and none went out
    down.store(true, std::sync::atomic::Ordering::Relaxed);
    cut.notify_waiters();
    alice.pump(std::time::Duration::from_millis(300)).await;
    alice.agent.revoke_device(&lost, "lost").await.unwrap();
    assert_eq!(issued(&mut alice).await.len(), 1, "told to the host, which has not delivered it");
    drop(alice);
    assert_eq!(stored(&dir)["grants_unsent"].as_array().map(Vec::len), Some(1));

    // started again, it sends one that the contact, who never saw the first, takes
    let mut alice = net.connect(Identity::load(&dir).unwrap(), sealing(&net)).await;
    let grants = issued(&mut alice).await;
    assert_eq!(grants.len(), 1);
    bob.expect("the grant", |e| matches!(e, AgentEvent::Received { payload, .. } if payload["type"] == "grant").then_some(())).await;
    let kid = format!("{}.2", alice.agent.audience_tag("work"));
    assert!(bob.agent.presence_key(&alice_did, &kid).is_some(), "the contact reads what is sealed now");
    assert!(stored(&dir).get("grants_unsent").is_none());
}

#[tokio::test]
async fn two_devices_that_revoke_at_the_same_time_come_to_one_key_that_neither_revoked_device_was_given() {
    let net = Network::new();
    let mut id = net.identity("Alice");
    id.issue_key_agreement([7; 32], now_s()).unwrap();
    let mut second = net.device_of(&id, "Alice's tablet");
    second.adopt_key_agreement(id.key_agreement.clone().unwrap(), &StaticResolver::default(), now_s()).unwrap();
    let (x, y) = (net.device_of(&id, "x").device.did(), net.device_of(&id, "y").device.did());
    let mut a = net.connect(id, sealing(&net)).await;
    let mut b = net.connect(second, sealing(&net)).await;
    a.agent.revoke_device(&x, "lost").await.unwrap();
    b.agent.revoke_device(&y, "lost").await.unwrap();

    // each gives the other what it has, until nothing changes
    for _ in 0..4 {
        let (ka, kb) = (a.agent.key_agreement().unwrap().clone(), b.agent.key_agreement().unwrap().clone());
        a.agent.adopt_key_agreement(kb).await.unwrap();
        b.agent.adopt_key_agreement(ka).await.unwrap();
    }
    let (ka, kb) = (a.agent.key_agreement().unwrap(), b.agent.key_agreement().unwrap());
    assert_eq!(ka.secret, kb.secret);
    assert!(ka.due.is_empty() && kb.due.is_empty());
    for d in [&x, &y] {
        assert!(ka.withheld.contains_key(d) && kb.withheld.contains_key(d), "{d}");
    }
    assert_eq!(a.agent.audience_tag("work"), b.agent.audience_tag("work"));
}

/// M§12.4 "Receiving" (spec-gap 251): a device given the key with a code that enrols it again takes it; a second copy that
/// excludes another device leaves the key and the presence keys, and the host is told to store it.
#[tokio::test]
async fn a_key_given_with_a_code_is_taken_and_another_copy_of_it_is_joined() {
    let net = Network::new();
    let mut id = net.identity("Alice");
    id.issue_key_agreement([7; 32], now_s()).unwrap();
    let mut second = net.device_of(&id, "Alice's tablet");
    second.adopt_key_agreement(id.key_agreement.clone().unwrap(), &StaticResolver::default(), now_s()).unwrap();
    let lost = net.device_of(&id, "Alice's laptop").device.did();
    id.revoke_device(&lost, "lost", now_s()).unwrap();
    let given = id.key_agreement.clone().unwrap();

    let mut b = net.connect(second, sealing(&net)).await;
    assert_eq!(b.agent.adopt_key_agreement(given.clone()).await.unwrap(), Adopted::Current);
    b.expect("the change", |e| matches!(e, AgentEvent::KeyAgreementChanged { .. }).then_some(())).await;
    let tag = b.agent.audience_tag("work");

    let mut copy = given.clone();
    copy.withheld.insert("did:dsip:other".into(), now_s());
    assert_eq!(b.agent.adopt_key_agreement(copy.clone()).await.unwrap(), Adopted::Same);
    b.expect("the change", |e| matches!(e, AgentEvent::KeyAgreementChanged { .. }).then_some(())).await;
    let held = b.agent.key_agreement().unwrap();
    assert_eq!((held.secret, &held.withheld, held.secrets().count()), (given.secret, &copy.withheld, 2));
    assert_eq!(b.agent.audience_tag("work"), tag);
}

/// M§12.4 "Two devices that revoke at once" (spec-gap 251): what a stop between taking a key and replacing it once more
/// left is done at the next start, on a device that holds the identity key, once.
#[tokio::test]
async fn a_key_left_due_to_be_replaced_is_replaced_at_the_next_start() {
    let net = Network::new();
    let mut id = net.identity("Alice");
    id.issue_key_agreement([7; 32], now_s()).unwrap();
    let other = net.device_of(&id, "Alice's laptop").device.did();
    let dir = id.dir.clone();
    let mut alice = net.connect(id, sealing(&net)).await;
    let mut bob = net.device("Bob").await;
    share(&mut alice, &mut bob).await;
    issued(&mut alice).await;
    let (alice_did, first) = (alice.identity(), alice.agent.key_agreement().unwrap().clone());
    drop(alice);

    let store = |ka: &KeyAgreement| std::fs::write(dir.join("key-agreement.json"), serde_json::to_string(ka).unwrap()).unwrap();
    // one whose revocation covers no delegation that is still live is not unaccounted any more
    store(&KeyAgreement { due: [(other.clone(), now_s() - 31 * 86_400)].into(), ..first.clone() });
    let alice = net.connect(Identity::load(&dir).unwrap(), sealing(&net)).await;
    assert_eq!(alice.agent.key_agreement().unwrap().secret, first.secret);
    drop(alice);

    store(&KeyAgreement { due: [(other.clone(), now_s())].into(), ..first.clone() });
    // a device without the identity key leaves it to one that has it
    let mut without = Identity::load(&dir).unwrap();
    without.controller = None;
    let alice = net.connect(without, sealing(&net)).await;
    assert_eq!(alice.agent.key_agreement().unwrap().secret, first.secret);
    drop(alice);

    let mut alice = net.connect(Identity::load(&dir).unwrap(), sealing(&net)).await;
    let delegation = alice.expect("the change", |e| if let AgentEvent::KeyAgreementChanged { delegation } = e { Some(delegation.clone()) } else { None }).await;
    let ka = alice.agent.key_agreement().unwrap().clone();
    assert_eq!((&ka.delegation, ka.due.len(), ka.withheld.contains_key(&other)), (&delegation, 0, true));
    assert_eq!(ka.secrets().skip(1).collect::<Vec<_>>(), vec![first.secret]);
    // the presence keys changed with it and the grant is followed
    let grants = issued(&mut alice).await;
    assert_eq!(grants.len(), 1);
    assert!(bob.agent.hold_grant(&grants[0]).await.unwrap());
    let kid = format!("{}.1", alice.agent.audience_tag("work"));
    assert!(bob.agent.presence_key(&alice_did, &kid).is_some());
    drop(alice);

    let alice = net.connect(Identity::load(&dir).unwrap(), sealing(&net)).await;
    assert_eq!(alice.agent.key_agreement(), Some(&ka), "once");
}

/// §7.2, §7.4: what is not a device's DID is refused before anything is stored or sent.
#[tokio::test]
async fn revoking_what_is_not_a_did_changes_nothing() {
    let net = Network::new();
    let mut id = net.identity("Alice");
    id.issue_key_agreement([7; 32], now_s()).unwrap();
    let file = id.dir.join("key-agreement.json");
    let mut alice = net.connect(id, sealing(&net)).await;
    let (before, held) = (std::fs::read(&file).unwrap(), alice.agent.key_agreement().unwrap().clone());
    for bad in ["laptop", "did:dsip:laptop", ""] {
        assert!(matches!(alice.agent.revoke_device(bad, "lost").await, Err(dsip_transport::Error::NotADevice(d)) if d == bad));
        assert!(matches!(alice.agent.replace_key_agreement(&[(bad.into(), now_s())]).await, Err(dsip_transport::Error::NotADevice(_))));
    }
    assert_eq!(std::fs::read(&file).unwrap(), before);
    assert_eq!(alice.agent.key_agreement(), Some(&held));
}
