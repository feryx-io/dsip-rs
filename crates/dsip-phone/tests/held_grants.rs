//! The grants a phone holds, for the messenger beside it to list at the mailbox ([`Phone::held_grants`]).
//!
//! Spec: §19.4 (the grantee holds the signed grant; one that follows a held grant replaces it); M§5.7 (2.0, DSIP
//! spec-gap 241).

use dsip_phone::{GrantRequest, Phone};
use dsip_testkit::Network;

#[tokio::test]
async fn the_grants_held_are_said_as_they_change_and_after_a_restart() {
    let net = Network::new();
    let id = net.identity("Alice");
    let dir = id.dir.clone();
    let alice = Phone::builder().identity(id).relay(net.url()).dialer(net.dialer()).build().await.unwrap();
    let bob = Phone::builder().identity(net.identity("Bob")).relay(net.url()).dialer(net.dialer()).build().await.unwrap();
    let mut held = alice.held_grants();
    assert!(held.borrow_and_update().is_empty());

    // two grants of Bob's, for two introductions: both are said, not one an identity
    let mut given = vec![];
    for _ in 0..2 {
        let request = GrantRequest {
            introduction: dsip_core::ulid::Ulid::generate().to_string(), requester: alice.identity().into(),
            scope: vec!["dsip.invite".into()], valid_until: dsip_transport::now_s() + 86_400, profile: None,
        };
        let grant = bob.grant_request(request).await.unwrap().expect("a grant");
        assert!(alice.hold_grant(&grant).await.unwrap());
        tokio::time::timeout(dsip_testkit::TIMEOUT, held.changed()).await.expect("said").unwrap();
        given.push((bob.identity().to_string(), grant));
        let mut now = held.borrow_and_update().clone();
        now.sort();
        let mut want = given.clone();
        want.sort();
        assert_eq!(now, want);
    }

    // a renewal takes the place of the one it follows
    let renewed = bob.renew_grants_to(alice.identity(), dsip_transport::now_s() + 2 * 86_400, None).await.unwrap();
    assert_eq!(renewed.len(), 2);
    assert!(alice.hold_grant(&renewed[0]).await.unwrap());
    tokio::time::timeout(dsip_testkit::TIMEOUT, held.changed()).await.expect("said").unwrap();
    let now = held.borrow_and_update().clone();
    assert_eq!(now.len(), 2);
    assert!(now.iter().any(|(_, g)| *g == renewed[0]));

    // a phone that starts again says what it kept
    alice.close().await.unwrap();
    let alice = Phone::builder().identity(dsip_phone::Identity::load(&dir).unwrap()).relay(net.url()).dialer(net.dialer()).build().await.unwrap();
    assert_eq!(*alice.held_grants().borrow(), now);
}

/// Spec: §19.4, P§7 (a grant is withdrawn with the ones it followed); M§5.7 `revoked_grants`.
#[tokio::test]
async fn the_grants_withdrawn_are_said_with_those_they_followed_and_after_a_restart() {
    let net = Network::new();
    let id = net.identity("Alice");
    let dir = id.dir.clone();
    let alice = Phone::builder().identity(id).relay(net.url()).dialer(net.dialer()).build().await.unwrap();
    let bob = Phone::builder().identity(net.identity("Bob")).relay(net.url()).dialer(net.dialer()).build().await.unwrap();
    let carol = Phone::builder().identity(net.identity("Carol")).relay(net.url()).dialer(net.dialer()).build().await.unwrap();
    let mut withdrawn = alice.revoked_grants();
    let id_of = |grant: &str| {
        let p: serde_json::Value = serde_json::from_slice(&dsip_core::b64::decode(grant.split('.').nth(1).unwrap()).unwrap()).unwrap();
        p["id"].as_str().unwrap().to_string()
    };
    let mut given = vec![];
    for to in [&bob, &carol] {
        let request = GrantRequest {
            introduction: dsip_core::ulid::Ulid::generate().to_string(), requester: to.identity().into(),
            scope: vec!["dsip.message".into()], valid_until: dsip_transport::now_s() + 86_400, profile: None,
        };
        given.push(id_of(&alice.grant_request(request).await.unwrap().expect("a grant")));
    }
    // a renewal withdraws nothing: the one it follows still admits
    let renewed = alice.renew_grants_to(bob.identity(), dsip_transport::now_s() + 2 * 86_400, None).await.unwrap();
    assert!(withdrawn.borrow_and_update().is_empty());

    assert_eq!(alice.revoke_grants_to(bob.identity()).await.unwrap(), 1);
    tokio::time::timeout(dsip_testkit::TIMEOUT, withdrawn.wait_for(|w| !w.is_empty())).await.expect("said").unwrap();
    let said = withdrawn.borrow().clone();
    let mut ids: Vec<String> = said.iter().map(|(id, _)| id.clone()).collect();
    ids.sort();
    let mut want = vec![given[0].clone(), id_of(&renewed[0])];
    want.sort();
    assert_eq!(ids, want, "both of Bob's, not Carol's");

    alice.close().await.unwrap();
    let alice = Phone::builder().identity(dsip_phone::Identity::load(&dir).unwrap()).relay(net.url()).dialer(net.dialer()).build().await.unwrap();
    assert_eq!(*alice.revoked_grants().borrow(), said);
}
