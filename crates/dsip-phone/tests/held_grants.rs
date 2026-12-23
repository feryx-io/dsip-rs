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
