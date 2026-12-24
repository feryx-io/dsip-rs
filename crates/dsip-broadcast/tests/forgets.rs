//! What a host has the authority forget is from then on something it never saw.
//!
//! Spec: §9.3 (a target the authority has seen; the uniform reject), §22.1.

use std::collections::HashMap;

use dsip_broadcast::authority::Binding;
use dsip_broadcast::{Authority, AuthorityEvent};
use serde_json::{json, Value};

const NOW: i64 = 1_000;

/// The type of what the authority sends a subscriber of `target`.
fn subscribed(a: &mut Authority, id: &str, target: &str, class: &str) -> Value {
    let grant = json!({"id": "g", "identity": target, "to": "alice", "scope": ["dsip.subscribe"], "valid_until": NOW * 1_000});
    let m = json!({"type": "subscribe", "id": id, "from": "alice", "target": target, "events": [class], "expires_in": 60,
                   "claims": [{"type": "dsip-grant", "grant": grant}]});
    a.recv_value(&m).iter().find_map(|e| e.get("send").map(|s| s["type"].clone())).expect("an answer")
}

#[test]
fn an_identity_is_a_target_for_the_window_after_its_last_binding_whatever_is_forgotten_of_its_devices() {
    let mut a = Authority::new(NOW, HashMap::new());
    let (device, identity) = ("phone".to_string(), "bob".to_string());
    a.step(&AuthorityEvent::Relay(Binding::Bind { device: device.clone(), identity: identity.clone() }));
    a.step(&AuthorityEvent::Relay(Binding::Unbind { device: device.clone(), identity }));
    a.forget_identity(&device);
    a.advance_to(NOW + a.offline_retention);
    assert_eq!(subscribed(&mut a, "1", "bob", "presence"), "notify", "as long as an envelope for it is held (spec-gap 249)");
    a.advance_to(NOW + a.offline_retention + 1);
    assert_eq!(subscribed(&mut a, "2", "bob", "presence"), "reject", "as for one that never was");
}

#[test]
fn a_publication_that_is_over_is_forgotten_and_a_live_one_is_not() {
    let mut a = Authority::new(NOW, HashMap::new());
    a.follow_changes();
    for (stream, expires_at) in [("bob:old", NOW + 10), ("bob:new", NOW + 100)] {
        a.recv_value(&json!({"type": "publish", "id": stream, "from": "bob", "publisher": "bob", "stream_id": stream, "state": "live", "expires_at": expires_at}));
    }
    let streams = |a: &Authority| a.publications.keys().cloned().collect::<Vec<_>>();
    assert_eq!(streams(&a).len(), 2, "both taken");
    a.advance_to(NOW + 50);
    a.forget_publications(NOW + 5);
    assert_eq!(streams(&a).len(), 2, "not yet");
    a.take_changes();
    a.forget_publications(NOW + 50);
    assert_eq!(streams(&a), ["bob:new"]);
    let gone = a.take_changes();
    assert!(matches!(gone.as_slice(), [(_, None)]), "and the store is told: {gone:?}");
}
