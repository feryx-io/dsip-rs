//! Which answer decides a call's media keys: the one the engine takes. An answer to our invite from somebody who is no
//! party to the session says nothing about them, and the callee's answer that follows does.
//!
//! Spec: B§7.1 (the keys come from the offer and its answer), §12.2 (who is a party).

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Envelope};
use dsip_core::keys::KeyPair;
use dsip_endpoint::{Command, Core, CoreConfig, CoreEvent, IdentityKeys, Invite};
use dsip_session::LocalEvent;
use serde_json::Value;

const NOW: i64 = 1_790_000_000;

fn sdp(setup: &str) -> String {
    format!("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n\
c=IN IP4 0.0.0.0\r\na=ice-ufrag:0123456789abcdef0123456789abcdef\r\n\
a=ice-pwd:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\
a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
a=setup:{setup}\r\na=mid:0\r\na=sendrecv\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\n")
}

fn core(seed: u8, name: &str) -> Core {
    let controller = KeyPair::from_seed([seed; 32]);
    let device = KeyPair::from_seed([seed.wrapping_add(100); 32]);
    let unseal_keys = [&controller, &device].map(|k| (k.did(), k.ka_seed())).to_vec();
    let caps = &["dsip.signaling", "dsip.media.interactive"];
    let payload = dsip_core::delegation::delegation_payload(&controller.did(), &device.did(), NOW - 60, NOW + 86_400, caps, Some(&device.mls_public()));
    let keys = IdentityKeys { identity: controller.did(), delegation: sign(&payload, &controller, &controller.kid()), device, display_name: name.into() };
    let mut core = Core::new(keys, CoreConfig { pq_media: true, unseal_keys, ..CoreConfig::default() }, StaticResolver::default(), NOW);
    core.set_video(false);
    core
}

fn frame(events: &[CoreEvent], ty: &str) -> String {
    events.iter().find_map(|e| match e { CoreEvent::Send { frame, msg_type, .. } if msg_type == ty => Some(frame.clone()), _ => None }).expect("sent")
}

fn payload(frame: &str) -> Value {
    serde_json::from_slice(&dsip_core::b64::decode(&Envelope::from_frame(frame).unwrap().payload).unwrap()).unwrap()
}

/// The answers whose media keys were said.
fn keyed(events: &[CoreEvent]) -> Vec<String> {
    events.iter().filter_map(|e| match e { CoreEvent::MediaKeys { answer_id, .. } => Some(answer_id.clone()), _ => None }).collect()
}

#[test]
fn an_answer_from_no_party_to_the_call_does_not_decide_its_media_keys() {
    let (mut alice, mut bob, mut carol) = (core(1, "Alice"), core(2, "Bob"), core(3, "Carol"));
    let mut twin = core(1, "Alice");
    let session = alice.new_id(NOW);
    let invite = Invite { sdp: Some(sdp("actpass")), clear_without_key: true, ..Default::default() };
    let placed = alice.command(Command::PlaceCall { session: session.clone(), to: bob.keys().identity.clone(), invite: invite.clone() }, NOW).unwrap();
    twin.command(Command::PlaceCall { session: session.clone(), to: bob.keys().identity.clone(), invite }, NOW).unwrap();
    bob.inbound(&frame(&placed, "invite"), NOW).unwrap();
    bob.local(LocalEvent::Alert { session: session.clone(), ring_timeout: None }, NOW).unwrap();
    let answered = bob.command(Command::Accept { session, answered_by: None, sdp: Some(sdp("active")) }, NOW).unwrap();
    let answer = frame(&answered, "answer");

    // Carol says the same thing: it is refused, and is not what the keys are derived from
    let read = twin.inbound(&answer, NOW).unwrap(); // the answer as Alice reads it: its bodies are sealed to her
    let mut hers = read.iter().find_map(|e| match e { CoreEvent::Received { payload, .. } => Some(payload.clone()), _ => None }).unwrap();
    hers["dsip"] = dsip_core::version::version_block(&dsip_core::version::Supported::all_known(), &[]);
    for k in ["id", "from", "issued_at", "expires_at"] {
        hers.as_object_mut().unwrap().remove(k);
    }
    let out = alice.inbound(&carol.sign_payload(hers, NOW, 30).unwrap(), NOW).unwrap();
    assert!(!out.iter().any(|e| matches!(e, CoreEvent::Rejected { .. })), "her answer selects from the offer: {out:?}");
    assert!(out.iter().any(|e| matches!(e, CoreEvent::Received { refused: true, .. })), "{out:?}");
    assert!(keyed(&out).is_empty(), "{out:?}");

    let out = alice.inbound(&answer, NOW).unwrap();
    assert_eq!(keyed(&out), [payload(&answer)["id"].as_str().unwrap()], "{out:?}");
}
