//! What DSIP 2.0's keys and signatures cost on the wire: the encoded size of an `introduction` and of an `invite`
//! as a delegated device signs them, presenting its key record and its delegation, against the caps of §19.4 and
//! §13.2. The numbers are printed (`cargo test -p dsip-endpoint --test sizes -- --nocapture`).
//!
//! Spec: §7.2 (`dsip_keys`), §7.4 (`mls_key`), §10.2 (the composite signature), §13.2 (524,288 bytes), §19.4 (32,768
//! bytes for an introduction; 45,056 for a sealed one that lists `profile-card/1.0`).
//! Impl: an introduction's cap is on its compact form; what a device presents is its own key record in `dsip_keys`
//! and its delegation, whose header presents the identity's (`dsip_core::delegation::issue`).

use serde_json::{json, Value};

use dsip_core::delegation::issue;
use dsip_core::envelope::{encode_payload, sign_presenting, Envelope};
use dsip_core::keys::KeyPair;
use dsip_core::profile_card::{introduction_cap, INTRODUCTION_CARD_MAX_BYTES};
use dsip_core::{INTRODUCTION_MAX_BYTES, WS_MAX_ENVELOPE_BYTES};

const NOW: i64 = 1_790_000_000;

fn dsip() -> Value {
    json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []})
}

fn compact(e: &Envelope) -> usize {
    e.protected.len() + e.payload.len() + e.signature.len() + 2
}

/// An introduction as a device signs it: `(compact size, frame size, its cap)`.
fn introduction(identity: &KeyPair, device: &KeyPair, delegation: &Envelope, to: &KeyPair, sealed: bool) -> (usize, usize, usize) {
    let mut p = json!({"dsip": dsip(), "type": "introduction", "id": "01M6CNVZ51GZPHFE0WD2FGDNNC", "from": identity.did(), "to": to.did(),
        "identity": {"display_name": "Alice Example"}, "purpose": "We met at the meetup on Tuesday", "issued_at": NOW, "expires_at": NOW + 7 * 86_400});
    if sealed {
        // §19.4: a sealed introduction lists profile-card/1.0, card or not
        dsip_core::profile_card::list_profile_card(&mut p);
        let pt = serde_json::to_vec(&json!({"purpose": p["purpose"]})).unwrap();
        let aad = format!("{}\0{}\0{}", p["id"].as_str().unwrap(), p["from"].as_str().unwrap(), p["to"].as_str().unwrap());
        let (enc, ct) = dsip_core::hpke::hpke_seal(to.ka_public(), b"dsip sealed introduction v1", aad.as_bytes(), &pt, &[7; 64]).unwrap();
        p.as_object_mut().unwrap().remove("purpose");
        p["sealed"] = json!({"alg": dsip_core::hpke::ALG, "enc": dsip_core::b64::encode(&enc), "ct": dsip_core::b64::encode(&ct)});
    }
    let e = sign_presenting(&encode_payload(&p), device, &device.kid(), vec![delegation.clone()], vec![device.record_b64()]);
    (compact(&e), e.frame().len(), introduction_cap(&p))
}

#[test]
fn the_sizes_of_an_introduction_and_an_invite_from_a_delegated_device() {
    let (identity, device, bob) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"), KeyPair::from_fixture_name("bob"));
    let caps_messaging = ["dsip.signaling", "dsip.media.interactive", "dsip.messaging"];
    let caps_calls = ["dsip.signaling", "dsip.media.interactive"];
    let with_mls = issue(&identity, &identity.kid(), &identity.did(), &device.did(), &caps_messaging, Some(&device.mls_public()), NOW - 60, NOW - 60 + 30 * 86_400);
    let without = issue(&identity, &identity.kid(), &identity.did(), &device.did(), &caps_calls, None, NOW - 60, NOW - 60 + 30 * 86_400);
    eprintln!("key record: {} bytes, {} characters in dsip_keys", device.record().len(), device.record_b64().len());
    eprintln!("delegation (frame) with mls_key: {} bytes; without: {} bytes", with_mls.frame().len(), without.frame().len());

    for (what, delegation) in [("a delegation granting dsip.messaging (mls_key)", &with_mls), ("a delegation without dsip.messaging", &without)] {
        for sealed in [false, true] {
            let (compact, frame, cap) = introduction(&identity, &device, delegation, &bob, sealed);
            eprintln!(
                "introduction, {}, {what}: compact {compact} bytes, frame {frame} bytes; cap {cap} ({})",
                if sealed { "sealed, lists profile-card/1.0" } else { "plain" },
                if compact <= cap { "fits" } else { "OVER" }
            );
            assert!(frame <= WS_MAX_ENVELOPE_BYTES);
            assert!(compact <= cap, "an introduction a device signs fits its cap (§19.4)");
            assert!(cap == INTRODUCTION_MAX_BYTES || cap == INTRODUCTION_CARD_MAX_BYTES);
        }
    }

    // a typical audio invite: a WebRTC offer of one section (B§2), the caller's identity block and policy
    let sdp = "v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\na=msid-semantic: WMS\r\n\
               m=audio 9 UDP/TLS/RTP/SAVPF 111 0 8\r\nc=IN IP4 0.0.0.0\r\na=rtcp:9 IN IP4 0.0.0.0\r\na=ice-ufrag:4ZcD\r\n\
               a=ice-pwd:2/1muCWoOi3uLifh0NuRHlXy\r\na=ice-options:trickle\r\n\
               a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
               a=setup:actpass\r\na=mid:0\r\na=sendrecv\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\na=fmtp:111 minptime=10;useinbandfec=1\r\n\
               a=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n";
    let invite = json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["interactive-media/1.0"], "extensions": [], "critical": []},
        "type": "invite", "id": "01M6CNVZ51GZPHFE0WD2FGDNNC", "from": device.did(), "to": bob.did(), "session": "01M6CNVZ51GZPHFE0WD2FGDNNC",
        "intent": "interactive", "identity": {"display_name": "Alice Example", "claims": []},
        "media": [{"type": "audio", "direction": "sendrecv", "codecs": [{"id": "codec:audio/opus", "sample_rates": [48000], "channels": [1, 2]}]}],
        "transports": [{"id": "transport:webrtc", "ice": "trickle", "sdp": sdp}],
        "policy": {"recording": "consent-required", "ai_processing": "denied"}, "issued_at": NOW, "expires_at": NOW + 30});
    for (what, delegation) in [("with mls_key", &with_mls), ("without", &without)] {
        let e = sign_presenting(&encode_payload(&invite), &device, &device.kid(), vec![delegation.clone()], vec![device.record_b64()]);
        eprintln!("invite (audio, {} bytes of SDP), delegation {what}: frame {} bytes of the {WS_MAX_ENVELOPE_BYTES}-byte cap", sdp.len(), e.frame().len());
        assert!(e.frame().len() <= WS_MAX_ENVELOPE_BYTES);
    }
    // the same invite once the receiver holds the sender's records and delegation (§7.2 lets them be left out then)
    let bare = sign_presenting(&encode_payload(&invite), &device, &device.kid(), vec![], vec![]);
    eprintln!("invite presenting nothing: frame {} bytes", bare.frame().len());
}
