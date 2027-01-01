//! End to end on real MLS: two DSIP identities, a hub, a mailbox, a text message, a voicemail,
//! activity, archive sealing and a commit conflict — every protocol decision made by the
//! vector-pinned `dsip-messaging` rules, every byte produced by OpenMLS.
//!
//! Spec: M§5.1, M§5.2, M§5.5, M§6.1–M§6.6, M§7.3 (leaving), M§8.1, M§8.4, M§9.1, M§11.1, M§12.2, M§13.

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use serde_json::{json, Value};

use dsip_core::b64;
use dsip_core::delegation::delegation_payload;
use dsip_core::did::StaticResolver;
use dsip_core::envelope::{sign, Context};
use dsip_core::keys::KeyPair;
use dsip_core::ulid::Ulid;
use dsip_messaging::checks::{check_message, check_object, MAX_MLS_BYTES};
use dsip_messaging::hub::Hub;
use dsip_messaging::mailbox::Mailbox;
use dsip_messaging::mls_wire::{self, SealUse, EXT_DSIP_DELEGATION};
use dsip_mls::{
    activity_key, authenticate_key_package, authenticate_members, conversation_extension, digest, member_identity,
    message_header, Device, HubView,
};

/// The time these tests are at, one for all of them: MLS judges a KeyPackage's lifetime, which ends with the delegation in it
/// (M§6.7), by the system's clock.
fn now() -> i64 {
    static NOW: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
    });
    *NOW
}

const HUB: &str = "did:web:mbx.alice.example";

fn ulid(n: u8) -> String {
    Ulid::from_parts((now() as u64) * 1000 + u64::from(n), [n; 10]).as_str().to_string()
}

fn delegation(identity: &KeyPair, device: &KeyPair, caps: &[&str]) -> String {
    let p = delegation_payload(&identity.did(), &device.did(), now() - 3600, now() + 7 * 86400, caps, Some(&device.mls_public()));
    let e = sign(&p, identity, &identity.kid());
    format!("{}.{}.{}", e.protected, e.payload, e.signature)
}

fn device(identity: &str, dev: &str, caps: &[&str]) -> (String, Device) {
    let (i, d) = (KeyPair::from_fixture_name(identity), KeyPair::from_fixture_name(dev));
    let deleg = delegation(&i, &d, caps);
    (i.did(), Device::new(d, deleg))
}

fn bytes(m: &MlsMessageOut) -> Vec<u8> {
    m.tls_serialize_detached().expect("serialize")
}

fn deposit(id: &str, from: &str, group: &[u8], class: &str, fields: Value) -> Value {
    let mut p = json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": []},
        "type": "deposit", "id": id, "from": from, "to": HUB, "group": b64::encode(group), "class": class,
        "issued_at": now(), "expires_at": now() + 30});
    for (k, v) in fields.as_object().expect("fields") {
        p[k] = v.clone();
    }
    p
}

/// Decrypt an application message and return (sender identity, content object).
fn receive(group: &mut MlsGroup, dev: &Device, msg: &[u8], ctx: &Context) -> (String, Value) {
    let pm = MlsMessageIn::tls_deserialize(&mut &msg[..]).unwrap().try_into_protocol_message().unwrap();
    let processed = group.process_message(dev.provider(), pm).expect("process");
    let Sender::Member(idx) = *processed.sender() else { panic!("sender not a member") };
    let who = member_identity(group, idx, ctx).expect("sender leaf authenticates");
    let ProcessedMessageContent::ApplicationMessage(app) = processed.into_content() else { panic!("not application") };
    (who.identity, serde_json::from_slice(&app.into_bytes()).expect("content is JSON"))
}

/// M§6.7: a KeyPackage ends no later than the delegation in it; M§5.5: the mailbox takes a device's own, and learns when.
#[test]
fn a_key_package_ends_with_the_delegation_in_it() {
    let resolver = StaticResolver::default();
    let (i, d) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"));
    let now = now();
    let mut ctx = Context::new(now, &resolver);
    ctx.delegation_lifetime = dsip_core::delegation::DelegationLifetime::Optional.into();
    let of = |until: i64| {
        let p = delegation_payload(&i.did(), &d.did(), now - 60, until, &["dsip.messaging"], Some(&d.mls_public()));
        let e = sign(&p, &i, &i.kid());
        Device::new(d.clone(), format!("{}.{}.{}", e.protected, e.payload, e.signature)).key_package().unwrap()
    };
    let week = of(now + 7 * 86_400);
    let kp = KeyPackageIn::tls_deserialize(&mut &week[..]).unwrap()
        .validate(openmls_rust_crypto::OpenMlsRustCrypto::default().crypto(), ProtocolVersion::Mls10).unwrap();
    assert_eq!(kp.life_time().not_after() as i64, now + 7 * 86_400);
    let verify = |kp: &[u8], device: &str, identity: &str| dsip_mls::verify_uploaded_key_package(kp, device, identity, &ctx);
    assert_eq!(verify(&week, &d.did(), &i.did()), Ok(now + 7 * 86_400));
    // under a longer delegation it has the lifetime the library gives it
    let long = verify(&of(now + 365 * 86_400), &d.did(), &i.did()).unwrap();
    assert!(long > now + 60 * 86_400 && long < now + 120 * 86_400, "{long}");
    let bob = KeyPair::from_fixture_name("bob").did();
    for (device, identity) in [(bob.clone(), i.did()), (d.did(), bob)] {
        assert!(verify(&week, &device, &identity).is_err());
    }
    assert_eq!(dsip_mls::stored_key_package_end(&week), Some(now + 7 * 86_400));
    assert_eq!(dsip_mls::stored_key_package_end(b"no KeyPackage"), None);
}

/// M§7.3: another identity is removed whole, the devices whose delegation ran out with the rest (M§7.5: they are its until a
/// commit removes them); one that ran out is removed by itself all the same.
#[test]
fn a_member_checks_that_an_identity_is_removed_with_the_devices_that_ran_out() {
    let resolver = StaticResolver::default();
    let caps = ["dsip.messaging"];
    let (alice, alice_dev) = device("alice", "alice-phone", &caps);
    let (bob, laptop) = device("bob", "bob-laptop", &caps);
    let (i, d) = (KeyPair::from_fixture_name("bob"), KeyPair::from_fixture_name("bob-phone"));
    let p = delegation_payload(&i.did(), &d.did(), now() - 3600, now() + 100, &caps, Some(&d.mls_public()));
    let e = sign(&p, &i, &i.kid());
    let phone = Device::new(d, format!("{}.{}.{}", e.protected, e.payload, e.signature));
    let conv = json!({"conversation": ulid(2), "kind": "group", "hub": {"did": HUB, "uri": "wss://mbx.alice.example/dsip"}, "successor_of": null});
    let mut g = alice_dev.create_group(b"g", &serde_json::to_vec(&conv).unwrap()).unwrap();
    let ctx = Context::new(now(), &resolver);
    let kps: Vec<KeyPackage> = [&laptop, &phone].iter()
        .map(|d| authenticate_key_package(&d.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap().0).collect();
    g.add_members(alice_dev.provider(), &alice_dev.signer(), &kps).unwrap();
    g.merge_pending_commit(alice_dev.provider()).unwrap();
    // the phone's delegation has run out
    let ctx = Context::new(now() + 200, &resolver);
    let index = |g: &MlsGroup, d: &Device| g.members().find(|m| BasicCredential::try_from(m.credential.clone()).unwrap().identity() == d.did().as_bytes()).unwrap().index;
    for (removed, verdict) in [(vec![&laptop], "reject"), (vec![&laptop, &phone], "accept"), (vec![&phone], "accept")] {
        let leaves: Vec<LeafNodeIndex> = removed.iter().map(|d| index(&g, d)).collect();
        let info = bytes(&g.export_group_info(alice_dev.provider().crypto(), &alice_dev.signer(), true).unwrap());
        let (commit, ..) = g.remove_members(alice_dev.provider(), &alice_dev.signer(), &leaves).unwrap();
        // the hub reads the same of the commit, and a roster by which it asks the same rule
        let seen = HubView::from_group_info(&info).unwrap().observe_commit(&bytes(&commit), &ctx).unwrap();
        assert!(seen["valid"] == true && seen["removes"].as_array().unwrap().iter().all(|r| r["identity"] == json!(bob)), "{seen}");
        let change = dsip_mls::roster_change(&g, g.pending_commit().unwrap(), &ctx, &dsip_mls::KeptKeys::new(), &alice);
        assert!(change["removes"].as_array().unwrap().iter().all(|r| r["identity"] == json!(bob)), "{change}");
        assert_eq!(dsip_messaging::checks::check_roster_change(&change)["verdict"], verdict, "{change}");
        let at_hub = json!({"committer": alice, "roster": change["roster"], "adds": [], "removes": seen["removes"]});
        assert_eq!(dsip_messaging::checks::check_roster_change(&at_hub)["verdict"], verdict, "{at_hub}");
        g.clear_pending_commit(alice_dev.provider().storage()).unwrap();
    }
}

#[test]
fn messaging_end_to_end_on_real_mls() {
    let resolver = StaticResolver::default();
    let ctx = Context::new(now(), &resolver);
    let caps = ["dsip.signaling", "dsip.messaging"];
    let (alice, alice_dev) = device("alice", "alice-phone", &caps);
    let (bob, bob_dev) = device("bob", "bob-phone", &caps);

    // --- M§5.5: Bob's KeyPackage fits the profile size limit and authenticates as Bob (M§6.2)
    let kp_bytes = bob_dev.key_package().unwrap();
    assert!(kp_bytes.len() <= MAX_MLS_BYTES);
    let upload = json!({"dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": []},
        "type": "key-packages", "id": ulid(1), "from": bob_dev.did(), "to": "did:web:mbx.bob.example", "subject": bob,
        "key_packages": [b64::encode(&kp_bytes)], "issued_at": now(), "expires_at": now() + 30});
    assert_eq!(check_message(&upload)["verdict"], "accept");
    let (kp, who) = authenticate_key_package(&kp_bytes, alice_dev.provider(), &ctx).expect("bob's key package");
    assert_eq!((who.identity.as_str(), who.device.as_str()), (bob.as_str(), bob_dev.did().as_str()));

    // --- A device delegated for calls only cannot enter a group (M§6.2, spec-gap 39)
    let (_, calls_only) = device("carol", "carol-phone", &["dsip.signaling"]);
    let e = authenticate_key_package(&calls_only.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap_err();
    assert!(e.0.contains("delegation-capability"), "{e}");

    // --- M§6.3, M§7.2: Alice creates the direct conversation hubbed at her mailbox
    let conversation = ulid(2);
    let gid = ulid(3).into_bytes();
    let conv = json!({"conversation": conversation, "kind": "direct", "hub": {"did": HUB, "uri": "wss://mbx.alice.example/dsip"},
        "successor_of": null});
    let conv_bytes = serde_json::to_vec(&conv).unwrap();
    assert_eq!(mls_wire::check_conversation_bytes(&conv_bytes)["effective"]["kind"], "direct");
    let mut ag = alice_dev.create_group(&gid, &conv_bytes).unwrap();

    // The hub starts tracking the group from a GroupInfo with the ratchet tree; it holds no group secret.
    let gi = ag.export_group_info(alice_dev.provider().crypto(), &alice_dev.signer(), true).unwrap();
    let mut hub_view = HubView::from_group_info(&bytes(&gi)).unwrap();
    let mut hub = Hub::new(&json!({"now": now(), "kind": "direct", "epoch": hub_view.epoch(),
        "roster": {alice.clone(): [alice_dev.did()]}}));

    // --- M§6.4–M§6.5: the commit adding Bob is a PublicMessage the hub validates, then sequences
    let (commit, welcome, _) = ag.add_members(alice_dev.provider(), &alice_dev.signer(), &[kp]).unwrap();
    let (commit, welcome) = (bytes(&commit), bytes(&welcome));
    let (hdr_gid, hdr_epoch, handshake) = message_header(&commit).unwrap();
    assert!(handshake && hdr_gid == gid && hdr_epoch == 0);
    let dep = deposit(&ulid(4), &alice_dev.did(), &gid, "handshake",
        json!({"mls": b64::encode(&commit), "welcome": b64::encode(&welcome)}));
    assert_eq!(check_message(&dep)["verdict"], "accept", "real commit + welcome fit the deposit rules");
    let observed = hub_view.observe_commit(&commit, &ctx).unwrap();
    assert_eq!(observed["adds"], json!([{"identity": bob, "device": bob_dev.did()}]));
    let emitted = hub.step(&json!({"deposit": {"id": ulid(4), "device": alice_dev.did(), "identity": alice, "class": "handshake",
        "epoch": hdr_epoch, "digest": digest(&commit), "commit": observed}}));
    assert_eq!(emitted[0]["accepted"]["seq"], 1);
    // spec-gap 66: the welcome is queued for Bob at the commit's seq and retried like any fan-out
    assert!(emitted.contains(&json!({"fanout": {"to": bob, "seq": 1, "class": "welcome"}})), "{emitted:?}");
    assert_eq!(hub_view.epoch(), 1);
    ag.merge_pending_commit(alice_dev.provider()).unwrap();

    // --- M§14.2, M§6.6: Bob's mailbox admits the welcome under Bob's grant; Bob joins and authenticates everyone
    let mut bob_mbx = Mailbox::new(&json!({"now": now(), "owner": bob, "serves": [bob], "devices": [bob_dev.did()]}));
    let grant = json!({"id": ulid(5), "from": bob, "to": alice, "scope": ["dsip.message"], "valid_until": now() + 86400});
    let out = bob_mbx.step(&json!({"welcome": {"id": ulid(6), "from": alice_dev.did(), "adder_identity": alice, "recipient": bob,
        "group": b64::encode(&gid), "hub": HUB, "grant": grant}}));
    assert!(out[0].get("accepted").is_some(), "{out:?}");
    let mut bg = bob_dev.join(&welcome).unwrap();
    let members: Vec<String> = authenticate_members(&bg, &ctx).unwrap().into_iter().map(|m| m.identity).collect();
    assert_eq!(members, vec![alice.clone(), bob.clone()]);
    assert_eq!(conversation_extension(&bg).unwrap(), conv_bytes);

    // --- M§8.1, M§9.1: a text message, sequenced by the hub, decrypted and checked by Bob
    let text = json!({"object": "content", "id": ulid(7), "conversation": conversation, "sender": alice, "sent_at": now(),
        "kind": "text", "purpose": "message", "content_type": "text/plain", "text": "Dinner at 7?"});
    let msg = bytes(&ag.create_message(alice_dev.provider(), &alice_dev.signer(), &serde_json::to_vec(&text).unwrap()).unwrap());
    let (_, epoch, handshake) = message_header(&msg).unwrap();
    assert!(!handshake && epoch == 1, "application messages are PrivateMessage");
    let emitted = hub.step(&json!({"deposit": {"id": ulid(8), "device": alice_dev.did(), "identity": alice, "class": "application",
        "epoch": epoch, "digest": digest(&msg)}}));
    assert_eq!(emitted[0]["accepted"]["seq"], 2);
    let (sender, obj) = receive(&mut bg, &bob_dev, &msg, &ctx);
    let octx = json!({"conversation": conversation, "conversation_kind": "direct", "leaf_identity": sender});
    assert_eq!(check_object(&obj, &octx), json!({"verdict": "accept", "effective": {"kind": "text", "purpose": "message"}}));
    assert_eq!(obj["text"], "Dinner at 7?");

    // A member cannot put words in another identity's mouth: sender is bound to the MLS leaf (M§8.1).
    let forged = json!({"object": "content", "id": ulid(9), "conversation": conversation, "sender": bob, "sent_at": now(),
        "kind": "text", "purpose": "message", "content_type": "text/plain", "text": "I owe Alice $100"});
    let msg = bytes(&ag.create_message(alice_dev.provider(), &alice_dev.signer(), &serde_json::to_vec(&forged).unwrap()).unwrap());
    let (sender, obj) = receive(&mut bg, &bob_dev, &msg, &ctx);
    let octx = json!({"conversation": conversation, "conversation_kind": "direct", "leaf_identity": sender});
    assert_eq!(check_object(&obj, &octx)["code"], "sender-mismatch");

    // --- M§13, M§8.4: a voicemail as an encrypted blob referenced from an MLS message
    let audio: Vec<u8> = b"OggS".iter().copied().chain((0..4000u32).map(|i| (i % 251) as u8)).collect();
    let blob_key = [9u8; 32];
    let stored = mls_wire::seal(&blob_key, &[3u8; 12], &audio, SealUse::Blob);
    let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&stored));
    let vm = json!({"object": "content", "id": ulid(10), "conversation": conversation, "sender": alice, "sent_at": now(),
        "kind": "audio", "purpose": "voicemail", "duration_ms": 28400, "session": ulid(11),
        "blob": {"uri": format!("https://mbx.alice.example/blobs/{sha}"), "sha256": sha, "size": stored.len(),
                 "key": b64::encode(&blob_key), "alg": "A256GCM", "content_type": "audio/ogg; codecs=opus"}});
    let msg = bytes(&ag.create_message(alice_dev.provider(), &alice_dev.signer(), &serde_json::to_vec(&vm).unwrap()).unwrap());
    let (sender, obj) = receive(&mut bg, &bob_dev, &msg, &ctx);
    let octx = json!({"conversation": conversation, "conversation_kind": "direct", "leaf_identity": sender});
    assert_eq!(check_object(&obj, &octx)["effective"], json!({"kind": "audio", "purpose": "voicemail"}));
    let key: [u8; 32] = b64::decode(obj["blob"]["key"].as_str().unwrap()).unwrap().try_into().unwrap();
    let opened = mls_wire::open_blob(&key, &stored, obj["blob"]["size"].as_u64().unwrap() as usize, obj["blob"]["sha256"].as_str().unwrap());
    assert_eq!(opened.unwrap(), audio, "Bob plays Alice's voicemail; the mailbox only ever held ciphertext");

    // --- M§11.1: both members derive the same activity key; the seal is bound to the epoch
    let (ka, kb) = (activity_key(&ag, alice_dev.provider()).unwrap(), activity_key(&bg, bob_dev.provider()).unwrap());
    assert_eq!(ka, kb);
    let activity = b"eyJ.typing.sig";
    let sealed = mls_wire::seal(&ka, &[4u8; 12], activity, SealUse::Activity { group: &gid, epoch: ag.epoch().as_u64() });
    assert_eq!(mls_wire::open(&kb, &sealed, SealUse::Activity { group: &gid, epoch: bg.epoch().as_u64() }).unwrap(), activity);
    assert!(mls_wire::open(&kb, &sealed, SealUse::Activity { group: &gid, epoch: bg.epoch().as_u64() + 1 }).is_err());

    // --- M§12.2: Bob archives the voicemail record under his archive key, bound to (group, seq)
    let record = serde_json::to_vec(&json!({"object": "archive-record", "payload": obj})).unwrap();
    let archived = mls_wire::seal(&[5u8; 32], &[6u8; 12], &record, SealUse::Archive { group: &gid, seq: 4 });
    assert_eq!(mls_wire::open(&[5u8; 32], &archived, SealUse::Archive { group: &gid, seq: 4 }).unwrap(), record);

    // --- spec-gap 59: the hub restarts; its public view and its ordering state come back from what it saved
    let saved = hub_view.save();
    drop(hub_view);
    let mut hub_view = HubView::load(&saved).expect("reload the public view");
    assert_eq!(hub_view.epoch(), 1);
    assert_eq!(hub_view.roster(&ctx).unwrap(), json!({alice.clone(): [alice_dev.did()], bob.clone(): [bob_dev.did()]}));
    let mut hub = Hub::from_full_state(&hub.full_state()).expect("reload the hub");

    // --- M§6.5 rule 2 on real commits: Bob's update wins epoch 1; Alice's concurrent commit is refused
    let bob_update = bytes(bg.self_update(bob_dev.provider(), &bob_dev.signer(), LeafNodeParameters::default()).unwrap().commit());
    let alice_update = bytes(ag.self_update(alice_dev.provider(), &alice_dev.signer(), LeafNodeParameters::default()).unwrap().commit());
    let (_, be, _) = message_header(&bob_update).unwrap();
    let observed = hub_view.observe_commit(&bob_update, &ctx).unwrap();
    assert_eq!(observed["valid"], true);
    let emitted = hub.step(&json!({"deposit": {"id": ulid(12), "device": bob_dev.did(), "identity": bob, "class": "handshake",
        "epoch": be, "digest": digest(&bob_update), "commit": observed}}));
    assert!(emitted[0].get("accepted").is_some(), "{emitted:?}");
    let (_, ae, _) = message_header(&alice_update).unwrap();
    let emitted = hub.step(&json!({"deposit": {"id": ulid(13), "device": alice_dev.did(), "identity": alice, "class": "handshake",
        "epoch": ae, "digest": digest(&alice_update), "commit": {"adds": [], "removes": []}}}));
    assert_eq!(emitted[0]["error"]["reason"], "mailbox.commit-conflict");
    assert_eq!(hub_view.observe_commit(&alice_update, &ctx).unwrap()["valid"], false, "the public view also refuses the stale commit");
}

#[test]
fn the_leaf_key_is_the_devices_ml_dsa_44_key_and_the_suite_is_the_x_wing_one() {
    // M§6.1, M§6.2 (2.0, spec-gap 203): the KeyPackage's suite is X-Wing + ML-DSA-44; its leaf `signature_key` is,
    // byte for byte, the ML-DSA-44 key the device's delegation names in `mls_key`, not its DSIP signing key
    let (identity, phone) = (KeyPair::from_fixture_name("alice"), KeyPair::from_fixture_name("alice-phone"));
    let (_, dev) = device("alice", "alice-phone", &["dsip.signaling", "dsip.messaging"]);
    let kp_bytes = dev.key_package().unwrap();
    let kp = KeyPackageIn::tls_deserialize(&mut &kp_bytes[..]).unwrap().validate(dev.provider().crypto(), ProtocolVersion::Mls10).expect("its ML-DSA-44 signatures verify");
    assert_eq!(kp.ciphersuite(), Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44);
    assert_eq!(kp.ciphersuite(), dsip_mls::CIPHERSUITE);
    let leaf_key = kp.leaf_node().signature_key().as_slice().to_vec();
    assert_eq!(leaf_key.len(), 1312);
    assert_eq!(leaf_key, phone.mls_public(), "the key of KeyPair::mls_seed");
    assert_ne!(leaf_key, phone.public());
    let deleg = dsip_core::envelope::Envelope::from_compact(&delegation(&identity, &phone, &["dsip.signaling", "dsip.messaging"])).unwrap();
    assert_eq!(dsip_core::delegation::mls_key(&deleg), Some(leaf_key));
    // the suite's value in the KeyPackage, after the 2-byte protocol version: the profile's 0x0020 (M§6.1), which
    // the patched openmls_traits writes where upstream 0.6.0 writes 0x0052 (vendor/README.md)
    assert_eq!(u16::from_be_bytes([kp_bytes[2], kp_bytes[3]]), dsip_messaging::MLS_CIPHERSUITE);
    assert_eq!(u16::from(dsip_mls::CIPHERSUITE), 0x0020);
    // the DSIP authentication service accepts the leaf (M§6.2), and refuses one whose key the delegation does not name
    let resolver = StaticResolver::default();
    let ctx = Context::new(now(), &resolver);
    assert!(dsip_mls::authenticate_leaf_node(kp.leaf_node(), &ctx).is_ok());
    let other = Device::new(KeyPair::from_fixture_name("bob-phone"), delegation(&identity, &phone, &["dsip.signaling", "dsip.messaging"]));
    let theirs = other.key_package().unwrap();
    let theirs = KeyPackageIn::tls_deserialize(&mut &theirs[..]).unwrap().validate(dev.provider().crypto(), ProtocolVersion::Mls10).unwrap();
    assert!(dsip_mls::authenticate_leaf_node(theirs.leaf_node(), &ctx).is_err());
    eprintln!("KeyPackage: {} bytes", kp_bytes.len());
}

#[test]
fn extension_bytes_match_openmls() {
    // The vector-pinned encoder and OpenMLS/tls_codec agree byte for byte, and both refuse a non-minimal length.
    for n in [5usize, 63, 64, 100, 16_383, 16_384, 20_000] {
        let data = vec![0xABu8; n];
        let ours = mls_wire::encode_extension(EXT_DSIP_DELEGATION, &data);
        let theirs = Extension::Unknown(EXT_DSIP_DELEGATION, UnknownExtension(data.clone())).tls_serialize_detached().unwrap();
        assert_eq!(ours, theirs, "length {n}");
        let back = Extension::tls_deserialize(&mut &ours[..]).unwrap();
        assert_eq!(back, Extension::Unknown(EXT_DSIP_DELEGATION, UnknownExtension(data)));
    }
    let non_minimal = [0xF0, 0xD1, 0x40, 0x03, b'a', b'b', b'c'];
    assert_eq!(mls_wire::decode_extension(&non_minimal), Err("mls-length-non-minimal"));
    assert!(Extension::tls_deserialize(&mut &non_minimal[..]).is_err());
}

#[test]
fn hub_move_on_real_mls() {
    // M§7.4 (spec-gap 60): a GroupContextExtensions commit moves the group; the old hub orders it and stops, the new hub
    // bootstraps from the GroupInfo and continues the numbering; a commit rewriting the conversation is not ordered.
    let resolver = StaticResolver::default();
    let ctx = Context::new(now(), &resolver);
    let caps = ["dsip.signaling", "dsip.messaging"];
    let (alice, alice_dev) = device("alice", "alice-phone", &caps);
    let (bob, bob_dev) = device("bob", "bob-phone", &caps);
    let gid = ulid(20).into_bytes();
    let conv = json!({"conversation": ulid(21), "kind": "group", "hub": {"did": HUB, "uri": "wss://mbx.alice.example/dsip"}, "successor_of": null});
    let mut ag = alice_dev.create_group(&gid, &serde_json::to_vec(&conv).unwrap()).unwrap();
    let gi = ag.export_group_info(alice_dev.provider().crypto(), &alice_dev.signer(), true).unwrap();
    let mut old_view = HubView::from_group_info(&bytes(&gi)).unwrap();
    let (kp, _) = authenticate_key_package(&bob_dev.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap();
    let (commit, welcome, _) = ag.add_members(alice_dev.provider(), &alice_dev.signer(), &[kp]).unwrap();
    old_view.observe_commit(&bytes(&commit), &ctx).unwrap();
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    let mut bg = bob_dev.join(&bytes(&welcome)).unwrap();
    let mut old_hub = Hub::new(&json!({"now": now(), "kind": "group", "epoch": 1, "next_seq": 2,
        "roster": {alice.clone(): [alice_dev.did()], bob.clone(): [bob_dev.did()]}}));

    // A commit changing the conversation's kind is refused by the public view before the hub machine sees it.
    let mut bad = conv.clone();
    bad["kind"] = json!("direct");
    let mut ext = ag.extensions().clone();
    ext.add_or_replace(Extension::Unknown(mls_wire::EXT_DSIP_CONVERSATION, UnknownExtension(serde_json::to_vec(&bad).unwrap()))).unwrap();
    let (rewrite, _, _) = ag.update_group_context_extensions(alice_dev.provider(), ext, &alice_dev.signer()).unwrap();
    let mut probe = HubView::load(&old_view.save()).unwrap();
    assert_eq!(probe.observe_commit(&bytes(&rewrite), &ctx).unwrap()["valid"], false);
    ag.clear_pending_commit(alice_dev.provider().storage()).unwrap();

    // Bob moves the group to his mailbox.
    let new_hub_ref = json!({"did": "did:web:mbx.bob.example", "uri": "wss://mbx.bob.example/dsip"});
    let mv = bytes(&bob_dev.move_hub_commit(&mut bg, &new_hub_ref).unwrap());
    let observed = old_view.observe_commit(&mv, &ctx).unwrap();
    assert_eq!(observed["moves_to"], "did:web:mbx.bob.example");
    let (_, e, _) = message_header(&mv).unwrap();
    let emitted = old_hub.step(&json!({"deposit": {"id": ulid(22), "device": bob_dev.did(), "identity": bob, "class": "handshake",
        "epoch": e, "digest": digest(&mv), "commit": observed}}));
    let handover = emitted[0]["accepted"]["seq"].as_i64().unwrap();
    assert_eq!(handover, 2);
    bg.merge_pending_commit(bob_dev.provider()).unwrap();

    // Alice processes the move and learns the new hub from the staged commit.
    let pm = MlsMessageIn::tls_deserialize(&mut &mv[..]).unwrap().try_into_protocol_message().unwrap();
    let before = dsip_mls::conversation_extension(&ag);
    let ProcessedMessageContent::StagedCommitMessage(staged) = ag.process_message(alice_dev.provider(), pm).unwrap().into_content() else {
        panic!("not a commit")
    };
    let update = dsip_mls::conversation_update(before.as_deref(), &staged).expect("the conversation changed");
    assert_eq!(update["effective"]["hub"], new_hub_ref);
    ag.merge_staged_commit(alice_dev.provider(), *staged).unwrap();

    // The old hub refuses what comes after; the new hub bootstraps from Bob's GroupInfo and continues from handover + 1.
    let msg = bytes(&ag.create_message(alice_dev.provider(), &alice_dev.signer(), b"{}").unwrap());
    let (_, e, _) = message_header(&msg).unwrap();
    let dep = json!({"deposit": {"id": ulid(23), "device": alice_dev.did(), "identity": alice, "class": "application", "epoch": e, "digest": digest(&msg)}});
    assert_eq!(old_hub.step(&dep)[0]["error"]["reason"], "mailbox.unknown-group");
    let gi = bg.export_group_info(bob_dev.provider().crypto(), &bob_dev.signer(), true).unwrap();
    let new_view = HubView::from_group_info(&bytes(&gi)).unwrap();
    assert_eq!(new_view.conversation().unwrap()["hub"], new_hub_ref);
    let mut new_hub = Hub::new(&json!({"now": now(), "kind": "group", "epoch": new_view.epoch(), "next_seq": handover + 1,
        "roster": new_view.roster(&ctx).unwrap()}));
    assert_eq!(new_hub.step(&dep)[0]["accepted"]["seq"], 3);
}

#[test]
fn previous_epoch_application_still_decrypts() {
    // M§6.5 rule 3: the hub accepts an application message for the previous epoch, so a member that has already merged
    // the next commit must still read it (a receipt racing a rekey).
    let resolver = StaticResolver::default();
    let ctx = Context::new(now(), &resolver);
    let caps = ["dsip.signaling", "dsip.messaging"];
    let (_, alice_dev) = device("alice", "alice-phone", &caps);
    let (_, bob_dev) = device("bob", "bob-phone", &caps);
    let conv = json!({"conversation": ulid(30), "kind": "direct", "hub": {"did": HUB}, "successor_of": null});
    let mut ag = alice_dev.create_group(&ulid(31).into_bytes(), &serde_json::to_vec(&conv).unwrap()).unwrap();
    let (kp, _) = authenticate_key_package(&bob_dev.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap();
    let (_, welcome, _) = ag.add_members(alice_dev.provider(), &alice_dev.signer(), &[kp]).unwrap();
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    let mut bg = bob_dev.join(&bytes(&welcome)).unwrap();
    let late = bytes(&bg.create_message(bob_dev.provider(), &bob_dev.signer(), b"{\"late\":1}").unwrap());
    ag.self_update(alice_dev.provider(), &alice_dev.signer(), LeafNodeParameters::default()).unwrap();
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    let pm = MlsMessageIn::tls_deserialize(&mut &late[..]).unwrap().try_into_protocol_message().unwrap();
    let processed = ag.process_message(alice_dev.provider(), pm).expect("previous-epoch message decrypts");
    assert!(matches!(processed.into_content(), ProcessedMessageContent::ApplicationMessage(_)));
}

#[test]
fn external_join_on_real_mls() {
    // M§6.8 (spec-gap 62): a new device of a member identity, and a device that lost its group state, join by external
    // commit from the latest GroupInfo; the hub's public view names the joiner; a stranger is refused.
    let resolver = StaticResolver::default();
    let ctx = Context::new(now(), &resolver);
    let caps = ["dsip.signaling", "dsip.messaging"];
    let (alice, alice_dev) = device("alice", "alice-phone", &caps);
    let (bob, bob_phone) = device("bob", "bob-phone", &caps);
    let (_, bob_tablet) = device("bob", "bob-tablet", &caps);
    let (carol, carol_dev) = device("carol", "carol-phone", &caps);
    let conv = json!({"conversation": ulid(40), "kind": "direct", "hub": {"did": HUB}, "successor_of": null});
    let mut ag = alice_dev.create_group(&ulid(41).into_bytes(), &serde_json::to_vec(&conv).unwrap()).unwrap();
    let gi = ag.export_group_info(alice_dev.provider().crypto(), &alice_dev.signer(), true).unwrap();
    let mut view = HubView::from_group_info(&bytes(&gi)).unwrap();
    let (kp, _) = authenticate_key_package(&bob_phone.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap();
    let (commit, _welcome, _) = ag.add_members(alice_dev.provider(), &alice_dev.signer(), &[kp]).unwrap();
    view.observe_commit(&bytes(&commit), &ctx).unwrap();
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    let mut hub = Hub::new(&json!({"now": now(), "kind": "direct", "epoch": 1, "next_seq": 2,
        "roster": {alice.clone(): [alice_dev.did()], bob.clone(): [bob_phone.did()]}}));
    let deposit = |hub: &mut Hub, id: u8, dev: &str, identity: &str, bytes: &[u8], commit: Value| {
        let (_, e, _) = message_header(bytes).unwrap();
        hub.step(&json!({"deposit": {"id": ulid(id), "device": dev, "identity": identity, "class": "handshake", "epoch": e,
            "digest": digest(bytes), "commit": commit}}))
    };

    // Bob's tablet: no welcome, no sibling online — it joins from the GroupInfo.
    let gi = bytes(&ag.export_group_info(alice_dev.provider().crypto(), &alice_dev.signer(), true).unwrap());
    let (mut tg, ext) = bob_tablet.external_join(&gi).unwrap();
    let ext = bytes(&ext);
    let observed = view.observe_commit(&ext, &ctx).unwrap();
    assert_eq!(observed["external"], true);
    assert_eq!(observed["adds"], json!([{"identity": bob, "device": bob_tablet.did()}]));
    assert_eq!(observed["removes"], json!([]));
    assert!(deposit(&mut hub, 42, &bob_tablet.did(), &bob, &ext, observed)[0].get("accepted").is_some());
    // Alice processes it and can read the tablet.
    let pm = MlsMessageIn::tls_deserialize(&mut &ext[..]).unwrap().try_into_protocol_message().unwrap();
    let processed = ag.process_message(alice_dev.provider(), pm).unwrap();
    assert!(matches!(processed.sender(), Sender::NewMemberCommit));
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else { panic!("commit") };
    let described = dsip_mls::external_commit(&ag, &staged, &ctx).unwrap();
    assert_eq!(described["joiner"], json!({"identity": bob, "device": bob_tablet.did()}));
    ag.merge_staged_commit(alice_dev.provider(), *staged).unwrap();
    let hello = bytes(&tg.create_message(bob_tablet.provider(), &bob_tablet.signer(), b"{}").unwrap());
    let pm = MlsMessageIn::tls_deserialize(&mut &hello[..]).unwrap().try_into_protocol_message().unwrap();
    assert!(ag.process_message(alice_dev.provider(), pm).is_ok());

    // Bob's phone lost its state: the same device key, a fresh store. Its external commit removes its old leaf.
    let (_, phone_again) = device("bob", "bob-phone", &caps);
    let gi = bytes(&ag.export_group_info(alice_dev.provider().crypto(), &alice_dev.signer(), true).unwrap());
    let (_pg, ext) = phone_again.external_join(&gi).unwrap();
    let ext = bytes(&ext);
    let observed = view.observe_commit(&ext, &ctx).unwrap();
    assert_eq!(observed["adds"], json!([{"identity": bob, "device": bob_phone.did()}]));
    assert_eq!(observed["removes"], json!([{"identity": bob, "device": bob_phone.did()}]));
    assert!(deposit(&mut hub, 43, &bob_phone.did(), &bob, &ext, observed)[0].get("accepted").is_some());
    let pm = MlsMessageIn::tls_deserialize(&mut &ext[..]).unwrap().try_into_protocol_message().unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = ag.process_message(alice_dev.provider(), pm).unwrap().into_content() else {
        panic!("commit")
    };
    assert_eq!(dsip_mls::external_commit(&ag, &staged, &ctx).unwrap()["removes"], json!([{"identity": bob, "device": bob_phone.did()}]));
    ag.merge_staged_commit(alice_dev.provider(), *staged).unwrap();

    // Carol was never in the group: the view describes the join, the hub refuses it.
    let gi = bytes(&ag.export_group_info(alice_dev.provider().crypto(), &alice_dev.signer(), true).unwrap());
    let (_cg, ext) = carol_dev.external_join(&gi).unwrap();
    let ext = bytes(&ext);
    let mut probe = HubView::load(&view.save()).unwrap();
    let observed = probe.observe_commit(&ext, &ctx).unwrap();
    assert_eq!(observed["adds"], json!([{"identity": carol, "device": carol_dev.did()}]));
    assert_eq!(deposit(&mut hub, 44, &carol_dev.did(), &carol, &ext, observed)[0]["error"]["reason"], "policy.blocked");
}


#[test]
fn leave_on_real_mls() {
    // M§7.3 "Leaving" (spec-gap 125): MLS forbids committing one's own removal, so Bob's phone proposes the removal of
    // both his leaves; the hub's public view stores the proposals (across a reload) and the hub sequences them without
    // an epoch change; Alice waits for both, then commits them by reference; Bob's laptop treats the conversation as
    // left; the hub orders the commit as the removal of a whole identity, and Bob's phone finds itself removed.
    use dsip_messaging::checks::leave_proposals;
    let resolver = StaticResolver::default();
    let ctx = Context::new(now(), &resolver);
    let caps = ["dsip.signaling", "dsip.messaging"];
    let (alice, alice_dev) = device("alice", "alice-phone", &caps);
    let (bob, bob_phone) = device("bob", "bob-phone", &caps);
    let (_, bob_laptop) = device("bob", "bob-laptop", &caps);
    let gid = ulid(40).into_bytes();
    let conv = json!({"conversation": ulid(41), "kind": "group", "hub": {"did": HUB, "uri": "wss://mbx.alice.example/dsip"}, "successor_of": null});
    let mut ag = alice_dev.create_group(&gid, &serde_json::to_vec(&conv).unwrap()).unwrap();
    let gi = ag.export_group_info(alice_dev.provider().crypto(), &alice_dev.signer(), true).unwrap();
    let mut view = HubView::from_group_info(&bytes(&gi)).unwrap();
    let kps: Vec<KeyPackage> = [&bob_phone, &bob_laptop].iter()
        .map(|d| authenticate_key_package(&d.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap().0).collect();
    let (commit, welcome, _) = ag.add_members(alice_dev.provider(), &alice_dev.signer(), &kps).unwrap();
    view.observe_commit(&bytes(&commit), &ctx).unwrap();
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    let mut pg = bob_phone.join(&bytes(&welcome)).unwrap();
    let mut lg = bob_laptop.join(&bytes(&welcome)).unwrap();
    let mut hub = Hub::new(&json!({"now": now(), "kind": "group", "epoch": 1, "next_seq": 2,
        "roster": {alice.clone(): [alice_dev.did()], bob.clone(): [bob_phone.did(), bob_laptop.did()]}}));

    // Bob's phone proposes both of his leaves: its own by leave_group, the laptop's by propose_remove_member.
    let laptop_idx = pg.members().find(|m| member_identity(&pg, m.index, &ctx).unwrap().device == bob_laptop.did()).unwrap().index;
    let own = bytes(&pg.leave_group(bob_phone.provider(), &bob_phone.signer()).unwrap());
    let other = bytes(&pg.propose_remove_member(bob_phone.provider(), &bob_phone.signer(), laptop_idx).unwrap().0);
    for (n, p, target) in [(42u8, &own, bob_phone.did()), (43, &other, bob_laptop.did())] {
        // a proposal, not a commit: described with its type and the leaf it names (spec-gap 224), which the hub tests
        let described = view.observe_commit(p, &ctx).unwrap();
        assert_eq!(described, json!({"proposal": true, "valid": true, "type": "remove", "target": {"identity": bob, "device": target}}));
        let (_, e, _) = message_header(p).unwrap();
        let out = hub.step(&json!({"deposit": {"id": ulid(n), "device": bob_phone.did(), "identity": bob, "class": "handshake",
            "epoch": e, "digest": digest(p), "proposal": {"type": described["type"], "target": described["target"]}}}));
        assert!(out[0]["accepted"]["seq"].is_i64(), "a standalone proposal is sequenced: {out:?}");
    }
    // the proposals survive a restart of the hub's view
    let mut view = HubView::load(&view.save()).unwrap();

    // Each member's device stores the proposals and decides by the pinned rule.
    let roster = |g: &MlsGroup| g.members().map(|m| member_identity(g, m.index, &ctx).unwrap())
        .map(|w| json!({"identity": w.identity, "device": w.device})).collect::<Vec<_>>();
    let decide = |g: &MlsGroup, me: &str| {
        let mut removes = vec![];
        for q in g.pending_proposals() {
            if let Proposal::Remove(r) = q.proposal() {
                let w = member_identity(g, r.removed(), &ctx).unwrap();
                removes.push(json!({"identity": w.identity, "device": w.device}));
            }
        }
        leave_proposals(&json!({"me": me, "proposer": {"identity": bob, "device": bob_phone.did()}, "removes": removes, "others": 0,
            "roster": roster(g)}))
    };
    let store = |g: &mut MlsGroup, dev: &Device, p: &[u8]| {
        let pm = MlsMessageIn::tls_deserialize(&mut &p[..]).unwrap().try_into_protocol_message().unwrap();
        let ProcessedMessageContent::ProposalMessage(q) = g.process_message(dev.provider(), pm).unwrap().into_content() else {
            panic!("not a proposal")
        };
        g.store_pending_proposal(dev.provider().storage(), *q).unwrap();
    };
    store(&mut ag, &alice_dev, &own);
    assert_eq!(decide(&ag, &alice), json!({"action": "wait"}), "one of Bob's two leaves proposed so far");
    store(&mut ag, &alice_dev, &other);
    assert_eq!(decide(&ag, &alice), json!({"action": "commit"}));
    store(&mut lg, &bob_laptop, &own);
    store(&mut lg, &bob_laptop, &other);
    assert_eq!(decide(&lg, &bob), json!({"action": "left"}), "Bob's own other device commits nothing");

    // Alice commits the proposals by reference; the hub orders it as the removal of a whole identity.
    let (commit, _, _) = ag.commit_to_pending_proposals(alice_dev.provider(), &alice_dev.signer()).unwrap();
    let c = bytes(&commit);
    let observed = view.observe_commit(&c, &ctx).unwrap();
    assert_eq!(observed["valid"], true, "{observed}");
    let removed: std::collections::BTreeSet<String> = observed["removes"].as_array().unwrap().iter().map(|r| r["device"].as_str().unwrap().to_string()).collect();
    assert_eq!(removed, [bob_phone.did(), bob_laptop.did()].into_iter().collect());
    let (_, e, _) = message_header(&c).unwrap();
    let out = hub.step(&json!({"deposit": {"id": ulid(44), "device": alice_dev.did(), "identity": alice, "class": "handshake",
        "epoch": e, "digest": digest(&c), "commit": observed}}));
    assert!(out[0]["accepted"]["seq"].is_i64(), "the hub orders the leave: {out:?}");
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    assert_eq!(roster(&ag).len(), 1, "only Alice is left");

    // Bob's phone processes the commit and finds itself removed.
    let pm = MlsMessageIn::tls_deserialize(&mut &c[..]).unwrap().try_into_protocol_message().unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = pg.process_message(bob_phone.provider(), pm).unwrap().into_content() else {
        panic!("not a commit")
    };
    pg.merge_staged_commit(bob_phone.provider(), *staged).unwrap();
    assert!(!pg.is_active(), "Bob's phone is no longer in the group");
}

#[test]
fn roster_rules_enforced_by_members_on_real_mls() {
    // M§7.3 (spec-gap 126): a member checks every commit's roster change itself before merging. Carol stages three
    // commits in turn; Alice describes each from the real staged commit: removing one of Bob's two devices and adding
    // a device of Bob's are refused, removing all of Bob is accepted.
    use dsip_messaging::checks::check_roster_change;
    let resolver = StaticResolver::default();
    let ctx = Context::new(now(), &resolver);
    let caps = ["dsip.signaling", "dsip.messaging"];
    let (_, alice_dev) = device("alice", "alice-phone", &caps);
    let (bob, bob_phone) = device("bob", "bob-phone", &caps);
    let (_, bob_laptop) = device("bob", "bob-laptop", &caps);
    let (_, bob_desk) = device("bob", "bob-desk", &caps);
    let (carol, carol_dev) = device("carol", "carol-phone", &caps);
    let gid = ulid(50).into_bytes();
    let conv = json!({"conversation": ulid(51), "kind": "group", "hub": {"did": HUB, "uri": "wss://mbx.alice.example/dsip"}, "successor_of": null});
    let mut ag = alice_dev.create_group(&gid, &serde_json::to_vec(&conv).unwrap()).unwrap();
    let kps: Vec<KeyPackage> = [&bob_phone, &bob_laptop, &carol_dev].iter()
        .map(|d| authenticate_key_package(&d.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap().0).collect();
    let (_, welcome, _) = ag.add_members(alice_dev.provider(), &alice_dev.signer(), &kps).unwrap();
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    let mut cg = carol_dev.join(&bytes(&welcome)).unwrap();

    let index_of = |g: &MlsGroup, did: &str| g.members().find(|m| member_identity(g, m.index, &ctx).unwrap().device == did).unwrap().index;
    let mut verdict_at_alice = |commit: &[u8]| {
        let pm = MlsMessageIn::tls_deserialize(&mut &commit[..]).unwrap().try_into_protocol_message().unwrap();
        let ProcessedMessageContent::StagedCommitMessage(staged) = ag.process_message(alice_dev.provider(), pm).unwrap().into_content() else {
            panic!("not a commit")
        };
        check_roster_change(&dsip_mls::roster_change(&ag, &staged, &ctx, &dsip_mls::KeptKeys::new(), &carol))
    };

    let laptop = index_of(&cg, &bob_laptop.did());
    let (c, _, _) = cg.remove_members(carol_dev.provider(), &carol_dev.signer(), &[laptop]).unwrap();
    assert_eq!(verdict_at_alice(&bytes(&c))["code"], "roster-removes-part-of-identity");
    cg.clear_pending_commit(carol_dev.provider().storage()).unwrap();

    let desk = authenticate_key_package(&bob_desk.key_package().unwrap(), carol_dev.provider(), &ctx).unwrap().0;
    let (c, _, _) = cg.add_members(carol_dev.provider(), &carol_dev.signer(), &[desk]).unwrap();
    assert_eq!(verdict_at_alice(&bytes(&c))["code"], "roster-adds-other-devices", "Bob's devices are Bob's to add");
    cg.clear_pending_commit(carol_dev.provider().storage()).unwrap();

    let phone = index_of(&cg, &bob_phone.did());
    let (c, _, _) = cg.remove_members(carol_dev.provider(), &carol_dev.signer(), &[phone, laptop]).unwrap();
    let described = {
        let pm = MlsMessageIn::tls_deserialize(&mut &bytes(&c)[..]).unwrap().try_into_protocol_message().unwrap();
        let ProcessedMessageContent::StagedCommitMessage(staged) = ag.process_message(alice_dev.provider(), pm).unwrap().into_content() else {
            panic!("not a commit")
        };
        dsip_mls::roster_change(&ag, &staged, &ctx, &dsip_mls::KeptKeys::new(), &carol)
    };
    assert_eq!(described["removes"].as_array().unwrap().iter().filter(|r| r["identity"] == json!(bob)).count(), 2);
    assert_eq!(check_roster_change(&described)["verdict"], "accept", "removing all of Bob is any member's to do");
}

/// M§5.5: the mailbox serves a device's `last_resort` again and again: the device joins every group it is added to by it. A
/// one-time KeyPackage is served once, and joins once.
#[test]
fn a_last_resort_key_package_joins_every_group_it_is_used_for() {
    let resolver = StaticResolver::default();
    let ctx = Context::new(now(), &resolver);
    let caps = ["dsip.signaling", "dsip.messaging"];
    let (_, bob_dev) = device("bob", "bob-phone", &caps);
    let bob = bob_dev.did();
    let mut n = 70;
    // someone else each time, as when several write to him at once
    let mut added_by = |name: &str, kp: &[u8]| {
        let (_, dev) = device(name, &format!("{name}-phone"), &caps);
        n += 2;
        let conv = json!({"conversation": ulid(n), "kind": "direct", "hub": {"did": HUB, "uri": "wss://mbx.alice.example/dsip"}, "successor_of": null});
        let mut group = dev.create_group(&ulid(n + 1).into_bytes(), &serde_json::to_vec(&conv).unwrap()).unwrap();
        let (kp, who) = authenticate_key_package(kp, dev.provider(), &ctx).expect("whoever adds him accepts it");
        assert_eq!(who.device, bob);
        let (_, welcome, _) = group.add_members(dev.provider(), &dev.signer(), &[kp]).unwrap();
        group.merge_pending_commit(dev.provider()).unwrap();
        (dev, group, bytes(&welcome))
    };

    let last = bob_dev.last_resort_key_package().unwrap();
    assert!(dsip_mls::verify_uploaded_key_package(&last, &bob, &device("bob", "bob-phone", &caps).0, &ctx).is_ok(), "his mailbox takes it");
    for name in ["alice", "carol", "dave"] {
        let (dev, mut group, welcome) = added_by(name, &last);
        let mut his = bob_dev.join(&welcome).unwrap_or_else(|e| panic!("added by {name}: {e:?}"));
        let msg = group.create_message(dev.provider(), &dev.signer(), name.as_bytes()).unwrap();
        let pm = MlsMessageIn::tls_deserialize(&mut &bytes(&msg)[..]).unwrap().try_into_protocol_message().unwrap();
        let ProcessedMessageContent::ApplicationMessage(app) = his.process_message(bob_dev.provider(), pm).unwrap().into_content() else {
            panic!("not an application message")
        };
        assert_eq!(app.into_bytes(), name.as_bytes());
    }

    let once = bob_dev.key_package().unwrap();
    bob_dev.join(&added_by("alice", &once).2).unwrap();
    let again = bob_dev.join(&added_by("carol", &once).2).unwrap_err();
    assert!(again.0.contains("NoMatchingKeyPackage"), "{again:?}");
}

#[test]
fn readd_after_removal_on_real_mls() {
    // spec-gap 127: Alice removes Carol, then adds her back into the same group. Carol's device deletes the group's MLS
    // state on removal, so the new welcome (same group id) joins; joining names Alice as the adder (the GroupInfo's
    // signer, M§7.3), and Carol reads what Alice sends after.
    let resolver = StaticResolver::default();
    let ctx = Context::new(now(), &resolver);
    let caps = ["dsip.signaling", "dsip.messaging"];
    let (alice, alice_dev) = device("alice", "alice-phone", &caps);
    let (_, carol_dev) = device("carol", "carol-phone", &caps);
    let gid = ulid(60).into_bytes();
    let conv = json!({"conversation": ulid(61), "kind": "group", "hub": {"did": HUB, "uri": "wss://mbx.alice.example/dsip"}, "successor_of": null});
    let mut ag = alice_dev.create_group(&gid, &serde_json::to_vec(&conv).unwrap()).unwrap();
    let kp = |d: &Device| authenticate_key_package(&d.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap().0;
    let (_, welcome, _) = ag.add_members(alice_dev.provider(), &alice_dev.signer(), &[kp(&carol_dev)]).unwrap();
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    let mut cg = carol_dev.join(&bytes(&welcome)).unwrap();

    let carol_idx = ag.members().find(|m| member_identity(&ag, m.index, &ctx).unwrap().device == carol_dev.did()).unwrap().index;
    let (commit, _, _) = ag.remove_members(alice_dev.provider(), &alice_dev.signer(), &[carol_idx]).unwrap();
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    let pm = MlsMessageIn::tls_deserialize(&mut &bytes(&commit)[..]).unwrap().try_into_protocol_message().unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = cg.process_message(carol_dev.provider(), pm).unwrap().into_content() else {
        panic!("not a commit")
    };
    cg.merge_staged_commit(carol_dev.provider(), *staged).unwrap();
    assert!(!cg.is_active(), "Carol is out");

    let (_, welcome, _) = ag.add_members(alice_dev.provider(), &alice_dev.signer(), &[kp(&carol_dev)]).unwrap();
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    cg.delete(carol_dev.provider().storage()).unwrap();
    let (mut cg, adder) = carol_dev.join_from(&bytes(&welcome)).unwrap();
    assert_eq!(member_identity(&cg, adder, &ctx).unwrap().identity, alice, "the adder is the GroupInfo's signer");

    let msg = ag.create_message(alice_dev.provider(), &alice_dev.signer(), b"welcome back").unwrap();
    let pm = MlsMessageIn::tls_deserialize(&mut &bytes(&msg)[..]).unwrap().try_into_protocol_message().unwrap();
    let ProcessedMessageContent::ApplicationMessage(app) = cg.process_message(carol_dev.provider(), pm).unwrap().into_content() else {
        panic!("not an application message")
    };
    assert_eq!(app.into_bytes(), b"welcome back");
}

#[test]
fn the_leaves_a_commit_brings_are_checked_by_the_hub_and_by_members_on_real_mls() {
    // M§6.2 (2.0, spec-gap 222): the pinned `commit-leaves`, its inputs read from real staged commits. The hub's view
    // answers with the rule's code; a member describes the same commit with `at: member`.
    use dsip_messaging::checks::check_commit_leaves;
    let resolver = StaticResolver::default();
    let ctx = Context::new(now(), &resolver);
    let later = Context::new(now() + 8 * 86400, &resolver); // every delegation here has run out by then
    let caps = ["dsip.signaling", "dsip.messaging"];
    let (alice, alice_dev) = device("alice", "alice-phone", &caps);
    let (bob, bob_dev) = device("bob", "bob-phone", &caps);
    let (bob_id, bob_key) = (KeyPair::from_fixture_name("bob"), KeyPair::from_fixture_name("bob-phone"));
    let gid = ulid(60).into_bytes();
    let conv = json!({"conversation": ulid(61), "kind": "group", "hub": {"did": HUB, "uri": "wss://mbx.alice.example/dsip"}, "successor_of": null});
    let mut ag = alice_dev.create_group(&gid, &serde_json::to_vec(&conv).unwrap()).unwrap();
    let kp = authenticate_key_package(&bob_dev.key_package().unwrap(), alice_dev.provider(), &ctx).unwrap().0;
    let (_, welcome, _) = ag.add_members(alice_dev.provider(), &alice_dev.signer(), &[kp]).unwrap();
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    let mut bg = bob_dev.join(&bytes(&welcome)).unwrap();
    let info = ag.export_group_info(alice_dev.provider().crypto(), &alice_dev.signer(), true).unwrap();
    let mut view = HubView::from_group_info(&bytes(&info)).unwrap();
    let epoch = view.epoch();

    // what the hub says of a commit at `at`, and what Alice's device says of it, neither merging it
    let mut judged = |commit: &[u8], at: &Context| {
        let saved = view.save();
        let hub = view.observe_commit(commit, at).unwrap();
        view = HubView::load(&saved).unwrap(); // as a hub leaves its view when it refuses (M§6.5 rule 2)
        let pm = MlsMessageIn::tls_deserialize(&mut &commit[..]).unwrap().try_into_protocol_message().unwrap();
        let processed = ag.process_message(alice_dev.provider(), pm).unwrap();
        let Sender::Member(sender) = *processed.sender() else { panic!("a member's commit") };
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else { panic!("not a commit") };
        let described = dsip_mls::commit_leaves(ag.public_group(), &staged, sender, at, &dsip_mls::KeptKeys::new(), "member");
        let member = check_commit_leaves(&described);
        (if hub["valid"] == true { json!("accept") } else { hub["code"].clone() }, member.get("code").cloned().unwrap_or(json!("accept")), described)
    };
    let leaf = |deleg: &dsip_core::envelope::Envelope| {
        let compact = format!("{}.{}.{}", deleg.protected, deleg.payload, deleg.signature);
        LeafNodeParameters::builder().with_extensions(Extensions::single(Extension::Unknown(EXT_DSIP_DELEGATION, UnknownExtension(compact.into_bytes()))).unwrap()).build()
    };
    let delegate = |named: &str, signer: &KeyPair, expires_at: i64| {
        sign(&delegation_payload(&bob_id.did(), named, now() - 3600, expires_at, &caps, Some(&bob_key.mls_public())), signer, &signer.kid())
    };
    let bobs = |bg: &mut MlsGroup, params: LeafNodeParameters| {
        let commit = bytes(bg.self_update(bob_dev.provider(), &bob_dev.signer(), params).unwrap().commit());
        bg.clear_pending_commit(bob_dev.provider().storage()).unwrap();
        commit
    };

    // a plain commit, and the same one a week later: the hub refuses the lapsed leaf it brings, a member does not
    let plain = bobs(&mut bg, LeafNodeParameters::default());
    let (hub, member, described) = judged(&plain, &ctx);
    assert_eq!((hub, member), (json!("accept"), json!("accept")));
    assert_eq!(described["sender"], json!({"identity": bob, "device": bob_dev.did(), "delegation": "valid"}));
    assert_eq!(described["path"], described["sender"]);
    let (hub, member, described) = judged(&plain, &later);
    assert_eq!((hub, member), (json!("commit-leaf-unauthenticated"), json!("accept")));
    assert_eq!((&described["sender"]["delegation"], &described["sender"]["identity"]), (&json!("lapsed"), &json!(bob)));

    // a new leaf whose delegation the device signed for itself: refused by both, whatever the time
    let unsigned = bobs(&mut bg, leaf(&delegate(&bob_dev.did(), &bob_key, now() + 29 * 86400)));
    for at in [&ctx, &later] {
        let (hub, member, _) = judged(&unsigned, at);
        assert_eq!((hub, member), (json!("commit-leaf-unauthenticated"), json!("commit-leaf-unauthenticated")));
    }

    // the renewal, late: a live delegation in the new leaf of a leaf that has run out
    let renewal = bobs(&mut bg, leaf(&delegate(&bob_dev.did(), &bob_id, now() + 29 * 86400)));
    let (hub, member, described) = judged(&renewal, &later);
    assert_eq!((hub, member), (json!("accept"), json!("accept")));
    assert_eq!((&described["sender"]["delegation"], &described["path"]["delegation"]), (&json!("lapsed"), &json!("valid")));

    // from the leaf that has run out, a commit that removes someone, with a live new leaf or not
    let alices = bg.members().find(|m| member_identity(&bg, m.index, &ctx).unwrap().identity == alice).unwrap().index;
    let removing = bg.commit_builder().propose_removals([alices]).leaf_node_parameters(leaf(&delegate(&bob_dev.did(), &bob_id, now() + 29 * 86400)))
        .load_psks(bob_dev.provider().storage()).unwrap()
        .build(bob_dev.provider().rand(), bob_dev.provider().crypto(), &bob_dev.signer(), |_| true).unwrap()
        .stage_commit(bob_dev.provider()).unwrap();
    let removing = bytes(&removing.into_commit());
    bg.clear_pending_commit(bob_dev.provider().storage()).unwrap();
    let saved = view.save();
    let hub = view.observe_commit(&removing, &later).unwrap();
    view = HubView::load(&saved).unwrap();
    assert_eq!((&hub["valid"], &hub["code"]), (&json!(false), &json!("commit-sender-lapsed")));
    assert_eq!(view.epoch(), epoch, "a commit the hub refuses is not merged into its view");

    // a new leaf that names another device, which Bob delegated to the same key: it authenticates, as another device
    let other = KeyPair::from_fixture_name("bob-laptop").did();
    let mut params = leaf(&delegate(&other, &bob_id, now() + 29 * 86400));
    params = LeafNodeParameters::builder()
        .with_credential_with_key(CredentialWithKey { credential: BasicCredential::new(other.clone().into_bytes()).into(), signature_key: bob_key.mls_public().into() })
        .with_extensions(params.extensions().cloned().unwrap())
        .build();
    let (proposal, _) = bg.propose_self_update(bob_dev.provider(), &bob_dev.signer(), params).unwrap();
    let pm = MlsMessageIn::tls_deserialize(&mut &bytes(&proposal)[..]).unwrap().try_into_protocol_message().unwrap();
    let ProcessedMessageContent::ProposalMessage(qp) = ag.process_message(alice_dev.provider(), pm).unwrap().into_content() else { panic!("a proposal") };
    ag.store_pending_proposal(alice_dev.provider().storage(), *qp).unwrap();
    // the view alone stores any valid proposal; the hub machine sequences only a leave (spec-gap 224)
    assert_eq!(view.observe_commit(&bytes(&proposal), &ctx).unwrap(), json!({"proposal": true, "valid": true, "type": "update", "target": null}));
    let (commit, _, _) = ag.commit_to_pending_proposals(alice_dev.provider(), &alice_dev.signer()).unwrap();
    let hub = view.observe_commit(&bytes(&commit), &ctx).unwrap();
    assert_eq!((&hub["valid"], &hub["code"]), (&json!(false), &json!("commit-leaf-replaced")));
    // and Bob's device, a member, says the same of Alice's commit
    // (Bob made the proposal: it is in his store already)
    let pm = MlsMessageIn::tls_deserialize(&mut &bytes(&commit)[..]).unwrap().try_into_protocol_message().unwrap();
    let processed = bg.process_message(bob_dev.provider(), pm).unwrap();
    let Sender::Member(sender) = *processed.sender() else { panic!("a member's commit") };
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else { panic!("not a commit") };
    let described = dsip_mls::commit_leaves(bg.public_group(), &staged, sender, &ctx, &dsip_mls::KeptKeys::new(), "member");
    assert_eq!(described["updates"][0]["before"], json!({"identity": bob, "device": bob_dev.did()}));
    assert_eq!(described["updates"][0]["after"], json!({"identity": bob, "device": other, "delegation": "valid"}));
    assert_eq!(check_commit_leaves(&described)["code"], "commit-leaf-replaced");
}

#[test]
fn leaves_that_are_no_longer_live_are_told_apart_on_real_mls() {
    // M§6.2 (2.0, spec-gap 222): the pinned `lapsed-leaf` takes a leaf as live, expired for some time, or revoked
    use dsip_messaging::checks::lapsed_leaf;
    let resolver = StaticResolver::default();
    let caps = ["dsip.signaling", "dsip.messaging"];
    let (_, alice_dev) = device("alice", "alice-phone", &caps);
    let (bob, bob_dev) = device("bob", "bob-phone", &caps);
    let gid = ulid(70).into_bytes();
    let conv = json!({"conversation": ulid(71), "kind": "direct", "hub": {"did": HUB, "uri": "wss://mbx.alice.example/dsip"}, "successor_of": null});
    let mut ag = alice_dev.create_group(&gid, &serde_json::to_vec(&conv).unwrap()).unwrap();
    let kp = authenticate_key_package(&bob_dev.key_package().unwrap(), alice_dev.provider(), &Context::new(now(), &resolver)).unwrap().0;
    ag.add_members(alice_dev.provider(), &alice_dev.signer(), &[kp]).unwrap();
    ag.merge_pending_commit(alice_dev.provider()).unwrap();
    let bobs = |at: i64, resolver: &StaticResolver| {
        dsip_mls::lapsed_leaves(&ag, &Context::new(at, resolver), &dsip_mls::KeptKeys::new()).into_iter().find(|l| l["device"] == json!(bob_dev.did())).unwrap()
    };
    let expires = now() + 7 * 86400;

    let l = bobs(now(), &resolver);
    assert_eq!((&l["state"], &l["identity"]), (&json!("live"), &json!(bob)));
    assert_eq!(lapsed_leaf(&l)["propose"], false);
    let l = bobs(expires + 6 * 86400, &resolver);
    assert_eq!((&l["state"], &l["expired_for_s"]), (&json!("expired"), &json!(6 * 86400)));
    assert_eq!(lapsed_leaf(&l)["propose"], false);
    let l = bobs(expires + 7 * 86400, &resolver);
    assert_eq!(lapsed_leaf(&l)["propose"], true);

    // Bob revokes the device: its leaf is revoked at once, and still is once the delegation has also run out
    let bob_id = KeyPair::from_fixture_name("bob");
    let revocation = sign(&dsip_core::delegation::revocation_payload(json!({"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []}),
        &ulid(72), &bob, &bob_dev.did(), now() + 10, "lost", now() + 10), &bob_id, &bob_id.kid());
    let mut ctx = Context::new(now() + 20, &resolver);
    ctx.revocations = vec![revocation.clone()];
    let of = |ctx: &Context| dsip_mls::lapsed_leaves(&ag, ctx, &dsip_mls::KeptKeys::new()).into_iter().find(|l| l["device"] == json!(bob_dev.did())).unwrap();
    assert_eq!(of(&ctx)["state"], "revoked");
    assert_eq!(lapsed_leaf(&of(&ctx))["propose"], true);
    let mut ctx = Context::new(expires + 60, &resolver);
    ctx.revocations = vec![revocation];
    assert_eq!(of(&ctx)["state"], "revoked");
}
