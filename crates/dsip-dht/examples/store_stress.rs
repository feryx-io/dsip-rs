//! How a hints node's record store holds up at scale: fills a [`DiskStore`] with N real, signed `did:dsip` hints and
//! measures what an operator needs to size a node — put rate, bytes on disk per record, lookup latency (with the
//! verification every returned record gets), a full paced pass over the store, reopening it, and resident memory. With
//! `--max-store-mb` smaller than the N hints take, what a put costs once the store is full and sheds (DHT Hints Profile
//! §4 "A full store"), and what it costs to turn one away.
//!
//! Spec: none (infrastructure).
//!
//! `cargo run --release -p dsip-dht --example store_stress -- --records 1000000 --dir /tmp/stress`
//! Prints one JSON object (the report) on the last line.

use std::time::Instant;

use dsip_core::did::StaticResolver;
use dsip_core::keys::KeyPair;
use dsip_dht::record::{hint_payload, key_for, sign_hint, Endpoint};
use dsip_dht::room::Bounds;
use dsip_dht::store::{DiskStore, Placed};
use libp2p::kad::store::RecordStore;
use libp2p::kad::{Record, RecordKey};
use libp2p::PeerId;

fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()))
        .unwrap_or(0)
}

fn arg(name: &str, default: &str) -> String {
    let args: Vec<String> = std::env::args().collect();
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned()).unwrap_or_else(|| default.into())
}

/// Mean, median, 99th percentile and maximum, in microseconds.
fn spread(mut us: Vec<f64>) -> serde_json::Value {
    if us.is_empty() {
        return serde_json::Value::Null;
    }
    us.sort_by(f64::total_cmp);
    let at = |q: f64| us[((us.len() - 1) as f64 * q) as usize].round();
    serde_json::json!({"n": us.len(), "mean": (us.iter().sum::<f64>() / us.len() as f64).round(), "p50": at(0.5), "p99": at(0.99), "max": at(1.0)})
}

fn main() -> anyhow::Result<()> {
    let n: usize = arg("--records", "100000").parse()?;
    let dir = std::path::PathBuf::from(arg("--dir", "/tmp/dsip-store-stress"));
    let cache: usize = arg("--cache-mb", "256").parse::<usize>()? << 20;
    let flush_every: usize = arg("--flush-every", "1000").parse()?;
    let max_mb: u64 = arg("--max-store-mb", "1000000").parse()?;
    let (id, bounds) = (PeerId::random(), Bounds { bytes: max_mb << 20, records: None });
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("overlay-records.redb");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
    let rss_start = rss_kb();

    // 1. N signed hints as a browser publishes them: a did:dsip identity's device signs, naming its credential bundle
    //    inline; a relay and a mailbox endpoint
    let t = Instant::now();
    let mut mailbox = Endpoint::signaling("wss://mailbox.example:9443/dsip");
    mailbox.extra.insert("service".into(), "DSIPMailbox".into());
    mailbox.extra.insert("mailbox".into(), "did:key:z6MkmDofjNWY2jwMsssxw3pkEUgHQqEQEX3ZPAm3eM7ghLKk".into());
    let endpoints = [Endpoint::signaling("wss://relay.example:8443/dsip"), mailbox];
    let mut sample_keys = vec![];
    let mut store = DiskStore::open(Some(&path), Some(id), StaticResolver::default(), bounds, cache)?;
    let mut value_bytes = 0usize;
    let mut put_secs = 0f64;
    // a pair's put, in microseconds: before the store is full, when it sheds for it, and when it finds no place; and the
    // question a node asks before it verifies one
    let (mut roomy, mut shedding, mut turned_away, mut asked) = (vec![], vec![], vec![], vec![]);
    for i in 0..n {
        let (identity, device) = (KeyPair::generate(), KeyPair::generate());
        let caps = ["dsip.signaling", "dsip.media.interactive", "dsip.messaging"];
        let deleg = dsip_core::envelope::sign(
            &dsip_core::delegation::delegation_payload(&identity.did(), &device.did(), now - 60, now + 7 * 86_400, &caps, Some(&device.mls_public())),
            &identity,
            &identity.kid(),
        );
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
        // a thin hint (DHT Hints Profile §2): it names its credential bundle, which a node holds once
        let bundle = dsip_dht::record::bundle_bytes(&identity.did(), &[identity.record_b64(), device.record_b64()], Some(&deleg), None);
        let p = hint_payload(&identity.did(), &identity.did(), &endpoints, at, 3600, Some(&dsip_dht::record::bundle_name(&bundle)));
        let frame = sign_hint(&p, &device).frame();
        let key = key_for(&identity.did());
        value_bytes += frame.len();
        if i % (n / 1000).max(1) == 0 {
            sample_keys.push(key.clone());
        }
        let bundle_key = dsip_dht::record::bundle_key(&bundle);
        let tp = Instant::now();
        store.has_place(&key, &key, Some(&bundle_key), at);
        asked.push(tp.elapsed().as_secs_f64() * 1e6);
        let (tp, shed) = (Instant::now(), store.shed());
        // the bundle is a record of its own, under the hash of its bytes (§3): two records an identity
        store.place(Record { key: RecordKey::new(&bundle_key), value: bundle, publisher: None, expires: None }, at)
            .map_err(|e| anyhow::anyhow!("put bundle {i}: {e:?}"))?;
        let placed = store.place(Record { key: RecordKey::new(&key), value: frame.into_bytes(), publisher: None, expires: None }, at);
        let took = tp.elapsed().as_secs_f64();
        put_secs += took;
        match placed {
            Ok(Placed::Stored(_)) if store.shed() == shed => roomy.push(took * 1e6),
            Ok(Placed::Stored(_)) => shedding.push(took * 1e6),
            // its bundle found no place among those no hint names yet, or it none itself
            Ok(Placed::NoRoom) | Err(_) if store.shed() > 0 || max_mb < 1_000_000 => turned_away.push(took * 1e6),
            other => anyhow::bail!("put {i}: {other:?}"),
        }
        if (i + 1) % flush_every == 0 {
            store.flush(); // the node flushes once a maintenance tick; the store besides, by what was written
        }
        if (i + 1) % 100_000 == 0 {
            eprintln!("  {} records, {:.0} s, rss {} MB", i + 1, t.elapsed().as_secs_f64(), rss_kb() / 1024);
        }
    }
    let fill_secs = t.elapsed().as_secs_f64();
    let rss_filled = rss_kb();
    let (held, charged, shed) = (store.len(), store.bytes(), store.shed());
    store.flush();
    drop(store);
    let file_bytes = DiskStore::file_bytes(&path);

    // 2. reopen: what a restart costs before the node serves
    let t = Instant::now();
    let store = DiskStore::open(Some(&path), Some(id), StaticResolver::default(), bounds, cache)?;
    let reopen_ms = t.elapsed().as_secs_f64() * 1000.0;
    assert_eq!((store.len(), store.bytes()), (held, charged));
    drop(store);
    // and what it costs once when the store was another id's, or an earlier release's: every record is measured
    let t = Instant::now();
    let store = DiskStore::open(Some(&path), Some(PeerId::random()), StaticResolver::default(), bounds, cache)?;
    let measure_secs = t.elapsed().as_secs_f64();
    assert_eq!((store.len(), store.bytes()), (held, charged));

    // 3. lookups: read and verify (what serving a GET costs)
    let t = Instant::now();
    let mut served = 0;
    for k in &sample_keys {
        served += usize::from(store.get(&RecordKey::new(k)).is_some());
    }
    let get_us = t.elapsed().as_secs_f64() * 1e6 / sample_keys.len() as f64;
    assert!(shed > 0 || !turned_away.is_empty() || served == sample_keys.len(), "every sampled hint verifies");

    // 4. a full paced pass, as the node walks it: one second's share at a time over a 1,200 s republish
    let t = Instant::now();
    let share = held.div_ceil(1200);
    let (mut cursor, mut walked, mut peak_share) = (None::<Vec<u8>>, 0usize, 0u64);
    loop {
        let batch = store.batch_after(cursor.as_deref(), share);
        walked += batch.len();
        peak_share = peak_share.max(rss_kb());
        if batch.len() < share {
            break;
        }
        cursor = batch.last().map(|(k, _)| k.clone());
    }
    let pass_secs = t.elapsed().as_secs_f64();
    assert_eq!(walked, held);

    let report = serde_json::json!({
        "records": n,
        "mean_value_bytes": value_bytes / n.max(1),
        "file_bytes": file_bytes,
        "held": held,
        "charged_bytes": charged,
        "file_bytes_per_record": file_bytes / held.max(1) as u64,
        "shed": shed,
        "pair_put_us": {"with_room": spread(roomy), "shedding": spread(shedding), "no_place": spread(turned_away), "asking": spread(asked)},
        "measure_secs": (measure_secs * 10.0).round() / 10.0,
        "cache_mb": cache >> 20,
        "fill_secs": (fill_secs * 10.0).round() / 10.0,
        "puts_per_sec": (n as f64 / put_secs.max(1e-9)).round(),
        "reopen_ms": (reopen_ms * 10.0).round() / 10.0,
        "get_verified_us": get_us.round(),
        "full_pass_secs": (pass_secs * 10.0).round() / 10.0,
        "rss_mb": {"start": rss_start / 1024, "filled": rss_filled / 1024, "peak_during_pass": peak_share / 1024},
    });
    println!("{report}");
    Ok(())
}
