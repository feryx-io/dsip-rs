//! The state directory and the config file.

use dsip_node::config::{Config, StateDir};

#[test]
fn the_overlay_identity_is_stable_and_private() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = std::env::temp_dir().join(format!("dsip-node-key-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let st = StateDir::open(&dir).unwrap();
    let a = st.overlay_seed().unwrap();
    assert_eq!(st.overlay_seed().unwrap(), a, "generated once, then kept");
    let mode = std::fs::metadata(dir.join("overlay.key")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_keys_are_checked() {
    let dir = std::env::temp_dir().join(format!("dsip-node-cfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let good = dir.join("good.toml");
    std::fs::write(&good, "[node]\nstate_dir = \"/var/lib/dsip-node\"\n[overlay]\nmax_records = 5000\nrepublish_secs = 600\n").unwrap();
    let c = Config::load(&good).unwrap();
    assert_eq!((c.overlay.max_records, c.overlay.republish_secs), (Some(5000), Some(600)));
    // a config from before the bound in bytes: it starts, and its bound on records stands beside the new one's default
    assert_eq!(c.overlay.max_store_mb, None);
    let example = Config::load(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml")).unwrap();
    assert_eq!((example.overlay.max_store_mb, example.overlay.max_records), (Some(4096), None));
    assert_eq!((example.limits.accept_per_peer_mb, example.limits.http_accepted_per_ip), (None, Some(20_000)));
    let bad = dir.join("bad.toml");
    std::fs::write(&bad, "[overlay]\nmax_record = 5000\n").unwrap();
    assert!(Config::load(&bad).is_err(), "a misspelt key is an error, not ignored");
    // the Mainline DHT carried Pkarr, withdrawn in 2.0 (Hints Profile §9): its section is no longer a key
    let old = dir.join("old.toml");
    std::fs::write(&old, "[mainline]\nenabled = true\n").unwrap();
    assert!(Config::load(&old).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
