//! `dsip-node` — run a DSIP hints node: overlay member and HTTP hints API.
//!
//! Spec: DHT Reachability Hints Profile §10 (v0.11; 2.0); plan `impl/docs/dsip-node-plan.md`. Configuration is a TOML
//! file (`--config`) whose every key a flag overrides; the state directory keeps the overlay identity, learned peers
//! and held records, so a restart rejoins at once. The Mainline DHT (Pkarr) is withdrawn in 2.0 (profile §9).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use dsip_node::config::{Config, StateDir};
use libp2p::Multiaddr;

#[derive(Parser)]
#[command(name = "dsip-node", version, about = "DSIP hints node: overlay + HTTP hints API (never authoritative, §8.1)")]
struct Args {
    /// TOML config file; flags override its keys.
    #[arg(long)]
    config: Option<PathBuf>,
    /// State directory (identity, peers, held records). Without one, nothing survives a restart.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Whether a credential bundle whose device delegation lasts longer than 30 days is refused (§7.4 "Lifetime"):
    /// `required` (the default), or `optional` while clients that issued longer ones are still in use (nodes are
    /// upgraded before clients, DSIP spec-gap 231): such a bundle is then taken as before the rule, and counted in the
    /// log.
    #[arg(long)]
    delegation_lifetime: Option<dsip_core::delegation::DelegationLifetime>,
    /// HTTP hints API listen address [default: 127.0.0.1:8080].
    #[arg(long)]
    http: Option<String>,
    /// Overlay listen multiaddr(s); none to stay out of the overlay.
    #[arg(long)]
    overlay_listen: Vec<Multiaddr>,
    /// Overlay bootstrap multiaddr(s), with `/p2p/<PeerId>`.
    #[arg(long)]
    overlay_bootstrap: Vec<Multiaddr>,
    /// Serve number bindings (`/dsip/v1/tn/<tn>`, Number Attestation N§6), verified against this policy file.
    #[arg(long)]
    tn_policy: Option<PathBuf>,
    /// Ban an overlay peer for this long once it spends its rejection budget [default: 600; 0: never].
    #[arg(long)]
    ban_secs: Option<u64>,
    /// Also refuse a banned peer's IP before the handshake (honest peers behind the same NAT are refused too).
    #[arg(long)]
    ban_ip: bool,
    /// HTTP requests per client IP per minute [default: 120; 0: no limit].
    #[arg(long)]
    http_requests_per_ip_per_min: Option<u32>,
    /// Limit loopback connections by their `X-Forwarded-For` client (the co-located relay's proxy sets it).
    #[arg(long)]
    trust_x_forwarded_for: bool,
    /// The most disk the overlay records held take, MB: at the bound the farthest hints are shed [default: 4096].
    #[arg(long)]
    max_store_mb: Option<u64>,
    /// The most one overlay peer may make this node store in 1200 s, MB [default: four times --max-store-mb, at least
    /// 16384; 0: no limit].
    #[arg(long)]
    accept_per_peer_mb: Option<u64>,
    /// Hints and bundles accepted over HTTP from one client IP in 1200 s [default: 20000; 0: no limit].
    #[arg(long)]
    http_accepted_per_ip: Option<u32>,
    /// The most overlay records held too, hints and bundles alike [default: no such bound].
    #[arg(long)]
    max_records: Option<usize>,
    /// Memory for the record store's page cache, MB [default: 256].
    #[arg(long)]
    store_cache_mb: Option<usize>,
    /// Seconds between re-announcing held records [default: 1200].
    #[arg(long)]
    republish_secs: Option<u64>,
}

fn parse_addrs(v: &[String], what: &str) -> Result<Vec<Multiaddr>> {
    v.iter().map(|a| a.parse::<Multiaddr>().with_context(|| format!("{what}: {a}"))).collect()
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,libp2p=warn".into()))
        // colour only on a terminal: journald and log files get plain text
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();
    // As PID 1 in a container a process with no handler ignores SIGTERM (docker stop waited 10 s, then killed it). It
    // leaves at once, as a kill would: the record store is made durable once per maintenance tick, and republishing
    // restores what a tick held (dsip_dht::store).
    tokio::spawn(async {
        use tokio::signal::unix::{signal, SignalKind};
        let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else { return };
        let which = tokio::select! { _ = term.recv() => "SIGTERM", _ = int.recv() => "SIGINT" };
        tracing::info!("{which}: exiting");
        std::process::exit(0);
    });
    let a = Args::parse();
    let cfg = match &a.config {
        Some(p) => Config::load(p)?,
        None => Config::default(),
    };
    // a flag wins over the file, the file over the default
    let state = match a.state_dir.clone().or(cfg.node.state_dir.clone()) {
        Some(p) => Some(StateDir::open(&p).with_context(|| format!("state directory {}", p.display()))?),
        None => None,
    };
    // Impl (DSIP spec-gap 231): a transition setting; the default is the rule of §7.4
    let mode: dsip_core::delegation::DelegationLifetime = match (a.delegation_lifetime, cfg.node.delegation_lifetime.as_deref()) {
        (Some(m), _) => m,
        (None, Some(s)) => s.parse().map_err(|e| anyhow::anyhow!("node.delegation_lifetime: {e}"))?,
        (None, None) => Default::default(),
    };
    if mode == dsip_core::delegation::DelegationLifetime::Optional {
        tracing::warn!("delegation_lifetime is optional: a credential bundle whose device delegation lasts longer than 30 days is accepted (a transition setting, §7.4)");
    }
    let delegation_lifetime = dsip_core::delegation::LifetimePolicy::reporting(
        mode,
        || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0),
        |total| {
            tracing::warn!("accepted a device delegation that lasts longer than 30 days (delegation_lifetime = optional, §7.4): {total} so far")
        },
    );
    let http = a.http.clone().or(cfg.http.listen.clone()).unwrap_or_else(|| "127.0.0.1:8080".into());
    let overlay_listen =
        if a.overlay_listen.is_empty() { parse_addrs(&cfg.overlay.listen.clone().unwrap_or_default(), "overlay.listen")? } else { a.overlay_listen.clone() };
    let overlay_bootstrap = if a.overlay_bootstrap.is_empty() {
        parse_addrs(&cfg.overlay.bootstrap.clone().unwrap_or_default(), "overlay.bootstrap")?
    } else {
        a.overlay_bootstrap.clone()
    };
    let (overlay, peer_id) = if overlay_listen.is_empty() {
        (None, String::from("-"))
    } else {
        let keypair = match &state {
            Some(st) => libp2p::identity::Keypair::ed25519_from_bytes(st.overlay_seed()?)?,
            None => libp2p::identity::Keypair::generate_ed25519(),
        };
        let ncfg = dsip_dht::node::NodeConfig {
            keypair,
            delegation_lifetime: delegation_lifetime.clone(),
            listen: overlay_listen,
            bootstrap: overlay_bootstrap,
            peers_file: state.as_ref().map(StateDir::overlay_peers),
            records_file: state.as_ref().map(StateDir::overlay_records),
            records_db: state.as_ref().map(StateDir::overlay_db),
            max_store_bytes: a.max_store_mb.or(cfg.overlay.max_store_mb).map(|mb| mb.saturating_mul(1 << 20)).unwrap_or(dsip_dht::store::DEFAULT_MAX_BYTES),
            max_records: a.max_records.or(cfg.overlay.max_records),
            accept_per_peer_bytes: a.accept_per_peer_mb.or(cfg.limits.accept_per_peer_mb).map(|mb| mb.saturating_mul(1 << 20)),
            store_cache_bytes: a.store_cache_mb.or(cfg.overlay.store_cache_mb).map(|mb| mb << 20).unwrap_or(dsip_dht::store::DEFAULT_CACHE_BYTES),
            ban_secs: a.ban_secs.or(cfg.limits.ban_secs).unwrap_or(600),
            ban_ip: a.ban_ip || cfg.limits.ban_ip.unwrap_or(false),
            republish_interval: Duration::from_secs(a.republish_secs.or(cfg.overlay.republish_secs).unwrap_or(1200).max(1)),
            ..Default::default()
        };
        let (h, id) = dsip_dht::node::start(ncfg).await.context("starting the overlay")?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        for addr in h.addrs().await? {
            println!("overlay: {addr}");
        }
        (Some(h), id.to_string())
    };

    let mut node = dsip_node::Node::new(overlay, peer_id, state);
    node.limits = dsip_node::Limits {
        http_per_ip_per_min: a.http_requests_per_ip_per_min.or(cfg.limits.http_requests_per_ip_per_min).unwrap_or(120),
        accepted_per_ip: a.http_accepted_per_ip.or(cfg.limits.http_accepted_per_ip).unwrap_or(20_000),
        trust_forwarded_for: a.trust_x_forwarded_for || cfg.limits.trust_x_forwarded_for.unwrap_or(false),
    };
    if let Some(p) = a.tn_policy.clone().or(cfg.numbers.policy.clone()) {
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).with_context(|| format!("reading {}", p.display()))?)?;
        let policy = dsip_number::Policy::from_json(&v);
        println!("numbers: serving /dsip/v1/tn/<tn>, {} STI-CA anchor(s)   N§6", policy.trust_anchors.len());
        node.numbers = Some(dsip_node::Numbers { policy, held: Default::default() });
    }
    let node = Arc::new(node);
    let listener = tokio::net::TcpListener::bind(&http).await.with_context(|| format!("binding {http}"))?;
    println!("http: {}", listener.local_addr()?);
    axum::serve(listener, dsip_node::router(node).into_make_service_with_connect_info::<std::net::SocketAddr>()).await?;
    Ok(())
}
