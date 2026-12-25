//! `dsip` — the DSIP PoC command line.
//!
//! Spec: §25.1 "CLI test tool". Subcommands: `keygen`, `sign`, `verify`,
//! `vectors run`, `identity init|show`, `resolve`, `call`, `answer`.

use std::path::PathBuf;

use anyhow::{bail, Context as _, Result};
use clap::{Parser, Subcommand};
use serde_json::Value;

use dsip_core::did::StaticResolver;
use dsip_core::envelope::{self, Envelope};
use dsip_core::keys::KeyPair;

mod broadcast_cli;
mod console;
mod hints;
mod record_fork;
mod recorder;
mod vectors;

#[derive(Parser)]
#[command(name = "dsip", version, about = "DSIP Core v1.0 proof-of-concept CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a device key and print its did:dsip (the key's 128 secret bytes to --out as hex).
    Keygen {
        /// Write the 32-byte seed (hex) here.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Deterministic fixture key by name (alice, bob-phone, …) instead of random.
        #[arg(long)]
        fixture: Option<String>,
    },
    /// Sign a JSON payload file with a key (seed hex file) and print the envelope frame.
    Sign {
        /// Seed hex file.
        #[arg(long)]
        key: PathBuf,
        /// Payload JSON file.
        payload: PathBuf,
    },
    /// Verify an envelope frame (stages 1–14) and print the verdict and decoded payload.
    Verify {
        /// Envelope JSON file.
        envelope: PathBuf,
        /// Receiver clock (default: now).
        #[arg(long)]
        now: Option<i64>,
        /// Delegation envelope files to present.
        #[arg(long)]
        delegation: Vec<PathBuf>,
        /// DID documents (JSON file mapping did → document).
        #[arg(long)]
        did_documents: Option<PathBuf>,
    },
    /// Conformance vectors.
    Vectors {
        #[command(subcommand)]
        cmd: VectorsCmd,
    },
    /// Identity directories (controller key + device key + delegation).
    Identity {
        #[command(subcommand)]
        cmd: IdentityCmd,
    },
    /// Resolve a DID (did:dsip through the hints tier; did:web over HTTPS) and show its DSIP signaling endpoint.
    Resolve {
        /// The DID.
        did: String,
        /// Also consult the DHT hints tier via these bootstrap peers (never authoritative).
        #[arg(long)]
        dht: Vec<libp2p::Multiaddr>,
    },
    /// Run a recorder service (Recording Profile C§6): answer recording sessions only and record each stream.
    Recorder {
        /// Identity directory (its delegation should carry `dsip.record`).
        #[arg(long)]
        identity: PathBuf,
        /// Relay URL.
        #[arg(long)]
        relay: String,
        /// CA for the relay's certificate.
        #[arg(long)]
        ca: Option<PathBuf>,
        /// Where recordings and their metadata go.
        #[arg(long)]
        dir: PathBuf,
        /// Media stack.
        #[arg(long, default_value = "forge")]
        media_backend: String,
        /// Run for this many seconds.
        #[arg(long, default_value_t = 60)]
        seconds: u64,
    },
    /// Place a signed call through a relay (a held grant for the callee is attached automatically).
    Call {
        #[command(flatten)]
        opts: ConnOpts,
        /// Callee identity or device DID, or `tel:+<E.164>` to look the number up (--tn-node, N§6).
        #[arg(long)]
        to: String,
    },
    /// Publish a number binding to dsip-nodes (`PUT /dsip/v1/tn/<tn>`; Number Attestation N§6 route 1). Opt-in: a
    /// published number can be looked up by anyone, and number keys can be enumerated.
    TnPublish {
        /// The binding (compact JWS) file.
        #[arg(long)]
        binding: PathBuf,
        /// dsip-node base URLs (http://host:port), repeatable.
        #[arg(long = "node", required = true)]
        nodes: Vec<String>,
    },
    /// Send an introduction (§19.4 first contact) and wait for a grant, a rejection, or silence.
    Introduce {
        #[command(flatten)]
        opts: ConnOpts,
        /// Recipient identity DID.
        #[arg(long)]
        to: String,
        /// Stated purpose (≤ 280 chars; a claim).
        #[arg(long, default_value = "Hello — may I call you?")]
        purpose: String,
        /// Out-of-band contact token issued by the recipient.
        #[arg(long)]
        token: Option<String>,
        /// Seconds to wait for an outcome before treating silence as the answer.
        #[arg(long, default_value_t = 30)]
        wait: u64,
    },
    /// Verified Broadcast (§22) and subscriptions (§9.3).
    Broadcast {
        #[command(subcommand)]
        cmd: BroadcastCmd,
    },
    /// Presence (Presence Profile): publish this device's state, or watch an identity's.
    Presence {
        #[command(subcommand)]
        cmd: PresenceCmd,
    },
    /// Wait for calls through a relay.
    Answer {
        #[command(flatten)]
        opts: ConnOpts,
        /// Automatic policy: accept | screen | decline | silent | none. `silent` never responds to an invite (no
        /// progress, answer or reject): a test callee for the relay's transport.no-response (§12.7 rule 6).
        #[arg(long, default_value = "none")]
        auto: String,
        /// §19.4: reject invites from identities holding no grant (policy.first-contact-required).
        #[arg(long)]
        first_contact: bool,
        /// Pre-authorize a contact token (auto-grants a matching introduction once).
        #[arg(long)]
        token: Vec<String>,
    },
}

#[derive(clap::Args)]
struct BConn {
    /// Identity directory.
    #[arg(long)]
    identity: PathBuf,
    /// Relay URL (the authority).
    #[arg(long, default_value = "wss://127.0.0.1:8443/dsip")]
    relay: String,
    /// Certificate to trust for the relay.
    #[arg(long)]
    ca: Option<PathBuf>,
}

impl BConn {
    fn conn(self) -> broadcast_cli::Conn {
        broadcast_cli::Conn { identity: self.identity, relay: self.relay, ca: self.ca }
    }
}

#[derive(Subcommand)]
enum PresenceCmd {
    /// Publish this device's presence record to its relay and keep it fresh (P§3).
    Publish {
        #[command(flatten)]
        conn: BConn,
        /// The state (`dsip-presence-state`: available, busy, away, dnd, offline, or any newer token, P§5).
        #[arg(long)]
        state: String,
        /// A record for an audience, `AUDIENCE=STATE` (repeatable): seen only by subscriptions admitted for that
        /// audience, besides the record with no audience (P§6).
        #[arg(long = "audience")]
        audiences: Vec<String>,
        /// Later changes, each `SECONDS:STATE` or `SECONDS:AUDIENCE=STATE` counted from the start (`STATE` `none`
        /// stops publishing that record).
        #[arg(long)]
        then: Vec<String>,
        /// Record lifetime in seconds (P§8: 60–3,600).
        #[arg(long, default_value_t = 300)]
        lifetime: i64,
        /// Seconds to stay bound.
        #[arg(long, default_value_t = 20)]
        wait: u64,
        /// Seal the records (P§12): `main` and every audience, each `AUDIENCE` a label sent as its tag. The device
        /// also watches its own identity, so it seals at the epoch its siblings reached (P§12.5).
        #[arg(long)]
        sealed: bool,
    },
    /// Watch an identity's presence: subscribe at its relay, verify each record, show the combined state (P§4).
    Watch {
        #[command(flatten)]
        conn: BConn,
        /// The identity watched.
        #[arg(long)]
        target: String,
        /// Requested subscription lifetime (§9.3: at most 3,600 s for presence).
        #[arg(long, default_value_t = 3600)]
        expires_in: i64,
        /// Seconds to listen.
        #[arg(long, default_value_t = 20)]
        wait: u64,
    },
}

#[derive(Subcommand)]
enum BroadcastCmd {
    /// Publish a signed publication record for `<identity>:<stream>`.
    Publish {
        #[command(flatten)]
        conn: BConn,
        /// Stream suffix (stream_id = identity DID + ":" + suffix).
        #[arg(long, default_value = "radio:main")]
        stream: String,
        /// Title (a claim).
        #[arg(long, default_value = "Live")]
        title: String,
        /// live | scheduled | ended.
        #[arg(long, default_value = "live")]
        state: String,
        /// Variant `id,codec,transport,uri[,integrity]` (repeatable).
        #[arg(long = "variant")]
        variants: Vec<String>,
        /// Record lifetime in seconds.
        #[arg(long, default_value_t = 300)]
        ttl: i64,
        /// Policy `key=value` (repeatable), e.g. transcoding=allowed.
        #[arg(long = "policy")]
        policy: Vec<String>,
    },
    /// Withdraw a publication.
    Unpublish {
        #[command(flatten)]
        conn: BConn,
        /// Stream suffix.
        #[arg(long, default_value = "radio:main")]
        stream: String,
        /// Publication id (default: the last one published from this identity directory).
        #[arg(long)]
        publication: Option<String>,
    },
    /// Subscribe to publication or presence events and verify what arrives.
    Subscribe {
        #[command(flatten)]
        conn: BConn,
        /// Stream id or subject DID.
        #[arg(long)]
        target: String,
        /// Event classes (publication | presence).
        #[arg(long, default_value = "publication")]
        events: Vec<String>,
        /// Requested lifetime (capped per event class).
        #[arg(long, default_value_t = 600)]
        expires_in: i64,
        /// Seconds to listen.
        #[arg(long, default_value_t = 20)]
        wait: u64,
        /// Receiver codecs.
        #[arg(long, default_value = "codec:audio/opus")]
        codec: Vec<String>,
        /// Receiver transports.
        #[arg(long, default_value = "transport:webrtc")]
        transport: Vec<String>,
    },
    /// As a relay/transcoder, attach a signed provenance statement to someone's publication.
    Provenance {
        #[command(flatten)]
        conn: BConn,
        /// Original stream id.
        #[arg(long)]
        stream: String,
        /// Original publication id.
        #[arg(long)]
        publication: String,
        /// transcode | relay | repackage.
        #[arg(long, default_value = "transcode")]
        operation: String,
        /// Input variant id.
        #[arg(long)]
        input: String,
        /// Output variant id.
        #[arg(long)]
        output: String,
        /// Output URI.
        #[arg(long)]
        uri: Option<String>,
    },
}

#[derive(Subcommand)]
enum IdentityCmd {
    /// Create a new identity directory.
    Init {
        /// Directory.
        #[arg(long)]
        dir: PathBuf,
        /// Display name (a claim, §18.2).
        #[arg(long, default_value = "DSIP user")]
        name: String,
        /// Deterministic vector fixture keys (alice, bob, carol) instead of random.
        #[arg(long)]
        fixture: Option<String>,
        /// Make this a second device of the identity in this directory (reuses its controller key).
        #[arg(long)]
        controller_from: Option<PathBuf>,
        /// Delegate this capability too (repeatable), e.g. `dsip.record` for a recorder (Recording Profile C§1).
        #[arg(long = "capability")]
        capabilities: Vec<String>,
        /// Make the identity this `did:web` DID (the controller key is its `#key-1`) and write `did.json` to serve.
        #[arg(long)]
        did_web: Option<String>,
        /// An alias the `did:web` document claims (repeatable), e.g. `tel:+15551234567` (Number Attestation N§3.3).
        #[arg(long = "also-known-as", requires = "did_web")]
        also_known_as: Vec<String>,
    },
    /// Print the key records of an identity directory (§7.2), one per line: public, and what a caller needs to seal a
    /// call to the identity (`dsip call --key-record`).
    Records {
        /// Directory.
        #[arg(long)]
        dir: PathBuf,
    },
    /// Show an identity directory.
    Show {
        /// Directory.
        #[arg(long)]
        dir: PathBuf,
    },
}

#[derive(clap::Args)]
struct ConnOpts {
    /// Identity directory.
    #[arg(long)]
    identity: PathBuf,
    /// Relay URL (wss://…). Default wss://127.0.0.1:8443/dsip, or the callee's hint when --dht discovers one.
    #[arg(long)]
    relay: Option<String>,
    /// DHT bootstrap peer(s): join the hints overlay (discover the callee's relay; publish our own with --publish-hint).
    #[arg(long)]
    dht: Vec<libp2p::Multiaddr>,
    /// A hints node (http(s)://host:port, repeatable): look the callee's key up there, and its relay when --relay names
    /// none.
    #[arg(long = "hints-node")]
    hints_nodes: Vec<String>,
    /// A file of key records, one per line, as `dsip identity records` prints them (repeatable): a call to a did:dsip
    /// whose record is given is sealed to its key without a lookup.
    #[arg(long = "key-record")]
    key_records: Vec<PathBuf>,
    /// Place the call even when the callee's key is not found: the relays on the way can then read its invite
    /// (your name, the numbers you present, network addresses, the media offered). Without this such a call is not placed (§10.4).
    #[arg(long)]
    send_clear_without_key: bool,
    /// Publish a signed reachability hint for this identity at the relay we bind to (answer side).
    #[arg(long)]
    publish_hint: bool,
    /// Declare this side recorded (Recording Profile C§3) by this recorder identity: every invite, answer and update
    /// carries the signed declaration; change it mid-call with `record on|pause|off`.
    #[arg(long)]
    recorded_by: Option<String>,
    /// With --recorded-by: declare nothing until `record on` (recording begun mid-call, C§3).
    #[arg(long)]
    record_later: bool,
    /// A number binding (compact JWS) to present as a `tel` claim on our invites (Number Attestation N§4).
    #[arg(long)]
    tn_binding: Option<PathBuf>,
    /// The relying party's binding policy (JSON: trust_anchors, certificates, spc_numbers, require_status, status) for
    /// verifying callers' bound numbers (N§3.4). Without it nothing is trusted and every binding is dropped.
    #[arg(long)]
    tn_policy: Option<PathBuf>,
    /// The address book (JSON array of {name, did, numbers}) for the identity-change warning (N§5).
    #[arg(long)]
    contacts: Option<PathBuf>,
    /// A dsip-node (http://host:port, repeatable) to look numbers up on when calling `--to tel:+…` (N§6 route 1).
    #[arg(long = "tn-node")]
    tn_nodes: Vec<String>,
    /// A number authority (https://host, repeatable) to ask for bindings at `/.well-known/dsip/tn/<tn>` when calling
    /// `--to tel:+…` (N§6 route 2, the serving half); its answers are pooled with the nodes'.
    #[arg(long = "tn-authority")]
    tn_authorities: Vec<String>,
    /// A DSIP↔PSTN gateway's DID: a `--to tel:+…` that no binding resolves is placed to the gateway, with the number
    /// as the invite's `destination` (Number Attestation N§4.1).
    #[arg(long)]
    gateway: Option<String>,
    /// With --recorded-by: open the recorder leg (C§6) from this second device of our identity, forwarding both
    /// voices to the recorder once the call's media flows.
    #[arg(long)]
    record_device: Option<PathBuf>,
    /// The declared recording purpose (C§7 registry: compliance, quality, personal).
    #[arg(long, default_value = "compliance")]
    record_purpose: String,
    /// When the other side declares recording (C§4): `ask` (the user types accept-recording / decline-recording),
    /// `always`, or `never` (decline at once, as `policy.recording: forbidden`).
    #[arg(long, default_value = "ask", value_parser = ["ask", "always", "never"])]
    recording_accept: String,
    /// Hint lifetime in seconds, at most 3,600 (§12.9, DHT profile §2: nodes reject longer hints).
    #[arg(long, default_value_t = 3600, value_parser = clap::value_parser!(i64).range(3..=dsip_core::HINT_MAX_VALIDITY_S))]
    hint_ttl: i64,
    /// Seal this identity's presence (P§12): the grants issued here carry the keys of `main` and their audience, and
    /// ending a share rotates them and re-grants the others. Labels given with `grant audience=LABEL` go on the wire as
    /// their tags.
    #[arg(long)]
    seal_presence: bool,
    /// Media source: `none`, `tone`, `tone:<hz>`, or `file:<path.ogg>`. Anything but none enables WebRTC media.
    #[arg(long, default_value = "none")]
    media: String,
    /// Record inbound audio to this Ogg/Opus file (enables WebRTC media).
    #[arg(long)]
    record: Option<PathBuf>,
    /// STUN server(s) for ICE (none needed on one host).
    #[arg(long)]
    stun: Vec<String>,
    /// TURN server(s) for relay candidates, e.g. `turn:host:3478` — the fallback
    /// when STUN cannot punch a path (symmetric NAT on both ends).
    #[arg(long)]
    turn: Vec<String>,
    /// TURN long-term-credential username (applied to every `--turn`).
    #[arg(long)]
    turn_user: Option<String>,
    /// TURN long-term-credential password (applied to every `--turn`).
    #[arg(long)]
    turn_pass: Option<String>,
    /// Force ICE to use only relay (TURN) candidates — the symmetric-NAT path.
    /// Needs `--turn`; on a single host it forces media through the relay.
    #[arg(long)]
    relay_only: bool,
    /// Media backend: `forge` (default) or `webrtc-rs` (the reference/fallback stack).
    #[arg(long, default_value = "forge")]
    media_backend: String,
    /// Certificate to trust for the relay (self-signed PEM).
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Offer video in invites.
    #[arg(long)]
    video: bool,
    /// Whether an invite sent under a held grant presents the signed grant (§19.4): `presented`, or `omitted` while
    /// callees or relays from before spec-gap 242 are in use (they refuse such an invite).
    #[arg(long, default_value_t)]
    grant_claims: dsip_transport::GrantClaims,
    /// Whether a delegation of the other side's that lasts longer than 30 days is refused (§7.4): `required`, or `optional` while
    /// clients from before spec-gap 231 are in use (theirs last a year).
    #[arg(long, default_value_t)]
    delegation_lifetime: dsip_transport::DelegationLifetime,
    /// Scripted commands, `;`-separated, e.g. "sleep 2; update; sleep 2; hangup; quit".
    #[arg(long)]
    script: Option<String>,
    /// DID document JSON files for the resolver.
    #[arg(long)]
    did_document: Vec<PathBuf>,
    /// T-Establish seconds (5–60).
    #[arg(long)]
    t_establish: Option<i64>,
    /// T-Ring seconds (30–300).
    #[arg(long)]
    t_ring: Option<i64>,
    /// T-Ring-Local seconds (30–300).
    #[arg(long)]
    t_ring_local: Option<i64>,
}

impl ConnOpts {
    fn into_console(self) -> console::ConsoleOpts {
        console::ConsoleOpts {
            identity: self.identity, relay: self.relay, ca: self.ca, video: self.video, grant_claims: self.grant_claims, delegation_lifetime: self.delegation_lifetime, script: self.script,
            did_documents: self.did_document, t_establish: self.t_establish, t_ring: self.t_ring, t_ring_local: self.t_ring_local,
            hints_nodes: self.hints_nodes, key_records: self.key_records, clear_without_key: self.send_clear_without_key,
            dht: self.dht, publish_hint: self.publish_hint, hint_ttl: self.hint_ttl, seal_presence: self.seal_presence,
            tn_binding: self.tn_binding, tn_policy: self.tn_policy, contacts: self.contacts, tn_nodes: self.tn_nodes,
            gateway: self.gateway, destination: None, tn_authorities: self.tn_authorities,
            recorded_by: self.recorded_by, record_later: self.record_later, record_device: self.record_device, fork_taps: None, record_purpose: self.record_purpose, recording_accept: self.recording_accept,
            media: self.media, record: self.record, stun: self.stun,
            turn: self.turn.iter().map(|uri| dsip_media::TurnConfig {
                uri: uri.clone(),
                username: self.turn_user.clone().unwrap_or_default(),
                password: self.turn_pass.clone().unwrap_or_default(),
            }).collect(),
            media_backend: self.media_backend,
            relay_only: self.relay_only,
        }
    }
}

#[derive(Subcommand)]
enum VectorsCmd {
    /// Run the vector suite (Rust side of the parity contract).
    Run {
        /// Vector directory (default: impl/vectors relative to the workspace).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Only vectors whose id starts with this prefix.
        #[arg(long)]
        only: Option<String>,
        /// Write machine-readable results here (for parity diffing).
        #[arg(long)]
        json: Option<PathBuf>,
        /// Print passing vectors too.
        #[arg(short, long)]
        verbose: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
    ).init();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Keygen { out, fixture } => {
            let k = match fixture {
                Some(name) => KeyPair::from_fixture_name(&name),
                None => KeyPair::generate(),
            };
            if let Some(p) = out {
                std::fs::write(&p, k.secret_hex()).with_context(|| format!("writing {}", p.display()))?;
                println!("key written to {}", p.display());
            }
            println!("did: {}", k.did());
            println!("kid: {}", k.kid());
        }
        Cmd::Sign { key, payload } => {
            let k = load_key(&key)?;
            let payload: Value = serde_json::from_slice(&std::fs::read(&payload)?)?;
            let env = envelope::sign(&payload, &k, &k.kid());
            println!("{}", env.frame());
        }
        Cmd::Verify { envelope: path, now, delegation, did_documents } => {
            let text = std::fs::read_to_string(&path)?;
            let env = Envelope::from_frame(&text).map_err(|v| anyhow::anyhow!("{:?}", v.code))?;
            let resolver = match did_documents {
                Some(p) => StaticResolver::from_json_map(&serde_json::from_slice(&std::fs::read(p)?)?),
                None => StaticResolver::default(),
            };
            let now = now.unwrap_or_else(|| {
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
            });
            let mut ctx = envelope::Context::new(now, &resolver);
            for d in delegation {
                let t = std::fs::read_to_string(&d)?;
                ctx.delegations.push(Envelope::from_frame(&t).map_err(|v| anyhow::anyhow!("{:?}", v.code))?);
            }
            match envelope::verify(&env, &ctx, Some(&text)) {
                Ok(ver) => {
                    // §19.4: of the text received; the line end a file has after it is the file's
                    let sem_ctx = dsip_schema::SemanticContext { encoded_size: Some(text.trim_end().len()), ..Default::default() };
                    let sem = dsip_schema::check_payload(&ver.payload, &sem_ctx);
                    println!("envelope: accept (signer {}, identity {})", ver.signer_did, ver.identity);
                    println!("payload:  {}", serde_json::to_string(&sem.to_expect())?);
                    println!("{}", serde_json::to_string_pretty(&ver.payload)?);
                    if !sem.ok() {
                        std::process::exit(2);
                    }
                }
                Err(v) => {
                    println!("envelope: {}", serde_json::to_string(&v.to_expect())?);
                    if let Some(d) = v.detail {
                        println!("detail: {d}");
                    }
                    std::process::exit(2);
                }
            }
        }
        Cmd::Vectors { cmd: VectorsCmd::Run { dir, only, json, verbose } } => {
            let dir = dir.unwrap_or_else(vectors::default_dir);
            let failures = vectors::run(&dir, only.as_deref(), json.as_deref(), verbose)?;
            if failures > 0 {
                std::process::exit(1);
            }
        }
        Cmd::Identity { cmd: IdentityCmd::Init { dir, name, fixture, controller_from, capabilities, did_web, also_known_as } } => {
            let mut id = dsip_transport::identity::Identity::init_with(&dir, &name, fixture.as_deref(), controller_from.as_deref(), &capabilities)?;
            if let Some(did) = did_web {
                id.rehome_did_web(&did, &also_known_as)?;
                println!("document   {}/did.json (serve it at the did:web URL, or pass it to --did-document)   §7.2", dir.display());
            }
            println!("identity   {}", id.meta.identity);
            println!("device     {}", id.meta.device);
            println!("delegation {}/delegation.json (controller→device, dsip.signaling, 1 year)   §7.4", dir.display());
        }
        Cmd::Identity { cmd: IdentityCmd::Records { dir } } => {
            for record in dsip_transport::identity::Identity::load(&dir)?.key_records() {
                println!("{record}");
            }
        }
        Cmd::Identity { cmd: IdentityCmd::Show { dir } } => {
            let id = dsip_transport::identity::Identity::load(&dir)?;
            println!("{}", serde_json::to_string_pretty(&id.meta)?);
            println!("delegation: {}", id.delegation.frame());
        }
        Cmd::Recorder { identity, relay, ca, dir, media_backend, seconds } => recorder::run(identity, relay, ca, dir, media_backend, seconds).await?,
        Cmd::Resolve { did, dht } => {
            if did.starts_with(dsip_core::did::DID_DSIP) {
                println!("method     did:dsip (self-certifying: the hash of a key record; no network resolution)          §7.2, §8.5");
                println!("kid        {did}#sig");
                println!("authority  the key record that hashes to it (§8.1 step 2); no DID document ⇒ no authoritative service endpoint");
                if dht.is_empty() {
                    println!("signaling  — (pass --dht to consult the hints tier)");
                } else {
                    let h = hints::join(&dht).await?;
                    hints::discover(&h, &did).await?;
                    h.shutdown().await;
                }
            } else if did.starts_with("did:web:") {
                println!("method     did:web → {}   (depends on DNS + Web PKI, §8.4)", dsip_transport::resolver::did_web_url(&did)?);
                let doc = dsip_transport::resolver::fetch_did_web(&did).await?;
                println!("authority  DID document (§8.1 rule 4)");
                println!("{}", serde_json::to_string_pretty(&doc)?);
                match doc.signaling_uri() {
                    Some(u) => println!("signaling  {u}   (DSIPSignaling, ws/2.0)   §13.2"),
                    None => println!("signaling  none advertised"),
                }
            } else {
                bail!("unsupported DID method in {did} (2.0 reads did:dsip, did:web and did:webvh, §7.2)");
            }
        }
        Cmd::Call { opts, to } => finish(console::run(opts.into_console(), console::Mode::Call { to }).await),
        Cmd::TnPublish { binding, nodes } => {
            let text = std::fs::read_to_string(&binding)?.trim().to_string();
            let b = dsip_number::parse_binding(&text).map_err(|r| anyhow::anyhow!("{}: {}", binding.display(), r.0))?;
            let tn = b.payload["tn"].as_str().unwrap_or_default().to_string();
            let http = dsip_transport::tls::https().timeout(std::time::Duration::from_secs(10)).build()?;
            let mut stored = 0;
            for n in &nodes {
                let url = format!("{}/dsip/v1/tn/{}", n.trim_end_matches('/'), tn.replace('+', "%2B"));
                let r = http.put(&url).body(text.clone()).send().await?;
                let status = r.status();
                println!("tn-publish {tn} → {n}: {} {}   N§6", status.as_u16(), r.text().await.unwrap_or_default());
                stored += usize::from(status == reqwest::StatusCode::NO_CONTENT);
            }
            anyhow::ensure!(stored > 0, "no node stored the binding");
        }
        Cmd::Introduce { opts, to, purpose, token, wait } => {
            finish(console::run(opts.into_console(), console::Mode::Introduce { to, purpose, token, wait }).await)
        }
        Cmd::Presence { cmd } => finish(match cmd {
            PresenceCmd::Publish { conn, state, audiences, then, lifetime, wait, sealed } => {
                broadcast_cli::presence_publish(&conn.conn(), &state, &audiences, &then, lifetime, wait, sealed).await
            }
            PresenceCmd::Watch { conn, target, expires_in, wait } => {
                broadcast_cli::subscribe(&conn.conn(), &target, vec!["presence".into()], expires_in, wait, vec![], vec![]).await
            }
        }),
        Cmd::Broadcast { cmd } => {
            let r = match cmd {
                BroadcastCmd::Publish { conn, stream, title, state, variants, ttl, policy } => {
                    let vs: Result<Vec<_>> = if variants.is_empty() {
                        Ok(vec![broadcast_cli::parse_variant("main-opus,codec:audio/opus,transport:webrtc,wss://127.0.0.1:8443/dsip/webrtc/main")?])
                    } else {
                        variants.iter().map(|v| broadcast_cli::parse_variant(v)).collect()
                    };
                    let mut pol = serde_json::Map::new();
                    for kv in policy {
                        if let Some((k, v)) = kv.split_once('=') {
                            pol.insert(k.to_string(), v.into());
                        }
                    }
                    if pol.is_empty() {
                        pol.insert("redistribution".into(), "allowed-with-attribution".into());
                        pol.insert("transcoding".into(), "allowed".into());
                    }
                    broadcast_cli::publish(&conn.conn(), &stream, &title, &state, vs?, ttl, Value::Object(pol)).await
                }
                BroadcastCmd::Unpublish { conn, stream, publication } => broadcast_cli::unpublish(&conn.conn(), &stream, publication).await,
                BroadcastCmd::Subscribe { conn, target, events, expires_in, wait, codec, transport } => {
                    broadcast_cli::subscribe(&conn.conn(), &target, events, expires_in, wait, codec, transport).await
                }
                BroadcastCmd::Provenance { conn, stream, publication, operation, input, output, uri } => {
                    broadcast_cli::provenance(&conn.conn(), &stream, &publication, &operation, &input, &output, uri).await
                }
            };
            finish(r)
        }
        Cmd::Answer { opts, auto, first_contact, token } => {
            finish(console::run(opts.into_console(), console::Mode::Answer { auto, first_contact, tokens: token }).await)
        }
    }
    Ok(())
}

/// Console modes own a blocking stdin reader; exit explicitly so runtime shutdown never waits on it.
fn finish(r: Result<()>) -> ! {
    use std::io::Write as _;
    let code = match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e:#}");
            1
        }
    };
    let _ = std::io::stdout().flush();
    std::process::exit(code)
}

fn load_key(p: &PathBuf) -> Result<KeyPair> {
    KeyPair::from_hex(&std::fs::read_to_string(p)?).with_context(|| format!("{} must hold a key: 256 hex chars (or a 64-char seed)", p.display()))
}
