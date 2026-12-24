# dsip-node

A DSIP reachability-hints node. One process, two faces:

- **a member of the DSIP overlay** (libp2p Kademlia, `/dsip/hints/2.0`): hints and the credential bundles they name;
- **an HTTP hints API** (DHT Reachability Hints Profile §10), for clients that do not join the overlay, such as
  browsers.

DSIP 2.0 withdrew the Pkarr carrier (profile §9): the node no longer joins the BitTorrent Mainline DHT and has no
`GET`/`PUT /<z32>` interface.

**It is a hints tier, never an authority** (DSIP core §8.1). It verifies every record before storing or serving it,
and clients verify again. A node can withhold a hint or serve an older one; it cannot forge one. It carries no
messages, media or presence. Design and measurements: `impl/docs/dsip-node-plan.md`, `impl/docs/dht-findings.md`.

## Install

| | |
|---|---|
| **Debian / Ubuntu** | `apt install ./dsip-node_<version>_<arch>.deb`. This installs `/usr/bin/dsip-node`, `/etc/dsip-node/config.toml` (a conffile, kept on upgrade) and `dsip-node.service`, enabled and started. |
| **Any Linux** | Unpack `dsip-node-<version>-linux-<arch>.tar.gz` (a static binary, no dependencies). Install `dsip-node.service` and `config.example.toml` from the tarball by hand. |
| **Container** | `docker run -d -p 8080:8080 -p 4610:4610 -v dsip-node:/var/lib/dsip-node ghcr.io/feryx-io/dsip-node`, or `compose.yaml`. |

The package starts at once with its default config. To start with your own instead (another HTTP port, bootstrap
nodes), put `/etc/dsip-node/config.toml` in place first and install with `-o Dpkg::Options::=--force-confold`.

The packages and the image (`ghcr.io/feryx-io/dsip-node:<release>`, e.g. `2026.11.02`, signed) come with each
dsip-rs workspace release, verified by its `SHA256SUMS` (RELEASING.md). To build everything yourself, run `packaging/build.sh --image`; to test it as an
operator would, run `packaging/test.sh`.

## Ports

| port | what | expose? |
|---|---|---|
| 4610/tcp | the DSIP overlay | yes, for peers to reach you |
| 8080/tcp | the HTTP hints API and `/metrics` | through a TLS reverse proxy; the package binds it to 127.0.0.1 |

## Configure

Edit `/etc/dsip-node/config.toml`; every key is explained in `config.example.toml`. A flag of the same name overrides
a key (`dsip-node --help`), and a misspelt key is an error.
- **Join an overlay:** add its bootstrap nodes to `[overlay] bootstrap`, as `/dns4/<name>/tcp/4610/p2p/<PeerId>`.
- **On the WAN testbed** `ROLE=hints HINTS_PEERS=<a running node> tools/wan/node-setup.sh` writes the bootstrap
  list for you, reading each peer's PeerId from its `/dsip/v1/node` (`tools/wan/README.md`, "Hints nodes").
- **Find your node's PeerId:** `curl localhost:8080/dsip/v1/node`, or look in the log at start.
- **Size the record store:** overlay records live in `overlay-records.redb` in the state directory. A browser's
  device-signed hint takes about 41 KB on disk with its credential bundle, so the default `[overlay] max_store_mb =
  4096` holds about 100,000. The file takes up to some 200 MB more on disk; `ls` shows up to twice as much, since it
  grows by doubling and what is not written yet takes no disk. Memory is the store's page cache, `store_cache_mb`
  (default 256), however many records it holds. `/dsip/v1/node` shows `records`, and `bytes` against `max_bytes`, plus
  `replicated` and `pruned` from the paced pass that re-announces the store once per `republish_secs` (default 1200, and
  at most that: DHT Hints Profile §3). In an overlay of more than 20 nodes a hint and its bundle are held by up to 40 of
  them, the 20 closest to each one's key, so a node holds up to twice the hints its share of the subjects is. A node
  upgraded from an `overlay-records.jsonl` imports it once, then renames it `.imported`. Measured with
  `cargo run --release -p dsip-dht --example store_stress -- --records 1000000 --dir <disk path>`.
- **A full store** (DHT Hints Profile §4) sheds and does not refuse: the hint farthest from the node's own id goes, by
  the nearer of its own key and its bundle's, and its bundle with it: nodes nearer to it hold them too. A hint farther
  than all it holds is not taken: `shed` and `no_room` count them, and the log says it at most once an hour. A publisher
  whose hint has no place here still gets it onto the overlay (`202` with `"held": false`), and `503` with `Retry-After`
  when no peer took it either. A sixteenth of the store is for bundles whose hint is still to come. `max_records` bounds the number of
  records too, if it is set.
- **What one peer or client may have it accept** in 1200 s: `[limits] accept_per_peer_mb` for an overlay peer (what it
  puts again unchanged does not count; past it `puts_rejected` counts `accept-limit`, and the peer is not banned) and
  `http_accepted_per_ip` for an HTTP client (`429` beyond). Set `trust_x_forwarded_for` behind a proxy, or it applies to
  nobody: requests from loopback that name no client are not limited so.
- **Behind a reverse proxy on the same host** (dsip-relay's `--node-proxy`, or a TLS proxy): set `[limits]
  trust_x_forwarded_for = true`, so rate limits apply per client, not per proxy. The header is honoured only on
  loopback connections; anything else is limited by its own address.

## Security posture

- **Package:** the systemd unit runs under `DynamicUser` with no capabilities, `ProtectSystem=strict`, a
  `@system-service` syscall filter, W^X memory and a private `/var/lib/dsip-node`. `systemd-analyze security
  dsip-node` rates it 1.1, "OK".
- **Container:** distroless, non-root (65532); it runs with a read-only root and `cap_drop: [ALL]`.
- **The identity key** (`overlay.key`) is created with mode 0600. Keep the state directory: it holds the node's
  PeerId, learned peers and held records, so a restart rejoins in seconds. Every record read back from it is
  verified again. The record store is made durable once a minute: a record stored in the last minute before a stop
  comes back when its publisher or a peer sends it again.
- **Flooding peers:** a peer that fails 20 verifications in 60 s is banned for `ban_secs`. Its PUTs are dropped
  unverified and it leaves the routing table.
  - `ban_ip = true` also refuses its address **before** the handshake. Measured, this cuts a flood's CPU by about
    70%, but it refuses honest peers behind the same NAT as well.
  - Closing a flooder's connection by PeerId was measured to cost **more**: it redials, and each refusal costs a
    handshake.
- **HTTP:** 120 requests per client IP per minute, and 20,000 accepted records in 1200 s (429 beyond); `/metrics` is never limited.

## Operate

- **`GET /metrics`** (Prometheus) reports:
  - overlay peers, records, PUTs by reason, bans and refused connections;
  - HTTP requests by route and status.
- **`GET /dsip/v1/node`** reports the PeerId, overlay status, records held and the version.
- **Logs** go to the journal, or to stdout in a container: plain text, one line per refusal with its reason.
