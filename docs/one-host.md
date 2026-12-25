# One host, one name

*Service nodes S7 (docs/dsip-service-nodes-plan.md). Tested by `packaging/one-host/test.sh`.*

DSIP's three services and coturn on one machine behind one DNS name, say `dsip.example.com`:

- the **relay** (§13) on 443, which also serves the browser client, the client's defaults (`/config.json`), TURN
  credentials (`/turn`) and the hints node's API (`/dsip/v1/`);
- the **mailbox and hub** (M§4) on 9443, under the same certificate;
- the **hints node** (DHT Hints Profile §10), behind the relay on loopback;
- **coturn** for STUN and TURN.

A browser opens `https://dsip.example.com/` and needs nothing else: the page, the relay it binds to, its hints node,
its mailbox and its TURN server are all that name. There are two ways to run it: the `.deb` packages under systemd
(§4), or a compose file with the container images (§5). Both are set up by one script, run again whenever something
changes.

## 1. Ports and names

| Port | What | Open to |
|---|---|---|
| 443/tcp | relay: `wss://<name>/dsip`, the client, `/config.json`, `/turn`, `/dsip/v1/` | everyone |
| 9443/tcp | mailbox: `wss://<name>:9443/dsip` and its blob endpoint | everyone |
| 3478/udp, 3478/tcp | coturn: STUN and TURN | everyone |
| 49160–49999/udp | coturn's relayed media | everyone |
| 4610/tcp | hints node: the DSIP overlay (libp2p) | everyone |
| 80/tcp | certbot's HTTP-01 challenge, while it runs | everyone, or closed between renewals |
| 127.0.0.1:8080 | hints node HTTP API, reached through the relay | loopback |
| 127.0.0.1:9101, :9102 | relay and mailbox `/status`, `/metrics` and `admin` | loopback |

DNS: one `A` record (and `AAAA` if the host has IPv6) for the name. Users' `did:web` identities are served by their
own web hosts, not this one; their documents name this host's relay (`wss://dsip.example.com/dsip`) and mailbox
(`wss://dsip.example.com:9443/dsip`) as endpoints.

The relay and the mailbox fetch those documents over HTTPS on port 443 (or the port the DID names), directly: allow both
outgoing TCP to the internet, for a proxy set in their environment is not used. They ask public addresses only. A
`did:web` host, a push gateway a device registers with, or another mailbox or hub (on the port its URI names), whose
name resolves on this machine to a private or loopback address (a split-horizon DNS, an `/etc/hosts` line such as
Debian's `127.0.1.1` for the host's own name) is not asked unless `private_addresses = "allow"` is in `relay.toml` and
`mailbox.toml`. The log then says `has no public address`.

The hints node's API is not published on its own port. Clients reach it at `https://<name>/dsip/v1/`; the relay passes
each one's address to the node as `X-Forwarded-For`, which the node trusts from loopback only, so its per-client limit
counts browsers, not the relay. Other hints nodes find this one over the overlay and Mainline, not over HTTP.

## 2. Why 443, and not 8443 behind a proxy

The relay terminates TLS itself, and is the only service on the name that speaks HTTPS, so it takes 443: the client's
address carries no port. Under systemd that costs the unit one capability, `CAP_NET_BIND_SERVICE`, and its private
user namespace, in which a capability cannot bind the host's ports (`systemd-analyze security dsip-relay`: 1.1 without,
measured by the test with). In compose the container keeps 8443 and Docker publishes it as 443.

A host whose 443 belongs to a web server already can run the relay on 8443 (`--port 8443`) with the client at
`https://<name>:8443/`, or forward 443 to it at the TCP level (SNI routing, e.g. nginx `stream` with `ssl_preread`).
Either way the relay sees each client's own connection. Neither is tested here, and an HTTP reverse proxy is not
recommended: the relay always speaks TLS, so the proxy would re-encrypt to it, and the relay would see every client as
the proxy's address, which it passes to the hints node for its per-client limit.

**Headers for the browser.** The relay sends a `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`,
`Cross-Origin-Opener-Policy` and `Permissions-Policy` with everything it answers, made for the client's page. In both
recipes nothing stands between it and the browser, so they arrive as sent, and TCP forwarding does not touch them. An HTTP
proxy would have to pass them on, and add no second `Content-Security-Policy`: a browser holds a page to both. The policy
is on every file under `www`, so a page of your own put there cannot have inline scripts or styles, or load from
elsewhere: serve it from another name.

`Strict-Transport-Security` is off until you ask for it: `configure --hsts-max-age 86400`, or `hsts_max_age` in the
compose's `relay.toml`. A browser that has seen it uses only TLS for this name, on every port, and lets nobody pass a
certificate warning, until the time is over, and removing the option does not take that back. Turn it on once everything
under the name has a certificate browsers accept and renewals are known to work; start with a day (`86400`) and raise it.
Certbot's challenge on port 80 is not affected.

## 3. The certificate

One certificate for the name, used by both the relay and the mailbox. With certbot, while nothing else listens on 80:

```sh
certbot certonly --standalone -d dsip.example.com
```

The services run as systemd `DynamicUser`s (or as the images' user 65532), which cannot read `/etc/letsencrypt`. The
setup script copies the pair into each service's own state directory, and installs a deploy hook that does the same on
every renewal and reloads both with `SIGHUP`: connected devices stay connected. Nothing else is needed for renewals;
certbot's timer runs them.

## 4. With the packages

On Debian 12 or 13, or Ubuntu 22.04 or later:

```sh
# the three services, the browser client and dsip-one-host-<release>.tar.gz (configure, the compose directory):
# a release's files (https://github.com/feryx-io/dsip-rs/releases; sha256sum -c SHA256SUMS), or built with
#   packaging/build.sh dsip-relay dsip-mailbox dsip-web  and  crates/dsip-node/packaging/build.sh
apt install ./dsip-relay_*_amd64.deb ./dsip-mailbox_*_amd64.deb ./dsip-node_*_amd64.deb coturn certbot
mkdir -p /usr/local/share/dsip-web
tar -xzf dsip-web-*.tar.gz --strip-components 1 -C /usr/local/share/dsip-web
certbot certonly --standalone -d dsip.example.com

packaging/one-host/configure --name dsip.example.com \
  --cert-dir /etc/letsencrypt/live/dsip.example.com --www /usr/local/share/dsip-web \
  --serve-any 32 --release-idle --coturn --public-ip 203.0.113.10
```

`--serve-any 32` lets up to 32 identities enrol at the mailbox by binding (the browser client's `did:key`
identities, spec-gap 115), and `--release-idle` ends an enrolment none of whose devices has connected for
`mls_retention` (30 days), freeing its place (M§4.1). `--owner <did>` (repeatable) names identities whose DID documents
name this mailbox; they never expire. `--public-ip` is the address coturn relays on, which must be on one of the
host's interfaces.

`configure` writes these files, keeping the previous version of each beside it as `.bak-<time>`, and restarts only the
services whose files changed:

| File | What |
|---|---|
| `/etc/dsip-relay/relay.toml` | the relay on 443: the certificate, the client, `/config.json`, the hints node at `/dsip/v1/`, TURN |
| `/etc/dsip-relay/client.json` | the client's defaults: this origin as its hints node, this mailbox with its service DID |
| `/etc/systemd/system/dsip-relay.service.d/one-host.conf` | port 443's capability |
| `/etc/dsip-mailbox/mailbox.toml` | the mailbox on 9443 under the same certificate, whom it serves |
| `/etc/dsip-node/config.toml` | only `trust_x_forwarded_for = true`, and `delegation_lifetime` for `--older-clients`; bootstrap nodes and ports are yours to edit |
| `/etc/turnserver.conf`, `/etc/dsip-relay/turn.secret` | coturn with the TURN REST API's shared secret (`--coturn`) |
| `/var/lib/dsip-relay/turn.secret` | the secret's copy the relay reads: its `DynamicUser` cannot read root's |
| `/etc/letsencrypt/renewal-hooks/deploy/dsip-one-host` | a renewal of the name's certificate installs it into both services |

Edit the scripts' options rather than these files: the next `configure` rewrites them. The hints node's config is the
exception, where `configure` changes only those keys. With a TURN server elsewhere, give `--turn-uri turn:<host>:3478
--turn-secret-file <its secret>` instead of `--coturn`, and give that server the same limits: the block from
`allowed-peer-ip` to `max-port` in `configure`.

coturn relays media between its own clients and to public addresses, over UDP. It refuses private, shared (100.64/10),
link-local, loopback and multicast peers, so that nobody reaches this host's own network through it. The relay gives
TURN credentials to whoever asks; each client address (an IPv4 address, an IPv6 /64) may hold 24 allocations at a time
(`user-quota`), of 8 Mbit/s each way (`max-bps`, in bytes). A call takes one or a few, and everyone behind one address
shares the 24.

Clients reach the relay and the mailbox under `--name`, or a `--host` name, on the ports given: both services accept a
`hello` only when it names one of those addresses (`serve_uri`, §13.2). A client that dials another one, such as an
IP address or a second DNS name, is refused `transport.misdirected`; give that name with `--host`.

While people still have clients of release `v2026.12.20` or earlier, add `--older-clients`: the relay, the mailbox, the
hints node and the client served here then take what those clients send. Run `configure` without it once they are gone.

A host set up before the relayed ports went up to 49999 must open 49160–49999/udp in its firewall **before** the next
`configure` or `./init`: a call relayed on a closed port has no media.

To join other hints nodes, list them in `/etc/dsip-node/config.toml` (`[overlay] bootstrap` and `[mainline]
bootstrap`; the comments there explain both) and `systemctl restart dsip-node`.

## 5. With compose

On a host with Docker and the compose plugin, from a copy of `packaging/one-host/compose/` (say `/srv/dsip`):

```sh
cd /srv/dsip
cp env.example .env && $EDITOR .env           # DSIP_NAME, PUBLIC_IP, DSIP_SERVE_ANY
mkdir www && tar -xzf dsip-web-*.tar.gz --strip-components 1 -C www
certbot certonly --standalone -d dsip.example.com \
  --deploy-hook "/srv/dsip/init --certificate \$RENEWED_LINEAGE"
./init --certificate /etc/letsencrypt/live/dsip.example.com
```

The relay, the mailbox and the hints node share one network namespace, held by a `pause` container that publishes
the ports, so they reach each other on 127.0.0.1 exactly as on a host, and a restarted service keeps its network.
coturn runs on the host's network. State lives in the volumes `dsip_dsip-relay`, `dsip_dsip-mailbox` and
`dsip_dsip-node`. `init` writes `./tls`, `./turn.secret`, `./turnserver.conf` and `./client.json`; mailbox owners go
in `mailbox.toml`, other hints nodes in `node.toml`, then `./init` again. The addresses clients dial are taken from
`.env`; for clients of `v2026.12.20` or earlier set `DSIP_OLDER_CLIENTS=1` there and uncomment `hello_uri` and
`delegation_lifetime` in `relay.toml`, `mailbox.toml` and `node.toml`.

## 6. Checking it

```sh
curl -s https://dsip.example.com/config.json      # the client's defaults, the mailbox's service DID
curl -s https://dsip.example.com/dsip/v1/node     # the hints node, through the relay
curl -s https://dsip.example.com/turn             # short-lived TURN credentials
dsip-relay admin --config /etc/dsip-relay/relay.toml bindings
dsip-mailbox admin --config /etc/dsip-mailbox/mailbox.toml enrolments
```

In compose, the admin commands run in their containers: `docker compose exec dsip-mailbox dsip-mailbox admin --config
/etc/dsip-mailbox/mailbox.toml enrolments`. Then open `https://dsip.example.com/` in two browsers, add each other as
contacts and call; a call between two networks that block each other's media is relayed by coturn.

## 7. Running it

- **Logs:** `journalctl -u dsip-relay -u dsip-mailbox -u dsip-node`, or `docker compose logs`.
- **Upgrades:** `apt install ./<new>.deb` keeps the configs (conffiles) and restarts the service; state is kept across
  versions (S3, S4). In compose, a new `DSIP_VERSION` and `docker compose up -d`.
- **Limits:** the relay bounds what one device, identity and address takes of it
  (`/usr/share/doc/dsip-relay/config.example.toml`, "how much one device, identity or address may take"). Look at three
  before an update that brings them. A gateway is one device, so `invites_per_minute` (30) is what it can place: raise it
  to the calls it makes in its busiest minute, and `envelopes_per_minute` with it. A TCP forwarder in front of the relay
  with a public address of its own makes every client one address: set `max_unbound_per_address` and
  `max_bound_per_address` to 0. `max_connections` (20,000) stays below the process's open files (65,536 in the packaged
  unit). `curl -s http://127.0.0.1:9101/status` shows the limits in force, and under `connections` and `totals.refused`
  whether anyone meets one.
- **Limits of the mailbox:** `/usr/share/doc/dsip-mailbox/config.example.toml` lists them. Look at three before an update
  that brings them. `blob_disk_bytes` (100 GiB) is what the blobs of all owners may take: set it to what the disk has for
  them. The mailbox is a hub only for its own owners' groups (`hub_for = "any"` for others too). Behind a TCP
  forwarder with a public address of its own, set `max_unbound_per_address` and `max_bound_per_address` to 0, as for the
  relay. `curl -s http://127.0.0.1:9102/status` shows the limits, and under `connections` and `totals.refused` whether
  anyone meets one.
- **Backups:** the state directories `/var/lib/dsip-relay` (the relay's key and its queue), `/var/lib/dsip-mailbox`
  (the service key, `mailbox.sqlite` and blobs) and `/var/lib/dsip-node`, or the three volumes. The mailbox's service
  key is its DID: losing it means every enrolled identity enrols again.
- **Ending an enrolment:** `dsip-mailbox admin ... release <did>` (M§4.1, spec-gap 164), at once. One its owner asked
  for waits 7 days, and any of the owner's devices cancels it; `admin ... enrolments` lists it (spec-gap 237).
