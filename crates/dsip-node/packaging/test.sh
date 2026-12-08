#!/usr/bin/env bash
# Test the dsip-node packages as an operator would run them (after packaging/build.sh --image):
#   1. the .deb in a Debian trixie container booted with systemd: installed and enabled; the hardened unit starts
#      (a sandbox setting the binary trips over only shows at run time); systemd's exposure score; the identity key
#      private; a held hint and the PeerId survive a restart; removal keeps the config (a conffile);
#   2. the container image: non-root, read-only root filesystem, no capabilities; a held hint and the PeerId survive
#      a container restart through the state volume.
# Neither has a bootstrap peer, so nothing here leaves the host. The record store is made durable once a maintenance
# tick (60 s, dsip_dht::store), so each restart waits one out first.
#
# Spec: none (infrastructure).
set -euo pipefail
cd "$(dirname "$0")/.."
IMPL=$(cd ../.. && pwd)
ARCH=$(dpkg --print-architecture 2>/dev/null || echo amd64)
DEB=$(ls dist/dsip-node_*_"$ARCH".deb)
SD=dsip-node-pkgtest; CT=dsip-node-ctest; VOL=dsip-node-ctest-state; PORT=${PORT:-18480}
cleanup() { docker rm -f $SD $CT >/dev/null 2>&1 || true; docker volume rm -f $VOL >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
fail() { echo "FAIL: $*"; exit 1; }
# a fixture identity's hint and the credential bundle it names (DHT Hints Profile §2, §2.1), dated now
HERE=$PWD
SUBJECT=$(cd "$IMPL" && python3 - "$HERE/dist/.hint" "$HERE/dist/.bundle" <<'PY'
import sys, time
sys.path.insert(0, "spec/impl/tools")
from dht_testnet import bundle_text, hint_frame
from dsipvec import fixtures as F
now = int(time.time()); alice = F.did("alice")
d = F.make_delegation(F.KEYS["alice"], alice, F.did("alice-phone"), issued_at=now - 60, expires_at=now + 86400)
b = bundle_text("alice", "alice-phone", d)
open(sys.argv[2], "w").write(b)
open(sys.argv[1], "w").write(hint_frame("alice-phone", alice, now, bundle=b))
print(alice)
PY
)
# store the bundle, then the hint that names it (424 without it), through the HTTP API at $1 (a curl prefix)
publish() {
  [ "$("$@" -s -o /dev/null -w '%{http_code}' -X POST --data-binary @"$HINT" "$URL/dsip/v1/hints")" = 424 ] || fail "a hint without its bundle was not answered 424"
  [ "$("$@" -s -o /dev/null -w '%{http_code}' -X POST --data-binary @"$BUNDLE" "$URL/dsip/v1/credentials")" = 204 ] || fail "POST credentials"
  [ "$("$@" -s -o /dev/null -w '%{http_code}' -X POST --data-binary @"$HINT" "$URL/dsip/v1/hints")" = 202 ] || fail "POST hints"
}
held() { "$@" -s "$URL/dsip/v1/hints/$SUBJECT" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d["hints"]), len(d["credentials"]))'; }

echo "════════ 1. the .deb under systemd ($(basename "$DEB"))"
# the base image, retried across two registries: both have answered CI runners' anonymous pulls with HTTP 429
BASE=dsip-node-test-base:trixie
for i in 1 2 3 4; do
  for src in public.ecr.aws/docker/library/debian:trixie mirror.gcr.io/library/debian:trixie; do
    if docker pull -q "$src" >/dev/null 2>&1; then docker tag "$src" $BASE; break 2; fi
  done
  [ "$i" = 4 ] && fail "no registry served debian:trixie"
  sleep $((i * 15))
done
docker build -q --build-arg BASE=$BASE -f ../../packaging/systemd-test.Containerfile -t dsip-node-systemd-test . >/dev/null
docker run -d --name $SD --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
  dsip-node-systemd-test >/dev/null
docker exec $SD systemctl is-system-running --wait >/dev/null 2>&1 || true
docker cp "$DEB" $SD:/root/pkg.deb; docker cp dist/.hint $SD:/root/hint; docker cp dist/.bundle $SD:/root/bundle
sd() { docker exec $SD "$@"; }
# a real host's behaviour: Debian's container images forbid maintainer scripts to start or stop services
sd rm -f /usr/sbin/policy-rc.d
# the operator's config, in place before the package (a conffile: dpkg keeps it), with an edit of the operator's
dpkg-deb --fsys-tarfile "$DEB" | tar -xO ./etc/dsip-node/config.toml \
  | sed 's/^ban_secs = 600/ban_secs = 601/' > dist/.config.toml
grep -q '^ban_secs = 601' dist/.config.toml || fail "the packaged config has no ban_secs to edit"
sd mkdir -p /etc/dsip-node; docker cp dist/.config.toml $SD:/etc/dsip-node/config.toml
sd dpkg -i --force-confold /root/pkg.deb >/dev/null 2>&1 || fail "dpkg -i failed"
[ "$(sd systemctl is-enabled dsip-node)" = enabled ] || fail "the unit is not enabled"
for _ in $(seq 50); do sd curl -sf localhost:8080/dsip/v1/node >/dev/null 2>&1 && break; sleep 0.2; done
[ "$(sd systemctl is-active dsip-node)" = active ] || { sd journalctl -u dsip-node --no-pager | tail -20; fail "the unit is not active"; }
SCORE=$(sd systemd-analyze security dsip-node --no-pager 2>/dev/null | awk '/Overall exposure level/ {print $(NF-2)}')
python3 -c "import sys; sys.exit(0 if float('$SCORE') <= 2.0 else 1)" || fail "exposure $SCORE > 2.0"
PEER=$(sd curl -s localhost:8080/dsip/v1/node | python3 -c 'import json,sys; print(json.load(sys.stdin)["peer_id"])')
[ "$(sd stat -c '%a %U' /var/lib/private/dsip-node/overlay.key)" = "600 dsip-node" ] || fail "the identity key is not private"
URL=localhost:8080 HINT=/root/hint BUNDLE=/root/bundle publish sd curl
[ "$(URL=localhost:8080 held sd curl)" = "1 1" ] || fail "the hint is not served"
sleep 62
sd systemctl restart dsip-node
for _ in $(seq 50); do sd curl -sf localhost:8080/dsip/v1/node >/dev/null 2>&1 && break; sleep 0.2; done
[ "$(sd curl -s localhost:8080/dsip/v1/node | python3 -c 'import json,sys; print(json.load(sys.stdin)["peer_id"])')" = "$PEER" ] \
  || fail "the PeerId changed across a restart"
[ "$(URL=localhost:8080 held sd curl)" = "1 1" ] || fail "the hint and its bundle did not survive the restart"
sd dpkg -r dsip-node >/dev/null 2>&1
[ "$(sd systemctl is-active dsip-node || true)" != active ] || fail "removal left the service running"
sd grep -q '^ban_secs = 601' /etc/dsip-node/config.toml || fail "removal did not keep the edited conffile"
echo "  installed, enabled and started by dpkg; active under DynamicUser, exposure $SCORE (systemd-analyze security); key 0600"
echo "  PeerId ${PEER:0:16}… and the held hint survived a restart; removal stopped it and kept the edited config"

echo; echo "════════ 2. the container image (dsip-node:dev)"
cat > dist/.ct.toml <<'EOF'
[node]
state_dir = "/var/lib/dsip-node"
[overlay]
listen = ["/ip4/0.0.0.0/tcp/4610"]
[http]
listen = "0.0.0.0:8080"
EOF
docker volume create $VOL >/dev/null
docker run -d --name $CT --read-only --cap-drop ALL --security-opt no-new-privileges:true -p 127.0.0.1:$PORT:8080 \
  -v $VOL:/var/lib/dsip-node -v "$PWD/dist/.ct.toml:/etc/dsip-node/config.toml:ro" dsip-node:dev >/dev/null
for _ in $(seq 50); do curl -sf localhost:$PORT/dsip/v1/node >/dev/null 2>&1 && break; sleep 0.2; done
[ "$(docker inspect $CT --format '{{.Config.User}}')" = 65532:65532 ] || fail "the image does not run as non-root"
PEER=$(curl -s localhost:$PORT/dsip/v1/node | python3 -c 'import json,sys; print(json.load(sys.stdin)["peer_id"])')
URL=localhost:$PORT HINT=dist/.hint BUNDLE=dist/.bundle publish curl
[ "$(URL=localhost:$PORT held curl)" = "1 1" ] || fail "the hint is not served"
sleep 62
docker restart $CT >/dev/null
for _ in $(seq 50); do curl -sf localhost:$PORT/dsip/v1/node >/dev/null 2>&1 && break; sleep 0.2; done
[ "$(curl -s localhost:$PORT/dsip/v1/node | python3 -c 'import json,sys; print(json.load(sys.stdin)["peer_id"])')" = "$PEER" ] \
  || fail "the PeerId changed across a container restart"
[ "$(URL=localhost:$PORT held curl)" = "1 1" ] || fail "the hint and its bundle did not survive the container restart"
curl -s localhost:$PORT/metrics | grep >/dev/null '^dsip_node_overlay_records [1-9]' || fail "metrics"
echo "  non-root (65532), read-only root, no capabilities; PeerId ${PEER:0:16}… and the held hint survived a restart"
rm -f dist/.hint dist/.bundle dist/.ct.toml dist/.config.toml
echo
echo "PASS: the .deb installs, starts under its sandbox and keeps its state; the image runs locked down and keeps its state."
