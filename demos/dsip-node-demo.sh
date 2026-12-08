#!/usr/bin/env bash
# dsip-node, stage 1 (DHT Hints Profile §10): three deployable hints nodes that are overlay members and HTTP hints
# APIs at once. DSIP's own clients use them unchanged:
#   1. Bob publishes his hint and its credential bundle (§2.1) to the overlay through node A;
#   2. Alice, who knows only Bob's did:dsip, joins through node C, finds his relay and her call is answered;
#   3. a "browser" (curl, no UDP, no libp2p) reads Bob's hint and its bundle from node C over HTTP, CORS allowed;
#   4. over HTTP, node A refuses a hint for Bob that another identity signed (400), and Bob's own older hint once he
#      has signed a newer one (409, §8.3).
# 2.0 withdrew the Pkarr carrier and the Mainline DHT with it (profile §9): the node has no `/<z32>` interface.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q -p dsip-cli -p dsip-relay -p dsip-node
B=target/debug; D=${DEMO_DIR:-/tmp/dsip-node-demo}; rm -rf "$D"; mkdir -p "$D"
RELAY_PORT=${RELAY_PORT:-8493}; HA=18091; HB=18092; HC=18093; OA=46191; OB=46192; OC=46193
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true' EXIT
fail() { echo "FAIL: $*"; exit 1; }
wait_for() { for _ in $(seq $((${3:-20} * 5))); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.2; done; echo "TIMEOUT /$2/ in $1"; tail -20 "$1"; return 1; }

echo "════════ three dsip-nodes forming the overlay"
$B/dsip-node --http 127.0.0.1:$HA --overlay-listen /ip4/127.0.0.1/tcp/$OA >"$D/a.log" 2>&1 & PIDS+=($!)
wait_for "$D/a.log" '^http: ' 20
OBOOT=$(grep -m1 "^overlay: /ip4/127.0.0.1/tcp/$OA/p2p/" "$D/a.log" | cut -d' ' -f2)
for n in b:$HB:$OB c:$HC:$OC; do
  IFS=: read -r name h o <<<"$n"
  $B/dsip-node --http 127.0.0.1:$h --overlay-listen /ip4/127.0.0.1/tcp/$o --overlay-bootstrap "$OBOOT" >"$D/$name.log" 2>&1 & PIDS+=($!)
done
for n in a b c; do wait_for "$D/$n.log" '^http: ' 20; grep -E '^http:' "$D/$n.log" | tr '\n' ' ' | sed "s/^/  node $n: /"; echo; done
CBOOT=$(grep -m1 "^overlay: /ip4/127.0.0.1/tcp/$OC/p2p/" "$D/c.log" | cut -d' ' -f2)

$B/dsip identity init --dir "$D/alice" --name "Alice" >/dev/null
$B/dsip identity init --dir "$D/bob" --name "Bob" >/dev/null
BOB=$(python3 -c "import json;print(json.load(open('$D/bob/identity.json'))['identity'])")
$B/dsip-relay --listen 127.0.0.1:$RELAY_PORT --state "$D/relay" >"$D/relay.log" 2>&1 & PIDS+=($!)
for _ in $(seq 50); do [ -s "$D/relay/cert.pem" ] && break; sleep 0.2; done; CA="$D/relay/cert.pem"
hints() { curl -s "http://127.0.0.1:$1/dsip/v1/hints/$BOB"; }
first_hint() { python3 -c 'import json,sys;h=json.load(sys.stdin)["hints"];print(h[0] if h else "")'; }

echo; echo "════════ 1. Bob publishes through node A: his hint and its credential bundle, on the overlay"
$B/dsip answer --identity "$D/bob" --relay wss://127.0.0.1:$RELAY_PORT/dsip --ca "$CA" \
  --hint-ttl 15 --dht "$OBOOT" --publish-hint \
  --auto accept --script "sleep 24; quit" >"$D/bob.log" 2>&1 & PIDS+=($!)
wait_for "$D/bob.log" '^hint +published' 20
FIRST=$(hints $HA | first_hint); [ -n "$FIRST" ] || fail "node A does not hold Bob's hint"
grep -E '^hint +published' "$D/bob.log" | head -1 | cut -c1-150 | sed 's/^/  bob: /'

echo; echo "════════ 2. Alice knows only Bob's did:dsip: she joins through node C, finds his relay, and calls"
[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$HC/dsip/v1/node)" = 200 ] || fail "node C is not serving"
$B/dsip call --identity "$D/alice" --ca "$CA" --dht "$CBOOT" --to "$BOB" \
  --script "sleep 2; hangup; sleep 1; quit" >"$D/alice.log" 2>&1 || true
grep -E '^hint ' "$D/alice.log" | head -1 | cut -c1-150 | sed 's/^/  alice: /'
grep -qE "^hint +wss://127.0.0.1:$RELAY_PORT/dsip " "$D/alice.log" || fail "Alice did not get Bob's hint"
grep -q "answered" "$D/alice.log" || fail "the call was not answered"
echo "  alice: the call was answered"

echo; echo "════════ 3. a browser (curl: no UDP, no libp2p) reads Bob's hint and its bundle from node C over HTTP"
H=$(curl -s -D "$D/headers" "http://127.0.0.1:$HC/dsip/v1/hints/$BOB")
read -r N NC < <(echo "$H" | python3 -c 'import json,sys;d=json.load(sys.stdin);print(len(d["hints"]), len(d["credentials"]))')
[ "$N" = 1 ] || fail "node C should serve Bob's one hint once: $H"
[ "$NC" = 1 ] || fail "node C should serve the bundle that hint names: $NC"
grep -qi '^access-control-allow-origin: \*' "$D/headers" || fail "no CORS header"
echo "  browser: $N verified hint for Bob from node C with its credential bundle, Access-Control-Allow-Origin: *"

echo; echo "════════ 4. node A refuses a hint for Bob signed by someone else, and Bob's own older hint once he has re-signed"
FORGED=$(python3 - "$BOB" <<'PY'
import sys, time
sys.path.insert(0, "spec/impl/tools")
from dht_testnet import hint_frame
print(hint_frame("mallory", sys.argv[1], int(time.time()) + 30, uri="wss://127.0.0.1:9666/evil"))
PY
)
post() { curl -s -o "$D/post.out" -w '%{http_code}' -X POST --data-binary "$1" http://127.0.0.1:$HA/dsip/v1/hints; }
C=$(post "$FORGED"); [ "$C" = 400 ] || fail "the forgery was not refused: $C $(cat "$D/post.out")"
echo "  a hint for Bob signed by another identity: 400 $(cut -c1-60 "$D/post.out")"
for _ in $(seq 100); do [ "$(hints $HA | first_hint)" != "$FIRST" ] && break; sleep 0.2; done
[ "$(hints $HA | first_hint)" != "$FIRST" ] || fail "Bob did not sign a newer hint"
C=$(post "$FIRST"); [ "$C" = 409 ] || fail "Bob's older hint was not kept out: $C $(cat "$D/post.out")"
echo "  Bob's first hint, after he signed a newer one: 409 (§8.3)"

echo
echo "PASS: three dsip-nodes served DSIP's unchanged clients: Bob published through A, Alice's call resolved"
echo "      through C, a browser read the hint and its bundle from C over HTTP, and a forged and an older hint"
echo "      were refused — every answer verified by the client, the node never authoritative."
