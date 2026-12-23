#!/usr/bin/env bash
# DSIP: revoking a device delegation ends the device's access (spec-gap 57; M§4.3, M§7.3, M§12.4).
#
# Bob's laptop is a full member: delegated by Bob, in his personal group and in his conversation with
# Alice. The laptop is lost. Bob's phone revokes its delegation — a record signed by Bob's identity key,
# published in Bob's DID document and sent to Bob's mailbox. The mailbox closes the laptop's live
# connection at once and refuses its next hello; Alice's mailbox, reading Bob's document, refuses it too.
# Before the revocation Alice may not remove the laptop's leaf (only Bob may); after it, its delegation no
# longer verifies, and the members' devices remove the leaf themselves (M§6.2, spec-gap 222; M§7.3): one of them
# from the conversation, Bob's phone from his personal group, rotating the archive key (M§12.4). Nothing sent
# afterwards reaches the laptop. Self-verifying.
set -euo pipefail

cd "$(dirname "$0")/.."
DIR=${DEMO_DIR:-/tmp/dsip-revocation-demo}
ALICE=did:web:alice.example
BOB=did:web:bob.example
rm -rf "$DIR"; mkdir -p "$DIR"/{mbx-a,mbx-b,dev-a,dev-bp,dev-bl,docs}

cargo build -q -p dsip-mailbox
MBX=target/debug/dsip-mailbox
MSG=target/debug/dsip-msg
RESOLVER=(--resolver-file "$DIR/docs/alice.json" --resolver-file "$DIR/docs/bob.json")

cleanup() { kill $(jobs -p) 2>/dev/null || true; }
trap cleanup EXIT

wait_for() { # file pattern seconds
  local f=$1 pat=$2 n=${3:-20}
  for _ in $(seq $((n * 5))); do grep -qE "$pat" "$f" 2>/dev/null && return 0; sleep 0.2; done
  echo "TIMEOUT waiting for /$pat/ in $f"; echo "--- $f"; tail -30 "$f"; return 1
}
wait_more() { # file pattern count seconds: wait until the log holds more than `count` matching lines (one already
  # there from an earlier step must not count again)
  local f=$1 pat=$2 k=$3 n=${4:-20}
  for _ in $(seq $((n * 5))); do [ "$(grep -cE "$pat" "$f" 2>/dev/null || true)" -gt "$k" ] && return 0; sleep 0.2; done
  echo "TIMEOUT waiting for a new /$pat/ in $f"; echo "--- $f"; tail -8 "$f"; return 1
}
seen() { grep -cE "$2" "$1" 2>/dev/null || true; } # file pattern: how many matching lines the log holds now

echo "=== mailboxes, documents, devices"
$MBX --state "$DIR/mbx-a" --listen 127.0.0.1:9501 --owner "$ALICE" "${RESOLVER[@]}" --ca "$DIR/ca.pem" >"$DIR/mbx-a.log" 2>&1 &
$MBX --state "$DIR/mbx-b" --listen 127.0.0.1:9502 --owner "$BOB" "${RESOLVER[@]}" --ca "$DIR/ca.pem" >"$DIR/mbx-b.log" 2>&1 &
wait_for "$DIR/mbx-a.log" "mailbox did:dsip" 20; wait_for "$DIR/mbx-b.log" "mailbox did:dsip" 20
cat "$DIR/mbx-a/cert.pem" "$DIR/mbx-b/cert.pem" > "$DIR/ca.pem"
$MSG --state "$DIR/dev-a" --identity "$ALICE" --write-doc "$DIR/docs/alice.json" \
  --mailbox-did "$(cat "$DIR/mbx-a/service.did")" --mailbox-uri "wss://127.0.0.1:9501/dsip" >/dev/null
$MSG --state "$DIR/dev-bp" --identity "$BOB" --write-doc "$DIR/docs/bob.json" \
  --mailbox-did "$(cat "$DIR/mbx-b/service.did")" --mailbox-uri "wss://127.0.0.1:9502/dsip" >/dev/null
mkfifo "$DIR/a.in" "$DIR/bp.in" "$DIR/bl.in"
$MSG --state "$DIR/dev-a" --identity "$ALICE" "${RESOLVER[@]}" --ca "$DIR/ca.pem" <"$DIR/a.in" >"$DIR/a.log" 2>&1 &
$MSG --state "$DIR/dev-bp" --identity "$BOB" "${RESOLVER[@]}" --ca "$DIR/ca.pem" <"$DIR/bp.in" >"$DIR/bp.log" 2>&1 &
exec 3>"$DIR/a.in"; exec 4>"$DIR/bp.in"
wait_for "$DIR/a.log" "OK connected" 20; wait_for "$DIR/bp.log" "OK connected" 20

echo "=== Bob's phone: personal group; Alice and Bob talk"
echo "personal" >&4; wait_for "$DIR/bp.log" "^OK archive-key" 30
echo "kp 3" >&4; wait_for "$DIR/bp.log" "OK uploaded" 10
echo "grant $ALICE" >&4; wait_for "$DIR/bp.log" "^GRANT " 10
grep -m1 "^GRANT " "$DIR/bp.log" | cut -d' ' -f2 > "$DIR/grant.txt"
echo "live" >&4
echo "kp 1" >&3; wait_for "$DIR/a.log" "OK uploaded" 10
echo "create direct $BOB $DIR/grant.txt" >&3; wait_for "$DIR/bp.log" "^JOINED .* kind=direct" 30
echo "live" >&3

echo "=== Bob's laptop joins both groups"
$MSG --state "$DIR/dev-bl" --identity "$BOB" --controller "$DIR/dev-bp/controller.key" "${RESOLVER[@]}" --ca "$DIR/ca.pem" \
  <"$DIR/bl.in" >"$DIR/bl.log" 2>&1 &
exec 5>"$DIR/bl.in"
wait_for "$DIR/bl.log" "OK connected" 20
LAPTOP=$(grep -m1 "^DEVICE " "$DIR/bl.log" | cut -d' ' -f2)
echo "kp 4" >&5; wait_for "$DIR/bl.log" "OK uploaded" 10
echo "add-device $LAPTOP" >&4; wait_for "$DIR/bp.log" "^OK added device .* to direct" 45
echo "live" >&5; wait_for "$DIR/bl.log" "^JOINED .* kind=direct" 30
echo "send Hello, both of Bob's devices" >&3
wait_for "$DIR/bl.log" "^RECV $ALICE: Hello, both of Bob's devices" 30

echo "=== while its delegation verifies, Alice may not remove the laptop's leaf (M§7.3)"
echo "remove-leaf $LAPTOP" >&3; wait_for "$DIR/a.log" "^ERR the leaf's delegation still verifies" 15

echo "=== Alice goes offline; the laptop sends one last message; then it is lost"
echo "offline" >&3; wait_for "$DIR/a.log" "OK offline" 10
echo "send Sent just before the revocation" >&5; wait_for "$DIR/bl.log" "^OK sent" 15

echo "=== the laptop is lost: Bob's phone revokes its delegation (spec-gap 57)"
KEYS=$(seen "$DIR/bp.log" "^OK archive-key")
KA=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["keyAgreement"][0]["publicKeyJwk"]["pub"])' "$DIR/docs/bob.json")
echo "revoke-device $LAPTOP" >&4
wait_for "$DIR/bp.log" "^OK revoked $LAPTOP published=.*bob.json mailbox=accepted" 15
grep -q dsipDelegationRevocations "$DIR/docs/bob.json" || { echo "FAIL: the revocation is not in Bob's document"; exit 1; }
# §7.3 "After a device is revoked" (2.0, spec-gap 236): the document names a new key agreement key, and it is not sent
# to the personal group while the laptop has a leaf there
wait_for "$DIR/bp.log" "^OK key-agreement replaced published=.*bob.json" 5
[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["keyAgreement"][0]["publicKeyJwk"]["pub"])' "$DIR/docs/bob.json")" != "$KA" ] \
  || { echo "FAIL: Bob's document names the key agreement key the laptop holds"; exit 1; }
wait_for "$DIR/bl.log" "^DISCONNECTED by the mailbox" 15
wait_for "$DIR/mbx-b.log" "closed the binding of revoked device $LAPTOP" 5

echo "=== Alice syncs after the revocation: the laptop's last message is unauthenticated, not shown (M§6.2)"
N=$(seen "$DIR/a.log" "OK connected"); echo "online" >&3; wait_more "$DIR/a.log" "OK connected" "$N" 15; echo "sync" >&3
wait_for "$DIR/a.log" "^UNAUTHENTICATED .* from $LAPTOP: its delegation no longer verifies" 30
if grep -q "^RECV $BOB: Sent just before the revocation" "$DIR/a.log"; then echo "FAIL: Alice showed a revoked device's message"; exit 1; fi

echo "=== the laptop cannot come back, to Bob's mailbox or to Alice's (M§4.3)"
echo "online" >&5; wait_for "$DIR/bl.log" "^ERR hello refused: transport.hello-rejected delegation-revoked" 15
wait_for "$DIR/mbx-b.log" "hello rejected: delegation-revoked" 10
echo "introduce $ALICE Please let me back in" >&5
wait_for "$DIR/mbx-a.log" "hello rejected: delegation-revoked" 15
for _ in $(seq 50); do [ "$(grep -c '^ERR hello refused: transport.hello-rejected delegation-revoked' "$DIR/bl.log")" -ge 2 ] && break; sleep 0.2; done
[ "$(grep -c '^ERR hello refused: transport.hello-rejected delegation-revoked' "$DIR/bl.log")" -ge 2 ] \
  || { echo "FAIL: Alice's mailbox did not refuse the revoked laptop"; exit 1; }
wait_for "$DIR/mbx-a.log" "hello rejected: delegation-revoked" 10

echo "=== the members' devices remove the revoked device's leaf themselves (M§6.2); Bob's phone rotates the key (M§12.4)"
# from the conversation: whichever of Alice's device and Bob's phone the hub orders first; the other finds it done
echo "sync" >&4
REMOVED="^OK removed device $LAPTOP from direct epoch=|^EPOCH [0-9]+ kind=direct by=($ALICE|$BOB) added=\[\] removed=\[\"unverified#$LAPTOP\"\]"
wait_for "$DIR/a.log" "$REMOVED" 30
wait_for "$DIR/bp.log" "$REMOVED" 30
[ "$(cat "$DIR/a.log" "$DIR/bp.log" | grep -cE "^OK removed device $LAPTOP from direct epoch=")" -eq 1 ] \
  || { echo "FAIL: the laptop's leaf was not removed from the conversation by exactly one commit"; exit 1; }
# no longer a leaf, it cannot be removed again
echo "remove-leaf $LAPTOP" >&3; wait_for "$DIR/a.log" "^ERR no leaf for that device" 15
wait_for "$DIR/bp.log" "^OK removed device $LAPTOP from personal" 30
wait_more "$DIR/bp.log" "^OK archive-key" "$KEYS" 30
# M§12.4: the key agreement key follows, in the epoch the laptop is no longer in
wait_for "$DIR/bp.log" "^OK key-agreement-key sent to the personal group" 15
if grep -q "^KEY-AGREEMENT-KEY" "$DIR/bl.log"; then echo "FAIL: the revoked laptop was given the new key agreement key"; exit 1; fi
echo "send Just your phone now" >&3
wait_for "$DIR/bp.log" "^RECV $ALICE: Just your phone now" 30
sleep 1

echo "quit" >&3; echo "quit" >&4; echo "quit" >&5; sleep 0.5
if grep -q "Just your phone now" "$DIR/bl.log"; then echo "FAIL: the revoked laptop read a later message"; exit 1; fi
if grep -HE "^(\?\?|DROP)" "$DIR/a.log" "$DIR/bp.log"; then echo "FAIL: a device hit an item it could not process"; exit 1; fi
# M§6.2: content the laptop sent just before its revocation became known may reach a device after it — it is then
# unauthenticated and not shown. That is expected, but only ever from the revoked laptop.
if grep -hE "^UNAUTHENTICATED" "$DIR/a.log" "$DIR/bp.log" | grep -v "from $LAPTOP:"; then
  echo "FAIL: content from a device other than the revoked laptop was treated as unauthenticated"; exit 1
fi
echo "=== laptop:"; grep -E "^(JOINED|RECV|DISCONNECTED|ERR)" "$DIR/bl.log" | sed 's/^/  /'
echo "=== mailboxes:"; grep -hE "revoked|hello rejected|closed the binding" "$DIR"/mbx-*.log | sed 's/.*dsip_mailbox[^ ]* /  /'
echo
echo "PASS: a revoked device is disconnected, refused by its own and a foreign mailbox, removed by the members' devices"
echo "      from every group with the archive key rotated, reads nothing afterwards, and what it sent"
echo "      just before is unauthenticated to a member that processes it after the revocation (M§6.2)."
