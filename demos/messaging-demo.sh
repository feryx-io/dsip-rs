#!/usr/bin/env bash
# DSIP Messaging Profile 1.0 over the wire: two identities, two mailboxes, real MLS.
#
# Alice and Bob each have their own mailbox service. Alice's mailbox is the hub for the
# conversation, so every message crosses a mailbox-to-mailbox federation hop (M§6.5 rule 5).
# The script is self-verifying: it fails unless the text arrives end to end, unless a message
# sent while Bob is disconnected reaches him when he returns (M§9.1), unless a message sent while
# Bob's device process is dead reaches the restarted process without replaying history (M§5.4), and
# unless a device killed after processing an item but before committing it gets that item again,
# intact, on restart (spec-gap 44). Device MLS and delivery state live in SQLite under --state.
# Finally Alice leaves Bob a voicemail after an unanswered call: real speech encoded as Ogg Opus, sealed
# under a fresh key, uploaded to her mailbox's blob endpoint and fetched, verified and decrypted by Bob
# byte for byte; her client refuses to offer one after a block (M§13.2), and her mailbox never holds
# plaintext audio (M§13.1). Needs espeak-ng and ffmpeg (libopus).
set -euo pipefail

cd "$(dirname "$0")/.."
DIR=${DEMO_DIR:-/tmp/dsip-messaging-demo}
ALICE=did:web:alice.example
BOB=did:web:bob.example
rm -rf "$DIR"; mkdir -p "$DIR"/{mbx-a,mbx-b,dev-a,dev-b,docs}

cargo build -q -p dsip-mailbox
MBX=target/debug/dsip-mailbox
MSG=target/debug/dsip-msg
DOCS=("$DIR/docs/alice.json" "$DIR/docs/bob.json")
RESOLVER=(--resolver-file "${DOCS[0]}" --resolver-file "${DOCS[1]}")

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

echo "=== mailboxes"
$MBX --state "$DIR/mbx-a" --listen 127.0.0.1:9451 --owner "$ALICE" "${RESOLVER[@]}" --ca "$DIR/ca.pem" \
  >"$DIR/mbx-a.log" 2>&1 &
$MBX --state "$DIR/mbx-b" --listen 127.0.0.1:9452 --owner "$BOB" "${RESOLVER[@]}" --ca "$DIR/ca.pem" \
  >"$DIR/mbx-b.log" 2>&1 &
wait_for "$DIR/mbx-a.log" "listening|mailbox did:dsip" 20
wait_for "$DIR/mbx-b.log" "listening|mailbox did:dsip" 20
MBX_A=$(cat "$DIR/mbx-a/service.did"); MBX_B=$(cat "$DIR/mbx-b/service.did")
cat "$DIR/mbx-a/cert.pem" "$DIR/mbx-b/cert.pem" > "$DIR/ca.pem"     # both self-signed roots
echo "alice mailbox $MBX_A"; echo "bob   mailbox $MBX_B"

echo "=== DID documents (discovery, M§4.2)"
$MSG --state "$DIR/dev-a" --identity "$ALICE" --write-doc "${DOCS[0]}" \
  --mailbox-did "$MBX_A" --mailbox-uri "wss://127.0.0.1:9451/dsip" >/dev/null
$MSG --state "$DIR/dev-b" --identity "$BOB" --write-doc "${DOCS[1]}" \
  --mailbox-did "$MBX_B" --mailbox-uri "wss://127.0.0.1:9452/dsip" >/dev/null

echo "=== devices"
mkfifo "$DIR/a.in" "$DIR/b.in"
$MSG --state "$DIR/dev-a" --identity "$ALICE" "${RESOLVER[@]}" --ca "$DIR/ca.pem" <"$DIR/a.in" >"$DIR/a.log" 2>&1 &
bob_device() { # fifo log
  $MSG --state "$DIR/dev-b" --identity "$BOB" "${RESOLVER[@]}" --ca "$DIR/ca.pem" <"$1" >"$2" 2>&1 &
  BOB_PID=$!
}
bob_device "$DIR/b.in" "$DIR/b.log"
exec 3>"$DIR/a.in"; exec 4>"$DIR/b.in"
wait_for "$DIR/a.log" "OK connected" 20
wait_for "$DIR/b.log" "OK connected" 20

echo "=== Bob publishes KeyPackages and grants Alice first contact (M§5.5, M§14)"
echo "kp 3" >&4; wait_for "$DIR/b.log" "OK uploaded" 10
echo "grant $ALICE" >&4; wait_for "$DIR/b.log" "^GRANT " 10
grep -m1 "^GRANT " "$DIR/b.log" | cut -d' ' -f2 > "$DIR/grant.txt"
echo "live" >&4

echo "=== Alice creates the conversation and sends"
echo "kp 2" >&3; wait_for "$DIR/a.log" "OK uploaded" 10
echo "create direct $BOB $DIR/grant.txt" >&3; wait_for "$DIR/a.log" "^OK conversation" 30
wait_for "$DIR/b.log" "^JOINED" 30
echo "send Dinner at 7?" >&3
wait_for "$DIR/b.log" "^RECV .*Dinner at 7" 30

echo "=== store and forward: Bob disconnects, Alice sends, Bob returns (M§9.1)"
echo "offline" >&4; wait_for "$DIR/b.log" "OK offline" 10
echo "send Second one while you were away" >&3
sleep 1
N=$(seen "$DIR/b.log" "OK connected"); echo "online" >&4; wait_more "$DIR/b.log" "OK connected" "$N" 15
echo "sync" >&4
wait_for "$DIR/b.log" "^RECV .*Second one while you were away" 30

echo "=== restart: Bob's device process is killed; Alice sends; a new process resumes from disk (M§5.4)"
kill -9 "$BOB_PID"; wait "$BOB_PID" 2>/dev/null || true; exec 4>&-
echo "send Third, while your device was down" >&3
sleep 1
mkfifo "$DIR/b2.in"; bob_device "$DIR/b2.in" "$DIR/b2.log"; exec 4>"$DIR/b2.in"
wait_for "$DIR/b2.log" "^RESTORED " 20
wait_for "$DIR/b2.log" "OK connected" 20
echo "sync" >&4
wait_for "$DIR/b2.log" "^RECV .*Third, while your device was down" 30
if grep -qE "^RECV .*(Dinner at 7|Second one)" "$DIR/b2.log"; then
  echo "FAIL: the restarted device replayed history it had already committed"; cat "$DIR/b2.log"; exit 1
fi

echo "=== crash between processing and commit: the item is rolled back and redelivered (spec-gap 44)"
echo "live" >&4
echo "crash-next" >&4; wait_for "$DIR/b2.log" "OK crash-next" 10
echo "send Fourth, the one that crashes the receiver" >&3
wait_for "$DIR/b2.log" "^CRASH application" 30
wait "$BOB_PID" 2>/dev/null || true; exec 4>&-
mkfifo "$DIR/b3.in"; bob_device "$DIR/b3.in" "$DIR/b3.log"; exec 4>"$DIR/b3.in"
wait_for "$DIR/b3.log" "OK connected" 20
echo "sync" >&4
wait_for "$DIR/b3.log" "^RECV .*Fourth, the one that crashes the receiver" 30

echo "=== voicemail: Alice's call went unanswered; her client offers, records, seals and uploads (M§13, M§8.4)"
espeak-ng -w "$DIR/vm.wav" "Hi Bob, it is Alice. Sorry I missed you. Call me back when you can."
ffmpeg -loglevel error -y -i "$DIR/vm.wav" -c:a libopus -b:a 24k "$DIR/vm.ogg"
SESSION=01M2N6A0B1C2D3E4F5G6H7J8K9
echo "live" >&4
echo "voicemail $SESSION user.blocked $DIR/vm.ogg" >&3; wait_for "$DIR/a.log" "^NO-OFFER user.blocked" 10
echo "voicemail $SESSION user.no-answer $DIR/vm.ogg" >&3
wait_for "$DIR/a.log" "^OK sent audio purpose=voicemail" 30
wait_for "$DIR/b3.log" "^RECV-AUDIO $ALICE purpose=voicemail .*session=$SESSION" 30
GOT=$(grep -m1 "^RECV-AUDIO" "$DIR/b3.log" | sed -E 's/.* file=([^ ]+) .*/\1/')
if ! cmp -s "$DIR/vm.ogg" "$GOT"; then echo "FAIL: Bob's voicemail differs from what Alice recorded"; exit 1; fi
CODEC=$(ffprobe -v error -select_streams a:0 -show_entries stream=codec_name -of csv=p=0 "$GOT")
if [ "$CODEC" != "opus" ]; then echo "FAIL: received voicemail is not Opus ($CODEC)"; exit 1; fi
if grep -lq OpusHead "$DIR"/mbx-a/blobs/* 2>/dev/null; then echo "FAIL: a mailbox holds plaintext audio"; exit 1; fi
SHA=$(ls "$DIR"/mbx-a/blobs | head -1)
code() { curl -s --cacert "$DIR/ca.pem" -o "$DIR/http.out" -w "%{http_code}" "$@"; }
[ "$(code "https://127.0.0.1:9451/blobs/$SHA")" = 200 ] && cmp -s "$DIR/http.out" "$DIR/mbx-a/blobs/$SHA" \
  || { echo "FAIL: GET of the stored hash did not return its ciphertext"; exit 1; }
[ "$(code "https://127.0.0.1:9451/blobs/$(printf '0%.0s' {1..64})")" = 404 ] || { echo "FAIL: unknown hash not 404"; exit 1; }
[ "$(code -X PUT --data-binary @"$DIR/vm.ogg" "https://127.0.0.1:9451/blobs/$(sha256sum "$DIR/vm.ogg" | cut -c1-64)")" = 401 ] \
  || { echo "FAIL: an unauthorized PUT was not refused with 401"; exit 1; }
BLOBS=$(ls "$DIR"/mbx-a/blobs | wc -l)
echo "voicemail: $(stat -c %s "$GOT") bytes of Opus, identical to the recording; $BLOBS ciphertext blob(s) at Alice's mailbox"

echo "quit" >&3; echo "quit" >&4; sleep 0.5
if grep -hE "^\?\?" "$DIR"/b*.log; then
  echo "FAIL: Bob's devices hit items they could not process"; exit 1
fi
echo
echo "=== Bob's device saw (three processes, one state directory):"
grep -hE "^(JOINED|RECV|RECV-AUDIO|EPOCH|RESTORED|CRASH|DUP)" "$DIR/b.log" "$DIR/b2.log" "$DIR/b3.log"
echo "=== hub (Alice's mailbox) sequenced:"; grep -E "hubbing|federating" "$DIR/mbx-a.log" || true
echo
echo "PASS: two mailboxes, federated hub fan-out, MLS-encrypted text delivered live, after a disconnect,"
echo "      after a device restart, after a crash between processing and commit, and a sealed Opus voicemail."
