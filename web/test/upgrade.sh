#!/usr/bin/env bash
# People who update one at a time (upgrade.mjs): the client and services of the release before the 30-day bound on a device
# delegation, then this checkout's. Usage: web/test/upgrade.sh [firefox|chromium|all]   (default: firefox). Needs what
# run.sh needs, and the network: it fetches that release's files (kept in OLD_RELEASE_DIR if set), checked against the
# digests here. x86_64 Linux only: that is what the release's service tarballs are for.
# It goes when the transition settings go (`delegation_lifetime`, DSIP spec-gap 231).
set -euo pipefail
cd "$(dirname "$0")/../.."
TAG=v2026.12.20
D=${DEMO_DIR:-$(mktemp -d)}; mkdir -p "$D"
O=${OLD_RELEASE_DIR:-$D/old-release}; mkdir -p "$O/bin"
while read -r sha file; do
  [ -s "$O/$file" ] || curl -sSfL --retry 5 --retry-delay 10 --retry-all-errors -o "$O/$file" "https://github.com/feryx-io/dsip-rs/releases/download/$TAG/$file"
  echo "$sha  $O/$file" | sha256sum -c --quiet -
  rm -rf "$O/x-$file"; mkdir "$O/x-$file"; tar -xzf "$O/$file" -C "$O/x-$file"
done <<'FILES'
d654ef59a7e9dc4866105e8ff5f2dbc008fe10e3639163a7f6fb9d70d7e3ddaa dsip-mailbox-0.8.2-linux-amd64.tar.gz
ecb15383bc1bbf92292feaa55c2c0f41c76d807aecea381a9ad3917a4de92853 dsip-node-0.2.1-linux-amd64.tar.gz
dc343a407b6848c53a2aebc09b1463b133fa6caa83e5500b2adb8dc05f511c74 dsip-relay-0.6.4-linux-amd64.tar.gz
b8f85b872205eacf11d2c488a593bfc3cb5f055325ec1bc863922560cb62f04c dsip-web-0.1.1.tar.gz
FILES
for b in relay mailbox node; do cp "$O"/x-dsip-$b-*/dsip-$b "$O/bin/"; done
cargo build -q -p dsip-relay -p dsip-node -p dsip-mailbox
[ -f web/pkg/dsip_wasm.js ] || web/build.sh
web/test/page.sh "$D/page"
BROWSERS=${1:-firefox}; [ "$BROWSERS" != all ] || BROWSERS="firefox chromium"
status=0
for b in $BROWSERS; do
  echo "=== upgrade from $TAG ($b)"
  rm -rf "$D/$b"; mkdir -p "$D/$b"
  (cd web && NEWWEB="$D/page" BROWSER=$b D="$D/$b" OLDBIN="$O/bin" OLDWEB="$O/x-dsip-web-0.1.1.tar.gz/dsip-web-0.1.1" NEWBIN="${CARGO_TARGET_DIR:-$PWD/../target}/debug" timeout 600 node test/upgrade.mjs) || status=1
done
exit $status
