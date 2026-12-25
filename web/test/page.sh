#!/usr/bin/env bash
# The page the headless suites load, in a directory of its own: web/ as it is, with test/hook.js appended to app.js.
# Usage: web/test/page.sh <directory, made anew>
set -euo pipefail
WEB=$(cd "$(dirname "$0")/.." && pwd)
D=${1:?a directory}
rm -rf "$D"; mkdir -p "$D"
ln -s "$WEB"/{index.html,style.css,host,pkg} "$D/"
cat "$WEB/app.js" "$WEB/test/hook.js" > "$D/app.js"
