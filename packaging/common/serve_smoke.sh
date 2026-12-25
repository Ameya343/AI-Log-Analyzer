#!/usr/bin/env bash
# Start a frozen ALA binary's server and confirm it answers on /api/v1/health, then stop it.
# Used by the macOS/Linux build scripts so the whole import graph (api, store, dialects, ml) is
# exercised - something `--version` does not do, which is how a missing hidden import slips through.
#   packaging/common/serve_smoke.sh /path/to/ala [port]
set -euo pipefail
exe="${1:?usage: serve_smoke.sh <ala binary> [port]}"
port="${2:-18443}"
dd="$(mktemp -d)"
echo "smoke-testing the server..."
"$exe" --dev --data-dir "$dd" serve --host 127.0.0.1 --port "$port" >"$dd/serve.log" 2>&1 &
pid=$!
cleanup() { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
trap cleanup EXIT

for _ in $(seq 1 40); do
  sleep 1
  kill -0 "$pid" 2>/dev/null || { echo "server exited early; log:"; cat "$dd/serve.log"; exit 1; }
  for url in "https://127.0.0.1:$port/api/v1/health" "http://127.0.0.1:$port/api/v1/health"; do
    if curl -ksS --max-time 4 "$url" >/dev/null 2>&1; then
      echo "  server answered on $url"
      exit 0
    fi
  done
done
echo "server did not become healthy; log:"; cat "$dd/serve.log"; exit 1
