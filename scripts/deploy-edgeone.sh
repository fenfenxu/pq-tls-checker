#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAGE="${TMPDIR:-/tmp}/pq-tls-deploy-stage"
rm -rf "$STAGE"
mkdir -p "$STAGE/cloud-functions/api" "$STAGE/public"
cp -a "$ROOT/public/." "$STAGE/public/"
cp -a "$ROOT/functions" "$STAGE/"
cp "$ROOT/edgeone.json" "$STAGE/"
python3 "$ROOT/scripts/flatten-go-handler.py" > "$STAGE/cloud-functions/api/probe.go"
cat > "$STAGE/cloud-functions/go.mod" <<'GOM'
module example.com/pqtls

go 1.26
GOM
gofmt -w "$STAGE/cloud-functions/api/probe.go"
cd "$STAGE"
exec npx -y edgeone@1.6.41 makers deploy . -n pq-tls-checker -a global -e production -t "${EDGEONE_API_TOKEN:?missing EDGEONE_API_TOKEN}" --json
