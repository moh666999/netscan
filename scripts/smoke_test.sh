#!/usr/bin/env bash
# Build the image, then prove it can find a real open port from inside the container.
set -euo pipefail

IMAGE="${1:-netscan:local}"
PORT="${PORT:-8888}"
NAME="netscan-smoke-$$"
WORKDIR="$(mktemp -d)"

cleanup() {
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null || true
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

echo "==> building $IMAGE"
docker build -t "$IMAGE" .

echo "==> starting a test HTTP service on 127.0.0.1:$PORT"
python3 -m http.server "$PORT" --bind 127.0.0.1 >/dev/null 2>&1 &
SERVER_PID=$!
sleep 1

echo "==> scanning it from inside the container"
docker run --name "$NAME" --network host "$IMAGE" scan 127.0.0.1 \
  --ports "22,$PORT" --timeout 0.5

echo "==> checking the report"
docker cp "$NAME:/home/scan/netscan-report.json" "$WORKDIR/report.json" >/dev/null
python3 - "$WORKDIR/report.json" "$PORT" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1]))
port = int(sys.argv[2])
open_ports = report["hosts"][0]["open_ports"]
assert port in open_ports, f"{port} not found in {open_ports}"
print("smoke test passed: open ports", open_ports, "severity", report["severity_counts"])
PY
