#!/usr/bin/env bash
# Real-interface smoke test for macOS / Linux (needs passwordless or cached sudo).
#   1. `veil probe`: real TUN + ping round trip + clean teardown on SIGTERM.
#   2. `veil server` + `veil client` on loopback: mTLS handshake, address
#      assignment, interfaces on both ends, dashboard API (live session,
#      rename persisted to server.toml), graceful shutdown, no leftovers.
# Usage: scripts/smoke.sh [path/to/veil]   (default: target/debug/veil)
set -euo pipefail

VEIL="$(cd "$(dirname "${1:-target/debug/veil}")" && pwd)/$(basename "${1:-target/debug/veil}")"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/veil-smoke.XXXXXX")"
PIDS=()
cleanup() {
    for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && sudo -n kill -TERM "$p" 2>/dev/null || true; done
    echo "logs kept in $WORK"
}
trap cleanup EXIT
fail() { echo "SMOKE FAIL: $*" >&2; for f in "$WORK"/*.log; do echo "--- $f"; cat "$f"; done; exit 1; }

tunnel_addrs() {
    if command -v ip >/dev/null; then ip -4 addr show | grep -o 'inet 10\.10\.0\.[0-9]*' || true
    else ifconfig | grep -o 'inet 10\.10\.0\.[0-9]*' || true; fi
}

wait_for() { # file pattern seconds
    for _ in $(seq 1 $(( $3 * 10 ))); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
    fail "timed out waiting for '$2' in $1"
}

stop() { # pid
    sudo -n kill -TERM "$1"
    for _ in $(seq 1 100); do sudo -n kill -0 "$1" 2>/dev/null || return 0; sleep 0.1; done
    fail "pid $1 did not exit after SIGTERM"
}

[[ -z "$(tunnel_addrs)" ]] || fail "10.10.0.0/24 already in use: $(tunnel_addrs)"

echo "== probe"
sudo -n env VEIL_LOG=debug "$VEIL" probe --addr 10.10.0.1/24 --peer 10.10.0.2 >"$WORK/probe.log" 2>&1 &
PROBE=$!; PIDS+=("$PROBE")
wait_for "$WORK/probe.log" "probe ready" 10
ping -c 3 10.10.0.2 || fail "ping through probe failed"
stop "$PROBE"
grep -q "probe finished replies=[3-9]" "$WORK/probe.log" || fail "probe did not answer 3 pings"
[[ -z "$(tunnel_addrs)" ]] || fail "probe left interface behind: $(tunnel_addrs)"

echo "== server + client"
"$VEIL" keygen --out "$WORK/pki" --clients laptop-01 >/dev/null
cat >"$WORK/server.toml" <<TOML
listen = "127.0.0.1:47443"
[tls]
ca_cert = "$WORK/pki/ca.crt"
cert = "$WORK/pki/server.crt"
key = "$WORK/pki/server.key"
[tunnel]
address = "10.10.0.1"
prefix_len = 24
keepalive_secs = 2
[[peers]]
device_id = "laptop-01"
address = "10.10.0.2"
[admin]
listen = "127.0.0.1:47480"
TOML
cat >"$WORK/client.toml" <<TOML
server = "127.0.0.1:47443"
server_name = "veil-server"
device_id = "laptop-01"
[tls]
ca_cert = "$WORK/pki/ca.crt"
cert = "$WORK/pki/laptop-01.crt"
key = "$WORK/pki/laptop-01.key"
TOML
"$VEIL" check --role server -c "$WORK/server.toml"
"$VEIL" check --role client -c "$WORK/client.toml"

sudo -n "$VEIL" server -c "$WORK/server.toml" >"$WORK/server.log" 2>&1 &
SERVER=$!; PIDS+=("$SERVER")
wait_for "$WORK/server.log" "server listening" 10
sudo -n "$VEIL" client -c "$WORK/client.toml" >"$WORK/client.log" 2>&1 &
CLIENT=$!; PIDS+=("$CLIENT")
wait_for "$WORK/server.log" "session established" 15
wait_for "$WORK/client.log" "interface ready" 15
sleep 3 # a few keepalive rounds
grep -q "keepalive timeout" "$WORK/server.log" "$WORK/client.log" && fail "keepalive failed"
[[ "$(tunnel_addrs | wc -l)" -ge 2 ]] || fail "expected two tunnel interfaces: $(tunnel_addrs)"

echo "== dashboard"
API=http://127.0.0.1:47480/api
curl -fsS http://127.0.0.1:47480/ | grep -q '<title>veil</title>' || fail "dashboard page not served"
curl -fsS -H 'X-Veil-Request: 1' "$API/network" | grep -q '"online":true' || fail "dashboard does not show the session"
code=$(curl -s -o /dev/null -w '%{http_code}' "$API/network")
[[ "$code" == 403 ]] || fail "API without X-Veil-Request returned $code"
curl -fsS -X PATCH -H 'X-Veil-Request: 1' -H 'Content-Type: application/json' \
    -d '{"name":"Smoke laptop"}' "$API/devices/laptop-01" | grep -q '"name":"Smoke laptop"' \
    || fail "rename via API failed"
grep -q 'name = "Smoke laptop"' "$WORK/server.toml" || fail "rename not persisted to server.toml"
"$VEIL" check --role server -c "$WORK/server.toml" || fail "rewritten server.toml no longer valid"
stop "$CLIENT"
wait_for "$WORK/server.log" "session closed" 10
stop "$SERVER"
grep -q "server stopped" "$WORK/server.log" || fail "server did not shut down gracefully"
[[ -z "$(tunnel_addrs)" ]] || fail "interfaces left behind: $(tunnel_addrs)"
PIDS=()
echo "smoke: all checks passed"
