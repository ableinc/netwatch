#!/usr/bin/env bash
# Tests live AF_PACKET capture between two network namespaces joined by a veth
# pair. Needs root, iproute2, curl and python3. It touches no real interface and
# removes everything it creates.
#
#   make build && sudo scripts/livetest.sh
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 2; }
bin=$(realpath "${1:-build/netwatch}")
id=nwtest$$
mon=$id-mon peer=$id-peer
dir=$(mktemp -d)
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  ip netns del "$mon" 2>/dev/null || true
  ip netns del "$peer" 2>/dev/null || true
  rm -rf "$dir"
}
trap cleanup EXIT

ip netns add "$mon"
ip netns add "$peer"
ip link add nwt0 netns "$mon" type veth peer name nwt1 netns "$peer"
ip -n "$mon" addr add 10.99.0.1/24 dev nwt0
ip -n "$peer" addr add 10.99.0.2/24 dev nwt1
for x in "$mon nwt0" "$mon lo" "$peer nwt1"; do set -- $x; ip -n "$1" link set "$2" up; done
peermac=$(ip netns exec "$peer" cat /sys/class/net/nwt1/address)

mkdir "$dir/www" "$dir/state"
echo hello >"$dir/www/index.html"
ip netns exec "$mon" python3 -m http.server -d "$dir/www" -b 10.99.0.1 8000 >/dev/null 2>&1 &
pids+=($!)
ip netns exec "$mon" "$bin" run --iface nwt0 --mode endpoint --state-dir "$dir/state" >"$dir/log" 2>&1 &
nw=$!
pids+=("$nw")
sleep 2

fail=0
check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; fail=1; fi; }

ip netns exec "$mon" "$bin" pcap --state-dir "$dir/state" --device nosuch >/dev/null 2>&1 && fail=1
ip netns exec "$peer" curl -s --max-time 5 http://10.99.0.1:8000/ >/dev/null
ip netns exec "$mon" "$bin" pcap --state-dir "$dir/state" --device "$peermac" --duration 3s -o "$dir/out.pcap" >/dev/null 2>&1 &
rec=$!
sleep 1
ip netns exec "$peer" curl -s --max-time 5 http://10.99.0.1:8000/ >/dev/null
wait "$rec" || true
sleep 6

# Tracing and file-reading capabilities are kept for process names; raw sockets
# and network administration must be gone from every thread.
check "capture socket privileges dropped on all threads" \
  '! grep -h CapEff /proc/'"$nw"'/task/*/status | awk "{print \$2}" | while read -r c; do (( 0x$c & 0x3000 )) && echo bad; done | grep -q bad'
kill -INT "$nw"
wait "$nw" || true

"$bin" devices --state-dir "$dir/state" --json >"$dir/devices.json"
"$bin" flows --state-dir "$dir/state" --json >"$dir/flows.json"
check "peer discovered"                 'grep -q "$peermac" "$dir/devices.json"'
check "HTTP flow classified"            'grep -q "\"app\": \"http\"" "$dir/flows.json"'
check "flow attributed to a process"    'grep -q "\"process\": \"python3" "$dir/flows.json"'
check "payload recorded on request"     'grep -aq "GET / HTTP" "$dir/out.pcap"'
check "payload absent from database"    '! grep -aq "GET / HTTP" "$dir"/state/netwatch.db*'
check "TPACKET_V3 ring in use"          '! grep -q "ring unavailable" "$dir/log"'
check "clean shutdown, no errors"       '! grep -q "level=ERROR" "$dir/log"'
(( fail == 0 )) || { echo "--- log"; cat "$dir/log"; }
exit "$fail"
