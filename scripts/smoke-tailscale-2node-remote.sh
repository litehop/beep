#!/usr/bin/env bash
# VM-side half of scripts/smoke-tailscale-2node.sh. Copied into each Lima VM
# and run there as root by the host driver; not meant to be invoked by hand.
# One copy runs on all three VMs; the host driver decides which subcommands
# apply to which VM.
#
# tailscaled runs as a plain background process (own state dir and socket
# under /var/lib/beep-ts and /run/beep-ts) so `cleanup` can remove every
# trace: the tailscale0 device, ip rules/table 52, ts-* netfilter chains and
# the installed binaries.
set -euo pipefail

TS_VERSION="1.98.2"
TS_SHA256="2941071f5b33d2c3be4072853a765d2d0252fee8589b298e54ca4d36fbe82094"
HS_VERSION="0.29.8"
HS_SHA256="0b02e6f23e0fc3cbe679f9fd3abf9933f6c579e1cb7fca94e2d921d15948b755"
TS_STATE_DIR="/var/lib/beep-ts"
TS_SOCK="/run/beep-ts/ts.sock"
TS_PORT="41641"
TS_IFACE="tailscale0"
TS_DL_DIR="/tmp/beep-ts-dl"
HS_DIR="/tmp/beep-hs"
HS_PORT="8080"
GENEVE_IFACE="geneve0"
PIN_DIR="/sys/fs/bpf/beep-ts2node"
BIN="/tmp/beep-ts2node"
LOADER_LOG="/tmp/beep-ts2node-loader.log"
SAVE_DIR="/tmp/beep-ts2node-saved"
ROUTE_COMMENT="beep-ts2node"

cmd="${1:-}"
shift || true

ts() { tailscale --socket="$TS_SOCK" "$@"; }

install_tailscale() {
  mkdir -p "$TS_DL_DIR"
  curl -fsSL -o "$TS_DL_DIR/ts.tgz" "https://pkgs.tailscale.com/stable/tailscale_${TS_VERSION}_arm64.tgz"
  echo "${TS_SHA256}  $TS_DL_DIR/ts.tgz" | sha256sum -c - >/dev/null
  tar xzf "$TS_DL_DIR/ts.tgz" -C "$TS_DL_DIR"
  install -m755 "$TS_DL_DIR/tailscale_${TS_VERSION}_arm64/tailscale" "$TS_DL_DIR/tailscale_${TS_VERSION}_arm64/tailscaled" /usr/local/bin/
  echo "TAILSCALE-INSTALL: PASS ($(tailscale version | head -1))"
}

# tailscaled's endpoint discovery also advertises flannel/cni0 addresses on
# k3s hosts, and it can pick the flannel.1 vxlan path over eth0. Drop its
# disco/data UDP on those devices so the tailnet path is the plain eth0
# underlay. Rules carry a comment so cleanup removes exactly these.
pin_direct_path() {
  local dev
  for dev in flannel.1 cni0; do
    ip link show "$dev" >/dev/null 2>&1 || continue
    iptables -I OUTPUT -o "$dev" -p udp --dport "$TS_PORT" -m comment --comment "$ROUTE_COMMENT" -j DROP
  done
}

start_tailscaled() {
  local login_server="" authkey="" hostname_="" advertise=""
  local accept_routes=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --login-server) login_server="$2"; shift 2 ;;
      --authkey) authkey="$2"; shift 2 ;;
      --hostname) hostname_="$2"; shift 2 ;;
      --advertise-routes) advertise="$2"; shift 2 ;;
      --accept-routes) accept_routes=(--accept-routes); shift ;;
      *) echo "ts-up: unknown argument: $1" >&2; exit 1 ;;
    esac
  done
  [ -n "$login_server" ] && [ -n "$authkey" ] && [ -n "$hostname_" ] || {
    echo "ts-up: --login-server, --authkey, --hostname required" >&2
    exit 1
  }
  pin_direct_path
  mkdir -p "$TS_STATE_DIR" "$(dirname "$TS_SOCK")"
  nohup tailscaled --state="$TS_STATE_DIR/state" --socket="$TS_SOCK" --port="$TS_PORT" \
    >/tmp/beep-ts2node-tailscaled.log 2>&1 &
  disown
  for _ in $(seq 1 20); do [ -S "$TS_SOCK" ] && break; sleep 0.3; done
  local extra=()
  [ -n "$advertise" ] && extra+=(--advertise-routes="$advertise")
  ts up --login-server="$login_server" --authkey="$authkey" --hostname="$hostname_" \
    --accept-dns=false "${accept_routes[@]}" "${extra[@]}" --timeout=60s
  ts ip -4
}

ts_cli() { ts "$@"; }

ts_wait_direct() { # <peer-ip>: tailscale ping until a direct (non-DERP) path answers
  local peer="$1" out
  for _ in $(seq 1 15); do
    out="$(ts ping -c 1 --timeout=3s "$peer" 2>&1 || true)"
    case "$out" in
      *"via DERP"*) sleep 1 ;;
      *"pong from"*) echo "$out"; return 0 ;;
    esac
  done
  echo "FAIL: no direct tailscale path to $peer: $out" >&2
  exit 1
}

install_headscale() {
  mkdir -p "$HS_DIR/etc" "$HS_DIR/data" "$HS_DIR/run"
  curl -fsSL -o "$HS_DIR/headscale" "https://github.com/juanfont/headscale/releases/download/v${HS_VERSION}/headscale_${HS_VERSION}_linux_arm64"
  echo "${HS_SHA256}  $HS_DIR/headscale" | sha256sum -c - >/dev/null
  chmod +x "$HS_DIR/headscale"
  echo "HEADSCALE-INSTALL: PASS ($("$HS_DIR/headscale" version | head -1))"
}

# Embedded DERP stays enabled so the control plane has a relay region to
# hand out, but nodes reach each other directly over the Lima network
# (checked by ts-wait-direct).
start_headscale() {
  local server_ip=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --server-ip) server_ip="$2"; shift 2 ;;
      *) echo "headscale-start: unknown argument: $1" >&2; exit 1 ;;
    esac
  done
  [ -n "$server_ip" ] || { echo "headscale-start: --server-ip required" >&2; exit 1; }
  cat > "$HS_DIR/etc/config.yaml" <<EOF
server_url: http://${server_ip}:${HS_PORT}
listen_addr: 0.0.0.0:${HS_PORT}
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
grpc_allow_insecure: true
noise:
  private_key_path: ${HS_DIR}/data/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: true
    region_id: 999
    region_code: headscale
    region_name: embedded
    verify_clients: true
    stun_listen_addr: 0.0.0.0:3478
    private_key_path: ${HS_DIR}/data/derp_private.key
    automatically_add_embedded_derp_region: true
    ipv4: ${server_ip}
  urls: []
  paths: []
  auto_update_enabled: false
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: ${HS_DIR}/data/db.sqlite
policy:
  mode: file
  path: ""
dns:
  magic_dns: false
  base_domain: beep.test
  override_local_dns: false
  nameservers:
    global: []
unix_socket: ${HS_DIR}/run/headscale.sock
logtail:
  enabled: false
EOF
  nohup "$HS_DIR/headscale" serve -c "$HS_DIR/etc/config.yaml" >"$HS_DIR/headscale.log" 2>&1 &
  disown
  for _ in $(seq 1 30); do
    curl -fsS -m 2 "http://127.0.0.1:${HS_PORT}/health" >/dev/null 2>&1 && break
    sleep 0.5
  done
  curl -fsS -m 2 "http://127.0.0.1:${HS_PORT}/health" >/dev/null || {
    echo "FAIL: headscale did not become healthy:" >&2
    cat "$HS_DIR/headscale.log" >&2
    exit 1
  }
  "$HS_DIR/headscale" -c "$HS_DIR/etc/config.yaml" users create beep >/dev/null
  echo "HEADSCALE-UP: PASS (listening on ${server_ip}:${HS_PORT})"
}

hs() { "$HS_DIR/headscale" -c "$HS_DIR/etc/config.yaml" "$@"; }

headscale_authkey() {
  hs preauthkeys create -u 1 --reusable -e 2h -o json | jq -r .key
}

# Approves every route the named node advertises (v4 /32 here); headscale
# does not distribute an advertised route until approved.
headscale_approve_routes() {
  local hostname_="$1" routes="$2" id
  id="$(hs nodes list -o json | jq -r --arg h "$hostname_" '.[] | select(.name == $h) | .id')"
  [ -n "$id" ] || { echo "FAIL: headscale has no node named $hostname_" >&2; exit 1; }
  hs nodes approve-routes -i "$id" -r "$routes" >/dev/null
  echo "HEADSCALE-ROUTES: PASS (node $hostname_ id $id approved $routes)"
}

setup_geneve() {
  ip link show "$GENEVE_IFACE" >/dev/null 2>&1 || ip link add "$GENEVE_IFACE" type geneve external
  ip link set "$GENEVE_IFACE" up
}

save_sysctl() { # <name>
  mkdir -p "$SAVE_DIR"
  [ -f "$SAVE_DIR/$1" ] || sysctl -n "$1" > "$SAVE_DIR/$1"
}

setup_backend() {
  local pod_ip=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --pod-ip) pod_ip="$2"; shift 2 ;;
      *) echo "setup-backend: unknown argument: $1" >&2; exit 1 ;;
    esac
  done
  [ -n "$pod_ip" ] || { echo "setup-backend: --pod-ip required" >&2; exit 1; }
  ip addr replace "${pod_ip}/32" dev lo
  save_sysctl net.ipv4.conf.all.rp_filter
  sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
  sysctl -w "net.ipv4.conf.${GENEVE_IFACE}.rp_filter=0" >/dev/null
}

start_loader() {
  local pod_cidr="" node_ip=""
  local fixtures=() uplink_ifaces=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --uplink-iface) uplink_ifaces+=("$2"); shift 2 ;;
      --fixture) fixtures+=("$2"); shift 2 ;;
      --pod-cidr) pod_cidr="$2"; shift 2 ;;
      --node-ip) node_ip="$2"; shift 2 ;;
      *) echo "start-loader: unknown argument: $1" >&2; exit 1 ;;
    esac
  done
  [ "${#uplink_ifaces[@]}" -gt 0 ] || { echo "start-loader: --uplink-iface required" >&2; exit 1; }
  [ "${#fixtures[@]}" -gt 0 ] || { echo "start-loader: at least one --fixture required" >&2; exit 1; }
  [ -n "$pod_cidr" ] && [ -n "$node_ip" ] || { echo "start-loader: --pod-cidr and --node-ip required" >&2; exit 1; }
  pkill -f "$BIN --uplink-iface" 2>/dev/null || true
  rm -rf "$PIN_DIR"
  mkdir -p "$PIN_DIR"
  local args=()
  for u in "${uplink_ifaces[@]}"; do args+=(--uplink-iface "$u"); done
  for f in "${fixtures[@]}"; do args+=(--fixture "$f"); done
  nohup "$BIN" "${args[@]}" --geneve-iface "$GENEVE_IFACE" --pin-dir "$PIN_DIR" \
    --pod-cidr "$pod_cidr" --node-ip "$node_ip" >"$LOADER_LOG" 2>&1 &
  local loader_pid=$!
  disown
  for _ in $(seq 1 20); do
    grep -q "all 3 hooks attached" "$LOADER_LOG" 2>/dev/null && break
    if ! kill -0 "$loader_pid" 2>/dev/null; then
      echo "FAIL: loader exited before attaching:" >&2
      cat "$LOADER_LOG" >&2
      exit 1
    fi
    sleep 0.5
  done
  grep -q "all 3 hooks attached" "$LOADER_LOG" || {
    echo "FAIL: loader never reported all 3 hooks attached within 10s:" >&2
    cat "$LOADER_LOG" >&2
    exit 1
  }
  echo "VERIFIER-ACCEPT: PASS (uplink-iface=${uplink_ifaces[*]})"
}

dump_node_allow_key() {
  bpftool map dump pinned "$PIN_DIR/NODE_ALLOW" -j | jq -r '.[0].key | join(" ")'
}

seed_node_allow() {
  local key_hex=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --key-hex) key_hex="$2"; shift 2 ;;
      *) echo "seed-node-allow: unknown argument: $1" >&2; exit 1 ;;
    esac
  done
  [ -n "$key_hex" ] || { echo "seed-node-allow: --key-hex required" >&2; exit 1; }
  # shellcheck disable=SC2086 # bpftool byte list, meant to split.
  bpftool map update pinned "$PIN_DIR/NODE_ALLOW" key $key_hex value 0x01
  echo "NODE-ALLOW-SEED: PASS (added peer key ${key_hex// /:})"
}

start_backend_responder() {
  local pod_ip="" port="" body_bytes="2"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --pod-ip) pod_ip="$2"; shift 2 ;;
      --port) port="$2"; shift 2 ;;
      --body-bytes) body_bytes="$2"; shift 2 ;;
      *) echo "start-backend-responder: unknown argument: $1" >&2; exit 1 ;;
    esac
  done
  local response_file="/tmp/ts2node-response-${port}.http"
  local backend_log="/tmp/ts2node-backend-${port}.log"
  local body
  if [ "$body_bytes" = "2" ]; then body="OK"; else body="$(head -c "$body_bytes" /dev/zero | tr '\0' 'x')"; fi
  printf 'HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
    "${#body}" "$body" > "$response_file"
  pkill -f "nc -4 -v -l -N ${pod_ip} ${port}\$" 2>/dev/null || true
  sleep 0.3
  nohup nc -4 -v -l -N "$pod_ip" "$port" < "$response_file" > "$backend_log" 2>&1 &
  local nc_pid=$!
  disown
  sleep 0.5
  kill -0 "$nc_pid" 2>/dev/null || {
    echo "FAIL: nc did not stay bound on ${pod_ip}:${port}:" >&2
    cat "$backend_log" >&2
    exit 1
  }
}

# route-attrs <dst> [attr value ...]: rewrites the tailscale-owned table-52
# route to <dst> with extra attributes (mtu/advmss); no attrs restores the
# bare route tailscaled installs.
route_attrs() {
  local dst="$1"; shift
  ip route replace "$dst" dev "$TS_IFACE" table 52 "$@"
  ip route show table 52 | grep -F "${dst%/32}" || true
}

# One-line `key=value` snapshot: FRONT_MISSES slots 0-3, FLOW_TABLE entries,
# kernel reassembly/fragmentation counters, tailscale0 MTU and byte counters.
snap_counters() {
  local slot v
  for slot in 0 1 2 3; do
    v="$(bpftool map dump pinned "$PIN_DIR/FRONT_MISSES" --json 2>/dev/null | jq --argjson slot "$slot" '
      def hexb: ascii_downcase | ltrimstr("0x") | explode | map(if . >= 97 then . - 87 else . - 48 end) | .[0] * 16 + .[1];
      [ .[] | select((.key | if type == "array" then (map(hexb) | .[0]) else . end) == $slot)
        | .values[].value
        | if type == "array" then (map(hexb) | to_entries | map(.value * pow(256; .key)) | add) else . end
      ] | add // 0' 2>/dev/null || echo "?")"
    printf 'front_misses_slot%s=%s ' "$slot" "$v"
  done
  printf 'flow_table_entries=%s ' "$(bpftool map dump pinned "$PIN_DIR/FLOW_TABLE" -j | jq 'length')"
  for k in IpReasmReqds IpReasmOKs IpReasmFails IpFragOKs IpFragFails IpFragCreates; do
    printf '%s=%s ' "$k" "$(nstat -az "$k" 2>/dev/null | awk -v k="$k" '$1 == k {print $2}')"
  done
  printf 'ts_mtu=%s ts_rx=%s ts_tx=%s\n' "$(cat /sys/class/net/$TS_IFACE/mtu)" \
    "$(cat /sys/class/net/$TS_IFACE/statistics/rx_packets)" "$(cat /sys/class/net/$TS_IFACE/statistics/tx_packets)"
}

start_tcpdump() { # <iface> [filter...]
  local iface="$1"; shift
  rm -f "/tmp/ts2node-${iface}.pcap"
  nohup tcpdump -ni "$iface" -s 0 --immediate-mode -U -w "/tmp/ts2node-${iface}.pcap" "$@" >"/tmp/ts2node-tcpdump-${iface}.log" 2>&1 &
  disown
  sleep 0.5
}

stop_tcpdump() { # <iface>
  pkill -f "tcpdump -ni $1 " 2>/dev/null || true
  sleep 0.5
}

# read-pcap <iface> [bpf filter...]: summary of a stopped capture.
read_pcap() {
  local iface="$1"; shift
  tcpdump -nr "/tmp/ts2node-${iface}.pcap" "$@" 2>&1 | head -60 || true
}

# Largest IP datagram (header `length`) in a stopped capture.
pcap_max_ip_len() { # <iface> [bpf filter...]
  local iface="$1"; shift
  tcpdump -nvr "/tmp/ts2node-${iface}.pcap" "$@" 2>/dev/null | grep -E '^[0-9:.]+ IP \(' | grep -oE 'length [0-9]+\)$' | tr -dc '0-9\n' | sort -n | tail -1
}

# Packets tailscaled's ts-input chain has dropped: its trailing
# `-s 100.64.0.0/10 ! -i tailscale0 -j DROP` rule.
ts_input_drops() {
  iptables -nvxL ts-input | awk '$3 == "DROP" {print $1; found = 1} END {if (!found) print 0}'
}

# Lets the decapped client packet through ts-input. beep delivers it locally
# with iif geneve0 and a tailnet (CGNAT) source, which the DROP rule above
# matches.
ts_input_accept() { # <pod-cidr>
  iptables -I ts-input 1 -i "$GENEVE_IFACE" -s 100.64.0.0/10 -d "$1" -m comment --comment "$ROUTE_COMMENT" -j ACCEPT
  echo "TS-INPUT-ACCEPT: added (iif $GENEVE_IFACE, src 100.64.0.0/10, dst $1)"
}

dump_evidence() {
  echo "== ts-input =="; iptables -nvL ts-input 2>&1 || true
  echo "== FRONT_META =="; bpftool map dump pinned "$PIN_DIR/FRONT_META" 2>&1 || true
  echo "== FLOW_TABLE =="; bpftool map dump pinned "$PIN_DIR/FLOW_TABLE" 2>&1 || true
  echo "== FRONT_MISSES =="; bpftool map dump pinned "$PIN_DIR/FRONT_MISSES" 2>&1 || true
  echo "== NODE_ALLOW =="; bpftool map dump pinned "$PIN_DIR/NODE_ALLOW" 2>&1 || true
  echo "== backend logs =="; cat /tmp/ts2node-backend-*.log 2>&1 || true
  echo "== ip rule =="; ip rule 2>&1 || true
  echo "== table 52 =="; ip route show table 52 2>&1 || true
  echo "== link counters =="
  ip -s link show eth0 2>&1 || true
  ip -s link show "$TS_IFACE" 2>&1 || true
  ip -s link show "$GENEVE_IFACE" 2>&1 || true
  echo "== tailscale status =="; ts status 2>&1 || true
  echo "== tailscaled log tail =="; tail -30 /tmp/beep-ts2node-tailscaled.log 2>&1 || true
  echo "== loader log tail =="; tail -30 "$LOADER_LOG" 2>&1 || true
  echo "== nstat =="; nstat -az 2>/dev/null | grep -E 'IpReasm|IpFrag|UdpInErrors|IpInDiscards' || true
}

# Removes everything this rig put on the VM so smoke-wg-2node.sh sees the
# pre-run state: beep, geneve0, pins, tailscale0 + its ip rules/table 52 and
# ts-* chains, the installed binaries and headscale.
cleanup() {
  pkill -f "$BIN --uplink-iface" 2>/dev/null || true
  pkill -f "nc -4 -v -l -N" 2>/dev/null || true
  pkill -f "tcpdump -ni" 2>/dev/null || true
  pkill -f "$HS_DIR/headscale serve" 2>/dev/null || true
  if [ -S "$TS_SOCK" ]; then
    ts down >/dev/null 2>&1 || true
    ts logout >/dev/null 2>&1 || true
  fi
  pkill -x tailscaled 2>/dev/null || true
  sleep 1
  if command -v tailscaled >/dev/null 2>&1; then
    tailscaled --cleanup --socket="$TS_SOCK" >/dev/null 2>&1 || true
  fi
  ip link del "$TS_IFACE" 2>/dev/null || true
  ip link del "$GENEVE_IFACE" 2>/dev/null || true
  while iptables -D OUTPUT -o flannel.1 -p udp --dport "$TS_PORT" -m comment --comment "$ROUTE_COMMENT" -j DROP 2>/dev/null; do :; done
  while iptables -D OUTPUT -o cni0 -p udp --dport "$TS_PORT" -m comment --comment "$ROUTE_COMMENT" -j DROP 2>/dev/null; do :; done
  ip addr del 198.51.100.60/32 dev lo 2>/dev/null || true
  ip addr del 10.96.0.10/32 dev lo 2>/dev/null || true
  ip route flush table 52 2>/dev/null || true
  if [ -d "$SAVE_DIR" ]; then
    local f
    for f in "$SAVE_DIR"/*; do
      [ -e "$f" ] || continue
      sysctl -w "$(basename "$f")=$(cat "$f")" >/dev/null 2>&1 || true
    done
    rm -rf "$SAVE_DIR"
  fi
  rm -rf "$PIN_DIR" "$TS_STATE_DIR" /run/beep-ts "$TS_DL_DIR" "$HS_DIR"
  rm -f /usr/local/bin/tailscale /usr/local/bin/tailscaled
  rm -f /tmp/ts2node-*.pcap /tmp/ts2node-tcpdump-*.log /tmp/ts2node-response*.http /tmp/ts2node-backend*.log \
    "$LOADER_LOG" /tmp/beep-ts2node-tailscaled.log
}

case "$cmd" in
  install-tailscale) install_tailscale ;;
  install-headscale) install_headscale ;;
  headscale-start) start_headscale "$@" ;;
  headscale-authkey) headscale_authkey ;;
  headscale-approve-routes) headscale_approve_routes "$@" ;;
  ts-up) start_tailscaled "$@" ;;
  ts) ts_cli "$@" ;;
  ts-wait-direct) ts_wait_direct "$@" ;;
  setup-geneve) setup_geneve ;;
  setup-backend) setup_backend "$@" ;;
  start-loader) start_loader "$@" ;;
  start-backend-responder) start_backend_responder "$@" ;;
  dump-node-allow-key) dump_node_allow_key ;;
  seed-node-allow) seed_node_allow "$@" ;;
  route-attrs) route_attrs "$@" ;;
  ts-input-drops) ts_input_drops ;;
  ts-input-accept) ts_input_accept "$@" ;;
  snap-counters) snap_counters ;;
  start-tcpdump) start_tcpdump "$@" ;;
  stop-tcpdump) stop_tcpdump "$@" ;;
  read-pcap) read_pcap "$@" ;;
  pcap-max-ip-len) pcap_max_ip_len "$@" ;;
  dump-evidence) dump_evidence ;;
  cleanup) cleanup ;;
  *)
    echo "usage: $0 {install-tailscale|install-headscale|headscale-start|headscale-authkey|headscale-approve-routes|ts-up|ts|ts-wait-direct|setup-geneve|setup-backend|start-loader|start-backend-responder|dump-node-allow-key|seed-node-allow|route-attrs|ts-input-drops|ts-input-accept|snap-counters|start-tcpdump|stop-tcpdump|read-pcap|pcap-max-ip-len|dump-evidence|cleanup} [args...]" >&2
    exit 1
    ;;
esac
