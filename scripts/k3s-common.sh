#!/usr/bin/env bash
# Shared k3s-on-Lima bring-up/controller-deploy/teardown boilerplate, sourced
# (not executed) by scripts/smoke-k3s-controller.sh, scripts/e2e-lb-k3s.sh,
# and scripts/e2e-lb-bidirectional-k3s.sh -- same convention as
# scripts/controller-rss.sh. Every function below assumes the caller has
# already defined SCRIPT_DIR and VM_A before sourcing this file (kube() runs
# kubectl against $VM_A, the only node with a local apiserver).

kube() { # kube <args...> -- runs k3s kubectl as root on $VM_A (the only node with a local apiserver)
  limactl shell "$VM_A" -- sudo k3s kubectl "$@"
}

eth0_ip() { # eth0_ip <vm> -- this VM's real underlay address
  limactl shell "$1" -- bash -c "ip -4 -o addr show eth0 | awk '{print \$4}' | cut -d/ -f1"
}

# Static LAN-side v6 ULA for beep-node-a/beep-node-b/beep-client's real eth0
# NIC, fd00:beef:98::/64 -- the SAME prefix and host suffixes
# scripts/smoke-wg-2node.sh's --family 6 mode already assigns to vm-b/
# vm-client (its LAN_ULA_B/LAN_ULA_CLIENT) so the two rigs never fight over
# conflicting addresses on the same physical VM. Lima's user-v2 switch
# forwards v6 unicast between VMs (confirmed live) but never hands out a
# routable address of its own (no RA/DHCPv6 -- bd memories
# lima-ipv6-reconciled-with-u7s), hence the static assignment.
K3S_LAN_ULA_A="fd00:beef:98::3"
K3S_LAN_ULA_B="fd00:beef:98::4"
K3S_LAN_ULA_CLIENT="fd00:beef:98::14"

k3s_seed_lan_v6() { # k3s_seed_lan_v6 <vm> <addr> [<vm> <addr> ...] -- idempotently assigns each vm its own /64 ULA on eth0, then seeds a full-mesh of static "ip -6 neigh" entries between every pair. Needed because Lima's usermode switch drops the multicast NDP that would otherwise resolve neighbors automatically (same gap smoke-wg-2node.sh's --family 6 mode works around for its own vm-b/vm-client pair).
  local vms=() addrs=() macs=() i j
  while [ "$#" -gt 0 ]; do
    vms+=("$1")
    addrs+=("$2")
    shift 2
  done
  for i in "${!vms[@]}"; do
    # A freshly booted VM runs a catch-up unattended-upgrade that restarts
    # systemd-networkd, which drops the static ULA, its on-link route and the
    # permanent neighbors seeded below -- mid-rig and unrecoverably.
    limactl shell "${vms[$i]}" -- sudo systemctl mask --now apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service
    limactl shell "${vms[$i]}" -- sudo ip -6 addr replace "${addrs[$i]}/64" dev eth0
    macs[$i]="$(limactl shell "${vms[$i]}" -- cat /sys/class/net/eth0/address)"
  done
  for i in "${!vms[@]}"; do
    for j in "${!vms[@]}"; do
      [ "$i" = "$j" ] && continue
      limactl shell "${vms[$i]}" -- sudo ip -6 neigh replace "${addrs[$j]}" lladdr "${macs[$j]}" dev eth0 nud permanent
    done
  done
}

k3s_bring_up_cluster() { # k3s_bring_up_cluster <vm-a> <vm-b> <vm-client> [proxy-mode] [dual-stack: 0|1] [v6-only: 0|1] -- brings up the k3s server/agent pair (scripts/k3s-up.sh) and starts the client VM if it isn't already running; proxy-mode forwards to k3s-up.sh --proxy-mode (default iptables, matching k3s-up.sh's own default) so a caller can drive an IPVS-mode cluster without k3s-up.sh's own default silently resetting it back to iptables on the next invocation. dual-stack forwards to k3s-up.sh --dual-stack.
  local vm_a="$1" vm_b="$2" vm_client="$3" proxy_mode="${4:-iptables}" dual_stack="${5:-0}" v6_only="${6:-0}"
  # A plain string, not an array: an empty bash array's "${arr[@]}" expansion
  # is an unbound-variable error under `set -u` on bash < 4.4 (macOS's
  # default /bin/bash is 3.2) -- confirmed live (smoke-k3s-controller.sh's
  # `set -euo pipefail` tripped on exactly this).
  local dual_stack_arg=""
  if [ "$dual_stack" = "1" ] && [ "$v6_only" = "1" ]; then
    echo "FAIL: dual-stack and v6-only are mutually exclusive" >&2
    return 1
  fi
  [ "$dual_stack" = "1" ] && dual_stack_arg="--dual-stack"
  [ "$v6_only" = "1" ] && dual_stack_arg="--v6-only"
  "$SCRIPT_DIR/k3s-up.sh" --vm-a "$vm_a" --vm-b "$vm_b" --proxy-mode "$proxy_mode" $dual_stack_arg
  if ! limactl list --format '{{.Name}}\t{{.Status}}' 2>/dev/null | grep -qE "^${vm_client}[[:space:]]+Running"; then
    limactl start "$vm_client"
  fi
}

k3s_is_ipv4() { # k3s_is_ipv4 <token> -- strict dotted quad: four octets 0-255, no leading zeros
  local o
  [[ "$1" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
  local IFS=.
  for o in $1; do
    [ "$o" -le 255 ] || return 1
    [ "${#o}" -eq 1 ] || [ "${o:0:1}" != "0" ] || return 1
  done
}

k3s_is_ipv6() { # k3s_is_ipv6 <token> -- strict v6 literal: hex groups of 1-4 digits, 8 groups or fewer with exactly one "::", optional trailing embedded v4; no brackets, ports or zones
  local t="$1" head tail g groups=0 v4_tail
  [[ "$t" =~ ^[0-9A-Fa-f:.]+$ ]] && [[ "$t" == *:* ]] || return 1
  [[ "$t" == *:::* ]] && return 1
  if [[ "$t" == *.* ]]; then
    v4_tail="${t##*:}"
    k3s_is_ipv4 "$v4_tail" || return 1
    t="${t%"$v4_tail"}0:0"
  fi
  if [[ "$t" == *::* ]]; then
    head="${t%%::*}"
    tail="${t#*::}"
    [[ "$tail" == *::* ]] && return 1
    [[ "$head" == :* || "$head" == *: || "$tail" == :* || "$tail" == *: ]] && return 1
  else
    [[ "$t" == :* || "$t" == *: ]] && return 1
    head="$t"
    tail=""
  fi
  for g in ${head//:/ } ${tail//:/ }; do
    [[ "$g" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
    groups=$((groups + 1))
  done
  if [[ "$t" == *::* ]]; then
    [ "$groups" -le 7 ]
  else
    [ "$groups" -eq 8 ]
  fi
}

k3s_confirm_reinstall() { # k3s_confirm_reinstall <first-decision> <second-decision> -- a wipe needs two consecutive reads that both say reinstall; disagreement (e.g. a node still registering its second InternalIP) is unreadable, so a transient partial list never destroys a healthy cluster. Agreeing keep/unreadable pass through.
  if [ "$1" = "$2" ]; then echo "$1"; else echo unreadable; fi
}

k3s_reinstall_decision() { # k3s_reinstall_decision <dual-stack: 0|1> <v6-only: 0|1> <k3s-installed: 0|1> <read-ok: 0|1> <internal-ips> -- prints keep, reinstall, or unreadable. A reinstall wipes the cluster, so it needs a positive read of the node's InternalIPs in which EVERY whitespace-separated token is a strict IP literal: a failed, empty, or error-text answer (even one with dots/colons, e.g. 'error: 127.0.0.1:6443' with exit 0) is unreadable, never "not shaped as requested". A plain call keeps a dual-stack cluster but cannot use a v6-only one (the agent joins over v4).
  local dual="$1" v6_only="$2" installed="$3" read_ok="$4" ips="$5" have_v4=0 have_v6=0 tok any=0 bad=0
  [ "$installed" = "1" ] || { echo keep; return 0; }
  for tok in $ips; do
    any=1
    if k3s_is_ipv4 "$tok"; then have_v4=1
    elif k3s_is_ipv6 "$tok"; then have_v6=1
    else bad=1
    fi
  done
  if [ "$read_ok" != "1" ] || [ "$any" = "0" ] || [ "$bad" = "1" ]; then
    echo unreadable
  elif [ "$v6_only" = "1" ]; then
    { [ "$have_v6" = "1" ] && [ "$have_v4" = "0" ]; } && echo keep || echo reinstall
  elif [ "$dual" = "1" ]; then
    { [ "$have_v6" = "1" ] && [ "$have_v4" = "1" ]; } && echo keep || echo reinstall
  elif [ "$have_v6" = "1" ] && [ "$have_v4" = "0" ]; then
    echo reinstall
  else
    echo keep
  fi
}

k3s_canon_ip() { # k3s_canon_ip <address> -- prints the address lower-cased with an IPv6 "::" expanded to eight 4-digit groups, so "FD00:BEEF:98::3" and "fd00:beef:0098:0:0:0:0:3" compare equal. IPv4 and v4-embedded v6 are only lower-cased. bash 3.2 safe (no ${var,,}).
  local ip head tail n g out="" IFS=:
  local -a hg tg
  ip="$(printf '%s' "$1" | tr 'A-F' 'a-f')"
  case "$ip" in *:*.*|*.*) echo "$ip"; return 0 ;; *:*) ;; *) echo "$ip"; return 0 ;; esac
  case "$ip" in
    *::*) head="${ip%%::*}" tail="${ip#*::}" ;;
    *) head="$ip" tail="" ;;
  esac
  read -ra hg <<<"$head"
  read -ra tg <<<"$tail"
  n=0
  case "$ip" in *::*) n=$((8 - ${#hg[@]} - ${#tg[@]})) ;; esac
  for g in ${hg[@]+"${hg[@]}"}; do out="$out$(printf '%04x' "0x$g"):"; done
  while [ "$n" -gt 0 ]; do out="${out}0000:"; n=$((n - 1)); done
  for g in ${tg[@]+"${tg[@]}"}; do out="$out$(printf '%04x' "0x$g"):"; done
  echo "${out%:}"
}

k3s_unit_missing_node_ip() { # k3s_unit_missing_node_ip <systemd-unit-text> <local-addresses> -- prints the first --node-ip address in the unit that is not among the whitespace-separated local addresses, nothing if all are present or the unit pins none. k3s cannot start with a node-ip the host does not own, so a hit is positive proof of a stale install (unlike an unreadable node, which may just be starting).
  local unit="$1" locals="" arg ip
  for ip in $2; do locals="$locals $(k3s_canon_ip "$ip")"; done
  locals="$locals "
  for arg in $(printf '%s\n' "$unit" | grep -o -- '--node-ip=[0-9A-Fa-f:.,]*' || true); do
    for ip in $(echo "${arg#--node-ip=}" | tr ',' ' '); do
      case "$locals" in
        *" $(k3s_canon_ip "$ip") "*) ;;
        *) echo "$ip"; return 0 ;;
      esac
    done
  done
}

k3s_stale_node_ip() { # k3s_stale_node_ip <vm> <k3s|k3s-agent> -- prints "<ip>" when that VM's installed k3s unit is pinned to a node-ip the VM does not hold (see k3s_unit_missing_node_ip); nothing otherwise, including when the unit or the probe is unavailable, so an unknown never triggers a reset.
  local unit locals
  unit="$(limactl shell "$1" -- cat "/etc/systemd/system/$2.service" 2>/dev/null)" || return 0
  locals="$(limactl shell "$1" -- bash -c "ip -o addr show | awk '{print \$4}' | cut -d/ -f1" 2>/dev/null)" || return 0
  [ -n "$locals" ] || return 0
  k3s_unit_missing_node_ip "$unit" "$locals"
}

k3s_sa_token_scope() { # k3s_sa_token_scope <default|client-cert> <pod-json> -- prints "scoped" when the ServiceAccount token reaches exactly the right containers, else "init=<names> containers=<names>" naming who holds it. A holder is any container mounting a volume with a serviceAccountToken source, so the kubelet's auto-injected kube-api-access volume counts. default: only servicelb-controller (never the privileged node-prep initContainer); client-cert: nobody.
  local mode="$1" pod_json="$2"
  jq -r --arg mode "$mode" '
    [.spec.volumes[]? | select(any(.projected.sources[]?; has("serviceAccountToken"))) | .name] as $tv
    | def holders(cs): [cs[]? | select(any(.volumeMounts[]?; .name as $n | ($tv | index($n)) != null)) | .name] | join(",");
    holders(.spec.initContainers) as $init
    | holders(.spec.containers) as $ctr
    | (if $mode == "client-cert" then "" else "servicelb-controller" end) as $want
    | if $init == "" and $ctr == $want then "scoped" else "init=\($init) containers=\($ctr)" end
  ' <<<"$pod_json"
}

k3s_export_admin_kubeconfig() { # k3s_export_admin_kubeconfig <vm-a> <ip-a> -- writes vm-a's own admin kubeconfig, its 127.0.0.1 server rewritten to vm-a's real address, to /tmp/beep-admin-kubeconfig on vm-a for the caller to copy to a client VM and then remove. Test clients only: the controller authenticates as its own ServiceAccount.
  local vm_a="$1" ip_a="$2"
  limactl shell "$vm_a" -- sudo bash -c "
  sed 's#server: https://\(127.0.0.1\|\[::1\]\):6443#server: https://${ip_a}:6443#' /etc/rancher/k3s/k3s.yaml > /tmp/beep-admin-kubeconfig
  grep -qF 'server: https://${ip_a}:6443' /tmp/beep-admin-kubeconfig || { echo 'FAIL: kubeconfig server was not rewritten to ${ip_a}' >&2; exit 1; }
"
}

CLIENT_CERT_KUBECONFIG_SECRET="beep-controller-kubeconfig"

k3s_provision_client_cert_auth() { # k3s_provision_client_cert_auth <vm-a> <ip-a> <repo-root> -- follows deploy/README.md's Authentication section end to end: a CSR-minted client cert for CN=beep-controller, bound to the rbac.yaml roles, a 4-field kubeconfig shipped as a Secret, then applies the deploy/overlays/client-cert kustomize overlay (what users apply, rendered with the host's kubectl and the DaemonSet's live image kept). That overlay also turns the ServiceAccount token off so it cannot mask a broken cert path. The overlay hardcodes the Secret name CLIENT_CERT_KUBECONFIG_SECRET.
  local vm_a="$1" ip_a="$2" repo_root="$3"
  limactl shell "$vm_a" -- sudo bash -c "
  set -euo pipefail
  d=\$(mktemp -d)
  trap 'rm -rf \$d' EXIT
  cd \$d
  openssl req -new -newkey rsa:2048 -nodes -keyout beep-controller.key -out beep-controller.csr -subj '/CN=beep-controller' 2>/dev/null
  k3s kubectl delete csr beep-controller --ignore-not-found >/dev/null
  k3s kubectl apply -f - <<CSR
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: beep-controller
spec:
  request: \$(base64 < beep-controller.csr | tr -d '\n')
  signerName: kubernetes.io/kube-apiserver-client
  usages: [\"client auth\"]
CSR
  k3s kubectl certificate approve beep-controller
  crt=''
  for _ in \$(seq 1 30); do
    crt=\$(k3s kubectl get csr beep-controller -o jsonpath='{.status.certificate}')
    [ -n \"\$crt\" ] && break
    sleep 1
  done
  [ -n \"\$crt\" ] || { echo 'FAIL: CSR beep-controller was never issued' >&2; exit 1; }
  base64 -d <<<\"\$crt\" > beep-controller.crt
  k3s kubectl create clusterrolebinding beep-controller-csr --clusterrole=servicelb-controller --user=beep-controller
  k3s kubectl create rolebinding beep-controller-csr-flow-hash-seed -n kube-system --role=servicelb-controller-flow-hash-seed --user=beep-controller
  k3s kubectl create rolebinding beep-controller-csr-node-lease -n beep-leases --role=servicelb-controller-node-lease --user=beep-controller
  k3s kubectl config set-cluster beep --server=https://${ip_a}:6443 --certificate-authority=/var/lib/rancher/k3s/server/tls/server-ca.crt --embed-certs --kubeconfig=beep-controller.kubeconfig >/dev/null
  k3s kubectl config set-credentials beep-controller --client-certificate=beep-controller.crt --client-key=beep-controller.key --embed-certs --kubeconfig=beep-controller.kubeconfig >/dev/null
  k3s kubectl config set-context beep-controller --cluster=beep --user=beep-controller --kubeconfig=beep-controller.kubeconfig >/dev/null
  k3s kubectl config use-context beep-controller --kubeconfig=beep-controller.kubeconfig >/dev/null
  k3s kubectl create secret generic $CLIENT_CERT_KUBECONFIG_SECRET -n kube-system --from-file=kubeconfig=beep-controller.kubeconfig --dry-run=client -o yaml | k3s kubectl apply -f -
"
  local live_image
  live_image=$(kube -n kube-system get daemonset servicelb-controller \
    -o jsonpath='{.spec.template.spec.containers[0].image}')
  kubectl kustomize "$repo_root/deploy/overlays/client-cert" \
    | sed "s#docker.io/valerauko/beep-lb:latest#${live_image}#" \
    | kube apply -f - >/dev/null
  kube -n kube-system rollout status daemonset/servicelb-controller --timeout=120s
}

k3s_teardown_client_cert_auth() { # k3s_teardown_client_cert_auth -- removes what k3s_provision_client_cert_auth created, via the caller's kube()
  kube delete csr beep-controller --ignore-not-found >/dev/null 2>&1 || true
  kube delete clusterrolebinding beep-controller-csr --ignore-not-found >/dev/null 2>&1 || true
  kube -n kube-system delete rolebinding beep-controller-csr-flow-hash-seed --ignore-not-found >/dev/null 2>&1 || true
  kube -n beep-leases delete rolebinding beep-controller-csr-node-lease --ignore-not-found >/dev/null 2>&1 || true
  kube -n kube-system delete secret "$CLIENT_CERT_KUBECONFIG_SECRET" --ignore-not-found >/dev/null 2>&1 || true
}

k3s_arch_targets() { # k3s_arch_targets <uname -m> -- prints "<zigbuild-target> <docker/go arch>" for a node architecture, returns 1 for an unsupported one. The target is glibc-pinned like .github/workflows/delivery.yaml's release build.
  case "$1" in
    aarch64) echo "aarch64-unknown-linux-gnu.2.36 arm64" ;;
    x86_64) echo "x86_64-unknown-linux-gnu.2.36 amd64" ;;
    *) return 1 ;;
  esac
}

k3s_print_image_binary_hash() { # k3s_print_image_binary_hash <image> <goarch> -- prints `RC-DEPLOYED: <sha256>` of beep-controller as baked into the built image, the exact bytes that are then saved and imported into the nodes
  local cid hash
  cid="$(docker create --platform "linux/$2" "$1")" || return 1
  hash="$(docker cp "$cid":/usr/local/bin/beep-controller - | tar -xO | "$SCRIPT_DIR/rc-sha256.sh")"
  docker rm "$cid" >/dev/null
  [ -n "$hash" ] || return 1
  echo "RC-DEPLOYED: $hash"
}

k3s_build_load_image() { # k3s_build_load_image <repo-root> <vm-a> <vm-b> -- cross-builds beep-controller, builds docker.io/valerauko/beep-lb:<HEAD sha> and imports it into both nodes' containerd (never pulled: the registry's :latest may predate the commit under test); sets IMAGE as a side effect, so pass it to k3s_deploy_controller_daemonset, and pair it with k3s_cleanup_image on exit
  local repo_root="$1" vm_a="$2" vm_b="$3" sha node_arch targets rust_target goarch tmpdir vm
  sha="$(git -C "$repo_root" rev-parse HEAD)"
  IMAGE="docker.io/valerauko/beep-lb:${sha}"
  node_arch="$(limactl shell "$vm_a" -- uname -m)"
  [ "$(limactl shell "$vm_b" -- uname -m)" = "$node_arch" ] || { echo "FAIL: $vm_a and $vm_b report different architectures" >&2; return 1; }
  targets="$(k3s_arch_targets "$node_arch")" || { echo "FAIL: unsupported node architecture '$node_arch' (want aarch64 or x86_64)" >&2; return 1; }
  rust_target="${targets% *}"
  goarch="${targets#* }"
  ( cd "$repo_root" && "$repo_root/scripts/cargo-zigbuild.sh" --release -p beep-controller --target "$rust_target" ) || return 1
  mkdir -p "$repo_root/dist/linux/$goarch"
  cp "$repo_root/target/${rust_target%%.*}/release/beep-controller" "$repo_root/dist/linux/$goarch/beep-controller" || return 1
  docker buildx build --platform "linux/$goarch" -t "$IMAGE" --load "$repo_root" >/dev/null || return 1
  k3s_print_image_binary_hash "$IMAGE" "$goarch" || return 1
  tmpdir="$(mktemp -d)"
  docker save "$IMAGE" -o "$tmpdir/beep-lb.tar" || { rm -rf "$tmpdir"; return 1; }
  for vm in "$vm_a" "$vm_b"; do
    limactl copy "$tmpdir/beep-lb.tar" "$vm":/tmp/beep-lb.tar \
      && limactl shell "$vm" -- sudo k3s ctr images import /tmp/beep-lb.tar >/dev/null \
      && limactl shell "$vm" -- rm -f /tmp/beep-lb.tar \
      || { echo "FAIL: could not load $IMAGE into $vm's containerd" >&2; rm -rf "$tmpdir"; return 1; }
  done
  rm -rf "$tmpdir"
}

k3s_cleanup_image() { # k3s_cleanup_image <repo-root> -- removes what k3s_build_load_image left on the host: the sha-tagged image and the dist/linux staging dir (otherwise every run of a different commit leaves one behind)
  [ -z "${IMAGE:-}" ] || docker rmi "$IMAGE" >/dev/null 2>&1 || true
  rm -rf "$1/dist/linux"
}

k3s_deploy_controller_daemonset() { # k3s_deploy_controller_daemonset <repo-root> [image] -- applies deploy/base/{rbac,daemonset}.yaml via the caller's kube(), waits for the rollout, and requires zero container restarts after a 10s settle; sets CONTROLLER_SELECTOR as a side effect, returns 1 on any failure. image, if given, overrides deploy/base/daemonset.yaml's hardcoded docker.io/valerauko/beep-lb:latest -- e.g. scripts/smoke-k3s-controller.sh pins the commit-under-test's :sha so this gate tests that build, not whatever :latest currently resolves to.
  local repo_root="$1" image="${2:-}"
  # A run aborted mid-leg (or a dead host) leaves the DaemonSet OnDelete with a
  # leg nodeSelector, and a reused cluster would keep it: `rollout status`
  # then refuses ("only available for RollingUpdate strategy type"). Start
  # from no DaemonSet so the apply below always recreates the stock one.
  kube -n kube-system delete daemonset servicelb-controller --ignore-not-found --timeout=120s || return 1
  kube apply -f - < "$repo_root/deploy/base/rbac.yaml"
  kube apply -f - < "$repo_root/deploy/base/configmap.yaml"
  controller_deploy_failed=0
  if [ -n "$image" ]; then
    sed "s#docker.io/valerauko/beep-lb:latest#${image}#" "$repo_root/deploy/base/daemonset.yaml" | kube apply -f -
    # If deploy/base/daemonset.yaml's hardcoded image line ever drifts from this
    # sed's match pattern, the sed silently no-ops and the rig deploys
    # whatever :latest resolves to -- recreating the exact stale-image
    # regression this image override exists to prevent. Read the deployed
    # DaemonSet's image back (same pattern as CONTROLLER_SELECTOR below)
    # and fail loud if it isn't the override we asked for. Fold into
    # controller_deploy_failed rather than returning early: an early return
    # here would skip the CONTROLLER_SELECTOR assignment below, and the
    # caller's FAIL branch (dump_evidence) reads that under `set -u`.
    deployed_image=$(kube -n kube-system get daemonset servicelb-controller \
      -o jsonpath='{.spec.template.spec.containers[0].image}')
    if [ "$deployed_image" != "$image" ]; then
      echo "FAIL: image override did not apply -- deployed image is '$deployed_image', expected '$image' (deploy/base/daemonset.yaml's hardcoded image line may have drifted from k3s_deploy_controller_daemonset's sed pattern)" >&2
      controller_deploy_failed=1
    else
      echo "RC-IMAGE: $deployed_image"
    fi
  else
    kube apply -f - < "$repo_root/deploy/base/daemonset.yaml"
  fi
  if ! kube -n kube-system rollout status daemonset/servicelb-controller --timeout=90s; then
    controller_deploy_failed=1
  fi
  # Read the pod selector back from the DaemonSet itself, rather than
  # hardcoding a copy of `deploy/base/daemonset.yaml`'s labels here: a hardcoded
  # literal that drifts from the manifest matches zero pods, leaving
  # `controller_deploy_failed` unchanged instead of failing -- a silent
  # no-op, not a caught error.
  CONTROLLER_SELECTOR=$(kube -n kube-system get daemonset servicelb-controller \
    -o json | jq -r '.spec.selector.matchLabels | to_entries | map("\(.key)=\(.value)") | join(",")')
  k3s_assert_controller_settled || controller_deploy_failed=1
  return "$controller_deploy_failed"
}

k3s_assert_controller_settled() { # k3s_assert_controller_settled -- after a rollout, sleeps 10s then requires zero container restarts on every pod matching $CONTROLLER_SELECTOR (set by k3s_deploy_controller_daemonset); returns 1 otherwise
  # `rollout status` alone is not sufficient evidence: a container with no
  # readiness/liveness probe (this one has neither) reports Ready as soon as
  # it *starts*, even if it exits non-zero moments later -- `rollout status`
  # can observe that brief window and report success just before the pod
  # enters CrashLoopBackOff (confirmed: this exact false-positive happened
  # while diagnosing the AppArmor/bpffs blocker). Settle, then require zero
  # restarts.
  local restarts c rc=0
  sleep 10
  restarts=$(kube -n kube-system get pods -l "$CONTROLLER_SELECTOR" \
    -o jsonpath='{.items[*].status.containerStatuses[0].restartCount}' 2>/dev/null || echo "")
  for c in $restarts; do
    [ "$c" = "0" ] || rc=1
  done
  return "$rc"
}

k3s_teardown_controller() { # k3s_teardown_controller <repo-root> -- deletes the controller DaemonSet/RBAC/ConfigMap via the caller's kube(); `-f -` (stdin), not a host path -- kube() runs kubectl on a remote VM with no access to this process's own $REPO_ROOT
  local repo_root="$1"
  kube delete -f - --ignore-not-found < "$repo_root/deploy/base/daemonset.yaml" >/dev/null 2>&1 || true
  kube delete -f - --ignore-not-found < "$repo_root/deploy/base/rbac.yaml" >/dev/null 2>&1 || true
  kube delete -f - --ignore-not-found < "$repo_root/deploy/base/configmap.yaml" >/dev/null 2>&1 || true
}

kill_tree() { # kill_tree <pid> -- SIGKILL a process and all its descendants (killing only the subshell would orphan the wedged limactl/ssh child)
  local child
  # Freeze first: a fork-looping process would otherwise spawn children after the pgrep snapshot below and escape the kill.
  kill -STOP "$1" 2>/dev/null || true
  for child in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$child"; done
  kill -9 "$1" 2>/dev/null || true
}

bounded_run() { # bounded_run <seconds> <cmd...> -- runs cmd with the caller's stdout/stderr; exit status is cmd's, or 124 after SIGKILLing its whole process tree once <seconds> elapse. A loaded node's SSH session can wedge indefinitely, which would otherwise hang the whole gate instead of failing loud (macOS has no `timeout` builtin, so this polls a backgrounded call).
  local limit="$1" waited=0 bg_pid
  shift
  "$@" &
  bg_pid=$!
  while kill -0 "$bg_pid" 2>/dev/null && [ "$waited" -lt "$limit" ]; do
    sleep 1
    waited=$((waited + 1))
  done
  if kill -0 "$bg_pid" 2>/dev/null; then
    kill_tree "$bg_pid"
    wait "$bg_pid" 2>/dev/null || true
    return 124
  fi
  wait "$bg_pid"
}

host_port() { # host_port <addr> <port> -- addr:port, bracketing IPv6 literals (URL authority and the backend's RemoteAddr both use this form); an already-bracketed addr is left alone
  case "$1" in
    \[*) echo "$1:$2" ;;
    *:*) echo "[$1]:$2" ;;
    *) echo "$1:$2" ;;
  esac
}

k3s_ev() { # k3s_ev <limit> <label> <cmd...> -- bounded_run with stderr folded into stdout; a timeout prints a loud EVIDENCE TIMEOUT line and returns 0 so the dump continues
  local limit="$1" label="$2" rc=0
  shift 2
  bounded_run "$limit" "$@" 2>&1 || rc=$?
  [ "$rc" -ne 124 ] || echo "EVIDENCE TIMEOUT: '$label' did not complete within ${limit}s (node wedged?)"
}

k3s_dump_evidence() { # k3s_dump_evidence <vm-a> <vm-b> <pin-dir> -- on any FAIL path: bpftool dumps of FRONT_META/FRONT_ENDPOINTS/POD_TARGETS/FLOW_TABLE, eth0/geneve0 link stats and dmesg tail on both nodes, then the controller pod's describe (Events, e.g. scheduling/OOM/image-pull) and current+previous logs via the caller's kube() and CONTROLLER_SELECTOR. Every call is bounded to ${BEEP_SMOKE_EVIDENCE_TIMEOUT:-20}s; a call that times out prints a loud EVIDENCE TIMEOUT line and the dump continues, so a wedged node yields partial evidence rather than a hang.
  local vm_a="$1" vm_b="$2" pin_dir="$3" limit="${BEEP_SMOKE_EVIDENCE_TIMEOUT:-20}" vm m
  for vm in "$vm_a" "$vm_b"; do
    echo "---- $vm evidence ----"
    for m in FRONT_META FRONT_ENDPOINTS POD_TARGETS FLOW_TABLE; do
      echo "== bpftool map dump: $m =="
      k3s_ev "$limit" "$vm bpftool $m" limactl shell "$vm" -- sudo bpftool map dump pinned "$pin_dir/$m"
    done
    echo "== ip -s link (eth0, geneve0) =="
    k3s_ev "$limit" "$vm eth0 stats" limactl shell "$vm" -- ip -s link show eth0
    k3s_ev "$limit" "$vm geneve0 stats" limactl shell "$vm" -- ip -s link show geneve0
    echo "== dmesg (tail) =="
    k3s_ev "$limit" "$vm dmesg" limactl shell "$vm" -- bash -c 'sudo dmesg | tail -30'
  done
  echo "---- controller pod describe (events) ----"
  k3s_ev "$limit" "controller describe" kube -n kube-system describe pods -l "$CONTROLLER_SELECTOR"
  echo "---- controller pod logs (current + previous, i.e. pre-crash) ----"
  k3s_ev "$limit" "controller logs" kube -n kube-system logs -l "$CONTROLLER_SELECTOR" --all-containers --tail=100
  k3s_ev "$limit" "controller previous logs" kube -n kube-system logs -l "$CONTROLLER_SELECTOR" --all-containers --tail=100 --previous
}

k3s_hold_connection() { # k3s_hold_connection <client-vm> <addr> <port> <secs> -- opens one HTTP/1.1 keep-alive connection from the client VM and holds it open for <secs>; run it in the background. A closed connection's row is only marked closed and swept later, so asserting that a live flow has a row needs an open one.
  limactl shell "$1" -- bash -c "exec 3<>/dev/tcp/$2/$3 && printf 'GET / HTTP/1.1\r\nHost: x\r\n\r\n' >&3 && sleep $4"
}
