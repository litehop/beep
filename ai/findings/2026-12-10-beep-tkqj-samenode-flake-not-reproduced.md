# Same-node tailnet client flake: not reproducible in 47 attempts

Bead: beep-tkqj

Answer: the 1-of-3 same-node failure (TESTB, tailnet client -> front on
node-a -> veth pod on node-a, no Geneve) did not recur in 47 attempts, so no
root cause is established; the evidence leans toward a rig-only transient, not
a dataplane hairpin bug, and the rig now captures what is needed if it recurs.

## Measurement (2026-12-10, 09:00Z-09:47Z, same rig HEAD as PR #420)

- 7 full runs of `scripts/smoke-tailscale-2node.sh` (fresh tailnet, loader and
  veth pod each run). TESTB runs twice per run (stock rules, then with the
  node-b ts-input ACCEPT): 14 cases, 14 PASS (`200 'OK'`).
- 33 standalone same-node iterations against a kept rig (new backend
  responder, new client source port each, pcaps on tailscale0/vpod0/geneve0
  armed per iteration): 33 PASS.
- Failure rate observed: 0/47, versus 1/3 originally. At the original rate the
  chance of 0 failures in 47 is ~1e-8, so the original failure was
  state-dependent, not a steady-state dataplane fault.

## Does the rig use the beep-8uk1 setup for the same-node case?

No, and it does not matter for this case. The nodivert + operator-ACCEPT
setup (N1) and the ts-input ACCEPT workaround are applied on node-b only
(`ts-input-accept`, `ts-netfilter-mode nodivert`, `operator-rules` all target
`$VM_B`). TESTB's traffic never touches node-b; node-a runs stock tailscaled
rules in both the "stock" and "accept" phases. Both phases are therefore the
same configuration on node-a, which fits the original report that the failure
appeared "both on stock rules and with the ts-input workaround" (it is not
related to the 8uk1 drop).

## Why a dataplane bug is unlikely

TESTB path: packet enters node-a `tailscale0` (iif tailscale0, so ts-input
`-s 100.64.0.0/10 ! -i tailscale0 -j DROP` does not match), is DNAT'd to the
veth pod and forwarded through FORWARD/ts-forward; the pod reply returns via
vpod0 and is un-DNAT'd and sent out tailscale0. All of this is deterministic
per flow; 47 flows with distinct source ports exercised the flow-table insert
path each time. The original observation "ts-forward saw only the pod's reply"
means the SYN was forwarded and the pod answered, so loss was on the reply leg
(pod -> tailscale0 -> client) or on the client side, which depends on
tailscaled's WireGuard session, not on beep state.

## Ranked hypotheses (none verified)

1. Rig race on a stale single-shot responder. Backends are `nc -l -N`
   (accepts one connection, then exits) re-armed by `start_backends` using
   `pkill -f` plus a 0.3 s sleep. A second observed rig race supports this
   class: in run 1 (pre-edit rig), TEST2-MTU-1206-RETURN and 1280-RETURN got
   `200 2` where `200 20000` was wanted, i.e. a previous 2-byte responder
   answered instead of the freshly started 20000-byte one. That recurred 0
   times in runs 2-7, so it is also intermittent. A stale or already-consumed
   `nc` on the local pod port would fail a TESTB curl the same way.
2. Tailnet WireGuard path not fully warm for the client -> node-a leg or the
   reverse return (tailscaled configures peers lazily; `warm` pings with 1
   packet and the client leg's return path through a DERP/direct switch can
   lose the first packets of the next flow). The cross-node tests share the
   same legs and passed, but only TESTB failed, and TESTB runs once the
   earlier tests have exercised them, which argues against this.
3. A real same-node reply-path race in beep (e.g. un-DNAT redirect of the pod
   reply before the flow entry is visible). No evidence: FRONT_MISSES stayed 0
   on every passing run and the failure never recurred under 33 back-to-back
   fresh flows.

## What changed in the rig

On a TESTB failure the rig now prints, from node-a: pcaps of tailscale0,
vpod0 and geneve0 for the failed curl, and `iptables-save -c` plus
`nft list ruleset` (per-rule counters) before and after the curl, in addition
to the existing pod/FRONT_META dump. A recurrence will therefore carry the
evidence the review asked for.

## Not done

- The original failing run's logs are not available, so the original failure
  was not compared against anything.
- No fault injection (loss, delayed reply) was attempted.
- The MTU-RETURN responder race is only observed once and not investigated.
