# QUIC connection migration is deferred; keying stays 5-tuple

**Status:** Deferred
**Date:** 2026-12-04

## Context

QUIC connection migration changes the 5-tuple, so `FLOW_TABLE` treats the
packet as a new flow and may re-select a backend. CIDs are chosen by the
backend (RFC 9000 section 7.2), so beep cannot mint them. Analysis:
`docs/design/quic-cid-keying.md`.

## Decision

Defer QUIC connection migration; it is not a v1.0 blocker. beep keeps 5-tuple
keying: no CID parsing, no new map. HTTP/3 traffic is expected eventually.

Settled facts:

- Without a cooperating L7, a port-only NAT rebind survives with
  `sessionAffinity: ClientIP`; an IP change or a different node breaks the
  connection.
- Migration needs an L7 emitting QUIC-LB CIDs. Envoy can (config-only
  `quic_lb` generator); beep would add a CID parser, a `server_id` map and a
  controller registry. Plaintext mode works on the 6.6 floor; encrypted
  (RFC-compliant) mode needs the `bpf_crypto` kfuncs, 6.10+.
- Envoy is too heavy for 1 GiB / 1 vCPU nodes (200-250 MiB sidecars measured).
- A CID-to-flow map is rejected: per-node state, one entry per CID, useless
  when the client lands on another node.

## Reopen trigger

Traefik ships QUIC-LB CID support (traefik PR #14287), or a lightweight
QUIC-LB-capable L7 or our own L7 (`bd show mayor-88n36`) becomes viable.
