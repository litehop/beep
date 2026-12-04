# Release checklist

Cut procedure and versioning policy: [versioning ADR](decisions/versioning.md).

1. **Worth cutting?** A dependency bump alone does not warrant a release
   unless it carries a critical fix; batch it into the next feature/fix
   release.
2. **CI green** on the release commit: `fmt`, `lint-matrix`, `test-matrix`,
   `shell-logic-tests`, `memory-smoke`, and `kernel-smoke` on every kernel.
3. **Rig matrix.** On a clean checkout of the release commit, with the Lima
   VMs free (no other worker on them), run `scripts/release-verify.sh`.
   - Every rig must PASS; a red rig blocks the release until explained.
   - Each rig must prove it tested this commit: k3s rigs print the deployed
     `RC-IMAGE:`, the others `RC-BUILD:`. A rig deploying `:latest` or an
     older commit, or printing nothing, fails the gate.
   - `smoke-k3s-controller.sh --proxy-mode ipvs` is excluded: IPVS is
     unsupported and leaves state that breaks later rigs.
   - `memory-smoke-controller` and `kernel-smoke` run on a Linux host with
     root, KVM and k3s; elsewhere they SKIP and fail the gate.
   - New admission or similar gates must be added to every rig that crosses
     them, or the rig silently stops exercising the path.
4. **One PR** with the CHANGELOG heading rename (`[X] - Unreleased` to
   `[X] - <date>`), the release notes, and the version bump in every
   workspace `Cargo.toml` plus `Cargo.lock`. Never split them.
5. **Cut.** After merge, the operator pushes tag `vX.Y.Z`; `delivery.yaml`
   publishes the image and the GitHub release.
6. **Post-release.** Confirm the `delivery.yaml` run is green, the image
   `docker.io/valerauko/beep-lb:vX.Y.Z` pulls, and the GitHub release body
   matches the CHANGELOG entry.
