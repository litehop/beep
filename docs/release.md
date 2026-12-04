# Release checklist

Cut procedure and versioning policy: [versioning ADR](decisions/versioning.md).

1. **Worth cutting?** A dependency bump alone does not warrant a release
   unless it carries a critical fix; batch it into the next feature/fix
   release.
2. **CI green** on the release commit: `fmt`, `lint-matrix`, `test-matrix`,
   and `shell-logic-tests` (`memory-smoke` and `kernel-smoke` are checked in
   step 3).
3. **Rig matrix.** On a clean checkout of the release commit, with the Lima
   VMs free (no other worker on them), run `scripts/release-verify.sh`.
   - Every rig must PASS; a red rig blocks the release until explained.
   - Each rig must prove it deployed the artifact built from this commit:
     the build prints `RC-BUILD: <sha> <sha256>`, the rig prints the sha256
     of what it deployed (`RC-DEPLOYED:`, hashed on the VM, or inside the
     image for k3s rigs), and the two must match. k3s rigs also print the
     deployed `RC-IMAGE:`. A rig deploying `:latest`, an older commit or a
     different binary, or printing nothing, fails the gate.
   - The matrix includes `smoke-wg-2node.sh --family 6` and
     `smoke-k3s-controller.sh --client-cert-auth`.
     `--proxy-mode ipvs` is excluded: IPVS is unsupported and leaves state
     that breaks later rigs.
   - `memory-smoke-controller` and `kernel-smoke` need Linux, root, KVM and
     k3s, so they are CI-attested: the `memory-smoke` and
     `kernel-smoke (6.6|6.12|latest)` check runs must be `success` on exactly
     the release commit (`gh api`; pending, failed or missing fails).
     `--local-host-rigs` runs them on a Linux host instead.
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
