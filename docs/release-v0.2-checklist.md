# v0.2 release checklist

Status: **design and preparation only.** v0.1.0 is published; the v0.2
implementation and `schemas/v0.2` are merged on `main`, but no v0.2 release has
been cut. This checklist is the maintainer's path from the merged code to a
published artifact. It is not a release authorization by itself.

## Current evidence

- `main` contains the v0.2 implementation merge `4cd1d8d` (2026-12-15) and
  `schemas/v0.2`.
- npm has `@agent-federation/pap-verifier@0.1.0`; its dist-tag is `latest`.
  There is no `0.2.0` version.
- Git has the tag `pap-v0.1.0` only, and the GitHub Release `pap-v0.1.0` is
  published with the tarball, `SHA256SUMS`, release notes and conformance
  inputs.
- `package.json` is still `version: 0.1.0`; the v0.1 release notes are the
  published, checksummed evidence.
- The CI workflow checks the build, package smoke, H2 reproducibility and the
  suite. It has no publish or release step.

## Release preparation PR

- [ ] Confirm the v0.2 scope and compatibility statement with the RFC/ODR owner;
  do not describe v0.2 as released before the npm/GitHub release exists.
- [ ] Bump `package.json` to `0.2.0` and update its description to PAP v0.2.
  Keep the CLI, exit-code and report-schema contracts unchanged unless their own
  decision record says otherwise.
- [ ] Update `README.md`: v0.2 behavior, supported schemas, compatibility and the
  exact release status.
- [ ] Decide and record the v0.2 release notes: what changed, what remains
  deferred, and what a `PASS` does **not** prove.
- [ ] Run the full local gate:

  ```bash
  bun install --frozen-lockfile
  bun run typecheck
  bun run lint
  bun run format:check
  bun run h2
  bun run test
  ```

- [ ] Build the release evidence from the candidate commit:

  ```bash
  bun run release:artifacts
  # release/ must contain agent-federation-pap-verifier-0.2.0.tgz, SHA256SUMS,
  # pap-v0.2.0-conformance-inputs.tar.gz, its checksum, the manifest and notes
  ```

- [ ] Verify the evidence before any publication:

  ```bash
  ./scripts/release-verify release/agent-federation-pap-verifier-0.2.0.tgz release/SHA256SUMS
  sha256sum -c release/SHA256SUMS
  ```

- [ ] Install the packed tarball into a fresh prefix and run the CLI under Node
  from outside the checkout; confirm `pap --version` reports `0.2.0` and the
  `implementationDigest` in the release notes.
- [ ] Confirm no file under `dist/`, `src/version.build.ts` or the review
  fixtures was hand-edited.

## Maintainer publication (explicit approval required)

The following steps are the maintainer's, per ODR-PAP-010 §3/§5. An agent must
not run them without a separate, explicit instruction.

- [ ] Create and push the annotated tag `pap-v0.2.0` on the reviewed release
  commit.
- [ ] Create the GitHub Release from that tag and attach the tarball,
  `SHA256SUMS`, conformance archive, conformance checksum, manifest and
  `RELEASE-NOTES.md`.
- [ ] Publish npm:

  ```bash
  npm publish --access public
  ```

- [ ] Verify from a clean environment, with no repository checkout:

  ```bash
  npm view @agent-federation/pap-verifier@0.2.0 version dist.tarball
  npm install --global @agent-federation/pap-verifier@0.2.0
  pap --version
  ```

- [ ] Compare the downloaded tarball with the published `SHA256SUMS`; a mismatch
  is a failed release, not a rebuild.
- [ ] Only after both registries agree, update the README release status and
  publish the release notes.

## What this does not establish

- CI, H2 and the package smoke prove build/package behavior, not that v0.2 is
  the final RFC contract.
- A checksum pins the bytes that were published; it does not by itself make
  cross-platform or cross-version builds reproducible.
- The verifier remains a local verifier: a `PASS` is not a trust, identity or
  authorization verdict.
- No release is created by the existence of this checklist, a version bump, a
  tag candidate or a green CI run.
