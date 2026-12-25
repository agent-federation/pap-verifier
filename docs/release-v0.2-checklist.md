# v0.2 release checklist

Status: **published (2026-12-25).** The v0.2 implementation and `schemas/v0.2`
are on `main`; the `0.2.0` release was tagged, opened as a GitHub Release and
published to npm. The evidence below records the maintainer action.

## Current evidence

- `main` contains the v0.2 implementation merge `4cd1d8d` (2026-12-15) and
  `schemas/v0.2`; ODR-PAP-011 (contract-builder `88a91f43`) ratified the v0.2
  delta and compatibility statement on 2026-12-25.
- The release-preparation PR sets `package.json` and `VERIFIER_VERSION` to
  `0.2.0`, prints `papVersion support: 0.1, 0.2` with
  `reportVersion support: 0.1` unchanged, updates README/description/schema
  title/release notes, and keeps the v0.1 schemas unchanged.
- The candidate released closure is measured by H2 on Bun `1.4.2`: label
  `REPRODUCIBLE_BYTE_IDENTICAL`, recorded source commit
  `de0efa1552af033d706439c4d18456700aff2147`, `implementationDigest`
  `sha256:5b839bf17a0fe008b6caea637476a6e9229a84219389353c40433e3f3ddcb49d`,
  packed tarball SHA-256
  `20191b0974c0971f9d7c2e4147f7e22d0ad5622425249b439fb3a5122d969bfe`.
  See [`h2-evidence.json`](./h2-evidence.json) and
  [`h2-reproducibility.md`](./h2-reproducibility.md).
- npm has `@agent-federation/pap-verifier@0.2.0`; Git has the annotated tag
  `pap-v0.2.0` on `e927bc5` and the `pap-v0.2.0` GitHub Release with the tarball,
  `SHA256SUMS`, conformance inputs and `RELEASE-NOTES.md`.
- `.github/workflows/ci.yml` checks the build, package smoke, H2 reproducibility
  and the suite; it has no publish or release step.

## Release preparation PR

- [x] Confirm the v0.2 scope and compatibility statement with the RFC/ODR owner
  (ODR-PAP-011); do not describe v0.2 as released before the npm/GitHub release
  exists.
- [x] Bump `package.json` to `0.2.0` and update its description to PAP v0.2.
  Keep the CLI, exit-code and report-schema contracts unchanged unless their own
  decision record says otherwise.
- [x] Update `README.md`: v0.2 behavior, supported schemas, compatibility and the
  exact release status.
- [x] Decide and record the v0.2 release notes: what changed, what remains
  deferred, and what a `PASS` does **not** prove. The notes template carries the
  H2 label, measured commit and pinned Bun version; `0.1.0` is not retroactively
  covered.
- [x] Run the full local gate on the final head:

  ```bash
  bun install --frozen-lockfile
  bun run typecheck
  bun run lint
  bun run format:check
  bun run h2
  bun run test
  ```

- [x] Build the release evidence from the candidate commit:

  ```bash
  bun run release:artifacts
  # release/ must contain agent-federation-pap-verifier-0.2.0.tgz, SHA256SUMS,
  # pap-v0.2.0-conformance-inputs.tar.gz, its checksum, the manifest and notes
  ```

- [x] Verify the evidence before any publication:

  ```bash
  ./scripts/release-verify release/agent-federation-pap-verifier-0.2.0.tgz release/SHA256SUMS
  sha256sum -c release/SHA256SUMS
  ```

- [x] Install the packed tarball into a fresh prefix and run the CLI under Node
  from outside the checkout; confirm `pap --version` reports `0.2.0` and the
  `implementationDigest` in the release notes.
- [x] Confirm no file under `dist/`, `src/version.build.ts` or the review
  fixtures was hand-edited.

### Open item recorded for the maintainer

- [#5](https://github.com/agent-federation/pap-verifier/issues/5) (Biome lint
  warning debt) remains open: `bun run lint` exits 0 with 23 warnings and 13
  infos. The maintainer accepted the deferral for the `0.2.0` release; this
  release-preparation PR does not change verifier behavior to clear them.

## Maintainer publication (explicit approval required)

The following steps are the maintainer's, per ODR-PAP-010 §3/§5. An agent must
not run them without a separate, explicit instruction.

- [x] Create and push the annotated tag `pap-v0.2.0` on the reviewed release
  commit (`e927bc5`).
- [x] Create the GitHub Release from that tag and attach the tarball,
  `SHA256SUMS`, conformance archive, conformance checksum, manifest and
  `RELEASE-NOTES.md`.
- [x] Publish npm:

  ```bash
  npm publish --access public
  ```

- [x] Verify from a clean environment, with no repository checkout:

  ```bash
  npm view @agent-federation/pap-verifier@0.2.0 version dist.tarball
  npm install --global @agent-federation/pap-verifier@0.2.0
  pap --version
  ```

- [x] Compare the downloaded tarball with the published `SHA256SUMS`; a mismatch
  is a failed release, not a rebuild.
- [x] Only after both registries agree, update the README release status and
  publish the release notes.

## Post-release documentation note

`README.md` is part of the release closure, so editing it after publication changes
the `implementationDigest` and would make `main` disagree with the published
0.2.0 tarball. It is therefore not edited in this post-release record; the
release status here is authoritative until the next version bump refreshes the
README and H2 evidence together.

## What this does not establish

- CI, H2 and the package smoke prove build/package behavior, not that v0.2 is
  the final RFC contract.
- A checksum pins the bytes that were published; it does not by itself make
  cross-platform or cross-version builds reproducible.
- The verifier remains a local verifier: a `PASS` is not a trust, identity or
  authorization verdict.
- No release is created by the existence of this checklist, a version bump, a
  tag candidate or a green CI run.
