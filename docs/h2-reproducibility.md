# H2 reproducible-build evidence

This document records the H2 same-environment reproducibility evidence for the
packaged `pap-verifier` release closure (issue #2, scope item 5;
ODR-PAP-007 §3 T2 row). It is packaging-local and read-only: producing this
evidence does not publish to npm, create a tag, or change admission/report
semantics.

## Recorded result

The exact `bun run h2 --json` record is checked in as
[`docs/h2-evidence.json`](./h2-evidence.json). Its values:

| Field | Value |
|---|---|
| Label | `REPRODUCIBLE_BYTE_IDENTICAL` |
| Differences | none (`[]`) |
| Normalization | none (`null`) |
| Source commit built | `4a7322af3c7b6adf278c3f320fddba2048b8fc52` |
| Bun | `1.5.0` |
| Node | `v26.15.1` |
| OS / arch | `linux` / `x64` |
| `bun.lock` SHA-256 | `51e34a06c3e0e9a1b7a6a993bc138d1e4e147b0014b28280a2c74de1ee1993d5` |
| `implementationDigest` (build, both runs) | `sha256:9fa87a850bf29dcfe43b5d1f52e5047de60babec52077fe224a149829ac2b3e3` |
| `implementationDigest` (installed tarball, both runs) | `sha256:9fa87a850bf29dcfe43b5d1f52e5047de60babec52077fe224a149829ac2b3e3` |
| Packed npm tarball SHA-256 (both runs) | `6b7f652f94e5e204ac3c40d2f37e876d04962948bdaceda100e3fff47854c400` |

The recorded source commit is the commit the clean build ran from. The commit
that adds this evidence note is outside the released closure (`docs/` is not in
`package.json` `files` and not in `RELEASE_CLOSURE_ROOTS`), so the closure bytes
and `implementationDigest` are identical at the recorded commit, its parent
`d31b62e8932f074ff075d7f3cec7e17b593598bf`, and the final evidence commit.

## What the harness does

`bun run h2` performs two independent same-environment runs (`run-a` and
`run-b`). Each run:

1. copies the source tree (excluding local state such as `dist/`, `release/`,
   `node_modules/`, caches and `.git`) into a fresh temporary directory and
   installs dependencies from the same lockfile with a fresh `HOME`;
2. starts `src/version.build.ts` from the committed zero seed and runs the full
   two-pass `bun run build` (which bakes `implementationDigest` and proves the
   fixed point over the released closure);
3. hashes every emitted `dist/` module and reads the build artifact's own
   `node dist/node-entry.js --version` digest;
4. packs the npm tarball (`npm pack --ignore-scripts --json`) and computes its
   SHA-256;
5. installs that tarball into a fresh prefix and runs the installed artifact's
   own `node .../dist/node-entry.js --version` from outside the checkout to
   obtain `tarballImplementationDigest`.

`compare()` labels the pair `REPRODUCIBLE_BYTE_IDENTICAL` only when both runs
succeed, the source tree was clean, all pins are present, every `dist/` module
hash agrees, the two build digests agree, the two tarball SHA-256 values agree,
the build and installed-tarball digests agree within each run, and the two
installed-tarball digests agree. Anything else is `NOT_REPRODUCIBLE` (or
`INCONCLUSIVE` when the environment could not be prepared); the script exits
non-zero on anything but `REPRODUCIBLE_BYTE_IDENTICAL`.

This is **same-environment** H2 evidence only. It does not evidence
cross-platform or cross-version determinism, and no normalization is declared.

## Reproduce the result

From a checkout of the recorded source commit (or a commit with the same
released closure bytes), with Bun and Node installed:

```bash
git checkout 4a7322af3c7b6adf278c3f320fddba2048b8fc52
bun install --frozen-lockfile

# Run the two clean builds, pack/install both tarballs, and print the record:
bun run h2 --json

# Direct single-build verification of the recorded digest:
bun run build
node dist/node-entry.js --version
# implementationDigest: sha256:9fa87a850bf29dcfe43b5d1f52e5047de60babec52077fe224a149829ac2b3e3
```

The checked-in `docs/h2-evidence.json` includes per-module `dist/` hashes and the
`generatedAt` timestamp from the recorded run; a fresh run is expected to match
all content hashes, the labels and both digests, while `generatedAt` records the
new run time. CI runs `bun run h2` on every pull request and fails on anything
but `REPRODUCIBLE_BYTE_IDENTICAL`.

## Evidence schema compatibility

The existing H2 record fields (`hypothesis`, `label`, `pins`, `runs[].environment`,
`buildExitCode`, `runs[].dist`, `implementationDigest`, `tarballSha256`,
`installFailure`, `differences`, `normalization`, `generatedAt`, `scratch`) keep
their names, types and meanings. The unavoidable addition for the tarball check
is one **additive optional** field, `runs[].tarballImplementationDigest` (string
when the tarball was installed and ran successfully; absent/undefined otherwise).
Readers that ignore unknown fields are unaffected, and older records without the
field still parse; for a current comparison, a missing installed-tarball digest
is reported as `NOT_REPRODUCIBLE` rather than silently ignored.

No publish, tag or release side effect is performed by the harness or this
evidence procedure.
