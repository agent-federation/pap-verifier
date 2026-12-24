# AGENTS.md

Repository instructions for anyone changing this repository — human or automated
agent. English only. Read this before your first change.

## What this repository is

`pap-verifier` is the independent verifier for **Portable Assurance Package
(PAP) v0.1**, extracted from
[`contract-builder`](https://github.com/agent-federation/contract-builder) under
[ODR-PAP-007 §6](https://github.com/agent-federation/contract-builder/blob/main/docs/decisions/ODR-PAP-007-pap-verifier-packaging.md)
and
[ODR-PAP-010 §2.3](https://github.com/agent-federation/contract-builder/blob/main/docs/decisions/ODR-PAP-010-t3-split-and-release-authorization.md).
RFC §9.1 requires the verifier to be a separate open-source project; this
repository is that project.

The format is defined by the PAP RFC in `contract-builder`. This repository
implements the reference verifier: it imports only `node:` built-ins and its own
modules, never imports a producer, never executes package-supplied code and never
opens a network socket. **The import boundary is a contract, not a convention**:
[`tests/boundary.test.ts`](tests/boundary.test.ts) reads the import graph from the
TypeScript syntax tree and fails on any specifier outside `node:` and `src/`.

The CLI surface, the report schema and the exit-code contract are RFC §9. They
are **frozen**: a change to them is a change to the published contract and needs
its own reviewed pull request, a conformance-corpus update and the RFC/ODR record
in `contract-builder`.

## Commands

Requires Bun 1.4+; `packageManager` pins `bun@1.4.2`, which is also the CI
version. Run everything from the repository root.

```bash
bun install --frozen-lockfile   # install exactly what bun.lock declares
bun run typecheck               # tsc --noEmit
bun run lint                    # Biome lint + format check
bun run format                  # apply Biome formatting
bun run format:check            # Biome formatting only
bun run test                    # the whole suite
bun run pap -- verify <PACKAGE> # the verifier CLI, from the checkout
bun bin/pap verify <PACKAGE>    # the development entry point (Bun)
bun run build                   # compile src/ to dist/, derive implementationDigest, verify the artifact
node dist/node-entry.js --version   # the release entry point (Node)
bun run digest                  # step 1 alone: hash the released closure into src/version.build.ts (leaves it baked)
bun run digest:verify           # step 2 alone: re-derive and fail unless the artifact matches
bun run h2                      # H2: build twice in fresh trees, compare bytes (also in CI)
```

CI (`.github/workflows/ci.yml`, job `check`) runs, in this order:
`bun install --frozen-lockfile`, `bun run audit`, `bun run typecheck`,
`bun run lint`, `bun run format:check`, `bun run build`, `bun run h2`, then
`bun test tests/package-smoke.test.ts`, then `bun run test`. All must be green
before a pull request can land.

**Two runtimes, one behaviour.** `src/` is the library; `bin/pap` is the
development entry point under Bun, and `src/node-entry.ts` compiles to
`dist/node-entry.js`, the release entry point under Node. `dist/` is built, never
committed, and the build is `tsconfig.build.json` (`tsc`, `rootDir: src`). A change
to error handling or argument preprocessing in one entry point must be made in
the other: `tests/package-smoke.test.ts` compares the packaged CLI's exit codes
against the corpus, but it cannot notice that the two entry modules disagree
about something the corpus does not reach.

Run one suite while iterating: `bun test tests/conformance.test.ts`. The development
entry derives `implementationDigest` from the built release closure, so run
`bun run build` first; without that closure it fails closed.

## Layout

- `src/` — the verifier: `cli.ts` (argument parsing and exit codes), `decode.ts`
  (package parsing, path safety, limits), `digest.ts` and `json.ts` (RFC §5
  identities, I-JSON/JCS), `checks.ts` (the three §8 checks), `policy.ts`
  (Appendix B), `signatures.ts` (DSSE/Ed25519), `state.ts`, `report.ts`,
  `inspect.ts`, `explain.ts`, `text.ts`, `time.ts`, `types.ts`, `version.ts`, and
  `verify/` (the verification state machine and package loading).
- `bin/pap` — the development entry point (Bun shebang, imports `../src/cli.ts`).
- `src/node-entry.ts` — the release entry point; compiles to `dist/node-entry.js`
  with a `#!/usr/bin/env node` shebang. `dist/` is the release artifact.
- `src/release-closure.ts` — the released-closure definition and derivation of
  `implementationDigest` (see below), shared by the build and the runtime entry
  point; it is compiled into `dist/` and is part of the closure it hashes.
- `src/build-digest.ts` — the build-only generator for `src/version.build.ts`
  (renderer and writer); `scripts/build.ts` is the two-pass build and
  `scripts/build-digest.ts` its `bake`/`verify` steps. Neither build module ships.
- `src/version.build.ts` — **generated** by `bun run build`, committed as a seed.
  `src/version.ts` reads the baked value from it and verifies it against the
  released closure at runtime.
- `tests/package-smoke.test.ts` — runs the built `dist/` under **Node** from
  outside the checkout: shebang, self-contained imports, `--version`, a package
  copied out of the tree, and the corpus exit codes.
- `tests/implementation-digest.test.ts` — the digest is the digest of the
  released closure (on a copy, never mutating the tree), a changed byte in a
  module, schema or asset changes it, the development entry fails closed without
  a closure, the derivation matches RFC §5, and it feeds `checkerIdentity`.
- `tests/package-install.test.ts` — `npm pack`, install into a fresh prefix, run
  the installed `pap` from outside the checkout under Node: the `files`
  allowlist, the `bin` target and the `exports` surface, end to end, plus
  report parity with the in-repo Bun CLI across the corpus and Appendix F `base`.
- `schemas/` — the normative Appendix C/B/A JSON Schemas for the report,
  inspection, explanation, manifest, claim files and trust policy.
- `fixtures/pap-v0.1/` — the RFC §12 conformance corpus: `base/` (the Appendix F
  package), one static package per case `F01–F63` and `F65–F85` (`F64` is
  intentionally absent — the IDs are stable labels, not a dense sequence),
  `trust-policy/`, `signatures/`, `cases.json` and `requirements.json`.
- `fixtures/vectors/` — the Appendix E identity vectors used by the vector tests.
- `tests/` — the conformance harness, the hostile-input and rejection suites,
  the branch, state and schema suites, and `boundary.test.ts` (the import
  boundary above). `tests/support.ts` holds the shared CLI runner with the
  producer-free sentinel `PATH`.

## `implementationDigest` is derived, never edited

`implementationDigest` identifies the build that ran (RFC §5.8) and is carried
into every check record, every report and every trust-policy pin. It is therefore
computed from the **released closure** — the exact set of files the npm package
ships — not typed:

```
released closure = package.json, README.md, LICENSE,
                   every regular file under schemas/,
                   every regular file under dist/ except dist/version.build.js

implementationDigest = H("pap.implementation.v1", JCS({
  scheme: "pap.verifier.release-closure.v1",
  files: [{path, sha256}] of the released closure, sorted by path,
  id, version,
}))
```

`dist/version.build.js` carries the digest itself, so hashing it would have no
fixed point; the build verifies the artifact carries the digest of every other
shipped byte. `bun run build` runs the derivation twice: it hashes the released
closure, writes the value into `src/version.build.ts`, recompiles, and stops
unless hashing the closure reproduces the value baked into the artifact.
Consequences an editor must respect:

- **Never edit `src/version.build.ts`.** It is build output that happens to be
  tracked so `tsc` can type-check `src/version.ts`. An edit does not survive: the
  next `bun run build` overwrites it and restores the zero seed. That self-healing
  is deliberate, but it also means a wrong edit is *not* reported — CI checks the
  committed seed before the build, and keep the committed file at the seed.
- **The dev entry point derives the same value and fails closed without a
  closure.** `bun run pap` and `bun src/cli.ts` run `src/` against the built
  closure in the checkout: `--version` and every report carry the digest derived
  from `dist/`, `schemas/`, README, LICENSE and `package.json`, matching the
  packaged CLI for the same bytes. If there is no built release closure, the dev
  entry fails closed (exit 70, `pap.internal.error`) instead of reporting a
  placeholder; it never prints `sha256:000…0`. Never pin a policy or record a
  digest from an unbuilt source tree.
- **Never edit `dist/` or any shipped asset after the build.** Both entries
  re-derive the closure at runtime, so a changed byte changes the identity the
  CLI reports instead of leaving the baked value in place silently.
  `tests/implementation-digest.test.ts` exercises exactly that. `dist/` is
  rebuilt, never patched.
- **`src/build-digest.ts` is build-only.** It writes `src/version.build.ts`;
  `tests/boundary.test.ts` walks the import graph from `src/node-entry.ts` and
  fails if the release entry point can reach it. The shared
  `src/release-closure.ts` is read-only at runtime and is intentionally in the
  closure.
- **The digest values change legitimately.** Nothing in the corpus pins them —
  RFC §13.6 excludes `checkerIdentity`, `verificationRecordIdentity` and the
  per-check `checker` from comparison. A diff that changes them all is expected
  when checker code, a shipped schema or another release asset changes; the line
  that must not move is the *set* of compared fields (see the PR checklist).

## The conformance corpus is the oracle

`fixtures/pap-v0.1/cases.json` plus `requirements.json` is what the verifier is
held to. Every emitted diagnostic code and every RFC requirement `R1–R12` must map
to a case — or to a focused unit test when a static package cannot reach the
branch — and `tests/requirements.test.ts` fails when the map and the code
disagree. Adding a diagnostic code without adding its corpus case (or its
`unitOnlyCodes` entry with a reason) is an incomplete change.

A **fixture or case change is a format change**, not a test fix. Do not edit a
fixture to make a failing check pass; that trades a red test for a green one and
moves the contract.

## What must never change without its own decision

- The **CLI surface** (RFC §9.2): commands, options, ordering rules, `--version`
  and `--help` output.
- The **exit-code contract** (RFC §9.7): `0/1/2/3/4` for verdicts, `64/70/74` for
  usage, internal and I/O failures.
- The **report schema** (`schemas/verification-report.schema.json`, RFC §9).
- The **import boundary**: no producer, runtime or repository dependency.
- **Verdict semantics**: a limit hit is `NOT_EVALUATED` with
  `pap.package.limit-exceeded`, never `PASS`; unsupported, incomplete and
  not-evaluated states stay explicit.

## Pull request rules

- Work on a branch named `<type>/<issue#>-<slug>`, where `<type>` is the
  Conventional Commits type: for example `feat/2-dist-build`,
  `fix/12-scan-depth`. Branch from up-to-date `main`; never commit directly to
  `main`.
- Subject line follows Conventional Commits. Pull request and issue bodies are in
  English and state what changed and which command proved it (for example
  `bun run test`, plus the byte-for-byte verdict comparison when a change can
  affect output).
- One concern per pull request. Aim for at most 400 changed lines, excluding
  fixtures and generated artifacts. The move of the code out of
  `contract-builder` was one mechanical move with no behavioural edit; keep that
  property for any bulk change.
- Open the pull request with the
  [pull request template](.github/PULL_REQUEST_TEMPLATE.md). File issues with the
  templates under `.github/ISSUE_TEMPLATE/`.

## Merge policy

- A **human merges every pull request.** The automated agent (`it-start`) pushes
  branches and authors pull requests; it never merges and never enables
  auto-merge. This is enforced by branch protection, not only by this paragraph.
- `main` is protected: the `check` job must pass, the branch must be up to date,
  and the pull request needs one approving Code Owner review and resolved
  conversations. `CODEOWNERS` assigns every path to the maintainer, so an
  approval from the automation account cannot satisfy the review requirement.
- **Every code pull request needs an independent-family pre-review** before merge:
  a different model family from the implementer, recorded in the pull request
  with the reviewer, the reviewed head SHA, the findings and their dispositions.
  The recipe is
  [pre-review.md](https://github.com/agent-federation/contract-builder/blob/main/docs/agents/pre-review.md)
  (ODR-PROC-002). The review is advisory: CI, the Code Owner review and the human
  merge remain the gates.
- Never force-push a branch under review without a fresh pre-review against the
  new head.

## Releases

**The release is a maintainer action.** Publishing to npm, creating the
`pap-vX.Y.Z` GitHub Release and tagging it are steps only the maintainer takes
(ODR-PAP-010 §3, §5). An agent does not run `npm publish`, does not create a tag
and does not open a release. The agent's job ends at the release **evidence**,
which is now built and checked in CI.

`package.json` is release-shaped and no longer `private`: `files` (`dist/`,
`schemas/`, `README.md`, `LICENSE`), `bin` at the built `dist/node-entry.js`,
`exports` with no library surface, and `repository` for provenance.

- `bin` points at the artifact, not `bin/pap`: the dev entry point is TypeScript
  under Bun, and an installed package has no Bun.
- `prepack` runs the build and writes its progress to **stderr**, so
  `npm pack --json` stays machine-readable. `dist/` is not tracked, so without
  `prepack` a tarball packed from a clean clone contains no verifier at all.
- `exports` declares **no library surface**: `./dist/node-entry.js` runs the CLI
  on load, so a `.` export would make `import "@agent-federation/pap-verifier"`
  print usage and exit 64. The schemas are reachable; `dist/` internals are not.
- **No `devEngines`.** npm 10 rejects every form of it (`EBADDEVENGINES`, seven
  warnings on install, for the consumer too). Bun is a development runtime; that
  belongs in this file and in `packageManager`, not in a manifest field the
  toolchain misreads.

### Producing the release evidence

```bash
bun run release:artifacts   # packs both artifacts into release/ (it also runs release:conformance)
bun run release:conformance # only the conformance inputs, if that is what you are working on
./scripts/release-verify <tarball> [SHA256SUMS]   # checks a file against a published checksum
```

`release/` ends up with **two artifacts**, each with its own checksum:

| File | For |
|---|---|
| `agent-federation-pap-verifier-<v>.tgz` + `SHA256SUMS` | running the verifier |
| `pap-v<v>-conformance-inputs.tar.gz` + `CONFORMANCE-INPUTS.sha256` | implementing PAP: the §12 corpus, the Appendix E vectors, the case lists and the schemas |

plus `CONFORMANCE-MANIFEST.json` (one SHA-256 per input file) and
`RELEASE-NOTES.md`. The split is deliberate: an implementer needs the corpus (1.6 MB of data),
a consumer of the verifier does not, and bundling it into the npm package would
charge every `npm install` for it. RFC §13.7 asks for the corpus as inert data
with a checksum manifest on the tagged release, which is exactly this.

The archive keeps the corpus **exactly**, including `F23-symlink`: a copy that
dereferenced it would ship a corpus where the symlink fixture tests nothing.
It also reproduces — sorted entries, fixed mtime, zeroed ownership, GNU tar
required and checked — so the same tree always yields the same bytes.
`tests/conformance-inputs.test.ts` proves all of that — and one test does the
full artifact-only run in a temporary directory: it packs the verifier, builds
the archive, extracts the corpus, installs the tarball into a separate prefix and
runs every case of the **extracted** corpus against the **installed** verifier,
with nothing from this checkout on the path. That is the release promise, and it
is now a CI gate rather than something recorded once by hand.

The tarball's SHA-256 is what a user pins and checks offline (RFC §9.1.1). The
`implementationDigest` recorded in the notes answers a different question — which
checker implementation ran — and the two are never compared. The tarball packs
identically from the same tree, and H2 same-environment reproducibility is
evidenced by `bun run h2` in CI (two fresh trees, one SHA-256). Cross-platform and
cross-version determinism are **not** evidenced; H2 cannot show them, so the
checksum pins that file on the platform it was built on. A signature is optional in v0.1 (RFC §9.1.1,
§14.1) and is not produced.

### H2 reproducibility

`bun run h2` answers the reproducibility question the release needs: H2 is
**same-environment** reproducibility — a second fresh environment, the same pins,
equivalent output (`contract-builder` `core-000-self-build-poc.md`). It reports one
of that document's labels and exits non-zero on anything but
`REPRODUCIBLE_BYTE_IDENTICAL`:

```
REPRODUCIBLE_BYTE_IDENTICAL   same pins, same bytes, same implementationDigest
REPRODUCIBLE_NORMALIZED       only a difference covered by a pre-declared normalization
NOT_REPRODUCIBLE              anything else — never softened
INCONCLUSIVE                  a pin is missing (commit, bun, node, bun.lock)
```

It copies the tree twice into fresh temporary directories, runs the full
two-pass build in each, hashes every emitted module and compares; it also packs
the npm tarball, installs it into a fresh prefix, runs the installed CLI's
`--version` and compares that digest with the build digest and between runs.
**No normalization is declared**: the build emits deterministic bytes, and
declaring one after seeing a difference is the failure H2 exists to catch.
`bun run h2 --json` prints the evidence record (pins, per-module hashes,
tarball digest, installed-tarball digest, differences). The recorded evidence
and reproduction commands are in [`docs/h2-reproducibility.md`](docs/h2-reproducibility.md)
and [`docs/h2-evidence.json`](docs/h2-evidence.json); the JSON record adds only
the additive optional `runs[].tarballImplementationDigest` field, leaving all
existing fields unchanged.

H2 does **not** show cross-platform or cross-version determinism, and the output
says so. CI runs it on every pull request, so a build that starts depending on its
environment fails there rather than at release.

`tests/release.test.ts` proves the loop: it writes the evidence, checks the file
with the documented `sha256sum -c`, and confirms both `sha256sum` and
`./scripts/release-verify` reject a modified copy. `tests/package-install.test.ts` proves
the artifact installs and runs from a tarball under Node alone.

`./scripts/release-verify` is **repository tooling** and needs Bun, like the rest
of `scripts/`. It is not what a consumer runs: the published instructions are
`sha256sum -c` (GNU coreutils) or `shasum -a 256 -c` (stock macOS) plus
`npm install`, which need only Node. Neither `sha256sum` nor the wrapper is
POSIX: `sha256sum` is a coreutils utility, and the notes give the `shasum`
equivalent because a stock macOS has no `sha256sum`. Do not present the wrapper
as the user-facing check.

## What not to do

- Do not import anything outside `node:` and `src/`. Do not add a runtime
  dependency.
- Do not weaken `tests/boundary.test.ts`, the schemas or the corpus to make a
  failing check pass.
- Do not reformat unrelated files or rewrite their line endings.
- Do not add secrets, tokens or credentials to any file.
- Do not hand-edit generated or published artifacts.
- Do not claim RFC §9.1 conformance: the pinned artifact, published checksum and
  offline install path are the T2 work, and no release exists yet.

## Where the specification lives

- The PAP RFC, its ODRs and the conformance evidence live in
  [`contract-builder`](https://github.com/agent-federation/contract-builder):
  `docs/architecture/portable-assurance-package-rfc.md` (normative),
  `docs/decisions/` (ODR-PAP-00x), `docs/architecture/phase-2b-evidence.md` and
  `docs/architecture/pipeline-evidence.md`.
- The verifier's own record is [README.md](README.md) and the release issues in
  this repository.