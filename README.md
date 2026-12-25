# PAP verifier

`pap` verifies **Portable Assurance Package** documents offline and
independently of whatever produced them. The v0.1 verifier is published; the
v0.2 implementation is merged but not yet released (see [Release status](#release-status)).
The format is specified by
Portable Assurance Package RFC — §4–§12 plus Appendices A–E — which lives in
the [contract-builder](https://github.com/agent-federation/contract-builder)
repository at
[`docs/architecture/portable-assurance-package-rfc.md`](https://github.com/agent-federation/contract-builder/blob/main/docs/architecture/portable-assurance-package-rfc.md)
and was accepted in issue #62 there. The implementation is **Tier B**: the Tier A
core plus the optional DSSE/Ed25519 adapter. The in-toto mapping is not
implemented.

The verifier is its own project ([RFC §9.1](https://github.com/agent-federation/contract-builder/blob/main/docs/architecture/portable-assurance-package-rfc.md#91-position-distribution-and-packaging)):
it does not depend on a producer, its runtime or its repository.

- it imports only `node:` built-ins and its own modules under `src/`;
- it never imports a producer, a renderer or a producer runtime — the boundary is
  enforced by [`tests/boundary.test.ts`](tests/boundary.test.ts), which reads the
  import graph from the syntax tree;
- it never renders Markdown, executes package-supplied code, opens a network
  socket or reads unlisted files;
- package content is hostile data: paths are validated before any filesystem
  call, symlinks and non-regular files are rejected, and resource limits are
  enforced while reading.

Gate 3 is **PASSED for PAP Phase 2a** (2026-11-04): separately implemented
checkers agree field-by-field on the frozen Phase 2a case set. See
[ODR-PAP-005](https://github.com/agent-federation/contract-builder/blob/main/docs/decisions/ODR-PAP-005-gate-3-closure-phase-2a.md)
for the scope and caveats; this implementation remains the reference described
below.

### Release status

This repository is the physical split authorized by
[ODR-PAP-010](https://github.com/agent-federation/contract-builder/blob/main/docs/decisions/ODR-PAP-010-t3-split-and-release-authorization.md).

**v0.1.0 is published.** On 2026-12-03 the maintainer published:

- npm: `@agent-federation/pap-verifier@0.1.0` (the `latest` dist-tag), with the
  pinned tarball and its registry integrity metadata;
- GitHub Release [`pap-v0.1.0`](https://github.com/agent-federation/pap-verifier/releases/tag/pap-v0.1.0),
  carrying the tarball, `SHA256SUMS`, `RELEASE-NOTES.md`, the conformance
  inputs and their checksums;
- git tag `pap-v0.1.0` (annotated; its peeled commit is `7ddefb4`).

The release evidence and offline verification instructions are in the
[v0.1 release notes](https://github.com/agent-federation/pap-verifier/releases/tag/pap-v0.1.0).

**v0.2 is merged but not released.** The v0.2 implementation and
`schemas/v0.2` entered `main` on 2026-12-15 (`4cd1d8d`), but:

- `package.json` is still `version: 0.1.0` and its description still names
  v0.1;
- there is no `pap-v0.2.0` tag and no v0.2 npm version;
- there is no release job in `.github/workflows/ci.yml`; CI proves the build and
  package shape but does not publish;
- `bun run release:artifacts` derives the artifact name and tag from
  `package.json`, so it currently produces v0.1 evidence, not v0.2.

A v0.2 release therefore requires the maintainer's release PR and explicit
publication action. The checklist is
[`docs/release-v0.2-checklist.md`](docs/release-v0.2-checklist.md). Nothing in
this repository publishes, tags or opens a release automatically.

## Commands

From the repository root:

```bash
# run the CLI directly (the package script)
bun run pap -- verify <PACKAGE> --format json --now 2026-11-02T00:00:00Z

# or use the executable entry point
bun bin/pap verify <PACKAGE> --format text

bun run pap -- inspect <PACKAGE>
bun run pap -- explain <PACKAGE> --check pap.check.digest-integrity/1
bun run pap -- --version
bun run pap -- --help

# build the Node-compatible release artifact and check it under Node
bun run build
node dist/node-entry.js --version
```

**`implementationDigest` is derived from the released closure, not a constant.**
The closure is the exact set of files the npm package ships: `package.json`,
`README.md`, `LICENSE`, every file under `schemas/`, and every file under `dist/`
except the generated `dist/version.build.js` that carries the digest itself.
`bun run build` compiles `src/` to `dist/`, hashes that closure (RFC §5's
`H("pap.implementation.v1", JCS({scheme, files, id, version}))`, scheme
`pap.verifier.release-closure.v1`) and writes the result into
`src/version.build.ts`. The build runs the derivation twice and stops unless
hashing the closure reproduces the value compiled into the artifact, so change
any shipped module, schema or asset and the value changes; rebuild unchanged and
the artifact is byte-identical. `bun run digest` and `bun run digest:verify` are
the two steps, runnable on their own. At runtime both entries re-derive the
closure from the bytes they run from: a source checkout with no built closure
fails closed instead of printing the zero seed, and a changed shipped byte moves
the digest the CLI reports rather than leaving the baked value stale. The digest
is excluded from
cross-implementation comparison (RFC §13.6), which is why nothing in the corpus
pins its value — but a trust policy may pin it (Appendix B), and then it names
exactly one build.

**Installable form.** The published v0.1 package can be installed directly:

```bash
npm install --global @agent-federation/pap-verifier@0.1.0
pap --version
```

The v0.2 package is not published. For a local v0.1 release-evidence build, use
the release-shaped package from the checkout; creating any release remains the
maintainer's action:

```bash
bun run release:artifacts   # -> release/: the tarball, SHA256SUMS, RELEASE-NOTES.md
```

Reproducibility is checked, not asserted: `bun run h2` builds the verifier twice
in fresh trees under pinned inputs, compares every emitted module, the packed
tarball bytes and the `implementationDigest` derived from the released closure,
reporting `REPRODUCIBLE_BYTE_IDENTICAL` or failing. It runs in CI.

`release/` holds two artifacts, each with a SHA-256 checksum, plus notes stating
what the release does and does not establish:

| Artifact | For |
|---|---|
| `agent-federation-pap-verifier-<v>.tgz` (`SHA256SUMS`) | running the verifier |
| `pap-v<v>-conformance-inputs.tar.gz` (`CONFORMANCE-INPUTS.sha256`) | implementing PAP: the §12 corpus, the Appendix E vectors, the case lists and the schemas, with `CONFORMANCE-MANIFEST.json` giving one SHA-256 per file |

They are separate because an implementer needs the corpus (1.6 MB) and a verifier user
does not; RFC §13.7 asks for the corpus as inert, checksummed data on the tagged
release, which is what the second artifact is.

Verify either one offline, with nothing fetched:

```bash
# Linux, WSL, or macOS with coreutils (brew install coreutils):
sha256sum -c SHA256SUMS --ignore-missing   # -> <name>.tgz: OK
# stock macOS has no sha256sum; Perl's shasum is the same check:
shasum -a 256 -c SHA256SUMS --ignore-missing

npm install --global ./<name>.tgz          # no network, no Bun, Node only
pap --version
```

`sha256sum` is a GNU coreutils utility, not POSIX — hence the `shasum` line for a
stock macOS.

`pap --version` prints the `implementationDigest` recorded in the same notes. A
file that does not match the checksum is not the published artifact: both
`sha256sum` and `./scripts/release-verify` refuse it. `tests/release.test.ts`
exercises exactly that loop, including the refusal.

Cross-environment reproducibility is not yet evidenced, so the checksum pins
*this file* rather than a rebuild of it; a signature is optional in v0.1 and is
not produced. See [`docs/governance.md`](docs/governance.md) for the process.

The CLI contract is RFC §9: `verify`, `inspect`, `explain`; exit codes
`0/1/2/3/4` for the verdict and `64/70/74` for usage, internal and I/O failures.
`--format json` writes exactly one JCS document plus one LF to stdout. A report
run writes nothing to stderr.

**Timestamp grammar.** `--now` and every timestamp the verifier compares use PAP
v0.1's own grammar: an uppercase `T`, 1–9 fractional digits, an offset that is
uppercase `Z` or numeric `±HH:MM`, and no leap seconds. This is an intentional PAP
restriction, stricter than RFC 3339, which also permits lowercase `t`/`z`. Lowercase
input is rejected rather than normalised: an unparsable `--now` is a usage error
(64), an invalid policy fails closed (64, no report), and a package timestamp is
invalid package input. The pipeline gate applies the same grammar when it
re-derives policy freshness.

**Signature report order.** `dimensions.signature.signatures[]` is ordered by
`path` then `keyId` (RFC §9.9). An entry whose envelope signature has a missing
or empty `keyId` has no key to compare and sorts after every named key at the
same path.

## Tests

```bash
bun run test                # all suites: vectors, conformance corpus, hostile input, CLI
bun run build               # tsc + the digest derivation (also run by `pretest`)
bun run typecheck           # tsc --noEmit
bun run lint                # Biome lint + format check
bun run format              # apply Biome formatting
```

CI (`.github/workflows/ci.yml`) runs `bun install --frozen-lockfile`,
`bun run typecheck`, `bun run lint`, `bun run format:check` and `bun run test`;
every step must be green before a pull request can land.

The conformance harness runs every case in `fixtures/pap-v0.1/cases.json` twice
with a fixed `--now`, a hostile `TZ`/`LC_ALL`, a producer-free `PATH` with
sentinel `bun`/`node`/`contract-builder` shims, and asserts:

- exit code, verdict, constrained dimensions, check outcomes and effective limits;
- required diagnostic and limitation code sets, with PASS and extended-corpus
  cases asserting the complete diagnostic set exactly;
- coverage and package-identity relations;
- Appendix C schema validity of every verify report;
- JCS-canonical stdout and deterministic repeated output;
- the required text lines for a `PASS` and a `FAIL` case;
- that the sentinel shims were never executed.

Payload hashing is streamed: artifacts and inputs are never buffered in full,
source bytes are retained only as bounded quoted ranges, signature discovery and
undeclared-file scanning are entry/depth-bounded, and each check has an aggregate
16 MiB serialized-witness budget. A §4.3.4 resource-limit stop is `NOT_EVALUATED`
with `pap.package.limit-exceeded`, never `PASS`; a private scan entry/depth budget
stop is the §4.3.3 `pap.package.undeclared-scan-incomplete` condition instead.

`fixtures/vectors/e4-identity-form.json` is the Appendix E.4 identity form used by
the record-identity and E.10 mutation tests.

## Fixture corpus

`fixtures/pap-v0.1/` is the static corpus described by RFC §12:

- `base/` — the Appendix F package, byte-identical to the E.1/E.2 vectors;
- `F01-…` through `F85-…` — one static package copy per case (empty directory
  for CLI-only variations that target `../base`). `F64` is intentionally absent:
  the IDs are stable labels, not a dense sequence, so 84 directories cover
  `F01–F63` and `F65–F85`;
- `trust-policy/` — the fixed Appendix B policy fixtures, including
  `relations-only-lowered.json` for F61 and the `*-underdeclared.json` policies
  that prove I1/E2 derivation;
- `signatures/` — the shared trusted, unknown-key and corrupted DSSE envelopes;
- `cases.json` — the generic projection-and-compare case index;
- `requirements.json` — the code/requirement/verdict-cause map validated by
  `tests/requirements.test.ts`.

`F52` and `F61` use the verifier's limit interpretation: files under
`artifacts/`, `sources/` and `inputs/` are bounded by `fileBytes` and
`totalPayloadBytes`; claim files are bounded by the JSON limits. A limit that
makes a required check unevaluable stops the required check set; optional checks
that do not need the limited class may still run. In both cases the verdict is
`INCOMPLETE`, `coverage.full` is `false`, and no limit can produce `PASS`.

RFC §7.5 defines `coverage.full` as "every required check was evaluated", and a
completed `FAIL` is an evaluated check. F46/F59 therefore report `full: true`
with a `FAIL` verdict; the maintainer confirmed this on PR #64 and the RFC
matrix rows now say `true`.

## Implemented and deferred

Implemented: directory parsing and path/limit safety; Appendix A manifest and
Appendix D claim validation; I-JSON/JCS; all §5 identities; the three §8 checks
with records and witnesses; Appendix B policy parsing, freshness, recognition and
human-review evidence; DSSE/Ed25519; `verify`, `inspect`, `explain`; deterministic
JSON and text output; Appendix C report schema.

Deferred by the accepted v0.1 contract: archive/OCI transport, Sigstore/SCITT,
online revocation, signed human-review approvals, the in-toto adapter, multiple
digest algorithms, and full text-layout standardization. The verifier also does
not claim semantic truth, legal enforceability, signer authority, source
authenticity or build reproducibility.
