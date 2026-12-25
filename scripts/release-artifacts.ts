#!/usr/bin/env bun
/**
 * The release evidence for one version (issue #2 scope item 5; RFC §9.1
 * requirement 1: each release publishes a pinned artifact, a published SHA-256
 * checksum and instructions that verify it).
 *
 * `npm pack` once, then write two files next to each other:
 *
 *   release/SHA256SUMS                the tarball's SHA-256, in `sha256sum -c` format
 *   release/RELEASE-NOTES.md          what it is, what it does not claim, how to check it offline
 *
 * `release/` is a build output and is not committed. It is deliberately not
 * `dist/release/`: `dist/` belongs to `tsc`, and `prepack` replaces it wholesale,
 * so writing release files inside it means a concurrent test run has its
 * artifact deleted underneath it.
 *
 * The tarball's SHA-256 is the published pin a user checks offline. The
 * `implementationDigest` printed here is a different value for a different
 * question — which checker implementation ran — and is recorded in the notes so a
 * report can be traced back to a file, not so the two are compared.
 *
 * Two modes, and no others: `--write` (the default) produces the evidence;
 * `--verify <tarball> [SHA256SUMS]` checks a file against a published checksum
 * without writing anything. An unknown mode is a usage error (exit 64) — it must
 * never be read as "no mode given", because that would turn a typo in a
 * verification command into a release.
 */

import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { REPORT_VERSION, SUPPORTED_PAP_VERSIONS } from "../src/types.js";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const manifest = JSON.parse(readFileSync(path.join(repoRoot, "package.json"), "utf8")) as {
  name: string;
  version: string;
  private?: boolean;
  bin?: Record<string, string>;
  engines?: { node?: string };
  packageManager?: string;
};
const outDir = path.join(repoRoot, "release");
const tag = `pap-v${manifest.version}`;

function fail(message: string): never {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

function sha256(file: string): string {
  return createHash("sha256").update(readFileSync(file)).digest("hex");
}

interface H2Evidence {
  label: string;
  pins: {
    commit: string;
    bun: string;
    node: string;
    os: string;
    arch: string;
  };
  runs: {
    implementationDigest: string;
    tarballSha256?: string;
  }[];
}

/**
 * The release notes carry the H2 label, commit and toolchain for the artifact
 * they describe. Refuse to write notes that would attribute stale or
 * inconclusive evidence to these bytes.
 */
function readH2Evidence(implementationDigest: string): H2Evidence {
  const file = path.join(repoRoot, "docs", "h2-evidence.json");
  if (!existsSync(file)) {
    fail(
      "pap release: docs/h2-evidence.json is missing; record `bun run h2 --json` on the candidate commit before building the release evidence",
    );
  }
  const evidence = JSON.parse(readFileSync(file, "utf8")) as H2Evidence;
  if (evidence.label !== "REPRODUCIBLE_BYTE_IDENTICAL") {
    fail(
      `pap release: docs/h2-evidence.json reports ${evidence.label}, not REPRODUCIBLE_BYTE_IDENTICAL`,
    );
  }
  const recorded = evidence.runs[0]?.implementationDigest;
  if (recorded !== implementationDigest) {
    fail(
      [
        "pap release: docs/h2-evidence.json does not describe this artifact",
        `  recorded:   ${recorded ?? "<none>"}`,
        `  artifact:   ${implementationDigest}`,
        "  refresh the H2 evidence on the candidate commit before building the release",
      ].join("\n"),
    );
  }
  const declaredBun = manifest.packageManager?.startsWith("bun@")
    ? manifest.packageManager.slice("bun@".length)
    : undefined;
  if (declaredBun !== undefined && evidence.pins.bun !== declaredBun) {
    fail(
      `pap release: docs/h2-evidence.json was measured on Bun ${evidence.pins.bun}, but packageManager pins ${manifest.packageManager}`,
    );
  }
  return evidence;
}

function papVersionList(versions: readonly string[]): string {
  const labels = versions.map((version) => `v${version}`);
  if (labels.length <= 1) return labels[0] ?? "";
  return `${labels.slice(0, -1).join(", ")} and ${labels.at(-1)}`;
}

function h2Section(evidence: H2Evidence, implementationDigest: string): string {
  const tarball = evidence.runs[0]?.tarballSha256;
  return `## Reproducibility evidence

The checked-in \`docs/h2-evidence.json\` records H2 **same-environment**
reproducibility for this build's released closure, measured at commit
\`${evidence.pins.commit}\` on Bun \`${evidence.pins.bun}\` and Node
\`${evidence.pins.node}\` (\`${evidence.pins.os}-${evidence.pins.arch}\`):

- label: \`${evidence.label}\`
- \`implementationDigest\`: \`${implementationDigest}\`
${tarball !== undefined ? `- packed tarball SHA-256: \`${tarball}\`\n` : ""}
Two fresh trees produced identical bytes and the installed tarball reported the
same digest. This evidence is for this build only: it does not apply
retroactively to \`0.1.0\` or \`0.2.0\`, and it does not evidence
cross-platform or cross-version reproducibility.`;
}

// Only two modes exist. Anything else — a typo, a flag from another tool, the
// `--check` an earlier header mentioned — must fail as a usage error. Falling
// through to the write path would make `--verfiy <tarball>` regenerate the
// release instead of checking it, and exit 0 doing so.
const MODES = ["--write", "--verify"] as const;
type Mode = (typeof MODES)[number];

const requested = process.argv[2] ?? "--write";
if (!(MODES as readonly string[]).includes(requested)) {
  process.stderr.write(
    [
      `pap release: unknown mode ${JSON.stringify(requested)}`,
      "usage: bun scripts/release-artifacts.ts [--write]",
      "       bun scripts/release-artifacts.ts --verify <tarball> [SHA256SUMS]",
      "",
    ].join("\n"),
  );
  process.exit(64);
}
const mode = requested as Mode;

if (mode === "--verify") {
  // Offline verification of a published release. `sha256sum -c` is the GNU
  // coreutils form the notes tell a user to run — not a POSIX utility, and not
  // present on stock macOS, which is why the notes give a `shasum` equivalent
  // too; this path exists so the repository can check the same thing in CI
  // without depending on where the file sits.
  // `bun run` runs this script with the package root as the working directory,
  // so a path the caller typed relative to *their* directory must be resolved
  // against that directory — the one the `release:verify` script captured before
  // the runner changed into the root.
  // An empty value is not `nullish`, so `??` would keep it and `path.resolve("")`
  // would silently mean the current directory — the exact ambiguity this exists
  // to remove. Treat empty as absent.
  const invokedFrom = process.env.PAP_INVOKED_FROM;
  const from = invokedFrom !== undefined && invokedFrom !== "" ? invokedFrom : process.cwd();
  const resolve = (value: string): string =>
    path.isAbsolute(value) ? value : path.resolve(from, value);
  const tarball = process.argv[3] === undefined ? undefined : resolve(process.argv[3]);
  const sumsFile = resolve(process.argv[4] ?? path.join(outDir, "SHA256SUMS"));
  if (tarball === undefined) {
    process.stderr.write(
      "usage: bun scripts/release-artifacts.ts --verify <tarball> [SHA256SUMS]\n",
    );
    process.exit(64);
  }
  if (!existsSync(tarball)) fail(`pap release: no such file: ${tarball}`);
  if (!existsSync(sumsFile)) fail(`pap release: no checksum file: ${sumsFile}`);
  const entry = readFileSync(sumsFile, "utf8")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "" && !line.startsWith("#"))
    .map((line) => {
      const [sum, name] = line.split(/\s+\*?/);
      return { sum: sum!, name: name ?? "" };
    })
    .find((candidate) => candidate.name === path.basename(tarball));
  if (entry === undefined) {
    fail(`pap release: ${path.basename(sumsFile)} has no entry for ${path.basename(tarball)}`);
  }
  const actual = sha256(tarball);
  if (actual !== entry.sum) {
    fail(
      [
        "pap release: checksum mismatch",
        `  published: ${entry.sum}`,
        `  computed:  ${actual}`,
        "  the file is not the artifact this release published; do not install it",
      ].join("\n"),
    );
  }
  process.stdout.write(`pap release: ${path.basename(tarball)} matches ${entry.sum}\n`);
  process.exit(0);
}

if (manifest.private === true) {
  fail(
    [
      "pap release: package.json is still private",
      "  a release is a maintainer action (ODR-PAP-010 §3); flip `private` in the release",
      "  pull request, not here",
    ].join("\n"),
  );
}

// `npm pack` runs `prepack`, which builds and derives the implementation digest,
// so the tarball is packed from the artifact it describes. Its JSON goes to
// stdout; the build's progress goes to stderr (see `prepack` in package.json).
//
// Nothing may be created under `dist/` before packing: `prepack` replaces that
// directory wholesale. The output directory is written after the pack returns.
const staging = path.join(repoRoot, "node_modules", ".cache", "pap-release");
rmSync(staging, { recursive: true, force: true });
mkdirSync(staging, { recursive: true });
const packed = execFileSync("npm", ["pack", "--pack-destination", staging, "--json"], {
  cwd: repoRoot,
  encoding: "utf8",
  stdio: ["ignore", "pipe", "inherit"],
});
const [info] = JSON.parse(packed) as { filename: string; entryCount: number; size: number }[];
if (info === undefined) fail("pap release: npm pack reported no artifact");

const staged = path.join(staging, info.filename);
const digest = sha256(staged);
rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });
// The checksum names a file the release publishes, so the file goes out beside
// it. Staging exists only because `pack-destination` cannot be a directory the
// prepack build replaces.
renameSync(staged, path.join(outDir, info.filename));
rmSync(staging, { recursive: true, force: true });
writeFileSync(path.join(outDir, "SHA256SUMS"), `${digest}  ${info.filename}\n`, "utf8");

// The conformance inputs are the release's second artifact (RFC §13.7;
// ODR-PAP-007 §6.4): the §12 corpus, the Appendix E vectors, the case lists and
// the schemas, for an independent implementer. They are ~1.6 MB of inert data, so
// they live beside the npm tarball rather than inside it — and each has its own
// checksum, which is what "checksums for every artifact" requires.
const conformance = spawnSync("bun", [path.join(repoRoot, "scripts", "conformance-inputs.ts")], {
  cwd: repoRoot,
  encoding: "utf8",
  stdio: ["ignore", "pipe", "inherit"],
});
if (conformance.error !== undefined || conformance.status !== 0) {
  // A spawn failure leaves `status` null with the reason only in `error`;
  // reporting stdout alone would say "not built" and hide why.
  if (conformance.error !== undefined) {
    process.stderr.write(
      `pap release: cannot run the conformance step: ${conformance.error.message}\n`,
    );
  } else {
    process.stderr.write(conformance.stdout ?? "");
  }
  process.stderr.write("pap release: the conformance inputs were not built\n");
  process.exit(1);
}
const conformanceArchive = path.join(outDir, `pap-v${manifest.version}-conformance-inputs.tar.gz`);
const conformanceSum = sha256(conformanceArchive);
if (
  !readFileSync(path.join(outDir, "CONFORMANCE-INPUTS.sha256"), "utf8").startsWith(conformanceSum)
) {
  process.stderr.write("pap release: the conformance checksum does not match its archive\n");
  process.exit(1);
}

// The artifact's own value, read from the file, not from a build log: if the
// tarball is what shipped, this is what a report will say.
const version = execFileSync("node", [path.join(repoRoot, "dist", "node-entry.js"), "--version"], {
  encoding: "utf8",
});
const implementationDigest = /^implementationDigest: (sha256:[0-9a-f]{64})$/m.exec(version)?.[1];
if (implementationDigest === undefined) {
  fail("pap release: the built artifact did not report an implementationDigest");
}
const h2Evidence = readH2Evidence(implementationDigest);

writeFileSync(
  path.join(outDir, "RELEASE-NOTES.md"),
  `# ${tag}

Independent verifier for Portable Assurance Package (PAP) ${papVersionList(SUPPORTED_PAP_VERSIONS)}.

| Field | Value |
|---|---|
| Artifact | \`${info.filename}\` |
| SHA-256 | \`${digest}\` |
| Size | ${info.size} bytes packed, ${info.entryCount} files |
| \`implementationDigest\` | \`${implementationDigest}\` |

This verifier supports PAP ${SUPPORTED_PAP_VERSIONS.map((version) => `\`${version}\``).join(", ")}; the report schema and \`reportVersion\` remain \`${REPORT_VERSION}\`.

Two artifacts are published in this release. The second one is for people who
implement PAP, not for people who run the verifier:

| Conformance inputs | \`pap-v${manifest.version}-conformance-inputs.tar.gz\` |
| SHA-256 | \`${conformanceSum}\` |
| Contents | the §12 corpus (fixtures and case lists), the Appendix E vectors and the normative schemas |
| Manifest | \`CONFORMANCE-MANIFEST.json\`, one SHA-256 per input file |

They are separate on purpose: an implementer needs the corpus, a consumer of the
verifier does not, and bundling 1.6 MB of test data into every \`npm install\` would
charge the second for the first (RFC §13.7 lists them as their own tagged,
checksummed artifacts). The archive preserves the corpus exactly — including the
symlink that is itself the F23 fixture — and is built reproducibly, so the same
tree yields the same bytes.

## What this artifact is

The verifier as compiled JavaScript, plus the normative schemas as release
inputs (ODR-PAP-007 §6.4). Its \`implementationDigest\` is derived from the
released closure (\`package.json\`, README, LICENSE, \`schemas/**\` and
\`dist/**\` except the generated digest module), so changing any shipped byte
changes the identity. It imports only \`node:\` built-ins and its own
modules: no producer, no network, no code from the package under verification
it executes. It needs Node ${manifest.engines?.node ?? ">=20"} and nothing else — neither Bun nor any
runtime dependency.

## Verify the download offline

The checksum above was computed from the packed artifact, which the maintainer
publishes unchanged. Check the download before installing, with no network
involved:

\`\`\`bash
curl -LO <release-url>/${info.filename}
curl -LO <release-url>/SHA256SUMS
# if you are implementing PAP rather than running the verifier:
curl -LO <release-url>/pap-v${manifest.version}-conformance-inputs.tar.gz
curl -LO <release-url>/CONFORMANCE-INPUTS.sha256

# GNU coreutils (Linux, WSL, \`brew install coreutils\` on macOS):
sha256sum -c SHA256SUMS --ignore-missing

# macOS stock (no coreutils): Perl's shasum, same file, same expected digest
shasum -a 256 -c SHA256SUMS --ignore-missing
\`\`\`

Expected output is \`${info.filename}: OK\` from either tool. \`sha256sum\` is a GNU
coreutils utility, not a POSIX one, and stock macOS does not ship it — hence the
second line. If a check says \`FAILED\`, the file is not the artifact this release
published; do not install it.

## Install offline

From a machine that already has the tarball and Node:

\`\`\`bash
npm install --global ./${info.filename}
pap --version
\`\`\`

The last line prints the version and the \`implementationDigest\` above. Both must
match this file.

Neither step fetches anything: the tarball carries the whole verifier and the
schemas. Updating it later through the operator's package channel is outside
this contract (RFC §9.1.4).

${
  manifest.version === "0.2.1"
    ? `## Changes in 0.2.1

This patch clears the Biome lint debt from #5 and makes new lint warnings fail
CI (\`bun run lint\` uses \`--error-on-warnings\`). Verifier behavior, the CLI
surface, the report schema and verdict semantics are unchanged from \`0.2.0\`.

`
    : ""
}## PAP v0.2 support

This release implements the ratified PAP v0.2 additive minor (ODR-PAP-011) and
supports both PAP v0.1 and PAP v0.2. v0.1 packages, claim documents and
verification semantics are unchanged; the report schema, \`reportVersion\`
(\`${REPORT_VERSION}\`), CLI commands and exit codes are unchanged.
\`pap --version\` prints \`papVersion support: ${SUPPORTED_PAP_VERSIONS.join(", ")}\`
and \`reportVersion support: ${REPORT_VERSION}\`.

- \`claims.relationEvidence\` and \`claims/relation-evidence.json\`: evidence bindings to an edge identity, a relation type or another evidence record, with target resolution, provenance references and recognition references.
- Edge identities in \`claims/relations.json\`: explicit \`edgeId\`, canonical \`rel:\` identities over percent-encoded components and sorted qualifiers.
- Target-scoped approvals in \`claims/reviews.json\`: \`target\`, \`semanticScope\`, \`validity\`, and \`rejected\`/\`disputed\`/\`unreviewed\` decisions; target-scoped approvals never aggregate into package-level \`humanReview\`.
- Half-open validity intervals \`[from, to)\` compared as absolute instants, with no new conflict diagnostic and no winner selection.
- V24c/V24d claim/package version compatibility: a v0.2 claim in a \`papVersion: "0.1"\` package is \`pap.package.claim-invalid\`; a v0.1 claim inside a \`papVersion: "0.2"\` package stays valid.

## What remains deferred

- v0.2 adds evidence and recognition semantics only: no trust, authority, admission or authorization claim, and no trust scoring, adjudication or auto-acceptance.
- The v0.1 deferred items remain: archive/OCI transport, Sigstore/SCITT, online revocation, signed human-review approvals, the in-toto adapter, multiple digest algorithms, and full text-layout standardization.

${h2Section(h2Evidence, implementationDigest)}

## What this does not claim

- **No signature.** RFC §9.1.1 encourages one and defers key management (RFC §14.1); the published checksum is the verification mechanism and no signature is produced.
- **Not reproducible across machines.** H2 same-environment reproducibility is recorded above for this build; cross-platform and cross-version determinism are not evidenced. The checksum pins *this* file.

## What a PASS does not prove

A \`PASS\` is a mechanical verification result over the declared checks and the policy supplied. It does not establish that a package's claims are true, that a signer is authorized, that a source is authentic, that a review is a trust or authorization decision, or that the package is legally enforceable. Valid target-scoped approvals are evidence claims excluded from package-level human review; malformed ones still fail claim validation.
`,
  "utf8",
);

process.stdout.write(
  `pap release: ${tag}\n` +
    `  ${info.filename}\n` +
    `  sha256 ${digest}\n` +
    `  implementationDigest ${implementationDigest}\n` +
    `  ${outDir}\n`,
);
