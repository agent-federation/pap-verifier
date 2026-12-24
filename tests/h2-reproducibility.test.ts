import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { compare, readPins, treeHash } from "../scripts/h2-reproducibility.js";
import { identityFromTypesFile } from "../scripts/identity.js";
import { implementationDigestOf, releaseClosureHashes } from "../src/release-closure.js";
import type { H2Label, Pins, RunResult } from "../scripts/h2-reproducibility.js";
import { root } from "./support.js";
import { cleanupTempDirs, tempDir } from "./temp.js";

after(cleanupTempDirs);

/**
 * H2 same-environment reproducibility (issue #2 item 5).
 *
 * H2 asks whether a *second fresh environment*, under the same pins, produces
 * the same bytes (contract-builder `core-000-self-build-poc.md`). It does not
 * ask about cross-platform determinism, so the evidence is: two fresh trees, one
 * build each, every emitted module hashed and compared, no normalization.
 *
 * The comparison is unit-tested because the end-to-end run is slow and because a
 * comparison that only ever sees equal inputs is worthless: it has to be shown
 * to say NOT_REPRODUCIBLE when the bytes differ.
 */

const PINNED: Pins = {
  commit: "0".repeat(40),
  bun: "1.4.2",
  node: "v22.19.0",
  lockfileSha256: "a".repeat(64),
  os: "linux",
  arch: "x64",
  unpinned: [],
  sourceRepositoryClean: true,
  treeSha256: "b".repeat(64),
};

const TARBALL = "c".repeat(64);

const run = (
  environment: string,
  dist: Record<string, string>,
  digest = "sha256:" + "1".repeat(64),
  tarballSha256: string | undefined = TARBALL,
  tarballDigest = digest,
): RunResult => ({
  environment,
  buildExitCode: 0,
  dist,
  implementationDigest: digest,
  tarballSha256,
  tarballImplementationDigest: tarballDigest,
});

function label(first: RunResult, second: RunResult, pins = PINNED): H2Label {
  return compare(first, second, pins).label;
}

test("identical bytes under the same pins are REPRODUCIBLE_BYTE_IDENTICAL", () => {
  const files = { "cli.js": "aa", "text.js": "bb" };
  assert.equal(label(run("run-a", files), run("run-b", files)), "REPRODUCIBLE_BYTE_IDENTICAL");
});

test("a single differing byte is NOT_REPRODUCIBLE, not a softer label", () => {
  const { label: verdict, differences } = compare(
    run("run-a", { "cli.js": "aa", "text.js": "bb" }),
    run("run-b", { "cli.js": "aa", "text.js": "bc" }),
    PINNED,
  );
  assert.equal(verdict, "NOT_REPRODUCIBLE");
  assert.deepEqual(differences, ["text.js: bb != bc"]);
});

test("a module present in only one run is NOT_REPRODUCIBLE", () => {
  assert.equal(
    label(run("run-a", { "cli.js": "aa" }), run("run-b", { "cli.js": "aa", "extra.js": "cc" })),
    "NOT_REPRODUCIBLE",
  );
  assert.equal(
    label(run("run-a", { "cli.js": "aa", "gone.js": "dd" }), run("run-b", { "cli.js": "aa" })),
    "NOT_REPRODUCIBLE",
  );
});

test("the installed tarball digest must agree with the build digest within a run", () => {
  const files = { "cli.js": "aa" };
  const verdict = compare(
    run("run-a", files, "sha256:" + "1".repeat(64), TARBALL, "sha256:" + "2".repeat(64)),
    run("run-b", files, "sha256:" + "1".repeat(64)),
    PINNED,
  );
  assert.equal(verdict.label, "NOT_REPRODUCIBLE");
  assert.match(verdict.differences.join(), /installed tarball implementationDigest/);
});

test("a differing installed tarball digest is NOT_REPRODUCIBLE even with identical builds", () => {
  const files = { "cli.js": "aa" };
  const digest = "sha256:" + "1".repeat(64);
  const verdict = compare(
    run("run-a", files, digest),
    run("run-b", files, digest, TARBALL, "sha256:" + "2".repeat(64)),
    PINNED,
  );
  assert.equal(verdict.label, "NOT_REPRODUCIBLE");
  assert.match(verdict.differences.join(), /installed tarball implementationDigest/);
  assert.match(verdict.differences.join(), /tarball implementationDigest/);
});

test("a tarball with no installed implementationDigest is NOT_REPRODUCIBLE", () => {
  const files = { "cli.js": "aa" };
  const missing: RunResult = {
    ...run("run-b", files),
    tarballImplementationDigest: undefined,
  };
  const verdict = compare(run("run-a", files), missing, PINNED);
  assert.equal(verdict.label, "NOT_REPRODUCIBLE");
  assert.match(verdict.differences.join(), /installed npm tarball did not report/);
});

test("different implementationDigest is NOT_REPRODUCIBLE even with identical modules", () => {
  const files = { "cli.js": "aa" };
  assert.equal(
    label(
      run("run-a", files, "sha256:" + "1".repeat(64)),
      run("run-b", files, "sha256:" + "2".repeat(64)),
    ),
    "NOT_REPRODUCIBLE",
  );
});

test("a failed build is never a reproducibility label", () => {
  // Spec §5.5: a run that did not complete is INCONCLUSIVE. The point is that it
  // is never a *reproducibility* label in either direction — not NOT_REPRODUCIBLE
  // (which blames the bytes) and certainly not REPRODUCIBLE.
  const failed: RunResult = { ...run("run-b", { "cli.js": "aa" }), buildExitCode: 1 };
  assert.equal(label(run("run-a", { "cli.js": "aa" }), failed), "INCONCLUSIVE");
});

test("a dirty source repository is INCONCLUSIVE: those bytes are not the commit's", () => {
  // The first version of this harness certified a dirty tree against the commit
  // it named. Two copies of uncommitted work agree with each other and prove
  // nothing about the commit, so the label has to refuse.
  const dirty: Pins = { ...PINNED, sourceRepositoryClean: false };
  const files = { "cli.js": "aa" };
  const verdict = compare(run("run-a", files), run("run-b", files), dirty);
  assert.equal(verdict.label, "INCONCLUSIVE");
  assert.match(verdict.differences.join(), /not clean/);
});

test("a differing npm tarball is NOT_REPRODUCIBLE even when dist/ matches", () => {
  // The released bytes are the tarball: it carries schemas, README and the exec
  // bit as well as dist/. Comparing only the modules would leave it unattested.
  const files = { "cli.js": "aa" };
  assert.equal(
    compare(
      run("run-a", files, undefined, "d".repeat(64)),
      run("run-b", files, undefined, "e".repeat(64)),
      PINNED,
    ).label,
    "NOT_REPRODUCIBLE",
  );
});

test("a tarball missing from either run is NOT_REPRODUCIBLE", () => {
  const files = { "cli.js": "aa" };
  assert.equal(
    compare({ ...run("run-a", files), tarballSha256: undefined }, run("run-b", files), PINNED)
      .label,
    "NOT_REPRODUCIBLE",
  );
});

test("an install failure is INCONCLUSIVE, not NOT_REPRODUCIBLE", () => {
  // Spec §5.5: if an environment fails setup the comparison never happened, so
  // calling it a reproducibility defect points at the wrong cause. This was a
  // real bug: `installFailure` was recorded by runOnce and never read by compare.
  const files = { "cli.js": "aa" };
  const failed: RunResult = {
    ...run("run-b", files),
    buildExitCode: -1,
    dist: {},
    implementationDigest: "",
    installFailure: "bun install --frozen-lockfile failed",
  };
  const verdict = compare(run("run-a", files), failed, PINNED);
  assert.equal(verdict.label, "INCONCLUSIVE");
  assert.match(verdict.differences.join(), /dependencies were not installed/);
});

test("a run that did not complete is INCONCLUSIVE, not a byte difference", () => {
  const files = { "cli.js": "aa" };
  const noDigest: RunResult = { ...run("run-b", files), implementationDigest: "" };
  assert.equal(compare(run("run-a", files), noDigest, PINNED).label, "INCONCLUSIVE");
  const crashed: RunResult = { ...run("run-b", files), buildExitCode: 137 };
  const verdict = compare(run("run-a", files), crashed, PINNED);
  assert.equal(verdict.label, "INCONCLUSIVE");
  assert.match(verdict.differences.join(), /did not complete/);
});

test("the tree fingerprint ignores the local state the build does not read", () => {
  // `treeSha256` must describe the inputs the build actually sees. If it covered
  // dist/ or a cache, it would change on every build while the compared bytes
  // stayed the same — a fingerprint that says nothing about what was built.
  const dir = tempDir("h2-treehash-");
  mkdirSync(path.join(dir, "src"), { recursive: true });
  writeFileSync(path.join(dir, "src", "a.ts"), "export const a = 1;\n");
  const base = treeHash(dir);

  for (const local of [".npm", "dist", "release", "coverage", ".bun", "node_modules"]) {
    const target = path.join(dir, local);
    mkdirSync(target, { recursive: true });
    writeFileSync(path.join(target, "junk.bin"), "machine-local");
    assert.equal(treeHash(dir), base, `a change under ${local}/ must not change the fingerprint`);
  }

  // A change to real input must change it.
  writeFileSync(path.join(dir, "src", "a.ts"), "export const a = 2;\n");
  assert.notEqual(treeHash(dir), base, "a source change must change the fingerprint");
});

test("the fingerprint and the build-input copy exclude the same local state", () => {
  // A fingerprint describing one tree while the build receives another is worse
  // than no fingerprint. The two exclusions were hand-maintained and drifted:
  // `coverage/` was excluded from the hash and still copied into both
  // environments. Both must now be one policy, not two lists that happen to agree.
  //
  // The check is structural on purpose: a behavioural test cannot observe the
  // difference, because copying `coverage/` into both environments identically
  // does not change the compared bytes — which is exactly why the drift went
  // unnoticed.
  const source = readFileSync(path.join(root, "scripts", "h2-reproducibility.ts"), "utf8");
  const set = /const IGNORED_LOCAL_STATE = new Set\(\[([\s\S]*?)\]\)/.exec(source);
  assert.ok(set, "IGNORED_LOCAL_STATE must exist: it is the single exclusion policy");
  const declared = [...set![1]!.matchAll(/"([^"]+)"/g)].map((match) => match[1]!);

  // Both the copy loop and the hash must consult it rather than list entries.
  const uses = source.match(/IGNORED_LOCAL_STATE\.has\(entry\)/g) ?? [];
  assert.equal(uses.length, 2, "both the build-input copy and treeHash must use the shared set");

  for (const local of [
    "node_modules",
    "dist",
    "release",
    "coverage",
    ".npm",
    ".bun",
    ".agents",
    ".git",
  ]) {
    assert.ok(declared.includes(local), `${local} must be excluded from both`);
  }
  // And no exclusion may be re-listed by hand next to the copy.
  const copyLoop = /for \(const entry of readdirSync\(repoRoot\)\) \{([\s\S]*?)\n  \}/.exec(source);
  assert.ok(copyLoop, "the build-input copy loop must exist");
  assert.doesNotMatch(
    copyLoop![1]!.replace(/IGNORED_LOCAL_STATE\.has\(entry\)/g, ""),
    /entry === "/,
    "the copy loop must not keep its own list of exclusions",
  );
});

test("a missing pin makes the result INCONCLUSIVE, not reproducible", () => {
  // The H2 definition: "A missing pin makes the run INCONCLUSIVE." An unpinned
  // comparison that happens to match proves nothing about the declared inputs.
  const unpinned: Pins = { ...PINNED, unpinned: ["git commit"] };
  const files = { "cli.js": "aa" };
  assert.equal(label(run("run-a", files), run("run-b", files), unpinned), "INCONCLUSIVE");
});

test("no normalization is declared: a difference is never explained away", () => {
  // `REPRODUCIBLE_NORMALIZED` requires a *pre-declared* normalization. None is
  // declared, so CRLF-vs-LF and a differing trailing newline must both be
  // NOT_REPRODUCIBLE rather than silently tolerated.
  assert.equal(
    label(run("run-a", { "a.js": "x\r\n" }), run("run-b", { "a.js": "x\n" })),
    "NOT_REPRODUCIBLE",
  );
  assert.equal(
    label(run("run-a", { "a.js": "x\n" }), run("run-b", { "a.js": "x" })),
    "NOT_REPRODUCIBLE",
  );
});

test("the pins this repository reports are complete", () => {
  const pins = readPins();
  assert.deepEqual(pins.unpinned, [], "a pinned run needs commit, bun, node and bun.lock");
  assert.match(pins.commit, /^[0-9a-f]{40}$/);
  assert.match(pins.bun, /^\d+\.\d+\.\d+/);
  assert.match(pins.node, /^v\d+\./);
  assert.match(pins.lockfileSha256, /^[0-9a-f]{64}$/);
});

test("the end-to-end run reports REPRODUCIBLE_BYTE_IDENTICAL for this tree", {
  timeout: 600_000,
}, () => {
  // The slow half: two fresh trees, two builds. It is the evidence, so it runs.
  const result = spawnSync("bun", [path.join(root, "scripts", "h2-reproducibility.ts"), "--json"], {
    cwd: root,
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", HOME: root },
  });
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  const record = JSON.parse(result.stdout) as {
    label: string;
    normalization: null;
    differences: string[];
    pins: Pins;
    runs: RunResult[];
  };
  assert.equal(record.label, "REPRODUCIBLE_BYTE_IDENTICAL", record.differences.join("; "));
  // The run must be of a clean tree, and must attest the released tarball too.
  assert.equal(record.pins.sourceRepositoryClean, true);
  assert.match(record.pins.treeSha256, /^[0-9a-f]{64}$/);
  assert.match(record.runs[0]!.tarballSha256 ?? "", /^[0-9a-f]{64}$/);
  assert.equal(record.runs[0]!.tarballSha256, record.runs[1]!.tarballSha256);
  assert.match(record.runs[0]!.tarballImplementationDigest ?? "", /^sha256:[0-9a-f]{64}$/);
  assert.equal(
    record.runs[0]!.tarballImplementationDigest,
    record.runs[0]!.implementationDigest,
    "the installed tarball must report the digest of the build it was packed from",
  );
  assert.equal(record.runs[1]!.tarballImplementationDigest, record.runs[1]!.implementationDigest);
  assert.equal(record.normalization, null, "no normalization may be declared after the fact");
  const [first, second] = record.runs;
  assert.ok(Object.keys(first!.dist).length > 20, "the comparison covers the whole artifact");
  assert.deepEqual(first!.dist, second!.dist);
  assert.equal(first!.implementationDigest, second!.implementationDigest);
});

test("the checked-in H2 evidence fixture is a complete equality record", () => {
  const record = JSON.parse(readFileSync(path.join(root, "docs", "h2-evidence.json"), "utf8")) as {
    hypothesis: string;
    label: string;
    pins: Pins;
    runs: RunResult[];
    differences: string[];
    normalization: null;
    generatedAt: string;
  };
  assert.equal(record.hypothesis, "H2 same-environment reproducibility");
  assert.equal(record.label, "REPRODUCIBLE_BYTE_IDENTICAL");
  assert.deepEqual(record.differences, []);
  assert.equal(record.normalization, null);
  assert.equal(record.pins.sourceRepositoryClean, true);
  assert.deepEqual(record.pins.unpinned, []);
  assert.match(record.pins.commit, /^[0-9a-f]{40}$/);
  assert.match(record.pins.bun, /^\d+\.\d+\.\d+/);
  assert.match(record.pins.node, /^v\d+\./);
  assert.equal(record.pins.os, record.pins.os.toLowerCase());
  assert.equal(record.runs.length, 2);
  const [first, second] = record.runs;
  assert.ok(first !== undefined && second !== undefined);
  for (const run of [first, second]) {
    assert.match(run.implementationDigest, /^sha256:[0-9a-f]{64}$/);
    assert.match(run.tarballSha256 ?? "", /^[0-9a-f]{64}$/);
    assert.match(run.tarballImplementationDigest ?? "", /^sha256:[0-9a-f]{64}$/);
    assert.equal(
      run.tarballImplementationDigest,
      run.implementationDigest,
      "the installed tarball must report the build's closure digest",
    );
  }
  assert.equal(first!.implementationDigest, second!.implementationDigest);
  assert.equal(first!.tarballSha256, second!.tarballSha256);
  assert.equal(first!.tarballImplementationDigest, second!.tarballImplementationDigest);
  assert.match(record.generatedAt, /^\d{4}-\d{2}-\d{2}T/);
  // The fixture must describe the release closure currently in the tree, and
  // the lockfile the recorded run installed from, so stale evidence is caught.
  const lockfile = createHash("sha256")
    .update(readFileSync(path.join(root, "bun.lock")))
    .digest("hex");
  assert.equal(record.pins.lockfileSha256, lockfile);
  const current = implementationDigestOf(
    identityFromTypesFile(path.join(root, "src", "types.ts")),
    releaseClosureHashes(root),
  );
  assert.equal(first!.implementationDigest, current);
});

test("the H2 evidence doc records reproducible commands and schema impact", () => {
  const record = JSON.parse(readFileSync(path.join(root, "docs", "h2-evidence.json"), "utf8")) as {
    pins: Pins;
    runs: RunResult[];
  };
  const doc = readFileSync(path.join(root, "docs", "h2-reproducibility.md"), "utf8");
  assert.match(doc, /git checkout 42916041efc3292641597c2900822322c77ecff8/);
  assert.match(doc, /bun install --frozen-lockfile/);
  assert.match(doc, /bun run h2 --json/);
  assert.match(doc, /bun run build/);
  assert.ok(doc.includes("REPRODUCIBLE_BYTE_IDENTICAL"));
  assert.ok(doc.includes(record.pins.commit));
  assert.ok(doc.includes(record.runs[0]!.implementationDigest));
  assert.ok(doc.includes(record.runs[0]!.tarballSha256!));
  assert.match(doc, /tarballImplementationDigest/);
  assert.match(doc, /compatib/i);
});
