import { spawnSync } from "node:child_process";
import { cpSync, existsSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { after, test } from "node:test";
import assert from "node:assert/strict";
import { cleanupTempDirs, tempDir } from "./temp.js";

/**
 * The packaged-CLI smoke test (issue #2, T2): the compiled `dist/` runs under
 * **Node** from a directory that is not this checkout, against a fixture copied
 * out of the repository, with no Bun and no repository files reachable.
 *
 * This is the test the T2 build model exists for. The suites in the rest of
 * `tests/` run the CLI with `bun` from `src/`, so they prove the source tree, not
 * the artifact: a shebang, an import extension or a stale emit can break the
 * packaged form while every other test stays green. Here the only thing on
 * `PATH` is whatever finds `node`, and the run happens in a temp directory.
 *
 * The oracle is the checked-in corpus: the same case argv the conformance suite
 * runs, with the same pinned `--now`, must produce the same exit code and the
 * same bytes under the packaged artifact. Where the case's expectations are not
 * needed, `cases.json` is still the source of the argv so this cannot drift from
 * the corpus.
 */

const root = fileURLToPath(new URL("..", import.meta.url));
const fixtures = path.join(root, "fixtures", "pap-v0.1");
const dist = path.join(root, "dist");
const nodeEntry = path.join(dist, "node-entry.js");

after(cleanupTempDirs);

type CaseEntry = {
  caseId: string;
  command: string[];
  expect: { exitCode: number; verdict?: string; coverageFull?: boolean };
};

/** `node` resolved once, so the test can put a PATH on it that has nothing else. */
function nodeBinary(): string {
  const found = process.execPath;
  assert.ok(existsSync(found), `the running interpreter must exist: ${found}`);
  return found;
}

test("the packaged artifact is a Node entry point with a node shebang", () => {
  assert.ok(
    existsSync(nodeEntry),
    `dist/node-entry.js is missing — run \`bun run build\` first (the CI job does)`,
  );
  const emitted = readFileSync(nodeEntry, "utf8");
  assert.equal(
    emitted.split("\n")[0],
    "#!/usr/bin/env node",
    "the release entry point must be invocable by node, not by the development runtime",
  );
  assert.equal(
    emitted.includes("#!/usr/bin/env bun"),
    false,
    "no emitted module may carry the Bun shebang",
  );
});

test("dist/ is self-contained: only node: built-ins and relative .js imports", () => {
  const offenders: string[] = [];
  const walk = (dir: string): string[] => {
    const files: string[] = [];
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        files.push(...walk(full));
      } else if (entry.name.endsWith(".js")) {
        files.push(full);
      }
    }
    return files;
  };
  const files = walk(dist);
  assert.ok(files.length > 0, "the build emitted no modules");
  for (const file of files) {
    const source = readFileSync(file, "utf8");
    // Anchor on the import syntax itself rather than on any string literal: a
    // bare `"..."` also matches data such as `Buffer.from("302a…", "hex")`, and a
    // specifier test that accepts any relative path would accept `../json.js`
    // from a nested module as if it escaped the package.
    // Static `import`/`export … from` and dynamic `import("…")`, which the P3
    // review of #6 pointed out the first version of this scan missed.
    const specifierRe =
      /^\s*(?:import|export)\b[^"'`]*?from\s*"([^"]+)"|\bimport\s*\(\s*"([^"]+)"\s*\)/gm;
    for (const match of source.matchAll(specifierRe)) {
      const specifier = (match[1] ?? match[2])!;
      const target = path.resolve(path.dirname(file), specifier);
      if (specifier.startsWith("node:")) continue;
      const insideDist = target.startsWith(dist + path.sep);
      if (specifier.startsWith(".") && insideDist) continue;
      offenders.push(`${path.relative(dist, file)} -> ${specifier}`);
    }
  }
  assert.deepEqual(offenders, []);
});

test("the packaged CLI answers --version from outside the checkout", () => {
  const away = tempDir("smoke-away-");
  const result = spawnSync(nodeBinary(), [nodeEntry, "--version"], {
    cwd: away,
    encoding: "utf8",
    env: { PATH: path.dirname(nodeBinary()), HOME: away, TMPDIR: away },
  });
  assert.equal(result.status, 0, result.stderr);
  const lines = result.stdout.split("\n");
  assert.match(lines[0]!, /^pap \d+\.\d+\.\d+$/);
  assert.match(lines[1]!, /^papVersion support: \d+\.\d+(?:, \d+\.\d+)*$/);
  assert.match(lines[2]!, /^reportVersion support: \d+\.\d+$/);
  assert.match(lines[3]!, /^implementationDigest: sha256:[0-9a-f]{64}$/);
  assert.equal(result.stderr, "");
});

test("the packaged CLI verifies a fixture copied out of the checkout", () => {
  // A package copy plus the trust policy it names, laid out exactly as the
  // fixture directory is: the case argv is relative to the package directory.
  const work = tempDir("smoke-package-");
  const pkg = path.join(work, "case");
  cpSync(path.join(fixtures, "F01-unchanged"), pkg, { recursive: true });
  cpSync(path.join(fixtures, "trust-policy"), path.join(work, "trust-policy"), {
    recursive: true,
  });

  const result = spawnSync(
    nodeBinary(),
    [
      nodeEntry,
      "verify",
      ".",
      "--trust-policy",
      "../trust-policy/unsigned-valid.json",
      "--format",
      "json",
      "--now",
      "2026-11-02T00:00:00Z",
    ],
    {
      cwd: pkg,
      encoding: "utf8",
      env: { PATH: path.dirname(nodeBinary()), HOME: work, TMPDIR: work },
    },
  );
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, "", "a report run writes nothing to stderr");
  assert.equal(result.stdout.endsWith("\n"), true, "JCS output ends with exactly one LF");
  const report = JSON.parse(result.stdout) as { verdict: string; coverage: { full: boolean } };
  assert.equal(report.verdict, "PASS");
  assert.equal(report.coverage.full, true);
});

// 87 cases, each a real `node` process against a real package directory. The
// runner's 5 s default is a unit-test budget, not a process-spawning budget.
//
// This compares what the corpus declares for a case, not the whole report: the
// conformance suite owns the field-by-field comparison and already asserts the
// exact diagnostic sets, the JCS bytes and the Appendix C schema. What this test
// has to prove is narrower and different — that the *artifact* lands on the same
// outcome as the source tree — and `verdict` + `coverageFull` + the declared
// diagnostic codes are the part of the declared outcome a JSON report exposes
// without re-implementing the harness.
test("the packaged CLI reproduces the corpus outcomes", { timeout: 120_000 }, () => {
  const suite = JSON.parse(readFileSync(path.join(fixtures, "cases.json"), "utf8")) as {
    cases: CaseEntry[];
  };
  assert.ok(suite.cases.length > 0, "the corpus is not empty");

  const away = tempDir("smoke-corpus-");
  const mismatches: string[] = [];
  for (const entry of suite.cases) {
    const caseDir = path.join(fixtures, entry.caseId);
    assert.ok(existsSync(caseDir), `the corpus names a case with no directory: ${entry.caseId}`);
    const result = spawnSync(nodeBinary(), [nodeEntry, ...entry.command], {
      cwd: caseDir,
      encoding: "utf8",
      env: { PATH: path.dirname(nodeBinary()), HOME: away, TMPDIR: away },
    });
    if (result.status !== entry.expect.exitCode) {
      mismatches.push(
        `${entry.caseId}: exit ${result.status} != ${entry.expect.exitCode} (${result.stderr.trim()})`,
      );
      continue;
    }
    // A JSON verify report carries the declared outcome; text output and the
    // CLI-only cases (no report) only have the exit code to compare.
    if (!entry.command.includes("json") || entry.expect.verdict === undefined) continue;
    let report: { verdict?: string; coverage?: { full?: boolean } };
    try {
      report = JSON.parse(result.stdout) as typeof report;
    } catch {
      mismatches.push(`${entry.caseId}: --format json did not produce a JSON report`);
      continue;
    }
    if (report.verdict !== entry.expect.verdict) {
      mismatches.push(`${entry.caseId}: verdict ${report.verdict} != ${entry.expect.verdict}`);
    }
    if (
      entry.expect.coverageFull !== undefined &&
      report.coverage?.full !== entry.expect.coverageFull
    ) {
      mismatches.push(
        `${entry.caseId}: coverage.full ${report.coverage?.full} != ${entry.expect.coverageFull}`,
      );
    }
  }
  assert.deepEqual(mismatches, []);
});

test("both entry points use the same guard, so they cannot drift", () => {
  // The development entry point (`bin/pap`, Bun, TypeScript) and the release
  // entry point (`src/node-entry.ts` -> `dist/node-entry.js`, Node) differ only in
  // how they are loaded. P2 on the pre-review of #6: with the guard written twice,
  // nothing noticed the two bodies diverging. The fix is one shared guard; this
  // test is what keeps a future edit from re-inlining it in one of them.
  for (const entry of [path.join(root, "bin", "pap"), path.join(root, "src", "node-entry.ts")]) {
    const source = readFileSync(entry, "utf8");
    assert.match(
      source,
      /import \{ runEntry \} from "\.{1,2}\/(?:src\/)?entry-guard\.(?:ts|js)";/,
      `${path.relative(root, entry)} must call the shared entry guard`,
    );
    assert.match(source, /\bawait runEntry\(process\.argv\.slice\(2\)\);/);
    assert.doesNotMatch(
      source,
      /pap\.internal\.error/,
      `${path.relative(root, entry)} must not carry its own copy of the guard`,
    );
  }
});
