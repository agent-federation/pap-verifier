import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { jcs } from "../src/json.js";
import { releaseClosureDigest } from "../src/release-closure.js";
import { VERIFIER_ID, VERIFIER_VERSION } from "../src/types.js";
import { root } from "./support.js";
import { cleanupTempDirs, tempDir } from "./temp.js";

after(cleanupTempDirs);

/**
 * The packaged-install smoke test (issue #2, scope item 4, second half).
 *
 * `tests/package-smoke.test.ts` runs `dist/` in place; this one exercises the
 * path a user actually takes: `npm pack` the release shape, install the tarball
 * into a fresh prefix, and run the `pap` it installs from a directory that is
 * not the checkout. It is the only test that would notice a `files` allowlist
 * that omits the artifact, a `bin` that points at the Bun-only development entry
 * point, or an `exports` map that resolves to something unrunnable.
 *
 * Nothing from this checkout is on `PATH`, `NODE_PATH` is unset and `HOME` is a
 * throwaway directory, so a package that reached back into its own source tree
 * would fail rather than accidentally work.
 */

// Packing runs a full build, and installing runs npm: a process-spawning
// budget, not a unit-test one.
const SLOW = { timeout: 180_000 } as const;

type Packed = { tarball: string; files: string[]; dir: string };

/** The directory holding Node, and nothing else: what a bare install machine has. */
function nodeDir(): string {
  const found = spawnSync(
    "node",
    ["-e", "process.stdout.write(require('node:path').dirname(process.execPath))"],
    {
      encoding: "utf8",
    },
  );
  assert.equal(found.status, 0, "the release artifact targets Node; a test run needs Node on PATH");
  return found.stdout.trim();
}

/**
 * One pack for the whole file. `pack` runs a full build and a full install, and
 * every test here needs the same artifact — doing it per test meant four builds
 * and four ~220 MB tree copies, which is both slow and enough to exhaust `/tmp`
 * on a small runner.
 */
// `packOnce` is synchronous — sync fs calls and `spawnSync` — so the cache is a
// plain value, not a promise. It remembers the failure too: `??=` would retry a
// throwing right-hand side once per test, which is a full build each time.
let packedOnce: Packed | undefined;
let packFailure: unknown;

function packed(): Packed {
  if (packFailure !== undefined) throw packFailure;
  if (packedOnce === undefined) {
    try {
      packedOnce = packOnce();
    } catch (error) {
      packFailure = error;
      throw error;
    }
  }
  return packedOnce;
}

/** The release shape as a tarball, packed from a copy so the checkout is untouched. */
function packOnce(): Packed {
  const work = tempDir("pack-shape-");
  // Pack from a copy: `prepack` rewrites `dist/`, and a test must not mutate the
  // artifact the other suites read.
  const copy = path.join(work, "source");
  for (const entry of readdirSync(root)) {
    if (entry === "node_modules" || entry === ".git" || entry === ".agents") continue;
    cpSync(path.join(root, entry), path.join(copy, entry), { recursive: true });
  }
  // The build only reads its dependencies, so link them. Copying them is 215 MB
  // per call, and the copy is what made a four-test file fail with ENOSPC.
  symlinkSync(path.join(root, "node_modules"), path.join(copy, "node_modules"), "dir");
  const result = spawnSync("npm", ["pack", "--pack-destination", work], {
    cwd: copy,
    encoding: "utf8",
    // `prepack` shells out to Bun; keep the real PATH and a writable HOME.
    env: { PATH: process.env.PATH ?? "", HOME: work, CI: "1" },
  });
  assert.equal(result.status, 0, `npm pack failed:\n${result.stdout}\n${result.stderr}`);
  const tgz = readdirSync(work).filter((name) => name.endsWith(".tgz"));
  assert.equal(tgz.length, 1, `npm pack must write one tarball, wrote ${tgz.length}`);
  const tarball = path.join(work, tgz[0]!);
  const listing = spawnSync("tar", ["-tzf", tarball], { encoding: "utf8" });
  assert.equal(listing.status, 0, listing.stderr);
  return {
    tarball,
    files: listing.stdout.split("\n").filter((line) => line !== ""),
    dir: work,
  };
}

function install(tarball: string): string {
  const work = tempDir("pack-install-");
  const prefix = path.join(work, "prefix");
  mkdirSync(prefix, { recursive: true });
  const result = spawnSync("npm", ["install", "--prefix", prefix, "--no-save", tarball], {
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", HOME: work, CI: "1" },
  });
  assert.equal(result.status, 0, `npm install failed:\n${result.stdout}\n${result.stderr}`);
  return prefix;
}

test(
  "the tarball contains the artifact and the published inputs, and nothing else",
  SLOW,
  async () => {
    const artifact = packed();
    const files = artifact.files.map((file) => file.replace(/^package\//, ""));

    for (const required of ["package.json", "README.md", "LICENSE", "dist/node-entry.js"]) {
      assert.ok(files.includes(required), `the tarball is missing ${required}`);
    }
    assert.ok(
      files.filter((file) => file.startsWith("dist/")).length > 20,
      "the whole compiled verifier must ship, not a fragment",
    );
    assert.ok(
      files.filter((file) => file.startsWith("schemas/")).length >= 10,
      "the normative schemas ship as release inputs (ODR-PAP-007 §6.4)",
    );

    // What must not ship: tests, fixtures, the build tooling, the TypeScript
    // source, or the dev entry point (`bin/pap` runs TypeScript under Bun).
    const leaked = files.filter(
      (file) =>
        file.startsWith("tests/") ||
        file.startsWith("fixtures/") ||
        file.startsWith("scripts/") ||
        file.startsWith("src/") ||
        file.startsWith("bin/") ||
        file.endsWith(".ts") ||
        file.startsWith("node_modules/"),
    );
    assert.deepEqual(leaked, [], "the allowlist must exclude sources, tests and build tooling");

    for (const file of files) {
      const allowed =
        file === "package.json" ||
        file === "README.md" ||
        file === "LICENSE" ||
        file.startsWith("dist/") ||
        file.startsWith("schemas/");
      assert.ok(allowed, `${file} is not in the release allowlist`);
    }
  },
);

test("the pack copy needs no mkdir: cpSync creates the destination, files or dirs", () => {
  // Gemini flagged the copy loop as an ENOENT hazard, on the reading that a file
  // entry copied before a directory would fail because `copy/` does not exist
  // yet. It does not: `cpSync` creates missing parents for both a file and a
  // recursive directory copy, in Node and in Bun. Pinned so the rejection of
  // that finding stays checkable instead of resting on a reply.
  const work = tempDir("cp-missing-parent-");
  writeFileSync(path.join(work, "a.txt"), "a", "utf8");
  mkdirSync(path.join(work, "dir"));
  writeFileSync(path.join(work, "dir", "b.txt"), "b", "utf8");
  const target = path.join(work, "copy", "does", "not", "exist");

  cpSync(path.join(work, "a.txt"), path.join(target, "a.txt"));
  assert.equal(readFileSync(path.join(target, "a.txt"), "utf8"), "a");
  cpSync(path.join(work, "dir"), path.join(target, "dir"), { recursive: true });
  assert.equal(readFileSync(path.join(target, "dir", "b.txt"), "utf8"), "b");
});

test("a failing pack is not retried once per test", () => {
  // `??=` does not assign when its right-hand side throws, so an earlier
  // version re-ran the whole build for every test after a failure. The cache
  // now stores the failure.
  const source = readFileSync(new URL(import.meta.url), "utf8");
  assert.doesNotMatch(source, /\?\?=\s*\(?async/);
  assert.match(source, /if \(packFailure !== undefined\) throw packFailure;/);
});

test("the published engines require Node only, because the artifact needs no Bun", SLOW, () => {
  const artifact = packed();
  // A Bun engine requirement in the published manifest makes pnpm and
  // `engine-strict` npm refuse to install the verifier on a machine that has
  // everything it actually needs. Bun is a development runtime; the artifact
  // was just proven to run under Node alone.
  const installed = spawnSync("tar", ["-xzOf", artifact.tarball, "package/package.json"], {
    encoding: "utf8",
  });
  assert.equal(installed.status, 0, installed.stderr);
  const published = JSON.parse(installed.stdout) as { engines?: Record<string, string> };
  assert.deepEqual(
    Object.keys(published.engines ?? {}),
    ["node"],
    "the published engines must name Node and nothing else",
  );
  assert.match(published.engines!.node!, /^>=?\d+/);
});

test("the installed package runs `pap` without the checkout, without Bun", SLOW, () => {
  const artifact = packed();
  const prefix = install(artifact.tarball);

  const bin = path.join(prefix, "node_modules", ".bin", "pap");
  assert.ok(existsSync(bin), "npm must link the `pap` bin");
  // The linked bin must be the compiled artifact, not the TypeScript dev entry.
  const target = readFileSync(bin, "utf8");
  assert.doesNotMatch(
    target,
    /^#!.*\bbun\b/m,
    "the installed pap must not be the Bun-only development entry point",
  );

  const away = tempDir("pack-away-");
  const version = spawnSync(bin, ["--version"], {
    cwd: away,
    encoding: "utf8",
    env: { PATH: nodeDir(), HOME: away, TMPDIR: away },
  });
  assert.equal(version.status, 0, version.stderr);
  const lines = version.stdout.split("\n");
  assert.match(lines[0]!, /^pap \d+\.\d+\.\d+$/);
  assert.match(lines[3]!, /^implementationDigest: sha256:[0-9a-f]{64}$/);
  assert.doesNotMatch(
    lines[3]!,
    /sha256:0{64}/,
    "the installed artifact must carry its own digest, not the zero seed",
  );
  assert.equal(version.stderr, "");

  // The installed CLI derives `implementationDigest` from the closure it is
  // actually running from, so it must equal the digest of the files in this
  // installed prefix — not only the build digest the H2 harness recorded.
  const installedRoot = path.join(prefix, "node_modules", "@agent-federation", "pap-verifier");
  assert.equal(
    lines[3],
    `implementationDigest: ${releaseClosureDigest(
      { id: VERIFIER_ID, version: VERIFIER_VERSION },
      installedRoot,
    )}`,
  );
});

test("a byte change in the installed closure makes the prefix digest assertion fail", SLOW, () => {
  const artifact = packed();
  const prefix = install(artifact.tarball);
  const bin = path.join(prefix, "node_modules", ".bin", "pap");
  const installedRoot = path.join(prefix, "node_modules", "@agent-federation", "pap-verifier");
  const identity = { id: VERIFIER_ID, version: VERIFIER_VERSION };
  const away = tempDir("pack-mutation-");
  const env = { PATH: nodeDir(), HOME: away, TMPDIR: away };
  const digestLine = (): string => {
    const result = spawnSync(bin, ["--version"], { cwd: away, encoding: "utf8", env });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, "");
    return result.stdout.split("\n")[3]!;
  };

  const expectedDigest = releaseClosureDigest(identity, installedRoot);
  assert.equal(digestLine(), `implementationDigest: ${expectedDigest}`);

  // Append one byte to a shipped module: it still runs, and the installed
  // prefix no longer has the digest the assertion above expects.
  const shippedModule = path.join(installedRoot, "dist", "cli.js");
  writeFileSync(shippedModule, `${readFileSync(shippedModule, "utf8")} `, "utf8");
  const changed = digestLine();
  assert.notEqual(
    changed,
    `implementationDigest: ${expectedDigest}`,
    "a byte change in the installed closure must make the prefix digest assertion fail",
  );
  assert.equal(
    changed,
    `implementationDigest: ${releaseClosureDigest(identity, installedRoot)}`,
    "the installed CLI must report the digest of the changed installed closure",
  );
});

test("the installed package exposes the schemas and no library surface", SLOW, () => {
  const artifact = packed();
  const prefix = install(artifact.tarball);
  // Inside the prefix, so `node_modules` resolves up the tree the way a
  // consumer's own project directory would.
  const app = path.join(prefix, "app");
  mkdirSync(app, { recursive: true });
  const work = path.dirname(prefix);

  const run = (script: string): { status: number | null; stdout: string; stderr: string } =>
    spawnSync("node", ["-e", script], {
      cwd: app,
      encoding: "utf8",
      env: { PATH: nodeDir(), HOME: work, TMPDIR: work },
    });

  // The verifier is a CLI. Its release entry point runs the CLI on load, so a
  // `.` export would make `import "…"` print usage and exit 64 — the import
  // surface is deliberately absent, and asserting that keeps it absent.
  const pkgImport = run(
    'import("@agent-federation/pap-verifier").then(() => console.log("IMPORTED"))',
  );
  assert.equal(pkgImport.stdout.trim(), "", "importing the package must not run the CLI");
  assert.match(
    pkgImport.stderr,
    /ERR_PACKAGE_PATH_NOT_EXPORTED/,
    "the package has no library surface",
  );

  // The normative schemas ship as release inputs and must stay reachable.
  const schema = run(
    'console.log(require.resolve("@agent-federation/pap-verifier/schemas/verification-report.schema.json"))',
  );
  assert.equal(schema.status, 0, schema.stderr);
  assert.equal(
    schema.stdout.trim(),
    path.join(
      prefix,
      "node_modules",
      "@agent-federation",
      "pap-verifier",
      "schemas",
      "verification-report.schema.json",
    ),
    "the schema must resolve to the installed copy, not to some other tree",
  );

  // Internal modules are not a public surface, even though they ship in dist/.
  const internal = run('import("@agent-federation/pap-verifier/dist/cli.js")');
  assert.match(
    internal.stderr,
    /ERR_PACKAGE_PATH_NOT_EXPORTED/,
    "dist/ internals must not be importable",
  );
});

test("the installed package verifies a package it was not built next to", SLOW, () => {
  const artifact = packed();
  const prefix = install(artifact.tarball);

  // Copy a fixture out of this checkout and run against the copy: nothing the
  // verifier reads may come from the repository it was built in.
  const away = tempDir("pack-verify-away-");
  cpSync(path.join(root, "fixtures", "pap-v0.1", "F01-unchanged"), path.join(away, "case"), {
    recursive: true,
  });
  cpSync(path.join(root, "fixtures", "pap-v0.1", "trust-policy"), path.join(away, "trust-policy"), {
    recursive: true,
  });

  const bin = path.join(prefix, "node_modules", ".bin", "pap");
  const result = spawnSync(
    bin,
    [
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
      cwd: path.join(away, "case"),
      encoding: "utf8",
      env: { PATH: nodeDir(), HOME: away, TMPDIR: away },
    },
  );
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, "");
  const report = JSON.parse(result.stdout) as {
    verdict: string;
    coverage: { full: boolean };
    identities: { packageIdentity: string };
  };
  assert.equal(report.verdict, "PASS");
  assert.equal(report.coverage.full, true);
  assert.match(report.identities.packageIdentity, /^sha256:[0-9a-f]{64}$/);
});

/**
 * RFC §13.6 excludes verifier-local fields from cross-implementation
 * comparison: the per-check `checker` (which carries `implementationDigest`),
 * the report's `checkerIdentity` and `verificationRecordIdentity`, and the
 * `verifier` block's derived identity. The development CLI runs `src/` with the
 * zero seed; the release artifact carries the digest of its own bytes, so those
 * fields differ by design while every other byte of the report still matches.
 */
function comparable(document: any): any {
  const copy = JSON.parse(JSON.stringify(document));
  if (copy === null || typeof copy !== "object") return copy;
  for (const record of [
    ...(copy.checks ?? []),
    ...(copy.checkRecord === undefined || copy.checkRecord === null ? [] : [copy.checkRecord]),
  ]) {
    if (record !== null && typeof record === "object") {
      delete record.checker;
    }
  }
  if (copy.identities !== undefined && copy.identities !== null) {
    delete copy.identities.checkerIdentity;
    delete copy.identities.verificationRecordIdentity;
  }
  if (copy.verifier !== undefined && copy.verifier !== null) {
    delete copy.verifier.implementationDigest;
    delete copy.verifier.checkerIdentities;
  }
  return copy;
}

test("the installed package reproduces the in-repo Bun CLI reports for the corpus", SLOW, () => {
  const artifact = packed();
  const prefix = install(artifact.tarball);

  // Run from a copy of the corpus under a fresh temp directory: the installed
  // CLI's environment has no repository on PATH and no checkout in its cwd.
  const away = tempDir("pack-corpus-");
  const corpus = path.join(away, "pap-v0.1");
  cpSync(path.join(root, "fixtures", "pap-v0.1"), corpus, {
    recursive: true,
    verbatimSymlinks: true,
  });

  const bin = path.join(prefix, "node_modules", ".bin", "pap");
  // Bun is invoked by absolute path for the in-repo CLI, while the installed
  // CLI's PATH holds only Node: the packaged artifact must need nothing else.
  const bun = process.execPath;
  const devEntry = path.join(root, "bin", "pap");
  const env = { PATH: nodeDir(), HOME: away, TMPDIR: away };

  const mismatches: string[] = [];
  const compare = (label: string, argv: string[], cwd: string): void => {
    const dev = spawnSync(bun, [devEntry, ...argv], { cwd, encoding: "utf8", env });
    const pkg = spawnSync(bin, argv, { cwd, encoding: "utf8", env });
    if (pkg.error !== undefined || dev.error !== undefined) {
      mismatches.push(
        `${label}: spawn error (pkg: ${pkg.error?.message}, dev: ${dev.error?.message})`,
      );
      return;
    }
    if (pkg.status !== dev.status) {
      mismatches.push(`${label}: exit ${pkg.status} != ${dev.status}`);
      return;
    }
    if (pkg.stderr !== dev.stderr) {
      mismatches.push(`${label}: stderr differs`);
      return;
    }
    if (pkg.stdout === "" || dev.stdout === "") {
      if (pkg.stdout !== dev.stdout) {
        mismatches.push(`${label}: stdout mismatch (one is empty, the other is not)`);
      }
      return;
    }
    let pkgDocument: any;
    let devDocument: any;
    try {
      pkgDocument = JSON.parse(pkg.stdout);
      devDocument = JSON.parse(dev.stdout);
    } catch (error) {
      mismatches.push(`${label}: non-JSON stdout (${String(error)})`);
      return;
    }
    if (jcs(comparable(pkgDocument)) !== jcs(comparable(devDocument))) {
      mismatches.push(`${label}: comparable report differs`);
    }
  };

  // The Appendix F base package, then every corpus case from the copied corpus.
  compare(
    "base",
    ["verify", ".", "--format", "json", "--now", "2026-11-02T00:00:00Z"],
    path.join(corpus, "base"),
  );
  const suite = JSON.parse(readFileSync(path.join(corpus, "cases.json"), "utf8")) as {
    cases: { caseId: string; command: string[] }[];
  };
  assert.ok(suite.cases.length > 80, `the corpus ran ${suite.cases.length} cases`);
  for (const entry of suite.cases) {
    compare(entry.caseId, entry.command, path.join(corpus, entry.caseId));
  }
  assert.deepEqual(mismatches, []);
});
