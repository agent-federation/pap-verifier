#!/usr/bin/env bun
/**
 * H2 reproducibility evidence for the released bytes (issue #2 scope item 5).
 *
 * H2 is *same-environment* reproducibility: "a second fresh environment repeats
 * the declared build and produces equivalent outputs under the controlled inputs
 * and comparison policy" (contract-builder `core-000-self-build-poc.md`). It
 * explicitly does **not** show cross-platform or cross-version determinism, so
 * this harness pins the environment and runs the same build twice, from two
 * fresh trees, comparing bytes.
 *
 * The labels are the ones that document defines:
 *
 *   REPRODUCIBLE_BYTE_IDENTICAL  same inputDigest, same artifact SHA-256, same
 *                                released-closure implementationDigest, same pins
 *   REPRODUCIBLE_NORMALIZED      only a pre-declared, non-semantic difference
 *   NOT_REPRODUCIBLE             any other difference — never softened
 *   INCONCLUSIVE                 a pin is missing or an input is not pinned
 *
 * No normalization is applied: the build already emits deterministic bytes, and
 * declaring a normalization after seeing a difference would be the failure mode
 * H2 exists to catch.
 *
 *   bun run h2            # run it; exits non-zero unless BYTE_IDENTICAL
 *   bun run h2 --json     # the same, with the evidence record on stdout
 */

import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));

export type H2Label =
  | "REPRODUCIBLE_BYTE_IDENTICAL"
  | "REPRODUCIBLE_NORMALIZED"
  | "NOT_REPRODUCIBLE"
  | "INCONCLUSIVE"
  | "NOT_TESTED";

export interface Pins {
  commit: string;
  bun: string;
  node: string;
  lockfileSha256: string;
  os: string;
  arch: string;
  /** Anything that makes the environment uncontrolled. */
  unpinned: string[];
  /**
   * Whether the repository the evidence claims to be about was clean. A build of
   * a dirty tree is not a build of `commit`, so attesting those bytes to that
   * commit would be false provenance.
   */
  sourceRepositoryClean: boolean;
  /** Hash of the tree actually built, so a dirty run is still identifiable. */
  treeSha256: string;
}

export interface RunResult {
  /** Environment label used by the comparison. */
  environment: string;
  buildExitCode: number;
  /** SHA-256 of every file under `dist/`, keyed by POSIX relative path. */
  dist: Record<string, string>;
  /** Implementation digest derived from the released closure and carried by the artifact. */
  implementationDigest: string;
  /** The tarball the release would ship, if `npm pack` was run. */
  tarballSha256?: string;
  /**
   * The implementation digest the **installed** npm tarball reports for the same
   * closure. Additive optional field: existing record fields are unchanged and
   * older readers that ignore unknown keys keep working.
   */
  tarballImplementationDigest?: string;
  /** Set when the environment could not be prepared — never a success path. */
  installFailure?: string;
}

const sha256 = (bytes: Buffer | string): string => createHash("sha256").update(bytes).digest("hex");

/** Read the pins a reproducible run depends on, or say which are missing. */
export function readPins(): Pins {
  const commit = (() => {
    try {
      return execFileSync("git", ["rev-parse", "HEAD"], { cwd: repoRoot, encoding: "utf8" }).trim();
    } catch {
      return "";
    }
  })();
  const bun = spawnSync("bun", ["--version"], { encoding: "utf8" });
  const node = spawnSync("node", ["--version"], { encoding: "utf8" });
  const lockfile = path.join(repoRoot, "bun.lock");
  const unpinned: string[] = [];
  const dirty = (() => {
    try {
      return execFileSync("git", ["status", "--porcelain"], {
        cwd: repoRoot,
        encoding: "utf8",
      }).trim();
    } catch {
      return "git status unavailable";
    }
  })();
  if (commit === "") unpinned.push("git commit");
  if (bun.status !== 0) unpinned.push("bun version");
  if (node.status !== 0) unpinned.push("node version");
  if (!existsSync(lockfile)) unpinned.push("bun.lock");
  return {
    commit,
    bun: bun.status === 0 ? bun.stdout.trim() : "",
    node: node.status === 0 ? node.stdout.trim() : "",
    lockfileSha256: existsSync(lockfile) ? sha256(readFileSync(lockfile)) : "",
    os: process.platform,
    arch: process.arch,
    unpinned,
    sourceRepositoryClean: dirty === "",
    // A dirty run still produces evidence about *some* tree; hashing it keeps the
    // record honest instead of discarding the run.
    treeSha256: treeHash(repoRoot),
  };
}

/** Every emitted module, hashed, keyed by its path inside the artifact. */
export function hashDist(distDir: string): Record<string, string> {
  const found: Record<string, string> = {};
  const walk = (relative: string): void => {
    for (const entry of readdirSync(path.join(distDir, relative), { withFileTypes: true })) {
      const next = relative === "" ? entry.name : `${relative}/${entry.name}`;
      if (entry.isDirectory()) walk(next);
      else if (entry.isFile() && entry.name.endsWith(".js")) {
        found[next] = sha256(readFileSync(path.join(distDir, next)));
      }
    }
  };
  walk("");
  return found;
}

/** Local state that is not part of the tree a build is reproducible over. */
const IGNORED_LOCAL_STATE = new Set([
  "node_modules",
  ".git",
  ".agents",
  ".bun",
  ".npm",
  "dist",
  "release",
  "coverage",
]);

/**
 * A hash over the source tree the build reads, independent of `git`. Two runs of
 * the same dirty tree hash the same; two different trees do not. It is what makes
 * a dirty run identifiable instead of merely rejected.
 */
export function treeHash(dir: string): string {
  const hash = createHash("sha256");
  const walk = (relative: string): void => {
    let entries: string[];
    try {
      entries = readdirSync(path.join(dir, relative)).sort();
    } catch {
      return;
    }
    for (const entry of entries) {
      // The same policy the build-input copy uses. A fingerprint that covered
      // `dist/` would change on every build, including the one CI runs right
      // before this harness, while that directory is not an input at all.
      if (IGNORED_LOCAL_STATE.has(entry)) continue;
      const next = relative === "" ? entry : `${relative}/${entry}`;
      const stats = statSync(path.join(dir, next), { throwIfNoEntry: false });
      if (stats === undefined) continue;
      if (stats.isDirectory()) walk(next);
      else if (stats.isFile())
        hash
          .update(next)
          .update("\0")
          .update(readFileSync(path.join(dir, next)));
    }
  };
  walk("");
  return hash.digest("hex");
}

/**
 * Resolve an executable to an absolute path before spawning it. The harness runs
 * under Bun, so `Bun.which` resolves the same PATH the caller has; a missing
 * tool fails closed instead of falling back to a bare name (which could resolve
 * relative to the wrong directory or a writable PATH entry).
 */
function resolveExecutable(command: "node" | "npm"): string {
  const runtime = (globalThis as { Bun?: { which(name: string): string | null } }).Bun;
  const resolved = runtime?.which(command);
  if (resolved === null || resolved === undefined) {
    throw new Error(`H2 harness cannot locate ${command} on PATH`);
  }
  return resolved;
}

/** A minimal child environment, preserving only what Windows process startup needs. */
function isolatedEnv(values: {
  PATH: string;
  HOME: string;
  TMPDIR: string;
}): Record<string, string> {
  const env: Record<string, string> = { ...values };
  if (process.platform === "win32") {
    for (const key of ["SystemRoot", "windir"] as const) {
      const value = process.env[key];
      if (value !== undefined) env[key] = value;
    }
  }
  return env;
}

/**
 * The artifact the release publishes, packed from this tree. `prepack` rebuilds
 * inside `npm pack`, so it is taken from the already-built tree to avoid a second
 * build; the tarball is still the one a release would ship.
 */
function packTarball(tree: string, home: string): { path: string; sha256: string } | undefined {
  // `npm` writes a cache under `$HOME/.npm`. Inheriting the caller's HOME would
  // write outside the run — and when the caller's HOME is the repository, that
  // is how a cache ended up in a commit. Both runs get their own.
  const packed = spawnSync(
    resolveExecutable("npm"),
    ["pack", "--pack-destination", tree, "--ignore-scripts", "--json"],
    {
      cwd: tree,
      encoding: "utf8",
      env: { ...process.env, HOME: home, npm_config_ignore_scripts: "true" },
    },
  );
  if (packed.status !== 0) return undefined;
  try {
    const [info] = JSON.parse(packed.stdout) as { filename: string }[];
    const file = path.join(tree, info!.filename);
    return existsSync(file) ? { path: file, sha256: sha256(readFileSync(file)) } : undefined;
  } catch {
    return undefined;
  }
}

/** Install the packed tarball into a fresh prefix and read its reported digest. */
function installedTarballDigest(
  tarballPath: string,
  workRoot: string,
  environment: string,
  packageName: string,
  home: string,
): string | undefined {
  const prefix = path.join(workRoot, `${environment}-install`);
  const installHome = path.join(workRoot, `${environment}-install-home`);
  const away = path.join(workRoot, `${environment}-away`);
  rmSync(prefix, { recursive: true, force: true });
  rmSync(installHome, { recursive: true, force: true });
  rmSync(away, { recursive: true, force: true });
  mkdirSync(prefix, { recursive: true });
  mkdirSync(installHome, { recursive: true });
  mkdirSync(away, { recursive: true });
  const install = spawnSync(
    resolveExecutable("npm"),
    ["install", "--prefix", prefix, "--no-save", tarballPath],
    {
      cwd: workRoot,
      encoding: "utf8",
      env: { ...process.env, HOME: installHome, CI: "1" },
    },
  );
  if (install.status !== 0) return undefined;
  const entry = path.join(
    prefix,
    "node_modules",
    ...packageName.split("/"),
    "dist",
    "node-entry.js",
  );
  if (!existsSync(entry)) return undefined;
  const node = resolveExecutable("node");
  const run = spawnSync(node, [entry, "--version"], {
    cwd: away,
    encoding: "utf8",
    env: isolatedEnv({ PATH: path.dirname(node), HOME: home, TMPDIR: away }),
  });
  if (run.status !== 0) return undefined;
  return /^implementationDigest: (sha256:[0-9a-f]{64})$/m.exec(run.stdout)?.[1];
}

/** The implementation digest the built artifact reports for itself. */
function digestOf(distDir: string): string {
  const entry = path.join(distDir, "node-entry.js");
  const run = spawnSync("node", [entry, "--version"], { encoding: "utf8" });
  if (run.status !== 0) throw new Error(`node-entry.js --version failed: ${run.stderr}`);
  const digest = /^implementationDigest: (sha256:[0-9a-f]{64})$/m.exec(run.stdout)?.[1];
  if (digest === undefined) throw new Error("the artifact did not report an implementationDigest");
  return digest;
}

/**
 * One run: a fresh copy of the tree, a fresh build, and the artifact it emits.
 * The copy is what makes the environment "fresh": no `dist/`, no generated
 * module left over from an earlier run, nothing the previous run touched.
 */
export function runOnce(environment: string, workRoot: string): RunResult {
  const tree = path.join(workRoot, environment);
  rmSync(tree, { recursive: true, force: true });
  mkdirSync(tree, { recursive: true });
  // A fresh HOME too: `bun install` writes caches under it, and two runs sharing
  // one would be sharing state the comparison is supposed to rule out.
  const home = path.join(workRoot, `${environment}-home`);
  rmSync(home, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });

  // Copy only the sources. Dependencies are *installed* in each environment from
  // the same lockfile, as the spec's method requires: "fresh dependency
  // installation from the same lockfile ... neither environment inherits the
  // other's workspace, node_modules, cache". Copying `node_modules` would make
  // the two environments partly the same environment by construction, and would
  // leave the lockfile untested.
  for (const entry of readdirSync(repoRoot)) {
    // The same policy `treeHash` uses. Two hand-maintained lists already drifted
    // once (`coverage/` was in one and not the other), and a fingerprint that
    // describes a different tree than the one built is worse than none.
    if (IGNORED_LOCAL_STATE.has(entry)) continue;
    cpSync(path.join(repoRoot, entry), path.join(tree, entry), {
      recursive: true,
      verbatimSymlinks: true,
    });
  }
  const install = spawnSync("bun", ["install", "--frozen-lockfile"], {
    cwd: tree,
    encoding: "utf8",
    env: { ...process.env, HOME: home, PWD: tree },
  });
  if (install.status !== 0) {
    // An environment that could not be prepared is not a reproducibility result.
    return {
      environment,
      buildExitCode: -1,
      dist: {},
      implementationDigest: "",
      installFailure: (install.stderr || install.stdout || "bun install failed")
        .trim()
        .slice(0, 400),
    };
  }
  // The generated module is build output; starting from the seed is part of the
  // declared input, and a stale value would silently make the run non-fresh.
  writeFileSync(
    path.join(tree, "src", "version.build.ts"),
    readFileSync(path.join(repoRoot, "src", "version.build.ts")),
  );

  const build = spawnSync("bun", ["run", "build"], {
    cwd: tree,
    encoding: "utf8",
    env: { ...process.env, HOME: home, PWD: tree },
  });
  const dist = path.join(tree, "dist");
  const result: RunResult = {
    environment,
    buildExitCode: build.status ?? -1,
    dist: existsSync(dist) ? hashDist(dist) : {},
    implementationDigest: "",
  };
  if (result.buildExitCode === 0 && existsSync(path.join(dist, "node-entry.js"))) {
    result.implementationDigest = digestOf(dist);
    // What the release actually publishes is the npm tarball, which carries more
    // than `dist/` — schemas, README, package.json and the exec bit on the entry
    // point. Comparing only dist/ would leave the released bytes unattested, and
    // the installed package is what a user actually runs (`pap --version`).
    const packed = packTarball(tree, home);
    if (packed !== undefined) {
      result.tarballSha256 = packed.sha256;
      const packageName = (
        JSON.parse(readFileSync(path.join(repoRoot, "package.json"), "utf8")) as {
          name: string;
        }
      ).name;
      result.tarballImplementationDigest = installedTarballDigest(
        packed.path,
        workRoot,
        environment,
        packageName,
        home,
      );
    }
  }
  return result;
}

/** Compare two runs under the declared policy. No normalization is declared. */
export function compare(
  first: RunResult,
  second: RunResult,
  pins: Pins,
): {
  label: H2Label;
  differences: string[];
} {
  if (pins.unpinned.length > 0) {
    return {
      label: "INCONCLUSIVE",
      differences: pins.unpinned.map((pin) => `unpinned input: ${pin}`),
    };
  }
  // The spec requires a clean source repository before the run: two copies of a
  // dirty tree agree with each other, and prove nothing about the commit they
  // name. This is the case that made the first version of this harness overclaim.
  if (!pins.sourceRepositoryClean) {
    return {
      label: "INCONCLUSIVE",
      differences: ["the source repository was not clean; the bytes are not the commit's"],
    };
  }
  // The spec's outcome rule (§5.5): if an environment fails setup or does not
  // complete, the result is INCONCLUSIVE — the comparison never happened, so
  // "the outputs differ" would be the wrong claim. It would also read as a
  // reproducibility defect when the actual cause is a broken install.
  const setupFailures: string[] = [];
  for (const run of [first, second]) {
    if (run.installFailure !== undefined) {
      setupFailures.push(
        `${run.environment}: dependencies were not installed (${run.installFailure})`,
      );
    } else if (run.buildExitCode !== 0) {
      setupFailures.push(
        `${run.environment}: the build did not complete (exit ${run.buildExitCode})`,
      );
    } else if (run.implementationDigest === "") {
      setupFailures.push(`${run.environment}: the run produced no implementationDigest`);
    }
  }
  if (setupFailures.length > 0) {
    return { label: "INCONCLUSIVE", differences: setupFailures };
  }
  const differences: string[] = [];
  const names = new Set([...Object.keys(first.dist), ...Object.keys(second.dist)]);
  for (const name of [...names].sort()) {
    const left = first.dist[name];
    const right = second.dist[name];
    if (left === undefined) differences.push(`${name}: only in ${second.environment}`);
    else if (right === undefined) differences.push(`${name}: only in ${first.environment}`);
    else if (left !== right)
      differences.push(`${name}: ${left.slice(0, 16)} != ${right.slice(0, 16)}`);
  }
  if (first.implementationDigest !== second.implementationDigest) {
    differences.push(
      `implementationDigest: ${first.implementationDigest} != ${second.implementationDigest}`,
    );
  }
  // The released artifact, not just the modules it contains.
  if (first.tarballSha256 === undefined || second.tarballSha256 === undefined) {
    differences.push("the npm tarball was not produced in both runs");
  } else if (first.tarballSha256 !== second.tarballSha256) {
    differences.push(
      `tarball: ${first.tarballSha256.slice(0, 16)} != ${second.tarballSha256.slice(0, 16)}`,
    );
  }
  // The installed tarball is the artifact a user runs: its own `--version`
  // digest must agree with the build it came from, and between the two runs.
  for (const run of [first, second]) {
    if (
      run.tarballImplementationDigest !== undefined &&
      run.tarballImplementationDigest !== run.implementationDigest
    ) {
      differences.push(
        `${run.environment}: installed tarball implementationDigest ` +
          `${run.tarballImplementationDigest} != build implementationDigest ` +
          `${run.implementationDigest}`,
      );
    }
  }
  if (
    first.tarballImplementationDigest === undefined ||
    second.tarballImplementationDigest === undefined
  ) {
    differences.push(
      "the installed npm tarball did not report an implementationDigest in both runs",
    );
  } else if (first.tarballImplementationDigest !== second.tarballImplementationDigest) {
    differences.push(
      `tarball implementationDigest: ${first.tarballImplementationDigest} != ` +
        `${second.tarballImplementationDigest}`,
    );
  }
  return {
    label: differences.length === 0 ? "REPRODUCIBLE_BYTE_IDENTICAL" : "NOT_REPRODUCIBLE",
    differences,
  };
}

function main(): void {
  const json = process.argv.includes("--json");
  const pins = readPins();
  // The scratch root must live outside the tree being copied: `runOnce` copies
  // the repository, and a scratch directory inside `node_modules` would be
  // copied into itself. `tmpdir()` is the honest place for a fresh environment.
  const workRoot = mkdtempSync(path.join(tmpdir(), "pap-h2-"));
  process.stderr.write(`pap h2: fresh environments under ${workRoot}\n`);

  const first = runOnce("run-a", workRoot);
  const second = runOnce("run-b", workRoot);
  const { label, differences } = compare(first, second, pins);

  const record = {
    // The record is the evidence: what was pinned, what was built, what differed.
    hypothesis: "H2 same-environment reproducibility",
    label,
    pins,
    runs: [first, second],
    differences,
    normalization: null,
    generatedAt: new Date().toISOString(),
    scratch: "a fresh temporary directory, removed after the run",
  };

  rmSync(workRoot, { recursive: true, force: true });

  if (json) process.stdout.write(`${JSON.stringify(record, null, 2)}\n`);
  else {
    process.stdout.write(
      [
        "pap h2: same-environment reproducibility",
        `  labels   ${label}`,
        `  pins     ${pins.bun} / ${pins.node} / ${pins.os}-${pins.arch}`,
        `  commit   ${pins.commit.slice(0, 12) || "<none>"}`,
        `  modules  ${Object.keys(first.dist).length} in each run`,
        `  digest   ${first.implementationDigest}`,
        `  tarball  ${first.tarballSha256 ?? "<none>"} (installed digest ${first.tarballImplementationDigest ?? "<none>"})`,
        ...differences.map((line) => `  DIFF    ${line}`),
        "",
      ].join("\n"),
    );
  }
  process.exit(label === "REPRODUCIBLE_BYTE_IDENTICAL" ? 0 : 1);
}

if (import.meta.main) main();
