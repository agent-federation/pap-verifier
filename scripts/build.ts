#!/usr/bin/env bun
/**
 * The release build: `tsc` plus the derivation of `implementationDigest` from
 * the bytes it emits. Run by `bun run build`, and by `pretest` so the suites
 * always see the same artifact a release would ship.
 *
 * Why two passes. `src/version.ts` imports its constant from the generated
 * `src/version.build.ts`, so the constant is a compiler input: whatever
 * `dist/` declares depends on what was baked *before* `tsc` ran. A single pass
 * can only ever describe the previous emit — bake, compile, and the emitted
 * constant is one build stale. The second pass hashes an emit that already
 * carries the value being hashed; if that value is right the hash reproduces it
 * and the two passes agree, which is the fixed point `digest:verify` asserts.
 *
 * A build that cannot reach the fixed point in the allowed passes is not
 * reproducible, and shipping it would publish an `implementationDigest` that
 * describes some other artifact. It exits non-zero instead.
 */

import { existsSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { GENERATED_MODULE, renderGeneratedModule } from "../src/build-digest.js";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const MAX_PASSES = 3;

/** The committed text of the tracked module: the same module, declaring zero. */
const ZERO_SEED = renderGeneratedModule(`sha256:${"0".repeat(64)}`);

function run(command: string, args: string[]): number {
  const result = spawnSync(command, args, { cwd: repoRoot, stdio: "inherit" });
  if (result.error !== undefined) {
    process.stderr.write(`pap build: cannot run ${command}: ${result.error.message}\n`);
    return 1;
  }
  return result.status ?? 1;
}

// A stale `dist/` from an earlier checkout can contain modules the current
// source no longer has; hashing into it would count files `tsc` will not
// overwrite. The build owns `dist/`, so it starts from nothing.
rmSync(path.join(repoRoot, "dist"), { recursive: true, force: true });

for (let pass = 1; pass <= MAX_PASSES; pass += 1) {
  if (run("bunx", ["tsc", "-p", "tsconfig.build.json"]) !== 0) {
    process.exit(1);
  }
  if (!existsSync(path.join(repoRoot, "dist"))) {
    process.stderr.write("pap build: tsc emitted no dist/\n");
    process.exit(1);
  }
  if (run("bun", [path.join(repoRoot, "scripts", "build-digest.ts"), "bake"]) !== 0) {
    process.exit(1);
  }
  // `verify` re-derives the digest from the emit on disk and compares it with
  // what that emit was compiled from. Equal means this pass reproduced the
  // previous one; the artifact is its own description and the build is done.
  const verify = spawnSync("bun", [path.join(repoRoot, "scripts", "build-digest.ts"), "verify"], {
    cwd: repoRoot,
    encoding: "utf8",
  });
  // A spawn failure (ENOENT, EAGAIN, resource limits) leaves `status` null and
  // `error` set. Without this check it would fall through to the non-convergence
  // message below and send the reader hunting for a reproducibility bug that
  // does not exist.
  if (verify.error !== undefined) {
    process.stderr.write(`pap build: cannot run the verify step: ${verify.error.message}\n`);
    process.exit(1);
  }
  if (verify.status === 0) {
    process.stdout.write(verify.stdout);
    process.stdout.write(`pap build: fixed point at pass ${pass}/${MAX_PASSES}\n`);
    // Leave the tracked source as the seed again. `dist/` carries the value and
    // is what ships; `src/version.build.ts` must stay the thing a clean checkout
    // starts from, or every later build begins at pass 1 with a baked value and
    // the two-pass convergence is never exercised again.
    writeFileSync(path.join(repoRoot, GENERATED_MODULE), ZERO_SEED, "utf8");
    process.exit(0);
  }
  if (pass === MAX_PASSES) {
    process.stderr.write(verify.stdout ?? "");
    process.stderr.write(verify.stderr ?? "");
  }
}

process.stderr.write(
  `pap build: no fixed point after ${MAX_PASSES} passes — the implementationDigest does not\n` +
    "  describe the artifact it ships with. This is a reproducibility bug in the build,\n" +
    "  not something to work around by hand-editing src/version.build.ts\n",
);
process.exit(1);
