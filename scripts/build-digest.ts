#!/usr/bin/env bun
/**
 * The two build steps that bind `implementationDigest` to the released bytes
 * (ODR-PAP-010 §3 item 3; ODR-PAP-007 §5.3).
 *
 * The hashed closure is the exact set of files the package ships: `package.json`,
 * `README.md`, `LICENSE`, `schemas/**`, and `dist/**` except the generated
 * `dist/version.build.js` that carries the digest (`src/release-closure.ts`).
 *
 * `bake` hashes that closure and writes the result into `src/version.build.ts`,
 * the module `src/version.ts` takes its baked constant from.
 *
 * `verify` (script `digest:verify`) hashes the closure a second time and compares
 * the emitted generated module against what that digest implies. The emitted
 * copy is what the artifact runs: it was compiled from the previous pass's value,
 * so it says whether this pass reproduced the previous one. Equality is the
 * statement "the artifact carries the digest of its own released bytes", which
 * is what a release publishes.
 */

import { existsSync, readFileSync } from "node:fs";
import type { ClosureFile } from "../src/build-digest.js";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  GENERATED_FILE,
  GENERATED_MODULE,
  implementationDigestOf,
  releaseClosureHashes,
  renderGeneratedModule,
  writeGeneratedModule,
} from "../src/build-digest.js";
import { identityFromTypesFile } from "./identity.js";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const dist = path.join(repoRoot, "dist");
const moduleFile = path.join(repoRoot, GENERATED_MODULE);
// The emitted copy: what the artifact runs. `version.build.ts` is its source,
// and this pass is about to overwrite that source, so only the emit can say what
// the bytes being checked were compiled from.
const emittedModule = path.join(dist, GENERATED_FILE);
const typesFile = path.join(repoRoot, "src", "types.ts");
const mode = process.argv[2];

function fail(lines: string[]): never {
  process.stderr.write(`${lines.join("\n")}\n`);
  process.exit(1);
}

if (mode !== "bake" && mode !== "verify") {
  process.stderr.write("usage: bun scripts/build-digest.ts <bake|verify>\n");
  process.exit(64);
}
if (!existsSync(dist)) {
  fail(["pap build: dist/ is missing — run `tsc -p tsconfig.build.json` first"]);
}

let files: ClosureFile[];
try {
  files = releaseClosureHashes(repoRoot);
} catch (error) {
  fail([`pap build: cannot hash the released closure: ${(error as Error).message}`]);
}
const digest = implementationDigestOf(identityFromTypesFile(typesFile), files);

if (mode === "bake") {
  const written = writeGeneratedModule(moduleFile, digest);
  process.stdout.write(
    `pap build: baked ${digest} over ${files.length} released file(s) into ${path.relative(repoRoot, written)}\n`,
  );
} else {
  if (!existsSync(emittedModule)) {
    fail([`pap build: ${path.relative(repoRoot, emittedModule)} is missing — tsc did not emit it`]);
  }
  const emitted = readFileSync(emittedModule, "utf8");
  const expected = renderGeneratedModule(digest);
  // The emitted module concatenates two literals (`"sha256:…" + "…"`, see
  // `renderGeneratedModule`), so compare the whole file — the statement about
  // the artifact is that the emit *is* the text this digest implies.
  if (emitted !== expected) {
    fail([
      "pap build: the artifact does not carry its own implementation digest",
      `  emitted into dist/:  ${/IMPLEMENTATION_DIGEST =[\s\S]*?;/.exec(emitted)?.[0] ?? "<none>"}`,
      `  hashing the release: ${digest}`,
      "  the build did not reproduce: a further pass would still report the two",
      "  disagreeing, so shipping this artifact would publish a digest that",
      "  describes different bytes. Rebuild from clean: rm -rf dist && bun run build",
    ]);
  }
  writeGeneratedModule(moduleFile, digest);
  process.stdout.write(
    `pap build: released closure hashes to ${digest}; the artifact carries it (${files.length} file(s))\n`,
  );
}
