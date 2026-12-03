#!/usr/bin/env bun
/**
 * The two build steps that bind `implementationDigest` to the shipped bytes
 * (ODR-PAP-010 §3 item 3; ODR-PAP-007 §5.3).
 *
 * `bake` hashes the `dist/` that `tsc` just emitted and writes the result into
 * `src/version.build.ts`, the module `src/version.ts` takes its constant from.
 *
 * `verify` (script `digest:verify`) hashes the artifact a second time, writes the
 * module out again and compares. The emitted copy is what the artifact runs: it
 * was compiled from the previous pass's value, so it says whether this pass
 * reproduced the previous one. Equality of the emitted file and the freshly
 * rendered one is the statement "the artifact carries the digest of its own
 * bytes", which is what a release publishes.
 */

import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  GENERATED_FILE,
  GENERATED_MODULE,
  closureHashes,
  implementationDigestOf,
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

// The module that declares the digest is not hashed into it: it is the one file
// in the closure whose bytes the digest writes. Everything else under `dist/` is
// covered, including `version.js`, which imports it.
const files = closureHashes(dist, [GENERATED_FILE]);
// An empty closure would make the digest a constant of `id` and `version` —
// the failure mode this whole mechanism exists to remove. Refuse it here rather
// than in a test that only sees a healthy artifact.
if (files.length === 0) {
  fail(["pap build: dist/ holds no module to hash — refusing to derive a digest from nothing"]);
}
const digest = implementationDigestOf(identityFromTypesFile(typesFile), files);

if (mode === "bake") {
  const written = writeGeneratedModule(moduleFile, digest);
  process.stdout.write(
    `pap build: baked ${digest} over ${files.length} module(s) into ${path.relative(repoRoot, written)}\n`,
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
      `  hashing that dist/:  ${digest}`,
      "  the build did not reproduce: a further pass would still report the two",
      "  disagreeing, so shipping this artifact would publish a digest that",
      "  describes different bytes. Rebuild from clean: rm -rf dist && bun run build",
    ]);
  }
  writeGeneratedModule(moduleFile, digest);
  process.stdout.write(
    `pap build: dist/ hashes to ${digest}; the artifact carries it (${files.length} module(s))\n`,
  );
}
