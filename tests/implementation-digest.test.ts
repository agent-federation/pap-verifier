import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  cpSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import {
  GENERATED_FILE,
  GENERATED_MODULE,
  IMPLEMENTATION_DIGEST_DOMAIN,
  IMPLEMENTATION_DIGEST_SCHEME,
  RELEASE_CLOSURE_ROOTS,
  closureHashes,
  domainDigest,
  implementationDigestOf,
  releaseClosureFiles,
  releaseClosureHashes,
  renderGeneratedModule,
} from "../src/build-digest.js";
import { identityFromTypesFile } from "../scripts/identity.js";
import { domainHash } from "../src/digest.js";
import { jcs } from "../src/json.js";
import { ZERO_DIGEST } from "../src/types.js";
import { CHECKER, checkerIdentity } from "../src/version.js";
import { root } from "./support.js";
import { cleanupTempDirs, tempDir } from "./temp.js";

after(cleanupTempDirs);

/**
 * `implementationDigest` is a claim the artifact makes about itself (RFC §5.8;
 * ODR-PAP-010 §3 item 3). These tests make it a property: the running value is
 * the digest of the package's released closure (`package.json`, README, LICENSE,
 * `schemas/**`, `dist/**` except the generated digest module); a changed byte
 * changes it; the packaged CLI reports the digest of the closure it runs from; the
 * development entry fails closed without that closure; the derivation is RFC §5's
 * construction and feeds `checkerIdentity`. Mutations run on copies, never on
 * the checkout's closure.
 */

const dist = path.join(root, "dist");

// The value the artifact carries. `src/version.build.ts` is deliberately left at
// its zero seed by the build, so reading the source would say "seed"; the emitted
// module carries the digest a user sees.
const emittedDigest: string = (() => {
  const text = readFileSync(path.join(dist, GENERATED_FILE), "utf8");
  // The module is `"sha256:…" + "…"`, so the value is the two halves joined and
  // the first half already carries the single `sha256:` prefix.
  return [...text.matchAll(/"([0-9a-z]+:[0-9a-f]*|[0-9a-f]+)"/g)].map((part) => part[1]!).join("");
})();

/** Copy the package's released closure into a fresh root, for mutations. */
function copyReleaseClosure(destination: string): string {
  mkdirSync(destination, { recursive: true });
  for (const entry of RELEASE_CLOSURE_ROOTS) {
    cpSync(path.join(root, entry), path.join(destination, entry), { recursive: true });
  }
  return destination;
}

/** The digest of a package root, derived the way the build and runtime derive it. */
function digestOfRelease(closureRoot: string): string {
  return implementationDigestOf(
    identityFromTypesFile(path.join(root, "src", "types.ts")),
    releaseClosureHashes(closureRoot),
  );
}

/** Every file under the declared release roots, minus the digest's carrier. */
function declaredReleaseFiles(): string[] {
  const found: string[] = [];
  const walk = (relative: string): void => {
    for (const entry of readdirSync(path.join(root, relative), { withFileTypes: true })) {
      const next = `${relative}/${entry.name}`;
      if (entry.isDirectory()) walk(next);
      else if (entry.isFile()) found.push(next);
    }
  };
  for (const entry of RELEASE_CLOSURE_ROOTS) {
    if (lstatSync(path.join(root, entry)).isDirectory()) walk(entry);
    else found.push(entry);
  }
  return found
    .filter((file) => file !== `dist/${GENERATED_FILE}`)
    .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
}

test("the running code's digest is the digest of the released closure", () => {
  // The development entry derives the same value at runtime that the build
  // baked into the artifact, because both hash the same released bytes.
  assert.equal(
    emittedDigest,
    digestOfRelease(root),
    "the digest the artifact carries must be the digest of its released closure",
  );
  assert.equal(
    CHECKER.implementationDigest,
    emittedDigest,
    "the running code's digest must be the closure-derived value, not a seed",
  );
  assert.notEqual(CHECKER.implementationDigest, ZERO_DIGEST);
});

test("bake refuses a tree with no released closure instead of hashing a constant", () => {
  // The guard is in the `bake` step, which resolves the package root from the
  // repository layout. Building in the real checkout would clobber the artifact
  // this file is about, so the script runs in a copy with `src/`, `scripts/` and
  // an empty `package.json` root but no built release closure.
  const fake = path.join(tempDir("digest-hollow-"), "repo");
  cpSync(path.join(root, "scripts"), path.join(fake, "scripts"), { recursive: true });
  cpSync(path.join(root, "src"), path.join(fake, "src"), { recursive: true });
  cpSync(path.join(root, "package.json"), path.join(fake, "package.json"));
  symlinkSync(path.join(root, "node_modules"), path.join(fake, "node_modules"), "junction");
  const script = path.join(fake, "scripts", "build-digest.ts");
  const result = spawnSync("bun", [script, "bake"], { cwd: fake, encoding: "utf8" });
  assert.equal(result.status, 1, "bake must fail closed when the closure is absent");
  assert.match(result.stderr, /dist\/ is missing|missing dist|cannot hash the released closure/);
});

test("the development entry fails closed when no released closure exists", () => {
  // `bun run pap` / `bun src/cli.ts` runs TypeScript from `src/`; with no built
  // `dist/` there is no released closure to hash. It must not silently report the
  // zero seed. Running the copied `src/` from a fake package root exercises that
  // path without touching the real checkout.
  const fake = tempDir("digest-dev-noclosure-");
  cpSync(path.join(root, "src"), path.join(fake, "src"), { recursive: true });
  const result = spawnSync("bun", [path.join(fake, "src", "cli.ts"), "--version"], {
    cwd: fake,
    encoding: "utf8",
  });
  assert.equal(result.status, 70, result.stderr);
  assert.equal(result.stdout, "", "no digest claim may be printed");
  assert.match(result.stderr, /release closure|missing dist/);
  assert.doesNotMatch(result.stdout, /0000000000000000/);
});

test("the packaged CLI reports the digest of the released closure it runs from", () => {
  // A packaged copy reports the same value as the in-repo derivation for the same
  // closure, and changing one shipped byte changes what the packaged CLI prints
  // instead of silently keeping the old identity.
  const packageRoot = copyReleaseClosure(tempDir("digest-packaged-cli-"));
  const entry = path.join(packageRoot, "dist", "node-entry.js");
  const run = () =>
    spawnSync("node", [entry, "--version"], {
      cwd: packageRoot,
      encoding: "utf8",
    });
  const digestLine = (stdout: string): string =>
    /^implementationDigest: (sha256:[0-9a-f]{64})$/m.exec(stdout)?.[1] ?? "<missing>";

  const before = run();
  assert.equal(before.status, 0, before.stderr);
  assert.equal(digestLine(before.stdout), CHECKER.implementationDigest);
  assert.equal(digestLine(before.stdout), emittedDigest);

  const schema = path.join(packageRoot, "schemas", "verification-report.schema.json");
  writeFileSync(schema, `${readFileSync(schema, "utf8")} `);
  const after = run();
  assert.equal(after.status, 0, after.stderr);
  assert.equal(after.stderr, "");
  assert.notEqual(
    digestLine(after.stdout),
    digestLine(before.stdout),
    "one changed artifact byte must change the packaged CLI's digest",
  );
  assert.equal(digestLine(after.stdout), digestOfRelease(packageRoot));
});

test("the build leaves the tracked module at its seed, so the next build re-proves convergence", () => {
  const seed = readFileSync(path.join(root, GENERATED_MODULE), "utf8");
  // The renderer splits the literal at 12 characters, so the first half is
  // `sha256:` plus five zeros and the second is the remaining 52.
  assert.match(
    seed,
    /sha256:0{5}" \+ "0{52}/,
    "the committed source must be the zero seed, not a baked value",
  );
  assert.equal(seed, renderGeneratedModule(ZERO_DIGEST));
  assert.notEqual(emittedDigest, ZERO_DIGEST, "the artifact must not carry the seed");
  assert.equal(
    readFileSync(path.join(dist, GENERATED_FILE), "utf8"),
    renderGeneratedModule(emittedDigest),
    "the emitted module must be the generated text for the baked digest",
  );
});

test("the closure is exactly the declared release files, minus the digest's carrier", () => {
  const files = releaseClosureFiles(root);
  assert.deepEqual(
    files,
    declaredReleaseFiles(),
    "every declared release root is hashed, and only those, sans dist/version.build.js",
  );
  assert.equal(files.includes(`dist/${GENERATED_FILE}`), false, "the carrier is excluded");
  assert.equal(files.includes("dist/version.js"), true, "the module importing the digest is in");
  assert.ok(
    files.filter((file) => file.startsWith("dist/")).length > 20,
    "the closure covers the whole compiled verifier",
  );
  assert.ok(
    files.some((file) => file.startsWith("schemas/")),
    "the declared schemas are in the released closure",
  );
  for (const shipped of ["package.json", "README.md", "LICENSE"]) {
    assert.ok(files.includes(shipped), `${shipped} is part of the released closure`);
  }
  for (const excluded of [
    "src/cli.ts",
    "tests/implementation-digest.test.ts",
    "scripts/build.ts",
  ]) {
    assert.equal(files.includes(excluded), false, `${excluded} is not shipped`);
  }
  assert.deepEqual(
    closureHashes(root).map((file) => file.path),
    files,
    "closureHashes hashes exactly the closure files in order",
  );
});

test("a failed verify step is reported as a spawn failure, not as non-convergence", () => {
  // `spawnSync` leaves `status` null when it cannot start the process. Reporting
  // that as "no fixed point after N passes" would send the reader looking for a
  // reproducibility bug in a build that never ran the check.
  const source = readFileSync(path.join(root, "scripts", "build.ts"), "utf8");
  assert.match(
    source,
    /if \(verify\.error !== undefined\) \{\s*process\.stderr\.write\(`pap build: cannot run the verify step/,
    "the build driver must branch on `verify.error` before reading `verify.status`",
  );
  // And the semantics it guards against, so the assertion above cannot rot:
  const failed = spawnSync("/nonexistent-binary-for-digest-test", [], { encoding: "utf8" });
  assert.notEqual(failed.error, undefined, "a spawn that cannot start sets `error`");
  // Node reports `null`, Bun `undefined`; what matters is that it is never a
  // pass count, which is exactly why reading `status` alone misreports it.
  assert.equal(
    failed.status ?? null,
    null,
    "and never reports a status a caller could read as success",
  );
});

test("identity is read from the syntax tree, so a valid edit to types.ts cannot break the build", () => {
  // The first version matched one literal spelling with a regex, and adding a
  // type annotation — a valid, formatter-applied edit — failed the build on
  // text that `tsc` accepts. Read the initializers instead: quoting, spacing,
  // annotations and comments must all be irrelevant, and the values must be
  // the ones `src/types.ts` actually exports.
  const identity = identityFromTypesFile(path.join(root, "src", "types.ts"));
  const version = identity.version;
  const variants = [
    `export const VERIFIER_ID: string = "pap.verifier.reference";\nexport const VERIFIER_VERSION : string = "${version}";\n`,
    `export const VERIFIER_ID = 'pap.verifier.reference';\nexport const VERIFIER_VERSION='${version}';\n`,
    `/* docs */ export const VERIFIER_ID =\n  "pap.verifier.reference"; // trailing\nexport\n  const VERIFIER_VERSION = \`${version}\`;\n`,
  ];
  for (const [index, text] of variants.entries()) {
    const file = path.join(tempDir(`types-variant-${index}-`), "types.ts");
    writeFileSync(file, text, "utf8");
    assert.deepEqual(
      identityFromTypesFile(file),
      identity,
      `variant ${index} must read the same identity`,
    );
  }
  assert.equal(identity.id, CHECKER.id);
  assert.equal(identity.version, CHECKER.version);
});

test("a non-literal identity constant fails loudly rather than being guessed", () => {
  const file = path.join(tempDir("types-computed-"), "types.ts");
  writeFileSync(file, 'export const VERIFIER_ID = "pap." + "verifier.reference";\n', "utf8");
  assert.throws(() => identityFromTypesFile(file), /must be initialised with a string literal/);
  writeFileSync(file, 'export const VERIFIER_CONTACT = "x";\n', "utf8");
  assert.throws(() => identityFromTypesFile(file), /no exported VERIFIER_ID or VERIFIER_VERSION/);
});

test("the canonical projection does not depend on caller key insertion order", () => {
  const identity = identityFromTypesFile(path.join(root, "src", "types.ts"));
  const files = releaseClosureHashes(root);
  const reversedKeys = files.map((file) => ({ sha256: file.sha256, path: file.path }));
  assert.equal(
    implementationDigestOf(identity, reversedKeys),
    implementationDigestOf(identity, files),
    "the JCS projection must emit path then sha256 regardless of object key order",
  );
});

test("a changed byte in a shipped module changes the digest", () => {
  // Copy the released closure, mutate one module the way a different
  // implementation of the same function would differ, and re-derive. A digest
  // that survives this is not derived from the code.
  const copy = copyReleaseClosure(tempDir("digest-mutation-"));
  const before = digestOfRelease(copy);
  const target = path.join(copy, "dist", "digest.js");
  const source = readFileSync(target, "utf8");
  const mutated = source.replace("sha256:", "sha256:X");
  assert.notEqual(mutated, source, "the mutation must actually change the file");
  writeFileSync(target, mutated, "utf8");
  assert.notEqual(
    digestOfRelease(copy),
    before,
    "the digest must change when a shipped module changes",
  );
});

test("a single changed byte in a file is visible in the digest", () => {
  const copy = copyReleaseClosure(tempDir("digest-bit-"));
  const before = digestOfRelease(copy);
  const target = path.join(copy, "dist", "cli.js");
  const bytes = readFileSync(target);
  bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 0x20; // flip one bit near the end
  writeFileSync(target, bytes);
  assert.notEqual(digestOfRelease(copy), before, "one flipped byte must change the digest");
});

test("a changed schema or asset byte changes the released-closure digest", () => {
  // The released closure is not just the compiled modules: a byte in a shipped
  // schema or asset is part of what a user installs and must move the digest.
  for (const relative of [
    ["schemas", "verification-report.schema.json"],
    ["README.md"],
    ["LICENSE"],
    ["package.json"],
  ]) {
    const copy = copyReleaseClosure(tempDir("digest-release-byte-"));
    const before = digestOfRelease(copy);
    const target = path.join(copy, ...relative);
    const bytes = readFileSync(target);
    bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 0x20;
    writeFileSync(target, bytes);
    assert.notEqual(
      digestOfRelease(copy),
      before,
      `one changed byte in ${relative.join("/")} must change the digest`,
    );
  }
});

test("the derivation is the RFC §5 construction the identities use", () => {
  // `src/release-closure.ts` carries its own `H(domain, JCS(...))` so the build
  // and this test do not depend on the modules they hash. Pin that copy against
  // the implementation the reports use, on the same canonical text.
  const canonical = jcs({ a: 1, b: ["x", "y"] });
  assert.equal(
    domainDigest(IMPLEMENTATION_DIGEST_DOMAIN, canonical),
    domainHash(IMPLEMENTATION_DIGEST_DOMAIN, new TextEncoder().encode(canonical)),
  );
  assert.equal(IMPLEMENTATION_DIGEST_SCHEME, "pap.verifier.release-closure.v1");
});

test("the digest is an input of the checker identity, not a parallel value", () => {
  // RFC §5.8: checkerIdentity = H("pap.checker.identity.v1", JCS({id, version,
  // implementationDigest})). Changing the digest must move the identity too, or
  // the identity a trust policy pins would outlive the code it names.
  const identity = (digest: string): string =>
    domainHash(
      "pap.checker.identity.v1",
      new TextEncoder().encode(
        jcs({ id: CHECKER.id, version: CHECKER.version, implementationDigest: digest }),
      ),
    );
  assert.equal(identity(emittedDigest), identity(emittedDigest));
  assert.notEqual(
    identity(emittedDigest),
    identity(ZERO_DIGEST),
    "a different implementation digest must produce a different checker identity",
  );
  assert.equal(identity(CHECKER.implementationDigest), checkerIdentity());
});

test("a tampered closure no longer hashes to its digest, and restoring it restores the digest", () => {
  const copy = copyReleaseClosure(tempDir("digest-tamper-"));
  const before = digestOfRelease(copy);
  writeFileSync(path.join(copy, "dist", "json.js"), "// tampered\n", { encoding: "utf8" });
  assert.notEqual(digestOfRelease(copy), before);
  // Restoring the file restores the digest: the derivation depends on bytes, not
  // on when or where it ran.
  rmSync(path.join(copy, "dist", "json.js"));
  cpSync(path.join(dist, "json.js"), path.join(copy, "dist", "json.js"));
  assert.equal(digestOfRelease(copy), before);
});

test("the generated module is build output, not a hand-maintained constant", () => {
  const generated = readFileSync(path.join(root, GENERATED_MODULE), "utf8");
  assert.match(
    generated,
    /GENERATED[\s\S]*do not edit/,
    "the module must say it is generated; a clean-looking constant is how it becomes hand-maintained again",
  );
  // The source is the seed, and `renderGeneratedModule` must produce exactly what
  // the build wrote into `dist/`: that equality is what `digest:verify` compares,
  // and it only holds while the renderer's text stays in the form `tsc` emits.
  assert.equal(generated, renderGeneratedModule(ZERO_DIGEST));
});
