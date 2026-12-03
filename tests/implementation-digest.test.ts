import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import {
  GENERATED_FILE,
  GENERATED_MODULE,
  IMPLEMENTATION_DIGEST_DOMAIN,
  IMPLEMENTATION_DIGEST_SCHEME,
  closureFiles,
  closureHashes,
  domainDigest,
  implementationDigestOf,
  renderGeneratedModule,
} from "../src/build-digest.js";
import { identityFromTypesFile } from "../scripts/identity.js";
import { domainHash } from "../src/digest.js";
import { jcs } from "../src/json.js";
import { CHECKER, checkerIdentity } from "../src/version.js";
import { root } from "./support.js";
import { cleanupTempDirs, tempDir } from "./temp.js";

after(cleanupTempDirs);

/**
 * `implementationDigest` is a claim the artifact makes about itself (RFC §5.8;
 * ODR-PAP-010 §3 item 3). These tests make it a property: the running value is
 * the digest of the artifact's own bytes; a changed byte changes it (otherwise
 * it is a constant with extra steps); the derivation is RFC §5's construction
 * and feeds `checkerIdentity`. Mutations run on copies, never on `dist/`.
 */

// The value the artifact carries. `src/version.build.ts` is deliberately left at
// its zero seed by the build, so reading the source would always say "seed";
// the digest a user sees is the emitted one.
const emittedDigest: string = (() => {
  const text = readFileSync(path.join(root, "dist", GENERATED_FILE), "utf8");
  // The module is `"sha256:…" + "…"`, so the value is the two halves joined and
  // the first half already carries the single `sha256:` prefix.
  // Matches both halves, including the `sha256:` prefix on the first.
  return [...text.matchAll(/"([0-9a-z]+:[0-9a-f]*|[0-9a-f]+)"/g)].map((part) => part[1]!).join("");
})();

const dist = path.join(root, "dist");

/** The digest of an artifact directory, derived the way the build derives it. */
function digestOfArtifact(dir: string): string {
  return implementationDigestOf(
    identityFromTypesFile(path.join(root, "src", "types.ts")),
    closureHashes(dir, [GENERATED_FILE]),
  );
}

test("the running code's digest is the digest of its own artifact", () => {
  // Works from the build `pretest` just produced, so the value under test
  // describes the `dist/` beside it.
  assert.equal(
    emittedDigest,
    digestOfArtifact(dist),
    "the digest the artifact carries must be the digest of its own bytes",
  );
  // In the source tree `CHECKER` reads the seed (the build restores it); the
  // value a released artifact reports is the emitted one, covered above.
  assert.equal(CHECKER.implementationDigest, `sha256:${"0".repeat(64)}`);
});

test("an empty closure is refused rather than hashed into a constant", () => {
  // The guard is in the `bake` step, which resolves `dist/` from the repository
  // root. Building there would clobber the artifact this file is about, so the
  // step is run against a copy of the repository layout: the same script, a
  // `dist/` holding only the module that declares the digest.
  const fake = path.join(tempDir("digest-hollow-"), "repo");
  // The whole `scripts/` tree: the step imports its siblings, so copying only
  // the entry file would test a broken layout instead of the guard.
  cpSync(path.join(root, "scripts"), path.join(fake, "scripts"), { recursive: true });
  cpSync(path.join(root, "src"), path.join(fake, "src"), { recursive: true });
  const script = path.join(fake, "scripts", "build-digest.ts");
  mkdirSync(path.join(fake, "dist"));
  writeFileSync(
    path.join(fake, "dist", GENERATED_FILE),
    renderGeneratedModule(`sha256:${"0".repeat(64)}`),
  );
  const result = spawnSync("bun", [script, "bake"], { cwd: fake, encoding: "utf8" });
  assert.equal(result.status, 1, "bake must refuse an empty closure");
  assert.match(result.stderr, /no module to hash/);
});

test("the dev entry point reports the seed, because the source tree is not an artifact", () => {
  // A deliberate consequence of keeping the tracked module at a seed: `src/`
  // has no artifact to describe. Stated as a test so nobody treats a dev-output
  // digest as a value to pin, and so a change here is a decision, not a drift.
  assert.equal(CHECKER.implementationDigest, `sha256:${"0".repeat(64)}`);
  assert.notEqual(
    emittedDigest,
    CHECKER.implementationDigest,
    "only the artifact carries a real digest",
  );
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
  assert.notEqual(
    emittedDigest,
    "sha256:" + "0".repeat(64),
    "the artifact must not carry the seed",
  );
});

test("the closure covers every emitted module but the one that declares the digest", () => {
  const declared: string[] = [];
  const collect = (relative: string): void => {
    for (const entry of readdirSync(path.join(dist, relative), { withFileTypes: true })) {
      const next = relative === "" ? entry.name : `${relative}/${entry.name}`;
      if (entry.isDirectory()) collect(next);
      else if (entry.isFile() && entry.name.endsWith(".js"))
        declared.push(next.replace(/\.js$/, ""));
    }
  };
  collect("");
  declared.sort();
  const hashed = closureFiles(dist, ["version.build.js"])
    .map((file) => file.replace(/\.js$/, ""))
    .sort();
  assert.deepEqual(
    hashed,
    declared.filter((file) => file !== "version.build"),
    "every emitted module but the one declaring the digest is in the closure",
  );
  assert.equal(hashed.includes("version"), true, "the module that imports the digest is covered");
  assert.equal(
    hashed.length > 20,
    true,
    `the closure is the whole verifier, not a stub (${hashed.length})`,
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
  const variants = [
    'export const VERIFIER_ID: string = "pap.verifier.reference";\nexport const VERIFIER_VERSION : string = "0.1.0";\n',
    "export const VERIFIER_ID = 'pap.verifier.reference';\nexport const VERIFIER_VERSION='0.1.0';\n",
    '/* docs */ export const VERIFIER_ID =\n  "pap.verifier.reference"; // trailing\nexport\n  const VERIFIER_VERSION = `0.1.0`;\n',
  ];
  const identity = identityFromTypesFile(path.join(root, "src", "types.ts"));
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

test("a changed byte in a shipped module changes the digest", () => {
  // Copy the artifact, mutate one module the way a different implementation of
  // the same function would differ, and re-derive. A digest that survives this
  // is not derived from the code.
  const copy = path.join(tempDir("digest-mutation-"), "dist");
  cpSync(dist, copy, { recursive: true });
  const before = digestOfArtifact(copy);
  const target = path.join(copy, "digest.js");
  const source = readFileSync(target, "utf8");
  const mutated = source.replace("sha256:", "sha256:X");
  assert.notEqual(mutated, source, "the mutation must actually change the file");
  writeFileSync(target, mutated, "utf8");
  assert.notEqual(
    digestOfArtifact(copy),
    before,
    "the digest must change when a shipped module changes",
  );
});

test("a single changed byte in a file is visible in the digest", () => {
  const copy = path.join(tempDir("digest-bit-"), "dist");
  cpSync(dist, copy, { recursive: true });
  const before = digestOfArtifact(copy);
  const target = path.join(copy, "cli.js");
  const bytes = readFileSync(target);
  bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 0x20; // flip one bit near the end
  writeFileSync(target, bytes);
  assert.notEqual(digestOfArtifact(copy), before, "one flipped byte must change the digest");
});

test("the derivation is the RFC §5 construction the identities use", () => {
  // `src/build-digest.ts` carries its own `H(domain, JCS(...))` so the build and
  // this test do not depend on the module they hash. Pin that copy against the
  // implementation the reports use, on the same canonical text.
  const canonical = jcs({ a: 1, b: ["x", "y"] });
  assert.equal(
    domainDigest(IMPLEMENTATION_DIGEST_DOMAIN, canonical),
    domainHash(IMPLEMENTATION_DIGEST_DOMAIN, new TextEncoder().encode(canonical)),
  );
  assert.equal(IMPLEMENTATION_DIGEST_SCHEME, "pap.verifier.dist-closure.v1");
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
  // In the source tree `CHECKER` carries the seed, and the identity is built
  // from whatever `CHECKER` says — so check the function against the emitted
  // value, and check that two values really do diverge.
  assert.equal(identity(emittedDigest), identity(emittedDigest));
  assert.notEqual(
    identity(emittedDigest),
    identity(`sha256:${"0".repeat(64)}`),
    "a different implementation digest must produce a different checker identity",
  );
  assert.equal(identity(CHECKER.implementationDigest), checkerIdentity());
});

test("a tampered artifact no longer hashes to its own digest, and restoring it restores the digest", () => {
  const work = tempDir("digest-tamper-");
  const copy = path.join(work, "dist");
  cpSync(dist, copy, { recursive: true });
  const before = digestOfArtifact(copy);
  writeFileSync(path.join(copy, "json.js"), "// tampered\n", { encoding: "utf8" });
  assert.notEqual(digestOfArtifact(copy), before);
  // Restoring the artifact restores the digest: the derivation depends on bytes,
  // not on when or where it ran.
  rmSync(path.join(copy, "json.js"));
  cpSync(path.join(dist, "json.js"), path.join(copy, "json.js"));
  assert.equal(digestOfArtifact(copy), before);
});

test("the generated module is build output, not a hand-maintained constant", () => {
  const generated = readFileSync(path.join(root, GENERATED_MODULE), "utf8");
  assert.match(
    generated,
    /GENERATED[\s\S]*do not edit/,
    "the module must say it is generated; a clean-looking constant is how it becomes hand-maintained again",
  );
  // `renderGeneratedModule` must produce exactly what the build wrote: that
  // equality is what `digest:verify` compares, and it only holds while the
  // renderer's text stays in the form `tsc` emits (see its comment).
  assert.equal(generated, renderGeneratedModule(CHECKER.implementationDigest));
});
