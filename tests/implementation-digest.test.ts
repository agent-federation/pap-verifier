import { after, test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import {
  GENERATED_FILE,
  GENERATED_MODULE,
  IMPLEMENTATION_DIGEST_DOMAIN,
  IMPLEMENTATION_DIGEST_SCHEME,
  closureFiles,
  closureHashes,
  domainDigest,
  identityFromTypesFile,
  implementationDigestOf,
  renderGeneratedModule,
} from "../src/build-digest.js";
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
    CHECKER.implementationDigest,
    digestOfArtifact(dist),
    "the digest the CLI reports must be the digest of the bytes it was built from",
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
  assert.equal(checkerIdentity(), identity(CHECKER.implementationDigest));
  assert.notEqual(
    identity(CHECKER.implementationDigest),
    identity(`sha256:${"0".repeat(64)}`),
    "a different implementation digest must produce a different checker identity",
  );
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
