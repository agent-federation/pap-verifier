/**
 * The derivation of `implementationDigest` from the emitted `dist/` (RFC §5.8;
 * ODR-PAP-010 §3 item 3). Build-only: `src/version.ts` reads the generated
 * value, and `tests/boundary.test.ts` keeps this module out of the release.
 *
 *     H("pap.implementation.v1", JCS({scheme, files: [{path, sha256}], id, version}))
 *
 * `files` is every emitted module except the one that declares the digest, which
 * would otherwise be an input of its own output. `AGENTS.md` states the rules
 * this implies for editors; this file implements them.
 */

import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

/** Bump when the hashed set or the projection changes; it is an input to the digest. */
export const IMPLEMENTATION_DIGEST_SCHEME = "pap.verifier.dist-closure.v1";

/** Not `pap.checker.identity.v1`: that domain belongs to the identity derived from this. */
export const IMPLEMENTATION_DIGEST_DOMAIN = "pap.implementation.v1";

/**
 * The module `src/version.ts` imports its constant from: in `src/`, because only
 * then does `tsc` type-check `version.ts` like every other module. It is the one
 * tracked file a build writes; the committed text is a seed, not a value.
 */
export const GENERATED_MODULE = "src/version.build.ts";

/** Where the same module lands in the artifact: the file the digest must not hash. */
export const GENERATED_FILE = "version.build.js";

export interface ClosureFile {
  /** POSIX path relative to the artifact root (`dist/`). */
  path: string;
  /** Plain SHA-256 hex of the file's bytes. */
  sha256: string;
}

export interface ImplementationIdentity {
  id: string;
  version: string;
}

/**
 * RFC §5's H(domain, JCS), re-implemented so the build does not depend on the
 * modules it hashes; `tests/implementation-digest.test.ts` pins it against
 * `src/digest.ts` on a fixed input.
 */
export function domainDigest(domain: string, canonicalJson: string): string {
  const hash = createHash("sha256");
  hash.update(Buffer.from(domain, "utf8"));
  hash.update(Buffer.from([0]));
  hash.update(Buffer.from(canonicalJson, "utf8"));
  return `sha256:${hash.digest("hex")}`;
}

/**
 * Every regular `.js` file under `dir`, as sorted POSIX paths relative to it,
 * minus `exclude` — which must name the generated module, or the derivation has
 * no fixed point (each result would be the next one's input).
 */
export function closureFiles(dir: string, exclude: readonly string[] = []): string[] {
  const found: string[] = [];
  const walk = (relative: string): void => {
    const absolute = path.join(dir, relative);
    for (const entry of readdirSync(absolute, { withFileTypes: true })) {
      const next = relative === "" ? entry.name : `${relative}/${entry.name}`;
      if (entry.isDirectory()) {
        walk(next);
      } else if (entry.isFile() && entry.name.endsWith(".js") && !exclude.includes(next)) {
        found.push(next);
      }
    }
  };
  walk("");
  return found.sort();
}

/** Hash every shipped module of `dir`, minus `exclude`. */
export function closureHashes(dir: string, exclude: readonly string[] = []): ClosureFile[] {
  return closureFiles(dir, exclude).map((relative) => ({
    path: relative,
    sha256: createHash("sha256")
      .update(readFileSync(path.join(dir, relative)))
      .digest("hex"),
  }));
}

/** The digest of a closure. `files` comes from `closureHashes`. */
export function implementationDigestOf(
  identity: ImplementationIdentity,
  files: ClosureFile[],
): string {
  const ordered = [...files].sort((left, right) =>
    left.path < right.path ? -1 : left.path > right.path ? 1 : 0,
  );
  const projection = {
    scheme: IMPLEMENTATION_DIGEST_SCHEME,
    files: ordered.map((file) => ({ path: file.path, sha256: file.sha256 })),
    id: identity.id,
    version: identity.version,
  };
  // JCS over a flat, ASCII-only object: keys sorted by UTF-16 code unit, no
  // numbers, no strings needing escapes. Written out rather than imported for
  // the reason given on `domainDigest`; `ImplementationIdentity` values come
  // from `src/types.ts`, whose charset the corpus already fixes.
  const canonical = `{"files":${JSON.stringify(projection.files)},"id":${JSON.stringify(
    identity.id,
  )},"scheme":${JSON.stringify(IMPLEMENTATION_DIGEST_SCHEME)},"version":${JSON.stringify(
    identity.version,
  )}}`;
  return domainDigest(IMPLEMENTATION_DIGEST_DOMAIN, canonical);
}

/** `id` and `version` from `src/types.ts`: the constants the report itself carries. */
export function identityFromTypesFile(typesFile: string): ImplementationIdentity {
  const source = readFileSync(typesFile, "utf8");
  const read = (name: string): string => {
    const match = source.match(new RegExp(`^export const ${name} = "([^"]+)";`, "m"));
    if (match === null) {
      throw new Error(`${typesFile}: no \`export const ${name} = "…";\` to read`);
    }
    return match[1]!;
  };
  return { id: read("VERIFIER_ID"), version: read("VERIFIER_VERSION") };
}

/**
 * The generated module, written in emitted form because `digest:verify` compares
 * it against the emit byte for byte. Two traps, both found the hard way: a single
 * literal is folded and loses the header comment, so source could never equal
 * emit; and a declaration the formatter breaks across lines is rejoined by `tsc`
 * into one. Two concatenated literals on one line survive both.
 */
export function renderGeneratedModule(digest: string): string {
  return `/**
 * GENERATED by the release build (scripts/build-digest.ts) — do not edit.
 *
 * The implementation digest of the artifact this file was compiled into: the
 * build hashed every emitted module and baked the result here, then hashed the
 * emit again until the two agreed. A hand edit makes the artifact disagree with
 * itself, and the build refuses that.
 */
export const IMPLEMENTATION_DIGEST = "${digest.slice(0, 12)}" + "${digest.slice(12)}";
`;
}

/** Write the generated module and return its absolute path. */
export function writeGeneratedModule(moduleFile: string, digest: string): string {
  writeFileSync(moduleFile, renderGeneratedModule(digest), "utf8");
  return moduleFile;
}
