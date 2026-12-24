/**
 * The released closure and the derivation of `implementationDigest` (RFC §5.8;
 * ODR-PAP-010 §3 item 3).
 *
 *     implementationDigest = H("pap.implementation.v1", JCS({
 *       scheme: "pap.verifier.release-closure.v1",
 *       files: [{path, sha256}], id, version,
 *     }))
 *
 * The closure is the exact set of files the npm package ships: `package.json`,
 * `README.md`, `LICENSE`, every regular file under `schemas/`, and every regular
 * file under `dist/` except `dist/version.build.js`. That last file carries the
 * digest itself, so hashing it would have no fixed point; the build verifies the
 * artifact carries the digest of every other shipped byte. Nothing outside the
 * release allowlist (`src/`, `tests/`, `scripts/`, fixtures, tooling) is in the
 * closure.
 *
 * This module is shared by the build and the runtime entry point. Both derive
 * the digest from bytes; a development checkout with no built release closure
 * fails closed rather than reporting a placeholder constant.
 */

import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import type { Stats } from "node:fs";
import path from "node:path";

/** Bump when the hashed set or the projection changes; it is an input to the digest. */
export const IMPLEMENTATION_DIGEST_SCHEME = "pap.verifier.release-closure.v1";

/** Not `pap.checker.identity.v1`: that domain belongs to the identity derived from this. */
export const IMPLEMENTATION_DIGEST_DOMAIN = "pap.implementation.v1";

/**
 * The file that declares the digest, relative to the package root. It is the one
 * shipped file excluded from the closure: it carries the result of hashing the
 * closure, so including it would make the hash depend on itself.
 */
export const GENERATED_RELEASE_FILE = "dist/version.build.js";

/** Its basename under `dist/`, kept for the build's emitted-module checks. */
export const GENERATED_FILE = "version.build.js";

/** The package-root entries the released closure covers, in a fixed order. */
export const RELEASE_CLOSURE_ROOTS = [
  "dist",
  "schemas",
  "README.md",
  "LICENSE",
  "package.json",
] as const;

export interface ClosureFile {
  /** POSIX path relative to the package root. */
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

function walkDirectory(rootDir: string, relativeDir: string, found: Set<string>): void {
  const absolute = path.join(rootDir, relativeDir);
  const entries = readdirSync(absolute, { withFileTypes: true }).sort((left, right) =>
    left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
  );
  for (const entry of entries) {
    const relative = `${relativeDir}/${entry.name}`;
    if (entry.isDirectory()) {
      walkDirectory(rootDir, relative, found);
    } else if (entry.isFile()) {
      found.add(relative);
    } else {
      throw new Error(`release closure at ${rootDir} contains a non-regular entry: ${relative}`);
    }
  }
}

/**
 * Every file in the released closure, as sorted POSIX paths relative to
 * `rootDir`. Each declared root must exist as a regular file or directory; a
 * symlink, missing root or other special file fails closed instead of being
 * silently skipped. `dist/version.build.js` is the only excluded file.
 */
export function releaseClosureFiles(rootDir: string): string[] {
  const found = new Set<string>();
  for (const root of RELEASE_CLOSURE_ROOTS) {
    const absolute = path.join(rootDir, root);
    let stats: Stats;
    try {
      stats = lstatSync(absolute);
    } catch (error) {
      throw new Error(
        `release closure at ${rootDir} is missing ${root}: ${(error as Error).message}`,
      );
    }
    if (stats.isSymbolicLink()) {
      throw new Error(`release closure at ${rootDir} contains a symlink: ${root}`);
    }
    if (stats.isDirectory()) {
      walkDirectory(rootDir, root, found);
    } else if (stats.isFile()) {
      found.add(root);
    } else {
      throw new Error(`release closure at ${rootDir} contains a non-regular entry: ${root}`);
    }
  }
  found.delete(GENERATED_RELEASE_FILE);
  return [...found].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
}

/** Read and hash every file of the released closure under `rootDir`. */
export function releaseClosureHashes(rootDir: string): ClosureFile[] {
  const files = releaseClosureFiles(rootDir);
  if (files.length === 0) {
    throw new Error(`release closure at ${rootDir} contains no files to hash`);
  }
  return files.map((relative) => ({
    path: relative,
    sha256: createHash("sha256")
      .update(readFileSync(path.join(rootDir, relative)))
      .digest("hex"),
  }));
}

/** Compatibility name: the released closure files under `rootDir`. */
export function closureFiles(rootDir: string): string[] {
  return releaseClosureFiles(rootDir);
}

/** Compatibility name: the released closure hashes under `rootDir`. */
export function closureHashes(rootDir: string): ClosureFile[] {
  return releaseClosureHashes(rootDir);
}

/** The digest of a closure. `files` comes from `releaseClosureHashes`. */
export function implementationDigestOf(
  identity: ImplementationIdentity,
  files: ClosureFile[],
): string {
  if (files.length === 0) {
    throw new Error("cannot derive an implementationDigest from an empty closure");
  }
  const ordered = [...files].sort((left, right) =>
    left.path < right.path ? -1 : left.path > right.path ? 1 : 0,
  );
  const seen = new Set<string>();
  for (const file of ordered) {
    if (seen.has(file.path)) {
      throw new Error(`duplicate path in release closure: ${file.path}`);
    }
    seen.add(file.path);
  }
  // JCS over a flat, ASCII-only object: keys sorted by UTF-16 code unit, no
  // numbers, no strings needing escapes. Project each file to an explicit
  // `path`/`sha256` object so the canonical bytes do not depend on the caller's
  // property insertion order. Written out rather than imported for the reason
  // given on `domainDigest`; `ImplementationIdentity` values come from
  // `src/types.ts`, whose charset the corpus already fixes.
  const projected = ordered.map((file) => ({ path: file.path, sha256: file.sha256 }));
  const canonical = `{"files":${JSON.stringify(projected)},"id":${JSON.stringify(
    identity.id,
  )},"scheme":${JSON.stringify(IMPLEMENTATION_DIGEST_SCHEME)},"version":${JSON.stringify(
    identity.version,
  )}}`;
  return domainDigest(IMPLEMENTATION_DIGEST_DOMAIN, canonical);
}

/** Derive the implementation digest from the released closure at `rootDir`. */
export function releaseClosureDigest(identity: ImplementationIdentity, rootDir: string): string {
  return implementationDigestOf(identity, releaseClosureHashes(rootDir));
}
