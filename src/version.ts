import { fileURLToPath } from "node:url";
import { IMPLEMENTATION_DIGEST as BAKED_IMPLEMENTATION_DIGEST } from "./version.build.js";
import { domainHash } from "./digest.js";
import { jcsBytes } from "./json.js";
import { releaseClosureDigest } from "./release-closure.js";
import { VERIFIER_ID, VERIFIER_VERSION } from "./types.js";

/**
 * The verifier's own checker closure. The checker identity is verifier-local and
 * is excluded from cross-implementation comparison, so no corpus case pins it —
 * but its `implementationDigest` is still a claim about the artifact that ran,
 * so it is derived from the released closure (`src/release-closure.ts`), never a
 * placeholder constant.
 *
 * The release build bakes the derived value into `src/version.build.ts` and
 * proves the artifact reproduces it; that value is kept as build evidence. At
 * runtime the closure is re-derived from the package root so the reported digest
 * always describes the bytes actually present: a changed byte changes the digest
 * instead of leaving a stale value, and a source checkout with no built release
 * closure fails closed rather than reporting the zero seed.
 */
const PACKAGE_ROOT = fileURLToPath(new URL("..", import.meta.url));

/** The build-time value: evidence for `digest:verify`, not the runtime source. */
export const BUILT_IMPLEMENTATION_DIGEST = BAKED_IMPLEMENTATION_DIGEST;

let resolvedDigest: string | undefined;

export function implementationDigest(): string {
  if (resolvedDigest !== undefined) return resolvedDigest;
  resolvedDigest = releaseClosureDigest(
    { id: VERIFIER_ID, version: VERIFIER_VERSION },
    PACKAGE_ROOT,
  );
  return resolvedDigest;
}

export function checkerIdentity(): string {
  return domainHash(
    "pap.checker.identity.v1",
    jcsBytes({
      id: VERIFIER_ID,
      version: VERIFIER_VERSION,
      implementationDigest: implementationDigest(),
    }),
  );
}

export const CHECKER = {
  id: VERIFIER_ID,
  version: VERIFIER_VERSION,
  get implementationDigest(): string {
    return implementationDigest();
  },
} as const;
