import { IMPLEMENTATION_DIGEST } from "./version.build.js";
import { domainHash } from "./digest.js";
import { jcsBytes } from "./json.js";
import { VERIFIER_ID, VERIFIER_VERSION } from "./types.js";

/**
 * The verifier's own checker closure. The checker identity is verifier-local and
 * is excluded from cross-implementation comparison, so no corpus case pins it —
 * but its `implementationDigest` is still a claim about the artifact that ran,
 * so it is derived rather than maintained: `scripts/build-digest.ts` hashes the
 * emitted `dist/` and bakes the result into `src/version.build.ts`. It changes
 * whenever a shipped module changes, and the build refuses to finish unless the
 * artifact it is about to ship hashes to the value the artifact carries.
 */
export { IMPLEMENTATION_DIGEST };

export function checkerIdentity(): string {
  return domainHash(
    "pap.checker.identity.v1",
    jcsBytes({
      id: VERIFIER_ID,
      version: VERIFIER_VERSION,
      implementationDigest: IMPLEMENTATION_DIGEST,
    }),
  );
}

export const CHECKER = {
  id: VERIFIER_ID,
  version: VERIFIER_VERSION,
  implementationDigest: IMPLEMENTATION_DIGEST,
} as const;
