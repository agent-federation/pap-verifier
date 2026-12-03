/**
 * `VERIFIER_ID` and `VERIFIER_VERSION` as the artifact will carry them, read
 * from `src/types.ts` through the TypeScript compiler rather than a regex.
 *
 * The digest is built over these two values, so reading them wrong would
 * attribute every artifact to the wrong checker. A regex matched the one
 * formatting the file happens to use and broke on a valid, formatter-applied
 * edit such as adding `: string`; this reads the initializer of each exported
 * constant from the syntax tree, so quoting, annotations, comments and line
 * breaks are all irrelevant, and a non-literal initializer fails loudly.
 *
 * This lives outside `src/` because it is build-only: `typescript` is a
 * devDependency, and `tests/boundary.test.ts` permits no import but `node:` and
 * `src/` under `src/`.
 */

import { readFileSync } from "node:fs";
import ts from "typescript";
import type { ImplementationIdentity } from "../src/build-digest.js";

const WANTED = ["VERIFIER_ID", "VERIFIER_VERSION"] as const;

export function identityFromTypesFile(typesFile: string): ImplementationIdentity {
  const source = ts.createSourceFile(
    typesFile,
    readFileSync(typesFile, "utf8"),
    ts.ScriptTarget.Latest,
    true,
  );
  const found = new Map<string, string>();
  for (const statement of source.statements) {
    if (!ts.isVariableStatement(statement)) continue;
    for (const declaration of statement.declarationList.declarations) {
      if (!ts.isIdentifier(declaration.name)) continue;
      const name = declaration.name.text;
      if (!(WANTED as readonly string[]).includes(name)) continue;
      const initializer = declaration.initializer;
      if (initializer === undefined || !ts.isStringLiteralLike(initializer)) {
        throw new Error(`${typesFile}: ${name} must be initialised with a string literal`);
      }
      found.set(name, initializer.text);
    }
  }
  const missing = WANTED.filter((name) => !found.has(name));
  if (missing.length > 0) {
    throw new Error(`${typesFile}: no exported ${missing.join(" or ")} to read`);
  }
  return { id: found.get("VERIFIER_ID")!, version: found.get("VERIFIER_VERSION")! };
}
