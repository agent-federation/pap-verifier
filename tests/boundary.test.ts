/**
 * The verifier import boundary (ODR-PAP-007 §4, RFC §9.1.2): the verifier must
 * not depend on the producer, its runtime or its repository. In this repository
 * the boundary is the whole tree, so the check is closed at the root:
 *
 * - `src` holds regular TypeScript modules and nothing else: no symlink, no file
 *   of another type (one that Bun would still load and `tsc` would not check);
 * - `bin/pap` is a regular file, and it and each module name only `node:`
 *   built-ins and relative specifiers that resolve inside `src`.
 *
 * Specifiers are read from the TypeScript syntax tree, not matched as text, so a
 * comment or a string can neither hide nor fake an import, and every module must
 * parse. A loader whose specifier is not a literal — a computed `import()`, or
 * `require` used as a value — is an offender even when it would resolve inside
 * `src`.
 *
 * This pins the loads a syntax tree can see. Code a module loads at runtime
 * through a built-in is invisible to it: a loader obtained from
 * `createRequire` (`node:module`), `node:child_process`, `node:vm`, a worker or
 * `process.dlopen` can load or run a path this scan never shows. The F40
 * producer-free sentinel case in `conformance.test.ts` proves the narrower fact
 * that the verifier executes none of the sentinel programs planted on `PATH`.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { lstat, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const verifierRoot = fileURLToPath(new URL("..", import.meta.url));
const srcRoot = path.join(verifierRoot, "src");
const entryPoint = path.join(verifierRoot, "bin", "pap");
const COMPUTED = "<computed>";

/** Every TypeScript module under `dir`; anything else found there is recorded as an offender. */
async function listModules(dir: string, offenders: string[]): Promise<string[]> {
  const files: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const file = path.join(dir, entry.name);
    const label = path.relative(verifierRoot, file);
    if (entry.isDirectory()) {
      files.push(...(await listModules(file, offenders)));
    } else if (entry.isSymbolicLink() || !entry.isFile()) {
      offenders.push(`${label} is a symlink or not a regular file`);
    } else if (!entry.name.endsWith(".ts")) {
      offenders.push(`${label} is not a TypeScript module`);
    } else {
      files.push(file);
    }
  }
  return files.sort();
}

/** `require` named other than by the identifier itself: `x["require"]`, `{ ["require"]: load }`. */
function isLiteralRequire(expression: ts.Expression | undefined): boolean {
  return (
    expression !== undefined &&
    (ts.isStringLiteral(expression) || ts.isNoSubstitutionTemplateLiteral(expression)) &&
    expression.text === "require"
  );
}

/** The identifier `require`, or a member reached through a literal `"require"`. */
function namesRequire(node: ts.Node): boolean {
  if (ts.isIdentifier(node)) {
    return node.text === "require";
  }
  if (ts.isElementAccessExpression(node)) {
    return isLiteralRequire(node.argumentExpression);
  }
  return ts.isComputedPropertyName(node) && isLiteralRequire(node.expression);
}

/** `import(…)`, `require(…)`, `import.meta.require(…)`, `module.require(…)`, `x["require"](…)`. */
function isLoaderCall(node: ts.CallExpression): boolean {
  const callee = node.expression;
  if (callee.kind === ts.SyntaxKind.ImportKeyword) {
    return true;
  }
  if (ts.isPropertyAccessExpression(callee)) {
    return callee.name.text === "require";
  }
  return (ts.isIdentifier(callee) || ts.isElementAccessExpression(callee)) && namesRequire(callee);
}

/**
 * The module specifiers a module names: `import`/`export … from`,
 * `import x = require()`, `typeof import()`, and the loader calls of
 * `isLoaderCall`.
 */
function specifiersOf(file: string, source: string): string[] {
  const literal = (expression: ts.Expression | undefined): string =>
    expression !== undefined &&
    (ts.isStringLiteral(expression) || ts.isNoSubstitutionTemplateLiteral(expression))
      ? expression.text
      : COMPUTED;
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      if (node.moduleSpecifier !== undefined) found.push(literal(node.moduleSpecifier));
    } else if (
      ts.isImportEqualsDeclaration(node) &&
      ts.isExternalModuleReference(node.moduleReference)
    ) {
      found.push(literal(node.moduleReference.expression));
    } else if (ts.isImportTypeNode(node)) {
      found.push(literal(ts.isLiteralTypeNode(node.argument) ? node.argument.literal : undefined));
    } else if (ts.isCallExpression(node) && isLoaderCall(node)) {
      found.push(literal(node.arguments[0]));
      // The callee only names the loader, except that the object a member
      // loader is taken from may be a load of its own: `(require("a")).require("b")`.
      const callee = node.expression;
      if (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) {
        visit(callee.expression);
      }
      for (const argument of node.arguments) visit(argument);
      return;
    } else if (namesRequire(node)) {
      found.push(COMPUTED);
    }
    ts.forEachChild(node, visit);
  };
  const parsed = ts.createSourceFile(file, source, ts.ScriptTarget.ES2022, true);
  // Not in the public typings, but present on every parsed source file. A
  // parse error can swallow the import that follows it, so it must fail here.
  const { parseDiagnostics } = parsed as unknown as {
    parseDiagnostics: ts.DiagnosticWithLocation[];
  };
  assert.equal(
    parseDiagnostics.length,
    0,
    parseDiagnostics
      .map((diagnostic) => {
        const position = parsed.getLineAndCharacterOfPosition(diagnostic.start);
        const message = ts.flattenDiagnosticMessageText(diagnostic.messageText, "\n");
        return `${message} at ${path.relative(verifierRoot, file)}:${position.line + 1}:${position.character + 1}`;
      })
      .join("; "),
  );
  visit(parsed);
  return found;
}

function isInside(parent: string, candidate: string): boolean {
  const relativePath = path.relative(parent, candidate);
  return (
    relativePath !== "" &&
    relativePath !== ".." &&
    !relativePath.startsWith(`..${path.sep}`) &&
    !path.isAbsolute(relativePath)
  );
}

test("the verifier entry point and modules import only node built-ins and src", async () => {
  for (const dir of [verifierRoot, path.join(verifierRoot, "bin"), srcRoot]) {
    // `lstat` never reports a symlink as a directory.
    assert.ok(
      (await lstat(dir)).isDirectory(),
      `${path.relative(path.dirname(verifierRoot), dir)} is a real directory, not a symlink`,
    );
  }
  assert.ok((await lstat(entryPoint)).isFile(), "bin/pap is a regular file, not a symlink");

  const offenders: string[] = [];
  const files = [entryPoint, ...(await listModules(srcRoot, offenders))];
  assert.ok(files.includes(path.join(srcRoot, "cli.ts")), "the scan reaches the CLI module");

  for (const file of files) {
    for (const specifier of specifiersOf(file, await readFile(file, "utf8"))) {
      if (specifier.startsWith("node:")) continue;
      const target =
        specifier !== COMPUTED && specifier.startsWith(".")
          ? path.resolve(path.dirname(file), specifier)
          : null;
      if (target === null || !isInside(srcRoot, target)) {
        offenders.push(`${path.relative(verifierRoot, file)} -> ${specifier}`);
      }
    }
  }
  assert.deepEqual(offenders, []);
});

test("the build-only digest module is not reachable from the release entry point", async () => {
  // `src/build-digest.ts` hashes the emitted `dist/` with `node:fs` and
  // `node:crypto` and writes a module. It is a build tool, and the build-only
  // imports above are allowed for the same reason `bin/pap` may name `node:`
  // built-ins — but only while nothing a release ships can load it. The real
  // entry point is `src/node-entry.ts`, not `bin/pap`; walk the import graph
  // from it and fail if the digest module is reached.
  const reachable = new Set<string>();
  const pending = [path.join(srcRoot, "node-entry.ts")];
  while (pending.length > 0) {
    const file = pending.pop()!;
    if (reachable.has(file)) continue;
    reachable.add(file);
    for (const specifier of specifiersOf(file, await readFile(file, "utf8"))) {
      if (!specifier.startsWith(".") || specifier === COMPUTED) continue;
      const target = path.resolve(path.dirname(file), specifier);
      if (target.endsWith(".js")) pending.push(`${target.slice(0, -3)}.ts`);
    }
  }
  assert.ok(
    reachable.has(path.join(srcRoot, "version.build.ts")),
    "the release entry point reaches the generated module",
  );
  assert.equal(
    reachable.has(path.join(srcRoot, "build-digest.ts")),
    false,
    "the release entry point must not reach src/build-digest.ts: its fs/crypto work belongs to the build",
  );
});
