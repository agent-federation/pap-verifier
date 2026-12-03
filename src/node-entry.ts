#!/usr/bin/env node
/**
 * Node-compatible release entry point (ODR-PAP-010 §2.2).
 *
 * `tsc -p tsconfig.build.json` compiles `src/` to `dist/`; this file is the
 * compiled `bin` the npm package and the release archive point at. It is
 * deliberately a separate module from `src/cli.ts`, which is the library and
 * has no side effects: the effect belongs to the entry point.
 *
 * The behaviour is the development entry point's (`bin/pap`, which runs under
 * Bun and imports TypeScript directly), copied rather than shared so that
 * `dist/` and the checkout cannot drift in error handling:
 *
 * - `runCli` maps expected failures itself;
 * - this guard covers an unexpected exception from the entry point or a module
 *   initialiser and keeps the RFC §9 internal-error exit code (70) instead of a
 *   raw stack trace and exit 1.
 */
import { runCli } from "./cli.js";

try {
  process.exitCode = await runCli(process.argv.slice(2));
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`pap: pap.internal.error: ${message}\n`);
  process.exitCode = 70;
}
