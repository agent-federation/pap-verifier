/**
 * The one entry-point body the verifier has.
 *
 * Two front ends call it and nothing else: `bin/pap` (the development entry
 * point, running TypeScript under Bun) and `src/node-entry.ts` (compiled to
 * `dist/node-entry.js`, the release entry point under Node). They differ only in
 * how they are loaded, so they must not differ in behaviour — writing the guard
 * twice is how that drifts.
 *
 * `runCli` maps expected failures itself and returns the RFC §9 exit code. This
 * guard covers an unexpected exception from the entry point or a module
 * initialiser and keeps the §9 internal-error exit code (70) instead of a raw
 * stack trace and exit 1.
 */
import { runCli } from "./cli.js";

export async function runEntry(argv: string[]): Promise<void> {
  try {
    process.exitCode = await runCli(argv);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`pap: pap.internal.error: ${message}\n`);
    process.exitCode = 70;
  }
}
