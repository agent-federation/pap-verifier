#!/usr/bin/env node
/**
 * Node-compatible release entry point (ODR-PAP-010 §2.2).
 *
 * `tsc -p tsconfig.build.json` compiles `src/` to `dist/`; this file is the
 * compiled `bin` the npm package and the release archive point at. Its body is
 * `src/entry-guard.ts`, shared with the development entry point `bin/pap`, so
 * the two cannot drift in error handling.
 */
import { runEntry } from "./entry-guard.js";

await runEntry(process.argv.slice(2));
