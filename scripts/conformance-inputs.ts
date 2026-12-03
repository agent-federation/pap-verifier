#!/usr/bin/env bun
/**
 * The conformance inputs as a published artifact (RFC §13.7; ODR-PAP-007 §6.4).
 *
 * The verifier's npm package carries the verifier. The conformance corpus — the
 * §12 fixtures, the Appendix E vectors, the case lists and the normative schemas
 * — is what an *independent implementer* works from, and it is ~1.6 MB of inert
 * data that a consumer of the verifier does not need. So it ships as its own
 * artifact, beside the npm tarball, in the same release:
 *
 *   release/pap-v0.1.0-conformance-inputs.tar.gz   the inputs
 *   release/CONFORMANCE-INPUTS.sha256              their checksum
 *   release/CONFORMANCE-MANIFEST.json              checksum of every input file
 *
 * RFC §13.7 requires "immutable tagged releases, checksums for every artifact,
 * no network required to verify" and "the §12 corpus plus cases.json as inert
 * data with a checksum manifest". The manifest is that last part: one SHA-256 per
 * file, in a stable order, so a downstream implementer can pin individual files
 * and not only the archive.
 *
 * The archive is built from the repository tree, never from `dist/`, and is
 * reproducible: entries are sorted, timestamps are fixed and ownership is zeroed,
 * so the same tree yields the same archive bytes.
 */

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import {
  cpSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const manifest = JSON.parse(readFileSync(path.join(repoRoot, "package.json"), "utf8")) as {
  version: string;
};
const outDir = path.join(repoRoot, "release");
const staging = path.join(repoRoot, "node_modules", ".cache", "pap-conformance");
const archiveName = `pap-v${manifest.version}-conformance-inputs.tar.gz`;
const archive = path.join(outDir, archiveName);

function fail(message: string): never {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

function sha256(file: string): string {
  return createHash("sha256").update(readFileSync(file)).digest("hex");
}

/**
 * Every entry under `dir` — file, directory or symlink — as sorted POSIX paths
 * relative to it. Directories are included so the manifest describes the tree as
 * it is; symlinks are *not* followed, because one of them is a test fixture.
 */
function walkEntries(dir: string): string[] {
  const found: string[] = [];
  const walk = (relative: string): void => {
    for (const entry of readdirSync(path.join(dir, relative), { withFileTypes: true })) {
      const next = relative === "" ? entry.name : `${relative}/${entry.name}`;
      found.push(next);
      if (entry.isDirectory()) walk(next);
    }
  };
  walk("");
  return found.sort();
}

// The inputs, each under the name an implementer will see. `schemas/` is here
// although it also ships in the npm package: the conformance inputs must be
// usable on their own, without installing a verifier (RFC §13.4), and the
// schemas are part of what an independent implementation is checked against.
const INPUTS = ["fixtures", "schemas"] as const;

rmSync(staging, { recursive: true, force: true });
mkdirSync(staging, { recursive: true });

// Copying the tree through `cpSync` is wrong here: the corpus contains a
// symlink that *is the fixture* (`F23-symlink/artifacts/link.md`), and a copy
// either dereferences it or fails on a dangling target — changing the meaning of
// the fixture and making the archive depend on where the tree came from. The
// archive is therefore built from the repository tree directly, and the walk
// records entries by kind instead of hashing everything as a file.
const files: { path: string; sha256?: string; bytes?: number; type: "file" | "symlink" | "dir" }[] =
  [];
for (const input of INPUTS) {
  const source = path.join(repoRoot, input);
  // The top-level directory is an entry of the archive too, so the manifest
  // lists it; otherwise the archive and its manifest would describe different
  // sets of entries.
  files.push({ path: input, type: "dir" });
  cpSync(source, path.join(staging, input), { recursive: true, verbatimSymlinks: true });
  for (const relative of walkEntries(source)) {
    const absolute = path.join(source, relative);
    const stats = lstatSync(absolute);
    const entry = `${input}/${relative}`;
    if (stats.isSymbolicLink()) {
      files.push({ path: entry, type: "symlink" });
    } else if (stats.isDirectory()) {
      files.push({ path: entry, type: "dir" });
    } else {
      files.push({ path: entry, sha256: sha256(absolute), bytes: stats.size, type: "file" });
    }
  }
}
if (files.length === 0) fail("pap conformance: no input files to publish");

const manifestFile = path.join(outDir, "CONFORMANCE-MANIFEST.json");
const body = {
  artifact: archiveName,
  // The two identity values a report carries, so a consumer can tell which
  // fixture set this archive is the input to.
  fixtureSetVersion: (
    JSON.parse(readFileSync(path.join(repoRoot, "fixtures", "pap-v0.1", "cases.json"), "utf8")) as {
      fixtureSetVersion: string;
    }
  ).fixtureSetVersion,
  files,
  verifierVersion: manifest.version,
};
mkdirSync(outDir, { recursive: true });
writeFileSync(manifestFile, `${JSON.stringify(body, null, 2)}\n`, "utf8");

// A reproducible archive: sorted entries, fixed mtime, zeroed ownership. GNU tar
// is required for `--sort` and `--owner`; without it the archive is still
// correct, only not byte-identical across runs, so the version is checked.
let tarVersion = "";
try {
  tarVersion = execFileSync("tar", ["--version"], { encoding: "utf8" });
} catch (error) {
  fail(
    [
      "pap conformance: the `tar` command could not be run",
      `  ${(error as Error).message}`,
      "  GNU tar is required to build a reproducible archive",
    ].join("\n"),
  );
}
if (!/GNU tar/.test(tarVersion)) {
  fail(
    [
      "pap conformance: GNU tar is required to build a reproducible archive",
      `  found: ${tarVersion.split("\n")[0]}`,
      "  the published checksum must be reproducible from the same tree",
    ].join("\n"),
  );
}
execFileSync(
  "tar",
  [
    "--create",
    "--gzip",
    "--sort=name",
    "--mtime=@0",
    "--owner=0",
    "--group=0",
    "--numeric-owner",
    "--format=gnu",
    "--file",
    archive,
    "--directory",
    staging,
    ...INPUTS,
  ],
  { cwd: staging },
);

const checksum = sha256(archive);
// Every file the release publishes gets a checksum, the manifest included: it is
// an artifact a consumer downloads and trusts, and a manifest nobody can check
// is a claim rather than evidence.
const manifestSum = sha256(manifestFile);
writeFileSync(
  path.join(outDir, "CONFORMANCE-INPUTS.sha256"),
  `${checksum}  ${archiveName}\n${manifestSum}  CONFORMANCE-MANIFEST.json\n`,
  "utf8",
);
rmSync(staging, { recursive: true, force: true });

const total = files.reduce((sum, file) => sum + (file.bytes ?? 0), 0);
const counts = {
  files: files.filter((file) => file.type === "file").length,
  symlinks: files.filter((file) => file.type === "symlink").length,
};
process.stdout.write(
  `pap conformance: ${archiveName}\n` +
    `  sha256 ${checksum}\n` +
    `  ${counts.files} files, ${counts.symlinks} symlink(s), ${total} bytes, fixture set ${body.fixtureSetVersion}\n` +
    `  ${outDir}\n`,
);
process.exit(0);
