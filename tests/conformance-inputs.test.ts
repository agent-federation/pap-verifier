import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { root } from "./support.js";
import { cleanupTempDirs, tempDir } from "./temp.js";

after(cleanupTempDirs);

/**
 * The conformance inputs as a published artifact (RFC §13.7; ODR-PAP-007 §6.4).
 *
 * The verifier's npm package carries the verifier; this archive carries what an
 * *independent implementer* needs — the §12 corpus, the Appendix E vectors, the
 * case lists and the schemas — with a checksum manifest, on their own release
 * channel. The tests prove the properties that make it usable: it reproduces,
 * it preserves the corpus exactly (including the symlink that *is* a fixture),
 * its manifest describes what it contains, and the corpus in it actually runs.
 */

const RELEASE = path.join(root, "release");

type Entry = { path: string; sha256?: string; bytes?: number; type: "file" | "symlink" | "dir" };
type Manifest = {
  artifact: string;
  fixtureSetVersion: string;
  verifierVersion: string;
  files: Entry[];
};

/**
 * Check a published checksum file the way the release notes tell a user to.
 * `sha256sum` is a GNU coreutils utility that stock macOS does not ship, so a
 * developer there would see the suite fail on a missing command rather than on a
 * bad checksum; fall back to Perl's `shasum`, which every macOS has.
 */
function verifyChecksums(file: string, cwd: string): ReturnType<typeof spawnSync> {
  const gnu = spawnSync("sha256sum", ["-c", file], { cwd, encoding: "utf8" });
  if (gnu.error !== undefined && (gnu.error as { code?: string }).code === "ENOENT") {
    return spawnSync("shasum", ["-a", "256", "-c", file], { cwd, encoding: "utf8" });
  }
  return gnu;
}

/**
 * The directory holding Node, and nothing else. The suite runs under Bun, but the
 * release artifact targets Node — and its shebang is `#!/usr/bin/env node`, so
 * the PATH a consumer has must contain node. `process.execPath` is *this*
 * interpreter (bun), which is the wrong answer here.
 */
function nodeDir(): string {
  const found = spawnSync(
    "node",
    ["-e", "process.stdout.write(require('node:path').dirname(process.execPath))"],
    { encoding: "utf8" },
  );
  ran(found, "node");
  assert.equal(found.status, 0, "the release artifact targets Node; a test run needs Node on PATH");
  return found.stdout.trim();
}

/** A spawn that never started says nothing useful in stdout/stderr: report `error`. */
function ran(result: ReturnType<typeof spawnSync>, what: string): void {
  if (result.error !== undefined) {
    throw new Error(`could not run ${what}: ${result.error.message}`);
  }
}

/** Build the conformance inputs and read back what they say about themselves. */
function buildInputs(): { manifest: Manifest; archive: string; checksum: string } {
  const result = spawnSync("bun", [path.join(root, "scripts", "conformance-inputs.ts")], {
    cwd: root,
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", HOME: tempDir("conf-home-"), CI: "1" },
  });
  ran(result, "the conformance build");
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  const manifest = JSON.parse(
    readFileSync(path.join(RELEASE, "CONFORMANCE-MANIFEST.json"), "utf8"),
  ) as Manifest;
  const sums = readFileSync(path.join(RELEASE, "CONFORMANCE-INPUTS.sha256"), "utf8").trim();
  const [checksum, name] = [sums.slice(0, 64), sums.split(/\s+\*?/)[1]!];
  return { manifest, archive: path.join(RELEASE, name!), checksum };
}

test("the conformance inputs say which fixture set and verifier they belong to", {
  timeout: 120_000,
}, () => {
  const { manifest } = buildInputs();
  const cases = JSON.parse(
    readFileSync(path.join(root, "fixtures", "pap-v0.1", "cases.json"), "utf8"),
  ) as { fixtureSetVersion: string };
  const version = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")) as {
    version: string;
  };
  // An implementer has to know which corpus revision they are working to, and
  // which verifier reported it; both are recorded rather than inferred.
  assert.equal(manifest.fixtureSetVersion, cases.fixtureSetVersion);
  assert.equal(manifest.verifierVersion, version.version);
  assert.match(manifest.artifact, /^pap-v\d+\.\d+\.\d+-conformance-inputs\.tar\.gz$/);
});

test("the manifest describes every input the archive carries, symlink included", {
  timeout: 120_000,
}, () => {
  const { manifest } = buildInputs();
  const paths = manifest.files.map((file) => file.path);

  for (const required of [
    "fixtures/pap-v0.1/cases.json",
    "fixtures/pap-v0.1/requirements.json",
    "fixtures/vectors/e4-identity-form.json",
    "schemas/verification-report.schema.json",
  ]) {
    assert.ok(paths.includes(required), `the inputs must include ${required}`);
  }
  // The corpus has a fixture whose whole point is a symlink. A manifest that
  // hashed "it" as a file would describe a corpus the verifier never sees.
  const link = manifest.files.find(
    (file) => file.path === "fixtures/pap-v0.1/F23-symlink/artifacts/link.md",
  );
  assert.ok(link, "the F23 symlink must be in the manifest");
  assert.equal(link!.type, "symlink", "it must be recorded as a link, not a file");
  assert.equal(link!.sha256, undefined, "a link has no content of its own to hash");

  assert.ok(
    manifest.files.filter((file) => file.type === "file").length > 600,
    "the corpus is the whole corpus, not a sample",
  );
});

test("every published input file carries a checksum, the manifest included", {
  timeout: 120_000,
}, () => {
  // The manifest is an artifact a consumer downloads and trusts; one nobody can
  // check is a claim rather than evidence.
  buildInputs();
  const sums = readFileSync(path.join(RELEASE, "CONFORMANCE-INPUTS.sha256"), "utf8");
  for (const file of ["CONFORMANCE-MANIFEST.json"]) {
    assert.match(
      sums,
      new RegExp(`^[0-9a-f]{64}  ${file}$`, "m"),
      `${file} needs its own checksum`,
    );
  }
  const verified = verifyChecksums("CONFORMANCE-INPUTS.sha256", RELEASE);
  ran(verified, "the checksum check");
  assert.equal(verified.status, 0, "every listed checksum must verify");
});

test("the manifest lists the archive's top-level directories, not only their contents", {
  timeout: 120_000,
}, () => {
  const { manifest } = buildInputs();
  const roots = manifest.files.filter((file) => file.type === "dir" && !file.path.includes("/"));
  assert.deepEqual(
    roots.map((file) => file.path),
    ["fixtures", "schemas"],
    "the archive contains these directories, so its manifest must describe them",
  );
});

test("the archive reproduces: the same tree, the same bytes", { timeout: 180_000 }, () => {
  const first = buildInputs();
  const second = buildInputs();
  assert.equal(second.checksum, first.checksum, "two builds of the same tree must agree");
  // And the checksum file names the archive that exists.
  const verified = verifyChecksums("CONFORMANCE-INPUTS.sha256", RELEASE);
  ran(verified, "the checksum check");
  assert.equal(verified.status, 0);
});

test("the archive extracts to a corpus the verifier accepts, symlink intact", {
  timeout: 180_000,
}, () => {
  const { archive } = buildInputs();
  const work = tempDir("conf-extract-");
  mkdirSync(work, { recursive: true });
  const extracted = spawnSync("tar", ["-xzf", archive, "-C", work], { encoding: "utf8" });
  assert.equal(extracted.status, 0, extracted.stderr);

  // The round trip must preserve the fixture, not dereference it: F23 exists to
  // verify that a declared symlink is rejected, so a corpus where the link became
  // a regular file would still parse and stop testing anything.
  const link = spawnSync(
    "readlink",
    [path.join(work, "fixtures", "pap-v0.1", "F23-symlink", "artifacts", "link.md")],
    {
      encoding: "utf8",
    },
  );
  assert.equal(link.status, 0, "the symlink must survive extraction");
  assert.equal(link.stdout.trim(), "../../outside-target.md");

  // Every declared case directory is there: a corpus missing a case would make
  // an implementer's run pass without testing it.
  const cases = JSON.parse(
    readFileSync(path.join(work, "fixtures", "pap-v0.1", "cases.json"), "utf8"),
  ) as { cases: { caseId: string }[] };
  for (const entry of cases.cases) {
    const exists = spawnSync("test", ["-d", path.join(work, "fixtures", "pap-v0.1", entry.caseId)]);
    assert.equal(exists.status, 0, `the archive is missing case ${entry.caseId}`);
  }
});

test("the corpus in the archive is what the repository's own conformance suite runs", {
  timeout: 180_000,
}, () => {
  // The published input and the local oracle must be the same bytes, or an
  // implementer conforms to a corpus the reference verifier was never run on.
  const { manifest } = buildInputs();
  const drifted = manifest.files
    .filter((file) => file.type === "file" && file.sha256 !== undefined)
    .filter((file) => {
      const local = readFileSync(path.join(root, file.path));
      return createHash("sha256").update(local).digest("hex") !== file.sha256;
    })
    .map((file) => file.path);
  assert.deepEqual(drifted, [], "every published input must match the tree it was built from");
});

test("the two published artifacts work together with no checkout in reach", {
  timeout: 300_000,
}, () => {
  // The release promise, and until now only a manual result: an implementer
  // takes the conformance archive and the npm tarball and works from them alone.
  // Everything below happens in a temporary directory; the only thing read from
  // this repository is the two files the release itself publishes.
  const work = tempDir("conf-artifact-only-");
  const verifierTarball = path.join(work, "verifier.tgz");
  const conformanceArchive = path.join(work, "conformance.tar.gz");

  // The npm tarball, packed exactly as the release packs it.
  const packed = spawnSync("npm", ["pack", "--pack-destination", work, "--json"], {
    cwd: root,
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", HOME: work, CI: "1" },
  });
  ran(packed, "npm pack");
  assert.equal(packed.status, 0, packed.stderr);
  const [info] = JSON.parse(packed.stdout) as { filename: string }[];
  renameSync(path.join(work, info!.filename), verifierTarball);

  // The conformance archive, built and copied out of `release/`.
  const built = buildInputs();
  copyFileSync(built.archive, conformanceArchive);

  const corpus = path.join(work, "corpus");
  const installed = path.join(work, "installed");
  mkdirSync(corpus, { recursive: true });
  mkdirSync(installed, { recursive: true });

  const extract = spawnSync("tar", ["-xzf", conformanceArchive, "-C", corpus], {
    encoding: "utf8",
  });
  ran(extract, "tar");
  assert.equal(extract.status, 0, extract.stderr);

  const install = spawnSync(
    "npm",
    ["install", "--prefix", installed, "--no-save", `./${path.basename(verifierTarball)}`],
    {
      cwd: work,
      encoding: "utf8",
      env: { PATH: process.env.PATH ?? "", HOME: work, CI: "1" },
    },
  );
  ran(install, "npm install");
  assert.equal(install.status, 0, install.stderr);

  const pap = path.join(installed, "node_modules", ".bin", "pap");
  assert.ok(existsSync(pap), "the tarball must install a `pap` executable");

  // Run every case from the *extracted* corpus, in its own directory, with an
  // environment that has no repository on it.
  const cases = JSON.parse(
    readFileSync(path.join(corpus, "fixtures", "pap-v0.1", "cases.json"), "utf8"),
  ) as { cases: { caseId: string; command: string[]; expect: { exitCode: number } }[] };
  const mismatches: string[] = [];
  for (const entry of cases.cases) {
    const caseDir = path.join(corpus, "fixtures", "pap-v0.1", entry.caseId);
    const run = spawnSync(pap, entry.command, {
      cwd: caseDir,
      encoding: "utf8",
      env: { PATH: nodeDir(), HOME: work, TMPDIR: work },
    });
    if (run.status !== entry.expect.exitCode) {
      mismatches.push(
        `${entry.caseId}: exit ${run.status} != ${entry.expect.exitCode} (${run.stderr.trim()})`,
      );
    }
  }
  assert.deepEqual(mismatches, [], "the published corpus and the published verifier must agree");
  assert.ok(cases.cases.length > 80, `the corpus ran ${cases.cases.length} cases`);

  // And the symlink case really exercised the symlink in the extracted copy.
  const link = path.join(corpus, "fixtures", "pap-v0.1", "F23-symlink", "artifacts", "link.md");
  assert.equal(
    spawnSync("readlink", [link], { encoding: "utf8" }).stdout.trim(),
    "../../outside-target.md",
  );
});

test("the release publishes the conformance inputs beside the verifier, each with a checksum", {
  timeout: 300_000,
}, () => {
  // `release:artifacts` is the one command a maintainer runs; it must produce
  // both artifacts and both checksums without a second step to remember.
  rmSync(path.join(RELEASE, "CONFORMANCE-MANIFEST.json"), { recursive: true, force: true });
  const result = spawnSync("bun", [path.join(root, "scripts", "release-artifacts.ts")], {
    cwd: root,
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", HOME: tempDir("conf-rel-"), CI: "1" },
  });
  ran(result, "the release build");
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);

  for (const file of [
    "SHA256SUMS",
    "CONFORMANCE-INPUTS.sha256",
    "CONFORMANCE-MANIFEST.json",
    "RELEASE-NOTES.md",
  ]) {
    assert.ok(
      readFileSync(path.join(RELEASE, file), "utf8").length > 0,
      `${file} must be published`,
    );
  }
  const notes = readFileSync(path.join(RELEASE, "RELEASE-NOTES.md"), "utf8");
  const conformance = readFileSync(path.join(RELEASE, "CONFORMANCE-INPUTS.sha256"), "utf8").slice(
    0,
    64,
  );
  assert.ok(notes.includes(conformance), "the notes must carry the conformance checksum too");
  assert.match(notes, /conformance-inputs\.tar\.gz/);
});

test("a conformance archive that does not match its checksum is refused", {
  timeout: 120_000,
}, () => {
  const { archive, checksum } = buildInputs();
  const work = tempDir("conf-tamper-");
  const copy = path.join(work, path.basename(archive));
  writeFileSync(copy, `${readFileSync(archive, "utf8")}x`, { flag: "a" });
  mkdirSync(work, { recursive: true });

  const result = verifyChecksums(path.join(RELEASE, "CONFORMANCE-INPUTS.sha256"), work);
  ran(result, "the checksum check");
  assert.notEqual(result.status, 0, "a modified archive must fail its published checksum");
  assert.ok(checksum.length === 64);
});
