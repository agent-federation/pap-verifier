import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { root } from "./support.js";
import { cleanupTempDirs, tempDir } from "./temp.js";

after(cleanupTempDirs);

/**
 * The release evidence (issue #2 scope item 5; RFC §9.1 requirement 1: a release
 * publishes a pinned artifact, its SHA-256 checksum and instructions to verify
 * it).
 *
 * These tests run the release script end to end: it packs the real tarball,
 * writes `SHA256SUMS` and `RELEASE-NOTES.md`, and then verifies them the way a
 * user would — including that a modified file is rejected. The script is the
 * only thing between "here is a tarball" and "here is a release someone can
 * check offline", so it is exercised rather than described.
 */

const RELEASE = path.join(root, "release");

/** One `SHA256SUMS` entry: the checksum, then the file it belongs to. */
interface SumEntry {
  checksum: string;
  file: string;
}

/**
 * Parse `SHA256SUMS` the way `sha256sum` writes and `sha256sum -c` reads it:
 * `<64 hex><space><space or *><name>`. Both the text (`  `) and binary (` *`)
 * separators are legal, so the parser must not assume one exact spacing — the
 * release's own verifier splits on `\s+\*?` for the same reason.
 */
function sumsAt(dir: string): SumEntry[] {
  return readFileSync(path.join(dir, "SHA256SUMS"), "utf8")
    .split("\n")
    .filter((line) => line.trim() !== "" && !line.startsWith("#"))
    .map((line) => {
      const match = /^([0-9a-f]{64})[\s]+\*?(\S.*)$/.exec(line);
      assert.ok(match, `not a sha256sum line: ${JSON.stringify(line)}`);
      return { checksum: match![1]!, file: match![2]! };
    });
}

/** The single artifact a release publishes; more than one would be a new decision. */
function publishedArtifact(entries: SumEntry[]): string {
  assert.equal(entries.length, 1, "a release publishes exactly one artifact");
  return entries[0]!.file;
}

/**
 * Run the release tooling the way a person does: `--write` runs the script that
 * produces the evidence, `--verify` runs the executable wrapper, whose whole
 * point is resolving the caller's relative paths (a package script cannot — see
 * `scripts/release-verify`). `cwd` is passed through so the test can be the
 * user standing in `release/`.
 */
function run(
  mode: "--write" | "--verify",
  args: string[],
  cwd: string = root,
): { status: number | null; stdout: string; stderr: string } {
  // `--write` is a Bun script; `--verify` is the shell wrapper a user runs, so it
  // is executed directly rather than through an interpreter.
  const [command, argv] =
    mode === "--write"
      ? ["bun", [path.join(root, "scripts", "release-artifacts.ts")]]
      : [path.join(root, "scripts", "release-verify"), args];
  return spawnSync(command, argv, {
    cwd,
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", HOME: tempDir("release-home-"), CI: "1" },
  });
}

test("the release writes a tarball, its checksum and the notes", { timeout: 180_000 }, () => {
  const result = run("--write", []);
  assert.equal(result.status, 0, result.stderr);

  const sums = readFileSync(path.join(RELEASE, "SHA256SUMS"), "utf8");
  const line = sums.trim().split("\n");
  assert.equal(line.length, 1, "one artifact, one checksum line");
  const match = /^([0-9a-f]{64}) {2}(\S+\.tgz)$/.exec(line[0]!);
  assert.ok(match, `SHA256SUMS must be in \`sha256sum -c\` form, got: ${line[0]}`);
  const [, checksum, tarball] = match!;
  assert.ok(
    existsSync(path.join(RELEASE, tarball!)),
    "the checksum names a file that is actually there",
  );

  const notes = readFileSync(path.join(RELEASE, "RELEASE-NOTES.md"), "utf8");
  assert.match(notes, /^# pap-v\d+\.\d+\.\d+$/m, "the notes are titled by the release tag");
  assert.ok(notes.includes(checksum!), "the notes carry the same checksum as SHA256SUMS");
  assert.match(
    notes,
    /sha256sum -c SHA256SUMS/,
    "the offline check is stated as a runnable command",
  );
  assert.match(notes, /does not claim/i, "the notes say what the release does not establish");

  // The artifact's own identity is recorded so a report can be traced to a file.
  const version = spawnSync("node", [path.join(root, "dist", "node-entry.js"), "--version"], {
    encoding: "utf8",
  });
  assert.equal(version.status, 0);
  const digest = /implementationDigest: (sha256:[0-9a-f]{64})/.exec(version.stdout)?.[1];
  assert.ok(digest !== undefined, "the artifact reports a digest");
  assert.ok(
    notes.includes(digest!),
    "the notes record the implementationDigest the artifact carries",
  );
  assert.notEqual(digest, `sha256:${"0".repeat(64)}`, "and not the seed");

  // Issue #14/#28: the notes state the H2 evidence for the artifact they
  // describe, name the commit and pinned Bun toolchain it was measured on, and
  // do not apply that evidence retroactively to the published 0.1.0 or 0.2.0
  // release.
  const h2 = JSON.parse(readFileSync(path.join(root, "docs", "h2-evidence.json"), "utf8")) as {
    label: string;
    pins: { commit: string; bun: string };
  };
  assert.match(notes, /## Reproducibility evidence/);
  assert.ok(notes.includes(h2.label), "the notes carry the recorded H2 label");
  assert.ok(notes.includes(h2.pins.commit), "the notes name the measured commit");
  assert.ok(notes.includes(h2.pins.bun), "the notes name the pinned Bun version");
  assert.match(notes, /does not apply\s+retroactively to `0\.1\.0` or `0\.2\.0`/);
  assert.match(notes, /## Changes in 0\.2\.1/);
  assert.match(notes, /## What a PASS does not prove/);
  assert.match(notes, /PAP v0\.2 support/);
});

test("the documented offline check passes on the published file and fails on a modified one", {
  timeout: 180_000,
}, () => {
  const prepared = run("--write", []);
  assert.equal(prepared.status, 0, prepared.stderr);
  const sums = publishedArtifact(sumsAt(RELEASE));

  // `sha256sum -c` is what the notes tell a user to run; run exactly that.
  const ok = spawnSync("sha256sum", ["-c", "SHA256SUMS", "--ignore-missing"], {
    cwd: RELEASE,
    encoding: "utf8",
  });
  assert.equal(ok.status, 0, `${ok.stdout}${ok.stderr}`);
  assert.match(ok.stdout, new RegExp(`${sums.replace(/[.]/g, "\\.")}: OK`));

  // The reasoning the release exists for: a file that is not the published
  // artifact must be rejected, not installed. One modified copy, checked by both
  // paths, so the two cannot disagree about what counts as tampering.
  const tampered = tempDir("release-tamper-");
  const modified = path.join(tampered, sums);
  copyFileSync(path.join(RELEASE, sums), modified);
  writeFileSync(modified, "tampered", { flag: "a" });
  copyFileSync(path.join(RELEASE, "SHA256SUMS"), path.join(tampered, "SHA256SUMS"));
  const failed = spawnSync("sha256sum", ["-c", "SHA256SUMS"], { cwd: tampered, encoding: "utf8" });
  assert.notEqual(failed.status, 0, "a modified tarball must fail the published checksum");

  // And the repository's own verifier refuses it too, with the reason.
  const refused = run("--verify", [modified, path.join(RELEASE, "SHA256SUMS")]);
  assert.equal(refused.status, 1, "the verify path must exit non-zero");
  assert.match(refused.stderr, /checksum mismatch/);
  assert.match(refused.stderr, /do not install it/);
});

test("verification accepts the relative paths a user standing in release/ would type", {
  timeout: 180_000,
}, () => {
  // `bun run` makes a package script's cwd the package root, so a relative path
  // silently resolved against the root instead of where the user stands, and the
  // "no such file" that produced looked like a failed integrity check. The
  // documented entry point is the executable wrapper; this is what it is for.
  const prepared = run("--write", []);
  assert.equal(prepared.status, 0, prepared.stderr);
  const tarball = publishedArtifact(sumsAt(RELEASE));

  // Run from `release/`, which is *not* the package root: if the wrapper fails
  // to capture the caller's directory, the path resolves against the root and
  // the file is not found. A cwd equal to the root would pass either way — which
  // is why this test used to pass with the wrapper broken.
  assert.notEqual(path.resolve(RELEASE), path.resolve(root));
  const relative = run("--verify", [tarball, "SHA256SUMS"], RELEASE);
  assert.equal(relative.status, 0, `${relative.stdout}${relative.stderr}`);
  assert.match(relative.stdout, /matches [0-9a-f]{64}/);

  // And the tamper path from the same directory, so the test proves the check
  // still discriminates after the path fix rather than just finding the file.
  const tampered = tempDir("release-rel-");
  writeFileSync(
    path.join(tampered, tarball),
    `${readFileSync(path.join(RELEASE, tarball), "utf8")}x`,
  );
  copyFileSync(path.join(RELEASE, "SHA256SUMS"), path.join(tampered, "SHA256SUMS"));
  const refused = run("--verify", [tarball, "SHA256SUMS"], tampered);
  assert.equal(refused.status, 1, "a modified file must still be refused");
  assert.match(refused.stderr, /checksum mismatch/);
});

test("an unknown mode is a usage error, never the write path", { timeout: 120_000 }, () => {
  // A typo in a verification command (`--verfiy`) used to fall through to
  // artifact generation: it rebuilt the release, wrote release/, and exited 0
  // while the user believed a checksum had been checked.
  const releaseBefore = existsSync(RELEASE);
  for (const bad of ["--verfiy", "--check", "--write-force", "-x", "verify"]) {
    const result = spawnSync(
      "bun",
      [path.join(root, "scripts", "release-artifacts.ts"), bad, "some.tgz"],
      {
        cwd: root,
        encoding: "utf8",
        env: { PATH: process.env.PATH ?? "", HOME: tempDir("m-"), CI: "1" },
      },
    );
    assert.equal(result.status, 64, `${bad} must be a usage error, got ${result.status}`);
    assert.match(result.stderr, /unknown mode/);
    assert.doesNotMatch(result.stdout, /pap release: pap-v/, `${bad} must not produce a release`);
  }
  assert.equal(existsSync(RELEASE), releaseBefore, "no release was written by a rejected mode");
  // And the documented modes still work.
  const written = run("--write", []);
  assert.equal(written.status, 0, written.stderr);
});

test("the notes give a verification command for stock macOS, which has no sha256sum", {
  timeout: 180_000,
}, () => {
  // `sha256sum` is a GNU coreutils utility, not POSIX, and macOS ships `shasum`
  // instead. The notes must carry both, or a macOS user is told to run a command
  // that does not exist on their machine.
  const prepared = run("--write", []);
  assert.equal(prepared.status, 0, prepared.stderr);
  const notes = readFileSync(path.join(RELEASE, "RELEASE-NOTES.md"), "utf8");
  assert.match(notes, /sha256sum -c SHA256SUMS/);
  assert.match(notes, /shasum -a 256 -c SHA256SUMS/, "a stock macOS has no sha256sum");
  assert.doesNotMatch(notes, /\bPOSIX\b.*sha256sum|sha256sum.*\bPOSIX\b/, "sha256sum is not POSIX");

  // The fallback is real: it passes on the published file, from the same directory.
  const tarball = publishedArtifact(sumsAt(RELEASE));
  const fallback = spawnSync("shasum", ["-a", "256", "-c", "SHA256SUMS", "--ignore-missing"], {
    cwd: RELEASE,
    encoding: "utf8",
  });
  assert.equal(fallback.status, 0, `${tarball}: ${fallback.stdout}${fallback.stderr}`);
  assert.match(fallback.stdout, /: OK/);
});

test("checksum lines parse in both the text and the binary separator forms", () => {
  // `sha256sum` writes `<sum>  <name>` and accepts `<sum> *<name>`; a parser that
  // splits on one exact spacing reads the binary form as a missing filename.
  const checksum = "a".repeat(64);
  const work = tempDir("sums-forms-");
  for (const [label, separator] of [
    ["text", "  "],
    ["binary", " *"],
  ] as const) {
    writeFileSync(path.join(work, "SHA256SUMS"), `${checksum}${separator}artifact.tgz\n`, "utf8");
    const [entry] = sumsAt(work);
    assert.equal(entry?.checksum, checksum, `${label}: checksum`);
    assert.equal(entry?.file, "artifact.tgz", `${label}: filename`);
  }
  // And a line that is not a checksum is refused rather than silently skipped.
  writeFileSync(path.join(work, "SHA256SUMS"), "not-a-checksum  artifact.tgz\n", "utf8");
  assert.throws(() => sumsAt(work), /not a sha256sum line/);
});

test("the release refuses to run while the package is private", { timeout: 60_000 }, () => {
  // ODR-PAP-010 §3: the first release is a maintainer action. The script must
  // not be able to manufacture release evidence for a package that declares
  // itself unpublishable.
  const manifest = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")) as Record<
    string,
    unknown
  >;
  if (manifest.private === true) {
    const result = run("--write", []);
    assert.equal(result.status, 1, "a private package must not produce release evidence");
    assert.match(result.stderr, /still private/);
  } else {
    // The package is publishable, which is the state this change puts it in.
    // Assert the guard is still in place rather than skipping silently.
    const source = readFileSync(path.join(root, "scripts", "release-artifacts.ts"), "utf8");
    assert.match(source, /if \(manifest\.private === true\)/);
    assert.match(source, /a release is a maintainer action/);
  }
});
