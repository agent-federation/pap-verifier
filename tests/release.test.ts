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

/**
 * Run the release script. `mode` is the script's own first argument — `--write`
 * (the default, which packs the tarball) or `--verify <tarball> <SHA256SUMS>`.
 * It is passed explicitly because a mistake here would silently turn a
 * verification into a release, which is the one thing this file must not do.
 */
function run(
  mode: "--write" | "--verify",
  args: string[],
): { status: number | null; stdout: string; stderr: string } {
  const argv = mode === "--write" ? [] : ["--verify", ...args];
  return spawnSync("bun", [path.join(root, "scripts", "release-artifacts.ts"), ...argv], {
    cwd: root,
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
});

test("the documented offline check passes on the published file and fails on a modified one", {
  timeout: 180_000,
}, () => {
  const prepared = run("--write", []);
  assert.equal(prepared.status, 0, prepared.stderr);
  const sums = readFileSync(path.join(RELEASE, "SHA256SUMS"), "utf8").trim().split(" ")[2]!;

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
