import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { domainHash } from "../src/digest.js";
import { fixtures, root, runPap } from "./support.js";
import { cleanupTempDirs, tempDir } from "./temp.js";

/**
 * A package declaring a newer minor PAP version must be classified UNSUPPORTED
 * (RFC §4.9), never FAIL because the v0.1 strict schema does not know a field
 * that belongs to a version it does not interpret.
 */

const NOW = "2026-11-02T00:00:00Z";
const base = path.join(fixtures, "base");
const nodeEntry = path.join(root, "dist", "node-entry.js");

after(cleanupTempDirs);

function tempPackage(): string {
  const dir = tempDir("compat-");
  cpSync(base, dir, { recursive: true });
  return dir;
}

function manifest(dir: string): any {
  return JSON.parse(readFileSync(path.join(dir, "assurance-package.json"), "utf8"));
}

function writeManifest(dir: string, value: unknown): void {
  writeFileSync(path.join(dir, "assurance-package.json"), `${JSON.stringify(value, null, 2)}\n`);
}

function verify(dir: string): { status: number; stdout: string; stderr: string } {
  return runPap(["verify", ".", "--format", "json", "--now", NOW], dir);
}

function report(dir: string): any {
  return JSON.parse(verify(dir).stdout);
}

function codes(value: any): string[] {
  return value.diagnostics.map((diagnostic: any) => diagnostic.code);
}

function newerMinorPackage(): string {
  const dir = tempPackage();
  const value = manifest(dir);
  value.papVersion = "0.2";
  writeManifest(dir, value);
  return dir;
}

test("the v0.1 baseline verdict is unchanged", () => {
  assert.equal(report(tempPackage()).verdict, "PASS");
});

test("a newer minor version is UNSUPPORTED, not FAIL", () => {
  const value = report(newerMinorPackage());
  assert.equal(value.verdict, "UNSUPPORTED");
  assert.equal(value.dimensions.integrity.package, "PASS");
  assert.ok(codes(value).includes("pap.compat.minor-newer"));
  assert.equal(codes(value).includes("pap.package.unknown-field"), false);
});

test("an unknown v0.2 claim kind cannot turn UNSUPPORTED into FAIL", () => {
  const dir = newerMinorPackage();
  const bytes = Buffer.from(JSON.stringify({ papClaimsVersion: "0.2", bindings: [] }));
  const claimsDir = path.join(dir, "claims");
  mkdirSync(claimsDir, { recursive: true });
  writeFileSync(path.join(claimsDir, "relation-evidence.json"), bytes);
  const value = manifest(dir);
  value.claims.relationEvidence = {
    path: "claims/relation-evidence.json",
    digest: domainHash("pap.claims.v1", bytes),
  };
  writeManifest(dir, value);

  const result = report(dir);
  assert.equal(result.verdict, "UNSUPPORTED");
  assert.notEqual(result.verdict, "PASS");
  assert.notEqual(result.verdict, "FAIL");
  assert.ok(codes(result).includes("pap.compat.minor-newer"));
  assert.equal(codes(result).includes("pap.package.unknown-field"), false);
});

test("the packaged entry point classifies compat the same way", () => {
  assert.ok(existsSync(nodeEntry), "dist/node-entry.js is missing - run `bun run build` first");
  const dir = newerMinorPackage();
  const development = JSON.parse(verify(dir).stdout);
  const packaged = spawnSync(
    process.execPath,
    [nodeEntry, "verify", ".", "--format", "json", "--now", NOW],
    { cwd: dir, encoding: "utf8" },
  );
  const packagedReport = JSON.parse(packaged.stdout);
  assert.equal(packagedReport.verdict, development.verdict);
  assert.equal(
    packagedReport.dimensions.integrity.package,
    development.dimensions.integrity.package,
  );
});

test("a v0.2 manifest outside the v0.1 schema is UNSUPPORTED, not FAIL", () => {
  const dir = newerMinorPackage();
  const value = manifest(dir);
  // A v0.2 may legitimately change a field shape that v0.1 rejects.
  value.package = "not-an-object";
  writeManifest(dir, value);

  const result = report(dir);
  assert.equal(result.verdict, "UNSUPPORTED");
  assert.equal(result.dimensions.integrity.package, "NOT_EVALUATED");
  assert.equal(codes(result).includes("pap.package.schema"), false);
});

test("a v0.2 package still FAILs when the manifest declares itself", () => {
  const dir = newerMinorPackage();
  const value = manifest(dir);
  value.artifacts[0].path = "assurance-package.json";
  writeManifest(dir, value);

  const result = report(dir);
  assert.equal(result.verdict, "FAIL");
  assert.ok(codes(result).includes("pap.package.manifest-self-reference"));
});
