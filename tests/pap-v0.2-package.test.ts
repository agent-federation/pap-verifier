import assert from "node:assert/strict";
import { after, test } from "node:test";
import { cpSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parseClaimFile } from "../src/claims.js";
import { domainHash } from "../src/digest.js";
import { DEFAULT_LIMITS } from "../src/types.js";
import { fixtures, runPap } from "./support.js";
import { cleanupTempDirs, tempDir } from "./temp.js";

/**
 * End-to-end v0.2 package behaviour: a target-scoped approval is a record
 * about its target, never package-level human review (A5), and an unresolved
 * approval target is a claim cross-field violation (V29d).
 */

const NOW = "2026-11-02T00:00:00Z";
const base = path.join(fixtures, "base");
const encoder = new TextEncoder();

after(cleanupTempDirs);

function tempPackage(): string {
  const dir = tempDir("v02-");
  cpSync(base, dir, { recursive: true });
  return dir;
}

function manifest(dir: string): any {
  return JSON.parse(readFileSync(path.join(dir, "assurance-package.json"), "utf8"));
}

function writeManifest(dir: string, value: unknown): void {
  writeFileSync(path.join(dir, "assurance-package.json"), `${JSON.stringify(value, null, 2)}\n`);
}

function setClaim(dir: string, kind: string, file: string, value: unknown): void {
  const bytes = Buffer.from(JSON.stringify(value));
  writeFileSync(path.join(dir, "claims", file), bytes);
  const valueManifest = manifest(dir);
  valueManifest.claims[kind] = {
    path: `claims/${file}`,
    digest: domainHash("pap.claims.v1", bytes),
  };
  writeManifest(dir, valueManifest);
}

function setVersion(dir: string, version: string): void {
  const value = manifest(dir);
  value.papVersion = version;
  writeManifest(dir, value);
}

function writePolicy(value: unknown): string {
  const dir = tempDir("v02-policy-");
  const file = path.join(dir, "policy.json");
  writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
  return file;
}

function reviewPolicy(): any {
  return JSON.parse(
    readFileSync(path.join(fixtures, "trust-policy", "review-required.json"), "utf8"),
  );
}

function verify(dir: string, policy?: string): any {
  const args = ["verify", ".", "--format", "json", "--now", NOW];
  if (policy !== undefined) args.push("--trust-policy", policy);
  return JSON.parse(runPap(args, dir).stdout);
}

function codes(report: any): string[] {
  return report.diagnostics.map((diagnostic: any) => diagnostic.code);
}

const EDGE_ID = "rel:REQ-001:derivedFrom:REQ-002";

test("V29d: a standalone approval with an unresolved target is claim-invalid", () => {
  const dir = tempPackage();
  setVersion(dir, "0.2");
  setClaim(dir, "reviews", "reviews.json", {
    papClaimsVersion: "0.2",
    approvals: [
      {
        id: "approval-1",
        reviewer: { identity: "alice" },
        decision: "approved",
        decidedAt: NOW,
        target: { kind: "edge", id: "rel:missing" },
      },
    ],
  });
  const report = verify(dir);
  assert.equal(report.verdict, "FAIL");
  assert.ok(codes(report).includes("pap.package.claim-invalid"));
});

test("V29: an approved target-scoped approval is not package-level review", () => {
  const dir = tempPackage();
  setVersion(dir, "0.2");
  setClaim(dir, "reviews", "reviews.json", {
    papClaimsVersion: "0.2",
    approvals: [
      {
        id: "approval-1",
        reviewer: { identity: "alice" },
        decision: "approved",
        decidedAt: NOW,
        target: { kind: "edge", id: EDGE_ID },
      },
    ],
  });
  const report = verify(dir, writePolicy(reviewPolicy()));
  assert.equal(report.dimensions.humanReview.status, "INCOMPLETE");
  assert.notEqual(report.dimensions.humanReview.status, "PASS");
});

test("V29b: a rejected target-scoped approval does not reject the package review", () => {
  const dir = tempPackage();
  setVersion(dir, "0.2");
  setClaim(dir, "reviews", "reviews.json", {
    papClaimsVersion: "0.2",
    approvals: [
      {
        id: "approval-1",
        reviewer: { identity: "alice" },
        decision: "rejected",
        decidedAt: NOW,
        target: { kind: "edge", id: EDGE_ID },
      },
    ],
  });
  const report = verify(dir, writePolicy(reviewPolicy()));
  assert.equal(report.dimensions.humanReview.status, "INCOMPLETE");
  assert.equal(codes(report).includes("pap.trust.review-required"), false);
});

test("V24c: a v0.2 claim in a papVersion 0.1 package is claim-invalid", () => {
  const dir = tempPackage();
  setClaim(dir, "relationEvidence", "relation-evidence.json", {
    papClaimsVersion: "0.2",
    bindings: [],
  });
  const report = verify(dir);
  assert.equal(report.verdict, "FAIL");
  assert.equal(report.dimensions.integrity.package, "FAIL");
  assert.ok(codes(report).includes("pap.package.claim-invalid"));
});

test("V24d: a v0.1 package-level approval in a papVersion 0.2 package stays valid", () => {
  const dir = tempPackage();
  setVersion(dir, "0.2");
  setClaim(dir, "reviews", "reviews.json", {
    papClaimsVersion: "0.1",
    approvals: [
      {
        id: "approval-1",
        reviewer: { identity: "alice" },
        decision: "approved",
        decidedAt: NOW,
        scope: { artifacts: ["artifact:acme-supplier"] },
      },
    ],
  });
  const report = verify(dir, writePolicy(reviewPolicy()));
  assert.equal(report.verdict, "PASS");
  assert.equal(report.dimensions.humanReview.status, "PASS");
  assert.equal(codes(report).includes("pap.package.claim-invalid"), false);
});

test("a v0.1 package-level approval keeps its human-review behaviour", () => {
  const dir = tempPackage();
  setClaim(dir, "reviews", "reviews.json", {
    papClaimsVersion: "0.1",
    approvals: [
      {
        id: "approval-1",
        reviewer: { identity: "alice" },
        decision: "approved",
        decidedAt: NOW,
        scope: { artifacts: ["artifact:acme-supplier"] },
      },
    ],
  });
  const report = verify(dir, writePolicy(reviewPolicy()));
  assert.equal(report.dimensions.humanReview.status, "PASS");
});

test("V21: no approval and an explicit unreviewed record stay distinguishable", () => {
  const parse = (approvals: unknown[]) =>
    parseClaimFile(
      "reviews",
      encoder.encode(JSON.stringify({ papClaimsVersion: "0.2", approvals })),
      DEFAULT_LIMITS,
      new Set(),
      "0.2",
    );

  const without = parse([]);
  const withUnreviewed = parse([
    {
      id: "approval-1",
      decision: "unreviewed",
      target: { kind: "edge", id: EDGE_ID },
    },
  ]);
  assert.equal(without.ok, true);
  assert.equal(withUnreviewed.ok, true);
  if (without.ok && without.claim.kind === "reviews") {
    assert.equal(without.claim.approvals.length, 0);
  }
  if (withUnreviewed.ok && withUnreviewed.claim.kind === "reviews") {
    assert.equal(withUnreviewed.claim.approvals.length, 1);
  }
});
