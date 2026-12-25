import assert from "node:assert/strict";
import { test } from "node:test";
import { type ParsedClaim, parseClaimFile, type RelationEvidenceBinding } from "../src/claims.js";
import type { ClaimState } from "../src/checks.js";
import type { ClaimKind } from "../src/types.js";
import { DEFAULT_LIMITS } from "../src/types.js";
import { isPackageLevelApproval } from "../src/verify/trust.js";
import { validateRelationEvidenceClaims } from "../src/verify/relation-evidence.js";

const encoder = new TextEncoder();

function parseEvidence(bindings: unknown[], limits = DEFAULT_LIMITS) {
  return parseClaimFile(
    "relationEvidence",
    encoder.encode(JSON.stringify({ papClaimsVersion: "0.2", bindings })),
    limits,
    new Set(),
    "0.2",
  );
}

function parseReviews(approvals: unknown[], version = "0.2") {
  return parseClaimFile(
    "reviews",
    encoder.encode(JSON.stringify({ papClaimsVersion: version, approvals })),
    DEFAULT_LIMITS,
    new Set(),
    "0.2",
  );
}

test("relation evidence decodes a valid binding", () => {
  const parsed = parseEvidence([
    {
      id: "binding-1",
      target: { kind: "edge", id: "rel:a:consumes:b" },
      evidenceKind: "observation",
      producer: { kind: "repository", id: "a" },
      provenanceRef: "prov-1",
      semanticScope: { kind: "contract", id: "PAP@0.1" },
      validity: { from: "2026-01-01T00:00:00Z", to: "2026-02-01T00:00:00Z" },
    },
  ]);
  assert.equal(parsed.ok, true);
});

test("relation evidence is v0.2-only", () => {
  const parsed = parseClaimFile(
    "relationEvidence",
    encoder.encode(JSON.stringify({ papClaimsVersion: "0.1", bindings: [] })),
    DEFAULT_LIMITS,
    new Set(),
    "0.2",
  );
  assert.equal(parsed.ok, false);
  if (!parsed.ok) assert.equal(parsed.failure, "unsupported-version");
});

test("relation evidence enforces recognition forms", () => {
  const base = { id: "binding-1", target: { kind: "edge", id: "rel:a:consumes:b" } };

  assert.equal(
    parseEvidence([
      { ...base, evidenceKind: "recognition", recognitionRef: "approval-1", status: "accepted" },
    ]).ok,
    false,
  );
  assert.equal(
    parseEvidence([
      {
        ...base,
        evidenceKind: "recognition",
        recognitionRef: "approval-1",
        producer: { kind: "domain", id: "d" },
      },
    ]).ok,
    false,
  );
  assert.equal(
    parseEvidence([{ ...base, evidenceKind: "recognition", status: "accepted", decisionRef: "x" }])
      .ok,
    false,
  );
  assert.equal(
    parseEvidence([
      {
        ...base,
        evidenceKind: "recognition",
        status: "accepted",
        producer: { kind: "domain", id: "d" },
        decisionRef: "x",
      },
    ]).ok,
    true,
  );
  assert.equal(
    parseEvidence([{ ...base, evidenceKind: "recognition", status: "unreviewed" }]).ok,
    false,
  );
  assert.equal(
    parseEvidence([
      { ...base, evidenceKind: "recognition", status: "unreviewed", decisionRef: "pending" },
    ]).ok,
    true,
  );
});

test("relation evidence rejects self-targets and instant-invalid validity", () => {
  assert.equal(
    parseEvidence([
      {
        id: "binding-1",
        target: { kind: "evidence", id: "binding-1" },
        evidenceKind: "observation",
      },
    ]).ok,
    false,
  );
  // 10:00+02:00 is 08:00Z, earlier than 09:00Z: valid despite string order.
  assert.equal(
    parseEvidence([
      {
        id: "binding-1",
        target: { kind: "edge", id: "rel:a:consumes:b" },
        evidenceKind: "observation",
        validity: { from: "2026-01-01T10:00:00+02:00", to: "2026-01-01T09:00:00Z" },
      },
    ]).ok,
    true,
  );
  assert.equal(
    parseEvidence([
      {
        id: "binding-1",
        target: { kind: "edge", id: "rel:a:consumes:b" },
        evidenceKind: "observation",
        validity: { from: "2026-01-01T09:00:00Z", to: "2026-01-01T10:00:00+02:00" },
      },
    ]).ok,
    false,
  );
});

test("relation evidence rejects unknown fields", () => {
  const parsed = parseEvidence([
    {
      id: "binding-1",
      target: { kind: "edge", id: "rel:a:consumes:b" },
      evidenceKind: "observation",
      unexpected: true,
    },
  ]);
  assert.equal(parsed.ok, false);
});

test("relation evidence honours its binding limit", () => {
  const parsed = parseEvidence(
    [
      {
        id: "binding-1",
        target: { kind: "edge", id: "rel:a:consumes:b" },
        evidenceKind: "observation",
      },
    ],
    { ...DEFAULT_LIMITS, relationEvidenceBindings: 0 },
  );
  assert.equal(parsed.ok, false);
  if (!parsed.ok) assert.equal(parsed.failure, "limit");
});

test("v0.2 reviews parse target-scoped decisions and keep v0.1 strict", () => {
  const target = { kind: "edge", id: "rel:a:consumes:b" };
  const decided = parseReviews([
    {
      id: "approval-1",
      reviewer: { identity: "domain:assurance" },
      decision: "approved",
      decidedAt: "2026-11-05T00:00:00Z",
      target,
    },
  ]);
  assert.equal(decided.ok, true);

  const unreviewed = parseReviews([{ id: "approval-1", decision: "unreviewed", target }]);
  assert.equal(unreviewed.ok, true);

  const missingTarget = parseReviews([
    {
      id: "approval-1",
      reviewer: { identity: "domain:assurance" },
      decision: "approved",
      decidedAt: "2026-11-05T00:00:00Z",
    },
  ]);
  assert.equal(missingTarget.ok, false);

  const missingReviewer = parseReviews([
    { id: "approval-1", decision: "approved", decidedAt: "2026-11-05T00:00:00Z", target },
  ]);
  assert.equal(missingReviewer.ok, false);

  // v0.1 documents stay strict: no target, no new decisions.
  const v01 = parseReviews(
    [
      {
        id: "approval-1",
        reviewer: { identity: "domain:assurance" },
        decision: "approved",
        decidedAt: "2026-11-05T00:00:00Z",
        target,
      },
    ],
    "0.1",
  );
  assert.equal(v01.ok, false);
});

function claimState(kind: ClaimKind, parsed: ParsedClaim): ClaimState {
  return {
    kind,
    declaredDigest: `sha256:${"0".repeat(64)}`,
    computedDigest: `sha256:${"0".repeat(64)}`,
    status: "ok",
    parsed,
  };
}

function binding(overrides: Partial<RelationEvidenceBinding> = {}): RelationEvidenceBinding {
  return {
    id: "binding-1",
    target: { kind: "edge", id: "rel:a:consumes:b" },
    evidenceKind: "observation",
    ...overrides,
  };
}

function relationsClaim() {
  return claimState("relations", {
    kind: "relations",
    entities: [],
    relations: [{ name: "consumes", from: "repo", to: "repo" }],
    edges: [{ relation: "consumes", from: "a", to: "b", edgeId: "rel:a:consumes:b" }],
  });
}

test("cross-document targets resolve or invalidate the claim", () => {
  const run = (
    bindings: RelationEvidenceBinding[],
    extra: Partial<Record<ClaimKind, ClaimState>> = {},
  ) => {
    const evidence = claimState("relationEvidence", { kind: "relationEvidence", bindings });
    const claimMap: Partial<Record<ClaimKind, ClaimState>> = {
      relations: relationsClaim(),
      ...extra,
      relationEvidence: evidence,
    };
    const diagnostics: string[] = [];
    validateRelationEvidenceClaims(claimMap, (code, _severity, _scope, message) => {
      diagnostics.push(`${code}:${message}`);
    });
    return { evidence, diagnostics };
  };

  assert.equal(run([binding()]).evidence.invalid, undefined);
  assert.equal(
    run([binding({ target: { kind: "edge", id: "rel:missing" } })]).evidence.invalid,
    true,
  );
  assert.equal(
    run([binding({ target: { kind: "relationType", id: "consumes" } })]).evidence.invalid,
    undefined,
  );
  assert.equal(
    run([binding({ target: { kind: "relationType", id: "missing" } })]).evidence.invalid,
    true,
  );

  const selfReference = run([
    binding({ id: "binding-1" }),
    binding({ id: "binding-2", target: { kind: "evidence", id: "binding-1" } }),
  ]);
  assert.equal(selfReference.evidence.invalid, undefined);
  assert.equal(
    run([binding({ target: { kind: "evidence", id: "missing" } })]).evidence.invalid,
    true,
  );

  // A claim that exists but could not be interpreted does not make targets absent.
  const unsupportedRelations = { ...relationsClaim(), parsed: undefined, unsupportedVersion: true };
  assert.equal(
    run([binding({ target: { kind: "edge", id: "rel:missing" } })], {
      relations: unsupportedRelations,
    }).evidence.invalid,
    undefined,
  );
});

test("cross-document provenance and recognition references resolve or invalidate", () => {
  const provenance = claimState("provenance", {
    kind: "provenance",
    bindings: [
      {
        id: "prov-1",
        entityId: "e",
        sourceId: "s",
        locator: { kind: "byte-range", start: 0, end: 1 },
        quote: { normalization: "none", digest: `sha256:${"0".repeat(64)}` },
      },
    ],
  });
  const reviews = claimState("reviews", {
    kind: "reviews",
    approvals: [
      {
        id: "approval-1",
        decision: "approved",
        reviewer: { identity: "domain:assurance" },
        decidedAt: "2026-11-05T00:00:00Z",
        target: { kind: "edge", id: "rel:a:consumes:b" },
      },
    ],
  });
  const run = (
    bindings: RelationEvidenceBinding[],
    extra: Partial<Record<ClaimKind, ClaimState>>,
  ) => {
    const evidence = claimState("relationEvidence", { kind: "relationEvidence", bindings });
    const claimMap: Partial<Record<ClaimKind, ClaimState>> = {
      relations: relationsClaim(),
      ...extra,
      relationEvidence: evidence,
    };
    const diagnostics: string[] = [];
    validateRelationEvidenceClaims(claimMap, (code, _severity, _scope, message) => {
      diagnostics.push(`${code}:${message}`);
    });
    return { evidence, diagnostics };
  };

  assert.equal(
    run([binding({ provenanceRef: "prov-1" })], { provenance }).evidence.invalid,
    undefined,
  );
  assert.equal(run([binding({ provenanceRef: "missing" })], { provenance }).evidence.invalid, true);

  assert.equal(
    run([binding({ evidenceKind: "recognition", recognitionRef: "approval-1" })], { reviews })
      .evidence.invalid,
    undefined,
  );
  // A reference to an unreviewed approval with no reviewer is still valid.
  const unreviewed = claimState("reviews", {
    kind: "reviews",
    approvals: [
      {
        id: "approval-1",
        decision: "unreviewed",
        target: { kind: "edge", id: "rel:a:consumes:b" },
      },
    ],
  });
  assert.equal(
    run([binding({ evidenceKind: "recognition", recognitionRef: "approval-1" })], {
      reviews: unreviewed,
    }).evidence.invalid,
    undefined,
  );
  assert.equal(
    run(
      [
        binding({
          evidenceKind: "recognition",
          recognitionRef: "approval-1",
          target: { kind: "edge", id: "rel:a:consumes:c" },
        }),
      ],
      { reviews },
    ).evidence.invalid,
    true,
  );
  assert.equal(
    run([binding({ evidenceKind: "recognition", recognitionRef: "missing" })], { reviews }).evidence
      .invalid,
    true,
  );
});

test("target-scoped approvals are not package-level human review", () => {
  assert.equal(isPackageLevelApproval({}), true);
  assert.equal(isPackageLevelApproval({ target: { kind: "edge", id: "rel:a:consumes:b" } }), false);
});

test("remaining identity and target edge cases", () => {
  // V6: duplicate binding ids.
  assert.equal(
    parseEvidence([
      {
        id: "binding-1",
        target: { kind: "edge", id: "rel:a:consumes:b" },
        evidenceKind: "observation",
      },
      {
        id: "binding-1",
        target: { kind: "edge", id: "rel:a:consumes:c" },
        evidenceKind: "observation",
      },
    ]).ok,
    false,
  );
  // V22: equal bounds are an empty interval, not a valid one.
  assert.equal(
    parseEvidence([
      {
        id: "binding-1",
        target: { kind: "edge", id: "rel:a:consumes:b" },
        evidenceKind: "observation",
        validity: { from: "2026-01-01T00:00:00Z", to: "2026-01-01T00:00:00Z" },
      },
    ]).ok,
    false,
  );

  // V8: a two-binding cycle is allowed but never traversed.
  const evidence = claimState("relationEvidence", {
    kind: "relationEvidence",
    bindings: [
      {
        id: "binding-1",
        target: { kind: "evidence", id: "binding-2" },
        evidenceKind: "observation",
      },
      {
        id: "binding-2",
        target: { kind: "evidence", id: "binding-1" },
        evidenceKind: "observation",
      },
    ],
  });
  const claimMap: Partial<Record<ClaimKind, ClaimState>> = { relationEvidence: evidence };
  validateRelationEvidenceClaims(claimMap, () => {});
  assert.equal(evidence.invalid, undefined);

  // V15: a relationType approval does not cover an edge binding.
  const reviews = claimState("reviews", {
    kind: "reviews",
    approvals: [
      {
        id: "approval-1",
        decision: "approved",
        reviewer: { identity: "domain:assurance" },
        decidedAt: "2026-11-05T00:00:00Z",
        target: { kind: "relationType", id: "consumes" },
      },
    ],
  });
  const mismatch = claimState("relationEvidence", {
    kind: "relationEvidence",
    bindings: [
      {
        id: "binding-1",
        target: { kind: "edge", id: "rel:a:consumes:b" },
        evidenceKind: "recognition",
        recognitionRef: "approval-1",
      },
    ],
  });
  validateRelationEvidenceClaims(
    { relations: relationsClaim(), reviews, relationEvidence: mismatch },
    () => {},
  );
  assert.equal(mismatch.invalid, true);
});
