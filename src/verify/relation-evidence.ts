/**
 * Cross-document invariants for `claims/relation-evidence.json` (contract E1-E10)
 * and for target-scoped approvals (contract A5, E7).
 *
 * These cannot be checked while decoding a single claim file: they resolve
 * targets against the relations claim, provenance references against the
 * provenance claim and recognition references against reviews. A violation is
 * a claim cross-field invariant, so the claim becomes INVALID and package
 * integrity FAILs; nothing here decides trust or acceptance.
 */
import type { ClaimState } from "../checks.js";
import type { ClaimKind, Diagnostic } from "../types.js";
import { canonicalEdgeId } from "../relation-identity.js";

type ClaimMap = Partial<Record<ClaimKind, ClaimState>>;
type EmitDiagnostic = (
  code: string,
  severity: Diagnostic["severity"],
  scope: string,
  message: string,
) => void;

interface TargetContext {
  edgeIds: Set<string>;
  relationNames: Set<string>;
  bindingIds: Set<string>;
  relationsUnavailable: boolean;
  evidenceUnavailable: boolean;
}

export function validateRelationEvidenceClaims(claimMap: ClaimMap, diag: EmitDiagnostic): void {
  const relationsState = claimMap.relations;
  const relations =
    relationsState?.parsed?.kind === "relations" ? relationsState.parsed : undefined;
  // A claim that exists but could not be interpreted is not evidence that a
  // target is absent: the dependent package is already FAIL or UNSUPPORTED.
  const relationsUnavailable = relationsState !== undefined && relations === undefined;

  const edgeIds = new Set<string>();
  const relationNames = new Set<string>();
  for (const relation of relations?.relations ?? []) relationNames.add(relation.name);
  for (const edge of relations?.edges ?? []) {
    relationNames.add(edge.relation);
    edgeIds.add(edge.edgeId ?? canonicalEdgeId(edge, relations?.relations ?? []));
  }

  const evidenceState = claimMap.relationEvidence;
  const evidence =
    evidenceState?.parsed?.kind === "relationEvidence" ? evidenceState.parsed : undefined;
  const evidenceUnavailable = evidenceState !== undefined && evidence === undefined;
  const bindingIds = new Set((evidence?.bindings ?? []).map((binding) => binding.id));

  const targetContext: TargetContext = {
    edgeIds,
    relationNames,
    bindingIds,
    relationsUnavailable,
    evidenceUnavailable,
  };

  const reviewsState = claimMap.reviews;
  const reviews = reviewsState?.parsed?.kind === "reviews" ? reviewsState.parsed : undefined;

  // Approvals are checked on their own, whether or not a relation-evidence
  // claim exists: a v0.2 approval target must resolve like any other reference.
  if (
    reviewsState !== undefined &&
    reviews !== undefined &&
    reviewsState.invalid !== true &&
    reviewsState.unsupportedVersion !== true
  ) {
    const problems: string[] = [];
    for (const approval of reviews.approvals) {
      if (approval.target === undefined) continue;
      problems.push(...targetProblems(approval.target, `approval ${approval.id}`, targetContext));
    }
    invalidate(reviewsState, problems, diag);
  }

  if (
    evidenceState === undefined ||
    evidence === undefined ||
    evidenceState.invalid === true ||
    evidenceState.unsupportedVersion === true
  ) {
    return;
  }

  const provenanceState = claimMap.provenance;
  const provenance =
    provenanceState?.parsed?.kind === "provenance" ? provenanceState.parsed : undefined;
  const provenanceUnavailable = provenanceState !== undefined && provenance === undefined;
  const provenanceIds = new Set(provenance?.bindings.map((binding) => binding.id) ?? []);

  const reviewsUnavailable = reviewsState !== undefined && reviews === undefined;
  const approvals = new Map((reviews?.approvals ?? []).map((approval) => [approval.id, approval]));

  const problems: string[] = [];
  for (const binding of evidence.bindings) {
    const label = `binding ${binding.id}`;
    problems.push(...targetProblems(binding.target, label, targetContext));
    if (
      binding.provenanceRef !== undefined &&
      !provenanceUnavailable &&
      !provenanceIds.has(binding.provenanceRef)
    ) {
      problems.push(`${label}: provenanceRef ${binding.provenanceRef} does not resolve`);
    }
    if (binding.recognitionRef !== undefined && !reviewsUnavailable) {
      const approval = approvals.get(binding.recognitionRef);
      if (approval === undefined) {
        problems.push(`${label}: recognitionRef ${binding.recognitionRef} does not resolve`);
      } else if (
        approval.target === undefined ||
        approval.target.kind !== binding.target.kind ||
        approval.target.id !== binding.target.id
      ) {
        problems.push(
          `${label}: recognitionRef ${binding.recognitionRef} targets a different relation`,
        );
      }
    }
  }

  invalidate(evidenceState, problems, diag);
}

function targetProblems(
  target: { kind: "edge" | "relationType" | "evidence"; id: string },
  label: string,
  context: TargetContext,
): string[] {
  if (target.kind === "edge" && !context.relationsUnavailable && !context.edgeIds.has(target.id)) {
    return [`${label}: edge target ${target.id} does not resolve`];
  }
  if (
    target.kind === "relationType" &&
    !context.relationsUnavailable &&
    !context.relationNames.has(target.id)
  ) {
    return [`${label}: relation type ${target.id} does not resolve`];
  }
  if (
    target.kind === "evidence" &&
    !context.evidenceUnavailable &&
    !context.bindingIds.has(target.id)
  ) {
    return [`${label}: evidence target ${target.id} does not resolve`];
  }
  return [];
}

function invalidate(state: ClaimState, problems: string[], diag: EmitDiagnostic): void {
  if (problems.length === 0) return;
  state.invalid = true;
  state.message = problems.join("; ");
  for (const problem of problems) {
    diag("pap.package.claim-invalid", "error", state.kind, problem);
  }
}
