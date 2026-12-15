/**
 * Cross-document invariants for `claims/relation-evidence.json` (contract E1-E10).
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

export function validateRelationEvidenceClaims(claimMap: ClaimMap, diag: EmitDiagnostic): void {
  const state = claimMap.relationEvidence;
  if (state === undefined || state.parsed?.kind !== "relationEvidence") return;
  if (state.invalid === true || state.unsupportedVersion === true) return;

  const relationsState = claimMap.relations;
  const relations =
    relationsState?.parsed?.kind === "relations" ? relationsState.parsed : undefined;
  // A claim that exists but could not be interpreted is not evidence that a
  // target is absent: the dependent package is already FAIL or UNSUPPORTED.
  const relationsUnavailable = relationsState !== undefined && relations === undefined;

  const provenanceState = claimMap.provenance;
  const provenance =
    provenanceState?.parsed?.kind === "provenance" ? provenanceState.parsed : undefined;
  const provenanceUnavailable = provenanceState !== undefined && provenance === undefined;

  const reviewsState = claimMap.reviews;
  const reviews = reviewsState?.parsed?.kind === "reviews" ? reviewsState.parsed : undefined;
  const reviewsUnavailable = reviewsState !== undefined && reviews === undefined;

  const edgeIds = new Set<string>();
  const relationNames = new Set<string>();
  for (const relation of relations?.relations ?? []) relationNames.add(relation.name);
  for (const edge of relations?.edges ?? []) {
    relationNames.add(edge.relation);
    edgeIds.add(edge.edgeId ?? canonicalEdgeId(edge, relations?.relations ?? []));
  }
  const bindingIds = new Set(state.parsed.bindings.map((binding) => binding.id));
  const provenanceIds = new Set(provenance?.bindings.map((binding) => binding.id) ?? []);
  const approvals = new Map((reviews?.approvals ?? []).map((approval) => [approval.id, approval]));

  const problems: string[] = [];
  for (const binding of state.parsed.bindings) {
    const label = `binding ${binding.id}`;
    if (!relationsUnavailable) {
      if (binding.target.kind === "edge" && !edgeIds.has(binding.target.id)) {
        problems.push(`${label}: edge target ${binding.target.id} does not resolve`);
      }
      if (binding.target.kind === "relationType" && !relationNames.has(binding.target.id)) {
        problems.push(`${label}: relation type ${binding.target.id} does not resolve`);
      }
    }
    if (binding.target.kind === "evidence" && !bindingIds.has(binding.target.id)) {
      problems.push(`${label}: evidence target ${binding.target.id} does not resolve`);
    }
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

  if (problems.length > 0) {
    state.invalid = true;
    state.message = problems.join("; ");
    for (const problem of problems) {
      diag("pap.package.claim-invalid", "error", "relationEvidence", problem);
    }
  }
}
