/**
 * Canonical relation-instance identity (PAP v0.2, claims-relations R1-R5).
 *
 * Components are percent-encoded under RFC 3986, so delimiter-bearing values
 * cannot collide. Symmetry comes from the relation declaration
 * (`inverse === name`), not from a hardcoded list.
 */
import type { RelationsClaim } from "./claims.js";

const UNRESERVED = /[A-Za-z0-9\-._~]/;
const ENCODER = new TextEncoder();

export function percentEncode(value: string): string {
  let out = "";
  for (const byte of ENCODER.encode(value)) {
    const char = String.fromCharCode(byte);
    out +=
      byte < 0x80 && UNRESERVED.test(char)
        ? char
        : `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
  }
  return out;
}

export function isSymmetricRelation(name: string, relations: RelationsClaim["relations"]): boolean {
  return relations.some((relation) => relation.name === name && relation.inverse === name);
}

export function canonicalEdgeId(
  edge: { relation: string; from: string; to: string; qualifiers?: Record<string, string> },
  relations: RelationsClaim["relations"],
): string {
  const symmetric = isSymmetricRelation(edge.relation, relations);
  const [left, right] =
    symmetric && edge.from > edge.to ? [edge.to, edge.from] : [edge.from, edge.to];
  const qualifierText = Object.entries(edge.qualifiers ?? {})
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, value]) => `${percentEncode(key)}=${percentEncode(value)}`)
    .join(",");
  return `rel:${percentEncode(left)}:${percentEncode(edge.relation)}:${percentEncode(right)}${
    qualifierText ? `@${qualifierText}` : ""
  }`;
}

/** Identity of an edge: its explicit edgeId, or the canonical tuple. */
export function edgeIdentity(
  edge: {
    relation: string;
    from: string;
    to: string;
    edgeId?: string;
    qualifiers?: Record<string, string>;
  },
  relations: RelationsClaim["relations"],
): string {
  return edge.edgeId ?? canonicalEdgeId(edge, relations);
}
