import assert from "node:assert/strict";
import { test } from "node:test";
import { parseClaimFile } from "../src/claims.js";
import { canonicalEdgeId, percentEncode } from "../src/relation-identity.js";
import { DEFAULT_LIMITS } from "../src/types.js";
import { isValidValidity, overlapsValidity } from "../src/validity.js";

const encoder = new TextEncoder();

function parseRelations(document: unknown): ReturnType<typeof parseClaimFile> {
  return parseClaimFile(
    "relations",
    encoder.encode(JSON.stringify(document)),
    DEFAULT_LIMITS,
    new Set(),
    "0.2",
  );
}

test("percent-encoding uses exactly the RFC 3986 unreserved set", () => {
  assert.equal(percentEncode("a-b_c.d~e"), "a-b_c.d~e");
  assert.equal(percentEncode("a:b,c=d@e"), "a%3Ab%2Cc%3Dd%40e");
  assert.equal(percentEncode("я"), "%D1%8F");
});

test("canonical edge ids are injective and symmetric per the registry", () => {
  const relations = [{ name: "duplicates", from: "x", to: "x", inverse: "duplicates" }];
  assert.equal(
    canonicalEdgeId({ relation: "duplicates", from: "b", to: "a" }, relations),
    canonicalEdgeId({ relation: "duplicates", from: "a", to: "b" }, relations),
  );
  assert.notEqual(
    canonicalEdgeId({ relation: "consumes", from: "a:b", to: "c" }, []),
    canonicalEdgeId({ relation: "consumes", from: "a", to: "b:c" }, []),
  );
  assert.notEqual(
    canonicalEdgeId({ relation: "consumes", from: "a", to: "b", qualifiers: { a: "b,c=d" } }, []),
    canonicalEdgeId(
      { relation: "consumes", from: "a", to: "b", qualifiers: { a: "b", c: "d" } },
      [],
    ),
  );
});

test("absent qualifiers equal an empty map and are order-independent", () => {
  assert.equal(
    canonicalEdgeId({ relation: "consumes", from: "a", to: "b" }, []),
    canonicalEdgeId({ relation: "consumes", from: "a", to: "b", qualifiers: {} }, []),
  );
  assert.equal(
    canonicalEdgeId(
      { relation: "consumes", from: "a", to: "b", qualifiers: { z: "1", a: "2" } },
      [],
    ),
    canonicalEdgeId(
      { relation: "consumes", from: "a", to: "b", qualifiers: { a: "2", z: "1" } },
      [],
    ),
  );
});

test("validity bounds compare as absolute instants, not strings", () => {
  // 10:00+02:00 is 08:00Z: earlier than 09:00Z although the string is larger.
  assert.equal(
    isValidValidity({ from: "2026-01-01T10:00:00+02:00", to: "2026-01-01T09:00:00Z" }),
    true,
  );
  assert.equal(
    isValidValidity({ from: "2026-01-01T09:00:00Z", to: "2026-01-01T10:00:00+02:00" }),
    false,
  );
  assert.equal(isValidValidity({ from: "2026-01-01T00:00:00Z" }), true);
  assert.equal(isValidValidity(undefined), true);
});

test("validity overlap is half-open and instant-based", () => {
  assert.equal(
    overlapsValidity(
      { from: "2026-01-01T00:00:00Z", to: "2026-01-02T00:00:00Z" },
      { from: "2026-01-02T00:00:00Z", to: "2026-01-03T00:00:00Z" },
    ),
    false,
  );
  assert.equal(
    overlapsValidity(
      { from: "2026-01-01T00:00:00Z", to: "2026-01-03T00:00:00Z" },
      { from: "2026-01-02T00:00:00Z", to: "2026-01-04T00:00:00Z" },
    ),
    true,
  );
  // Touching bounds written with different offsets are the same instant.
  assert.equal(
    overlapsValidity(
      { from: "2026-01-01T07:00:00Z", to: "2026-01-01T10:00:00+02:00" },
      { from: "2026-01-01T10:00:00+02:00", to: "2026-01-01T09:00:00Z" },
    ),
    false,
  );
  assert.equal(
    overlapsValidity(
      { from: "2026-01-01T07:00:00Z", to: "2026-01-01T08:30:00Z" },
      { from: "2026-01-01T10:00:00+02:00", to: "2026-01-01T09:00:00Z" },
    ),
    true,
  );
});

test("v0.2 edges accept edgeId and qualifiers and reject ambiguity", () => {
  const valid = parseRelations({
    papClaimsVersion: "0.2",
    entities: [],
    relations: [{ name: "consumes", from: "repo", to: "repo" }],
    edges: [{ relation: "consumes", from: "a", to: "b", edgeId: "rel:a:consumes:b" }],
  });
  assert.equal(valid.ok, true);

  const mismatched = parseRelations({
    papClaimsVersion: "0.2",
    entities: [],
    relations: [],
    edges: [{ relation: "consumes", from: "a", to: "b", edgeId: "rel:wrong" }],
  });
  assert.equal(mismatched.ok, false);

  const duplicate = parseRelations({
    papClaimsVersion: "0.2",
    entities: [],
    relations: [],
    edges: [
      { relation: "consumes", from: "a", to: "b" },
      { relation: "consumes", from: "a", to: "b" },
    ],
  });
  assert.equal(duplicate.ok, false);

  // v0.1 stays strict: the new fields are unknown there.
  const v01 = parseRelations({
    papClaimsVersion: "0.1",
    entities: [],
    relations: [],
    edges: [{ relation: "consumes", from: "a", to: "b", edgeId: "rel:a:consumes:b" }],
  });
  assert.equal(v01.ok, false);
});
