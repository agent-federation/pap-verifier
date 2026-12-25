/**
 * Validity intervals are half-open `[from, to)` over absolute instants.
 *
 * RFC 3339 bounds may carry UTC offsets; they are compared as instants, never
 * as strings. An absent bound is unbounded on that side and is never treated
 * as proof of non-overlap.
 */
import type { Validity } from "./claims.js";
import { type Instant, parseRfc3339 } from "./time.js";

export function validityInstants(validity: Validity | undefined): {
  from: Instant | null;
  to: Instant | null;
} {
  const from =
    validity?.from === undefined ? null : (parseRfc3339(validity.from) as Instant | null);
  const to = validity?.to === undefined ? null : (parseRfc3339(validity.to) as Instant | null);
  return { from, to };
}

/** Both bounds parse and, when both are present, `from < to`. */
export function isValidValidity(validity: Validity | undefined): boolean {
  if (validity === undefined) return true;
  if (validity.from !== undefined && parseRfc3339(validity.from) === null) return false;
  if (validity.to !== undefined && parseRfc3339(validity.to) === null) return false;
  const { from, to } = validityInstants(validity);
  return from === null || to === null || from < to;
}

/** Half-open overlap: `max(from) < min(to)`, with absent bounds unbounded. */
export function overlapsValidity(left: Validity | undefined, right: Validity | undefined): boolean {
  const a = validityInstants(left);
  const b = validityInstants(right);
  const start = maxInstant(a.from, b.from);
  const end = minInstant(a.to, b.to);
  if (start !== null && end !== null) return start < end;
  return true;
}

function maxInstant(a: Instant | null, b: Instant | null): Instant | null {
  if (a === null) return b;
  if (b === null) return a;
  if (a > b) return a;
  return b;
}

function minInstant(a: Instant | null, b: Instant | null): Instant | null {
  if (a === null) return b;
  if (b === null) return a;
  if (a < b) return a;
  return b;
}
