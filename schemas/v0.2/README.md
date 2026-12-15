# PAP v0.2 schemas

Versioned schema documents for the PAP v0.2 contract implemented by this
verifier. The verifier does not load these files at runtime; they are published
artifacts, like `schemas/` for v0.1.

## Layout decision

The v0.2 documents live in a parallel `schemas/v0.2/` directory rather than
editing the v0.1 files in place:

- v0.1 schema documents are published artifacts with their own `$id`s and must
  keep their v0.1 semantics unchanged. Editing them in place would couple v0.1
  consumers to v0.2 changes.
- Only documents that changed are here: `claims-relations` (edge identity and
  qualifiers), `claims-reviews` (target-scoped recognition), `manifest` (the
  `relationEvidence` claim kind) and `relation-evidence` (new). Everything else
  (`claims-provenance`, `claims-producer-report`, `trust-policy`,
  `check-record`, `verification-report`, `explanation`, `inspection`) is
  inherited from v0.1 unchanged.
- Each schema stays self-contained, as PAP consumers treat them standalone.
  Sharing definitions across versions through cross-file `$ref`s would create a
  second resolution mechanism and couple the versions again.

The duplication that remains is the unchanged common definitions inside the
four changed documents. It is version-scoped, not a competing source of truth:
the v0.1 files describe v0.1 and the v0.2 files describe v0.2. The verifier's
behaviour is defined by its code; these schemas document the format.

## Version rules

- Changed claim documents use `papClaimsVersion: "0.2"`.
- A package that uses a v0.2 feature declares `papVersion: "0.2"`.
- v0.1 documents remain valid and are not reinterpreted under v0.2.

## Validation boundary

These JSON Schemas are structural. Kind-specific requirements, identity rules,
target resolution and the no-promotion invariants are enforced by
`src/decode.ts`, `src/verify/relation-evidence.ts` and their tests.
