## Summary

<!-- One concern per PR. Link the issue and, where relevant, the decision record
     in contract-builder (ODR-PAP-007, ODR-PAP-010, ...). -->

Closes #<!-- issue number -->

## What changed

<!-- What and why, in one short paragraph or a few bullets. Not a file list. -->

## Proof commands

<!-- The commands you actually ran on this head, with their result. CI runs the full set. -->

```bash
bun install --frozen-lockfile
bun run typecheck
bun run lint
bun run format:check
bun run test
```

- [ ] Every command listed above is green on this head.

## Contract surfaces (check every one this PR touches)

- [ ] CLI surface (RFC §9.2) — unchanged, or a decision record authorizes the change
- [ ] Exit-code contract (RFC §9.7) — unchanged, or the change is recorded
- [ ] Report schema (`schemas/`, RFC §9) — unchanged, or versioned
- [ ] Import boundary (RFC §9.1.2) — `bun test tests/boundary.test.ts` is green
- [ ] Verdict semantics — no limit, unsupported or incomplete state became a `PASS`

## Verdict parity (required when output can change)

When a change can affect a report, compare it with the previous implementation
byte-for-byte on the whole corpus, with a pinned `--now`:

```bash
# for every case in fixtures/pap-v0.1/cases.json, run in its directory:
bun src/cli.ts $(jq -r '.cases[] | select(.caseId=="F01-unchanged") | .command | join(" ")')
```

- [ ] Byte-identical stdout, stderr and exit codes on every corpus case, or the diff is explained and authorized.

## Pre-review record

- **Reviewer model and route:**
- **Reviewed head SHA:**
- **Verdict:** READY / CHANGES_REQUESTED / UNCERTAIN
- **Findings and dispositions:** fixed in `<sha>` / follow-up #N / declined: `<reason>`

Records without a pre-review are not mergeable for code (ODR-PROC-002).

## Risk, rollback and test coverage

- **Risk:**
- **Rollback:**
- **Not covered by tests:**

## Size and scope

- **Changed lines, excluding fixtures and generated artifacts:**
- [ ] At most 400 lines, or this PR states why it cannot be split.

## Checklist

- [ ] One concern; no unrelated refactor or reformatting.
- [ ] Branch named `<type>/<issue#>-<slug>` and based on up-to-date `main`.
- [ ] Conventional Commits title; English body.
- [ ] No secrets, tokens or credentials.
- [ ] No publication: this PR does not publish to npm, tag a release or open one.
- [ ] Agent-authored: same gates; the pre-review record above is present; no merge or auto-merge by the agent.
