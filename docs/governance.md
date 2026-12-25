# Repository governance

This repository carries the merge and review rules of
[`contract-builder`](https://github.com/agent-federation/contract-builder) over
unchanged; it does not invent its own. This page records which rule applies here
and where the decision lives, so the next session does not have to reconstruct it.

## Where the rules come from

| Rule | Decision record |
|---|---|
| A human merges every pull request; the automation agent never merges and never enables auto-merge. | [ODR-PROC-001](https://github.com/agent-federation/contract-builder/blob/main/docs/decisions/ODR-PROC-001-branch-protection-and-agent-merge.md) |
| Code pull requests need an independent-family pre-review before merge. | [ODR-PROC-002](https://github.com/agent-federation/contract-builder/blob/main/docs/decisions/ODR-PROC-002-independent-family-pre-review.md) and its [operator guide](https://github.com/agent-federation/contract-builder/blob/main/docs/agents/pre-review.md) |
| The verifier is a separate project with its own maintainers, release cadence and licence. | [ODR-PAP-007](https://github.com/agent-federation/contract-builder/blob/main/docs/decisions/ODR-PAP-007-pap-verifier-packaging.md) (RFC §9.1) |
| Maintainers are `zaebee` (merge authority) and `it-start` (pushes branches, authors pull requests, never merges); licence Apache-2.0; channel npm + GitHub Releases, tags `pap-vX.Y.Z`; first release `0.1.0`. | [ODR-PAP-010](https://github.com/agent-federation/contract-builder/blob/main/docs/decisions/ODR-PAP-010-t3-split-and-release-authorization.md) §2 |

## Branch protection on `main`

The target configuration, mirroring ODR-PROC-001 §3 for `contract-builder`:

| Setting | Value |
|---|---|
| required status checks | `check`, strict (branch must be up to date) |
| required approving reviews | 1 |
| dismiss stale reviews | true |
| require Code Owner review | true (`.github/CODEOWNERS` assigns `*` to `@zaebee`) |
| required conversation resolution | true |
| push/merge restriction | users: `zaebee` only |
| force pushes / branch deletion | blocked |
| enforce admins | false (the documented solo-maintainer bypass, ODR-PROC-001 D4) |

The effect that matters: **an automated agent cannot land code on `main` without
a human action**, and an approval from the automation account cannot satisfy the
Code Owner review, because the only Code Owner is the human maintainer.

## Roles

- **`zaebee` — maintainer.** Reviews and merges every pull request, performs the
  release action, and owns the repository settings that cannot live in a file
  (branch protection, secret scanning, push protection, the CodeQL setup mode).
- **`it-start` — automation agent.** Pushes branches, opens issues and pull
  requests, runs the pre-review, responds to review findings. Never merges,
  never enables auto-merge, never publishes or tags a release.

## Pull requests

- Branch `<type>/<issue#>-<slug>` from up-to-date `main`; Conventional Commits.
- One concern per pull request, aiming for at most 400 changed lines excluding
  fixtures and generated artifacts.
- The [pull request template](../.github/PULL_REQUEST_TEMPLATE.md) carries the
  proof commands, the contract-surface checklist, the verdict-parity check and
  the pre-review record.

## Releases

The `0.1.0` and `0.2.0` releases are published. The `0.2.1` candidate is
prepared but not published. Every public release is a **maintainer action**
(ODR-PAP-010 §3, §5):
the maintainer runs `npm publish`, creates the `pap-vX.Y.Z` tag and the GitHub
Release, and publishes the checksum with it. The agent prepares and verifies the
evidence and never publishes, tags or opens a release.

The release evidence is produced by `bun run release:artifacts`:
`release/` holds the npm tarball, a `SHA256SUMS` file in `sha256sum -c`
format, and `RELEASE-NOTES.md` with the pinned checksum, the artifact's
`implementationDigest`, and the offline install and verify instructions RFC
§9.1.1 requires. `tests/release.test.ts` proves the loop works and that a
modified file is rejected.

`package.json` is release-shaped and no longer `private`; that flag comes off as
part of the same change that makes the release checkable. The release channel is
npm (`@agent-federation/pap-verifier`) plus GitHub Releases with `pap-vX.Y.Z`
tags and published SHA-256 checksums (§2.1, §2.5). A release signature is
optional in v0.1 (RFC §9.1.1, §14.1) and key management is deferred, so the
checksum is the verification mechanism.
