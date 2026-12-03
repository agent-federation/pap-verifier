---
name: Bug report
about: Something in the verifier behaves wrongly
title: "[Bug] "
labels: bug
assignees: ""
---

## What happens

<!-- The observed verdict, exit code, report field or diagnostic code. -->

## What should happen

<!-- The RFC section, Appendix or corpus case that defines it. -->

## Reproduction

```bash
# the exact command, with a pinned --now
bun run pap -- verify <PACKAGE> --format json --now 2026-11-02T00:00:00Z
```

<!-- Paste the relevant part of the report. A fixture or a minimal package in a scratch directory is ideal. -->

## Environment

- verifier version (`bun run pap -- --version`):
- Bun version:
- OS:

## Impact

<!-- Which verdicts could be wrong, and whether it can produce a PASS that should not be one. -->
