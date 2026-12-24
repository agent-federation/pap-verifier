# H2 reproducible-build evidence

This is the recorded H2 same-environment reproducibility evidence for issue #2
scope item 5. It proves that a clean checkout of the source at the same pins
builds and packs twice to byte-identical output carrying the same
`implementationDigest`. It makes no cross-platform or cross-version claim, and it
does not publish, tag or change admission/report semantics.

The verbatim machine-readable record produced by `bun run h2 --json` is
[`h2-evidence.json`](h2-evidence.json). Its schema is unchanged: no field was
added to the H2 evidence record.

## Recorded clean run

| Field | Recorded value |
|---|---|
| Source commit | `d31b62e8932f074ff075d7f3cec7e17b593598bf` |
| Source tree | clean (`sourceRepositoryClean: true`), `treeSha256: 08b76f4f0996c3b3bcd10d298d931a8bcc8a9a29d69f04bbcdc5d65784854fee` |
| Bun | `1.4.4` |
| Node | `v26.15.1` |
| Platform | `linux` / `x64` |
| `bun.lock` SHA-256 | `51e34a06c3e0e9a1b7a6a993bc138d1e4e147b0014b28280a2c74de1ee1993d5` |
| Unpinned inputs | none (`[]`) |
| H2 label | `REPRODUCIBLE_BYTE_IDENTICAL` |
| Differences / normalization | none (`[]` / `null`) |
| `implementationDigest` (both runs) | `sha256:58e5ef4dde8302678ce7a52ab67e42810e538af8da9cd11988691b5044df6732` |
| npm tarball SHA-256 (both runs) | `546189ab803f80956c819f728d8a88d3995b66e84421e05e12a7e80bb8f5a7d6` |
| Emitted `dist/` modules compared | 33, all hashes equal in `run-a` and `run-b` |
| Recorded at | `2026-12-24T10:47:26.989Z` |

The release closure has 50 files (`package.json`, `README.md`, `LICENSE`,
`schemas/**`, and `dist/**` except `dist/version.build.js`). This evidence change
adds only docs and tests outside that closure, so the same closure digest and
tarball SHA-256 are produced at this pull request's head.

## Reproduce the recorded digest

From a clean checkout of the recorded source commit (or any clean tree with the
same release-closure bytes and pins):

```bash
bun install --frozen-lockfile
bun run h2 --json
```

`bun run h2` (the CI command) exits non-zero unless the label is
`REPRODUCIBLE_BYTE_IDENTICAL`. It copies the tree into two fresh temporary
directories, installs each from the same lockfile, runs the two-pass build in
each, hashes every emitted module, packs both npm tarballs, and compares the
closure `implementationDigest`, the module hashes and the tarball bytes. No
normalization is declared; any differing byte yields `NOT_REPRODUCIBLE` (or
`INCONCLUSIVE` when a pin or setup is missing).

To check the npm tarball itself reports the same digest while running from the
released closure:

```bash
bun run release:artifacts
( cd release && sha256sum -c SHA256SUMS --ignore-missing )
tmp=$(mktemp -d)
mkdir -p "$tmp/prefix" "$tmp/home"
node_dir=$(dirname "$(command -v node)")
PATH="$node_dir:/usr/bin:/bin" HOME="$tmp/home" \
  npm install --prefix "$tmp/prefix" --no-save --offline --no-audit --no-fund \
  "$PWD/release/agent-federation-pap-verifier-0.1.0.tgz"
PATH="$node_dir:/usr/bin:/bin" HOME="$tmp/home" "$tmp/prefix/node_modules/.bin/pap" --version
```

Expected results on the recorded pins:

```text
agent-federation-pap-verifier-0.1.0.tgz: OK
pap 0.1.0
papVersion support: 0.1
reportVersion support: 0.1
implementationDigest: sha256:58e5ef4dde8302678ce7a52ab67e42810e538af8da9cd11988691b5044df6732
```

The tarball SHA-256 is `546189ab803f80956c819f728d8a88d3995b66e84421e05e12a7e80bb8f5a7d6`,
matching the H2 `tarballSha256` in both fresh-tree runs. The install and
`pap --version` run needs only Node; the tarball is installed offline and the
verifier makes no network call.

## Scope and limits

- **Same-environment only.** The pins above are the declared inputs. A different
  Bun, Node, lockfile, source commit or platform is not covered by this
  evidence.
- **No signature.** A release signature is optional in v0.1 (RFC §9.1.1,
  §14.1) and is not produced.
- **No publish or tag.** `release/` is build output; this evidence does not
  publish to npm, create a release tag or open a release.
