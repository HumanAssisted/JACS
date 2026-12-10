# Release status

Version **0.17.0 is published and verified** across 16 Rust crates, the CLI,
native npm, PyPI, Go and browser npm. Its opt-in hybrid signature combines
ML-DSA-87 with ECDSA P-384. Both signatures must verify. JACS has supported
post-quantum signing since its first crates.io release in 2024. [Release notes](../CHANGELOG.md#0170)

The release inventory was observed
2026-12-10 against source version 0.17.0.

The published CLI verified a hybrid signature and rejected it when either
component was altered. The Rust crates, CLI and Go were built from
`c544a4e4`. Node.js, Python and browser npm were built from `dc73e169` after
the packaging fix. The verification record lists the checksums, attestations
and source commit for each release. [Verification record](../release/0.17.0-verification.json)

The SurrealDB backend still depends on the source backports for jsonwebtoken and
wasmtimer. The [release process](../RELEASING.md) rejects unpublished
third-party dependencies during candidate preparation, packaging and publication,
so `jacs-surrealdb` has been held since 0.16.0 and remains at 0.15.0; use it only
with `jacs` 0.15. See the
[source backports and release blockers](../archive/native/SECURITY_AUDIT.md#source-backports-and-release-blockers-after-the-2026-10-27-updates)
for the current dependency status.

`@hai.ai/jacs-wasm` publishes through its npm trusted publisher, as it has since
0.16.0; the 0.15.0 bootstrap credential is removed from CI, and the record tracks
its revocation. MCP remains the primary documented integration; native
compatibility packages retain their separate workspace.

The per-crate observations in
[`release/shipped-artifacts.json`](../release/shipped-artifacts.json) distinguish
every published package from the coordinated source version. Source validation
alone does not establish publication. The SDK's 13 envelope and media tests pass
against the published 0.16.0 crates.io packages, with no path or Git override
(`sdk_registry_compatibility` in the
[0.16.0 verification record](../release/0.16.0-verification.json)).

<!-- BEGIN GENERATED SHIPPED ARTIFACT MATRIX -->
| Surface | Shipped version/status | Prebuilt targets | CI/runtime evidence and limits |
|---|---|---|---|
| Rust (17 portable and native crates) | crates.io `0.17.0`; published verified; except `jacs-surrealdb` held at `0.15.0` | portable Rust and isolated native compatibility crates; storage backends | All 16 downloaded crates match their crates.io checksums and the attested candidate manifest. Both SPDX inventories and the checksum manifest carry GitHub attestations for the tagged commit. The release workflow used the crates.io token fallback and tested a clean registry consumer. |
| CLI (`jacs-cli`) | crates.io and GitHub Releases `0.17.0`; published verified | macOS arm64; macOS x86_64; Linux x86_64 glibc; Linux arm64 glibc; Windows x86_64 | The five CLI archives, their checksums and the SPDX inventory passed release verification. The macOS arm64 binary created and verified hybrid and default ML-DSA-87 signatures and rejected altered documents and signature components. |
| Node.js (`@hai.ai/jacs`) | npm `0.17.0`; published verified | macOS arm64/x86_64; Linux arm64/x86_64 glibc; Linux x86_64 musl | The public npm tarball matches its attested SHA-256 checksum and npm SHA-512 integrity. The release workflow checked registry signatures, provenance, CJS and ESM signing, human approval and the installed CLI shim. |
| Python (`jacs`) | PyPI `0.17.0`; published verified | macOS arm64/x86_64; Linux arm64/x86_64 glibc; Linux x86_64 musl; source distribution | Downloaded PyPI distributions match the attested checksum manifest. The release workflow exercised the published wheels and verified the distribution attestations. |
| Go (`github.com/HumanAssisted/JACS/jacsgo`) | Go module proxy and GitHub Releases `0.17.0`; published verified | macOS arm64/amd64; Linux arm64/amd64 | The Go module proxy resolves the version to the tagged commit. The public native libraries match the attested checksum manifest. The release workflow exercised external Go consumers. |
| Browser (`@hai.ai/jacs-wasm`) | npm `0.17.0`; published verified | browser WASM (Chromium verified) | The public npm tarball matches its attested SHA-256 checksum and npm SHA-512 integrity. Chromium exercised default ML-DSA-87 signing and verification, hybrid identity transfer, and rejection of altered identities with the registry-installed package. |
<!-- END GENERATED SHIPPED ARTIFACT MATRIX -->

The release catalog includes portable crates, native compatibility crates,
language binding crates and storage backends. All except crates in `HELD_CRATES`
(for 0.17.0, jacs-surrealdb, which stays at 0.15.0) are enabled for CI publishing.
The extended MCP/CLI crates use `jacs-mcp-compat` and `jacs-cli-compat` to preserve
the active portable identities. Mobile Rust publication is enabled; mobile
bundle delivery and app/device acceptance are separate.

`make versions` checks source alignment across the full catalog.
`scripts/check-release-matrix.py --online` verifies registry observations;
`--require-parity` requires every release surface and every non-held crate to
match source; held crates keep their recorded registry version.
After publication, update observed versions and statuses only with actual
registry and provenance evidence, then regenerate this table with `--write-docs`.
The scheduled readiness workflow checks recorded npm/PyPI provenance and exact
attested CLI/Go inventories.

See [the release guide](../RELEASING.md) for registry setup, individual Make
commands and immutable-tag retry behavior. Historical release evidence remains
in [the original inventory](../archive/native/release/shipped-artifacts.json).
