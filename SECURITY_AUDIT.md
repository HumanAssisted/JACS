# Portable workspace security scope

The active root lock covers jacs-core, jacs-wasm, jacs-mobile, jacs-mcp and jacs-cli. It contains no legacy native JACS, database backend, email, keyring or HTTP transport integration. The root cargo-deny policy has no proprietary license exceptions and ignores only the dated, parent-bound unmaintained `chrono` maintenance advisory (`RUSTSEC-2026-0543`, recorded in `archive/native/SECURITY_AUDIT.md` and enforced by `scripts/check-security-exceptions.py`). Generated THIRD-PARTY-NOTICES derives from this active graph.

The 2026-10-27 dependency review updated the vulnerable cryptography helpers to
`crypto-bigint 0.7.10` and `ctutils 0.4.6`. Root `cargo audit` and all-feature
cargo-deny advisory/license checks pass. The current UniFFI 0.33.0 binding generator
depends on Askama 0.16.1, whose published releases still require the
unmaintained `basic-toml` (RUSTSEC-2026-0374). `jacs-mobile` therefore uses the
UniFFI runtime without default features and with `macro-scaffolding`: neither the root lock nor the
published crate resolves the generator, Askama or `basic-toml`. The generator is
the unpublished `tools/jacs-mobile-bindgen` crate. Its separate lock builds
Askama's merged replacement with `toml` from upstream commit
[`3863808cf594054f7644979ed92caaafc878f378`](https://github.com/askama-rs/askama/commit/3863808cf594054f7644979ed92caaafc878f378),
and CI audits it with cargo-audit and cargo-deny. No advisory ignore was added.
This was a build tooling maintenance advisory, not a reported runtime
vulnerability.

The root workspace has no source-only dependency overrides. The separate
[SurrealDB backports](archive/native/SECURITY_AUDIT.md#source-backports-and-release-blockers-after-the-2026-10-27-updates)
are, and Cargo does not propagate workspace patches to crates.io consumers.
`scripts/rust_release.py` rejects candidate preparation, packaging and
publication with unpublished third-party dependencies, so `jacs-surrealdb` is
held from releases (`HELD_CRATES` in `scripts/release_catalog.py`) and keeps its
last published version until reviewed published fixes exist. Source audit
success does not establish that the published dependency graph is fixed.

Historical native audits, exact exception owners/deadlines, lockfiles, and license-source contracts are retained under archive/native. The security workflow continues to audit those Rust locks separately, enforces their reviewed exception reachability and deadlines, and scans the full repository Git history for secrets. Archival does not waive those recorded obligations. Python, native Node, Go and storage packages retain their separate build and publication gates.

Biometric SDK tests cover cancellation/lifecycle rules, native package assembly and real platform storage policy checks on emulator/simulator. They do not prove physical sensor behavior, secure-hardware enforcement or enrollment changes on a supported device. See each platform README for release acceptance tests.

New agents use ML-DSA-87 (`pq2025`); opt-in RFC 10073 hybrid keys (`mldsa87-ecdsa-p384-sha512`, current source) follow the same software-custody boundary. Biometrics protect access to device-local software PQ and composite keys; hardware ES256 signing is explicitly separate (OS hardware does not perform native ML-DSA or native atomic composite signing). The six-word encrypted transfer fallback provides 66 bits of generated-code entropy and must not be described as a 128-bit PQ confidentiality channel.

## Hybrid and compatibility checks

`is_post_quantum()` includes both ML-DSA-87 and the RFC 10073 composite.
Require the exact composite algorithm and both component signatures for
hybrid verification. Lifecycle replay retains this requirement for each
operation, signature profile and purpose even across an unbind. Historical
signatures retain their original wire formats and verification profiles.
ES256 compatibility remains explicit. Native WebAuthn is opt-in. Its future
scope and independent adapter removal remain under review in
[TRD-0001](docs/trd/0001-pq-first-agent-protocols.md).

## RSA removal and deprecated external boundaries

`make check` follows dependencies from `jacs-core` in the locked, all-feature
portable and native Cargo graphs. It rejects known RSA and TLS providers
and implicit `jsonschema` HTTP or file resolution. The native dependency
disables defaults and retains IDNA validation. Explicit schema retrieval
remains subject to the native host's file and network restrictions.

Following the December 2, 2026 NSA/CISA/ONCD advisory accelerating CNSA 2.0 post-quantum transition, JACS prohibits RSA across every first-party cryptographic surface:

- **Portable workspace (`Cargo.lock` and `tools/jacs-mobile-bindgen/Cargo.lock`):** Zero `rsa` crates and zero RSA code paths. All RSA algorithm identifiers fail closed across `jacs-core`, `jacs-cli`, `jacs-mcp`, `jacs-wasm`, and `jacs-mobile`. (`jacs-wasm/src/local_store.rs` retains `"BEGIN RSA PRIVATE KEY"` strictly as a defensive secret-leak rejection guard.)
- **Native workspace (`archive/native`):** RSA is removed from agent key creation, loading, caching, rotation, signing, verification, A2A JWKs/JWS, W3C `did:wba` request proofs, and WebAuthn human-approval ceremonies (`start_selected_human_approval_v1` and `verify_human_approval_v1` / `verify_human_approved_document_v1` reject RSA COSE keys and algorithms across both `0.5.5` and `0.6.2` receipt profiles). A2A and DID exports do not use RSA; they default to `ML-DSA-87` with `Ed25519` and explicit `ES256` compatibility.
- **External compatibility boundaries retained with deprecation intent:**
  - **Outbound HTTPS/TLS web clients** (`secure_fetch.rs`, `reqwest`/`rustls`/`rustls-webpki`, the opt-in native schema retriever, `opentelemetry-otlp`, `jacs-postgresql` SQLx TLS, CLI downloaders): retained for compatibility with public Web PKI servers that still serve RSA TLS certificates; marked for deprecation (prefer TLS 1.3 and non-RSA server/client certificates; do not configure RSA client certificates for `jacs-postgresql`).
  - **Public DNSSEC validation** (`dns/bootstrap.rs`, `hickory-resolver` `dnssec-ring`): retained because public DNS root trust anchors (`KSK 20326`/`38696`) and many zones still sign with `RSASHA256`; marked for deprecation pending public DNSSEC migration off RSA.
  - **Upstream `webauthn-rs 0.6.2` → `crypto-glue 0.2.3` → `rsa 0.10.0`:** pinned as the sole `rsa` parent in `archive/native/Cargo.lock` by `scripts/check-security-exceptions.py`; JACS rejects RSA WebAuthn credentials at runtime. Marked for deprecation until upstream removes mandatory RSA linkage.
  - **Held `jacs-surrealdb` adapter:** remains held from publication (`HELD_CRATES`); carries transitive `jsonwebtoken 11.1.0 → rsa 0.9.10` (WASM) and unused `object_store` GCP RSA code (`RUSTSEC-2023-0071` waiver due 2026-12-26). Marked for deprecation pending upstream migration off `rsa 0.9`.

See [docs/PQ_CRYPTO_MIGRATION.md](docs/PQ_CRYPTO_MIGRATION.md) and [archive/native/SECURITY_AUDIT.md](archive/native/SECURITY_AUDIT.md) for the full boundary inventory and enforcement checks.
