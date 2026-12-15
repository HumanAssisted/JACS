# Security Policy

## Current hardening highlights

- **No RSA key support in JACS:** Following the December 2, 2026 NSA/CISA/ONCD post-quantum acceleration advisory (CNSA 2.0), JACS prohibits RSA across all first-party signing, verification, key loading/rotation, A2A JWK/JWS, W3C `did:wba` request proofs, and native WebAuthn human-approval ceremonies (`RS256`/`RS384`/`RS512`/`PS256`/`PS384`/`PS512`/`INSECURE_RS1` and RSA COSE keys are rejected at runtime). New identities default to `pq2025` (ML-DSA-87), with opt-in IETF RFC 10073 hybrid signing (`mldsa87-ecdsa-p384-sha512`, current source) enforcing strict boolean AND verification without fallback; the active portable workspace has zero `rsa` crate dependencies.
- **External RSA compatibility boundaries (DEPRECATED):** External internet infrastructure and upstream libraries still negotiate or package RSA in limited native-only boundaries — outbound HTTPS/TLS web clients (`rustls`/`rustls-webpki`), public DNSSEC validation (`hickory-resolver` root trust anchors `KSK 20326`/`38696`), optional `webauthn-rs`/`crypto-glue` crate linkage (RSA passkeys rejected at runtime), and the held `jacs-surrealdb` adapter. These external compatibility boundaries remain intact so existing web clients and strict DNSSEC validation do not break, and are explicitly marked **DEPRECATED** in [docs/PQ_CRYPTO_MIGRATION.md](docs/PQ_CRYPTO_MIGRATION.md) and [SECURITY_AUDIT.md](SECURITY_AUDIT.md).
- Untrusted filesystem path inputs are validated centrally (`require_relative_path_safe`) and include checks for traversal segments, null bytes, and Windows drive-prefixed absolute paths.
- Filesystem schema loading is opt-in and restricted to configured allowed roots via normalized/canonical path containment checks.
- HAI registration verification endpoints require HTTPS (`HAI_API_URL`), with HTTP allowed only for localhost testing.
- A2A wrapped-artifact verification fails closed for unresolved foreign signer keys and reports explicit `Unverified` status until keys are resolved via configured key sources.

## Hybrid and protocol compatibility

A hybrid policy requires the exact composite algorithm. A PQ-authorized
classical key still produces a classical signature. Verify the artifact
signature separately from its key binding. Preserve historical verification
under the original profile. To pin a hybrid lifecycle authority, store the
choice with the trusted anchor and use
`StructuralLifecycleState::genesis_with_hybrid_authority` on every replay.
Check `requires_hybrid_authority()` on the replayed state. This requires
composite root and status keys. Recovery keys must be composite or
SLH-DSA-SHA2-256s enrolled at genesis. All subsequent recovery additions
must be composite. Pin artifact algorithms separately.
Native WebAuthn remains opt-in and rejects RSA.
[TRD-0001](docs/trd/0001-pq-first-agent-protocols.md) proposes removable
protocol adapters and leaves the future WebAuthn boundary open (O1).

If you think you have identified a security issue with a JACS, do not open a public issue.
To responsibly report a security issue, please navigate to the "Security" tab for the repo, and click "Report a vulnerability".

Be sure to include as much detail as necessary in your report. As with reporting normal issues, a minimal reproducible example will help the maintainers address the issue faster.

Thank you for supporting JACS.
