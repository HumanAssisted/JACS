# Security Policy

## Security model

- **No RSA keys:** RSA is prohibited across all JACS signing, verification, key loading/caching, key rotation, A2A JWK/JWS, W3C `did:wba`, and WebAuthn human-approval ceremonies. External compatibility boundaries that still negotiate or package RSA transitively (HTTPS/TLS Web PKI clients, public DNSSEC root anchors, upstream `webauthn-rs`/`crypto-glue` crate linkage, and the held `jacs-surrealdb` adapter) are documented and marked for deprecation in `docs/PQ_CRYPTO_MIGRATION.md`.
- **Passwords**: The private key password must be set only via the `JACS_PRIVATE_KEY_PASSWORD` environment variable. It is never stored in config files.
- **Keys**: Private keys are encrypted at rest (AES-256-GCM with PBKDF2). Public keys and config may be stored on disk.
- **Unlocked key in memory**: A stored agent decrypts its private key for each signing call and wipes it before the call returns. Only `JACS_KEEP_KEY_UNLOCKED=true` or an explicit call in code lets an agent keep the key in locked memory between signatures. The password is still needed for every signature then.
- **Paths**: Paths built from untrusted input (e.g. `publicKeyHash` from documents) are validated to prevent traversal (`require_relative_path_safe`); key and data directory path builders enforce this. Validation rejects empty segments, `.`, `..`, null bytes, and Windows drive-prefixed paths (`C:\...`, `D:/...`).
- **Trust store IDs**: Trust operations canonicalize agent identity to `UUID:VERSION_UUID` for filename safety. Canonical agent docs with split `jacsId` + `jacsVersion` are accepted and normalized before path use.
- **Schema filesystem access**: Filesystem schema loading is opt-in (`JACS_ALLOW_FILESYSTEM_SCHEMAS=true`) and restricted to configured allowed roots using normalized/canonical path containment checks.
- **Network transport policy**: HAI registration verification enforces HTTPS for `HAI_API_URL` (localhost HTTP allowed for local testing only).
- **No secrets in config**: Config files and env overrides must not contain passwords or other secrets.
- **A2A foreign verification**: Foreign wrapped-artifact signatures are only marked verified when signer keys are resolved and verified cryptographically; unresolved foreign keys return explicit `Unverified` status.

## Reporting vulnerabilities

If you think you have identified a security issue with a JACS, do not open a public issue.
To responsibly report a security issue, please navigate to the "Security" tab for the repo, and click "Report a vulnerability".

Be sure to include as much detail as necessary in your report. As with reporting normal issues, a minimal reproducible example will help the maintainers address the issue faster.

Thank you for supporting JACS.
