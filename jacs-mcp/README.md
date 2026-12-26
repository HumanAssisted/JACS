# Focused JACS MCP

Install the public Rust CLI and start its MCP server:

```sh
cargo install jacs-cli
jacs mcp
```

`jacs-cli` installs the `jacs` executable; the `jacs-mcp` crate provides its
server library. The install command selects the latest published version.
Published versions and their verification are recorded in
[release status](../docs/release-status.md). To run this checkout's server, use
`cargo run --locked -p jacs-cli -- mcp` from the repository root.

`jacs mcp` serves local cryptographic operations over stdio. It depends on
`jacs-core`; it has no legacy native JACS, database, email, DNS, registry,
attestation, media, or network integration.

The default `verify-only` profile exposes `jacs_verify_document`. Supply the
signed JSON string, an independently trusted standard-base64 raw public key
(2,592 B for `pq2025`, 2,689 B for `mldsa87-ecdsa-p384-sha512`, 32 B for
`ed25519`, 65 B for `es256`), and its algorithm (`pq2025`,
`mldsa87-ecdsa-p384-sha512`, `ed25519`, or `es256`; composite is current
source). A valid signature checks integrity under that key. It does
not establish identity, registry trust, authorization, human approval, truth,
freshness or revocation. Caller-provided approval and visibility claims remain
signed data; they do not grant permission to act, share or publish.

After 0.17.0, a valid answer also has `unsigned_sections` when the document holds
top-level sections that the signature does not cover, such as `jacsAgreement` or
`jacsRegistration`. They are added after signing, so others can add or change
them. An agreement carries its own signatures, which need their own check.

In the current source, [`jacs a2a mcp`](../jacs-cli/README.md#a2a-agent-cards-in-the-current-source)
starts a separate session. The host pins a local agent, HTTPS Agent Card URI,
algorithm and optional scoped key ID before starting the server. A scoped
session uses only its protocol key password. Give it to a trusted MCP client
that may sign cards for that URI. The session has exactly three tools.

| Tool | Input | Result |
| --- | --- | --- |
| `jacs_a2a_capabilities` | `{}` | Profiles compiled into the host |
| `jacs_a2a_sign` | `card` as a strict JSON string | One signed A2A 1.0 Agent Card |
| `jacs_a2a_verify` | `card` as a strict JSON string | Verification evidence or a JSON-RPC error |

The server rechecks the vault and key status on each operation. It cannot
issue or retire keys. The host does that via the CLI. Keep the local owner
directory authoritative and protect it from rollback. A valid local result
reports `freshness: "unchecked"`. It makes no claim about remote revocation.
Embedders enable the `a2a` or `a2a-es256` feature and call `JacsMcpServer::a2a`.

RMCP 3.3 supports modern MCP `2026-07-28` discovery with per-request protocol
metadata and legacy `2025-11-25` initialization. Its default features are off;
production enables only the server and stdio transport. Unsupported protocol
versions, unavailable tools and invalid arguments receive JSON-RPC errors.
Subsequent valid requests remain usable. Invalid or oversized raw frames close
the input stream before dispatch.

Clients must distinguish response layers: a JSON-RPC `result` does not mean a
signature is valid. Successful tool execution returns JSON inside a text content
item; parse that text and inspect `valid` for verification. A mathematical
signature mismatch returns `valid:false`; malformed documents, keys or algorithms
are rejected as invalid parameters. The focused server validates tool arguments
directly; it does not use the archived macro-generated error envelopes.

An explicitly configured `local-sign` profile exposes seven tools:

- `jacs_create_agent`: create a new ML-DSA-87 (`pq2025`) identity.
- `jacs_sign_document`: sign JSON with the selected identity's algorithm.
- `jacs_verify_document`: verify explicit public evidence (`pq2025`, `mldsa87-ecdsa-p384-sha512`, `ed25519`, `es256`).
- `jacs_rotate_keys`: advance the same identity to a new key with a signed transition proof (preserves `mldsa87-ecdsa-p384-sha512` on composite vaults; selects `pq2025` otherwise).
- `jacs_reencrypt_key`: replace the envelope password without changing identity.
- `jacs_import_encrypted_agent`: authenticate encrypted material into an empty vault.
- `jacs_export_encrypted_agent`: export encrypted material only.

The host supplies one fixed vault path and zeroizing passwords when constructing
`JacsMcpServer::local_sign`. The server resolves the path at startup. Keep the
resolved vault directory and its ancestors stable while the server runs.
The CLI reads passwords from a terminal or its
documented environment variables. Tool arguments never contain passwords,
private-key bytes, filesystem paths, URLs, or algorithm downgrade switches.
Local-sign grants this whole tool set for that one vault; it is an explicit
process-level grant, not a per-call approval mechanism.

The shared `vault` module stores signed, encrypted `AgentMaterial` compatible
with browser and mobile imports. On Unix, create the parent directory with
mode `0700`; files are written as `0600`. Reads reject symlinks, hard links,
non-regular files, weak permissions, unsigned identities, malformed envelopes,
duplicate JSON properties, and material larger than 2 MiB. Vault filesystem
operations fail closed on Windows until native owner-only ACL provisioning and
inspection are implemented; public verification remains available. Creation
refuses overwrite. Replacement holds an exclusive
advisory lock and compares the entire prior bundle before atomic replacement.

Each process admits one expensive operation at a time and returns a busy error
to concurrent callers. Newline-delimited stdio frames are capped at 3 MiB and
document inputs at 1 MiB. Diagnostics use stderr, leaving stdout for MCP.
Passwords, input documents, and key material are excluded from diagnostic errors.
Scope denials emit `mcp_tool_scope_denied` at WARN with an allowlisted tool name
or `unknown`. Verification rejection and signature mismatches emit
`mcp_verification_failed` with a static reason. Arbitrary client strings are never
included in these warning fields or the corresponding JSON-RPC errors.
The built-in stderr subscriber excludes RMCP tracing at every diagnostic level.
If you install a subscriber before embedding the server, exclude the `rmcp`
target and the `rmcp::` target namespace to keep protocol messages out of logs.

PQ signatures do not make a weak envelope password quantum-resistant. Use a
generated high-entropy secret or a strong user password for persisted material.
Post-quantum private keys are software-held while unlocked and are cleared when
their short-lived Rust handles are dropped.

Run `cargo test -p jacs-mcp`. The checked-in JSON contract is generated by
`cargo run -p jacs-mcp --example print_contract` and checked against discovery.
The real-process wire tests run with `cargo test -p jacs-cli --test mcp_stdio`;
they exercise Cargo's actual CLI binary without an MCP client SDK.
The former integration-heavy implementation is preserved under `archive/native`.
