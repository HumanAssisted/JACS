# Start with MCP

Verify another agent's output, sign an audit record, preserve an agreement
transcript, or verify text and images. Start with the [use cases](use-cases.md)
to choose the appropriate MCP profile, then [connect your client](mcp-quickstart.md).

JACS signs structured data and verifies it using explicit public evidence.
MCP is the primary integration. Install the portable CLI and start its stdio
server:

```sh
cargo install jacs-cli --locked
jacs mcp
```

The default profile exposes `jacs_verify_document`. Verification checks integrity
under the supplied public key; identity, consent, trust and permission remain
application decisions. Diagnostics go to stderr and stdout carries only MCP.

Explicit local signing provides create, sign, verify, rotate, re-encrypt and
encrypted import/export operations for one selected vault. New identities use
`pq2025` (ML-DSA-87), with opt-in RFC 10073 hybrid signing
(`mldsa87-ecdsa-p384-sha512`, current source) and no automatic classical
fallback. Passwords belong in
the host's prompt or designated environment variable, never in MCP parameters.

See the [complete MCP contract and configuration guide](https://github.com/HumanAssisted/JACS/blob/main/jacs-mcp/README.md)
and [CLI commands](https://github.com/HumanAssisted/JACS/blob/main/jacs-cli/README.md).
The [extended MCP profiles](native-mcp.md) provide separate agreement and media
capabilities for existing integrations.

Rust, Node.js, Python and Go remain supported direct libraries, alongside
browser and mobile bindings. See [supported packages](packages.md) or choose
your language in the navigation. Native APIs include capabilities beyond the
portable MCP tool set; they remain in their own dependency workspace.

For persistent native identity across DID documents and signed Agent Cards, see
[DID and A2A identity](identity.md), including protocol and release boundaries.

For native protocol integration, follow the [A2A how-to](a2a.md) or
[W3C DID how-to](w3c-did.md). Both distinguish source exports from published
packages and explain the verification and application responsibilities.
