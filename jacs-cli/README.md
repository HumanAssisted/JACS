# JACS CLI

`jacs` is a thin command line over `jacs-core` and the encrypted-file vault shared
with `jacs-mcp`. New agents default to `pq2025` (ML-DSA-87); key rotation
preserves `mldsa87-ecdsa-p384-sha512` on composite identities and defaults to
`pq2025` otherwise. Explicit `--algorithm mldsa87-ecdsa-p384-sha512` selects
opt-in IETF RFC 10073 hybrid signing (ML-DSA-87 + ECDSA P-384 + SHA-512,
current source), and `--algorithm ed25519` or `--algorithm es256` supports
compatible systems; rotation cannot downgrade an existing post-quantum or
composite identity.

```sh
cargo install jacs-cli
mkdir -m 700 .jacs
jacs create --output .jacs/agent.json > public-identity.json
printf '%s' '{"message":"hello"}' | jacs sign --agent .jacs/agent.json --input - > signed.json
jacs verify --public-identity public-identity.json --input signed.json
```

Passwords are entered through a terminal, with confirmation when creating or
rewrapping keys. Automation can supply `JACS_PRIVATE_KEY_PASSWORD` and, when
rotating or rewrapping, `JACS_NEW_PRIVATE_KEY_PASSWORD` through its secret manager.
Passwords are never command arguments or MCP tool inputs. Use a strong generated
password or passphrase; an encrypted envelope does not make a weak password safe.

| Command | Purpose |
| --- | --- |
| `create --output FILE [--algorithm ALG]` | Create and encrypt an agent (`pq2025` default; opt-in `mldsa87-ecdsa-p384-sha512`, `ed25519`, `es256`); stdout contains public identity metadata. |
| `sign --agent FILE --input FILE\|- [--output FILE]` | Unlock for one operation, sign JSON, then clear the signer. |
| `verify --public-identity FILE --input FILE\|-` | Verify against a separately trusted public key and agent ID. |
| `verify --agent FILE --input FILE\|-` | Verify using the bundle's public identity without unlocking. |
| `dns --public-identity FILE --domain DOMAIN [--json]` | Show the DNS TXT record that connects a domain to the identity, as name and value (current source). |
| `rotate --agent FILE --output NEWFILE [--algorithm ALG]` | Create a new key and identity version with a proof signed by the old key (preserves composite when omitted; refuses downgrades). |
| `reencrypt --agent FILE --output NEWFILE` | Change the wrapping password; preserve key and identity. |
| `export --agent FILE --output TRANSFERFILE` | Rewrap for transfer under a different password. |
| `import --input TRANSFERFILE --output LOCALFILE` | Authenticate and rewrap under the receiving device's password. |
| `mcp [--profile verify-only]` | Start the public verification MCP tools over stdio. |
| `mcp --profile local-sign --agent FILE` | Unlock the explicitly selected vault for the focused local tools. |

Files holding encrypted agents must live in an existing private directory
(`0700` on Unix); vault files use `0600`. Commands create new destination files
and refuse to overwrite existing identities. Material is the same encrypted
`AgentMaterial` JSON used by browser and mobile bindings. Private keys are never
written or printed in plaintext. A transfer must use a separately shared strong
secret, and its public identity must be compared with a trusted registration or
out-of-band public key before treating the imported identity as someone else's.
Self-signature validation alone does not establish who owns an identity.

In the current source, `jacs dns` shows the TXT record with which the owner of a
domain confirms the key of an agent:

```sh
jacs dns --public-identity public-identity.json --domain agent.example.com
```

It reads only the public identity, needs no password and sends nothing. That file
is not signed, so the record vouches for whatever key and agent ID it holds: use the
public identity that `create` or `rotate` printed for your own agent. A changed or
foreign file gives a record for another key, without a warning. Enter the
printed name and value in the form of your DNS provider. If the form adds the domain
of the zone to the name itself, leave that part out. Add the record of a new key after
`rotate`. Verifiers that look up keys also fetch a key document from the domain; see
[key discovery](../docs/key-discovery.md#publish-a-dns-fingerprint-and-key-document).

The native file vault currently requires Unix owner-only permissions. On Windows
and other platforms where this adapter cannot establish the required file ACL,
private-file operations fail closed. Public-key verification and the verify-only
MCP profile remain available. Browser and mobile secure storage use their own
platform adapters rather than this filesystem vault.

Sign and verify accept JSON up to 4 MiB and reject duplicate member names and
unsafe integer values. Successful verification reports `{"valid":true,...}`;
invalid signatures or identity mismatches report `valid:false` and exit nonzero.
Other failures exit nonzero and report sanitized diagnostics on stderr. Help and
version output are text, and so is `dns` without `--json`; other operation
results are JSON. `RUST_LOG` (or `LOG_LEVEL`)
controls structured stderr logging without contaminating signed JSON or MCP frames.

A signature covers every top-level field except sections that are added after
signing, such as `jacsAgreement` and `jacsRegistration`. Anyone can add or change
those, and the document stays valid. After 0.17.0, `verify` names them in
`unsigned_sections` when a valid document has any, and writes one line on stderr.
That is normal for an agreement, which carries its own signatures: check those
separately, and do not take what such a section says as signed. A `jacsSha256`
that does not match the document is listed, too.

`mcp` defaults to verification only. In `local-sign`, rotation keeps the current
password unless the host supplies `JACS_NEW_PRIVATE_KEY_PASSWORD` at startup;
re-encryption requires that replacement password. Passwords are unavailable to tools. The server can only
modify its explicitly configured vault. It has no HTTP transport or remote key
lookup.

## A2A Agent Cards in the current source

Use `jacs a2a mcp` for an MCP session dedicated to a single card. It exposes
`jacs_a2a_capabilities`, `jacs_a2a_sign` and `jacs_a2a_verify`. Signing and
verification take a `card` JSON **string**. Only the host selects the agent
file, HTTPS card URI, algorithm and optional key ID at startup. The ordinary
`jacs mcp` command still defaults to document verification.

From a source checkout with the `pq2025` agent created above, run the following
from the repository root. This starts a signing session, so connect only a
trusted MCP client.

```sh
cargo install --path jacs-cli --locked
agent=.jacs/agent.json
uri=https://agent.example/.well-known/agent-card.json
jacs a2a capabilities
jacs a2a mcp --agent "$agent" --card-uri "$uri"
```

For one-shot use, start with the [unsigned template](tests/fixtures/a2a-card.json).
This profile accepts the template's closed set of fields, one same-origin
A2A 1.0 JSON-RPC interface and a canonical payload up to 64 KiB. JACS
supplies the version, extensions and a single signature. Verification
requires the protected `alg` and `kid` to match the selected key, permits
an optional `typ` of `JOSE`, and requires low-S ES256. Other card shapes,
multiple signatures and key-discovery headers are outside this profile.
Use `--input -` to read strict JSON
from stdin. `sign` emits just the signed card. Verification uses the specified
local agent without unlocking it and exits nonzero on failure. There is no
network lookup or independent freshness check.

```sh
template=jacs-cli/tests/fixtures/a2a-card.json
jacs a2a sign --agent "$agent" --card-uri "$uri" --input "$template" --output card.json
jacs a2a verify --agent "$agent" --card-uri "$uri" --input card.json
```

Omitting `--kid` selects direct ML-DSA-87 signing by a `pq2025` identity.
A hybrid identity must authorize a separate key. Both hybrid and `pq2025`
identities can issue a scoped `pq2025` key or explicitly select `es256` for a
peer requiring it. The card carries one signature. An ES256 card remains
classical even when a hybrid identity authorized its key. There is no RSA,
automatic provisioning or fallback.

Use a different password for each scoped key. Provisioning asks for the
agent password, then prompts you to create and confirm the scoped key
password. Automation can supply these credentials through its secret manager.

| Operation | Credentials needed |
| --- | --- |
| `a2a provision` | Both `JACS_PRIVATE_KEY_PASSWORD` and a distinct `JACS_PROTOCOL_KEY_PASSWORD` |
| `a2a sign` or `a2a mcp` with `--kid` | Only `JACS_PROTOCOL_KEY_PASSWORD` |
| Direct signing or direct MCP without `--kid`, or `a2a retire` | Only `JACS_PRIVATE_KEY_PASSWORD` |
| `a2a capabilities` or `a2a verify` | None |

Keep the agent password out of the scoped MCP process environment. Scoped
signing never retries with the agent password.

Provision and retire keys locally through the CLI. Expiration is in Unix
seconds, up to 90 days ahead. For example, this grants one hour of access
and uses `jq` to read the public key ID from the grant.

```sh
alg=es256
jacs a2a provision --agent "$agent" --card-uri "$uri" --algorithm "$alg" \
  --expires-at "$(( $(date +%s) + 3600 ))" --output grant.json
kid=$(jq -er .kid grant.json)
jacs a2a sign --agent "$agent" --card-uri "$uri" --algorithm "$alg" --kid "$kid" \
  --input "$template" --output scoped-card.json
jacs a2a verify --agent "$agent" --card-uri "$uri" --algorithm "$alg" --kid "$kid" \
  --input scoped-card.json
jacs a2a retire --agent "$agent" --card-uri "$uri" --algorithm "$alg" --kid "$kid"
```

If the public grant cannot be written after provisioning, the diagnostic
includes the public `--kid`. Use it to select or retire the committed key.

For scoped MCP signing, pass the same `--algorithm` and `--kid` to
`jacs a2a mcp` before retirement. Keep the encrypted `.key` and permanent
`.retired` records beside the agent in its private directory. The local store
rejects retired keys for signing and verification. Retirement does not reach
other stores or protect against rolling back the directory. Agent export
and password changes cover only the agent file. Re-encrypting the same
identity leaves the scoped password unchanged. A rotated identity cannot
use the previous grant. Retire old grants with their issuing identity.

### Disabling A2A adapters

The default source build includes both A2A profiles. Build `jacs-cli` with
`--no-default-features --features a2a` to disable ES256 for A2A or with
`--no-default-features` to disable both adapters. Use `jacs a2a capabilities`
to check the installed build. You can still use `jacs a2a retire` with
the original URI, algorithm, key ID and agent to retire an existing key.
Keep the private directory and retirement records when switching builds.

For a disabled profile, `provision`, `sign`, `verify` and `a2a mcp` report
`ProfileUnavailable` before opening the agent or reading the card. Direct
ES256 without a key ID always reports `ScopeMismatch`. To move a peer to
ML-DSA-87, provision a new `pq2025` key, share its public JWK through a
trusted channel, test the new card with the peer, then retire the ES256 key.

## Extended CLI

The extended Rust CLI is a separate package. `cargo install jacs-cli-compat`
provides the `jacs-compat` executable for agreements, A2A, text/media,
attestations and trust-related commands. Both CLIs are Rust programs; the
split keeps integration dependencies outside the portable workspace. See the
[CLI and MCP profile guide](../docs/native-mcp.md) for their actual scope.
