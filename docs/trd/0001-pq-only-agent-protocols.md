# TRD-0001: PQ-only JACS and agent-protocol compatibility

| | |
| --- | --- |
| Status | Proposed |
| Revised | 2026-12-15 |
| Target | 0.18.0 (proposed breaking change) |
| Owner | JACS maintainers (HAI.AI) |
| Would supersede | ES256 "explicit compatibility" policy in `AGENTS.md` and compatibility binding v1 |

## 0. Summary

This proposal makes JACS **post-quantum only** in 0.18.0. We remove Ed25519, ES256/P-256 and the RFC 10073
ML-DSA-87 + ECDSA-P384 composite from every first-party signing, verification, key-intake,
rotation, schema, export and binding surface. RSA stays removed (2026-12-02). There is no
automatic conversion of existing identities or signatures.

Agent protocols that mandate classical signatures (Personal Agent Protocol / Poppy, Web Bot
Auth, OAuth `private_key_jwt`) are supported **outside** JACS by a separate *classical bridge*.
JACS anchors the bridge's keys with PQ-signed **External Key Attestations**. Core handles only
thumbprints and metadata. O1 covers the separate native WebAuthn boundary.

Organization and hosted identities default to a cold SLH-DSA root.
A separate SLH-DSA key signs batches of long-lived evidence. Agents can
complete live operations before those checkpoints are available.

The proposed interfaces support five protocol features.

- CIMD builder and validator
- pairwise identifiers
- a privacy lint for per-Company artifacts
- ML-DSA-65 JOSE for interop
- a PQ **signed-approval evidence** format, meant for a Poppy extension

Section 8 orders the work. Section 9 identifies changes that must land together.

## 1. Context

### 1.1 Published baseline

[0.17.0 is published and verified](https://github.com/HumanAssisted/JACS/blob/46322bee2b79c506d4ab68739e03ef50bf6c5b70/docs/release-status.md) across 16 Rust crates,
the CLI, Go, Node, Python and WASM. Preserve its [verification record](https://github.com/HumanAssisted/JACS/blob/46322bee2b79c506d4ab68739e03ef50bf6c5b70/release/0.17.0-verification.json)
and the separate publication hold on `jacs-surrealdb`. This document proposes
changes to future source. It does not amend the behavior of installed packages.

- Default identity algorithm `pq2025` (ML-DSA-87, `fips204` 0.5). Opt-in RFC 10073 composite
  `mldsa87-ecdsa-p384-sha512` (`jacs-core/src/composite.rs`).
- SLH-DSA-SHA2-128s/256s (`fips205` 0.5) restricted to cold `identity_root`, `recovery` and
  `authority_time` keys (`jacs-core/src/lifecycle.rs`, `jacs-core/src/slh_dsa.rs`).
- Ed25519 and ES256 accepted as explicit compatibility (`SigningAlgorithm` in
  `jacs-core/src/sign.rs`). ES256 keys are limited to `A2aArtifact` and
  `EcosystemExport(_)` purposes (`lifecycle.rs`).
- The ES256 compatibility binding lives in `archive/native/jacs/src/compatibility/binding.rs`.
  It is **one** ES256 key in one file, reused across every export scope (`jwks`, `did`,
  `a2a-agent-card`, `w3c-agent-identity`, `ap2-mandate`, `agreement-vc`). `expiresAt: null`
  is allowed for non-A2A exports. The schema ships in core
  (`jacs-core/schemas/compatibility-key-binding/v1`).
- RSA was removed across signing, verification, A2A JWK/JWS, `did:wba` request proofs and
  WebAuthn on 2026-12-02, and is enforced by `scripts/check-security-exceptions.py`.
- `docs/PQ_CRYPTO_MIGRATION.md` notes that the `fips203`/`fips204`/`fips205` versions alone do
  not establish third-party audit assurance. The portable workspace has no fuzz targets.

### 1.2 Why remove ECC

The existing composite requires both halves to verify. Its P-384 half still
requires classical key handling and cannot provide a hash-based hedge against
a future weakness in lattice signatures. The proposal keeps ML-DSA for routine
operations and uses an independent signature family for high-value roots and
archival commitments. A checkpoint protects the historical commitment. It
cannot retroactively establish who authorized a forged online request.

The change breaks verification of older classical and composite artifacts in
0.18.0. Operators must inventory retained evidence and plan historical verification
before switching. No compatibility reader or key-conversion path is proposed.

### 1.3 Protocol boundaries

- [Poppy 1.0](https://personalagentprotocol.org/docs/1.0/spec) uses ES256 for
  Session JWTs. Companies must accept ES256 and PS384 for client assertions
  and delegations. The client identifier points to a Client ID Metadata Document (CIMD). Operator
  keys and per-user keys serve different roles. Blind signing and any classical
  wire operations belong to the bridge. Section 5.5 proposes an extension.
- MCP public clients and confidential clients need distinct metadata profiles.
  A public client does not authenticate with a private key.
- Web Bot Auth uses HTTP message signatures. An operator can publish an
  attestation covering its key directory without publishing user keys.
- WorkOS integration, auth.md and ID-JAG issuance remain outside this proposal.
- RFC 9964 defines ML-DSA for JOSE and COSE. Section 5.5 uses its JWS profile.

## 2. Decisions

- **D1 – PQ-only JACS.** Remove Ed25519, ES256/P-256 and the RFC 10073 composite from all
  first-party surfaces in the portable workspace and `archive/native`, using the 2026-12-02
  RSA removal as the pattern. Classical inputs are rejected with an explicit *removed
  algorithm* error. We never fall back.
- **D2 – Classical bridge outside this repository.**
  - Classical wire operations live in a separate component outside the portable
    workspace. HAI application code stays outside this repository.
    This covers the Poppy JWTs, DPoP, JWKS hosting, Web Bot Auth and optional RSA blind
    signing.
  - JACS only issues and verifies PQ-signed External Key Attestations that commit to those
    keys' RFC 7638 thumbprints.
- **D3 – Hedge with hash-based signatures.**
  - Operational signing stays ML-DSA-87.
  - Organization and hosted identities default to the Separated profile with an
    SLH-DSA-SHA2-256s root.
  - Long-lived evidence is covered by SLH-DSA checkpoints.
  - Required algorithm sets are committed in the root-signed manifest.
- **D4 – Split protocol support.**
  - JACS provides CIMD metadata, pairwise identifiers, privacy lint, ML-DSA JOSE (87 and 65),
    signed-approval evidence and verify-only APIs.
  - The bridge handles classical protocol keys.
- **D5 – Companies retain authorization decisions.**
  - Device-key registration must go through a channel the agent doesn't control, with
    platform attestation.
  - Proofs travel in bodies or by reference.
  - The format doesn't claim honest display.
- **D6 – RSA stays out of JACS.** If Poppy blind signing is ever needed, it lives only in the
  bridge.

## 3. Goals and non-goals

**Goals**

- G1. No classical (EC or RSA) signature algorithm in any JACS-originated key, signature,
  signing algorithm enum or export. External metadata labels carry no signing authority.
- G2. A hash-based hedge for roots and long-lived evidence.
- G3. A safe, privacy-preserving interface between JACS identity and classical agent
  protocols (Poppy, Web Bot Auth, OAuth), without JACS touching classical keys.
- G4. A PQ signed-approval evidence format that Companies can verify with a small library.
- G5. Higher implementation assurance for ML-DSA/SLH-DSA.

**Non-goals**

- Implementing the classical bridge in this repository (tracked as B-tasks, §9.7).
- auth.md / ID-JAG issuance.
- Changing the cryptography of TLS, DNSSEC or platform attestation services.
- Native mobile PQ hardware signing. Mobile software keys remain wrapped by
  hardware-protected secrets.

## 4. Requirements

### 4.1 Functional

- **R1.** Preserve the exact identity aliases in `canonical_algorithm`.
  Normalize `ML-DSA-87` to `pq2025`, `SLH-DSA-SHA2-128s` to
  `slh-dsa-sha2-128s` and `SLH-DSA-SHA2-256s` to `slh-dsa-sha2-256s`.
  Accept the canonical tokens themselves and emit only canonical forms.
  Enforce role and schema restrictions after classification. Ordinary
  `SigningAlgorithm` and `MobileAlgorithm` sign only with `pq2025`. SLH-DSA
  stays in dedicated APIs. Neither `ml-dsa-65` nor `ML-DSA-65` enters any
  identity enum or parser. Only the latter is valid in the R7 profile.
  - `SigningAlgorithm::from_wire_str` changes from `Option<Self>` to
    `Result<Self, CoreError>`. Classify removed names before dispatch,
    including at schema and key-intake boundaries. Preserve the typed reason
    through `verify.rs`, FFI and host error translation. A genuinely unknown
    algorithm returns `UnsupportedAlgorithm`. Never infer the reason from text.
  - Return `CoreError::RemovedAlgorithm(RemovedFamily)` with stable code
    `RemovedAlgorithm` and event `algorithm_removed`. The closed families are `ed25519` (including
    `Ed25519`, `ring-Ed25519`, `EdDSA`), `es256` (including `ES256`, `P-256`),
    `other_classical` (including `ecdsa`, `ES384`, `ES512`, `P-384`, `P-521`),
    `rsa` (all `is_rsa_algorithm` spellings, including `RS1`, `RS256`, `RS384`,
    `RS512`, `PS256`, `PS384`, `PS512`, RSA-PSS and PKCS#1 aliases) and
    `composite_mldsa87_p384` (`mldsa87-ecdsa-p384-sha512` and
    `id-MLDSA87-ECDSA-P384-SHA512`). Cover ASCII case variants on the
    rejection path only. Preserve the existing RSA prefix checks.
    External key labels in §5.3 never enter the signer registry.
- **R2.** Signing and verification schemas list PQ algorithms only (agent, signature, config, agreement v2/v3 key-id
  patterns and enums).
- **R3.** CLI `--algorithm`, the MCP contract, the WASM/TS API and the mobile
  `MobileAlgorithm` expose PQ algorithms only.
- **R4.** Core issues and verifies External Key Attestation v1 with signed
  status. Each entry commits a scope, resource, external algorithm label,
  custody and bounded expiry. Core checks the thumbprint encoding. The
  bridge checks the classical key against that commitment.
- **R5.** The CIMD builder/validator enforces Poppy §4.1 rules and an MCP public-client
  profile.
- **R6.** Signed-approval evidence v1 can be created, signed (ML-DSA) and verified, with
  verify-only exposure in WASM and native bindings.
- **R7.** Support ML-DSA-65 JWS sign/verify (RFC 9964 AKP) for interop. Keep ML-DSA-87
  as the default.

### 4.2 Security

- **S1.** A PQ verification error never triggers a fallback.
- **S2.** SLH-DSA cold roots by default for organization/hosted identities. SLH-DSA
  checkpoints cover agreements, approvals and evidence logs.
- **S3.** The root-signed manifest commits required roles, algorithms and deadlines.
  Missing signatures fail online. Archival claims additionally require timely
  checkpoint inclusion. A pending result cannot be reported as archived.
- **S4.** Separate native classes with versioned frames and FIPS contexts.
  Preserve empty-context JWS and bind its protected type and payload profile.
- **S5.** No per-Company artifact contains `jacsId`, `did:wba`, `publicKeyHash`, root or
  attestation thumbprints, or reused references.
- **S6.** Require the following assurance measures.
  - an ML-DSA backend abstraction with differential testing against an independent
    implementation
  - ACVP vectors
  - fuzzing of parsers
  - an external audit before 1.0
- **S7.** Hedged signing everywhere. SLH-DSA deterministic mode is for tests only.
- **S8.** Enforce T-035 on both portable locks, including transitive dependencies.
  Apply native-only exceptions solely to their reviewed archive graphs.

## 5. Design

### 5.1 Removing ECC

The proposed 0.18.0 change covers both the five portable crates and the separately built
native packages. A disabled command alone leaves library entry points and persisted keys
reachable. Enforce R1 before dispatch, including on import, reload and rotation. Never
replace rejected material or retry verification with a different algorithm.

| Area | Implementation inventory |
| --- | --- |
| Core parsing and signing | `jacs-core/src/{errors,identity,sign,signing,lib}.rs`, including public re-exports and fixture helpers. Retire `composite.rs`, its RFC 10073 vector and positive tests together. Keep SLH-DSA purpose checks and gate `slh_dsa.rs::sign_deterministic` to tests (S7). |
| Core consumers | `agent.rs`, `material.rs`, `envelope.rs`, `rotation.rs`, `recovery.rs`, `lifecycle.rs`, `lifecycle/reducer.rs`, `verify.rs`, `verification.rs`, `verification_registry.rs`, `dns_pubkey.rs`, `request_auth.rs`, `agreements.rs`, `agreements/v3.rs` and `human_approval.rs`. ML-DSA-65 stays confined to JOSE and the separate device approval JWS API. |
| Schemas and packaging | `jacs-core/src/schema.rs`, `jacs-core/schemas/` and the copies in `archive/native/jacs/schemas/`. Update embedded resources, schema mappings, Cargo package `include` lists and notices alongside each change. |
| Portable clients | WASM agent, worker, local store, TypeScript and Vite smoke app. Mobile UniFFI types, platform callbacks and vault tests. CLI argument and trust parsing, MCP tool contracts and both sets of snapshots. See T-030–T-035. |
| Native clients | `archive/native/jacs` crypto dispatch, compatibility and keystore modules, A2A, W3C and optional human approval. Include `jacs-cli-compat`, `jacs-mcp-compat`, `binding-core`, Python, Node and Go. Keep archived source and licenses. See T-040–T-046. |
| Documentation | Root `README.md`, `AGENTS.md`, `SECURITY.md`, `SECURITY_AUDIT.md`, `CHANGELOG.md` and both root and native `A2A_QUICKSTART.md` files. Update `docs/{identity-standards,PQ_CRYPTO_MIGRATION,P2_ES256_SMOKE,key-discovery,release-status,libraries}.md` and `docs/book/src/{index,identity,a2a,w3c-did,platforms}.md`. Preserve published 0.17.0 history. |

A2A peers need ML-DSA-87 support to verify JACS cards directly. Classical-only peers need
an external bridge. AP2 merchant mandates and Agreement-as-VC (`ecdsa-jcs-2019`) leave
the JACS export surface.

### 5.2 PQ profile after removal

| Use | Algorithm | Authority |
| --- | --- | --- |
| Documents, requests and agreements | Hedged ML-DSA-87 (`pq2025`) | A key authorized for that operation |
| JOSE and device approval JWS | ML-DSA-87 by default, ML-DSA-65 by explicit profile | A registered AKP key bound to one algorithm |
| Organization and hosted roots | SLH-DSA-SHA2-256s, Separated profile | Offline manifest and external key snapshot authorization |
| Personal roots | SLH-DSA-SHA2-256s or 128s | Parameter choice remains open in O2 |
| Evidence checkpoints | Delegated SLH-DSA-SHA2-256s | Scheduled signing, including idle heartbeats |

**Delegation (T-051).** Keep the Separated root restricted to `IdentityRoot`.
Add `SigningPurpose::EvidenceCheckpoint` (wire `evidence_checkpoint`, also
`KeyPurpose`) and `SigningOperation::PublishEvidenceCheckpoint` in `signing.rs`.
In `lifecycle.rs` and `lifecycle/reducer.rs`, permit this SLH-DSA key in
`manifest.keys` and its rotation only under that single purpose. Require a
distinct key from root, recovery, status and authority time. Reject every other
operation for it. The root signs the manifest authorizing the key. The delegate
signs batches. External key snapshots use the separate operation in §5.3.

**Online and archival decisions (T-052).** Online verification checks the
artifact, ML-DSA signature, authority, freshness and replay policy immediately.
Return the archival state separately. A valid online result with pending inclusion
can support a synchronous operation. It cannot establish archival validity. The
host records a trusted receipt time and a durable obligation to include the
artifact within the applicable deadline, at most 24 hours after receipt.
Dispute and archival verification require the original checks at the relevant
time and a valid proof by that deadline. Missing, late or invalid inclusion fails
that decision. Alert on overdue evidence even if heartbeats continue to arrive.

- A checkpoint signs the profile, log and key IDs, authorizing manifest digest,
  sequence, previous signed checkpoint digest, batch interval, `JacsTime`,
  `leafCount` and Merkle root. Start at sequence zero with a null predecessor.
  Verify contiguous links, nondecreasing times and key authorization against
  a pinned head. Persist the latest verified head and reject forks or rollback.
- Use [RFC 6962 §2.1](https://www.rfc-editor.org/rfc/rfc6962#section-2.1) tree
  shape and SHA-256. Each ordered leaf input is a fresh 32-byte random salt
  followed by the SHA-256 digest of the exact signed artifact bytes, including its
  signature. Hash `0x00 || input` for leaves and `0x01 || left || right` for
  nodes. Split at the largest power of two strictly below the subtree size.
  Verify the leaf index, count and exact sibling path. Reject unused nodes.
  Require a signed batch at least once every 24 hours. If idle, publish
  `leafCount = 0` and the SHA-256 hash of the empty byte string as a heartbeat.
  It proves no inclusion.
- A signer-supplied time cannot prove timeliness. Require an independent
  `authority_time` receipt or trusted external witness binding the signed
  checkpoint digest to time, checked against the trusted artifact receipt.
  Require receipt time ≤ witnessed time ≤ receipt time + policy deadline.
  For a shared batch use the earliest outstanding deadline.
  Reject future, backdated and unanchored claims. Keep witness I/O in the host.
- Company-facing proofs use a shared operator log with blinded leaves across
  users. Reveal only the selected salt, index, sibling digests, operator checkpoint
  and verification evidence. Personal logs, salts for other entries, stable
  personal roots and per-user checkpoint keys stay private. A deployment lacking
  a shared operator must keep archival checks private and cannot claim
  Company-verifiable inclusion.

**Policy commitments (T-053).** Introduce `jacs-identity-v2` with a required
`algorithmPolicy` keyed by artifact class. Commit permitted algorithms per role,
required signature roles, checkpoint requirement and maximum delay. Bind these
fields into `IdentityManifest` parsing, strict round-trip, `state_value()`, digest,
signature input and reducer tests. Give v2 its own digest and signature domains.
Keep v1 bytes frozen. A PQ-only v1 chain may enter v2 through an authenticated
root-signed successor binding the previous digest and next sequence. A v1 record
alone cannot satisfy a v2 requirement. Reject downgrade, missing classes,
unknown fields and noncanonical sets.

Intersect allowed algorithms with the verifier's `LifecyclePolicy`, require the
union of mandatory roles and use the stricter deadline. Empty intersections
fail. A successor can tighten policy only. Reject dropped roles, expanded
allowlists, disabled checkpoint requirements or longer delays, including on
rotation and recovery. Pin the accepted manifest digest at receipt so later
events cannot erase obligations. Apply revocations independently. For approvals
the Company also pins the enrolled device algorithm. Never send a personal
manifest with a Company proof.

**Signature inputs (T-059).** [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)
JWS always signs the RFC 7515 signing input with `ctx = b""`, including §5.5.
A protected `typ` and a strict payload schema distinguish approvals. Native
profiles use fixed, nonempty ASCII contexts for both FIPS 204 and FIPS 205 where
applicable. Reserve `JACS/v3/` followed by exactly one registered class token
(`envelope`, `request-auth`, `approval`, `attestation`, `attestation-status`,
`checkpoint`, `manifest`). The native approval context applies only to native
approval records. Each operation fixes its domain, profile and context.
Construct `M` once with `identity::new_profile_signature_input(domain, profile,
payload)` using the unsigned envelope and signer metadata. Supply the context
separately to the signature primitive. Do not prepend it to `M` or probe another
profile after failure. Preserve existing PQ profile bytes under explicit legacy
verification rules.

**External signing (T-058).** For pure ML-DSA, derive
`tr = SHAKE256(rawPublicKey, 64 bytes)` and
`μ = SHAKE256(tr || 0x00 || u8(len(ctx)) || ctx || M, 64 bytes)`.
The `fips204` 0.5.0 `ml_dsa::mu` helper is crate-private. Add a reviewed direct
`sha3` dependency for SHAKE256 if no public helper is available, refresh locks
and notices, and compare known answers with independent verification before
enabling [EXTERNAL_MU](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html).
Bind prepare/complete to the exact operation, key, profile, context, message
and lifecycle state. Reject cancellation, stale or repeated completions and
self-verify before releasing a signature. Require hedged signing. SLH-DSA uses
its own FIPS 205 interface. A KMS wrapping key protects stored material and
provides no evidence of native SLH-DSA signing.

**Assurance and rotation (T-054–T-061).** Keep `fips204` behind `MlDsaBackend`,
gate deterministic SLH-DSA signing to tests, and run the independent checks in
§7. On planned `RotateRoot`, stage successor keys and snapshots, preserve log
continuity, and enforce the bounded overlap in §5.3. On `CompromiseRecovery`,
apply `RevocationSemantics::DenyAll` immediately. Fail closed until replacement
authority is independently established.

### 5.3 External Key Attestation v1 (replaces compatibility binding v1)

An operator publishes one complete snapshot of its bridge keys per `IdentityAnchor`.
The root signs it with a new `IssueExternalKeyAttestation` operation under
`KeyPurpose::IdentityRoot`. A Separated root retains that sole purpose. The payload
below omits the outer PQ signature and abbreviates identifiers and digests.

```json
{
  "profile": "jacs-external-key-attestation-v1",
  "issuer": {
    "type": "portable",
    "jacsId": "…",
    "genesisManifestDigest": "…",
    "genesisRootCanonicalKeyId": "jacs-key-v1:slh-dsa-sha2-256s:…"
  },
  "rootKeyId": "jacs-key-v1:slh-dsa-sha2-256s:…",
  "attestationId": "5dfd3aca-8472-4d7e-9acf-8a4ad0a41dc2",
  "sequence": 42,
  "previousDigest": "…",
  "issuedAt": "2026-12-15T00:00:00Z",
  "statusUri": "https://agent.example/.well-known/jacs/attestation-status.json",
  "entries": [{
    "scope": "poppy-client",
    "resource": {
      "clientId": "https://agent.example/client.json",
      "jwksUri": "https://agent.example/keys.json"
    },
    "jwkThumbprint": "…",
    "keyLabel": "ES256",
    "custody": "kms",
    "notBefore": "2026-12-15T00:00:00Z",
    "expiresAt": "2027-03-01T00:00:00Z"
  }]
}
```

**Entry checks.** Require exact matches against the caller's expected scope, label and
resource. Reject unknown fields, wildcard matches and unlisted combinations.

| Scope | Required resource fields | Permitted `keyLabel` |
| --- | --- | --- |
| `poppy-client` | `clientId` and `jwksUri` from §5.4 | `ES256`, `PS384` |
| `oauth-client` | Exact `clientId` and `jwksUri` from pinned confidential-client registration | `ES256`, `PS384`, `EdDSA` |
| `web-bot-auth-operator` | `keyDirectoryUri` | `EdDSA` |
| `a2a-classical` | `agentCardUri` | `ES256`, `EdDSA` |

Exclude public MCP clients from the OAuth key scope. Treat a registered OAuth
client ID as an opaque identifier. All resource URLs and `statusUri` require
public HTTPS origins pinned by verifier policy.
Apply §5.4 fetch restrictions. Labels describe external keys only. The bridge or relying
party checks the actual key, allowed use and algorithm against the signed entry and
recomputes the [RFC 7638 thumbprint](https://www.rfc-editor.org/rfc/rfc7638.html#section-3.2).
Core checks a canonical unpadded base64url SHA-256 digest (32 decoded bytes) and never
parses the JWK. Multiple keys may share a scope during rotation. Each thumbprint appears
once per snapshot and stays bound to its original scope and resource across renewals.
Require `custody` in `hsm`, `kms`, `device-hardware`, `software` and in the verifier's
allowed set. Require `issuedAt ≤ notBefore < expiresAt ≤ issuedAt + 90 days` on
every entry. Select only entries with `notBefore ≤ trustedNow < expiresAt`.
Future entries may be staged.

**Revocation and freshness.** Follow the lifecycle `StatusCheckpointPayload`
pattern in a separate `jacs-external-key-status-v1` payload at `statusUri`.
Sign it with the current manifest's delegated `Status` key using a new
`PublishExternalKeyStatus` operation and a distinct signing domain. Bind `issuer`,
`lifecycleSequence`, `lifecycleRecordDigest`, `statusSequence`, `previousDigest`,
`issuedAt`, `expiresAt`, `attestationId`, snapshot `sequence`, `attestationDigest`
and a cumulative set of `revokedThumbprints`. Bind the status signer ID,
algorithm, purpose and operation to the signature. Verify the authorized
snapshot and status signatures before using either. Require the current lifecycle
head, an exact snapshot match, and `issuedAt ≤ trustedNow < expiresAt ≤ issuedAt + 15 min`.
Reject missing or stale status and revoked entries. The delegate can revoke a key
without a root signing operation. Adding or renewing an entry requires a cold-root ceremony.

**Rollback protection.** Hosts pin the operator anchor and bootstrap both heads from an
independent authenticated authority or witness. At first use, verify history or
an authenticated summary of prior scope assignments and revocations. For each
acceptance require fresh, challenge-bound confirmation of the latest lifecycle,
snapshot and status heads from that authority. An unexpired cached response
alone cannot exclude a newer revocation. Fail closed if currency is unknown.
Core takes proofs and trusted time as inputs. Both attestation chains start at
zero with a null predecessor. Each successor increments by one and links the preceding
signed record's digest. Use `identity::digest_json` over the complete signed
record with `JACS-EXTERNAL-KEY-ATTESTATION-V1` or `JACS-EXTERNAL-KEY-STATUS-V1`
as appropriate. Use the snapshot digest for `attestationDigest`.
Persist both verified sequence/digest pairs atomically per anchor across restarts and root rotations. Reject gaps, forks, rollback
and reuse of an attestation ID for different content. A new snapshot replaces all
entries. The host retains scope bindings and revocations across snapshots.

**Root changes.** On `RotateRoot`, check `historical_roots` for `Retired` and authenticated
pre-retirement issuance. Honor an old snapshot only while current status still names it,
until the earlier of entry expiry and `retiredAt + 24h`. On `CompromiseRecovery` apply
`DenyAll` immediately to the compromised root, including cached snapshots. No overlap
or cached status overrides a newer revocation.

**Privacy.** Only shared operator keys are eligible. Exclude user, delegated user,
device-approval and DPoP keys. Keep attestations and links out of per-Company artifacts.
A single-user or self-hosted personal CIMD must omit `jacs_attestation_uri` unless it uses
a shared operator identity that cannot identify the user.

### 5.4 Agent-protocol support

**In JACS**

- **CIMD (T-071)** in `jacs-core/src/cimd.rs` builds and validates typed client
  metadata. For Poppy require exact equality of `client_id` and document URL,
  `token_endpoint_auth_method = private_key_jwt` and a public HTTPS `jwks_uri`
  on the same origin (the JACS profile narrows the same-domain rule). Use
  registered HTTPS redirects on that origin. Only native-app `redirect_uris`
  may use an HTTP loopback IP literal under [RFC 8252 §7.3](https://www.rfc-editor.org/rfc/rfc8252#section-7.3).
  MCP public clients use `none`. The optional `jacs_attestation_uri` follows §5.3.
- **Fetch policy.** Core validates URL structure. Hosts enforce pinned public
  HTTPS origins for metadata, key directories, status and attestations. Reject
  userinfo, fragments, redirects, loopback, private, link-local and other
  nonpublic addresses. Check every resolved address and bind the connection
  to a validated address while preserving TLS hostname verification. Apply
  byte and time limits. Never fetch an embedded key URL during verification.
- **Pairwise identifiers (T-072)** in `pairwise.rs` use independent CSPRNG
  values of at least 128 bits per user, Company and role (User ID or Agent ID).
  Store the mapping in the host. Replace and retire only the requested pair
  on reset or profile expiry. Test that other Companies and roles are unchanged.
- **Privacy lint (T-073)** in `privacy_lint.rs` accepts a required
  `ForbiddenCorrelators` context containing the active `jacsId`, `did:wba`,
  `publicKeyHash`, root and attestation thumbprints, reused references and
  other Companies' IDs. Use a closed schema and check keys and values,
  including arrays, generic strings and decoded base64url and JWS segments.
  Bound nesting and decoded bytes. Reject malformed, opaque or unsupported
  fields and over-limit inputs. Return reason codes without matched values.
  Use an explicit allowlist for necessary fixed-format cryptographic bytes.
  Lint supplements isolation by construction and cannot prove unlinkability.
- **JOSE (T-074)** in `jose.rs` adds ML-DSA-65 AKP and JWS operations. The
  approval API (T-075, T-076) can use a dedicated device key for this profile.
  It does not add an identity algorithm or change vault defaults.

**In the bridge (B-001–B-006, outside this repository)**

Keep Poppy assertions, delegations, ES256 Session JWTs, DPoP, JWKS hosting,
Web Bot Auth signatures and optional RFC 9474 blind signing here. Protect
operator keys with KMS or an HSM when possible. The `jwks_uri` key can speak
for every user. Isolate one delegated key and one DPoP key per User ID.
On-device agents hold the delegated key locally. Cloud agents hold it on
their own service. Neither enters an operator snapshot.

### 5.5 Signed-approval evidence v1

**Registration.** The Company enrolls an independent per-Company device key
through its own Direct Sign-In page or account settings. The agent's access
token alone cannot authorize enrollment. Bind the verified device key,
algorithm, pairwise subject and registration reference to the account. Validate
platform attestation through the host and retain it privately. Use a separate
software PQ key protected by the biometric vault. A device key identifier is
local to this Company.

**Wire format.** Use RFC 9964 compact JWS. Require the protected header
`typ = jacs-approval+json`, an exact registered `alg` (`ML-DSA-87` by default,
`ML-DSA-65` only by prior agreement) and pairwise `kid`. Reject embedded keys,
unprotected overrides and unsupported extensions. Sign the standard JWS signing
input with empty `ctx`. The UTF-8 payload must be [JCS](https://www.rfc-editor.org/rfc/rfc8785)
canonical JSON with exactly these claims.

- `aud`, `sub`, `operation_id`, `revision` identify the Company, pairwise User ID
  and exact operation version.
- `terms_digest` and `summary_digest` use unpadded base64url of
  `SHA-256(ASCII(tag) || 0x00 || UTF8(JCS(value)))`. Use
  `JACS-APPROVAL-TERMS-V1` for the full terms object and
  `JACS-APPROVAL-SUMMARY-V1` for the exact summary object, including locale
  and ordered display fields. Reject duplicate keys. Recompute both from
  the Company's expected objects.
- `challenge` is a fresh Company-generated nonce of at least 128 random bits,
  bound server-side to this subject, operation, revision, both digests,
  enrollment and a short expiry. The device must receive it before signing.
- `device_key_id` matches `kid`. Include `registration_ref`, `input_type`,
  `approved_at`, unique `jti` and `exp`. Times are integer Unix seconds.
  `approved_at` is a device claim. The verifier uses trusted time and requires
  `now < exp ≤ challenge expiry`.

**Verification and delivery.** Check the exact signed bytes, protected type,
audience, active enrollment, subject, challenge and both digests. Before
execution the Company atomically consumes the challenge and records `jti` with
the operation result or idempotency record. A retry cannot execute twice.
Keep an authenticated Company receipt binding the JWS digest, challenge
consumption, enrollment state, policy digest and trusted receipt time.
Archival verification checks that evidence at receipt time, including the
then-applicable expiry and current compromise rules. It never consumes the
challenge again. The verifier library cannot enforce one-time use by itself.
Require the S5 checks before export. The host retains receipts privately
and discloses only evidence scoped to the same Company.

Carry the JWS in MCP `_meta` or conversation `extensions` in the body. For HTTP,
post it to the extension endpoint and carry only an opaque, short-lived,
audience-bound reference in `Poppy-Approval`. Authorize redemption and reject
cross-Company reuse. Apply §5.2 online verification immediately and its separate
operator-level archival proof later. Never expose a user's log or root.

An enrolled key signed the committed data. The signature alone cannot establish
an honest display, biometric success or permission to execute. Keep authorization
with the Company. Propose `hai.ai/signed-approval` with a Company implementer
(T-077).

## 6. Observability

`jacs-core` returns typed outcomes without I/O. Report each rejection once at the outer
boundary. Emit WARN unless marked ERROR. Keep both logs and metric labels free of raw input,
identifiers, keys, URLs, proof contents and exception text.

- **CLI and stdio MCP (T-032, T-033)** use structured `tracing` events on stderr only, with
  no metrics exporter. Keep stdout for command results or protocol frames. CLI verification
  currently collapses every `verify_with_key` error into a generic failure. Match
  `RemovedAlgorithm` first so the specific warning survives the conversion to `valid: false`.
- **WASM, mobile and native bindings (T-030, T-031, T-044)** expose typed errors to the
  caller. WASM keeps handle counters in memory via `metrics()`. The embedding app controls
  logging and export.
- **Hosted services, the bridge and native deployments with `otlp-metrics`** can export the
  counters and gauges below. The host monitors freshness even when no requests arrive.

| Event | Metric | Operator action |
| --- | --- | --- |
| `algorithm_removed` | `jacs_algorithm_removed_total{alg,surface}` | Investigate continuing use 24 hours after rollout. |
| `external_key_attestation_expiring` | `jacs_external_key_attestation_expiry_seconds{scope}` | Rotate when the shortest remaining lifetime falls below seven days. |
| `external_key_attestation_invalid` (ERROR) | `jacs_external_key_attestation_invalid_total{reason}` | Investigate invalid or revoked entries, rollback or missing fresh signed status immediately. Enforce the 15-minute maximum age. |
| `evidence_checkpoint_stale` (ERROR) | `jacs_evidence_checkpoint_age_seconds` | Check the delegated signer when a checkpoint or idle heartbeat misses its deadline (at most 24 hours). |
| `algorithm_set_violation` (ERROR) | `jacs_algorithm_set_violation_total{class}` | Investigate a missing required signature or overdue archival inclusion proof immediately. |
| `privacy_lint_rejected` | `jacs_privacy_lint_rejected_total` | Block the export and inspect the producer for S5 violations. |
| `approval_verification_failed` | `jacs_approval_verification_failed_total{reason}` | Investigate repeated failures, especially challenge reuse. |

Derive `alg` exclusively from the closed `RemovedFamily` enum. Unknown strings never create
labels. Limit `surface` to `parse`, `schema`, `verify` or `keyload`. Use the profile enums for
`scope` and `class` and fixed reason codes for each verifier. T-052, T-053, T-070, T-073 and
T-076 supply the corresponding outcomes. A differential mismatch fails CI (T-055, T-056).

## 7. Buy/build

| Need | Choice and scope | Smallest owned alternative |
| --- | --- | --- |
| Hosted operational signing (T-058) | Evaluate [AWS KMS ML-DSA](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html) with `ML_DSA_87`, `GetPublicKey` and `Sign(EXTERNAL_MU)`. Verify results locally. | Keep the software key in the existing encrypted envelope. |
| Hosted identity root (T-050) | Use an offline SLH-DSA-SHA2-256s ceremony. Require demonstrated FIPS 205 support for any signing HSM. | An offline software signer can unwrap an encrypted key. The host then holds plaintext key material during signing. |
| Checkpoint signing (T-051, T-052) | Provision a separate delegated SLH-DSA signer available for scheduled heartbeats. Keep the root offline. | Isolate a software signer with the same in-memory exposure as above. |
| Independent checks (T-055, T-056) | Cross-verify test vectors in both directions with [libcrux-ml-dsa](https://docs.rs/libcrux-ml-dsa/) as a dev-dependency and [OpenSSL 3.5 SLH-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/) in a separate CI process. Retain ACVP vectors, license, advisory and dependency checks. | Own the fixture harness only. Keep both implementations out of production. |
| Poppy wire client (B-003) | Evaluate a TypeScript SDK in the bridge for discovery, sessions and DPoP. T-070 exposes verify-only attestation and signed-status checks through `jacs-wasm`. | Implement those flows in the bridge and run the same interoperability suite. |
| Optional blind signing (B-004) | Evaluate an RFC 9474 implementation only in the bridge. | Omit the optional feature. |

## 8. Rollout

1. Propose policy and an unreleased 0.18.0 entry (T-001–T-003). Resolve O1,
   plan the O2 measurements, and confirm sibling readiness (T-090).
2. Add the shared rejection type (T-010). Update the outer surfaces and
   their contract tests (§§9.3–9.4) before removing the enum variants.
   Bundle T-011–T-022, T-035 and remaining match arms in one buildable PR.
   Do not publish an intermediate combination.
3. Establish the native profile, policy and delegation rules before issuing
   evidence. T-059 precedes the v2 manifest cutover in T-053. Ship the
   checkpoint signer and verifier together. Run the assurance work in §9.5.
4. Stage protocol support and bridge work separately. A feature must ship with
   its privacy, telemetry and verification dependencies or remain unavailable.
   The external bridge never enters the portable graph.
5. Verify exact candidates in release-catalog order, honor held crates, and
   complete T-091 before tagging. Leave 0.17.0 artifacts and notes intact.
   Published versions through 0.17.0 may still accept classical algorithms.
   The 0.17.0 release also accepts the opt-in RFC 10073 composite. Preserve
   old encrypted data on rejection. Rollback requires an explicit deployment
   decision and must never trigger automatic algorithm fallback.

## 9. Tasks

IDs identify work, independent of merge order. Use one reversible PR per
independent change. Keep dependent edits and fixtures together as specified in
§8. P0 blocks 0.18.0. P1 is targeted for that release and blocks any feature
that depends on it. P2 can follow.

### 9.1 Policy (P0)

- **T-001** Document the proposed PQ-only boundary and exceptions for external
  infrastructure in `SECURITY.md` and `SECURITY_AUDIT.md`. Record O1 explicitly.
- **T-002** On approval, update `AGENTS.md` for the new development target and
  point to this TRD. Preserve the released version's compatibility description.
- **T-003** Add an unreleased 0.18.0 section to `CHANGELOG.md` with the breaking
  changes, supported profiles, retired exports and prior-version behavior.
  Leave the sealed 0.17.0 entry untouched.

### 9.2 Core removal (P0)

Task numbers identify scope. Start with additive T-010, then land the platform and native
changes in §§9.3–9.4 except T-035. While core still exposes old variants, match them
explicitly and return typed errors, using fallible conversions where needed. Land
T-011–T-022 and T-035 together with **every remaining exhaustive match and parser
caller** in both workspaces. Keep §10 green throughout. No intermediate release.

- **T-010** Add a shared R1 classifier and `CoreError::RemovedAlgorithm(RemovedFamily)`
  in `errors.rs`, with a closed family enum and stable error code. Update error matches
  and translations in the same PR. Distinguish unknown names from removed names without
  matching error text. Test all R1 spellings and existing PQ aliases.
- **T-011** Switch `canonical_algorithm` and `SigningAlgorithm::from_wire_str` to R1.
  Return `Result<Self, CoreError>` from the latter and propagate failures through callers.
  Remove `Ed25519`, `Es256`, `CompositeMldsa87P384`, `Ed25519DalekSigner`,
  `P256Signer`, `ed25519_signer_for_tests` and the corresponding key encoders from
  the implementation and public API. Update generation, display, `as_str` and `is_post_quantum`.
- **T-012** Retire the composite module and export, `tests/composite_rfc10073.rs` and
  `tests/fixtures/rfc10073-*.json`. Remove their `Cargo.toml` package entries together.
- **T-013** Remove the ES256 purpose and composite rotation rules from lifecycle validation
  and the reducer. Retain cold-key restrictions and downgrade rejection.
- **T-014** Remove classical dispatch from agent creation, key intake, envelopes, rotation
  and recovery. Reject old material before writes. Keep stored bytes intact on failure.
- **T-015** Propagate the typed rejection through verification and registry dispatch.
  Test that no fallback verifier runs.
- **T-016** Restrict inline DNS keys to canonical SLH-DSA. Test both sizes with a genesis
  digest, including the 231-octet 256s record under the 255-octet limit.
- **T-017** After T-090 confirms caller readiness, remove the `ring-Ed25519` request-auth
  mapping and reject classical claims on both signing and verification.
- **T-018** Align agreement parsing and v2/v3 key-ID patterns with allowed roles.
  Keep operational signatures ML-DSA-87 only.
- **T-019** Keep core human-approval commitments free of WebAuthn dependencies. Use PQ
  authority bindings and replace the Ed25519 unit fixture with a PQ positive case and
  a rejection case. Coordinate O1 with T-046.
- **T-020** Apply R2 to agent, signature, config and agreement schemas. Retire
  `compatibility-key-binding/v1` and `compatibility/ap2-mandate/v1` from active schemas,
  embeds, mappings and package lists. Remove the `normalize_signing_algorithm_for_schema`
  Ed25519 rewrite. Check packaged contents and native schema parity.
- **T-021** Remove `ed25519-dalek`, `p256` and `p384` from `jacs-core/Cargo.toml`.
  Refresh every affected lock and `THIRD-PARTY-NOTICES` copy with each dependency change.
- **T-022** Port behavioral coverage in `signing.rs`, `tests/sign_ed25519.rs` and other
  classical fixtures to PQ cases. Retain rejection vectors at parse, schema, key-load,
  rotation and verification boundaries. Check role restrictions and unknown names too.

### 9.3 Platform crates (P0)

- **T-030** Update WASM types, error mapping, agent handles, workers, persisted material
  and TypeScript declarations. Exercise PQ round trips and rejected imports in
  `examples/vite-smoke`.
- **T-031** Limit `MobileAlgorithm` to operational PQ signing. Remove the ES256
  `PlatformSigner` path, low-S normalization and direct `p256` dependency from
  `jacs-mobile/Cargo.toml`. Remove only `JacsSecureEnclaveSigner` from `JacsKeychain.swift`
  and `JacsKeystoreSigner` from `JacsKeystore.kt`. Preserve both wrapping vaults and update
  `JacsBiometricVault.{swift,kt}`, UniFFI bindings and the README custody table.
  Replace ES256 DER smoke coverage (`DerEncodingSmoke.kt`) with PQ vault coverage.
  Update `ProvisioningSmoke.kt`, `JacsBiometricVaultTests.swift`, `tests/ffi_smoke.py`,
  `tests/portable.rs` and `tests/native_stack.rs`. Exercise cancellation and stale callbacks.
- **T-032** Restrict CLI `--algorithm` and trusted identity parsing. Preserve the typed
  rejection from `verify_with_key` through `src/lib.rs`. Update help, contract, README
  and `tests/fixtures/composite_public_verification.json` rejection coverage.
- **T-033** Align MCP `src/{contract,server}.rs`, `contract/jacs-mcp-contract.json`,
  README and tests. Verify §6 diagnostics leave stdio stdout protocol-only.
- **T-034** Retire active `scripts/smoke/{verify_ap2_jws,verify_di_vc}.mjs` checks and
  callers. Keep archived sources. Update workspace-boundary tests.
- **T-035** In the core removal PR, make `scripts/check-security-exceptions.py` reject
  entries **and edges** for `ed25519-dalek`, `ed25519`, `curve25519-dalek`, `p256`, `p384`,
  `p521`, `k256`, `ecdsa`, `elliptic-curve`, `sec1`, `rsa`, `ring` and `aws-lc-rs` in both
  `Cargo.lock` and `tools/jacs-mobile-bindgen/Cargo.lock`. Test each lock independently.
  No TLS exemptions. Pin reviewed transitive TLS, DNSSEC and any O1 WebAuthn paths by
  parent and version only in `archive/native/Cargo.lock`, preserving existing audit gates.

### 9.4 Native archive (P0)

Paths here are relative to `archive/native`. Change a public surface, its callers and
its contract fixtures together, including the relevant parts of T-044 in each PR.
Disconnect callers before removing the underlying dispatch in T-040.

- **T-040** Use the R1 classifier alongside `is_rsa_algorithm` in `jacs/src/crypt`.
  Guard create, load, rotate, sign and verify. Remove classical key detection, fixture
  bypasses and active `ringwrapper`, ES256 and composite dispatch. Drop direct `p256`
  and `ring` dependencies from `jacs/Cargo.toml` with their last uses.
- **T-041** Disconnect `jacs/src/compatibility/*` and `keystore/compat.rs` from active
  builds and exports, including binding, JWKS, AP2 and VC. Preserve archived source,
  licenses and existing key files. The `compatibility` module has no Cargo feature toggle.
  Update `jacs/schemas/` and package includes with T-020.
- **T-042** Restrict A2A keys, proofs and agent cards to ML-DSA-87. Remove
  `export_agent_card_es256`, `a2aAlgorithm`, `a2a_algorithm` and `--a2a-algorithm`.
  Reject stale classical options before defaults can take effect.
- **T-043** Remove classical W3C verification methods and `did:wba` request proofs,
  including discovery and export paths. Test rejection of incoming classical proofs.
- **T-044** Update `jacs-cli-compat` commands (including `agent add-compat-key`,
  `agent issue-compat-binding`, `agent export-compat-binding` and `agent export-jwks`),
  `jacs-mcp-compat` in `jacs-mcp/src/tools/key.rs`, `jacs-cli/contract/cli_commands.json` and
  `jacs-mcp/contract/jacs-mcp-contract.json`. Align `binding-core`, `jacsnpm`, `jacspy`,
  `jacsgo` and `binding-core/tests/fixtures/{method_parity,cli_mcp_alignment}.json`.
  Run Rust, Node, Python and Go contract and parity tests.
- **T-045** Update `examples/a2a_v1_sdk` and both A2A quickstarts. Exercise the
  ML-DSA path and describe requirements for classical-only peers.
- **T-046** Resolve O1 before cutover. Under the recommended option (b), keep
  `webauthn-rs` opt-in behind `jacs`'s `human-approval` feature for assertion verification
  only. Move ceremony initiation, including `start_selected_human_approval_v1`, outside
  JACS. Require a PQ-signed authority binding, retain RSA rejection and test feature-on
  and feature-off builds. If (a) or (c) is chosen, remove the in-repo verification path.

### 9.5 PQ hardening

- **T-050 (P0)** Implement the Separated default for organization and hosted
  creation across CLI, MCP, WASM and mobile. Keep root ceremonies distinct
  from operational signing. Benchmark both O2 options before selecting one.
- **T-051 (P0)** Implement §5.2 delegation in `signing.rs`, `lifecycle.rs` and
  `lifecycle/reducer.rs`. Test purpose isolation, authorization and rotation.
- **T-052 (P0)** Implement checkpoint records, proof verification and explicit
  online and archival outcomes. Test odd trees, idle batches, invalid counts,
  missing leaves, time witnesses, late inclusion and the §6 stale signal.
- **T-053 (P0)** Implement the strict v2 manifest profile, transition, state
  hashing and policy intersection. Test stripping, policy downgrade, stale
  heads, unknown fields and the §6 violation signal.
- **T-054 (P0)** Introduce `MlDsaBackend` with `fips204` as default. Check
  hedged randomness failures at every signing boundary. Never retry in
  deterministic mode.
- **T-055 (P0)** Cross-verify ML-DSA in both directions against a pinned
  independent implementation in CI. Keep fixed seeds confined to tests.
- **T-056 (P0)** Run ACVP, negative and independent SLH-DSA checks (§7).
  Gate `slh_dsa.rs::sign_deterministic` with `#[cfg(test)]`. Move deterministic
  known-answer cases to unit tests and adapt integration callers in
  `tests/fips205_root_delegation.rs` to hedged signing and verification.
  Assert a downstream production build cannot call the deterministic API.
- **T-057 (P0)** Fuzz strict JSON, canonicalization, verification, envelope,
  JOSE, checkpoint and agreement v3 parsers. Add a CI smoke run.
- **T-058 (P1)** Implement the external signer flow and compare pure ML-DSA
  μ known answers with a local verifier and the KMS integration. Document
  provider limits, dependency review, cancellation and stale-result tests.
- **T-059 (P0)** Implement §5.2 native context mapping and version dispatch.
  Preserve the RFC 9964 vector and cross-check empty-context JWS externally.
  Test that changing a native context, frame or profile fails.
- **T-060 (P0)** Test planned rotation, recovery, retired and compromised roots,
  atomic publication of successor state and interrupted writes. Exercise the
  attestation cases with T-070.
- **T-061 (P1)** Scope and commission an external audit of the crypto core
  before 1.0.

### 9.6 Protocol support in JACS

- **T-070 (P0)** Deliver §5.3 snapshot and status schemas, operation bindings,
  issuance, typed verification and verify-only `jacs-wasm` APIs for a TypeScript
  bridge. Exercise stale status, rollback, scope reassignment, wrong origins,
  overlapping keys, compromise and §6 lifecycle alerts.
- **T-071 (P0)** Implement both CIMD profiles. Test exact client ID, HTTPS,
  native redirects and omission of personal attestation links. Exercise
  address and redirect checks in host integration tests.
- **T-072 (P1)** Create independent pairwise IDs and test isolated replacement.
- **T-073 (P1)** Run the privacy lint on per-Company exports. Include encoded
  and nested correlators, limit violations and redacted rejection signals.
- **T-074 (P1)** Implement the JOSE-only ML-DSA-65 path with an explicit
  enrollment algorithm. Reject it in identity and general mobile APIs.
- **T-075 (P1)** Build §5.5 JWS creation and verification with independent
  fixtures. Test challenges, audience, enrollment, replay, summary and terms.
- **T-076 (P1)** Expose verification through WASM and native bindings with
  parity fixtures and typed failure signals. Exercise the host's atomic replay
  checks and test that proof disclosure cannot correlate users.
- **T-077 (P2)** Draft the `hai.ai/signed-approval` extension under `docs/specs/`
  with a Company-side implementer.
- **T-078 (P0 for shipped surfaces)** Wire §6 diagnostics alongside each surface
  change. Test typed translation, stderr isolation, bounded labels, redaction,
  idle alerts and absence of duplicate events. Hosts own exporter integration.

### 9.7 Bridge (outside this repository, for tracking)

- **B-001** Build the Poppy client for assertions, delegations, Session JWTs,
  DPoP and JWKS. Validate operator attestations and signed status with T-070.
- **B-002** Register Web Bot Auth operator signatures and the key directory with CDNs and WAFs.
- **B-003** Evaluate the Descope Poppy SDK and an owned client against §7.
- **B-004** Optional RFC 9474 blind signing (software key or HSM with raw RSA).
- **B-005** Interop tests against the Auth0 Poppy Playground, WorkOS AuthKit, Descope Envoy
  and the Poppy kit validator.
- **B-006** Submit the agent to WorkOS agent verification.

### 9.8 Coordination (P0)

- **T-090** Coordinate `haiai` pins and HAI API request-auth readiness before
  T-017. Test against the proposed source in the sibling repositories. Update
  published dependency pins only once the corresponding packages exist.
- **T-091** Update release notes and package READMEs for 0.18.0. State which
  classical artifacts published ≤0.17.0 packages accept and that 0.17.0 supports
  the RFC 10073 composite. Preserve historical verification records.

## 10. Test plan

These gates apply to implementation PRs. This TRD changes documentation only.

- For each task run its focused tests, format touched Rust files, then run
  `make check` and `cargo test --locked --workspace`. Exercise the native
  workspace independently and test affected SDK and contract fixtures.
- Drive R1 through parse, load, sign, verify, rotation, CLI, MCP, WASM, mobile
  and native bindings. Check PQ aliases, removed families, unknown names,
  unchanged persisted data and no fallback. Assert §6 results at each actual
  boundary, including stderr-only stdio and bounded labels.
- Verify JWS against the published vector, reject cross-context signatures
  and exercise §5.2–§5.5 success and failure cases, including witness loss,
  split views, simultaneous challenge reuse and two-Company disclosure.
- Before release run the browser and mobile gates, `make audit-jacs`, scoped
  all-feature `cargo deny`, independent implementation and fuzz jobs, exact
  crate packaging, SBOM and provenance checks. Account for every advisory
  against the existing time-bounded policy. Preserve the release holds.

## 11. Upstream positions

**Poppy**

- Companies MUST ignore JWKS keys and algorithms they don't support.
- Agents advertise supported algorithms in the 1.1 `poppy` client-metadata member.
- Allow ML-DSA (RFC 9964) first for client assertions and signed approvals, which are body or
  endpoint traffic.
- Carry delegations by reference so PQ sizes fit.
- Specify out-of-band key registration and attestation for signed approvals.
- Add a privacy mechanism that isn't RSA-only.

**Web Bot Auth / RFC 9421**

- Register ML-DSA for HTTP message signatures.
- Document the header-size limits.

**JOSE/OAuth**

- File implementation reports for RFC 9964.
- Ask the CIMD authors for guidance on JWKS algorithm agility.

## 12. Risks and open questions

**Resolved**

- **O3 – Release.** Target 0.18.0. The verified 0.17.0 release is immutable.

**Open questions**

- **O1 – WebAuthn.** Choose (a) remove the feature, (b) keep opt-in assertion
  verification at the native boundary, or (c) move verification to the bridge.
  Recommend (b) under a PQ authority binding. T-046 moves ceremony initiation
  outside JACS in that option. Core retains only commitments.
- **O2 – Personal roots.** Compare 128s (7,856-byte signatures) and 256s
  (29,792 bytes). The 256s key fits the 255-octet DNS TXT limit even with
  `gd=` (231 octets). Favor its category 5 strength if mobile and WASM
  signing latency and memory measurements support it. Benchmark both before
  accepting a category 1 root for category 5 operational keys.
- **O4 – Bridge.** Decide ownership, license and repository outside JACS.

**Risks**

- **Interop loss.** Peers without ML-DSA support can't verify JACS artifacts directly.
  *Mitigation:* the bridge and upstream PQ advocacy.
- **Mobile custody.** Software keys enter memory during signing.
  *Mitigation:* biometric vault and short-lived delegated keys.
- **Lattice risk.** ML-DSA remains the operational algorithm. *Mitigation:* SLH-DSA roots and
  checkpoints (D3).
- **Bridge concentration.** The bridge becomes the classical security perimeter.
  *Mitigation:* KMS custody, short attestations, revocation status and monitoring (§6).
- **Signed-approval overclaiming.** *Mitigation:* the registration rules and stated limits in
  §5.5.

## 13. References

- [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) and
  [FIPS 205, SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [JWS signing input, RFC 7515](https://www.rfc-editor.org/rfc/rfc7515#section-5)
- [AWS KMS asymmetric key specs](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html)

- Personal Agent Protocol 1.0: <https://personalagentprotocol.org/docs/1.0/spec>
- Operations extension: <https://personalagentprotocol.org/docs/1.0/extensions/operations>
- Poppy roadmap: <https://personalagentprotocol.org/docs/introduction#open-topics>
- MCP client registration (2026-07-28):
  <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration>
- OAuth Client ID Metadata Document:
  <https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/>
- Web Bot Auth: <https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/>
- RFC 9421 HTTP Message Signatures: <https://www.rfc-editor.org/rfc/rfc9421>
- RFC 9474 RSA Blind Signatures: <https://www.rfc-editor.org/rfc/rfc9474>
- RFC 9964 ML-DSA for JOSE and COSE: <https://www.rfc-editor.org/info/rfc9964>
- JOSE/COSE composite signatures:
  <https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/>
- RFC 7638 JWK Thumbprint: <https://www.rfc-editor.org/rfc/rfc7638>
- libcrux: <https://github.com/cryspen/libcrux>
- WorkOS Agent Auth: <https://agentauth.com>
- auth.md: <https://workos.com/auth-md>
- Descope Envoy and Poppy SDK: <https://www.descope.com/blog/post/envoy>
