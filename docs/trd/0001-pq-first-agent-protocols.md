# TRD-0001 — PQ-first JACS, hybrid signatures and removable protocol adapters

| | |
| --- | --- |
| Status | Proposed, revised after [design review](https://github.com/HumanAssisted/JACS/pull/420#pullrequestreview-6347132833) |
| Revised | 2026-12-15 |
| Target | 0.18.0 (proposed) |
| Owner | JACS maintainers (HAI.AI) |
| Scope | Identity policy, interoperability, key lifecycle and migration. Initial source changes are listed in §0.1. |

## 0. Summary

An agent should be able to create a PQ identity, sign an A2A Agent Card, work
with a peer that only verifies ES256, then retire that compatibility key
without replacing its identity. The same flow must work for an independent
agent with local custody and for a hosted operator.

Keep `pq2025` (ML-DSA-87) as the default. **Keep hybrid signing available
in supported distributions as protection against a weakness in ML-DSA.**
An agent can require ML-DSA-87 + ECDSA P-384 at enrollment. Both components
must verify. A break in ML-DSA alone would still leave an attacker facing
P-384. The reverse protection matters if a quantum computer breaks P-384
while ML-DSA remains secure. §5.2 sets the assumptions and limits.

Keep **RSA out of `jacs-core` in every build**. Give each protocol its own
removable adapter, purpose, key material and retirement test. Never retry a
failed PQ operation with a classical algorithm.

The earlier review endorsed a PQ-only signer and an external classical
bridge. This revision retains the review's key isolation, revocation,
privacy and custody safeguards while changing that architecture. Direct PQ, native hybrid and a PQ-authorized compatibility key
provide different guarantees. A classical signature remains classical even
when a PQ identity authorized its key. To prove the contents of an artifact
with PQ security, verify a PQ signature covering those contents.

See §1.3 for the evidence, §5.1 for an agent's key lifecycle, §5.3 for
authorization and privacy, and §8 for migration. §9 tracks the work.

### 0.1 Implementation status

The first changes in [#420](https://github.com/HumanAssisted/JACS/pull/420)
are unreleased. They preserve signing inputs, key encodings, request headers
and defaults.

- **Policy (T-001–T-003).** Security policy, contributor guidance and an unreleased
  changelog entry describe the first changes.
- **Hybrid protection (T-012, T-013 in progress).** Lifecycle replay retains
  the algorithm requirement across unbinding and reactivation of the same
  operation, profile and purpose. This also blocks PQ-to-classical downgrades.
  Callers can independently pin hybrid authority at genesis (§5.2).
  The native request verifier can pin the expected algorithm and public key.
  Tests cover both components, standalone ML-DSA substitution and the
  distinction between artifact and authority checks.
- **Dependency isolation (T-035 in progress).** Removed implicit schema I/O
  from native builds. The host checks the origin of each nested reference
  and authorizes remote cache hits. `make check` and CI inspect the resolved
  core subtree in the portable
  workspace and all three native graphs. The broader feature matrix remains.

- **Algorithm policy and adapters (T-010, T-011, T-032, T-033, T-040).**
  The new protocol API classifies algorithms and reports capabilities before
  accessing a key. It rejects RSA, distinguishes an ineligible operation
  from a missing profile and never selects an alternate algorithm after
  failure. The portable CLI includes both A2A profiles by default. Build
  `jacs-cli` with `--no-default-features` to remove both signing adapters,
  or add `--features a2a` for ML-DSA-87 only. The `a2a-es256` feature
  enables scoped ES256. Each host checks its own features as well as the
  resolved core build. Existing document verification is independent.
- **Owner-managed keys (T-013, T-014 in progress).** Each local grant
  binds an independent key and proof of possession to a specific issuer
  version, purpose, algorithm, HTTPS card URI, encrypted slot and lifetime
  of at most 90 days. Provisioning requires the issuer and a distinct slot
  password. The issuer can retire the key after expiry or adapter removal.
  The owner must preserve the private directory and its retirement records,
  use a trusted clock and prevent rollback. Retire grants before rotating
  the issuer. Rotation invalidates the old grants. Re-encrypting the issuer
  ends open sessions and leaves each slot password independent.
- **Local A2A 1.0 Agent Cards (T-042, T-045 in progress).** The
  [portable CLI and MCP walkthrough](../../jacs-cli/README.md#a2a-agent-cards-in-the-current-source)
  supports direct ML-DSA-87 from a `pq2025` identity, or a scoped ML-DSA-87
  or ES256 key authorized by either a hybrid or PQ identity. The single
  card signature authenticates the card under the selected wire key.
  A hybrid issuer never lends either component to the adapter. The
  [peer checks](../../scripts/smoke-portable-a2a.py) pin a separate public
  JWK in the JavaScript and Python SDKs, then exercise local retirement.

These changes are limited to a local, single-owner profile. A verifier
reports `freshness: "unchecked"`. An offline peer needs a trusted JWK
and its own distribution and revocation policy. Copying a key to another
store creates no shared revocation channel. The broader R1 rollout, v2
policy, other protocol adapters and witnessed status proofs below remain
proposals. No identity or request authentication migration is required.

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
- RSA was removed from JACS signing, verification, A2A JWK/JWS, `did:wba`
  request proofs and WebAuthn on 2026-12-02. Runtime parsers and native
  guards reject RSA. `scripts/check-security-exceptions.py` covers dependency
  policy. The stronger provider isolation proposed here requires T-035.
- `docs/PQ_CRYPTO_MIGRATION.md` notes that the `fips203`/`fips204`/`fips205` versions alone do
  not establish third-party audit assurance. The portable workspace has no fuzz targets.

**Dependency finding at [b72e23ad](https://github.com/HumanAssisted/JACS/commit/b72e23ad81d8d8991ede7891294b826576a5d11b).**
The portable locks contain no `rsa` package. In isolation, core disables
`jsonschema` defaults. A native all-feature build resolves that same package
with HTTP and file resolution enabled by [the native manifest](https://github.com/HumanAssisted/JACS/blob/b72e23ad81d8d8991ede7891294b826576a5d11b/archive/native/jacs/Cargo.toml#L54).
Cargo then shows a path from `jacs-core` through `jsonschema`, `reqwest`
and `rustls` to RSA-capable providers including `aws-lc-rs` and `ring`.
That dependency path did not enable RSA identity signing. The change in
§0.1 disables implicit resolution and keeps IDNA. The native host already
has an explicit retriever that enforces file and network policy.

### 1.2 Three different guarantees

| What a verifier checks | What it can conclude |
| --- | --- |
| Direct ML-DSA signature over the protocol's signed bytes | The authorized PQ key signed that artifact. |
| Native JACS [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) composite | Both ML-DSA-87 and ECDSA P-384 verified as one composite. A single valid component is insufficient. |
| Classical protocol signature plus a PQ-signed key attestation | The classical key signed the artifact and its PQ issuer authorized that key within scope. Forging the classical signature remains a risk. |

A classical-only peer can check its ordinary signature without understanding
JACS. A JACS-aware peer must check every proof its own policy requires. A
classical signature alone can never satisfy a PQ requirement. A PQ checkpoint
protects a historical commitment and cannot establish who authorized a
forged live request. This proposal makes no end-to-end PQ claim about TLS,
DNSSEC, WebAuthn or hardware custody.

### 1.3 Protocol research as of 2026-12-15

Standards, implementations and local policy advance independently. The
last column gives the proposed JACS decision for each operation. A draft,
an open pull request or a registry entry alone cannot enable a peer.

| Protocol | Published or observed evidence | Decision and evidence needed to change it |
| --- | --- | --- |
| A2A 1.0 Agent Cards | [§8.4](https://a2a-protocol.org/latest/specification/#84-agent-card-signing) allows JWS. [RFC 9964 §5](https://www.rfc-editor.org/rfc/rfc9964.html#section-5) defines ML-DSA JWS. The [tested JACS examples](https://github.com/HumanAssisted/JACS/tree/b72e23ad81d8d8991ede7891294b826576a5d11b/archive/native/examples/a2a_v1_sdk) use ML-DSA-87 with `@a2a-js/sdk` 1.3.0 and ES256 with Python `a2a-sdk` 1.3.0. [PyJWT #1283](https://github.com/jpadilla/pyjwt/pull/1283) proposes ML-DSA and AKP support and remains open. | Prefer direct PQ. Retain explicit ES256 until the target SDK and runtime verify PQ cards in the full discovery and message exchange. |
| Hybrid JOSE | RFC 10073 covers X.509. [JOSE/COSE composite signatures -07](https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07) is an Internet-Draft. | Keep the existing native composite. Require an agreed wire profile, vectors and independent verifier before offering composite JWS. Two independent card signatures have no implicit both-required rule. |
| OAuth, OpenID Connect and MCP | The [OpenID Foundation](https://openid.net/post-quantum-openid-connect/) describes gradual migration, mixed JWKS parser failures and size limits. [RFC 8414 §2](https://www.rfc-editor.org/rfc/rfc8414.html#section-2) and [RFC 9449 §5.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-5.1) describe separate algorithm metadata. [MCP client registration](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration) allows `private_key_jwt`. | Test client assertions and DPoP independently. Pin the issuer, registration and acceptable algorithm per role. Test AKP key sets and actual request sizes. Public clients do not acquire a confidential-client key. |
| Poppy 1.0 | [§§4.1, 5.2, 10.7](https://personalagentprotocol.org/docs/1.0/spec) require ES256 Session JWTs. Company verifiers must accept ES256 and PS384 assertions and delegations. The [roadmap](https://personalagentprotocol.org/docs/introduction#roadmap) gives no PQ cutover date. | Build an ES256 Personal Agent client. Keep optional PQ approval evidence separate. A new Session algorithm needs a protocol revision and a working Company verifier. |
| Web Bot Auth | [IANA](https://www.iana.org/assignments/http-message-signature) registers `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87` for HTTP Message Signatures under [C2SP](https://c2sp.org/httpsig-pq). The [Web Bot Auth draft §5](https://datatracker.ietf.org/doc/html/draft-ietf-webbotauth-httpsig-protocol-01#section-5) leaves AKP discovery uncertain. [Cloudflare](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/) documents Ed25519. | Use explicit Ed25519 for that deployment. Trial `ml-dsa-87` only with a working directory, agreed key ID, adequate header limits and a verifier that accepts it. |
| VC and AP2 exports | [W3C Quantum-Resistant Cryptosuites](https://www.w3.org/TR/2026/WD-vc-di-quantum-resistant-1.0-20260616/) is a First Public Working Draft. [AP2](https://ap2-protocol.org/ap2/agent_authorization/) illustrates separate SD-JWT and key-binding algorithm sets with ES256. | Retain existing exports under explicit profiles. Require independent checks of the exact proof suite or mandate format before adding PQ. Neither example establishes universal support. |

For OAuth, intersect trusted registration and verifier policy with
`token_endpoint_auth_signing_alg_values_supported` for assertions and
`dpop_signing_alg_values_supported` for DPoP. An advertised ID-token
algorithm does not establish either capability. Missing metadata never
authorizes a weaker algorithm. Record tested peer versions and dates (§11).

## 2. Decisions

- **D1 — PQ authority.** New identities use ML-DSA-87 by default. An explicit
  hybrid identity retains its composite key and both-required verification.
  Preserve published bytes and verification paths. No conversion on load.
  New standalone ES256 and Ed25519 issuance requires a named protocol
  profile. Existing classical identities keep their historical verification
  paths. Require independent enrollment for a new PQ authority.
- **D2 — Independent adapters.** Protocols have separate build and runtime
  controls. Agents can provision scoped keys locally. A hosted service may
  implement the same custody contract. Neither requires a central broker.
- **D3 — Long-lived evidence.** Organization and hosted identities use a
  separated SLH-DSA root by default in the proposed release. A distinct
  delegated SLH-DSA key signs checkpoints. Operational signing remains PQ
  or explicitly hybrid. The root commits the required profiles.
- **D4 — Explicit selection.** Select a profile by trusted peer, operation
  and resource before generating or using a key. Never negotiate downward
  on a failed request, missing component, stale status or parser error.
- **D5 — Independent authorization.** Companies decide what to authorize.
  Device registration needs a channel outside the agent's control. A
  signature cannot establish an honest display or informed consent.
- **D6 — No RSA.** No RSA implementation, feature, provider, key generation,
  import, signing, verification or fallback in core. No JACS adapter may
  introduce RSA support. Reject RSA-only requests before any key or provider
  operation. Existing separately reviewed native dependency exceptions
  confer no signing authority and cannot enter the portable graph.

## 3. Goals and non-goals

An agent can publish a PQ card, authorize a separate key for a specified
peer, revoke it, then disable or replace that adapter. Other protocols,
the agent's identity, and previously signed evidence survive. A minimal
build can omit every optional adapter. A full build still needs explicit
permission before using one.

The project does not implement RSA blind signing, a Poppy Company verifier,
a universal identity broker, hosted HAI services, TLS changes or native
hardware PQ signing. Hardware wrapping a software secret is a custody
property. The portable workspace keeps its five crates and its I/O boundary.

## 4. Requirements

### 4.1 Functional

- **R1.** Separate parsing, build availability, identity authority and
  operation policy. Preserve the exact aliases accepted by each 0.17.0
  parser. `canonical_algorithm` maps `ML-DSA-87` to `pq2025` and
  `SLH-DSA-SHA2-128s` / `SLH-DSA-SHA2-256s` to their lowercase names.
  The native composite token is `mldsa87-ecdsa-p384-sha512`. Preserve
  `id-MLDSA87-ECDSA-P384-SHA512` and `MLDSA87-ECDSA-P384-SHA512` on read.
  Preserve `Ed25519`, `ring-Ed25519` and `ES256` where already accepted.
  Never widen a parser by blindly lowercasing untrusted input.
  - Keep `SigningAlgorithm::from_wire_str` source compatible. Add a typed
    classifier for policy decisions before dispatch. Distinguish
    `UnsupportedAlgorithm` (unknown), `AlgorithmForbidden` (including RSA),
    `ProfileUnavailable` (disabled or absent) and `ScopeMismatch`.
    Preserve codes through FFI and host translation. Match no error text.
  - Preserve the native `is_rsa_algorithm` rejection set, including
    RS1, RS256/384/512, PS256/384/512, RSA-PSS and PKCS#1 spellings.
    Reject RSA JWKs and parameter smuggling, malformed or unknown key
    types, unsupported OIDs and mixed algorithm/key pairs before use.
    A rejection string or negative vector carries no algorithm authority.
- **R2.** Identity, agreement, envelope and configuration schemas preserve
  native PQ and composite profiles. Enforce key purpose and profile per use.
  Legacy input recognition cannot grant new signing permission. SLH-DSA
  remains restricted to the purposes in §5.2.
- **R3.** CLI, MCP, mobile, WASM and native SDKs distinguish the identity
  algorithm from protocol-key selection. Advertise capabilities accurately.
  MCP remains verify-only by default. Never expose secrets in command
  arguments, MCP parameters, diagnostics or unencrypted persistence.
- **R4.** Issue and verify the scoped, signed authorization and status in
  §5.3. Require independent proof of possession of the protocol key and
  verify each artifact signature separately.
- **R5.** Distinguish Poppy metadata, confidential OAuth clients and public
  MCP clients. Bind peer configuration and origin before using a key.
- **R6.** Use independent device keys for §5.5 approval evidence. Provide
  verification to WASM and native callers without granting signing rights.
- **R7.** ML-DSA-87 is the preferred ML-DSA wire profile. Permit
  `ML-DSA-65` only in explicit JOSE and enrolled approval profiles, never
  as a general identity or mobile vault default. Keep JOSE, HTTP and JACS
  spelling and signature inputs separate.

### 4.2 Security

- **S1.** A PQ verification error never triggers a fallback.
- **S2.** SLH-DSA cold roots by default for organization/hosted identities. SLH-DSA
  checkpoints cover agreements, approvals and evidence logs.
- **S3.** The root-signed manifest commits required roles, algorithms and deadlines.
  Missing signatures fail online. Archival claims additionally require timely
  checkpoint inclusion. A pending result cannot be reported as archived.
- **S4.** Separate native classes with versioned frames and FIPS contexts.
  Preserve empty-context JWS and bind its protected type and payload profile.
- **S5.** A private, per-Company artifact cannot disclose a global personal
  identity, reusable device key, public card, root or attestation identifier,
  or another Company's references. Public agent discovery is a separate,
  deliberate publication decision. Never silently link those contexts.
- **S6.** Require the following assurance measures.
  - an ML-DSA backend abstraction with differential testing against an independent
    implementation
  - ACVP vectors
  - fuzzing of parsers
  - an external audit before 1.0
- **S7.** Require hedged signing for new ML-DSA and SLH-DSA operations.
  Gate deterministic SLH-DSA to tests. Keep each other algorithm's specified
  nonce and randomness rules, including the composite profile. Fail closed on
  randomness failure.
- **S8.** Enforce T-035 on both portable locks and every core feature graph.
  Keep native exceptions isolated in their reviewed graphs.
- **S9.** Reject an unauthorized combination even when its algorithm,
  provider and protocol are individually enabled. Validate the operation,
  purpose, owner, exact resource, profile version, key, validity and current
  authorization at creation, dispatch and completion.

## 5. Design

### 5.1 Independent keys and replaceable adapters

**What belongs where.** Keep the five portable crates. The proposed feature
names below describe independent build controls. They do not exist yet.

| Boundary | Owns | Removal test |
| --- | --- | --- |
| `jacs-core` | Pure crypto, identity, canonicalization, typed key scope, lifecycle, attestation and envelope validation. No I/O, protocol SDK or runtime plug-in loader. | Build alone with no default features. Generate, sign, rotate and verify ML-DSA. Reject disabled operations without touching storage. |
| Optional crypto modules | `hybrid-p384` provides the existing composite. `compat-es256` and `compat-ed25519` provide purpose-limited primitives. A historical reader can be built without enabling new classical signing. | Remove any protocol adapter without losing native hybrid verification. Removing a primitive disables dependent capabilities explicitly. |
| Protocol adapter | A versioned profile defines legal operations, resource fields, key constraints, signed bytes and verification. Keep pure validation in isolated modules and transport in hosts. | Remove the registration, its feature, dependencies and host wiring. The same core identity fixtures and all unrelated adapters still work. |
| Host and custody | Explicit selection, user authorization, encrypted store or platform handles, clocks, network, cancellation, replay state and publication. Native wrappers and SDKs stay outside the portable graph. | A second provider can use the same public contract and conformance tests. No adapter needs an identity private key. |

Every supported JACS distribution keeps native hybrid signing and verification
available by explicit selection on the surfaces that already provide them.
An intentionally minimal library build may omit hybrid. It must advertise
that limitation and fail closed when a caller requires hybrid. Separate Cargo features
for each adapter and primitive are additive capabilities. Their union
must grant no implicit permissions. Forward only required features from
each facade, turn off dependency defaults where needed, and test isolated
packages as well as the unified workspace. A direct ML-DSA A2A build
must work without any classical protocol primitive. Sharing ES256 code
does not share protocol registration, policy or keys.

For the proposed feature split, keep `hybrid-p384`, `compat-es256` and
`compat-ed25519` available by default in existing distributions. Preserve
public enum variants, wire names and FFI entry points even when a primitive
is disabled. Return R1's typed error before writing state. Ensure WASM
`createVerifier` can initialize without generating an Ed25519 key. Exercise
each facade with its own feature selection before removing a default.

**Adapter contract.** An explicit allowlist maps a versioned profile to its
operations and validators. Given a trusted peer policy and a typed artifact,
the adapter prepares the exact input and a bounded signing request. Reuse
`SigningKeyScope::authorize_profile` for operation, purpose and profile,
then check the signed resource and current key authorization. No general
“sign these bytes” endpoint, arbitrary algorithm string or access to other
handles. Verify the returned signature before publishing. An adapter may
narrow policy. It cannot choose a different algorithm after failure.

**Example — a self-hosted agent and two A2A peers.**

1. Create an agent with `pq2025`. Provision no classical key by default.
   For a PQ-capable peer, sign the normalized Agent Card with ML-DSA-87.
   Preserve the existing direct root-card verification path where the root
   permits it. A cold root never signs a card. A scoped operational key
   needs independently trusted attribution (§5.3).
2. An operator explicitly selects the ES256 A2A profile for a known
   compatibility resource. Generate a fresh P-256 key locally or obtain
   a non-exportable handle from the configured provider. Bind a fresh
   proof-of-possession challenge to the issuer, intended profile, resource
   and public key. Verify it before issuance. Keep this challenge distinct
   from any valid card or request. Never derive from, split or reuse
   identity, composite component, OAuth or device keys.
3. Stage the encrypted key and its public metadata. Issue §5.3 authorization
   for the exact card URI. Publish only after the signed status and local
   binding are durable. On failure, leave the prior live key usable, mark
   the staged slot inactive and resume or dispose of it explicitly.
4. Use a separate configured discovery URI for a peer that cannot parse
   other key types. The [0.17 root and compatibility exporters](https://github.com/HumanAssisted/JACS/blob/b72e23ad81d8d8991ede7891294b826576a5d11b/archive/native/jacs/src/a2a/v1.rs#L439-L542)
   bind different extension data. Never splice their signature arrays.
   A mixed or delegated card needs a separately versioned attribution
   profile and independent verification. For a qualified mixed profile,
   sign identical canonical content and pin every required profile and key
   ID. Check the card JWS even when the binding verifies.
   A PQ-required peer rejects a stripped, damaged or substituted PQ signature.
   A publicly readable card URI cannot enforce a recipient restriction.
5. Upgrade that peer only after §11 succeeds. Publish the PQ route, switch
   the pinned policy, revoke the ES256 slot, withdraw its discovery entries
   and disable the adapter. Continue issuing PQ cards without changing the
   identity or any OAuth key. A bad PQ response must never reactivate ES256.

**Rotation, disablement and replacement.** Key slots are indexed by issuer,
publication domain, profile version, scope, exact resource, algorithm and
key ID. One key serves one binding and its closed operation set. Rotate with a new independent key, full successor snapshot and
bounded overlap. For compromise, revoke immediately and publish signed status.
A local disable denies new work first, invalidates pending operations and
withdraws capability advertisements. It does not revoke remote trust by
itself. Complete remote revocation through the remaining PQ control path and
report pending publication until confirmed. Keep tombstones and historical
public evidence. Never delete encrypted material implicitly.

Bind completion to the profile version, key, input digest, authorization
sequence, lifecycle head and host generation. Reject stale completions after
cancellation, rotation, revocation or disablement. Zeroize transient secret
owners. A replacement adapter must read the same conformance fixtures,
reject unsupported versions and obtain fresh authority for changed semantics.
Reinstallation cannot reset revocation or rollback state. Changes to a
protocol must not require an identity schema migration.

### 5.2 PQ authority, native hybrid and archival evidence

| Use | Algorithm | Authority |
| --- | --- | --- |
| Native artifacts | Hedged ML-DSA-87 (`pq2025`) by default | A key authorized for that operation |
| Native profiles supporting hybrid | Explicit `mldsa87-ecdsa-p384-sha512` | One composite key. Verify both components. |
| Scoped compatibility | ES256 or Ed25519 under §5.3 | A dedicated protocol key. No identity, rotation, recovery or native agreement authority. |
| JOSE and device approval JWS | ML-DSA-87 by default, ML-DSA-65 by explicit profile | A registered AKP key bound to one algorithm |
| Organization and hosted roots | SLH-DSA-SHA2-256s, Separated profile | Offline manifest and external key snapshot authorization |
| Personal roots | ML-DSA-87, explicit hybrid or separated SLH-DSA | O2 concerns the parameter choice for separated personal roots. |
| Evidence checkpoints | Delegated SLH-DSA-SHA2-256s | Scheduled signing, including idle heartbeats |

**Why hybrid stays (T-012).** The security goal is resistance to forging
a signature on a new message. Under [RFC 10073 §9.2.1](https://www.rfc-editor.org/rfc/rfc10073.html#section-9.2.1),
this protection requires a collision-resistant prehash and at least one
component that remains unforgeable against the attacker. It does not cover
a shared implementation failure, theft of both keys or simultaneous breaks.
P-384 alone offers no post-quantum guarantee.

**Pin the requirement before use.** At enrollment, independently pin the
required profile, trusted composite key or root, and recovery policy for
each protected operation. Record the same minimum in the signed policy.
A standalone ML-DSA signature must never suffice to replace a hybrid key,
weaken that minimum, authorize a bypass, reset a trusted head or change
the recovery authority. Require approval under the existing hybrid policy
or a separately enrolled independent recovery policy that preserves the
minimum. Apply equivalent controls to status, time and delegation where
the assurance claim relies on them. If a dependency has only ML-DSA
authority, limit the claim to the verified composite artifact.

**Enforcing v1 policy today.** For artifact verification, put only
`mldsa87-ecdsa-p384-sha512` in `VerificationPolicy.allowed_algorithms`.
`is_post_quantum()` also accepts standalone ML-DSA. For lifecycle verification,
store the authority requirement with the independently trusted anchor and
replay using `StructuralLifecycleState::genesis_with_hybrid_authority`.
Check `requires_hybrid_authority()` before trusting a replayed state. This
mode requires a composite root and composite active status keys. Recovery
authorities must be composite or SLH-DSA-SHA2-256s keys enrolled in the
trusted genesis. Later additions must be composite, including during
compromise recovery. Recovery cannot weaken the root requirement. Keep the
existing `genesis` path for histories enrolled under the original authority
policy. Neither constructor accepts a switch from a previously hybrid
binding to a weaker key for the same operation, profile and purpose.
Pin the required artifact profile separately, including during enrollment.

For native HTTP request authentication, pass the registered algorithm, key
and key ID to `verify_request_auth_header_with_trusted_key_and_algorithm_without_replay`.
Consume the verified nonce atomically before granting access. Existing callers
and request bytes are unchanged.

**Incident response.** If either component becomes suspect, identify
affected keys and artifacts, pause issuance under affected profiles, and
preserve the original signed bytes, policy and time evidence. Verify both
components even during an incident. Reject unavailable or invalid proofs.
Move to a reviewed successor under precommitted independent authority.
If that authority is unavailable, require fresh independent enrollment.
A past ML-DSA-only artifact cannot gain hybrid protection retroactively.
A separately signed receipt can document what was observed and when.

**Hybrid invariants (T-012).** Preserve `composite.rs`, existing encodings,
domain separation, component order, strict verification, key IDs, fixtures
and algorithm-specific rotation rules. The composite has its own independent
key material. Never expose either component as a standalone signer. A peer
requiring PQ JWS needs a separately authorized ML-DSA key. A manifest that
requires the composite for an operation cannot be satisfied by a standalone
component, two independent signatures or a protocol attestation. If a
protocol cannot carry the required proof, decline that operation. A peer
may separately agree to verify a native composite over the exact signed
content, protocol version, resource and freshness data. Only that agreed
verifier can claim hybrid verification. Never label the wire JWS hybrid.

**Delegation (T-051).** Keep the Separated root restricted to `IdentityRoot`.
Add `SigningPurpose::EvidenceCheckpoint` (wire `evidence_checkpoint`, also
`KeyPurpose`) and `SigningOperation::PublishEvidenceCheckpoint` in `signing.rs`.
In `lifecycle.rs` and `lifecycle/reducer.rs`, permit this SLH-DSA key in
`manifest.keys` and its rotation only under that single purpose. Require a
distinct key from root, recovery, status and authority time. Reject every other
operation for it. The root signs the manifest authorizing the key. The delegate
signs batches. External key snapshots use the separate operation in §5.3.

**Online and archival decisions (T-052).** Online verification checks the
artifact, every required signature, authority, freshness and replay policy immediately.
Return the archival state separately. Where policy requires archival
coverage, a valid online result with pending inclusion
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
Keep v1 bytes frozen. The first v2 successor carries an `UpgradeProfileV2`
event signed under the current authorized PQ or hybrid root. It binds the
last accepted v1 digest in its original domain, the next sequence and the
full v2 policy in the new domain. Resolve v1 forks before upgrading. Status
checkpoints and fork resolutions identify the version and exact digest of
each record. Never rehash a v1 record as v2. Establish independent time
authority before enabling a policy requiring it. A v1 record alone cannot
satisfy a v2 requirement. Reject downgrade, missing classes,
unknown fields and noncanonical sets. Legacy classical-only authorities cannot
bootstrap PQ trust by self-assertion. Require independent enrollment and
retain the original evidence under its original policy.

Intersect allowed algorithms with the verifier's `LifecyclePolicy`, require the
union of mandatory roles and use the stricter deadline. Empty intersections
fail. Existing artifact classes and resources can only tighten their
requirements. Reject dropped roles, weaker allowed suites, disabled
checkpoint requirements or longer delays, including on rotation and recovery.
A new, separately versioned adapter can receive fresh root authorization
only within those minima and with explicit peer policy. Adding a profile
cannot reinterpret a previous grant or reinstate a retired route. A new
name for the same operation still inherits the pinned minimum. Pin the accepted manifest digest at receipt so later
events cannot erase obligations. Apply revocations independently. For approvals
the Company also pins the enrolled device algorithm. Protocol-key grants
are separately constrained by the manifest's permitted profiles. They can
never weaken an artifact class. Never send a personal
manifest with a Company proof.

**Signature inputs (T-059).** [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)
JWS always signs the RFC 7515 signing input with `ctx = b""`, including §5.5.
A protected `typ` and a strict payload schema distinguish approvals. Native
profiles use fixed, nonempty ASCII contexts for both FIPS 204 and FIPS 205 where
applicable. Reserve `JACS/v3/` followed by exactly one registered class token
(`envelope`, `request-auth`, `approval`, `attestation`, `attestation-status`,
`checkpoint`, `manifest`). The native approval context applies only to native
approval records. Each operation fixes its domain, profile and context.
These new contexts apply only to newly versioned native profiles. Keep
existing composite inputs and standard protocol inputs unchanged.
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

### 5.3 External Key Attestation v1 for protocol keys

“External” describes the key's limited authority relative to JACS identity.
The same agent can own both keys. No external service is required to generate
a protocol key. Keep an independent snapshot and status chain per binding.
The binding is the exact tuple of issuer anchor, publication domain, adapter
profile and version, scope and canonical resource including its role. Key
rotation within that binding preserves its chain. A new profile or resource
requires a new binding. Pin the expected tuple independently, including
during migration. A new chain never supersedes an existing one by name.

**Local custody first.** An owner can authorize a local protocol key with
a pinned PQ or hybrid root before deploying v2 or a witness. Bind the exact
scope, resource, public key and expiry in a signed local grant. Require the
authoritative owner store (`StatusAuthority::LocalOwnerStore`) to check its
current head, revocations and durable tombstones on every use. Reject stale
or unavailable state. Report `local_only` and keep this grant private.
Remote peers can verify the protocol signature independently. Only a separate
published grant satisfying the snapshot, status and rollback checks below
can yield `witness_confirmed`. Never switch to local acceptance on a remote
verification failure.

Use a separate anchor, history, status location and witness namespace for
each disclosed private relationship. Otherwise keep the whole private
grant local. Never publish a directory of private relationships. Each
chain has one resource, so removing an A2A validator cannot block an
unrelated OAuth check. The host reserves each thumbprint atomically across
its slots and retains tombstones. Never disclose that internal index.

The root signs with a new `IssueExternalKeyAttestation` operation under
`KeyPurpose::IdentityRoot`. A Separated root retains that sole purpose.
Permit a current ML-DSA-87, authorized SLH-DSA or policy-approved native
hybrid root. Require both components for hybrid. Never accept a standalone
classical issuer. The signed payload includes the issuer, root ID, publication
domain, profile, sequence, predecessor and exact entries. This public A2A
example abbreviates identifiers and digests and omits the outer signature.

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
  "publicationDomain": "public-agent",
  "adapterProfile": "a2a-1.0-card-v1",
  "scope": "a2a-agent-card",
  "resource": {
    "agentCardUri": "https://agent.example/.well-known/agent-card.json"
  },
  "attestationId": "5dfd3aca-8472-4d7e-9acf-8a4ad0a41dc2",
  "sequence": 42,
  "previousDigest": "…",
  "issuedAt": "2026-12-15T00:00:00Z",
  "statusUri": "https://agent.example/.well-known/jacs/attestation-status.json",
  "entries": [{
    "jwkThumbprint": "…",
    "keyLabel": "ES256",
    "custody": "kms",
    "notBefore": "2026-12-15T00:00:00Z",
    "expiresAt": "2027-03-01T00:00:00Z"
  }]
}
```

**Entry checks.** The signed envelope binds every entry to the same tuple.
Compute `bindingId` with `identity::digest_json` over exactly the five
fields `issuer`, `publicationDomain`, `adapterProfile`, `scope` and
`resource`, using domain `JACS-PROTOCOL-KEY-BINDING-V1`. A verifier pins
the expected tuple, active profile version and permitted labels. Reject
unknown fields, wildcard matches and unlisted combinations. The generic
control path can revoke a key by pinned binding ID and thumbprint even
after the adapter has been removed. It cannot authorize artifact use.

| Scope | Required resource binding | Allowed key label under the matching profile |
| --- | --- | --- |
| `a2a-agent-card` | Exact `agentCardUri` and A2A card profile | `ML-DSA-87` or explicit `ES256` |
| `poppy-client` | Exact `clientId`, `jwksUri` and role (assertion or delegation) | `ES256` for 1.0 |
| `oauth-client` | Registered `clientId`, issuer, token endpoint and `jwksUri` | `ML-DSA-87` or explicit `ES256` under §1.3 |
| `web-bot-auth-operator` | Exact `keyDirectoryUri`, operator origin and permitted request origins | `Ed25519` or tested `ML-DSA-87` under §1.3 |

This is the initial closed set for new attestations. The versioned adapter
defines its exact resource schema and wire identifiers. Unknown profiles,
fields, roles and label combinations fail closed. Preserve existing AP2 and
VC fixtures under their original profiles until a successor has a reviewed
resource schema and verifier. Do not treat arbitrary JWKS publication as
authority to sign for another protocol.

Exclude public MCP clients from the OAuth key scope. Treat a registered OAuth
client ID as an opaque identifier. All resource URLs and `statusUri` require
public HTTPS origins pinned by verifier policy for network access.
For local-only grants use an isolated host store identified by the pinned
URI with network access disabled. Never publish or fetch a private grant
as part of public discovery.
Apply §5.4 fetch restrictions. The adapter checks the actual key type, parameters,
usage and algorithm against the signed entry and recomputes the
[RFC 7638 thumbprint](https://www.rfc-editor.org/rfc/rfc7638.html#section-3.2)
with [RFC 9964 §6](https://www.rfc-editor.org/rfc/rfc9964.html#section-6)
for AKP. The generic attestation verifier accepts a canonical, unpadded
base64url SHA-256 digest (32 decoded bytes). The relying party must verify
the key match, attestation, status and wire signature before reporting
PQ-authorized compatibility. Multiple keys may share a binding during
rotation. Each thumbprint appears once per snapshot and remains bound
to its original tuple. Refuse reuse in another slot.
Require `custody` in `hsm`, `kms`, `device-hardware`, `software` and in the verifier's
allowed set. On initial issuance or explicit renewal require
`issuedAt ≤ notBefore < expiresAt ≤ issuedAt + 90 days`. An unchanged
entry may retain an earlier start only when prior authorization is proven
and its original expiry is preserved. Require `issuedAt ≤ trustedNow` and
`notBefore ≤ trustedNow < expiresAt` at use. Future entries may be staged.

**Revocation and freshness.** Follow the lifecycle `StatusCheckpointPayload`
pattern in a separate `jacs-external-key-status-v1` payload at `statusUri`.
Sign it with the current manifest's delegated `Status` key using a new
`PublishExternalKeyStatus` operation and a distinct signing domain. Require
composite status under a hybrid authority pin. Otherwise require the PQ
algorithm authorized by the pinned policy. Bind `issuer`, `bindingId`,
`lifecycleSequence`, `lifecycleRecordDigest`, `statusSequence`, `previousDigest`,
`issuedAt`, `expiresAt`, `attestationId`, snapshot `sequence`, `attestationDigest`
and a cumulative set of `revokedThumbprints`. Bind the status signer ID,
algorithm, purpose and operation to the signature. Verify the authorized
snapshot and status signatures before using either. Require the current lifecycle
head, an exact snapshot match, and `issuedAt ≤ trustedNow < expiresAt ≤ issuedAt + 15 min`.
Reject missing or stale status and revoked entries. The delegate can revoke a key
without a root signing operation. Adding or renewing an entry requires
root authorization, including an offline ceremony for a cold root.

**Rollback protection.** Hosts pin the issuer anchor and bootstrap the heads from an
independent authenticated authority or witness. At first use, verify history or
an authenticated summary of prior scope assignments and revocations. For each
acceptance require fresh, challenge-bound confirmation of the binding ID
and latest lifecycle, snapshot and status heads from that authority. An unexpired cached response
alone cannot exclude a newer revocation. Fail closed if currency is unknown.
Core takes proofs and trusted time as inputs. Both attestation chains start at
zero with a null predecessor. Each successor increments by one and links the preceding
signed record's digest. Use `identity::digest_json` over the complete signed
record with `JACS-EXTERNAL-KEY-ATTESTATION-V1` or `JACS-EXTERNAL-KEY-STATUS-V1`
as appropriate. Use the snapshot digest for `attestationDigest`.
Persist verified sequence/digest pairs atomically per binding ID
across restarts, adapter changes and root rotations. Reject gaps, forks,
rollback and reuse of an attestation ID for different content. A new
snapshot replaces only the entries in its binding. Retain scope bindings and
revocations across snapshots. A verifier without current evidence may
report only the checks it actually completed. A policy requiring current
authorization fails closed.

**Root changes.** On `RotateRoot`, check `historical_roots` for `Retired` and authenticated
pre-retirement issuance. Honor an old snapshot only while current status still names it,
until the earlier of entry expiry and `retiredAt + 24h`. On `CompromiseRecovery` apply
`DenyAll` immediately to the compromised root, including cached snapshots. No overlap
or cached status overrides a newer revocation.

**Ownership and privacy.** The publication domains are `public-agent`,
`shared-operator` and `private`. A self-hosted agent may deliberately
publish its own scoped A2A proof. Explain the stable link it creates before
publication. A shared operator can publish its service credentials. A private
grant stays local or within a separately enrolled, isolated relationship.
Keep delegated Session keys, DPoP keys and device approvals outside
published snapshots. Never copy a personal root, public card link, shared
key history or private attestation into a per-Company approval. A personal
CIMD omits `jacs_attestation_uri` unless the link identifies only a shared,
non-correlating operator. Even without that link a single-user client ID,
domain or public JWKS can identify the person. If unlinkability is required,
use genuinely independent registrations, origins and keys or a shared
operator. Decline a deployment that cannot meet the specified privacy goal.

**Migration.** Preserve existing compatibility binding v1 readers, original
verification bytes, issuance watermarks and freshness constraints in a
separable historical profile. A v1 binding with a classical issuer remains
classical. A shared v1 key never automatically becomes several scoped grants.
Require explicit enrollment with fresh keys and withdraw old authorizations
by the old profile's rules. Keep legacy material encrypted and available
for explicit recovery. A disabled reader reports an unavailable profile.

### 5.4 Agent-protocol support

**Pure helpers and host responsibilities**

- **CIMD (T-071)** in an optional pure profile module builds and validates typed client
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
  values of at least 128 bits per user and Company identifier under
  [Poppy §5.1](https://personalagentprotocol.org/docs/1.0/spec). Bind to
  the Company identifier even when its endpoints change. A single agent
  omits the Agent ID. If present, scope it to that agent and relationship.
  Keep the mapping private and stable through key rotation and expiry.
  Reset only on explicit unlinking and re-enrollment. Isolate anonymous
  browsing identifiers from persistent sessions.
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

**Adapter profiles (T-041–T-045, B-001–B-008)**

- **A2A.** Follow the versioned card profile and canonicalization in §1.3.
  Exclude the signatures list from the signed content and preserve the JWS
  protected header. Verify the pinned algorithm, key ID, origin and exact
  card. Reject duplicate IDs, malformed headers and missing required proofs.
  Keep signature validity, identity attribution and freshness distinct.
  Never let an embedded key or a different valid signature choose policy.
- **OAuth and MCP.** Bind assertions to the registered client and exact
  audience. Keep DPoP keys separate per relationship and token binding.
  Check both authorization server and resource server behavior including
  nonce, replay and header limits. Do not publish a personal DPoP key in
  an operator JWKS. MCP stdio requires no OAuth adapter.
- **Poppy 1.0.** Use different ES256 keys from `jwks_uri` for assertions
  and delegations. Issue a dedicated ES256 Session key per pairwise User
  ID and Company. Delegations expire within 24 hours. Keep delegated keys
  local to the device or its authorized host and separate from DPoP. This
  client omits the recommended blind path in §10.7. Disclose that the signer
  can see the Company and require a deployment decision accepting that
  visibility. Decline use when blindness is required. A Company requiring
  PS384 verification must satisfy that obligation outside JACS. Neither
  approval evidence nor token endpoint metadata changes the Session algorithm.
- **Web Bot Auth.** For the [Cloudflare profile](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/),
  each key signs its own directory proof as well as its authorized
  requests. Bind both operations to one scoped grant and check their
  distinct tags, covered components and origins. Require one valid
  directory signature per listed key during overlap. A different key's
  proof is insufficient. Map Ed25519 to HTTP `ed25519`. For the gated C2SP path
  sign the RFC 9421 signature base with pure ML-DSA, empty context and the
  exact HTTP algorithm identifier. Test intermediaries with real headers.
  Never reuse a JOSE or identity key for raw HTTP signing.

A protocol may need its own serialization and signer. Keep named operations
and authorization checks at the boundary. Keep provider credentials, network
clients, hosted services and proprietary integrations outside core.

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
  the R1 codes first so a specific warning survives conversion to `valid: false`.
- **WASM, mobile and native bindings (T-030, T-031, T-044)** expose typed errors to the
  caller. WASM keeps handle counters in memory via `metrics()`. The embedding app controls
  logging and export.
- **Hosted services, adapters and native deployments with `otlp-metrics`** can export the
  counters and gauges below. The host monitors freshness even when no requests arrive.

| Event | Metric | Operator action |
| --- | --- | --- |
| `profile_rejected` | `jacs_profile_rejected_total{alg,surface,reason}` | Investigate forbidden algorithms, inactive profiles, scope violations and suspected downgrades. |
| `protocol_key_used` | `jacs_protocol_key_used_total{profile,assurance}` | Check remaining compatibility use before retirement. Separate classical, PQ-authorized classical, direct PQ and hybrid results. |
| `external_key_attestation_expiring` | `jacs_external_key_attestation_expiry_seconds{scope}` | Rotate when the shortest remaining lifetime falls below seven days. |
| `external_key_attestation_invalid` (ERROR) | `jacs_external_key_attestation_invalid_total{reason}` | Investigate invalid or revoked entries, rollback or missing fresh signed status immediately. Enforce the 15-minute maximum age. |
| `evidence_checkpoint_stale` (ERROR) | `jacs_evidence_checkpoint_age_seconds` | Check the delegated signer when a checkpoint or idle heartbeat misses its deadline (at most 24 hours). |
| `algorithm_set_violation` (ERROR) | `jacs_algorithm_set_violation_total{class}` | Investigate a missing required signature or overdue archival inclusion proof immediately. |
| `privacy_lint_rejected` | `jacs_privacy_lint_rejected_total` | Block the export and inspect the producer for S5 violations. |
| `approval_verification_failed` | `jacs_approval_verification_failed_total{reason}` | Investigate repeated failures, especially challenge reuse. |

Derive `alg`, `profile`, `assurance` and `reason` from bounded enums. Map
unknown input to a single fixed value. Limit `surface` to `parse`, `schema`,
`verify`, `sign`, `keyload` or `provision`. Use the profile enums for
`scope` and `class` and fixed reason codes for each verifier. T-052, T-053, T-070, T-073 and
T-076 supply the corresponding outcomes. A differential mismatch fails CI (T-055, T-056).

## 7. Buy/build

| Need | Choice and scope | Smallest owned alternative |
| --- | --- | --- |
| Hosted operational signing (T-058) | Evaluate [AWS KMS ML-DSA](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html) with `ML_DSA_87`, `GetPublicKey` and `Sign(EXTERNAL_MU)`. Verify results locally. | Keep the software key in the existing encrypted envelope. |
| Hosted identity root (T-050) | Use an offline SLH-DSA-SHA2-256s ceremony. Require demonstrated FIPS 205 support for any signing HSM. | An offline software signer can unwrap an encrypted key. The host then holds plaintext key material during signing. |
| Checkpoint signing (T-051, T-052) | Provision a separate delegated SLH-DSA signer available for scheduled heartbeats. Keep the root offline. | Isolate a software signer with the same in-memory exposure as above. |
| Independent checks (T-055, T-056) | Cross-verify test vectors in both directions with [libcrux-ml-dsa](https://docs.rs/libcrux-ml-dsa/) as a dev-dependency and [OpenSSL 3.5 SLH-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/) in a separate CI process. Retain ACVP vectors, license, advisory and dependency checks. | Own the fixture harness only. Keep both implementations out of production. |
| Poppy client (B-003) | Evaluate a TypeScript SDK outside core for discovery, sessions and DPoP. Expose T-070 verification through `jacs-wasm`. | Implement a replaceable host adapter with the same conformance suite. |
| RSA-only protocol operations | Unsupported by JACS. Decline profiles requiring RSA. | A separate relying party can meet its own requirements independently. No runtime delegation through JACS. |

## 8. Rollout

1. Record the proposed policy and unreleased changes (T-001–T-003). Inventory
   consumers and retained verification evidence (T-090). Resolve O1, plan O2
   measurements and identify owners for the initial adapters (O4).
2. Freeze current positive and negative vectors. Add the RSA guard, capability
   classifier and conformance harness before changing dispatch. Keep current
   public signatures and versioned fixtures. Test the smallest build early.
3. Introduce local grants and owner-store revocation alongside v1. Establish
   delegation, status and witnesses before accepting published grants.
   T-059 precedes the v2 cutover in T-053. Land public wrappers and their
   contract tests with each
   change. Guard remaining exhaustive matches before making dependencies
   optional. Keep every intermediate PR buildable.
4. Ship direct PQ A2A and explicit ES256 side by side. Migrate one peer
   at a time through §11. A profile requires its verification, privacy and
   operational checks. Keep unqualified profiles unavailable. Rollback can
   restore a compatible binary, never a revoked key, an older policy head
   or a silent classical fallback.
5. Verify exact candidates in release-catalog order, respect held crates
   and complete T-091 before tagging. Keep 0.17.0 evidence and notes intact.
   A disabled adapter must have a tested recovery and historical verification path.

## 9. Tasks

The IDs retain continuity with the earlier review. Their descriptions below
replace the previous ECC removal plan. P0 gates 0.18.0. A P1 task gates
any feature that depends on it. P2 may follow. B-tasks cover adapters and
host qualification. See §0.1 for changes already in source.

### 9.1 Policy (P0)

- **T-001** Record the RSA boundary, PQ default, hybrid guarantees,
  scoped compatibility, historical verification and O1 in `SECURITY.md`
  and `SECURITY_AUDIT.md`.
- **T-002** On approval, update `AGENTS.md` for the new development target.
  Document which layers may depend on shared primitives and which must be
  removable. Preserve the released version's behavior.
- **T-003** Add an unreleased 0.18.0 entry to `CHANGELOG.md`. Describe
  actual changes, migration and rollback as they land. Keep 0.17.0 sealed.

### 9.2 Core policy and compatibility boundaries (P0)

Paths here are relative to `jacs-core`. Start with additive checks.
Introduce optional features with their dependency declarations, public
re-exports, match arms, consumer forwarding and tests in the same PR.

- **T-010** Add the R1 classifier and stable typed codes in
  `src/{identity,sign,errors}.rs`. Cover known aliases, removed RSA spellings,
  unknown names, disabled profiles and unauthorized uses before dispatch.
- **T-011** Separate identity creation from compatibility provisioning in
  `agent.rs`, `material.rs`, `sign.rs` and `lib.rs`. Preserve wire tokens and
  read paths. Pin the operations that a key may perform. Never infer
  authority from `is_post_quantum` or the presence of an enum variant.
- **T-012** Keep `composite.rs`, its public API, Cargo package entries,
  `tests/composite_rfc10073.rs` and `tests/fixtures/rfc10073-*.json`. Reject
  either invalid component, reordered inputs, substitution and split use.
  Simulate a compromised ML-DSA signer by presenting otherwise valid
  ML-DSA-only replacements for the pinned hybrid key, policy and recovery
  authority. Reject them all and test the independent recovery path.
  Repeat with the classical component alone.
- **T-013** Extend `signing.rs`, `lifecycle.rs` and `lifecycle/reducer.rs`
  with §5.1 scope checks. Preserve cold-root and composite rotation rules.
  Preserve the ES256 A2A/export guard and restrict new Ed25519 protocol
  grants to named purposes. Prevent either from authorizing a JACS root.
- **T-014** Give `envelope.rs`, `rotation.rs` and `recovery.rs` independent
  slot identities. Reject invalid, stale or disabled imports before writes.
  Bind external completion to the exact staged operation.
- **T-015** In `verify.rs`, `verification.rs` and `verification_registry.rs`
  return distinct outcomes for signature, attribution, freshness and
  archival proof. Check every required role. Never try a weaker verifier.
- **T-016** Keep `dns_pubkey.rs` root discovery separate from adapter keys.
  Preserve supported encodings. Exercise both inline SLH-DSA sizes and the
  DNS length limit with a genesis digest.
- **T-017** Keep `request_auth.rs` profile mappings distinct from protocol
  keys. Test existing `ring-Ed25519` evidence explicitly. Any transition
  of a live caller requires T-090 first.
- **T-018** Preserve `agreements.rs` and `agreements/v3.rs` role and
  key-ID rules. A wire grant cannot sign a native agreement. Test old
  agreement fixtures against their original policies.
- **T-019** Keep `human_approval.rs` free of WebAuthn dependencies. Bind
  new device approvals to their enrolled algorithm. Coordinate O1 and T-046.
- **T-020** Preserve v1 schemas, embedded mappings, `schema.rs`, package
  includes, native schema copies and existing canonicalization. Add versioned
  grant/status schemas. Test aliases without rewriting signed bytes and reject
  RSA across config, identity, agreement and protocol inputs.
- **T-021** Isolate `p384` for the composite and `p256` and `ed25519-dalek`
  for their explicit compatibility or historical profiles. Keep verification
  independent from protocol issuance. Update affected locks, manifests
  and `THIRD-PARTY-NOTICES` together.
- **T-022** Keep `tests/sign_ed25519.rs` and other compatibility fixtures.
  Add a downstream consumer for each feature combination, including an
  adapter-free consumer and one with historical verification only.

### 9.3 Platform crates and dependency checks (P0)

- **T-030** Update WASM handles, workers, TypeScript declarations and
  imports. Run the Vite smoke app with direct PQ, native hybrid and one
  disabled compatibility profile. Test storage after disablement.
- **T-031** Keep `MobileAlgorithm` stable for persisted data. Separate the
  ES256 `PlatformSigner`, DER validation and direct `p256` dependency from
  the wrapping vaults in `JacsKeychain.swift`, `JacsKeystore.kt` and
  `JacsBiometricVault.{swift,kt}`. Preserve low-S checks. Exercise UniFFI,
  biometric cancellation, stale callbacks, DER, provisioning and vault tests
  with and without compatibility. A wrapped PQ key remains a software key.
- **T-032** Separate CLI identity selection from adapter selection. Add
  named operations to inspect capabilities, provision, rotate, revoke,
  disable and export public evidence. Keep help, contracts and
  `tests/fixtures/composite_public_verification.json` aligned. Preserve R1
  errors through `verify_with_key`.
- **T-033** Align MCP `src/{contract,server}.rs`, tool schemas, README and
  tests with the enabled verification surface. No provisioning tools in
  verify-only mode. Exercise stderr logging and protocol-only stdout.
- **T-034** Keep `scripts/smoke/{verify_ap2_jws,verify_di_vc}.mjs` for
  enabled exporters. Add absent-profile and wrong-resource tests. Ensure
  optional profiles cannot pull native packages into portable builds.
- **T-035** Keep `scripts/check_workspace_boundary.py` and
  `scripts/check-security-exceptions.py` in `make check`. Deny the `rsa`
  package and every edge to it in both `Cargo.lock` and
  `tools/jacs-mobile-bindgen/Cargo.lock`. Add a resolved graph check for
  `jacs-core` alone and via each consumer, including target-specific,
  build, dev and optional dependencies. Test default, minimal, single
  profiles, supported unions and all features. Forbid RSA-capable crypto
  backends such as `ring`, `aws-lc-rs` or OpenSSL in core even if no package
  is named `rsa`. Review provider features and APIs as well as package names.
  Run independent verification tools outside that graph. Add failing
  fixtures for renamed edges, transitive providers and RSA-only input.
  No portable TLS exception. Keep implicit HTTP and file resolution off.
  Use the native host's policy-controlled retriever for permitted external
  resources. Inspect the resolved subtree rooted at
  `jacs-core` within the actual native build after Cargo feature unification.
  Reproduce from `archive/native` using
  `cargo tree --locked -p jacs --all-features -e normal,build --no-dedupe`.
  Confirm the HTTP resolver and its TLS providers are absent from that
  subtree. Native transport and held SurrealDB graphs retain their own
  reviewed policies and deadlines outside core.

### 9.4 Native archive (P0)

Paths here are relative to `archive/native`. Preserve source and licenses.
Keep both compatibility package names and the `jacs-compat` binary.

- **T-040** Keep `jacs/src/crypt` aligned with R1 and `is_rsa_algorithm`.
  Audit dispatch in creation, import, rotation, signing and verification.
  Preserve the native composite and legacy verification paths. Make
  classic protocol signing available only to explicitly authorized profiles.
- **T-041** Split `jacs/src/compatibility/{binding,exports}.rs` and
  `keystore/compat.rs` behind explicit features. Today the compatibility
  module is unconditional. Preserve the old encrypted ecosystem slot and
  watermark. Never overwrite it, fan it out to new scopes or silently
  reissue it. Exercise crash recovery and signed revocation on separate slots.
- **T-042** Keep direct `a2a::v1::export_agent_card` independent of
  `export_agent_card_es256`. Preserve explicit `a2aAlgorithm`, `a2a_algorithm`
  and `--a2a-algorithm` selection with typed unavailable errors. Do not use
  the legacy `a2a/keys.rs::create_jwk_keys` dual-key helper to provision
  grants. Require an opaque handle and the correct JWS verification path.
  Retain v1 A2A freshness and rollback checks wherever applicable.
- **T-043** Isolate DID, `did:wba`, AP2 and VC exporters. Keep public
  verification, key discovery and request signing distinct. Preserve the
  existing refusal of unsupported request-proof algorithms. Test removal
  of each exporter without affecting the others.
- **T-044** Update `jacs-cli-compat` key and JWKS commands,
  `jacs-mcp-compat` in `jacs-mcp/src/tools/key.rs` and contract fixtures
  including `jacs-cli/contract/cli_commands.json` and
  `jacs-mcp/contract/jacs-mcp-contract.json`. Verify `binding-core`, Node,
  Python, Go and `jacsgo` parity fixtures. Preserve old method names where
  possible and fail explicitly when a profile is disabled.
- **T-045** Keep the two `examples/a2a_v1_sdk` paths and both A2A
  quickstarts. Add the peer upgrade and adapter removal exercise from §5.1
  with pinned SDKs. Report the exact checks performed for each peer.
- **T-046** Resolve O1 before changing native human approval. Keep
  ceremonies and platform dependencies outside core. If retaining native
  assertion verification, require opt-in, PQ authority, no RSA and
  feature-on/off tests. Keep the existing rejection fixtures.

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
  issuance, typed verification and verify-only `jacs-wasm` APIs for hosts.
  Exercise independent and hosted ownership, stale status, rollback, scope
  reassignment, wrong origins, overlap, compromise and §6 lifecycle alerts.
  Verify independent chain heads for different resources and private
  audiences. Disable one profile while revoking its keys and verifying another.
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

### 9.7 Adapter qualification and external integration

- **B-001** Implement the ES256 Personal Agent client profile in an optional
  host adapter. Test assertions, delegations, Session JWTs, separate DPoP
  bindings, visibility disclosure and T-070. Keep HAI service code external.
- **B-002** Exercise Web Bot Auth directory and request verification with
  Ed25519. Test a separate C2SP ML-DSA profile against a cooperating peer.
  Check key identifiers, signature base and header limits. Reject any
  directory entry missing its own proof in the Cloudflare profile.
- **B-003** Evaluate the Poppy SDK against the same fixtures as an owned
  client. Verify the adapter can be replaced without changing the vault.
- **B-004** Prove the RSA boundary with PS384-only, blind-signing and
  mixed-key negative cases. Refuse before contacting any signer.
- **B-005** Exercise the pinned Poppy client against independent test
  implementations. Distinguish client support from Company obligations.
- **B-006** Document optional operator registration and key directory
  deployment separately. A hosted registration service is never required
  to create an individual JACS identity or a local compatibility key.
- **B-007** Run the A2A two-peer test, including tampering, a missing PQ
  proof, individual ownership, a disabled ES256 adapter and a successful
  upgrade without identity rotation.
- **B-008** Test OAuth client assertions and DPoP with independent
  capability settings. Include mixed JWKS failures, public MCP clients,
  token binding, header limits and the retirement procedure in §11.

### 9.8 Coordination (P0)

- **T-090** Coordinate `haiai` pins and HAI API request-auth readiness before
  T-017. Test against the proposed source in the sibling repositories. Update
  published dependency pins only once the corresponding packages exist.
- **T-091** Update `README.md`, package guides, both A2A quickstarts and
  `docs/{identity-standards,PQ_CRYPTO_MIGRATION,P2_ES256_SMOKE,key-discovery,release-status,libraries}.md`
  plus the book alongside implemented support. Document peer versions,
  custody, limitations, opt-in steps, recovery and remaining classical
  dependencies. Published versions through 0.17.0 may still accept classical
  signatures. Preserve historical verification records and the 0.17.0
  composite documentation.

## 10. Test plan

Run the affected gates for each change. Qualify new profiles before rollout.

- Run focused tests, format touched Rust files, then run `make check` and
  `cargo test --locked --workspace`. Exercise native and portable builds
  independently. Inspect installed artifacts, resolved features and SBOMs.
  Run T-035 before accepting a new provider.
- Exercise PQ defaults, every supported R1 alias, historical fixtures,
  both-invalid and single-invalid composite components, missing providers
  and RSA rejection through CLI, MCP, WASM, mobile and native bindings.
  Confirm no unintended signer calls or writes. Check §6 at host boundaries.
- Drive §5.1 end to end. Provision two protocol keys on one agent, prove
  distinct public material, reject swaps across roles, origins and issuers,
  rotate one during a pending signature, revoke it and disable its adapter.
  Confirm unchanged identity, native hybrid verification, live unrelated
  keys and historical read access. Rebuild without the adapter, reinstall
  it and prove old grants and callbacks cannot regain authority.
- Exercise direct PQ, authorized classical and unassisted classical verification
  separately. A fixture with a valid key attestation and a bad artifact must
  fail. A valid classical proof cannot mask a missing PQ proof. Run standard
  JWS and HTTP vectors, mismatched inputs, SDK discovery and message exchange.
- Test §§5.2–5.5 under stale status, witness loss, split views, clock skew,
  simultaneous challenge reuse, malicious discovery, cross-Company disclosure
  and deliberate public discovery by an individual. Run the independent
  verifier and fuzz checks in §9.5.
- Before release run applicable browser and mobile gates, `make audit-jacs`,
  scoped all-feature `cargo deny`, exact candidate packaging, SBOM and
  provenance checks. Account for every advisory against the existing
  time-bounded policy. Preserve the release holds.

## 11. Tracking interoperability and retiring an adapter

For each peer and operation, record the specification revision, SDK/library
and runtime versions, discovery and key formats, accepted algorithms, input
and header limits, last successful test, fixture location, owner and review
date. Treat untested combinations as unavailable. Recheck on peer or SDK
upgrades and before each release. Do not infer a migration deadline from
the existence of a standard.

1. **Qualify.** Use a separate test key. Verify a real peer's positive
   exchange and rejection of tampering, wrong key, wrong resource and missing
   mandatory signatures. Test intermediary limits and unrelated old clients.
2. **Promote.** Publish the new PQ capability independently. Confirm its
   resolution from outside the service and pin the new minimum. Retain
   a classical path only for other explicitly approved peer profiles.
3. **Retire.** Confirm known consumers have migrated. Stop issuance, revoke
   obsolete keys and verify signed status, cache expiry and discovery
   withdrawal. Preserve historical readers and encrypted recovery evidence.
   Demonstrate a build without the adapter and rerun the other protocols.
4. **Report gaps upstream.** For A2A, supply reproducible SDK fixtures.
   For Web Bot Auth, document AKP discovery, key ID and size results. For
   Poppy, propose independent algorithm negotiation for assertions,
   delegations and sessions, plus a privacy-preserving alternative to RSA
   blind signing. These proposals require agreement from the protocol maintainers.

## 12. Risks and open questions

**Resolved direction**

- **O3 — Release.** Target 0.18.0. The verified 0.17.0 release is immutable.
- **Compatibility.** Preserve native hybrid, require PQ authority for new
  protocol grants and allow independently owned keys. RSA is excluded
  under every core feature combination.

**Open questions**

- **O1 — WebAuthn.** Retain opt-in assertion verification at the native
  boundary under PQ authority, move it to an external provider or retire
  it. Prefer verification only, with ceremonies outside core (T-046).
- **O2 — Personal roots.** Compare SLH-DSA 128s and 256s after mobile and
  WASM measurement. Evaluate latency, memory and signature sizes before
  choosing the personal default. Preserve legitimate existing roots.
- **O4 — Adapter ownership.** Assign maintainers, packaging and release
  criteria per adapter. Keep proprietary integrations outside this
  repository. The public interfaces and qualification fixtures must
  support independent implementations.

**Risks**

- **False assurance.** Distinguish the signed artifact, the key grant,
  their freshness and the verifier's enforced minimum in every result.
- **Correlation.** A public A2A identity is linkable by design. Keep
  personal approvals and per-Company deployments isolated (§5.3).
- **Availability.** Fresh grant confirmation and archival witnesses have
  separate availability requirements. A missing witness must not yield
  a stronger result or trigger a downgrade.
- **Custody and complexity.** Use independent handles, bounded slot
  counts, zeroization, explicit cleanup and recovery tests. A software
  PQ key enters memory during signing. Never claim native hardware PQ
  signing solely from hardware wrapping.
- **Lattice risk.** Preserve explicit native hybrid and independent
  SLH-DSA evidence (§5.2). A checkpoint cannot repair a forged live action.

## 13. References

Protocol research and versioned implementation evidence appear alongside
the decisions in §§1.2–1.3. Additional references for implementation follow.

- [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) and
  [FIPS 205, SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [JWS signing input, RFC 7515](https://www.rfc-editor.org/rfc/rfc7515#section-5)
- [JWK thumbprints, RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)
- [HTTP Message Signatures, RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)
- [OAuth Client ID Metadata Document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/)
- [Poppy Operations extension](https://personalagentprotocol.org/docs/1.0/extensions/operations)
- [AWS KMS asymmetric key specs](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html)
- [libcrux](https://github.com/cryspen/libcrux)
- [Descope Envoy and Poppy SDK](https://www.descope.com/blog/post/envoy)
