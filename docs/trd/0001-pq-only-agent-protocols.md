# TRD-0001: PQ-only JACS and agent-protocol compatibility

| | |
| --- | --- |
| Status | Proposed |
| Date | 2026-12-09 |
| Target | 0.17.0 (unreleased) or the next minor if 0.17.0 ships first |
| Owner | JACS maintainers (HAI.AI) |
| Supersedes | ES256 "explicit compatibility" policy in `AGENTS.md`; compatibility binding v1 |

## 0. Summary

JACS becomes **post-quantum only**. We remove Ed25519, ES256/P-256 and the RFC 10073
ML-DSA-87 + ECDSA-P384 composite from every first-party signing, verification, key-intake,
rotation, schema, export and binding surface. RSA stays removed (2026-12-02). There are no
known production users, so this is a clean removal with no migration path.

Agent protocols that mandate classical signatures (Personal Agent Protocol / Poppy, Web Bot
Auth, OAuth `private_key_jwt`) are supported **outside** JACS by a separate *classical bridge*.
JACS anchors the bridge's keys with PQ-signed **External Key Attestations** and never parses
or uses a classical key.

Without ECC, JACS hedges against lattice risk with **hash-based SLH-DSA**: SLH-DSA cold roots
by default for organization and hosted identities, and SLH-DSA-signed **evidence
checkpoints** over long-lived artifacts.

JACS ships the crypto-free and PQ parts of agent-protocol support:

- CIMD builder and validator
- pairwise identifiers
- a privacy lint for per-Company artifacts
- ML-DSA-65 JOSE for interop
- a PQ **signed-approval evidence** format, meant for a Poppy extension

Section 9 lists atomic, individually revertible tasks. Each lands as its own PR.

## 1. Context

### 1.1 Current state (0.17.0 RC, `main` at 8b05fa4)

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

- **Quantum exposure.** A cryptographically relevant quantum computer breaks P-256 and Ed25519
  no later than RSA. Keeping ES256 while banning RSA was an attack-surface policy, not a PQ
  policy. NIST IR 8547 deprecates RSA and ECC after 2030 and disallows them after 2035. The
  NSA/CISA/ONCD advisory of 2026-12-02 urges an immediate PQ transition.
- **The composite doesn't hedge the current risk.** Anthropic's 2026-11-30 lattice papers
  describe a theoretical quantum attack on the structured lattices under ML-KEM/ML-DSA. It is
  stated to be impractical at standardized parameters, but it lowers long-term confidence in
  structured lattices. A quantum adversary also breaks the composite's ECDSA half. Only
  hash-based SLH-DSA hedges that scenario.
- **No users yet,** so removal costs nothing in migration.

### 1.3 Agent-protocol landscape (December 2026)

- **Poppy (Personal Agent Protocol) 1.0**, 2026-11-14, Apache 2.0, from Sierra and Meta:
  - Session JWTs MUST be ES256 (spec §5.2).
  - Client assertions and delegations use ES256 or PS384, and Companies MUST accept both
    (§4.1, §5.2).
  - Blind signing via RFC 9474 is a SHOULD (§10.7).
  - `client_id` is a CIMD URL (§4.1).
  - Operations-extension approvals are the agent's statement only. The spec invites a future
    signed user approval (Operations §8.1), and signed approvals top the roadmap.
  - The protocol defines no PQ algorithms.
- **CIMD**: MCP's 2026-07-28 authorization spec deprecates Dynamic Client Registration in
  favor of Client ID Metadata Documents.
- **Web Bot Auth** (RFC 9421 profile; IETF WG adoption 2026-09-01): operator request
  signatures, verified by major CDNs and WAFs.
- **WorkOS Agent Auth / auth.md**: accepts agents through CIMD, `private_key_jwt`, DPoP, Web
  Bot Auth and `poppy.json`. auth.md relies on ID-JAGs from trusted providers. It is out of
  scope here.
- **PQ JOSE**: RFC 9964 (May 2026) standardizes ML-DSA in JOSE/COSE (AKP keys). Composite JOSE
  algorithms are still a draft (`draft-ietf-jose-pq-composite-sigs`).

## 2. Decisions

- **D1 – PQ-only JACS.** Remove Ed25519, ES256/P-256 and the RFC 10073 composite from all
  first-party surfaces in the portable workspace and `archive/native`, using the 2026-12-02
  RSA removal as the pattern. Classical inputs are rejected with an explicit *removed
  algorithm* error. We never fall back.
- **D2 – Classical bridge outside this repository.**
  - Classical keys and wire formats live in a separate component, not a dependency of the
    JACS portable workspace (per `AGENTS.md`, HAI application code stays out of this repo).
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
  - JACS: CIMD (JSON, no keys), pairwise identifiers, privacy lint, ML-DSA JOSE (87 and 65),
    signed-approval evidence and verify-only APIs.
  - Bridge: everything that needs a classical key.
- **D5 – Signed approvals are evidence, not authority.**
  - Device-key registration must go through a channel the agent doesn't control, with
    platform attestation.
  - Proofs travel in bodies or by reference, not in large headers.
  - The format doesn't claim honest display.
- **D6 – RSA stays out of JACS.** If Poppy blind signing is ever needed, it lives only in the
  bridge.

## 3. Goals and non-goals

**Goals**

- G1. No classical (EC or RSA) signature algorithm in any JACS-originated key, signature,
  schema enum or export.
- G2. A hash-based hedge for roots and long-lived evidence.
- G3. A safe, privacy-preserving interface between JACS identity and classical agent
  protocols (Poppy, Web Bot Auth, OAuth), without JACS touching classical keys.
- G4. A PQ signed-approval evidence format that Companies can verify with a small library.
- G5. Higher implementation assurance for ML-DSA/SLH-DSA.

**Non-goals**

- Implementing the classical bridge in this repository (tracked as B-tasks, §9.7).
- auth.md / ID-JAG issuance.
- Removing ECC or RSA from external boundaries JACS doesn't control: TLS (rustls), DNSSEC
  validation, and platform attestation services. These stay documented as deprecated
  external boundaries.
- PQ hardware signing on mobile. Secure Enclave and StrongBox don't sign ML-DSA; PQ keys stay
  software keys wrapped by hardware-protected secrets (current default).

## 4. Requirements

### 4.1 Functional

- **R1.** `canonical_algorithm` and every parser accept only `pq2025` and
  `slh-dsa-sha2-{128s,256s}`. `ed25519`, `ring-Ed25519`, `es256`, `ES256` and every
  composite spelling return `UnsupportedAlgorithm` with the reason "removed: classical
  algorithm".
- **R2.** Schemas list PQ algorithms only (agent, signature, config, agreement v2/v3 key-id
  patterns and enums).
- **R3.** CLI `--algorithm`, the MCP contract, the WASM/TS API and the mobile
  `MobileAlgorithm` expose PQ algorithms only.
- **R4.** External Key Attestation v1 can be issued and verified in `jacs-core`. Each entry
  has one scope, a custody class and a mandatory expiry. JACS validates thumbprint *format*
  only and never parses classical key material.
- **R5.** The CIMD builder/validator enforces Poppy §4.1 rules and an MCP public-client
  profile.
- **R6.** Signed-approval evidence v1 can be created, signed (ML-DSA) and verified, with
  verify-only exposure in WASM and native bindings.
- **R7.** ML-DSA-65 JWS sign/verify (RFC 9964 AKP) exists for interop; ML-DSA-87 remains the
  default.

### 4.2 Security

- **S1.** No downgrade: a PQ verification error never triggers any other path.
- **S2.** SLH-DSA cold roots by default for organization/hosted identities. SLH-DSA
  checkpoints cover agreements, approvals and evidence logs.
- **S3.** Required algorithm sets are committed in the root-signed manifest. Verifiers reject
  artifacts missing a required signature or checkpoint inclusion.
- **S4.** Distinct domain separation per artifact class for ML-DSA, compatible with external
  signers.
- **S5.** No per-Company artifact contains `jacsId`, `did:wba`, `publicKeyHash`, root or
  attestation thumbprints, or reused references.
- **S6.** Assurance:
  - an ML-DSA backend abstraction with differential testing against an independent
    implementation
  - ACVP vectors
  - fuzzing of parsers
  - an external audit before 1.0
- **S7.** Hedged signing everywhere. SLH-DSA deterministic mode is for tests only.
- **S8.** The portable workspace lockfiles contain no first-party ECC or RSA signature crates.
  CI enforces this.

## 5. Design

### 5.1 Removing ECC

Follow the 2026-12-02 RSA pattern. Inventory (case-insensitive hits on ECC terms): 56 files
in `jacs-core`, 21 in `jacs-wasm`, 16 in `jacs-mobile`, 6 in `jacs-mcp`, 5 in `jacs-cli`, 3 in
`scripts`, and about 500 in `archive/native` (bindings and examples included).

| Area | Change |
| --- | --- |
| `jacs-core/src/sign.rs` | Drop the `SigningAlgorithm::{Ed25519, Es256, CompositeMldsa87P384}` variants, `Ed25519DalekSigner` and `P256Signer`; update `as_str`/parse/`is_post_quantum`. |
| `jacs-core/src/composite.rs` | Delete with `tests/composite_rfc10073.rs` and `tests/fixtures/rfc10073-*.json`. |
| `jacs-core/src/identity.rs` | `canonical_algorithm` per R1. |
| `jacs-core/src/lifecycle.rs`, `lifecycle/reducer.rs` | Remove ES256 purpose rules and the hybrid-stays-hybrid rule; add the algorithm-set commitment (T-053). |
| `jacs-core/src/{agent,material,envelope,rotation,recovery,verify,verification,verification_registry}.rs` | Remove classical branches; registry rejects classical with an explicit reason. |
| `jacs-core/src/dns_pubkey.rs` | Inline records for SLH-DSA only. |
| `jacs-core/src/request_auth.rs` | Remove the `ring-Ed25519` mapping (coordinate T-090). |
| `jacs-core/src/agreements/v3.rs` + schemas | PQ-only key-id patterns and algorithm enums. |
| `jacs-core/schemas/...` | agent, signature, config, agreement v2/v3 enums; retire `compatibility-key-binding/v1` and `compatibility/ap2-mandate/v1`. |
| `jacs-core/Cargo.toml` | Remove `ed25519-dalek`, `p256`, `p384`; refresh `THIRD-PARTY-NOTICES`. |
| `jacs-wasm` | Algorithm enum, TS types, errors, tests, `examples/vite-smoke`. |
| `jacs-mobile` | `MobileAlgorithm` PQ-only; remove the hardware ES256 `PlatformSigner` paths (iOS `JacsKeychain.swift`, Android `JacsKeystore.kt`, `tests/android/DerEncodingSmoke.kt`); keep the biometric vault for PQ keys; update the custody table in the README. |
| `jacs-cli` | `Algorithm` enum, `tests/fixtures/composite_public_verification.json`, README. |
| `jacs-mcp` | `src/contract.rs`, `contract/jacs-mcp-contract.json`, tests, README. |
| `scripts` | Retire `smoke/verify_ap2_jws.mjs` and `smoke/verify_di_vc.mjs` (move to the bridge); extend `check-security-exceptions.py` (S8). |
| `archive/native` | Add an `is_classical_algorithm` guard beside `is_rsa_algorithm`. Disable the `compatibility` exports (binding, JWKS, AP2, VC) and the ES256 A2A/W3C paths at runtime. Update bindings and parity fixtures (`binding-core/tests/fixtures/*.json`). Per `archive/native/AGENTS.md`, keep the archive and its licenses; don't delete it wholesale. |
| Docs | `README.md`, `SECURITY.md`, `SECURITY_AUDIT.md`, `docs/identity-standards.md`, `docs/PQ_CRYPTO_MIGRATION.md`, `A2A_QUICKSTART.md`, `docs/libraries.md`, `CHANGELOG.md` (rewrite the unreleased 0.17.0 headline), `AGENTS.md`. |

**Interop consequences we accept:**

- Stock A2A SDKs without ML-DSA (for example, a PyJWT-based Python SDK) can't verify JACS
  cards directly; they go through the bridge or not at all.
- AP2 merchant mandates and Agreement-as-VC (`ecdsa-jcs-2019`) exports leave JACS.

### 5.2 PQ profile after removal

| Use | Algorithm | Notes |
| --- | --- | --- |
| Operational documents, requests, agreements | ML-DSA-87 (`pq2025`), hedged | Default; unchanged. |
| JOSE interop | ML-DSA-87; ML-DSA-65 added | RFC 9964 AKP. ML-DSA-65 for size-constrained verifiers only. |
| Identity roots (organization/hosted) | SLH-DSA-SHA2-256s, Separated profile | Root signs manifests, attestations and checkpoints only. |
| Identity roots (personal, optional) | SLH-DSA-SHA2-128s | See open question O2. |
| Evidence checkpoints | SLH-DSA (cold purpose `evidence_checkpoint`) | Merkle root over evidence digests. |

- **Evidence checkpoints (T-051, T-052).** A checkpoint document commits to a Merkle root over
  the digests of evidence artifacts (approvals, agreements, ledger entries) added since the
  previous checkpoint. It includes the previous checkpoint digest, a sequence number and a
  JACS time. It is signed with an SLH-DSA `evidence_checkpoint` key. Verifiers check the
  artifact's ML-DSA signature, its inclusion proof, and the checkpoint's SLH-DSA signature.
  Cost is one SLH-DSA signature per checkpoint, not per document.
- **Algorithm-set commitment (T-053).** The root-signed manifest declares, per artifact class,
  which signatures are required (for example `approval: [pq2025, checkpoint<=24h]`).
  Verifiers enforce it, so a co-signature or checkpoint can't be stripped.
- **Domain separation (T-059).** Profile v3 gives each artifact class (envelope, JWS, request
  auth, approval, attestation, checkpoint) its own FIPS 204 context string. Today envelopes
  and JWS both use an empty context. External signers compute μ with the context included
  (AWS KMS `EXTERNAL_MU`); confirm with a known-answer test before switching.
- **External signers (T-058).** Use a prepare/complete flow over `DetachedSigner`: JACS
  computes the FIPS 204 μ (or the SLH-DSA input), an external signer (AWS KMS `ML_DSA_87`, an
  HSM) signs, and JACS completes and self-verifies. AWS KMS keeps ML-DSA keys in FIPS 140-3
  Level 3 HSMs.
- **Assurance (T-054..T-057, T-061).**
  - Put ML-DSA behind an `MlDsaBackend` trait, with `fips204` as the default.
  - Run differential tests against `libcrux-ml-dsa`, whose arithmetic and serialization are
    formally verified but which is pre-release; it is a dev-dependency only.
  - Add ACVP vectors for ML-DSA and SLH-DSA, plus Wycheproof where available.
  - Add `cargo-fuzz` targets for `strict_json`, `canonical`, `verification`, `envelope`,
    `jose` and agreements v3.
  - Commission an external audit before 1.0.
- **Rotation (T-060).** Rotating a root re-issues External Key Attestations and checkpoint
  keys atomically, with an overlap window. A rotated-away root's attestations stay valid until
  their expiry or explicit revocation, so bridge logins don't break at rotation.

### 5.3 External Key Attestation v1 (replaces compatibility binding v1)

A JACS message, signed by the identity root (SLH-DSA in the Separated profile), that commits
to classical keys held by the bridge.

```json
{
  "profile": "jacs-external-key-attestation-v1",
  "issuer": { "jacsId": "…", "jacsVersion": "…" },
  "issuedAt": "2026-12-09T00:00:00Z",
  "entries": [
    {
      "jwkThumbprint": "<RFC 7638 SHA-256, base64url>",
      "keyLabel": "ES256",
      "scope": "poppy-client",
      "custody": "kms",
      "notBefore": "2026-12-09T00:00:00Z",
      "expiresAt": "2027-03-09T00:00:00Z"
    }
  ],
  "statusUri": "https://agent.example/.well-known/jacs/attestation-status.json"
}
```

- **One scope per entry.** Scopes: `poppy-client` (`jwks_uri` key signing client assertions
  and delegations), `web-bot-auth-operator`, `a2a-classical`, `oauth-client`. A key may appear
  in only one entry.
- **Expiry.** `expiresAt` is mandatory, at most 90 days after `notBefore`.
- **Custody classes:** `hsm`, `kms`, `device-hardware`, `software`. Verifiers MAY require a
  minimum.
- **JACS validates structure only:** thumbprint format, scope and time. It verifies the PQ
  signature and never parses or verifies classical keys. The bridge or relying party checks
  that a JWK's thumbprint matches.
- **Privacy.** Attestations are operator-level (one per client, not per user). They may be
  linked from the CIMD (`jacs_attestation_uri`, which OAuth servers ignore) and must never
  appear in per-user or per-Company artifacts.

### 5.4 Agent-protocol support

**In JACS (crypto-free or PQ):**

- **CIMD (T-071)**, `jacs-core/src/cimd.rs`: build and validate client metadata documents.
  - *Poppy profile*: `client_id` equals the document URL; `jwks_uri` and `redirect_uris`
    are HTTPS on the `client_id` domain or loopback; `token_endpoint_auth_method:
    private_key_jwt`.
  - *MCP public-client profile*: `none`.
  - Hosting needs CNAME or proxying, not redirects, because Poppy fetches without following
    redirects.
- **Pairwise identifiers (T-072)**, `jacs-core/src/pairwise.rs`: per-Company User and Agent
  IDs.
  - Random, or a keyed hash of a per-user random secret and the Company identifier. Never
    derived from personal data (enforced by input type).
  - Supports replacement on user request and the Poppy 1.1 aging rule.
- **Privacy lint (T-073)**, `jacs-core/src/privacy_lint.rs`: rejects S5 violations in any
  artifact flagged per-Company.
- **ML-DSA-65 JOSE (T-074)**: sign/verify plus AKP JWK in `jose.rs`.
- **Signed-approval evidence (T-075, T-076)**: see §5.5.

**In the bridge (outside this repository; B-tasks):**

- Poppy client assertions, delegations and Session JWTs (ES256), DPoP, JWKS hosting.
- One delegated key and one DPoP key per User ID.
- Web Bot Auth operator signatures and key directory.
- Optional RFC 9474 blind signing.
- Bridge keys live in KMS/HSM where possible; the Poppy `jwks_uri` key speaks for every user.
- Delegated keys are device-held for on-device agents and server-held for cloud agents.

### 5.5 Signed-approval evidence v1

**Statement** (JCS-canonicalized, `typ` `jacs-approval+json`):

- `aud`: Company identifier
- `sub`: pairwise User ID
- `operation_id`, `revision`
- `terms_digest` (SHA-256 of JCS `terms`) and `summary_digest`
- `approved_at`, `input_type`
- `jti`, `exp`
- `device_key_id`: pairwise, per Company
- `registration_ref`

**Signature.** ML-DSA (87 by default, 65 allowed) from a per-Company device key held in the
biometric vault, with a distinct context string (T-059).

**Transport.** Proofs never ride in large headers:

- MCP `_meta` and conversation `extensions` carry the proof in the JSON body.
- For HTTP APIs, `Poppy-Approval` carries only a reference. The proof is posted to the
  extension endpoint, because an ML-DSA-87 signature alone is about 6.2 KB in base64.

**Registration.** The device key is registered through a channel the agent does not control:

- the Company's own page during Direct Sign-In, or its account settings
- carrying platform attestation (App Attest / Play Integrity), recorded as opaque evidence

A key registered with the agent's own access token proves nothing beyond the agent's word,
so it is not accepted.

**Checkpointing.** Approvals join the user's evidence log and are covered by SLH-DSA
checkpoints (§5.2).

**Limits, stated in the spec.** The evidence proves that the enrolled device approved the
exact terms after local user verification. It does not prove the terms were displayed
honestly.

**Upstream.** Publish as a domain-namespaced Poppy extension (`hai.ai/signed-approval`).
Co-author it with at least one Company-side implementer, aimed at Poppy's signed-approvals
roadmap item (T-077).

## 6. Observability

What a sysadmin sees when this fails:

| Event | Log (WARN unless noted) | Metric | Alert |
| --- | --- | --- | --- |
| Classical input rejected | `event=algorithm_removed alg=<alg> surface=<parse\|schema\|verify\|keyload>` | `jacs_algorithm_removed_total{alg,surface}` | Rate > 0 for 24h after release (a caller still sends classical input) |
| Attestation near expiry | `event=external_key_attestation_expiring scope=<scope> days_left=<n>` | `jacs_external_key_attestation_expiry_seconds{scope}` | < 7 days |
| Attestation invalid/revoked | `event=external_key_attestation_invalid reason=<…>` (ERROR) | `jacs_external_key_attestation_invalid_total{reason}` | Any |
| Checkpoint stale | `event=evidence_checkpoint_stale age_s=<n>` | `jacs_evidence_checkpoint_age_seconds` | > 24h (configurable) |
| Missing required signature | `event=algorithm_set_violation class=<artifact>` | `jacs_algorithm_set_violation_total{class}` | Any |
| Backend mismatch (CI) | test failure in the differential job | n/a | CI red |

The core stays no-I/O: it returns typed errors, and the platform boundary (CLI, MCP, native)
emits the logs and metrics above.

## 7. Buy/build

| Need | Choice | Surface used / unused | Smallest owned alternative |
| --- | --- | --- | --- |
| Root key custody | Buy: AWS KMS `ML_DSA_87` (or an HSM) for hosted roots | Sign (`EXTERNAL_MU`), GetPublicKey; nothing else | Software keys in the existing encrypted envelope (current) |
| Independent ML-DSA implementation | Use `libcrux-ml-dsa` as a dev-dependency for differential tests only | Keygen/sign/verify with fixed seeds | None worth owning |
| Poppy wire client | Bridge decision: evaluate Descope's TypeScript Poppy SDK vs an owned Rust client | Discovery, CIMD, sessions, DPoP | Owned client from the Poppy spec plus the kit validator |
| Blind signing (if ever) | `blind-rsa-signatures` in the bridge only, software key or HSM with raw RSA (KMS can't do raw RSA) | `KeyPairSha384PSSDeterministic` | Skip blind signing (it's a SHOULD) |

## 8. Rollout

1. **Policy PR** (T-001..T-003): docs only.
2. **Core removal** (T-010..T-022), then **platform crates** (T-030..T-035), then **archive**
   (T-040..T-046). One task per PR; `make check` green at each step.
3. **PQ hardening** (T-050..T-061).
4. **Protocol support** (T-070..T-077) in parallel with bridge work (B-001..B-006).
5. **Release.** Rewrite the 0.17.0 notes (PQ-only, composite removed) and coordinate sibling
   repos (T-090) before tagging. Published ≤0.16.x packages are unchanged; document that they
   still accept classical algorithms.

## 9. Tasks

Each task is atomic and revertible in one commit. Priorities: P0 must land before release;
P1 should land before release; P2 can follow.

### 9.1 Policy (P0)

- **T-001** `SECURITY.md`/`SECURITY_AUDIT.md`: state the PQ-only policy. List external
  boundaries (TLS, DNSSEC, platform attestation, WebAuthn per O1) as deprecated. *Done when*
  the docs match D1–D6.
- **T-002** Root `AGENTS.md`: replace "ES256 remains explicit compatibility only" with the
  PQ-only rule and a pointer to this TRD.
- **T-003** `CHANGELOG.md`: rewrite the unreleased 0.17.0 section (no hybrid; PQ-only;
  removal list).

### 9.2 Core removal (P0)

- **T-010** `identity.rs`: implement R1, with tests for every classical spelling.
- **T-011** `sign.rs`: remove classical variants and signers.
- **T-012** Delete `composite.rs`, its tests and its fixture.
- **T-013** `lifecycle.rs` and `lifecycle/reducer.rs`: remove ES256 and composite rules.
- **T-014** `agent.rs`, `material.rs`, `envelope.rs`, `rotation.rs`, `recovery.rs`: remove
  classical branches.
- **T-015** `verify.rs`, `verification.rs`, `verification_registry.rs`: explicit
  removed-algorithm rejection.
- **T-016** `dns_pubkey.rs`: SLH-DSA-only inline records.
- **T-017** `request_auth.rs`: PQ only (blocked on T-090).
- **T-018** `agreements/v3.rs`: PQ-only key-id patterns.
- **T-019** `human_approval.rs`: apply the O1 decision.
- **T-020** Schemas per R2. Retire `compatibility-key-binding/v1` and `ap2-mandate/v1`.
- **T-021** `Cargo.toml`: drop `ed25519-dalek`, `p256`, `p384`; update notices.
- **T-022** Negative tests: classical inputs are rejected at parse, schema, key-load and
  verify. Delete Ed25519/ES256-only tests (`tests/sign_ed25519.rs` and others listed by
  `grep -ril 'ed25519\|es256' jacs-core/tests`).

### 9.3 Platform crates (P0)

- **T-030** `jacs-wasm`: enum, TS types, errors, tests, `vite-smoke`.
- **T-031** `jacs-mobile`: `MobileAlgorithm` PQ-only; remove the hardware ES256 signer paths
  and DER smoke tests; update the README custody table.
- **T-032** `jacs-cli`: `--algorithm`, fixtures, README.
- **T-033** `jacs-mcp`: contract enums and tests.
- **T-034** `scripts`: retire the AP2/VC smoke scripts; update the workspace-boundary tests.
- **T-035** `check-security-exceptions.py`: fail on `ed25519-dalek`, `p256`, `p384`, `ecdsa`
  or `rsa` anywhere in the portable workspace locks. Pin TLS transitive crates as reviewed
  external boundaries (S8).

### 9.4 Native archive (P0/P1)

- **T-040 (P0)** `jacs/src/crypt`: `is_classical_algorithm` guard on create, load, rotate,
  sign and verify.
- **T-041 (P0)** `compatibility/*`: disable exports at runtime; remove from default features;
  keep the source.
- **T-042 (P0)** `a2a`: ML-DSA-87 only. Remove `export_agent_card_es256`, the
  `a2aAlgorithm`/`a2a_algorithm` options and `--a2a-algorithm`.
- **T-043 (P0)** `w3c`: drop the Ed25519 verification method and request proofs.
- **T-044 (P1)** Bindings (`binding-core`, `jacsnpm`, `jacspy`, `jacsgo`): algorithm lists,
  tests, parity fixtures.
- **T-045 (P1)** `examples/a2a_v1_sdk`: drop the ES256 path; document that peers need ML-DSA.
- **T-046 (P1)** WebAuthn feature: apply O1.

### 9.5 PQ hardening

- **T-050 (P0)** Default organization and hosted identity creation to the Separated profile
  with an SLH-DSA-SHA2-256s root (CLI, MCP, WASM, mobile flows); docs.
- **T-051 (P0)** Add the `evidence_checkpoint` cold purpose (SLH-DSA allowed) to
  `lifecycle.rs`.
- **T-052 (P0)** Checkpoint document, Merkle inclusion proofs, and verifier API.
- **T-053 (P0)** Algorithm-set commitment in the root-signed manifest; enforce it in verifiers.
- **T-054 (P0)** `MlDsaBackend` trait, with `fips204` as the default.
- **T-055 (P0)** Differential test job against `libcrux-ml-dsa` (dev-dependency, fixed seeds).
- **T-056 (P0)** ACVP vectors (ML-DSA, SLH-DSA) and negative vectors.
- **T-057 (P0)** `cargo-fuzz` targets plus a CI smoke run.
- **T-058 (P1)** External-signer prepare/complete flow; KAT against FIPS 204 μ; KMS test
  instructions.
- **T-059 (P1)** Domain-separation profile v3 (per-class contexts); confirm `EXTERNAL_MU`
  compatibility first.
- **T-060 (P1)** Rotation overlap windows and atomic re-issue.
- **T-061 (P1, non-code)** Scope and commission an external audit of the crypto core.

### 9.6 Protocol support in JACS

- **T-070 (P0)** External Key Attestation v1: schema, issue and verify, expiry and revocation
  status.
- **T-071 (P0)** CIMD builder/validator (Poppy and MCP profiles).
- **T-072 (P1)** Pairwise identifiers.
- **T-073 (P1)** Privacy lint.
- **T-074 (P1)** ML-DSA-65 in `jose.rs`.
- **T-075 (P1)** Signed-approval evidence v1 (create, sign, verify) plus fixtures.
- **T-076 (P1)** Verify-only approval APIs in `jacs-wasm` and native bindings.
- **T-077 (P2, non-code)** Draft the `hai.ai/signed-approval` extension spec (`docs/specs/`);
  open the upstream discussion with a Company-side co-author.

### 9.7 Bridge (outside this repository, for tracking)

- **B-001** Poppy client: client assertions, delegations, Session JWTs, DPoP, JWKS; keys in
  KMS; consumes External Key Attestations.
- **B-002** Web Bot Auth operator signatures and key directory; register with CDNs and WAFs.
- **B-003** Buy/build: Descope Poppy SDK vs an owned client.
- **B-004** Optional RFC 9474 blind signing (software key or HSM with raw RSA).
- **B-005** Interop tests against the Auth0 Poppy Playground, WorkOS AuthKit, Descope Envoy
  and the Poppy kit validator.
- **B-006** Submit the agent to WorkOS agent verification.

### 9.8 Coordination (P0)

- **T-090** Sibling repos: update the `haiai` pins; check HAI API middleware for Ed25519
  request auth before tagging.
- **T-091** Release notes and package READMEs; note that ≤0.16.x still accepts classical
  algorithms.

## 10. Test plan

- **Per task:** focused tests named in the task, plus `cargo fmt` on touched files.
- **Every PR:** `make check` (release matrix, workspace boundary, licensing, notices, action
  pins, security exceptions) and `cargo test --locked --workspace`.
- **Before release:**
  - browser gate (`wasm-pack test --headless --chrome`) and mobile smoke
  - `make audit-jacs` and `cargo deny`
  - the differential ML-DSA job
  - fuzz smoke
- **Negative matrix:** every surface (CLI, MCP, WASM, mobile, native bindings) rejects each
  classical spelling with the removed-algorithm error and the WARN log from §6.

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

**Open questions**

- **O1 – WebAuthn.** Passkeys are classical (ES256/EdDSA; some Windows Hello installs only
  issue RS256), and no PQ authenticators are deployed. Options:
  - (a) remove WebAuthn approval from JACS
  - (b) keep **verify-only** assertion checking as a documented external classical evidence
    boundary, always wrapped in a PQ-signed authority binding *(recommended)*
  - (c) move WebAuthn verification to the bridge
- **O2 – SLH-DSA root default for personal identities.** 128s (7,856-byte signatures) or 256s
  (29,792-byte signatures)?
- **O3 – Release.** Rewrite 0.17.0 as PQ-only, or ship 0.17.0 as drafted and do this in
  0.18.0? This TRD assumes the former because 0.17.0 is unreleased.
- **O4 – Bridge.** Ownership and licensing (open source or HAI-internal) and repository
  location.

**Risks**

- **Interop loss.** Peers without ML-DSA support can't verify JACS artifacts directly.
  *Mitigation:* the bridge and upstream PQ advocacy.
- **Mobile custody.** No hardware-held signing key, only hardware-wrapped secrets.
  *Mitigation:* biometric vault and short-lived delegated keys.
- **Lattice risk.** ML-DSA remains the operational algorithm. *Mitigation:* SLH-DSA roots and
  checkpoints (D3).
- **Bridge concentration.** The bridge becomes the classical security perimeter.
  *Mitigation:* KMS custody, short attestations, revocation status and monitoring (§6).
- **Signed-approval overclaiming.** *Mitigation:* the registration rules and stated limits in
  §5.5.

## 13. References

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
- AWS KMS ML-DSA keys: <https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html>
- libcrux: <https://github.com/cryspen/libcrux>
- Analysis of the 2026-11-30 lattice papers:
  <https://pqshield.com/publications/did-anthropic-break-pqc-no-far-from-it-and-here-is-why/>
- WorkOS Agent Auth: <https://agentauth.com>
- auth.md: <https://workos.com/auth-md>
- Descope Envoy and Poppy SDK: <https://www.descope.com/blog/post/envoy>
