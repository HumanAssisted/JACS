# Cryptographic Algorithms

JACS supports multiple cryptographic algorithms for digital signatures, providing flexibility for different security requirements and future-proofing against quantum computing threats.

**`pq2025` (ML-DSA-87 / FIPS-204) is the native default.** Opt-in IETF RFC 10073
hybrid signing (`mldsa87-ecdsa-p384-sha512`, current source) combines ML-DSA-87
and ECDSA P-384 with SHA-512 under strict boolean AND verification. Explicit
`ed25519` selection creates genuine Ed25519 keys and emits the canonical
`ring-Ed25519` wire label; JACS never silently substitutes one supported
algorithm for another. Native rotation preserves the current algorithm unless explicitly upgraded.
ES256 exists in JACS only as an ecosystem
compatibility key for targeted exports; it is never a native
`jacsSignature` algorithm. See the
[Algorithm Selection Guide](algorithm-guide.md).

## Supported Algorithms

| Algorithm | Config Value | Type | Key Size | Signature Size | Role |
|-----------|--------------|------|----------|----------------|------|
| PQ2025 | `pq2025` | ML-DSA-87 | 2,592 bytes | 4,627 bytes | Native root default; post-quantum |
| RFC 10073 Composite | `mldsa87-ecdsa-p384-sha512` | ML-DSA-87 + ECDSA P-384 + SHA-512 | 2,689 bytes raw / 2,710 bytes SPKI DER | 4,635–4,731 bytes | Opt-in hybrid PQ+classical (current source) |
| Ed25519 | `ring-Ed25519` (input: `ed25519`) | Elliptic Curve | 32 bytes | 64 bytes | Supported native creation, signing, and verification |

## Ed25519 (ring-Ed25519)

Supported for creation, signing, and verification across native bindings.

### Overview

Ed25519 is an elliptic curve signature scheme using Curve25519. JACS uses the `ring` cryptographic library implementation.

### Characteristics

- **Speed**: Extremely fast signing and verification
- **Key Size**: 32-byte private key, 32-byte public key
- **Signature Size**: 64 bytes
- **Security Level**: ~128 bits (classical)

### Configuration

```json
{
  "jacs_agent_key_algorithm": "ring-Ed25519"
}
```

For user-facing CLI and SDK input, prefer `ed25519`. Configuration and signed
documents store the canonical `ring-Ed25519` wire label.

### Use Cases

- Bandwidth-sensitive or high-throughput signing
- Interoperability with existing Ed25519 identities
- Shorter-lived signatures where post-quantum resistance is not required

### Example

```python
import jacs
import json

agent, info = jacs.SimpleAgent.ephemeral(algorithm="ed25519")
assert info["algorithm"] == "ring-Ed25519"

signed = agent.sign_message({"message": "Hello, World!"})
assert json.loads(signed["raw"])["jacsSignature"]["signingAlgorithm"] == "ring-Ed25519"
```

## PQ2025

### Overview

PQ2025 uses ML-DSA-87, the FIPS-204 post-quantum signature algorithm currently supported by JACS. It is the default native root algorithm.

### Characteristics

- **Speed**: Moderate (slower than Ed25519)
- **Key Size**: 2,592-byte public keys
- **Signature Size**: 4,627 bytes
- **Security Level**: NIST Category 5 (quantum-resistant, CNSA 2.0)

### Configuration

```json
{
  "jacs_agent_key_algorithm": "pq2025"
}
```

### Use Cases

- Long-term document security
- Protection against future quantum attacks
- High-security applications
- Government/defense requirements

### Considerations

- Larger signatures and keys than Ed25519
- Use for compliance or long-lived signatures where post-quantum readiness matters
- May be required for future compliance

## Composite Hybrid (`mldsa87-ecdsa-p384-sha512` / IETF RFC 10073)

*Current source (unreleased).*

### Overview

`mldsa87-ecdsa-p384-sha512` implements IETF RFC 10073
`id-MLDSA87-ECDSA-P384-SHA512` (OID `1.3.6.1.5.5.7.6.49`), combining FIPS 204
ML-DSA-87 and ECDSA P-384 (`secp384r1`) over a domain-separated SHA-512
composite pre-hash. Input aliases `id-MLDSA87-ECDSA-P384-SHA512` and
`MLDSA87-ECDSA-P384-SHA512` are also accepted in Rust.

### Characteristics

- **Verification**: Strict boolean AND — both ML-DSA-87 and ECDSA P-384 signatures must verify; errors never fall back to a single component.
- **Public Key**: 2,689 bytes raw (`2,592 B` ML-DSA-87 `||` `97 B` uncompressed SEC1 P-384); 2,710 bytes X.509 SPKI DER (`PUBLIC KEY` PEM with OID `1.3.6.1.5.5.7.6.49` and absent parameters).
- **Private Key**: 96 bytes raw (`32 B` ML-DSA-87 seed `||` `64 B` RFC 5915 P-384 DER), or 115 bytes PKCS#8 v0 DER (always encrypted at rest).
- **Signature**: 4,635–4,731 bytes (`4,627 B` ML-DSA-87 `||` `8–104 B` canonical DER `Ecdsa-Sig-Value`, low-S normalized on sign).
- **Security Notes (RFC 10073 §3.1, §9.2, §9.3)**: Provides EUF-CMA security if at least one component algorithm plus SHA-512 holds (explicitly not quantum SUF-CMA). Standalone keys must never be reused inside a composite keypair.

## ES256 (Compatibility Key — Never Native)

ES256 (ECDSA P-256) appears in JACS only as the **ecosystem compatibility
key** used by the targeted exporters (JWKS, DID/W3C identity, A2A agent
card, AP2 mandate, Agreement-v2 Verifiable Credential). It is never a
valid native `jacsSignature` algorithm: native signing permits only
`ring-Ed25519`, `pq2025`, and opt-in `mldsa87-ecdsa-p384-sha512`, and native
verification rejects `ES256` (while `jacs-core` schemas also include `ed25519`
and `es256` for explicit portable compatibility verification).

An ES256 signature on an exported artifact proves possession of the
compatibility key, nothing more — it does not by itself establish native
JACS trust. The native-root-signed **compatibility key binding** is what ties
the ES256 key to the agent; see the
[Security Model](security.md#compatibility-key-binding-p2) for the
binding lifecycle. Verifying incoming AP2 mandates or third-party VCs is
out of scope in P2.

## Algorithm Selection Guide

Choose the native algorithm at agent creation. `pq2025` is the default;
`ed25519` is an explicit size/performance tradeoff.

### Decision Matrix

| Requirement | Algorithm |
|-------------|-----------|
| New agent requiring post-quantum assurance | `pq2025` (default) |
| New agent requiring hybrid PQ+classical hedge (RFC 10073) | `mldsa87-ecdsa-p384-sha512` (opt-in, current source) |
| New agent prioritizing small keys/signatures | `ed25519` (stored/emitted as `ring-Ed25519`) |
| Verifying Ed25519 documents | `ring-Ed25519` (verification is automatic) |
| JOSE/W3C ecosystem interop (JWKS, AP2, VC) | ES256 compatibility key — export-only, never native |

### By Use Case

**Web APIs and MCP**:
```json
{
  "jacs_agent_key_algorithm": "pq2025"
}
```
Native signing defaults to `pq2025`; explicitly selected Ed25519 agents remain Ed25519 until an explicit algorithm upgrade.

**Legal/Financial Documents**:
```json
{
  "jacs_agent_key_algorithm": "pq2025"
}
```
Long-term validity requires quantum resistance.

**Enterprise Integration**:
```json
{
  "jacs_agent_key_algorithm": "pq2025"
}
```
Use `pq2025` where cross-organization retention or compliance expectations favor post-quantum signatures.

**High-Security**:
```json
{
  "jacs_agent_key_algorithm": "pq2025"
}
```
Pure ML-DSA-87 (FIPS-204, NIST Category 5) for CNSA 2.0–aligned post-quantum protection; pair with optional FIPS-205 SLH-DSA cold identity roots in `jacs-core` when hash-based root resilience is also required.

## RSA Status and DEPRECATED External Boundaries

- **JACS keys and signatures (Removed):** RSA is prohibited and rejected across all JACS signing, verification, key loading/caching, key rotation, A2A JWK/JWS, W3C `did:wba` proofs, and WebAuthn human-approval ceremonies.
- **External interoperability boundaries (DEPRECATED):** Outbound HTTPS/TLS web clients (`rustls-webpki`), public DNSSEC root trust anchors (`KSK 20326`/`38696` via `hickory-resolver` `dnssec-ring`), upstream `webauthn-rs`/`crypto-glue` crate linkage (RSA passkeys rejected at runtime), and the held `jacs-surrealdb` adapter remain only for external ecosystem compatibility so existing web clients and strict DNSSEC validation do not break. These external boundaries are explicitly marked **DEPRECATED** and tracked in [PQ_CRYPTO_MIGRATION.md](https://github.com/HumanAssisted/JACS/blob/main/docs/PQ_CRYPTO_MIGRATION.md).

## Key Generation

Keys are generated automatically when creating an agent:

```bash
# Directory structure after agent creation
jacs_keys/
├── private.pem    # Algorithm-specific private key
└── public.pem     # Algorithm-specific public key
```

### Key Formats

| Algorithm | Private Key Format | Public Key Format |
|-----------|-------------------|-------------------|
| ring-Ed25519 | PEM (PKCS#8) | PEM (SPKI) |
| pq2025 | Raw ML-DSA-87 bytes | Raw ML-DSA-87 bytes |
| mldsa87-ecdsa-p384-sha512 | Encrypted 96 B raw (`32 B` seed `||` `64 B` RFC 5915 P-384 DER) / 115 B PKCS#8 v0 DER | 2,689 B raw / 2,710 B X.509 SPKI DER (`PUBLIC KEY` PEM, OID `1.3.6.1.5.5.7.6.49`) |

## Signature Structure

Signatures in JACS documents include algorithm metadata:

```json
{
  "jacsSignature": {
    "agentID": "550e8400-e29b-41d4-a716-446655440000",
    "agentVersion": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
    "date": "2024-01-15T10:30:00Z",
    "signature": "base64-encoded-signature",
    "publicKeyHash": "sha256-of-public-key",
    "signingAlgorithm": "pq2025",
    "fields": ["jacsId", "jacsVersion", "content"]
  }
}
```

The `signingAlgorithm` field enables verifiers to use the correct verification method. Native signing permits `ring-Ed25519`, `pq2025`, and opt-in `mldsa87-ecdsa-p384-sha512` (current source); native document verification rejects `ES256` and any unsupported algorithm.

## Hashing

JACS uses SHA-256 for all hash operations:

- Document content hashing (`jacsSha256`)
- Public key fingerprints (`publicKeyHash`)
- Legacy agreement payload hashing (`jacsAgreementHash`), without authenticated consent policy

```json
{
  "jacsSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
```

## Algorithm Migration

**Key rotation is the designated migration path (`ed25519` → `pq2025` or `mldsa87-ecdsa-p384-sha512`, and `pq2025` → `mldsa87-ecdsa-p384-sha512`).**
Rotation without an override preserves the current algorithm. Explicit upgrades
to `pq2025` or `mldsa87-ecdsa-p384-sha512` are supported; downgrades from
`pq2025` to Ed25519 or from `mldsa87-ecdsa-p384-sha512` to any non-composite
algorithm are rejected.


1. **Rotate Keys**
   ```bash
   jacs-compat agent rotate-keys --algorithm pq2025
   ```

2. **Re-issue the Compatibility Key Binding (if present)**

   The ES256 compatibility key binding is signed by the native root, so
   rotation supersedes it. Ecosystem exports fail with a "re-issue"
   error until a new binding is signed by the current native root:
   ```bash
   jacs-compat agent issue-compat-binding
   ```

3. **Maintain Backward Compatibility**
   - Keep old agent versions for verifying old documents
   - Old signatures remain valid with old public keys

## Performance Comparison

Median times for one 1 KB string in the Python package, on a 16-core Apple
computer that was busy with other work:

| Algorithm | Sign | Sign, each string of 100 in `sign_batch` | Sign with a kept key | Verify |
|-----------|------|------------------------------------------|----------------------|--------|
| ring-Ed25519 | 12 ms | 0.2 ms | 0.05 ms | 0.03 ms |
| pq2025 | 12 ms | 0.7 ms | 0.5 ms | 0.1 ms |

Each signing call derives the key from the password, which is slow by design and
takes most of the time. `sign_batch` does it once for its whole list. An agent
does it only for its first signature if you let it
[keep the key unlocked](security.md#unlocked-key-in-memory), which is off by default.

## Security Considerations

### Algorithm Agility

JACS documents include the signing algorithm, enabling:
- Verification with correct algorithm
- Graceful algorithm transitions
- Multi-algorithm environments

### Forward Secrecy

Signatures don't provide forward secrecy. For confidentiality:
- Use TLS for transport
- Consider additional encryption layers

### Key Compromise

If a private key is compromised:
1. Generate new key pair
2. Create new agent version
3. Revoke trust in compromised version
4. Re-sign critical documents

## See Also

- [Security Model](security.md) - Overall security architecture
- [Configuration](../schemas/configuration.md) - Algorithm configuration
- [DNS Verification](../rust/dns.md) - Public key fingerprint verification
