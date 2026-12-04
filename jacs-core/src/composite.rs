//! RFC 10073 Composite ML-DSA signature algorithm: `id-MLDSA87-ECDSA-P384-SHA512`.
//!
//! Implements the IETF LAMPS Standards Track composite post-quantum/traditional
//! signature algorithm (`OID 1.3.6.1.5.5.7.6.49`) combining FIPS 204 ML-DSA-87
//! with ECDSA P-384 (`secp384r1` / `ecdsa-with-SHA384`) and SHA-512 composite
//! pre-hashing as a single atomic algorithm:
//!
//! - Message representative (RFC 10073 §2.2 / §3.2 / §3.3):
//!   `M' := Prefix || Label || len(ctx) || ctx || SHA-512(M)`
//!   where `Prefix = "CompositeAlgorithmSignatures2025"` and
//!   `Label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"`.
//! - Component signing:
//!   - `mldsaSig = ML-DSA-87.Sign(mldsaSK, M', mldsa_ctx = Label)` (4,627 bytes)
//!   - `tradSig  = ECDSA-P384-SHA384.Sign(p384SK, M')` (canonical DER `Ecdsa-Sig-Value`,
//!     normalized to low-S on signing, `<= 104` bytes)
//! - Component verification:
//!   Strict non-fallback boolean AND over both components. Accepts canonical DER
//!   `Ecdsa-Sig-Value` signatures per RFC 10073 (including high-S values from external
//!   RFC 10073 implementations and Appendix E test vectors).
//! - Wire encodings (RFC 10073 §4 & §5):
//!   - Raw public key (`pk`): `mldsaPK (2592 B) || p384_uncompressed_sec1 (97 B)` = 2,689 B
//!   - Raw private key (`sk`): `mldsaSeed (32 B) || p384_rfc5915_der (64 B)` = 96 B
//!   - Signature (`s`): `mldsaSig (4627 B) || ecdsa_der (<= 104 B)` <= 4,731 B
//!   - X.509 SPKI DER: 2,710 bytes (`OID 1.3.6.1.5.5.7.6.49`, absent parameters)
//!   - PKCS#8 / OneAsymmetricKey v0 DER: 115 bytes (`OID 1.3.6.1.5.5.7.6.49`, absent parameters)
//!
//! Security notes (RFC 10073 §3.1, §9.2, §9.3):
//! - Key generation always creates fresh independent ML-DSA-87 and P-384 keys.
//!   Standalone keys MUST NOT be reused inside a composite keypair; accordingly,
//!   this module exposes no constructor to assemble a composite signer from
//!   standalone component keys.
//! - RFC 10073 provides EUF-CMA security if at least one component remains EUF-CMA
//!   secure and SHA-512 remains collision resistant; it explicitly does NOT provide
//!   quantum SUF-CMA security.

use crate::CoreError;
use crate::sign::{
    DetachedSigner, ML_DSA_87_PUBLIC_KEY_SIZE, ML_DSA_87_SIGNATURE_SIZE, SigningAlgorithm,
};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner, Verifier as FipsVerifier};
use rand::TryRng as _;
use sha2::{Digest as _, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Canonical JACS wire identifier for RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512`.
pub const COMPOSITE_MLDSA87_P384_ALGORITHM: &str = "mldsa87-ecdsa-p384-sha512";

/// Official IETF RFC 10073 OID name.
pub const COMPOSITE_MLDSA87_P384_RFC_NAME: &str = "id-MLDSA87-ECDSA-P384-SHA512";

/// Official IETF RFC 10073 OID string (`id-pkix-alg 49`).
pub const COMPOSITE_MLDSA87_P384_OID_STR: &str = "1.3.6.1.5.5.7.6.49";

/// RFC 10073 §2.2 fixed domain-separation prefix (32 ASCII bytes).
pub const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// RFC 10073 §6 signature label for `id-MLDSA87-ECDSA-P384-SHA512` (33 ASCII bytes).
/// Also passed as `mldsa_ctx` to the underlying pure ML-DSA-87 primitive.
pub const COMPOSITE_MLDSA87_P384_LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

/// ML-DSA-87 seed (`xi`) size in bytes (FIPS 204 §5.1, RFC 10073 §4).
pub const ML_DSA_87_SEED_SIZE: usize = 32;

/// Uncompressed X9.62 SEC1 P-384 public-key size (`0x04 || X(48) || Y(48)`).
pub const P384_PUBLIC_KEY_SIZE: usize = 97;

/// Big-endian P-384 private scalar size in bytes.
pub const P384_SCALAR_SIZE: usize = 48;

/// Exact DER length of an RFC 5915 P-384 `ECPrivateKey` with `NamedCurve = secp384r1`
/// and no `publicKey` field (RFC 10073 §4 & Appendix A).
pub const P384_RFC5915_PRIVATE_KEY_DER_SIZE: usize = 64;

/// Exact raw composite public-key size in bytes (`2592 + 97 = 2689`).
pub const COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE: usize =
    ML_DSA_87_PUBLIC_KEY_SIZE + P384_PUBLIC_KEY_SIZE;

/// Exact raw composite private-key size in bytes (`32 + 64 = 96`).
pub const COMPOSITE_MLDSA87_P384_PRIVATE_KEY_SIZE: usize =
    ML_DSA_87_SEED_SIZE + P384_RFC5915_PRIVATE_KEY_DER_SIZE;

/// Minimum possible composite signature size (`4627 + 8`-byte DER `Ecdsa-Sig-Value`).
pub const COMPOSITE_MLDSA87_P384_MIN_SIGNATURE_SIZE: usize = ML_DSA_87_SIGNATURE_SIZE + 8;

/// Maximum possible composite signature size (`4627 + 104 = 4731`, RFC 10073 Table 6).
pub const COMPOSITE_MLDSA87_P384_MAX_SIGNATURE_SIZE: usize = ML_DSA_87_SIGNATURE_SIZE + 104;

/// Exact DER prefix for an RFC 5915 P-384 `ECPrivateKey` (version 1, 48-byte OCTET STRING):
/// `SEQUENCE (62) { INTEGER 1, OCTET STRING (48) <scalar>, [0] OID secp384r1 }`.
const P384_RFC5915_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];

/// Exact DER suffix for an RFC 5915 P-384 `ECPrivateKey`: `[0] EXPLICIT OID 1.3.132.0.34`.
const P384_RFC5915_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// Exact 21-byte DER `SubjectPublicKeyInfo` prefix for `id-MLDSA87-ECDSA-P384-SHA512`:
/// `SEQUENCE (2706) { SEQUENCE (10) { OID 1.3.6.1.5.5.7.6.49 }, BIT STRING (2690, 0 unused) }`.
pub const COMPOSITE_MLDSA87_P384_SPKI_PREFIX: [u8; 21] = [
    0x30, 0x82, 0x0a, 0x92, // SEQUENCE len 2706
    0x30, 0x0a, // AlgorithmIdentifier SEQUENCE len 10
    0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31, // OID 1.3.6.1.5.5.7.6.49
    0x03, 0x82, 0x0a, 0x82, 0x00, // BIT STRING len 2690 (0 unused bits + 2689 bytes)
];

/// Exact DER length of a `SubjectPublicKeyInfo` for `id-MLDSA87-ECDSA-P384-SHA512` (2,710 B).
pub const COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE: usize =
    COMPOSITE_MLDSA87_P384_SPKI_PREFIX.len() + COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE;

/// Exact 19-byte DER `OneAsymmetricKey` (PKCS#8 v0 `PrivateKeyInfo`) prefix for
/// `id-MLDSA87-ECDSA-P384-SHA512`:
/// `SEQUENCE (113) { INTEGER 0, SEQUENCE (10) { OID 1.3.6.1.5.5.7.6.49 }, OCTET STRING (96) }`.
pub const COMPOSITE_MLDSA87_P384_PKCS8_PREFIX: [u8; 19] = [
    0x30, 0x71, // SEQUENCE len 113
    0x02, 0x01, 0x00, // version 0
    0x30, 0x0a, // AlgorithmIdentifier SEQUENCE len 10
    0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31, // OID 1.3.6.1.5.5.7.6.49
    0x04, 0x60, // OCTET STRING len 96
];

/// Exact DER length of a PKCS#8 v0 `PrivateKeyInfo` for `id-MLDSA87-ECDSA-P384-SHA512` (115 B).
pub const COMPOSITE_MLDSA87_P384_PKCS8_DER_SIZE: usize =
    COMPOSITE_MLDSA87_P384_PKCS8_PREFIX.len() + COMPOSITE_MLDSA87_P384_PRIVATE_KEY_SIZE;

/// Convenience module exposing RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` size constants.
pub mod consts {
    pub use super::{
        COMPOSITE_MLDSA87_P384_ALGORITHM, COMPOSITE_MLDSA87_P384_LABEL,
        COMPOSITE_MLDSA87_P384_MAX_SIGNATURE_SIZE, COMPOSITE_MLDSA87_P384_MIN_SIGNATURE_SIZE,
        COMPOSITE_MLDSA87_P384_OID_STR, COMPOSITE_MLDSA87_P384_PKCS8_DER_SIZE,
        COMPOSITE_MLDSA87_P384_PKCS8_PREFIX, COMPOSITE_MLDSA87_P384_PRIVATE_KEY_SIZE,
        COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE, COMPOSITE_MLDSA87_P384_RFC_NAME,
        COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE, COMPOSITE_MLDSA87_P384_SPKI_PREFIX, COMPOSITE_PREFIX,
        ML_DSA_87_SEED_SIZE, P384_PUBLIC_KEY_SIZE, P384_RFC5915_PRIVATE_KEY_DER_SIZE,
        P384_SCALAR_SIZE,
    };
}

/// Returns `true` if `algorithm` names the RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` algorithm.
pub fn is_composite_mldsa87_p384_algorithm(algorithm: &str) -> bool {
    matches!(
        algorithm,
        COMPOSITE_MLDSA87_P384_ALGORITHM
            | COMPOSITE_MLDSA87_P384_RFC_NAME
            | "MLDSA87-ECDSA-P384-SHA512"
    )
}

/// Compute RFC 10073 §2.2 / §3.2 / §3.3 message representative:
/// `M' := Prefix || Label || len(ctx) || ctx || SHA-512(M)`.
pub fn build_message_representative(message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CoreError> {
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| CoreError::MalformedDocument("RFC 10073 context exceeds 255 bytes".into()))?;
    let prehash = Sha512::digest(message);
    let mut m_prime = Vec::with_capacity(
        COMPOSITE_PREFIX.len() + COMPOSITE_MLDSA87_P384_LABEL.len() + 1 + ctx.len() + prehash.len(),
    );
    m_prime.extend_from_slice(COMPOSITE_PREFIX);
    m_prime.extend_from_slice(COMPOSITE_MLDSA87_P384_LABEL);
    m_prime.push(ctx_len);
    m_prime.extend_from_slice(ctx);
    m_prime.extend_from_slice(&prehash);
    Ok(m_prime)
}

/// Validated component public keys parsed from a canonical 2,689-byte RFC 10073
/// `id-MLDSA87-ECDSA-P384-SHA512` public key.
#[derive(Clone)]
pub struct ParsedCompositePublicKey {
    mldsa_pk: ml_dsa_87::PublicKey,
    p384_vk: p384::ecdsa::VerifyingKey,
}

impl std::fmt::Debug for ParsedCompositePublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedCompositePublicKey")
            .field("algorithm", &SigningAlgorithm::CompositeMldsa87P384)
            .finish_non_exhaustive()
    }
}

// Compile-time guarantee that both component private keys wipe secret material on drop.
const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ml_dsa_87::PrivateKey>();
    assert_zeroize_on_drop::<p384::ecdsa::SigningKey>();
};

/// Zeroizing private-key owner for `CompositeMldsa87P384Signer`.
#[derive(ZeroizeOnDrop)]
struct ZeroizingCompositePrivate {
    mldsa_sk: Box<ml_dsa_87::PrivateKey>,
    p384_sk: p384::ecdsa::SigningKey,
    /// Exact 96-byte RFC 10073 serialized private key (`mldsaSeed || rfc5915_p384_der`).
    serialized: Box<Zeroizing<[u8; COMPOSITE_MLDSA87_P384_PRIVATE_KEY_SIZE]>>,
}

fn write_rfc5915_p384_private_key_into(dest: &mut [u8], scalar: &[u8; P384_SCALAR_SIZE]) {
    debug_assert_eq!(dest.len(), P384_RFC5915_PRIVATE_KEY_DER_SIZE);
    let scalar_start = P384_RFC5915_PREFIX.len();
    dest[..scalar_start].copy_from_slice(&P384_RFC5915_PREFIX);
    dest[scalar_start..scalar_start + P384_SCALAR_SIZE].copy_from_slice(scalar);
    dest[scalar_start + P384_SCALAR_SIZE..].copy_from_slice(&P384_RFC5915_SUFFIX);
}

fn decode_rfc5915_p384_private_key_slice(der: &[u8]) -> Result<&[u8; P384_SCALAR_SIZE], CoreError> {
    if der.len() != P384_RFC5915_PRIVATE_KEY_DER_SIZE {
        return Err(CoreError::MalformedKey(format!(
            "RFC 10073 ECDSA-P384 private key: expected {} bytes (RFC 5915 DER without publicKey), got {}",
            P384_RFC5915_PRIVATE_KEY_DER_SIZE,
            der.len()
        )));
    }
    let scalar_start = P384_RFC5915_PREFIX.len();
    let suffix_start = scalar_start + P384_SCALAR_SIZE;
    if der[..scalar_start] != P384_RFC5915_PREFIX || der[suffix_start..] != P384_RFC5915_SUFFIX {
        return Err(CoreError::MalformedKey(
            "RFC 10073 ECDSA-P384 private key must be canonical RFC 5915 DER for secp384r1 without publicKey"
                .into(),
        ));
    }
    Ok(der[scalar_start..suffix_start]
        .try_into()
        .expect("scalar length checked above"))
}

/// Atomic RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` signer.
///
/// Holds both freshly generated component keys under a single `Option` so
/// `clear_secrets` drops and zeroizes all secret material deterministically while
/// preserving the canonical 2,689-byte public key.
pub struct CompositeMldsa87P384Signer {
    private_key: Option<ZeroizingCompositePrivate>,
    public_key: Vec<u8>,
}

impl CompositeMldsa87P384Signer {
    /// Generate a fresh RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` keypair with
    /// independent OS-RNG component keys (never reusing standalone keys).
    pub fn generate() -> Result<Self, CoreError> {
        use p384::elliptic_curve::Generate;

        let mut mldsa_seed = Box::new(Zeroizing::new([0u8; ML_DSA_87_SEED_SIZE]));
        rand::rngs::SysRng
            .try_fill_bytes(mldsa_seed.as_mut_slice())
            .map_err(|_| {
                CoreError::EncryptionFailed("secure randomness unavailable for ML-DSA-87".into())
            })?;
        let p384_sk = p384::ecdsa::SigningKey::try_generate_from_rng(&mut rand::rngs::SysRng)
            .map_err(|_| {
                CoreError::EncryptionFailed("secure randomness unavailable for ECDSA P-384".into())
            })?;
        Self::from_fresh_components(&**mldsa_seed, p384_sk)
    }

    fn from_fresh_components(
        mldsa_seed: &[u8; ML_DSA_87_SEED_SIZE],
        p384_sk: p384::ecdsa::SigningKey,
    ) -> Result<Self, CoreError> {
        let (mldsa_pk, mldsa_sk) = ml_dsa_87::KG::keygen_from_seed(mldsa_seed);
        let mldsa_sk = Box::new(mldsa_sk);

        let mldsa_pk_bytes = mldsa_pk.into_bytes();
        let p384_pk_point = p384_sk.verifying_key().to_sec1_point(false);
        let p384_pk_bytes = p384_pk_point.as_bytes();
        if p384_pk_bytes.len() != P384_PUBLIC_KEY_SIZE || p384_pk_bytes[0] != 0x04 {
            return Err(CoreError::MalformedKey(
                "derived P-384 public key must be a 97-byte uncompressed SEC1 point".into(),
            ));
        }

        let mut public_key = Vec::with_capacity(COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE);
        public_key.extend_from_slice(&mldsa_pk_bytes);
        public_key.extend_from_slice(p384_pk_bytes);

        let mut serialized = Box::new(Zeroizing::new(
            [0u8; COMPOSITE_MLDSA87_P384_PRIVATE_KEY_SIZE],
        ));
        serialized[..ML_DSA_87_SEED_SIZE].copy_from_slice(mldsa_seed);

        let mut p384_scalar_field = p384_sk.to_bytes();
        let p384_scalar: &[u8; P384_SCALAR_SIZE] = p384_scalar_field
            .as_slice()
            .try_into()
            .expect("P-384 scalar is 48 bytes");
        write_rfc5915_p384_private_key_into(&mut serialized[ML_DSA_87_SEED_SIZE..], p384_scalar);
        p384_scalar_field.zeroize();

        Ok(Self {
            private_key: Some(ZeroizingCompositePrivate {
                mldsa_sk,
                p384_sk,
                serialized,
            }),
            public_key,
        })
    }

    /// Reconstruct a composite signer from the exact 96-byte RFC 10073 §4.2
    /// serialized private key (`mldsaSeed (32 B) || p384_rfc5915_der (64 B)`).
    pub fn from_private_bytes(private_key: &[u8]) -> Result<Self, CoreError> {
        if private_key.len() != COMPOSITE_MLDSA87_P384_PRIVATE_KEY_SIZE {
            return Err(CoreError::MalformedKey(format!(
                "RFC 10073 composite private key: expected {} bytes, got {}",
                COMPOSITE_MLDSA87_P384_PRIVATE_KEY_SIZE,
                private_key.len()
            )));
        }
        let mldsa_seed: &[u8; ML_DSA_87_SEED_SIZE] = private_key[..ML_DSA_87_SEED_SIZE]
            .try_into()
            .expect("seed length checked above");
        let p384_scalar =
            decode_rfc5915_p384_private_key_slice(&private_key[ML_DSA_87_SEED_SIZE..])?;
        let p384_sk = p384::ecdsa::SigningKey::from_slice(p384_scalar).map_err(|e| {
            CoreError::MalformedKey(format!("RFC 10073 ECDSA-P384 private scalar: {e}"))
        })?;
        Self::from_fresh_components(mldsa_seed, p384_sk)
    }

    /// Reconstruct a composite signer from an RFC 10073 §5.3 / RFC 5958 PKCS#8
    /// `OneAsymmetricKey` (v0 `PrivateKeyInfo`, exact 115 bytes, without optional
    /// attributes or embedded `publicKey`).
    pub fn from_pkcs8_der(pkcs8_der: &[u8]) -> Result<Self, CoreError> {
        if pkcs8_der.len() != COMPOSITE_MLDSA87_P384_PKCS8_DER_SIZE
            || !pkcs8_der.starts_with(&COMPOSITE_MLDSA87_P384_PKCS8_PREFIX)
        {
            return Err(CoreError::MalformedKey(format!(
                "RFC 10073 PKCS#8 private key must be exact {}-byte DER for OID {}",
                COMPOSITE_MLDSA87_P384_PKCS8_DER_SIZE, COMPOSITE_MLDSA87_P384_OID_STR
            )));
        }
        Self::from_private_bytes(&pkcs8_der[COMPOSITE_MLDSA87_P384_PKCS8_PREFIX.len()..])
    }

    /// Export the exact 96-byte RFC 10073 §4.2 serialized private key wrapped in
    /// a [`Zeroizing`] owner so secret bytes are wiped on drop or early error.
    pub fn export_private_bytes(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let inner = self.private_key.as_ref().ok_or(CoreError::Locked)?;
        Ok(Zeroizing::new(inner.serialized.to_vec()))
    }

    /// Export the exact 115-byte RFC 10073 §5.3 PKCS#8 v0 `PrivateKeyInfo` DER.
    pub fn export_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let inner = self.private_key.as_ref().ok_or(CoreError::Locked)?;
        let mut der = Zeroizing::new(Vec::with_capacity(COMPOSITE_MLDSA87_P384_PKCS8_DER_SIZE));
        der.extend_from_slice(&COMPOSITE_MLDSA87_P384_PKCS8_PREFIX);
        der.extend_from_slice(inner.serialized.as_slice());
        Ok(der)
    }

    /// Validate a canonical 2,689-byte RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512`
    /// public key and return its parsed component keys.
    pub fn canonical_public_key(public_key: &[u8]) -> Result<ParsedCompositePublicKey, CoreError> {
        if public_key.len() != COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE {
            return Err(CoreError::MalformedKey(format!(
                "RFC 10073 composite public key: expected {} bytes, got {}",
                COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE,
                public_key.len()
            )));
        }
        let mldsa_arr: [u8; ML_DSA_87_PUBLIC_KEY_SIZE] = public_key[..ML_DSA_87_PUBLIC_KEY_SIZE]
            .try_into()
            .expect("length checked above");
        let mldsa_pk = ml_dsa_87::PublicKey::try_from_bytes(mldsa_arr)
            .map_err(|e| CoreError::MalformedKey(format!("RFC 10073 ML-DSA-87 public key: {e}")))?;

        let trad_pk = &public_key[ML_DSA_87_PUBLIC_KEY_SIZE..];
        if trad_pk.len() != P384_PUBLIC_KEY_SIZE || trad_pk[0] != 0x04 {
            return Err(CoreError::MalformedKey(
                "RFC 10073 ECDSA-P384 public key must be a 97-byte uncompressed SEC1 point".into(),
            ));
        }
        let p384_vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(trad_pk).map_err(|e| {
            CoreError::MalformedKey(format!("RFC 10073 ECDSA-P384 public key: {e}"))
        })?;
        Ok(ParsedCompositePublicKey { mldsa_pk, p384_vk })
    }

    /// Encode a canonical 2,689-byte composite public key into its exact 2,710-byte
    /// RFC 10073 X.509 `SubjectPublicKeyInfo` DER representation.
    pub fn encode_spki_der(public_key: &[u8]) -> Result<Vec<u8>, CoreError> {
        Self::canonical_public_key(public_key)?;
        let mut der = Vec::with_capacity(COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE);
        der.extend_from_slice(&COMPOSITE_MLDSA87_P384_SPKI_PREFIX);
        der.extend_from_slice(public_key);
        Ok(der)
    }

    /// Decode and validate a 2,710-byte RFC 10073 `SubjectPublicKeyInfo` DER
    /// structure into its canonical 2,689-byte raw composite public key.
    pub fn decode_spki_der(spki_der: &[u8]) -> Result<Vec<u8>, CoreError> {
        if spki_der.len() != COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE
            || !spki_der.starts_with(&COMPOSITE_MLDSA87_P384_SPKI_PREFIX)
        {
            return Err(CoreError::MalformedKey(format!(
                "RFC 10073 SPKI public key must be exact {}-byte DER for OID {}",
                COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE, COMPOSITE_MLDSA87_P384_OID_STR
            )));
        }
        let raw = &spki_der[COMPOSITE_MLDSA87_P384_SPKI_PREFIX.len()..];
        Self::canonical_public_key(raw)?;
        Ok(raw.to_vec())
    }

    /// Sign `message` with explicit RFC 10073 application context `ctx` (`len(ctx) <= 255`).
    ///
    /// Uses hedged signing for both ML-DSA-87 (`try_sign` with OS RNG) and ECDSA P-384
    /// (hedged RFC 6979 with additional OS entropy) to harden against transient fault + retry
    /// key recovery, and normalizes the ECDSA P-384 `s` value to canonical low-S DER.
    pub fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CoreError> {
        use p384::ecdsa::signature::RandomizedSigner as _;

        let inner = self.private_key.as_ref().ok_or(CoreError::Locked)?;
        let m_prime = build_message_representative(message, ctx)?;

        let mldsa_sig = inner
            .mldsa_sk
            .try_sign(&m_prime, COMPOSITE_MLDSA87_P384_LABEL)
            .map_err(|e| {
                CoreError::EncryptionFailed(format!("RFC 10073 ML-DSA-87 signing failed: {e}"))
            })?;

        let ec_sig: p384::ecdsa::Signature = inner
            .p384_sk
            .try_sign_with_rng(&mut rand::rngs::SysRng, &m_prime)
            .map_err(|e| {
                CoreError::EncryptionFailed(format!("RFC 10073 ECDSA-P384 signing failed: {e}"))
            })?;
        let ec_sig = ec_sig.normalize_s();
        let ec_der = ec_sig.to_der();

        let mut out = Vec::with_capacity(ML_DSA_87_SIGNATURE_SIZE + ec_der.as_bytes().len());
        out.extend_from_slice(&mldsa_sig);
        out.extend_from_slice(ec_der.as_bytes());
        Ok(out)
    }

    fn verify_with_parsed_key_inner(
        key: &ParsedCompositePublicKey,
        message: &[u8],
        signature: &[u8],
        ctx: &[u8],
        require_low_s: bool,
    ) -> Result<(), CoreError> {
        use p384::ecdsa::signature::Verifier as _;

        // RFC 10073 §3.3 Step 1: reject oversized context before signature/hash work.
        if ctx.len() > usize::from(u8::MAX) {
            return Err(CoreError::SignatureInvalid(
                "RFC 10073 context exceeds 255 bytes".into(),
            ));
        }

        if signature.len() < COMPOSITE_MLDSA87_P384_MIN_SIGNATURE_SIZE
            || signature.len() > COMPOSITE_MLDSA87_P384_MAX_SIGNATURE_SIZE
        {
            return Err(CoreError::SignatureInvalid(format!(
                "RFC 10073 composite signature length {} outside valid range {}..={}",
                signature.len(),
                COMPOSITE_MLDSA87_P384_MIN_SIGNATURE_SIZE,
                COMPOSITE_MLDSA87_P384_MAX_SIGNATURE_SIZE
            )));
        }

        // Validate the O(1) <= 104-byte DER ECDSA component BEFORE hashing `message`
        // with SHA-512 to prevent pre-DER hash DoS amplification on large payloads.
        let mldsa_sig: [u8; ML_DSA_87_SIGNATURE_SIZE] = signature[..ML_DSA_87_SIGNATURE_SIZE]
            .try_into()
            .expect("length checked above");
        let trad_sig = &signature[ML_DSA_87_SIGNATURE_SIZE..];

        let ec_sig = p384::ecdsa::Signature::from_der(trad_sig).map_err(|e| {
            CoreError::SignatureInvalid(format!("RFC 10073 ECDSA-P384 DER signature: {e}"))
        })?;
        // Reject non-canonical DER encodings or trailing bytes.
        if ec_sig.to_der().as_bytes() != trad_sig {
            return Err(CoreError::SignatureInvalid(
                "RFC 10073 ECDSA-P384 signature is not canonical DER".into(),
            ));
        }
        if require_low_s && ec_sig.normalize_s() != ec_sig {
            return Err(CoreError::SignatureInvalid(
                "RFC 10073 ECDSA-P384 signature must use canonical low-S encoding".into(),
            ));
        }

        let m_prime = build_message_representative(message, ctx)?;

        // Evaluate both component verifiers and emit a single uniform failure
        // without exposing which component passed or failed.
        let mldsa_ok = key
            .mldsa_pk
            .verify(&m_prime, &mldsa_sig, COMPOSITE_MLDSA87_P384_LABEL);
        let ec_ok = key.p384_vk.verify(&m_prime, &ec_sig).is_ok();
        if !mldsa_ok || !ec_ok {
            return Err(CoreError::SignatureInvalid(
                "RFC 10073 composite signature verification failed".into(),
            ));
        }

        Ok(())
    }

    /// Verify a composite signature with an explicit RFC 10073 application context `ctx`
    /// using an already-validated [`ParsedCompositePublicKey`].
    ///
    /// Implements standard RFC 10073 EUF-CMA verification (accepting canonical minimal DER
    /// ECDSA signatures including high-S values from external RFC 10073 producers and
    /// Appendix E test vectors).
    pub fn verify_with_parsed_key(
        key: &ParsedCompositePublicKey,
        message: &[u8],
        signature: &[u8],
        ctx: &[u8],
    ) -> Result<(), CoreError> {
        Self::verify_with_parsed_key_inner(key, message, signature, ctx, false)
    }

    /// Non-malleable (strict low-S) composite verifier for JACS protocol artifacts
    /// (documents, lifecycle manifests, rotations, agreements, and request auth) whose
    /// canonical digests hash complete signed envelopes.
    pub fn verify_with_parsed_key_strict_low_s(
        key: &ParsedCompositePublicKey,
        message: &[u8],
        signature: &[u8],
        ctx: &[u8],
    ) -> Result<(), CoreError> {
        Self::verify_with_parsed_key_inner(key, message, signature, ctx, true)
    }

    /// Non-malleable (strict low-S) composite verifier with default empty context.
    /// Validates the public key first (`CoreError::MalformedKey`).
    pub fn verify_strict_low_s(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CoreError> {
        let key = Self::canonical_public_key(public_key)?;
        Self::verify_with_parsed_key_strict_low_s(&key, message, signature, &[])
    }

    /// Verify a composite signature with an explicit RFC 10073 application context `ctx`.
    /// Validates the public key first (`CoreError::MalformedKey`) before inspecting the signature.
    pub fn verify_with_context(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
        ctx: &[u8],
    ) -> Result<(), CoreError> {
        let key = Self::canonical_public_key(public_key)?;
        Self::verify_with_parsed_key(&key, message, signature, ctx)
    }

    /// Verify a composite signature with the default empty RFC 10073 context (`ctx = b""`).
    pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CoreError> {
        Self::verify_with_context(public_key, message, signature, &[])
    }
}

impl std::fmt::Debug for CompositeMldsa87P384Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositeMldsa87P384Signer")
            .field("algorithm", &SigningAlgorithm::CompositeMldsa87P384)
            .field("unlocked", &self.private_key.is_some())
            .finish()
    }
}

impl DetachedSigner for CompositeMldsa87P384Signer {
    fn algorithm(&self) -> SigningAlgorithm {
        SigningAlgorithm::CompositeMldsa87P384
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.sign_with_context(message, &[])
    }

    fn clear_secrets(&mut self) {
        self.private_key = None;
    }

    fn export_private_key_bytes(&self) -> Result<Vec<u8>, CoreError> {
        Ok(self.export_private_bytes()?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    #[test]
    fn rfc10073_appendix_e_known_answer_vector() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/rfc10073-mldsa87-ecdsa-p384-sha512-vector.json"
        ))
        .expect("RFC 10073 fixture JSON");

        let m = STANDARD.decode(vector["m"].as_str().unwrap()).unwrap();
        let ctx = STANDARD.decode(vector["ctx"].as_str().unwrap()).unwrap();
        let pk = STANDARD.decode(vector["pk"].as_str().unwrap()).unwrap();
        let sk = STANDARD.decode(vector["sk"].as_str().unwrap()).unwrap();
        let sk_pkcs8 = STANDARD
            .decode(vector["sk_pkcs8"].as_str().unwrap())
            .unwrap();
        let x5c = STANDARD.decode(vector["x5c"].as_str().unwrap()).unwrap();
        let sig = STANDARD.decode(vector["s"].as_str().unwrap()).unwrap();
        let sig_ctx = STANDARD
            .decode(vector["sWithContext"].as_str().unwrap())
            .unwrap();

        assert_eq!(pk.len(), COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE);
        assert_eq!(sk.len(), COMPOSITE_MLDSA87_P384_PRIVATE_KEY_SIZE);
        assert_eq!(sk_pkcs8.len(), COMPOSITE_MLDSA87_P384_PKCS8_DER_SIZE);

        // 1. Verify official RFC 10073 signatures (both empty context and non-empty context).
        CompositeMldsa87P384Signer::verify(&pk, &m, &sig)
            .expect("RFC 10073 empty-context KAT must verify");
        CompositeMldsa87P384Signer::verify_with_context(&pk, &m, &sig_ctx, &ctx)
            .expect("RFC 10073 non-empty-context KAT must verify");

        // Context mismatch must fail closed.
        assert!(CompositeMldsa87P384Signer::verify(&pk, &m, &sig_ctx).is_err());
        assert!(CompositeMldsa87P384Signer::verify_with_context(&pk, &m, &sig, &ctx).is_err());

        // 2. SPKI DER must appear verbatim inside the RFC 10073 x5c certificate and round-trip.
        let spki = CompositeMldsa87P384Signer::encode_spki_der(&pk).unwrap();
        assert_eq!(spki.len(), COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE);
        assert!(
            x5c.windows(spki.len()).any(|w| w == spki.as_slice()),
            "encoded SPKI DER must match RFC 10073 x5c certificate SPKI verbatim"
        );
        assert_eq!(
            CompositeMldsa87P384Signer::decode_spki_der(&spki).unwrap(),
            pk
        );

        // 3. Reconstruct signer from raw `sk` AND `sk_pkcs8`; derived pk & exports must match verbatim.
        let signer_raw = CompositeMldsa87P384Signer::from_private_bytes(&sk).unwrap();
        assert_eq!(signer_raw.public_key(), pk.as_slice());
        assert_eq!(
            signer_raw.export_private_bytes().unwrap().as_slice(),
            sk.as_slice()
        );
        assert_eq!(
            signer_raw.export_pkcs8_der().unwrap().as_slice(),
            sk_pkcs8.as_slice()
        );

        let signer_pkcs8 = CompositeMldsa87P384Signer::from_pkcs8_der(&sk_pkcs8).unwrap();
        assert_eq!(signer_pkcs8.public_key(), pk.as_slice());
        assert_eq!(
            signer_pkcs8.export_private_bytes().unwrap().as_slice(),
            sk.as_slice()
        );

        // 4. Newly produced signatures from the KAT key must verify under `pk` (both ctx modes).
        let fresh_sig = signer_raw.sign(&m).unwrap();
        CompositeMldsa87P384Signer::verify(&pk, &m, &fresh_sig).unwrap();

        let fresh_sig_ctx = signer_pkcs8.sign_with_context(&m, &ctx).unwrap();
        CompositeMldsa87P384Signer::verify_with_context(&pk, &m, &fresh_sig_ctx, &ctx).unwrap();
    }

    #[test]
    fn generate_roundtrip_clear_secrets_and_tamper_rejection() {
        let mut signer = CompositeMldsa87P384Signer::generate().unwrap();
        let pk = signer.public_key().to_vec();
        let msg = b"JACS RFC 10073 composite signing test payload";

        let sig = signer.sign(msg).unwrap();
        assert!(sig.len() >= COMPOSITE_MLDSA87_P384_MIN_SIGNATURE_SIZE);
        assert!(sig.len() <= COMPOSITE_MLDSA87_P384_MAX_SIGNATURE_SIZE);
        CompositeMldsa87P384Signer::verify(&pk, msg, &sig).unwrap();

        // Flip a byte in the ML-DSA-87 component: P-384 is still valid, composite MUST fail.
        let mut bad_pq = sig.clone();
        bad_pq[100] ^= 0x01;
        assert!(matches!(
            CompositeMldsa87P384Signer::verify(&pk, msg, &bad_pq),
            Err(CoreError::SignatureInvalid(_))
        ));

        // Flip a byte in the ECDSA P-384 component: ML-DSA-87 is still valid, composite MUST fail.
        let mut bad_ec = sig.clone();
        let last = bad_ec.len() - 1;
        bad_ec[last] ^= 0x01;
        assert!(matches!(
            CompositeMldsa87P384Signer::verify(&pk, msg, &bad_ec),
            Err(CoreError::SignatureInvalid(_))
        ));

        // Stripped ML-DSA-87 only or P-384 only MUST fail.
        assert!(
            CompositeMldsa87P384Signer::verify(&pk, msg, &sig[..ML_DSA_87_SIGNATURE_SIZE]).is_err()
        );
        assert!(
            CompositeMldsa87P384Signer::verify(&pk, msg, &sig[ML_DSA_87_SIGNATURE_SIZE..]).is_err()
        );

        // Appending trailing garbage to DER ECDSA signature MUST fail.
        let mut trailing = sig.clone();
        trailing.push(0x00);
        assert!(matches!(
            CompositeMldsa87P384Signer::verify(&pk, msg, &trailing),
            Err(CoreError::SignatureInvalid(_))
        ));

        // Context exceeding 255 bytes MUST fail on both sign and verify.
        let long_ctx = vec![b'a'; 256];
        assert!(signer.sign_with_context(msg, &long_ctx).is_err());
        assert!(
            CompositeMldsa87P384Signer::verify_with_context(&pk, msg, &sig, &long_ctx).is_err()
        );

        // Clearing secrets locks signing & export while preserving public_key().
        signer.clear_secrets();
        assert!(matches!(signer.sign(msg), Err(CoreError::Locked)));
        assert!(matches!(
            signer.export_private_bytes(),
            Err(CoreError::Locked)
        ));
        assert!(matches!(signer.export_pkcs8_der(), Err(CoreError::Locked)));
        assert_eq!(signer.public_key(), pk.as_slice());
    }

    #[test]
    fn malformed_keys_rejected_before_signature_check() {
        let signer = CompositeMldsa87P384Signer::generate().unwrap();
        let pk = signer.public_key().to_vec();

        // Wrong lengths
        assert!(matches!(
            CompositeMldsa87P384Signer::verify(&pk[..2592], b"m", &[]),
            Err(CoreError::MalformedKey(_))
        ));
        let mut too_long = pk.clone();
        too_long.push(0);
        assert!(matches!(
            CompositeMldsa87P384Signer::verify(&too_long, b"m", &[]),
            Err(CoreError::MalformedKey(_))
        ));

        // Compressed P-384 point prefix instead of uncompressed 0x04
        let mut compressed_tag = pk.clone();
        compressed_tag[ML_DSA_87_PUBLIC_KEY_SIZE] = 0x02;
        assert!(matches!(
            CompositeMldsa87P384Signer::verify(&compressed_tag, b"m", &[]),
            Err(CoreError::MalformedKey(_))
        ));

        // Off-curve P-384 coordinates
        let mut off_curve = pk.clone();
        off_curve[ML_DSA_87_PUBLIC_KEY_SIZE + 1..].fill(0);
        assert!(matches!(
            CompositeMldsa87P384Signer::verify(&off_curve, b"m", &[]),
            Err(CoreError::MalformedKey(_))
        ));

        // Malformed private keys: wrong curve OID, zero scalar, extra bytes
        let sk = signer.export_private_bytes().unwrap();
        let mut wrong_oid = sk.to_vec();
        let last = wrong_oid.len() - 1;
        wrong_oid[last] ^= 0x01;
        assert!(matches!(
            CompositeMldsa87P384Signer::from_private_bytes(&wrong_oid),
            Err(CoreError::MalformedKey(_))
        ));

        let mut zero_scalar = sk.to_vec();
        zero_scalar[ML_DSA_87_SEED_SIZE + P384_RFC5915_PREFIX.len()
            ..ML_DSA_87_SEED_SIZE + P384_RFC5915_PREFIX.len() + P384_SCALAR_SIZE]
            .fill(0);
        assert!(matches!(
            CompositeMldsa87P384Signer::from_private_bytes(&zero_scalar),
            Err(CoreError::MalformedKey(_))
        ));
    }
}
