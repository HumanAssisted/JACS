//! NIST FIPS 205 (SLH-DSA) stateless hash-based signatures for JACS cold
//! identity roots and recovery authorities.
//!
//! SLH-DSA relies solely on cryptographic hash functions (SHA-256 here) with
//! **zero structured-lattice assumptions**. Its public keys are tiny:
//! - `slh-dsa-sha2-128s` (NIST Category 1): 32-byte public key, 64-byte private key, 7,856-byte signature
//! - `slh-dsa-sha2-256s` (NIST Category 5): 64-byte public key, 128-byte private key, 29,792-byte signature
//!
//! Because both public keys fit directly inside a single 255-octet RFC 1035
//! DNSSEC TXT record while everyday operational documents/requests remain on
//! fast delegated keys (`pq2025`, `ed25519`, `es256`) via `lifecycle.rs`,
//! adopting a FIPS 205 cold identity root preserves everyday signing UX while
//! giving JACS hash-based quantum resilience at its root of trust.

use crate::CoreError;
use crate::identity;
use fips205::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use fips205::{slh_dsa_sha2_128s, slh_dsa_sha2_256s};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Canonical JACS algorithm identifier for FIPS 205 SLH-DSA-SHA2-128s (NIST Category 1).
pub const SLH_DSA_SHA2_128S_ALGORITHM: &str = "slh-dsa-sha2-128s";
/// SLH-DSA-SHA2-128s canonical raw public-key length in bytes.
pub const SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE: usize = slh_dsa_sha2_128s::PK_LEN;
/// SLH-DSA-SHA2-128s canonical raw private-key length in bytes.
pub const SLH_DSA_SHA2_128S_PRIVATE_KEY_SIZE: usize = slh_dsa_sha2_128s::SK_LEN;
/// SLH-DSA-SHA2-128s canonical signature length in bytes.
pub const SLH_DSA_SHA2_128S_SIGNATURE_SIZE: usize = slh_dsa_sha2_128s::SIG_LEN;

/// Canonical JACS algorithm identifier for FIPS 205 SLH-DSA-SHA2-256s (NIST Category 5).
pub const SLH_DSA_SHA2_256S_ALGORITHM: &str = "slh-dsa-sha2-256s";
/// SLH-DSA-SHA2-256s canonical raw public-key length in bytes.
pub const SLH_DSA_SHA2_256S_PUBLIC_KEY_SIZE: usize = slh_dsa_sha2_256s::PK_LEN;
/// SLH-DSA-SHA2-256s canonical raw private-key length in bytes.
pub const SLH_DSA_SHA2_256S_PRIVATE_KEY_SIZE: usize = slh_dsa_sha2_256s::SK_LEN;
/// SLH-DSA-SHA2-256s canonical signature length in bytes.
pub const SLH_DSA_SHA2_256S_SIGNATURE_SIZE: usize = slh_dsa_sha2_256s::SIG_LEN;

/// Returns `true` if `algorithm` is a supported FIPS 205 SLH-DSA identifier.
pub fn is_slh_dsa_algorithm(algorithm: &str) -> bool {
    matches!(
        algorithm,
        SLH_DSA_SHA2_128S_ALGORITHM | SLH_DSA_SHA2_256S_ALGORITHM
    )
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct ZeroizingSlh128sPrivate {
    key: slh_dsa_sha2_128s::PrivateKey,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct ZeroizingSlh256sPrivate {
    key: slh_dsa_sha2_256s::PrivateKey,
}

/// FIPS 205 `SLH-DSA-SHA2-128s` signer (32-byte public key, NIST Category 1).
///
/// Private key material is zeroized on drop and can be explicitly evicted with
/// [`Self::clear_secrets`] while keeping the public key readable.
pub struct SlhDsaSha2_128sSigner {
    private_key: Option<ZeroizingSlh128sPrivate>,
    public_key: [u8; SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE],
}

impl std::fmt::Debug for SlhDsaSha2_128sSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlhDsaSha2_128sSigner")
            .field("algorithm", &SLH_DSA_SHA2_128S_ALGORITHM)
            .field(
                "state",
                &if self.private_key.is_some() {
                    "unlocked([REDACTED])"
                } else {
                    "locked"
                },
            )
            .field("public_key_len", &self.public_key.len())
            .finish()
    }
}

impl SlhDsaSha2_128sSigner {
    /// Generate a fresh `SLH-DSA-SHA2-128s` keypair using the OS CSPRNG.
    pub fn generate() -> Result<Self, CoreError> {
        let (pk, sk) = slh_dsa_sha2_128s::try_keygen().map_err(|e| {
            CoreError::SignerUnavailable(format!("SLH-DSA-SHA2-128s keygen failed: {e}"))
        })?;
        Ok(Self {
            private_key: Some(ZeroizingSlh128sPrivate { key: sk }),
            public_key: pk.into_bytes(),
        })
    }

    /// Deterministically derive a keypair from three 16-byte FIPS 205 seeds
    /// (`SK.seed`, `SK.prf`, `PK.seed`). Intended for KATs and deterministic tests.
    pub fn from_seed(sk_seed: &[u8; 16], sk_prf: &[u8; 16], pk_seed: &[u8; 16]) -> Self {
        let (pk, sk) = slh_dsa_sha2_128s::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed);
        Self {
            private_key: Some(ZeroizingSlh128sPrivate { key: sk }),
            public_key: pk.into_bytes(),
        }
    }

    /// Construct from a serialized 64-byte FIPS 205 `SLH-DSA-SHA2-128s` private key.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        let arr: Zeroizing<[u8; SLH_DSA_SHA2_128S_PRIVATE_KEY_SIZE]> =
            Zeroizing::new(bytes.try_into().map_err(|_| {
                CoreError::MalformedKey(format!(
                    "SLH-DSA-SHA2-128s private key requires {} bytes, got {}",
                    SLH_DSA_SHA2_128S_PRIVATE_KEY_SIZE,
                    bytes.len()
                ))
            })?);
        let sk = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(*arr).map_err(|e| {
            CoreError::MalformedKey(format!("invalid SLH-DSA-SHA2-128s private key: {e}"))
        })?;
        let pk = sk.get_public_key().into_bytes();
        Ok(Self {
            private_key: Some(ZeroizingSlh128sPrivate { key: sk }),
            public_key: pk,
        })
    }

    /// Canonical algorithm token (`"slh-dsa-sha2-128s"`).
    pub fn algorithm_id(&self) -> &'static str {
        SLH_DSA_SHA2_128S_ALGORITHM
    }

    /// Raw 32-byte canonical public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Canonical TP-07 key identifier (`jacs-key-v1:slh-dsa-sha2-128s:...`).
    pub fn canonical_key_id(&self) -> String {
        identity::canonical_key_id(SLH_DSA_SHA2_128S_ALGORITHM, &self.public_key)
            .expect("generated SLH-DSA-SHA2-128s public key is canonical")
    }

    /// Whether secrets have been evicted via [`Self::clear_secrets`].
    pub fn is_locked(&self) -> bool {
        self.private_key.is_none()
    }

    /// Idempotently zeroize and drop the private key.
    pub fn clear_secrets(&mut self) {
        self.private_key = None;
    }

    /// Export the serialized 64-byte private key for immediate encryption.
    pub fn export_private_key_bytes(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let holder = self.private_key.as_ref().ok_or(CoreError::Locked)?;
        let raw = Zeroizing::new(holder.key.clone().into_bytes());
        Ok(Zeroizing::new(raw.to_vec()))
    }

    /// Sign `message` using hedged FIPS 205 (`ctx = b""`, `hedged = true`).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        let holder = self.private_key.as_ref().ok_or(CoreError::Locked)?;
        let sig = holder.key.try_sign(message, b"", true).map_err(|e| {
            CoreError::SignerUnavailable(format!("SLH-DSA-SHA2-128s signing failed: {e}"))
        })?;
        Ok(sig.to_vec())
    }

    /// Sign `message` deterministically (`ctx = b""`, `hedged = false`).
    pub fn sign_deterministic(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        let holder = self.private_key.as_ref().ok_or(CoreError::Locked)?;
        let sig = holder.key.try_sign(message, b"", false).map_err(|e| {
            CoreError::SignerUnavailable(format!("SLH-DSA-SHA2-128s signing failed: {e}"))
        })?;
        Ok(sig.to_vec())
    }

    /// Verify a FIPS 205 `SLH-DSA-SHA2-128s` signature against a raw 32-byte public key.
    pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CoreError> {
        let pk_arr: [u8; SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE] =
            public_key.try_into().map_err(|_| {
                CoreError::MalformedKey(format!(
                    "SLH-DSA-SHA2-128s public key requires {} bytes, got {}",
                    SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE,
                    public_key.len()
                ))
            })?;
        let pk = slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk_arr).map_err(|e| {
            CoreError::MalformedKey(format!("invalid SLH-DSA-SHA2-128s public key: {e}"))
        })?;
        let sig_arr: &[u8; SLH_DSA_SHA2_128S_SIGNATURE_SIZE] =
            signature.try_into().map_err(|_| {
                CoreError::SignatureInvalid(format!(
                    "SLH-DSA-SHA2-128s signature requires {} bytes, got {}",
                    SLH_DSA_SHA2_128S_SIGNATURE_SIZE,
                    signature.len()
                ))
            })?;
        if pk.verify(message, sig_arr, b"") {
            Ok(())
        } else {
            Err(CoreError::SignatureInvalid(
                "SLH-DSA-SHA2-128s signature verification failed".into(),
            ))
        }
    }
}

/// FIPS 205 `SLH-DSA-SHA2-256s` signer (64-byte public key, NIST Category 5).
///
/// Matches ML-DSA-87's Category 5 security bar with pure hash-based security
/// while keeping the raw public key compact enough (64 bytes -> 86 base64url chars)
/// to publish directly inside a single 255-octet DNSSEC TXT record.
pub struct SlhDsaSha2_256sSigner {
    private_key: Option<ZeroizingSlh256sPrivate>,
    public_key: [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_SIZE],
}

impl std::fmt::Debug for SlhDsaSha2_256sSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlhDsaSha2_256sSigner")
            .field("algorithm", &SLH_DSA_SHA2_256S_ALGORITHM)
            .field(
                "state",
                &if self.private_key.is_some() {
                    "unlocked([REDACTED])"
                } else {
                    "locked"
                },
            )
            .field("public_key_len", &self.public_key.len())
            .finish()
    }
}

impl SlhDsaSha2_256sSigner {
    /// Generate a fresh `SLH-DSA-SHA2-256s` keypair using the OS CSPRNG.
    pub fn generate() -> Result<Self, CoreError> {
        let (pk, sk) = slh_dsa_sha2_256s::try_keygen().map_err(|e| {
            CoreError::SignerUnavailable(format!("SLH-DSA-SHA2-256s keygen failed: {e}"))
        })?;
        Ok(Self {
            private_key: Some(ZeroizingSlh256sPrivate { key: sk }),
            public_key: pk.into_bytes(),
        })
    }

    /// Deterministically derive a keypair from three 32-byte FIPS 205 seeds
    /// (`SK.seed`, `SK.prf`, `PK.seed`). Intended for KATs and deterministic tests.
    pub fn from_seed(sk_seed: &[u8; 32], sk_prf: &[u8; 32], pk_seed: &[u8; 32]) -> Self {
        let (pk, sk) = slh_dsa_sha2_256s::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed);
        Self {
            private_key: Some(ZeroizingSlh256sPrivate { key: sk }),
            public_key: pk.into_bytes(),
        }
    }

    /// Construct from a serialized 128-byte FIPS 205 `SLH-DSA-SHA2-256s` private key.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        let arr: Zeroizing<[u8; SLH_DSA_SHA2_256S_PRIVATE_KEY_SIZE]> =
            Zeroizing::new(bytes.try_into().map_err(|_| {
                CoreError::MalformedKey(format!(
                    "SLH-DSA-SHA2-256s private key requires {} bytes, got {}",
                    SLH_DSA_SHA2_256S_PRIVATE_KEY_SIZE,
                    bytes.len()
                ))
            })?);
        let sk = slh_dsa_sha2_256s::PrivateKey::try_from_bytes(*arr).map_err(|e| {
            CoreError::MalformedKey(format!("invalid SLH-DSA-SHA2-256s private key: {e}"))
        })?;
        let pk = sk.get_public_key().into_bytes();
        Ok(Self {
            private_key: Some(ZeroizingSlh256sPrivate { key: sk }),
            public_key: pk,
        })
    }

    /// Canonical algorithm token (`"slh-dsa-sha2-256s"`).
    pub fn algorithm_id(&self) -> &'static str {
        SLH_DSA_SHA2_256S_ALGORITHM
    }

    /// Raw 64-byte canonical public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Canonical TP-07 key identifier (`jacs-key-v1:slh-dsa-sha2-256s:...`).
    pub fn canonical_key_id(&self) -> String {
        identity::canonical_key_id(SLH_DSA_SHA2_256S_ALGORITHM, &self.public_key)
            .expect("generated SLH-DSA-SHA2-256s public key is canonical")
    }

    /// Whether secrets have been evicted via [`Self::clear_secrets`].
    pub fn is_locked(&self) -> bool {
        self.private_key.is_none()
    }

    /// Idempotently zeroize and drop the private key.
    pub fn clear_secrets(&mut self) {
        self.private_key = None;
    }

    /// Export the serialized 128-byte private key for immediate encryption.
    pub fn export_private_key_bytes(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let holder = self.private_key.as_ref().ok_or(CoreError::Locked)?;
        let raw = Zeroizing::new(holder.key.clone().into_bytes());
        Ok(Zeroizing::new(raw.to_vec()))
    }

    /// Sign `message` using hedged FIPS 205 (`ctx = b""`, `hedged = true`).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        let holder = self.private_key.as_ref().ok_or(CoreError::Locked)?;
        let sig = holder.key.try_sign(message, b"", true).map_err(|e| {
            CoreError::SignerUnavailable(format!("SLH-DSA-SHA2-256s signing failed: {e}"))
        })?;
        Ok(sig.to_vec())
    }

    /// Sign `message` deterministically (`ctx = b""`, `hedged = false`).
    pub fn sign_deterministic(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        let holder = self.private_key.as_ref().ok_or(CoreError::Locked)?;
        let sig = holder.key.try_sign(message, b"", false).map_err(|e| {
            CoreError::SignerUnavailable(format!("SLH-DSA-SHA2-256s signing failed: {e}"))
        })?;
        Ok(sig.to_vec())
    }

    /// Verify a FIPS 205 `SLH-DSA-SHA2-256s` signature against a raw 64-byte public key.
    pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CoreError> {
        let pk_arr: [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_SIZE] =
            public_key.try_into().map_err(|_| {
                CoreError::MalformedKey(format!(
                    "SLH-DSA-SHA2-256s public key requires {} bytes, got {}",
                    SLH_DSA_SHA2_256S_PUBLIC_KEY_SIZE,
                    public_key.len()
                ))
            })?;
        let pk = slh_dsa_sha2_256s::PublicKey::try_from_bytes(pk_arr).map_err(|e| {
            CoreError::MalformedKey(format!("invalid SLH-DSA-SHA2-256s public key: {e}"))
        })?;
        let sig_arr: &[u8; SLH_DSA_SHA2_256S_SIGNATURE_SIZE] =
            signature.try_into().map_err(|_| {
                CoreError::SignatureInvalid(format!(
                    "SLH-DSA-SHA2-256s signature requires {} bytes, got {}",
                    SLH_DSA_SHA2_256S_SIGNATURE_SIZE,
                    signature.len()
                ))
            })?;
        if pk.verify(message, sig_arr, b"") {
            Ok(())
        } else {
            Err(CoreError::SignatureInvalid(
                "SLH-DSA-SHA2-256s signature verification failed".into(),
            ))
        }
    }
}
