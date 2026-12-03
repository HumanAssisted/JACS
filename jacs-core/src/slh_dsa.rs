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

macro_rules! impl_slh_dsa_signer {
    (
        $(#[$struct_doc:meta])*
        signer: $signer:ident,
        holder: $holder:ident,
        module: $module:ident,
        algorithm: $algorithm:ident,
        label: $label:literal,
        pk_size: $pk_size:ident,
        sk_size: $sk_size:ident,
        sig_size: $sig_size:ident,
        seed_len: $seed_len:literal,
    ) => {
        #[derive(Zeroize, ZeroizeOnDrop)]
        struct $holder {
            key: $module::PrivateKey,
        }

        $(#[$struct_doc])*
        pub struct $signer {
            private_key: Option<$holder>,
            public_key: [u8; $pk_size],
        }

        impl std::fmt::Debug for $signer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($signer))
                    .field("algorithm", &$algorithm)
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

        impl $signer {
            /// Generate a fresh keypair using the OS CSPRNG.
            pub fn generate() -> Result<Self, CoreError> {
                let (pk, sk) = $module::try_keygen().map_err(|e| {
                    CoreError::SignerUnavailable(format!(concat!($label, " keygen failed: {}"), e))
                })?;
                Ok(Self {
                    private_key: Some($holder { key: sk }),
                    public_key: pk.into_bytes(),
                })
            }

            /// Deterministically derive a keypair from three FIPS 205 seeds
            /// (`SK.seed`, `SK.prf`, `PK.seed`). Intended for KATs and deterministic tests.
            pub fn from_seed(
                sk_seed: &[u8; $seed_len],
                sk_prf: &[u8; $seed_len],
                pk_seed: &[u8; $seed_len],
            ) -> Self {
                let (pk, sk) = $module::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed);
                Self {
                    private_key: Some($holder { key: sk }),
                    public_key: pk.into_bytes(),
                }
            }

            /// Construct from a serialized FIPS 205 private key.
            pub fn from_private_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
                let arr: Zeroizing<[u8; $sk_size]> = Zeroizing::new(bytes.try_into().map_err(|_| {
                    CoreError::MalformedKey(format!(
                        concat!($label, " private key requires {} bytes, got {}"),
                        $sk_size,
                        bytes.len()
                    ))
                })?);
                let sk = $module::PrivateKey::try_from_bytes(*arr).map_err(|e| {
                    CoreError::MalformedKey(format!(concat!("invalid ", $label, " private key: {}"), e))
                })?;
                let pk = sk.get_public_key().into_bytes();
                Ok(Self {
                    private_key: Some($holder { key: sk }),
                    public_key: pk,
                })
            }

            /// Canonical algorithm token.
            pub fn algorithm_id(&self) -> &'static str {
                $algorithm
            }

            /// Raw canonical public key bytes.
            pub fn public_key(&self) -> &[u8] {
                &self.public_key
            }

            /// Canonical TP-07 key identifier.
            pub fn canonical_key_id(&self) -> String {
                identity::canonical_key_id($algorithm, &self.public_key)
                    .expect(concat!("generated ", $label, " public key is canonical"))
            }

            /// Whether secrets have been evicted via [`Self::clear_secrets`].
            pub fn is_locked(&self) -> bool {
                self.private_key.is_none()
            }

            /// Idempotently zeroize and drop the private key.
            pub fn clear_secrets(&mut self) {
                self.private_key = None;
            }

            /// Export the serialized private key bytes for immediate encryption.
            pub fn export_private_key_bytes(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
                let holder = self.private_key.as_ref().ok_or(CoreError::Locked)?;
                let raw = Zeroizing::new(holder.key.clone().into_bytes());
                Ok(Zeroizing::new(raw.to_vec()))
            }

            fn sign_with_mode(&self, message: &[u8], hedged: bool) -> Result<Vec<u8>, CoreError> {
                let holder = self.private_key.as_ref().ok_or(CoreError::Locked)?;
                let sig = holder.key.try_sign(message, b"", hedged).map_err(|e| {
                    CoreError::SignerUnavailable(format!(concat!($label, " signing failed: {}"), e))
                })?;
                Ok(sig.to_vec())
            }

            /// Sign `message` using hedged FIPS 205 (`ctx = b""`, `hedged = true`).
            pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
                self.sign_with_mode(message, true)
            }

            /// Sign `message` deterministically (`ctx = b""`, `hedged = false`).
            pub fn sign_deterministic(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
                self.sign_with_mode(message, false)
            }

            fn parse_public_key_with(
                public_key: &[u8],
                wrong_len: impl FnOnce(usize) -> String,
                decode_err: impl FnOnce(String) -> String,
            ) -> Result<$module::PublicKey, CoreError> {
                let pk_arr: [u8; $pk_size] = public_key
                    .try_into()
                    .map_err(|_| CoreError::MalformedKey(wrong_len(public_key.len())))?;
                $module::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| CoreError::MalformedKey(decode_err(e.to_string())))
            }

            pub(crate) fn canonical_public_key(
                public_key: &[u8],
            ) -> Result<$module::PublicKey, CoreError> {
                Self::parse_public_key_with(
                    public_key,
                    |_| format!(concat!($label, " requires {} canonical bytes"), $pk_size),
                    |e| e,
                )
            }

            pub(crate) fn verify_with_key(
                pk: &$module::PublicKey,
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), CoreError> {
                let sig_arr: &[u8; $sig_size] = signature.try_into().map_err(|_| {
                    CoreError::SignatureInvalid(format!(
                        concat!($label, " signature requires {} bytes, got {}"),
                        $sig_size,
                        signature.len()
                    ))
                })?;
                if pk.verify(message, sig_arr, b"") {
                    Ok(())
                } else {
                    Err(CoreError::SignatureInvalid(
                        concat!($label, " signature verification failed").into(),
                    ))
                }
            }

            /// Verify a FIPS 205 signature against a raw canonical public key.
            pub fn verify(
                public_key: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), CoreError> {
                let pk = Self::parse_public_key_with(
                    public_key,
                    |len| {
                        format!(
                            concat!($label, " public key requires {} bytes, got {}"),
                            $pk_size, len
                        )
                    },
                    |e| format!(concat!("invalid ", $label, " public key: {}"), e),
                )?;
                Self::verify_with_key(&pk, message, signature)
            }
        }
    };
}

impl_slh_dsa_signer! {
    /// FIPS 205 `SLH-DSA-SHA2-128s` signer (32-byte public key, NIST Category 1).
    ///
    /// Private key material is zeroized on drop and can be explicitly evicted with
    /// [`Self::clear_secrets`] while keeping the public key readable.
    signer: SlhDsaSha2_128sSigner,
    holder: ZeroizingSlh128sPrivate,
    module: slh_dsa_sha2_128s,
    algorithm: SLH_DSA_SHA2_128S_ALGORITHM,
    label: "SLH-DSA-SHA2-128s",
    pk_size: SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE,
    sk_size: SLH_DSA_SHA2_128S_PRIVATE_KEY_SIZE,
    sig_size: SLH_DSA_SHA2_128S_SIGNATURE_SIZE,
    seed_len: 16,
}

impl_slh_dsa_signer! {
    /// FIPS 205 `SLH-DSA-SHA2-256s` signer (64-byte public key, NIST Category 5).
    ///
    /// Matches ML-DSA-87's Category 5 security bar with pure hash-based security
    /// while keeping the raw public key compact enough (64 bytes -> 86 base64url chars)
    /// to publish directly inside a single 255-octet DNSSEC TXT record.
    signer: SlhDsaSha2_256sSigner,
    holder: ZeroizingSlh256sPrivate,
    module: slh_dsa_sha2_256s,
    algorithm: SLH_DSA_SHA2_256S_ALGORITHM,
    label: "SLH-DSA-SHA2-256s",
    pk_size: SLH_DSA_SHA2_256S_PUBLIC_KEY_SIZE,
    sk_size: SLH_DSA_SHA2_256S_PRIVATE_KEY_SIZE,
    sig_size: SLH_DSA_SHA2_256S_SIGNATURE_SIZE,
    seed_len: 32,
}
