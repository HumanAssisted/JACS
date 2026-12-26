//! Native facade for RFC 10073 composite `id-MLDSA87-ECDSA-P384-SHA512` signatures.
//!
//! All cryptographic primitives live in [`jacs_core::composite::CompositeMldsa87P384Signer`].
//! This thin wrapper preserves the native `generate_keys` / `sign_string` / `verify_string`
//! surface and tracing hooks.

use crate::crypt::private_key::{LARGE_STACK, wiping_the_stack};
use crate::error::JacsError;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use jacs_core::composite::{
    COMPOSITE_MLDSA87_P384_PKCS8_DER_SIZE, COMPOSITE_MLDSA87_P384_PRIVATE_KEY_SIZE,
    CompositeMldsa87P384Signer,
};
use jacs_core::sign::DetachedSigner;
use tracing::{debug, trace, warn};
use zeroize::Zeroizing;

/// Generate a fresh RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` keypair with a
/// zeroizing private key owner (zero unzeroized heap copies).
#[must_use = "generated keys must be stored securely"]
pub fn generate_keys_zeroizing() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), JacsError> {
    wiping_the_stack::<LARGE_STACK, _>(generate)
}

fn generate() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), JacsError> {
    let signer = CompositeMldsa87P384Signer::generate().map_err(JacsError::from)?;
    let pk_bytes = signer.public_key().to_vec();
    let sk_bytes = signer.export_private_bytes().map_err(JacsError::from)?;
    trace!(
        sk_len = sk_bytes.len(),
        pk_len = pk_bytes.len(),
        "RFC 10073 composite ML-DSA-87 + P-384 keypair generated"
    );
    Ok((sk_bytes, pk_bytes))
}

/// Generate a fresh RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` keypair.
///
/// Returns `(private_key_bytes (96 B), public_key_bytes (2689 B))`.
#[must_use = "generated keys must be stored securely"]
pub fn generate_keys() -> Result<(Vec<u8>, Vec<u8>), JacsError> {
    let (sk_bytes, pk_bytes) = generate_keys_zeroizing()?;
    Ok((sk_bytes.to_vec(), pk_bytes))
}

/// Sign arbitrary bytes directly from a borrowed RFC 10073 composite private key
/// (96 B raw `sk` or 115 B PKCS#8 `sk_pkcs8`) without making an extra unlocked heap copy.
/// Zeroizes the copies that signing makes on return.
#[must_use = "signature must be stored or transmitted"]
pub fn sign_bytes(secret_key: &[u8], data: &[u8]) -> Result<Vec<u8>, JacsError> {
    wiping_the_stack::<LARGE_STACK, _>(|| sign(secret_key, data))
}

fn sign(secret_key: &[u8], data: &[u8]) -> Result<Vec<u8>, JacsError> {
    trace!(
        data_len = data.len(),
        "RFC 10073 composite ML-DSA-87 + P-384 signing starting"
    );
    let signer = if secret_key.len() == COMPOSITE_MLDSA87_P384_PKCS8_DER_SIZE {
        CompositeMldsa87P384Signer::from_pkcs8_der(secret_key)
    } else {
        CompositeMldsa87P384Signer::from_private_bytes(secret_key)
    }
    .map_err(|e| {
        JacsError::CryptoError(format!(
            "RFC 10073 composite private key deserialization failed (expected {COMPOSITE_MLDSA87_P384_PRIVATE_KEY_SIZE} or {COMPOSITE_MLDSA87_P384_PKCS8_DER_SIZE} bytes, got {}): {e}",
            secret_key.len()
        ))
    })?;
    let sig = signer.sign(data).map_err(JacsError::from)?;
    trace!(
        signature_len = sig.len(),
        "RFC 10073 composite ML-DSA-87 + P-384 signing completed"
    );
    Ok(sig)
}

/// Sign UTF-8 string data with an RFC 10073 composite private key (96 B raw `sk`
/// or 115 B PKCS#8 `sk_pkcs8`). Zeroizes the owned `secret_key` buffer on return.
#[must_use = "signature must be stored or transmitted"]
pub fn sign_string(secret_key: Vec<u8>, data: &str) -> Result<String, JacsError> {
    let secret_key = Zeroizing::new(secret_key);
    let sig = sign_bytes(&secret_key, data.as_bytes())?;
    Ok(B64.encode(sig))
}

/// Verify an RFC 10073 composite `id-MLDSA87-ECDSA-P384-SHA512` JACS control-plane
/// or document signature enforcing strict low-S ECDSA canonicalization (matching
/// `jacs-core` portable verifiers and preventing third-party malleability forks).
///
/// Validates and canonicalizes the public key FIRST (accepting raw 2,689-byte keys,
/// 2,710-byte RFC 10073 SPKI DER, or PEM-armored forms) before inspecting the
/// base64 signature, preserving typed `CoreError -> JacsError` failure variants.
#[must_use = "signature verification result must be checked"]
pub fn verify_string(
    public_key: Vec<u8>,
    data: &str,
    signature_base64: &str,
) -> Result<(), JacsError> {
    trace!(
        data_len = data.len(),
        public_key_len = public_key.len(),
        "RFC 10073 composite ML-DSA-87 + P-384 strict low-S verification starting"
    );
    let raw_pk = crate::crypt::decode_composite_public_key_bytes(&public_key)?;
    let parsed_key = CompositeMldsa87P384Signer::canonical_public_key(&raw_pk)?;
    let sig_bytes = B64
        .decode(signature_base64)
        .map_err(|e| JacsError::CryptoError(format!("Invalid base64 signature: {e}")))?;
    match CompositeMldsa87P384Signer::verify_with_parsed_key_strict_low_s(
        &parsed_key,
        data.as_bytes(),
        &sig_bytes,
        &[],
    ) {
        Ok(()) => {
            debug!("RFC 10073 composite ML-DSA-87 + P-384 verification succeeded");
            Ok(())
        }
        Err(e) => {
            warn!("RFC 10073 composite ML-DSA-87 + P-384 verification failed");
            Err(JacsError::from(e))
        }
    }
}

/// Permissive RFC 10073 EUF-CMA verification (accepting both low-S and high-S
/// ECDSA P-384 signatures from external RFC 10073 X.509/CMS/KAT producers).
/// Do NOT use this for JACS control-plane or document signatures.
#[must_use = "signature verification result must be checked"]
pub fn verify_string_rfc10073_interop(
    public_key: Vec<u8>,
    data: &[u8],
    signature_base64: &str,
    ctx: &[u8],
) -> Result<(), JacsError> {
    let raw_pk = crate::crypt::decode_composite_public_key_bytes(&public_key)?;
    let parsed_key = CompositeMldsa87P384Signer::canonical_public_key(&raw_pk)?;
    let sig_bytes = B64
        .decode(signature_base64)
        .map_err(|e| JacsError::CryptoError(format!("Invalid base64 signature: {e}")))?;
    CompositeMldsa87P384Signer::verify_with_parsed_key(&parsed_key, data, &sig_bytes, ctx)
        .map_err(JacsError::from)
}
