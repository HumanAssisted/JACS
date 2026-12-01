//! ES256 (ECDSA P-256) ecosystem compatibility keys — keygen + encoding.
//!
//! P2 Task 002: ES256 is NEVER a native JACS signing algorithm. This module
//! only generates and encodes the `ecosystem_signing` compatibility keypair
//! that later tasks use for targeted ecosystem exports (JWKS/DID/A2A cards,
//! AP2 mandates, Agreement-v2-as-VC). Native `jacsSignature` production and
//! verification cannot reach this module.
//!
//! Buy/build note (PRD §9.9): P-256 arithmetic comes from the narrow
//! RustCrypto stack (`p256`), not a broad JOSE framework, and not `ring`
//! (which must stay out of portable core paths).
//!
//! Storage: the private key is PKCS#8 DER, encrypted at rest with the
//! existing AES-256-GCM + Argon2id V2 envelope; the public key is SPKI PEM.
//! The PQ signing library is never used as encryption.
//!
//! ## Public surface sanction (P2 §9.6 / FR25)
//!
//! SANCTIONED PUBLIC SURFACE: `verify_es256_jose`, `jwk_xy_from_spki_pem`,
//! `multikey_from_spki_pem`, and `rfc7638_thumbprint_p256` are public on
//! purpose. They are verification/encoding utilities only — none of them
//! can produce a signature or mint key material — and they are public
//! because out-of-crate integration tests (and downstream verifiers
//! re-checking exported JWKS/DID/A2A/AP2/VC artifacts) need them.
//! Everything that touches private key material stays `pub(crate)`:
//! `sign_es256_jose` per FR25/§9.6 (no public arbitrary-payload ES256
//! signing surface) and `generate_es256_keypair` (its only legitimate
//! callers are the in-crate keystore and the A2A keygen carve-out).

use crate::error::JacsError;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use sha2::{Digest, Sha256};

/// A freshly generated ES256 compatibility keypair, ready for storage.
///
/// Crate-internal on purpose (see the module docs): only the keystore
/// (`keystore::compat::create_ecosystem_key`) and the A2A keygen carve-out
/// (`a2a::keys::create_jwk_keys`) may mint ES256 key material.
pub(crate) struct Es256Keypair {
    /// PKCS#8 v1 DER private key (to be envelope-encrypted before disk).
    /// `Zeroizing` so the plaintext DER is wiped on drop (FR9).
    pub(crate) private_pkcs8_der: zeroize::Zeroizing<Vec<u8>>,
    /// SPKI PEM public key (written as-is).
    pub(crate) public_spki_pem: String,
    /// SEC1 uncompressed public point (0x04 || x || y), 65 bytes.
    // Read by the `a2a` keygen carve-out and the unit tests; without that
    // feature the field is intentionally unused (it still documents the
    // encoding contract `rfc7638_thumbprint_p256` consumes at keygen).
    #[cfg_attr(not(feature = "a2a"), allow(dead_code))]
    pub(crate) public_sec1_uncompressed: Vec<u8>,
    /// RFC 7638 JWK thumbprint (base64url, SHA-256) — the stable `kid`.
    pub(crate) kid: String,
}

/// Generate a new P-256 keypair for the `ecosystem_signing` role.
pub(crate) fn generate_es256_keypair() -> Result<Es256Keypair, JacsError> {
    let secret = p256::SecretKey::try_generate_from_rng(&mut rand::rngs::SysRng)
        .map_err(|e| JacsError::CryptoError(format!("ES256 keygen failed: {e}")))?;
    let public = secret.public_key();

    // `to_pkcs8_der` yields a zeroizing `SecretDocument`; the one plaintext
    // copy made here is moved straight into a `Zeroizing` buffer so it is
    // wiped on drop (FR9) — no plain `Vec` of the DER outlives this call.
    let private_pkcs8_der = zeroize::Zeroizing::new(
        secret
            .to_pkcs8_der()
            .map_err(|e| JacsError::CryptoError(format!("ES256 PKCS#8 encoding failed: {e}")))?
            .as_bytes()
            .to_vec(),
    );

    let public_spki_pem = public
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)
        .map_err(|e| JacsError::CryptoError(format!("ES256 SPKI encoding failed: {e}")))?;

    let point = public.to_sec1_point(false);
    let public_sec1_uncompressed = point.as_bytes().to_vec();

    let kid = rfc7638_thumbprint_p256(&public_sec1_uncompressed)?;

    Ok(Es256Keypair {
        private_pkcs8_der,
        public_spki_pem,
        public_sec1_uncompressed,
        kid,
    })
}

/// Split a SEC1 uncompressed P-256 point (65 bytes, `0x04` prefix) into
/// base64url JWK `x`/`y` coordinates — the ONE place the SEC1 slicing
/// lives (thumbprint, SPKI-PEM derivation, and the A2A JWK export all
/// delegate here).
pub(crate) fn jwk_xy_from_sec1(sec1_uncompressed: &[u8]) -> Result<(String, String), JacsError> {
    if sec1_uncompressed.len() != 65 || sec1_uncompressed[0] != 0x04 {
        return Err(JacsError::CryptoError(format!(
            "expected a 65-byte SEC1 uncompressed P-256 point (0x04 prefix), got {} bytes",
            sec1_uncompressed.len()
        )));
    }
    Ok((
        URL_SAFE_NO_PAD.encode(&sec1_uncompressed[1..33]),
        URL_SAFE_NO_PAD.encode(&sec1_uncompressed[33..65]),
    ))
}

/// The single authority for the P-256 public JWK shape used across the
/// ecosystem exports (JWKS entries, DID `publicKeyJwk`, the binding's
/// `publicJwk`). Base members are pinned to `kty: EC` / `crv: P-256`;
/// passing a `kid` adds the JOSE identity members (`kid` + `alg: ES256`)
/// that the identity exports carry. serde_json maps are key-sorted, so
/// member insertion order never shows up in serialized output.
pub(crate) fn public_jwk(x: &str, y: &str, kid: Option<&str>) -> serde_json::Value {
    let mut jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": x,
        "y": y
    });
    if let Some(kid) = kid {
        jwk["kid"] = serde_json::json!(kid);
        jwk["alg"] = serde_json::json!("ES256");
    }
    jwk
}

/// RFC 7638 JWK thumbprint for a P-256 key from its SEC1 uncompressed point.
///
/// Required members for EC keys, lexicographic order, no whitespace:
/// `{"crv":"P-256","kty":"EC","x":"<b64url>","y":"<b64url>"}` → SHA-256 →
/// base64url (no padding).
pub fn rfc7638_thumbprint_p256(sec1_uncompressed: &[u8]) -> Result<String, JacsError> {
    let (x, y) = jwk_xy_from_sec1(sec1_uncompressed)?;
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let digest = Sha256::digest(canonical.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(digest))
}

/// Multibase/Multikey encoding of a P-256 public key from its SPKI PEM:
/// multicodec `p256-pub` (varint 0x80 0x24) + 33-byte compressed SEC1
/// point, base58btc with the `z` prefix. This is the `publicKeyMultibase`
/// form required by `Multikey` verification methods — the type
/// `ecdsa-jcs-2019` Data Integrity verifiers resolve.
pub fn multikey_from_spki_pem(pem: &str) -> Result<String, JacsError> {
    use p256::pkcs8::DecodePublicKey;
    let public = p256::PublicKey::from_public_key_pem(pem)
        .map_err(|e| JacsError::CryptoError(format!("ES256 SPKI PEM parse failed: {e}")))?;
    let compressed = public.to_sec1_point(true);
    let mut bytes = vec![0x80u8, 0x24u8]; // varint multicodec p256-pub (0x1200)
    bytes.extend_from_slice(compressed.as_bytes());
    Ok(format!("z{}", bs58::encode(bytes).into_string()))
}

/// Sign `signing_input` with the (decrypted, PKCS#8 DER) ES256 private
/// key, returning the JOSE signature form: fixed-width 64-byte `r || s`.
///
/// `pub(crate)` on purpose (P2 FR25): raw ES256 signing is never public
/// API — only named, scope-checked exporters (A2A card, AP2 mandate,
/// Agreement-v2-as-VC) reach it. There is no arbitrary-document +
/// caller-chosen-algorithm surface.
pub(crate) fn sign_es256_jose(
    private_pkcs8_der: &[u8],
    signing_input: &[u8],
) -> Result<Vec<u8>, JacsError> {
    use p256::ecdsa::signature::Signer;
    use p256::pkcs8::DecodePrivateKey;
    let signing_key = p256::ecdsa::SigningKey::from_pkcs8_der(private_pkcs8_der)
        .map_err(|e| JacsError::CryptoError(format!("ES256 PKCS#8 private parse failed: {e}")))?;
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input);
    let normalized = signature.normalize_s();
    Ok(normalized.to_bytes().to_vec())
}

/// Verify a JOSE-form (64-byte `r || s`) ES256 signature against a SPKI
/// PEM public key, rejecting malleable high-S signatures.
pub fn verify_es256_jose_strict(
    public_spki_pem: &str,
    signing_input: &[u8],
    signature_rs: &[u8],
) -> Result<(), JacsError> {
    use p256::ecdsa::signature::Verifier;
    use p256::pkcs8::DecodePublicKey;
    let verifying_key = p256::ecdsa::VerifyingKey::from_public_key_pem(public_spki_pem)
        .map_err(|e| JacsError::CryptoError(format!("ES256 SPKI PEM parse failed: {e}")))?;
    let signature = p256::ecdsa::Signature::from_slice(signature_rs)
        .map_err(|e| JacsError::CryptoError(format!("ES256 signature parse failed: {e}")))?;
    if signature.normalize_s() != signature {
        return Err(JacsError::CryptoError(
            "ES256 signature is malleable (high-S); canonical low-S required".to_string(),
        ));
    }
    verifying_key
        .verify(signing_input, &signature)
        .map_err(|e| JacsError::CryptoError(format!("ES256 verification failed: {e}")))
}

/// Verify a JOSE-form (64-byte `r || s`) ES256 signature against a SPKI
/// PEM public key. Used by exporter tests and JACS-side re-verification;
/// never reachable from native document verification.
pub fn verify_es256_jose(
    public_spki_pem: &str,
    signing_input: &[u8],
    signature_rs: &[u8],
) -> Result<(), JacsError> {
    use p256::ecdsa::signature::Verifier;
    use p256::pkcs8::DecodePublicKey;
    let verifying_key = p256::ecdsa::VerifyingKey::from_public_key_pem(public_spki_pem)
        .map_err(|e| JacsError::CryptoError(format!("ES256 SPKI PEM parse failed: {e}")))?;
    let signature = p256::ecdsa::Signature::from_slice(signature_rs)
        .map_err(|e| JacsError::CryptoError(format!("ES256 signature parse failed: {e}")))?;
    verifying_key
        .verify(signing_input, &signature)
        .map_err(|e| JacsError::CryptoError(format!("ES256 verification failed: {e}")))
}

/// Derive the base64url JWK `x`/`y` coordinates from an ES256 SPKI PEM
/// public key (as written to `jacs.ecosystem.public.pem`).
pub fn jwk_xy_from_spki_pem(pem: &str) -> Result<(String, String), JacsError> {
    use p256::pkcs8::DecodePublicKey;
    let public = p256::PublicKey::from_public_key_pem(pem)
        .map_err(|e| JacsError::CryptoError(format!("ES256 SPKI PEM parse failed: {e}")))?;
    let point = public.to_sec1_point(false);
    jwk_xy_from_sec1(point.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn es256_keypair_generates_and_encodes() {
        let kp = generate_es256_keypair().expect("keygen");
        assert!(!kp.private_pkcs8_der.is_empty());
        assert!(kp.public_spki_pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        assert_eq!(kp.public_sec1_uncompressed.len(), 65);
        assert_eq!(kp.public_sec1_uncompressed[0], 0x04);
        // RFC 7638 thumbprints are 32 bytes -> 43 base64url chars, no padding.
        assert_eq!(kp.kid.len(), 43);
        assert!(!kp.kid.contains('='));
    }

    #[test]
    fn rfc7638_thumbprint_is_deterministic_and_distinct() {
        let a = generate_es256_keypair().expect("keygen");
        let again = rfc7638_thumbprint_p256(&a.public_sec1_uncompressed).expect("thumbprint");
        assert_eq!(a.kid, again);
        let b = generate_es256_keypair().expect("keygen");
        assert_ne!(a.kid, b.kid);
    }

    #[test]
    fn core_m3_sign_es256_jose_always_emits_low_s_and_strict_rejects_high_s() {
        let kp = generate_es256_keypair().expect("keygen");
        for i in 0u32..32 {
            let msg = format!("canonical-low-s-message-{i}");
            let sig_bytes = sign_es256_jose(&kp.private_pkcs8_der, msg.as_bytes()).expect("sign");
            let sig = p256::ecdsa::Signature::from_slice(&sig_bytes).expect("parse sig");
            assert_eq!(
                sig.normalize_s(),
                sig,
                "sign_es256_jose must always output canonical low-S"
            );
            verify_es256_jose(&kp.public_spki_pem, msg.as_bytes(), &sig_bytes)
                .expect("standard verify");
            verify_es256_jose_strict(&kp.public_spki_pem, msg.as_bytes(), &sig_bytes)
                .expect("strict low-S verify");

            // Compute malleable high-S counterpart: s' = n - s.
            let (r, s) = sig.split_scalars();
            let neg_s = -*s;
            let high_s_sig = p256::ecdsa::Signature::from_scalars(r, neg_s).expect("high-S");
            assert_ne!(high_s_sig.normalize_s(), high_s_sig);
            assert!(
                verify_es256_jose_strict(
                    &kp.public_spki_pem,
                    msg.as_bytes(),
                    high_s_sig.to_bytes().as_slice()
                )
                .is_err(),
                "strict verifier must reject high-S malleable signature"
            );
        }
    }

    #[test]
    fn thumbprint_rejects_compressed_points() {
        let err = rfc7638_thumbprint_p256(&[0x02; 33]).expect_err("compressed rejected");
        assert!(err.to_string().contains("SEC1"));
    }
}
