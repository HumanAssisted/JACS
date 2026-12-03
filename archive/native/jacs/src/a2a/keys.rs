//! Key management for A2A integration.
//! Handles dual key generation for JACS plus interoperable Ed25519 A2A keys.

use crate::error::JacsError;
use base64::{Engine as _, engine::general_purpose};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::info;

/// The deliberate FR25 wall (P2 §9.6): ES256 signing IS implemented, but
/// never through this generic caller-chosen-algorithm JWS API — only the
/// named, scope-checked exporters may produce ES256 signatures.
const ES256_JWS_WALL: &str = "ES256 JWS signing is not available through this generic API; \
     use the named exporters (A2A agent card, AP2 mandate, Agreement-v2 VC)";

/// JWK (JSON Web Key) structure
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Jwk {
    pub kty: String,
    pub kid: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub use_: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<String>, // ECDSA / Ed25519 x coordinate
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>, // ECDSA y coordinate
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>, // ECDSA / Ed25519 curve
    #[serde(rename = "pub", skip_serializing_if = "Option::is_none")]
    pub pub_: Option<String>,
    // Preserve restrictions/private/RSA members until algorithm-specific validation.
    #[serde(flatten)]
    pub additional: serde_json::Map<String, Value>,
}

/// Reject RSA key types/algorithms and any RSA or private JWK members.
pub(crate) fn reject_rsa_or_private_jwk_members(jwk: &Jwk) -> Result<(), JacsError> {
    if jwk.kty.trim().eq_ignore_ascii_case("RSA") || crate::crypt::is_rsa_algorithm(&jwk.alg) {
        return Err(JacsError::CryptoError(format!(
            "RSA JWKs (kty='{}', alg='{}') have been removed and are not supported by JACS",
            jwk.kty, jwk.alg
        )));
    }
    for forbidden in [
        "n", "e", "d", "p", "q", "dp", "dq", "qi", "oth", "priv", "k",
    ] {
        if jwk.additional.contains_key(forbidden) {
            return Err(JacsError::CryptoError(format!(
                "JWK contains forbidden RSA or private key member '{forbidden}'"
            )));
        }
    }
    Ok(())
}

/// Ensure any extra flattened JWK fields are limited to public signature
/// verification metadata (`key_ops: ["verify"]`).
pub(crate) fn validate_public_jwk_additional_members(jwk: &Jwk) -> Result<(), JacsError> {
    reject_rsa_or_private_jwk_members(jwk)?;
    for (name, value) in &jwk.additional {
        if name == "key_ops" {
            if value
                .as_array()
                .is_none_or(|ops| ops.as_slice() != [json!("verify")])
            {
                return Err(JacsError::CryptoError(
                    "JWK 'key_ops' must authorize verification only ([\"verify\"])".into(),
                ));
            }
        } else {
            return Err(JacsError::CryptoError(format!(
                "JWK contains unsupported member '{name}'"
            )));
        }
    }
    Ok(())
}

/// Dual key pair for JACS and A2A
pub struct DualKeyPair {
    pub jacs_private_key: Vec<u8>,
    pub jacs_public_key: Vec<u8>,
    pub jacs_algorithm: String,
    pub a2a_private_key: Vec<u8>,
    pub a2a_public_key: Vec<u8>,
    pub a2a_algorithm: String,
}

/// Create dual keys for both JACS (PQC) and A2A compatibility.
/// These keys are ephemeral (in-memory only) - they are NOT persisted to disk
pub fn create_jwk_keys(
    jacs_algorithm: Option<&str>,
    a2a_algorithm: Option<&str>,
) -> Result<DualKeyPair, JacsError> {
    // Default algorithms
    let jacs_alg = jacs_algorithm.unwrap_or("pq2025");
    let a2a_alg = a2a_algorithm.unwrap_or("ring-Ed25519");

    info!(
        "Generating ephemeral dual keys: JACS={}, A2A={}",
        jacs_alg, a2a_alg
    );

    // ES256 keygen helper (P2 Task 004-B): private = PKCS#8 DER, public =
    // SEC1 uncompressed point (65 bytes) so JWK x/y export can slice it.
    // Delegates to the compatibility ES256 module — the STUB CARVE-OUT is
    // deliberate: only key generation and JWK export delegate; the ES256
    // arms of sign_jws / verify_jws below keep returning errors (FR25 —
    // no generic caller-chosen-algorithm ES256 signing surface). That
    // also means the ES256 PRIVATE halves minted here have NO consumer in
    // this module: callers can only export the public half as a JWK, by
    // design.
    let es256_pair = || -> Result<(Vec<u8>, Vec<u8>), JacsError> {
        let mut kp = crate::crypt::es256::generate_es256_keypair()?;
        // MOVE (not copy) the plaintext DER out of its `Zeroizing` wrapper:
        // `DualKeyPair` holds plain ephemeral `Vec<u8>`s for every algorithm,
        // and `mem::take` transfers the allocation so no duplicate plaintext
        // buffer is left behind un-wiped (the emptied wrapper still zeroizes
        // on drop).
        let private = std::mem::take(&mut *kp.private_pkcs8_der);
        Ok((private, kp.public_sec1_uncompressed))
    };

    // Generate keys directly in memory without file persistence
    crate::crypt::ensure_private_key_operation_allowed(jacs_alg, "A2A dual key generation")?;
    crate::crypt::ensure_private_key_operation_allowed(a2a_alg, "A2A dual key generation")?;
    let (jacs_private, jacs_public) = match jacs_alg {
        "pq2025" => crate::crypt::pq2025::generate_keys()?,
        "ring-Ed25519" => crate::crypt::ringwrapper::generate_keys()?,
        "ecdsa" | "es256" | "ES256" => es256_pair()?,
        _ => {
            return Err(JacsError::CryptoError(format!(
                "Unsupported JACS algorithm: {}",
                jacs_alg
            )));
        }
    };

    let (a2a_private, a2a_public) = match a2a_alg {
        "ring-Ed25519" => crate::crypt::ringwrapper::generate_keys()?,
        "ecdsa" | "es256" | "ES256" => es256_pair()?,
        _ => {
            return Err(JacsError::CryptoError(format!(
                "Unsupported A2A algorithm: {}",
                a2a_alg
            )));
        }
    };

    Ok(DualKeyPair {
        jacs_private_key: jacs_private,
        jacs_public_key: jacs_public,
        jacs_algorithm: jacs_alg.to_string(),
        a2a_private_key: a2a_private,
        a2a_public_key: a2a_public,
        a2a_algorithm: a2a_alg.to_string(),
    })
}

/// Export Ed25519 public key as JWK
pub fn export_ed25519_as_jwk(public_key: &[u8], key_id: &str) -> Result<Jwk, JacsError> {
    let key_bytes = match public_key.len() {
        32 => public_key.to_vec(),
        _ => {
            return Err(JacsError::CryptoError(format!(
                "Ed25519 public key must be 32 bytes, got {} bytes",
                public_key.len()
            )));
        }
    };

    Ok(Jwk {
        kty: "OKP".to_string(),
        kid: key_id.to_string(),
        alg: "EdDSA".to_string(),
        use_: "sig".to_string(),
        x: Some(general_purpose::URL_SAFE_NO_PAD.encode(key_bytes)),
        y: None,
        crv: Some("Ed25519".to_string()),
        pub_: None,
        additional: Default::default(),
    })
}

/// Export an ES256 (P-256) public key as JWK from its SEC1 uncompressed
/// point (65 bytes: 0x04 || x || y). P2 Task 004-B stub carve-out: JWK
/// EXPORT delegates to real code; ES256 signing in `sign_jws` does not.
pub fn export_es256_as_jwk(public_key: &[u8], key_id: &str) -> Result<Jwk, JacsError> {
    let (x, y) = crate::crypt::es256::jwk_xy_from_sec1(public_key)?;
    Ok(Jwk {
        kty: "EC".to_string(),
        kid: key_id.to_string(),
        alg: "ES256".to_string(),
        use_: "sig".to_string(),
        x: Some(x),
        y: Some(y),
        crv: Some("P-256".to_string()),
        pub_: None,
        additional: Default::default(),
    })
}

/// Export a public key as JWK based on algorithm
pub fn export_as_jwk(public_key: &[u8], algorithm: &str, key_id: &str) -> Result<Jwk, JacsError> {
    if crate::crypt::is_rsa_algorithm(algorithm) {
        return Err(JacsError::CryptoError(format!(
            "RSA JWK export ('{algorithm}') has been removed and is not supported by JACS"
        )));
    }
    match algorithm {
        "pq2025" | "ML-DSA-87" => {
            let mut jwk = jacs_core::jose::mldsa87_public_jwk(public_key)?;
            jwk["kid"] = json!(key_id);
            Ok(serde_json::from_value(jwk)?)
        }
        "ring-Ed25519" => export_ed25519_as_jwk(public_key, key_id),
        "ecdsa" | "es256" | "ES256" => export_es256_as_jwk(public_key, key_id),
        _ => Err(JacsError::CryptoError(format!(
            "Cannot export {} key as JWK",
            algorithm
        ))),
    }
}

/// Validate a public ML-DSA-87 AKP JWK and its RFC 7638 thumbprint key id.
pub fn mldsa87_jwk_public_key(jwk: &Jwk) -> Result<Vec<u8>, JacsError> {
    let value = serde_json::to_value(jwk)?;
    let key = jacs_core::jose::mldsa87_public_key(&value)?;
    if value["kid"] != jacs_core::jose::mldsa87_public_jwk(&key)?["kid"] {
        return Err(JacsError::CryptoError(
            "ML-DSA-87 JWK kid is not its RFC 7638 thumbprint".into(),
        ));
    }
    Ok(key)
}

/// Convert a public ES256 JWK into SPKI PEM after validating its JOSE shape
/// and RFC 7638 key id.
///
/// This is verification-only: it never accepts or creates private key
/// material. A2A trust uses the returned PEM to verify the card JWS and then
/// validates the same JWK against the native-root-signed compatibility
/// binding.
pub fn es256_jwk_public_pem(jwk: &Jwk) -> Result<String, JacsError> {
    validate_public_jwk_additional_members(jwk)?;
    if jwk.pub_.is_some() {
        return Err(JacsError::CryptoError(
            "ES256 A2A JWK must not contain 'pub' member".into(),
        ));
    }
    if jwk.kty != "EC"
        || jwk.crv.as_deref() != Some("P-256")
        || jwk.alg != "ES256"
        || jwk.use_ != "sig"
    {
        return Err(JacsError::CryptoError(format!(
            "ES256 A2A JWK must declare kty=EC, crv=P-256, alg=ES256, use=sig \
             (got kty={}, crv={:?}, alg={}, use={})",
            jwk.kty, jwk.crv, jwk.alg, jwk.use_
        )));
    }
    let decode_coordinate = |name: &str, encoded: Option<&str>| -> Result<Vec<u8>, JacsError> {
        let encoded = encoded
            .ok_or_else(|| JacsError::CryptoError(format!("ES256 A2A JWK is missing '{name}'")))?;
        let bytes = general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|error| {
                JacsError::CryptoError(format!("ES256 A2A JWK '{name}' is invalid: {error}"))
            })?;
        if bytes.len() != 32 {
            return Err(JacsError::CryptoError(format!(
                "ES256 A2A JWK '{name}' must decode to 32 bytes, got {}",
                bytes.len()
            )));
        }
        Ok(bytes)
    };
    let x = decode_coordinate("x", jwk.x.as_deref())?;
    let y = decode_coordinate("y", jwk.y.as_deref())?;
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    let computed_kid = crate::crypt::es256::rfc7638_thumbprint_p256(&sec1)?;
    if jwk.kid != computed_kid {
        return Err(JacsError::CryptoError(format!(
            "ES256 A2A JWK kid '{}' is not its RFC 7638 thumbprint '{}'",
            jwk.kid, computed_kid
        )));
    }

    use p256::pkcs8::EncodePublicKey;
    let public = p256::PublicKey::from_sec1_bytes(&sec1).map_err(|error| {
        JacsError::CryptoError(format!("ES256 A2A JWK point is invalid: {error}"))
    })?;
    public
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)
        .map_err(|error| {
            JacsError::CryptoError(format!("ES256 A2A JWK SPKI encoding failed: {error}"))
        })
}

/// Create a JWK set document
pub fn create_jwk_set(jwks: Vec<Jwk>) -> Value {
    json!({
        "keys": jwks
    })
}

/// Sign data using JWS with the A2A-compatible key
pub fn sign_jws(
    payload: &[u8],
    private_key: &[u8],
    algorithm: &str,
    key_id: &str,
) -> Result<String, JacsError> {
    if matches!(algorithm, "pq2025" | "ML-DSA-87") {
        crate::crypt::ensure_private_key_operation_allowed("pq2025", "A2A JWS signing")?;
        let signer = jacs_core::Pq2025Signer::from_private_bytes(private_key)?;
        return Ok(jacs_core::jose::sign_mldsa87_jws(payload, &signer, key_id)?);
    }
    crate::crypt::ensure_private_key_operation_allowed(algorithm, "A2A JWS signing")?;

    // Create JWS header. The ES256 arms are a deliberate FR25 wall, not a
    // missing feature: ES256 signing exists but is only reachable through
    // the named, scope-checked exporters.
    let header = json!({
        "alg": match algorithm {
            "ring-Ed25519" => "EdDSA",
            "ecdsa" | "es256" | "ES256" => {
                return Err(JacsError::CryptoError(ES256_JWS_WALL.to_string()));
            }
            _ => return Err(JacsError::CryptoError(format!("Unsupported JWS algorithm: {}", algorithm))),
        },
        "typ": "JWT",
        "kid": key_id
    });

    // Base64url encode header and payload
    let header_b64 = general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let payload_b64 = general_purpose::URL_SAFE_NO_PAD.encode(payload);

    // Create signing input
    let signing_input = format!("{}.{}", header_b64, payload_b64);

    // Sign directly using the crypto wrappers
    let signature = match algorithm {
        "ring-Ed25519" => {
            let sig_b64 =
                crate::crypt::ringwrapper::sign_string(private_key.to_vec(), &signing_input)?;
            general_purpose::STANDARD.decode(&sig_b64)?
        }
        "ecdsa" | "es256" | "ES256" => {
            // Unreachable in practice (the header match above already
            // returned), kept so both arms state the same FR25 wall.
            return Err(JacsError::CryptoError(ES256_JWS_WALL.to_string()));
        }
        _ => {
            return Err(JacsError::CryptoError(format!(
                "Unsupported algorithm: {}",
                algorithm
            )));
        }
    };

    // Base64url encode signature
    let signature_b64 = general_purpose::URL_SAFE_NO_PAD.encode(&signature);

    // Construct JWS compact serialization
    Ok(format!("{}.{}.{}", header_b64, payload_b64, signature_b64))
}

/// Verify a JWS compact serialization using a public key.
///
/// Parses the JWS compact format (`header.payload.signature`), extracts the
/// algorithm from the header, and verifies the signature using the appropriate
/// crypto backend.
///
/// # Arguments
///
/// * `jws` - JWS compact serialization string
/// * `public_key` - The public key bytes for verification
/// * `algorithm` - The key algorithm (for example, "ring-Ed25519")
///
/// # Returns
///
/// `Ok(payload_bytes)` if the signature is valid, or an error if verification fails.
pub fn verify_jws(jws: &str, public_key: &[u8], algorithm: &str) -> Result<Vec<u8>, JacsError> {
    if crate::crypt::is_rsa_algorithm(algorithm) {
        return Err(JacsError::CryptoError(format!(
            "RSA JWS verification ('{algorithm}') has been removed and is not supported by JACS"
        )));
    }
    if matches!(algorithm, "pq2025" | "ML-DSA-87") {
        return Ok(jacs_core::jose::verify_mldsa87_jws(jws, public_key, None)?);
    }
    let parts: Vec<&str> = jws.split('.').collect();
    if parts.len() != 3 {
        return Err(JacsError::CryptoError(format!(
            "Invalid JWS format: expected 3 parts, got {}",
            parts.len()
        )));
    }

    let header_b64 = parts[0];
    let payload_b64 = parts[1];
    let signature_b64_url = parts[2];

    // Decode and validate header
    let header_bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|e| JacsError::CryptoError(format!("Invalid JWS header encoding: {}", e)))?;
    let header: Value = jacs_core::strict_json::parse_strict_json_slice(&header_bytes)
        .map_err(|e| JacsError::CryptoError(format!("Invalid JWS header JSON: {}", e)))?;

    // Verify algorithm matches
    let (expected_alg, expected_typ) = match algorithm {
        "ring-Ed25519" => ("EdDSA", "JWT"),
        "ES256" | "es256" | "ecdsa" => ("ES256", "JOSE"),
        _ => {
            return Err(JacsError::CryptoError(format!(
                "Unsupported JWS verification algorithm: {}",
                algorithm
            )));
        }
    };
    let header_alg = header.get("alg").and_then(Value::as_str).ok_or_else(|| {
        JacsError::CryptoError("JWS protected header is missing required 'alg'".to_string())
    })?;
    if header_alg != expected_alg {
        return Err(JacsError::CryptoError(format!(
            "JWS algorithm mismatch: header says '{}', expected '{}'",
            header_alg, expected_alg
        )));
    }
    let header_typ = header.get("typ").and_then(Value::as_str).ok_or_else(|| {
        JacsError::CryptoError("JWS protected header is missing required 'typ'".to_string())
    })?;
    if header_typ != expected_typ {
        return Err(JacsError::CryptoError(format!(
            "JWS type mismatch: header says '{}', expected '{}' for {}",
            header_typ, expected_typ, expected_alg
        )));
    }

    if header.get("crit").is_some() {
        return Err(JacsError::CryptoError(
            "JWS protected header contains unsupported critical ('crit') extensions".to_string(),
        ));
    }
    if let Some(b64) = header.get("b64")
        && b64.as_bool() != Some(true)
    {
        return Err(JacsError::CryptoError(
            "JWS protected header 'b64' must be omitted or true (RFC 7797 unencoded payloads unsupported)"
                .to_string(),
        ));
    }

    // Reconstruct signing input
    let signing_input = format!("{}.{}", header_b64, payload_b64);

    // Decode the signature from base64url to raw bytes, then re-encode as standard base64
    // (the crypto verify_string functions expect standard base64)
    let signature_bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(signature_b64_url)
        .map_err(|e| JacsError::CryptoError(format!("Invalid JWS signature encoding: {}", e)))?;
    let signature_standard_b64 = general_purpose::STANDARD.encode(&signature_bytes);

    // Verify the signature
    match algorithm {
        "ring-Ed25519" => {
            crate::crypt::ringwrapper::verify_string(
                public_key.to_vec(),
                &signing_input,
                &signature_standard_b64,
            )?;
        }
        "ES256" | "es256" | "ecdsa" => {
            let public_pem = std::str::from_utf8(public_key).map_err(|error| {
                JacsError::CryptoError(format!(
                    "ES256 JWS public key must be UTF-8 SPKI PEM: {error}"
                ))
            })?;
            crate::crypt::es256::verify_es256_jose(
                public_pem,
                signing_input.as_bytes(),
                &signature_bytes,
            )?;
        }
        _ => {
            return Err(JacsError::CryptoError(format!(
                "Unsupported verification algorithm: {}",
                algorithm
            )));
        }
    }

    // Decode and return payload
    let payload = general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| JacsError::CryptoError(format!("Invalid JWS payload encoding: {}", e)))?;

    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_jwk_set() {
        let jwk = Jwk {
            kty: "OKP".to_string(),
            kid: "test-key".to_string(),
            alg: "EdDSA".to_string(),
            use_: "sig".to_string(),
            x: Some("test_x".to_string()),
            y: None,
            crv: Some("Ed25519".to_string()),
            pub_: None,
            additional: Default::default(),
        };

        let jwk_set = create_jwk_set(vec![jwk]);
        assert!(jwk_set["keys"].is_array());
        assert_eq!(jwk_set["keys"][0]["use"], "sig");
        assert!(jwk_set["keys"][0].get("use_").is_none());
        assert!(jwk_set["keys"][0].get("n").is_none());
        assert!(jwk_set["keys"][0].get("e").is_none());
    }

    #[test]
    fn rsa_jwk_and_jws_operations_are_rejected() {
        for alg in [
            "rsa", "RSA-PSS", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
        ] {
            assert!(create_jwk_keys(Some(alg), None).is_err());
            assert!(create_jwk_keys(None, Some(alg)).is_err());
            assert!(export_as_jwk(&[0u8; 32], alg, "kid").is_err());
            assert!(sign_jws(b"hello", &[0u8; 32], alg, "kid").is_err());
            assert!(verify_jws("a.b.c", &[0u8; 32], alg).is_err());
        }

        let rsa_jwk: Jwk = serde_json::from_value(json!({
            "kty": "RSA",
            "kid": "rsa-key",
            "alg": "RS256",
            "use": "sig",
            "n": "AQAB",
            "e": "AQAB"
        }))
        .unwrap();
        assert!(es256_jwk_public_pem(&rsa_jwk).is_err());
        assert!(mldsa87_jwk_public_key(&rsa_jwk).is_err());

        let keys =
            create_jwk_keys(Some("ring-Ed25519"), Some("ES256")).expect("generate ES256 key");
        let kid =
            crate::crypt::es256::rfc7638_thumbprint_p256(&keys.a2a_public_key).expect("thumbprint");
        let valid_jwk = export_as_jwk(&keys.a2a_public_key, "ES256", &kid).expect("export JWK");
        for (field, value) in [
            ("n", json!("modulus")),
            ("e", json!("AQAB")),
            ("d", json!("private")),
            ("p", json!("prime1")),
            ("q", json!("prime2")),
        ] {
            let mut mixed = valid_jwk.clone();
            mixed.additional.insert(field.to_string(), value);
            assert!(
                es256_jwk_public_pem(&mixed).is_err(),
                "ES256 JWK with RSA/private field '{field}' must be rejected"
            );
        }
    }

    #[test]
    fn es256_jwk_to_pem_requires_valid_thumbprint() {
        let keys =
            create_jwk_keys(Some("ring-Ed25519"), Some("ES256")).expect("generate ES256 key");
        let kid =
            crate::crypt::es256::rfc7638_thumbprint_p256(&keys.a2a_public_key).expect("thumbprint");
        let jwk = export_as_jwk(&keys.a2a_public_key, "ES256", &kid).expect("export JWK");
        let pem = es256_jwk_public_pem(&jwk).expect("valid JWK converts to PEM");
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----"));

        let mut substituted = jwk;
        substituted.kid = "attacker-key-id".to_string();
        let error = es256_jwk_public_pem(&substituted)
            .expect_err("a substituted kid must not select this key");
        assert!(error.to_string().contains("thumbprint"));
    }
}
