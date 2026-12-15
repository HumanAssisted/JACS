//! Algorithm eligibility for new protocol grants. Parsing a label does not
//! authorize a key. Callers must also check ownership, resource and lifecycle.

use crate::{CoreError, SigningAlgorithm};
use serde_json::{Value, json};

/// Roles in the protocol-key authorization flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmUse {
    /// Identity signing a new protocol grant. This never selects an identity
    /// algorithm for agent creation or changes legacy verification.
    ProtocolGrantIssuer,
    /// ML-DSA Agent Card signed directly by an eligible identity.
    A2aDirect,
    /// Agent Card signed by a separately authorized protocol key.
    A2aScoped,
    /// Identify an existing scoped key for retirement, even after disabling
    /// its adapter. Only the issuer can sign a retirement record.
    RetireScoped,
}

/// Shared rejection guard for portable policy and native compatibility.
/// A negative result grants no permission. Case folding and trimming apply
/// only to rejection, never to the accepted algorithm vocabulary.
pub fn is_rsa_algorithm(input: &str) -> bool {
    let name = input.trim();
    // Include key sizes, RSA1_5, RSAEncryption, RSASSA and digest-first
    // signature names such as sha256WithRSAEncryption.
    if name
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("rsa"))
        || name
            .as_bytes()
            .windows(7)
            .any(|part| part.eq_ignore_ascii_case(b"withrsa"))
    {
        return true;
    }
    // The PKCS #1 arc must end on a component boundary, distinct from
    // sibling arcs such as 1.2.840.113549.1.10.
    let oid = ["urn:oid:", "oid.", "oid:"]
        .iter()
        .find_map(|prefix| {
            let (head, tail) = name.split_at_checked(prefix.len())?;
            head.eq_ignore_ascii_case(prefix).then_some(tail)
        })
        .unwrap_or(name);
    if oid == "1.2.840.113549.1.1" || oid.starts_with("1.2.840.113549.1.1.") {
        return true;
    }
    [
        "rs1",
        "rs256",
        "rs384",
        "rs512",
        "ps256",
        "ps384",
        "ps512",
        "pkcs1",
        "pkcs#1",
        "insecure_rs1",
    ]
    .iter()
    .any(|alias| name.eq_ignore_ascii_case(alias))
}

/// Classify an identity label before checking its intended use. Existing
/// wire parsers keep their original spellings. Cold SLH-DSA keys belong to
/// the lifecycle interface and have no operational `SigningAlgorithm`.
pub fn classify(input: &str) -> Result<SigningAlgorithm, CoreError> {
    if is_rsa_algorithm(input) {
        return Err(CoreError::AlgorithmForbidden);
    }
    let canonical = crate::identity::canonical_algorithm(input)
        .map_err(|_| CoreError::UnsupportedAlgorithm("unknown".into()))?;
    match canonical {
        crate::slh_dsa::SLH_DSA_SHA2_128S_ALGORITHM
        | crate::slh_dsa::SLH_DSA_SHA2_256S_ALGORITHM => Err(CoreError::ScopeMismatch),
        _ => SigningAlgorithm::from_wire_str(canonical).ok_or(CoreError::ProfileUnavailable),
    }
}

/// Check the algorithm and compiled profile before any key or provider use.
/// Success grants no key access. Callers must check the exact key, signed
/// profile, resource and lifecycle. Failure never selects another algorithm.
pub fn authorize(algorithm: SigningAlgorithm, usage: AlgorithmUse) -> Result<(), CoreError> {
    use AlgorithmUse::{A2aDirect, A2aScoped, ProtocolGrantIssuer, RetireScoped};
    use SigningAlgorithm::{CompositeMldsa87P384, Es256, Pq2025};

    let enabled = match (usage, algorithm) {
        (ProtocolGrantIssuer, Pq2025 | CompositeMldsa87P384) => true,
        (RetireScoped, Pq2025 | Es256) => true,
        (A2aDirect | A2aScoped, Pq2025) => cfg!(feature = "a2a"),
        (A2aScoped, Es256) => cfg!(feature = "a2a-es256"),
        _ => return Err(CoreError::ScopeMismatch),
    };
    enabled.then_some(()).ok_or(CoreError::ProfileUnavailable)
}

/// Static build capabilities. No credentials are provisioned or inspected.
pub fn capabilities() -> Value {
    use AlgorithmUse::{A2aDirect, A2aScoped, ProtocolGrantIssuer};
    use SigningAlgorithm::{CompositeMldsa87P384, Es256, Pq2025};

    json!({
        "identityDefault": Pq2025.as_str(),
        "hybrid": {
            "available": authorize(CompositeMldsa87P384, ProtocolGrantIssuer).is_ok(),
            "algorithm": CompositeMldsa87P384.as_str(),
            "requiresBoth": true,
        },
        "a2a": {
            "directMlDsa87": authorize(Pq2025, A2aDirect).is_ok(),
            "scopedMlDsa87": authorize(Pq2025, A2aScoped).is_ok(),
            "scopedEs256": authorize(Es256, A2aScoped).is_ok(),
        },
        "rsa": false,
        "automaticProvisioning": false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use AlgorithmUse::{A2aDirect, A2aScoped, ProtocolGrantIssuer, RetireScoped};
    use SigningAlgorithm::{CompositeMldsa87P384, Ed25519, Es256, Pq2025};

    #[test]
    fn classification_preserves_identity_and_wire_vocabularies() {
        for (label, algorithm) in [
            ("pq2025", Pq2025),
            ("ML-DSA-87", Pq2025),
            ("Ed25519", Ed25519),
            ("ring-Ed25519", Ed25519),
            ("ES256", Es256),
            ("mldsa87-ecdsa-p384-sha512", CompositeMldsa87P384),
            ("MLDSA87-ECDSA-P384-SHA512", CompositeMldsa87P384),
            ("id-MLDSA87-ECDSA-P384-SHA512", CompositeMldsa87P384),
        ] {
            assert_eq!(classify(label), Ok(algorithm));
        }
        assert_eq!(SigningAlgorithm::from_wire_str("ML-DSA-87"), None);
        assert_eq!(SigningAlgorithm::from_wire_str("Ed25519"), None);
        for label in [
            "slh-dsa-sha2-128s",
            "SLH-DSA-SHA2-128s",
            "slh-dsa-sha2-256s",
            "SLH-DSA-SHA2-256s",
        ] {
            assert_eq!(classify(label), Err(CoreError::ScopeMismatch));
        }
        for label in [
            "PQ2025",
            " es256",
            "ml-dsa-87",
            "ML-DSA-65",
            "1.2.840.113549.1.10.1",
            "1.3.6.1.5.5.7.6.49",
            "unknown\nuser-data",
        ] {
            let err = classify(label).unwrap_err();
            assert_eq!(err.code(), "UnsupportedAlgorithm");
            assert!(!serde_json::to_string(&err).unwrap().contains(label));
        }
    }

    #[test]
    fn forbidden_labels_and_policy_failures_have_safe_stable_codes() {
        for label in [
            "RSA",
            "RSA1_5",
            "rsa1024",
            "rsa2048",
            "RSA3072",
            "rsa4096",
            "rsa8192",
            "rsaEncryption",
            "sha256WithRSAEncryption",
            "SHA512withRSA",
            "rsa-pss-sha512",
            "rsa_pkcs1",
            "RS1",
            "RS256",
            "RS384",
            "RS512",
            "PS256",
            " ps384 ",
            "PS512",
            "RSASSA-PSS",
            "RSASSA-PKCS1-v1_5",
            "RSASSA-PKCS1-v1.5",
            "1.2.840.113549.1.1.1",
            "1.2.840.113549.1.1.10",
            "1.2.840.113549.1.1.11",
            " OID.1.2.840.113549.1.1.12 ",
            "oid:1.2.840.113549.1.1.13",
            "URN:OID:1.2.840.113549.1.1.99",
            "PKCS1",
            "PKCS#1",
            "INSECURE_RS1",
        ] {
            assert_eq!(classify(label), Err(CoreError::AlgorithmForbidden));
        }
        for (err, code) in [
            (CoreError::AlgorithmForbidden, "AlgorithmForbidden"),
            (CoreError::ProfileUnavailable, "ProfileUnavailable"),
            (CoreError::ScopeMismatch, "ScopeMismatch"),
        ] {
            assert_eq!(
                serde_json::to_value(&err).unwrap(),
                json!({
                    "code": code, "message": err.to_string(),
                })
            );
        }
    }

    #[test]
    fn retirement_survives_adapter_removal_without_granting_signing_authority() {
        for algorithm in [Pq2025, Es256] {
            assert_eq!(authorize(algorithm, RetireScoped), Ok(()));
        }
        for algorithm in [Ed25519, CompositeMldsa87P384] {
            assert_eq!(
                authorize(algorithm, RetireScoped),
                Err(CoreError::ScopeMismatch)
            );
        }
        assert_eq!(
            authorize(Es256, ProtocolGrantIssuer),
            Err(CoreError::ScopeMismatch)
        );
        if !cfg!(feature = "a2a-es256") {
            assert_eq!(
                authorize(Es256, A2aScoped),
                Err(CoreError::ProfileUnavailable)
            );
        }
        if !cfg!(feature = "a2a") {
            assert_eq!(
                authorize(Pq2025, A2aScoped),
                Err(CoreError::ProfileUnavailable)
            );
        }
    }

    #[test]
    fn enabled_profiles_never_expand_key_scope() {
        for algorithm in [Pq2025, CompositeMldsa87P384] {
            assert_eq!(authorize(algorithm, ProtocolGrantIssuer), Ok(()));
        }
        for algorithm in [Ed25519, Es256] {
            assert_eq!(
                authorize(algorithm, ProtocolGrantIssuer),
                Err(CoreError::ScopeMismatch)
            );
        }
        for algorithm in [Ed25519, CompositeMldsa87P384] {
            for usage in [A2aDirect, A2aScoped] {
                assert_eq!(authorize(algorithm, usage), Err(CoreError::ScopeMismatch));
            }
        }
        assert_eq!(authorize(Es256, A2aDirect), Err(CoreError::ScopeMismatch));

        let report = capabilities();
        assert_eq!(report["identityDefault"], "pq2025");
        assert_eq!(report["hybrid"]["available"], true);
        assert_eq!(report["hybrid"]["requiresBoth"], true);
        assert_eq!(report["rsa"], false);
        assert_eq!(report["automaticProvisioning"], false);
        for (algorithm, usage, field, enabled) in [
            (Pq2025, A2aDirect, "directMlDsa87", cfg!(feature = "a2a")),
            (Pq2025, A2aScoped, "scopedMlDsa87", cfg!(feature = "a2a")),
            (Es256, A2aScoped, "scopedEs256", cfg!(feature = "a2a-es256")),
        ] {
            let expected = if enabled {
                Ok(())
            } else {
                Err(CoreError::ProfileUnavailable)
            };
            assert_eq!(authorize(algorithm, usage), expected);
            assert_eq!(report["a2a"][field], enabled);
        }
    }
}
