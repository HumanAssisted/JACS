//! Provenance wrapping for A2A artifacts (v0.4.0)

use crate::a2a::{A2AArtifact, A2AMessage};
use crate::agent::{
    AGENT_SIGNATURE_FIELDNAME, Agent, boilerplate::BoilerPlate, document::DocumentTraits,
};
use crate::error::JacsError;
use crate::schema::utils::ValueExt;
use crate::time_utils;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::{info, warn};
use uuid::Uuid;

/// Verification status indicating whether and how a signature was verified
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationStatus {
    /// Signature was cryptographically verified
    Verified,
    /// Signature is from the current agent (self-signed) and was verified
    SelfSigned,
    /// Signature is from a foreign agent and could not be verified because
    /// the public key is not available. The signature may or may not be valid.
    Unverified { reason: String },
    /// Signature verification failed - the signature is invalid
    Invalid { reason: String },
}

impl VerificationStatus {
    /// Returns true if the signature was cryptographically verified
    pub fn is_verified(&self) -> bool {
        matches!(
            self,
            VerificationStatus::Verified | VerificationStatus::SelfSigned
        )
    }

    /// Returns true if the signature could not be verified due to missing public key
    pub fn is_unverified(&self) -> bool {
        matches!(self, VerificationStatus::Unverified { .. })
    }

    /// Returns true if the signature was checked and found to be invalid
    pub fn is_invalid(&self) -> bool {
        matches!(self, VerificationStatus::Invalid { .. })
    }
}

fn resolve_foreign_public_key(
    agent: &Agent,
    document: &Value,
) -> Result<(Vec<u8>, String), String> {
    crate::key_resolution::resolve_document_key(agent, document)
        .map(|key| (key.public_key, key.algorithm))
        .map_err(|error| error.to_string())
}

fn verify_with_resolved_key(
    agent: &Agent,
    wrapped_artifact: &Value,
    signature_info: &Value,
    public_key: Vec<u8>,
    public_key_enc_type: String,
) -> Result<(), String> {
    let signature = signature_info
        .get_str("signature")
        .ok_or_else(|| "No signature found in jacsSignature".to_string())?;
    if !crate::key_resolution::document_key_matches(wrapped_artifact, &public_key) {
        return Err("Resolved public key does not match the signed reference".into());
    }

    let explicit_alg = if public_key_enc_type.is_empty() {
        signature_info
            .get_str("signingAlgorithm")
            .map(|s| s.to_string())
    } else {
        Some(public_key_enc_type)
    };

    agent
        .signature_verification_procedure(
            wrapped_artifact,
            None,
            AGENT_SIGNATURE_FIELDNAME,
            public_key,
            explicit_alg,
            None,
            Some(signature.to_string()),
        )
        .map_err(|e| format!("Signature verification failed: {}", e))
}

/// Wrap an A2A artifact with JACS provenance signature
pub fn wrap_artifact_with_provenance(
    agent: &mut Agent,
    artifact: Value,
    artifact_type: &str,
    parent_signatures: Option<Vec<Value>>,
) -> Result<Value, JacsError> {
    // Create a JACS header for the artifact
    let artifact_id = Uuid::new_v4().to_string();
    let artifact_version = Uuid::new_v4().to_string();

    let mut wrapped_artifact = json!({
        "jacsId": artifact_id,
        "jacsVersion": artifact_version,
        "jacsType": format!("a2a-{}", artifact_type),
        "jacsLevel": "artifact",
        "jacsPreviousVersion": null,
        "jacsVersionDate": time_utils::now_rfc3339(),
        "$schema": "https://jacs.sh/schemas/header/v1/header.schema.json",
        "a2aArtifact": artifact,
    });

    // Add parent signatures if this is part of a chain
    if let Some(parents) = parent_signatures {
        wrapped_artifact["jacsParentSignatures"] = json!(parents);
    }

    // Sign the wrapped artifact
    let signature = agent.signing_procedure(&wrapped_artifact, None, AGENT_SIGNATURE_FIELDNAME)?;
    wrapped_artifact[AGENT_SIGNATURE_FIELDNAME] = signature;

    // Add SHA256 hash
    let document_hash = agent.hash_doc(&wrapped_artifact)?;
    wrapped_artifact[crate::agent::SHA256_FIELDNAME] = json!(document_hash);

    info!("Successfully wrapped A2A artifact with JACS provenance");
    Ok(wrapped_artifact)
}

/// Wrap a typed A2A Artifact (v0.4.0) with JACS provenance signature.
pub fn wrap_a2a_artifact_with_provenance(
    agent: &mut Agent,
    artifact: &A2AArtifact,
    parent_signatures: Option<Vec<Value>>,
) -> Result<Value, JacsError> {
    let artifact_value = serde_json::to_value(artifact)?;
    wrap_artifact_with_provenance(agent, artifact_value, "artifact", parent_signatures)
}

/// Wrap a typed A2A Message (v0.4.0) with JACS provenance signature.
pub fn wrap_a2a_message_with_provenance(
    agent: &mut Agent,
    message: &A2AMessage,
    parent_signatures: Option<Vec<Value>>,
) -> Result<Value, JacsError> {
    let message_value = serde_json::to_value(message)?;
    wrap_artifact_with_provenance(agent, message_value, "message", parent_signatures)
}

/// Verify a JACS-wrapped A2A artifact
///
/// This function verifies the signature on a wrapped artifact. The verification
/// status indicates whether the signature could be verified:
///
/// - `Verified` or `SelfSigned`: The signature was cryptographically verified
/// - `Unverified`: The signature could not be verified because the public key
///   for the signing agent is not available (foreign agent, no registry lookup)
/// - `Invalid`: The signature was checked and found to be invalid
///
/// For foreign agents (agents other than the current agent), the public key
/// is resolved via configured key resolution order (`local`, `dns`, `registry`).
/// DNS discovery fetches an HTTPS key pinned to the raw DNS digest. Discovery
/// supplies integrity candidates and does not enroll or authorize an identity.
const MAX_PROVENANCE_DEPTH: usize = 32;
const MAX_PROVENANCE_NODES: usize = 256;

pub fn verify_wrapped_artifact(
    agent: &Agent,
    wrapped_artifact: &Value,
) -> Result<VerificationResult, JacsError> {
    let mut remaining_nodes = MAX_PROVENANCE_NODES;
    verify_wrapped_artifact_bounded(agent, wrapped_artifact, 0, &mut remaining_nodes)
        .map(|(result, _)| result)
}

fn verify_wrapped_artifact_bounded(
    agent: &Agent,
    wrapped_artifact: &Value,
    depth: usize,
    remaining_nodes: &mut usize,
) -> Result<(VerificationResult, Option<(Vec<u8>, String)>), JacsError> {
    // First verify the hash
    if let Err(e) = agent.verify_hash(wrapped_artifact) {
        return Ok((
            VerificationResult {
                status: VerificationStatus::Invalid {
                    reason: format!("Hash verification failed: {}", e),
                },
                valid: false,
                signer_id: String::new(),
                signer_version: String::new(),
                artifact_type: wrapped_artifact.get_str_or("jacsType", "unknown"),
                timestamp: wrapped_artifact.get_str_or("jacsVersionDate", ""),
                parent_signatures_valid: false,
                parent_verification_results: vec![],
                original_artifact: wrapped_artifact
                    .get("a2aArtifact")
                    .cloned()
                    .unwrap_or(Value::Null),
                trust_level: None,
                trust_assessment: None,
            },
            None,
        ));
    }

    // Get the signer's public key info
    let signature_info = wrapped_artifact
        .get(AGENT_SIGNATURE_FIELDNAME)
        .ok_or("No JACS signature found")?;

    let agent_id = signature_info
        .get_str("agentID")
        .ok_or("No agent ID in signature")?;
    let agent_version = signature_info
        .get_str("agentVersion")
        .ok_or("No agent version in signature")?;

    // Check if this is a self-signed document
    let current_agent_id = agent.get_id().ok();
    let (status, valid, verified_key_and_alg) =
        match resolve_foreign_public_key(agent, wrapped_artifact) {
            Ok((public_key, algorithm)) => {
                let is_self_signed = current_agent_id.as_deref() == Some(agent_id.as_str())
                    && agent.get_public_key().ok().as_ref() == Some(&public_key);
                match verify_with_resolved_key(
                    agent,
                    wrapped_artifact,
                    signature_info,
                    public_key.clone(),
                    algorithm.clone(),
                ) {
                    Ok(()) => (
                        if is_self_signed {
                            VerificationStatus::SelfSigned
                        } else {
                            VerificationStatus::Verified
                        },
                        true,
                        Some((public_key, algorithm)),
                    ),
                    Err(reason) => (VerificationStatus::Invalid { reason }, false, None),
                }
            }
            Err(reason) => {
                warn!(
                    "Could not resolve signature key for agent {}: {}",
                    agent_id, reason
                );
                (VerificationStatus::Unverified { reason }, false, None)
            }
        };

    // Extract the original A2A artifact
    let original_artifact = wrapped_artifact
        .get("a2aArtifact")
        .ok_or("No A2A artifact found in wrapper")?;

    // Verify parent signatures if present
    let (parent_signatures_valid, parent_verification_results) =
        verify_parent_signatures_bounded(agent, wrapped_artifact, depth, remaining_nodes)?;

    Ok((
        VerificationResult {
            status,
            valid,
            signer_id: agent_id.clone(),
            signer_version: agent_version.clone(),
            artifact_type: wrapped_artifact.get_str_or("jacsType", "unknown"),
            timestamp: wrapped_artifact.get_str_or("jacsVersionDate", ""),
            parent_signatures_valid,
            parent_verification_results,
            original_artifact: original_artifact.clone(),
            trust_level: None,
            trust_assessment: None,
        },
        verified_key_and_alg,
    ))
}

fn canonical_a2a_alg(alg: &str) -> String {
    jacs_core::SigningAlgorithm::from_wire_str(alg)
        .map(|a| a.as_str().to_string())
        .unwrap_or_else(|| alg.trim().to_ascii_lowercase())
}

fn card_expected_identity(
    remote_card: &super::AgentCard,
    assessment: &super::trust::TrustAssessment,
) -> (Option<String>, Option<String>) {
    let raw_id = remote_card
        .metadata
        .as_ref()
        .and_then(|m| m.get("jacsId"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| assessment.agent_id.clone());
    let explicit_version = remote_card
        .metadata
        .as_ref()
        .and_then(|m| m.get("jacsVersion"))
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_string);

    match raw_id {
        Some(id) => {
            if let Some((base_id, embedded_ver)) = id.split_once(':') {
                (
                    Some(base_id.to_string()),
                    explicit_version
                        .or_else(|| (!embedded_ver.is_empty()).then(|| embedded_ver.to_string())),
                )
            } else {
                (Some(id), explicit_version)
            }
        }
        None => (None, explicit_version),
    }
}

/// Verify a JACS-wrapped A2A artifact with trust policy enforcement.
///
/// This combines cryptographic signature verification with trust policy
/// evaluation. The remote agent's Agent Card is assessed against the
/// specified trust policy, and the trust level is included in the result
/// only when cryptographic verification succeeds and binds the verified
/// artifact signer to the assessed Agent Card identity.
///
/// # Arguments
///
/// * `agent` - The local agent performing the verification
/// * `wrapped_artifact` - The JACS-wrapped artifact to verify
/// * `remote_card` - The remote agent's A2A Agent Card
/// * `policy` - The trust policy to apply
///
/// # Returns
///
/// A `VerificationResult` with `trust_level` and `trust_assessment` populated.
/// If the trust policy rejects the agent, `valid` is set to `false` and
/// `status` reflects the rejection reason.
pub fn verify_wrapped_artifact_with_policy(
    agent: &Agent,
    wrapped_artifact: &Value,
    remote_card: &super::AgentCard,
    policy: super::trust::A2ATrustPolicy,
) -> Result<VerificationResult, JacsError> {
    use super::trust::{TrustLevel, assess_a2a_agent_with_key};

    // First perform the trust assessment and capture the verified card signing authority
    let (assessment, verified_card_sig, trust_store_key) =
        assess_a2a_agent_with_key(agent, remote_card, policy);

    if !assessment.allowed {
        // Trust policy rejected the agent — short-circuit without crypto verification
        info!(
            policy = %policy,
            trust_level = %assessment.trust_level,
            reason = %assessment.reason,
            "A2A trust policy rejected remote agent"
        );
        return Ok(VerificationResult {
            status: VerificationStatus::Invalid {
                reason: assessment.reason.clone(),
            },
            valid: false,
            signer_id: assessment.agent_id.clone().unwrap_or_default(),
            signer_version: String::new(),
            artifact_type: wrapped_artifact.get_str_or("jacsType", "unknown"),
            timestamp: wrapped_artifact.get_str_or("jacsVersionDate", ""),
            parent_signatures_valid: false,
            parent_verification_results: vec![],
            original_artifact: wrapped_artifact
                .get("a2aArtifact")
                .cloned()
                .unwrap_or(Value::Null),
            trust_level: Some(assessment.trust_level),
            trust_assessment: Some(assessment),
        });
    }

    // Trust policy accepted the agent — proceed with cryptographic verification
    let mut remaining_nodes = MAX_PROVENANCE_NODES;
    let (mut result, verified_artifact_key) =
        verify_wrapped_artifact_bounded(agent, wrapped_artifact, 0, &mut remaining_nodes)?;

    if !result.valid {
        // Never stamp ExplicitlyTrusted or JacsVerified onto an invalid/unverified artifact;
        // preserve Untrusted when policy was Open.
        result.trust_level =
            (assessment.trust_level == TrustLevel::Untrusted).then_some(TrustLevel::Untrusted);
        result.trust_assessment = Some(assessment);
        return Ok(result);
    }

    let (expected_id, expected_version) = card_expected_identity(remote_card, &assessment);
    let requires_bound_identity = matches!(
        assessment.trust_level,
        TrustLevel::ExplicitlyTrusted | TrustLevel::JacsVerified
    );

    let identity_mismatch = match expected_id.as_deref() {
        Some(expected_id) if result.signer_id != expected_id => Some(format!(
            "Artifact signer '{}' does not match assessed Agent Card identity '{}'",
            result.signer_id, expected_id
        )),
        None if requires_bound_identity => Some(
            "Assessed Agent Card lacks a JACS agent identity to bind to the verified artifact"
                .to_string(),
        ),
        _ => match expected_version.as_deref() {
            Some(expected_ver) if result.signer_version != expected_ver => Some(format!(
                "Artifact signer version '{}' does not match assessed Agent Card version '{}'",
                result.signer_version, expected_ver
            )),
            _ => None,
        },
    };

    // Cryptographic key & algorithm authority binding: never inherit a card's
    // JacsVerified / ExplicitlyTrusted assessment from string ID/version match alone.
    let authority_mismatch = if identity_mismatch.is_none() && requires_bound_identity {
        match (verified_card_sig.as_ref(), verified_artifact_key.as_ref()) {
            (Some(card_sig), Some((art_key, art_alg))) => {
                let direct_card_match = art_key == &card_sig.public_key
                    && canonical_a2a_alg(art_alg) == canonical_a2a_alg(&card_sig.algorithm);
                // When ExplicitlyTrusted, assess_a2a_agent already verified the authenticated
                // native-root -> compatibility-card delegation binding, so an artifact signed
                // by that explicitly trusted native root key also shares the same authority.
                let authenticated_native_root_match = assessment.trust_level
                    == TrustLevel::ExplicitlyTrusted
                    && trust_store_key.as_deref().is_some_and(|store_key| {
                        crate::trust::get_trusted_public_key(store_key)
                            .ok()
                            .is_some_and(|trusted_pk| trusted_pk == *art_key)
                            && crate::trust::get_trusted_agent(store_key)
                                .ok()
                                .and_then(|json| serde_json::from_str::<Value>(&json).ok())
                                .and_then(|v| {
                                    v.get("jacsSignature")
                                        .and_then(|s| s.get("signingAlgorithm"))
                                        .and_then(Value::as_str)
                                        .map(str::to_string)
                                })
                                .is_none_or(|trusted_alg| {
                                    canonical_a2a_alg(&trusted_alg) == canonical_a2a_alg(art_alg)
                                })
                    });
                if direct_card_match || authenticated_native_root_match {
                    None
                } else {
                    Some(
                        "Artifact verifying key/algorithm does not match the assessed Agent Card's cryptographic signing authority"
                            .to_string(),
                    )
                }
            }
            _ => Some(
                "Missing verified Agent Card or artifact signing key for cryptographic authority binding"
                    .to_string(),
            ),
        }
    } else {
        None
    };

    if let Some(reason) = identity_mismatch.or(authority_mismatch) {
        result.valid = false;
        result.status = VerificationStatus::Invalid { reason };
        result.trust_level = None;
        result.trust_assessment = Some(assessment);
        return Ok(result);
    }

    // Verified artifact signer matches the assessed Agent Card identity.
    result.trust_level = Some(assessment.trust_level);
    result.trust_assessment = Some(assessment);

    info!(
        policy = %policy,
        trust_level = ?result.trust_level,
        crypto_valid = result.valid,
        "A2A artifact verified with trust policy"
    );

    Ok(result)
}

/// Verify parent signatures in a chain of custody with depth and node budgets.
///
/// Returns (all_valid, individual_results) where all_valid is true only if
/// all parent signatures and their ancestor chains were successfully verified.
fn verify_parent_signatures_bounded(
    agent: &Agent,
    wrapped_artifact: &Value,
    depth: usize,
    remaining_nodes: &mut usize,
) -> Result<(bool, Vec<ParentVerificationResult>), JacsError> {
    let parents = match wrapped_artifact.get("jacsParentSignatures") {
        Some(Value::Array(arr)) => arr,
        Some(_) => return Err("Invalid jacsParentSignatures: must be an array".into()),
        None => return Ok((true, vec![])), // No parents = valid chain
    };

    if parents.is_empty() {
        return Ok((true, vec![]));
    }

    if depth >= MAX_PROVENANCE_DEPTH {
        return Ok((
            false,
            vec![ParentVerificationResult {
                index: 0,
                artifact_id: "depth-limit".to_string(),
                signer_id: "unknown".to_string(),
                status: VerificationStatus::Invalid {
                    reason: format!(
                        "Provenance parent chain exceeded maximum depth of {MAX_PROVENANCE_DEPTH}"
                    ),
                },
                verified: false,
            }],
        ));
    }

    let mut results = Vec::with_capacity(parents.len().min(*remaining_nodes + 1));
    let mut all_valid = true;

    for (index, parent) in parents.iter().enumerate() {
        let parent_id = parent.get_str_or("jacsId", "unknown");
        let parent_signer =
            parent.get_path_str_or(&[AGENT_SIGNATURE_FIELDNAME, "agentID"], "unknown");

        if *remaining_nodes == 0 {
            all_valid = false;
            results.push(ParentVerificationResult {
                index,
                artifact_id: parent_id,
                signer_id: parent_signer,
                status: VerificationStatus::Invalid {
                    reason: format!(
                        "Provenance chain exceeded maximum verification node budget of {MAX_PROVENANCE_NODES}"
                    ),
                },
                verified: false,
            });
            break;
        }
        *remaining_nodes -= 1;

        let verification =
            match verify_wrapped_artifact_bounded(agent, parent, depth + 1, remaining_nodes) {
                Ok((result, _)) => {
                    let verified = result.valid && result.parent_signatures_valid;
                    let status = if result.valid && !result.parent_signatures_valid {
                        VerificationStatus::Invalid {
                            reason: "Ancestor parent signature verification failed".to_string(),
                        }
                    } else {
                        result.status
                    };
                    if !verified {
                        all_valid = false;
                    }
                    ParentVerificationResult {
                        index,
                        artifact_id: parent_id,
                        signer_id: parent_signer,
                        status,
                        verified,
                    }
                }
                Err(e) => {
                    all_valid = false;
                    ParentVerificationResult {
                        index,
                        artifact_id: parent_id,
                        signer_id: parent_signer,
                        status: VerificationStatus::Invalid {
                            reason: format!("Verification error: {}", e),
                        },
                        verified: false,
                    }
                }
            };

        results.push(verification);
    }

    Ok((all_valid, results))
}

/// Result of parent signature verification
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParentVerificationResult {
    /// Index in the parent signatures array
    pub index: usize,
    /// ID of the parent artifact
    pub artifact_id: String,
    /// ID of the agent that signed the parent
    pub signer_id: String,
    /// Verification status
    pub status: VerificationStatus,
    /// Whether the signature was verified (convenience field)
    pub verified: bool,
}

/// Result of artifact verification
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationResult {
    /// Detailed verification status
    pub status: VerificationStatus,
    /// Whether the signature was cryptographically verified.
    /// This is false for both Invalid and Unverified statuses.
    pub valid: bool,
    /// ID of the signing agent
    pub signer_id: String,
    /// Version of the signing agent
    pub signer_version: String,
    /// Type of the artifact (e.g., "a2a-task", "a2a-message")
    pub artifact_type: String,
    /// Timestamp when the artifact was signed
    pub timestamp: String,
    /// Whether all parent signatures in the chain are valid
    pub parent_signatures_valid: bool,
    /// Individual verification results for each parent signature
    pub parent_verification_results: Vec<ParentVerificationResult>,
    /// The original A2A artifact that was wrapped
    pub original_artifact: Value,
    /// Trust level of the signing agent (set when policy-based verification is used)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_level: Option<super::trust::TrustLevel>,
    /// Trust policy assessment details (set when policy-based verification is used)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_assessment: Option<super::trust::TrustAssessment>,
}

/// Create a chain of custody document for multi-agent workflows
pub fn create_chain_of_custody(artifacts: Vec<Value>) -> Result<Value, JacsError> {
    let mut chain = Vec::new();

    for artifact in artifacts {
        if let Some(sig) = artifact.get(AGENT_SIGNATURE_FIELDNAME) {
            let entry = json!({
                "artifactId": artifact.get("jacsId"),
                "artifactType": artifact.get("jacsType"),
                "timestamp": artifact.get("jacsVersionDate"),
                "agentId": sig.get("agentID"),
                "agentVersion": sig.get("agentVersion"),
                "signatureHash": sig.get("publicKeyHash"),
            });
            chain.push(entry);
        }
    }

    Ok(json!({
        "chainOfCustody": chain,
        "created": time_utils::now_rfc3339(),
        "totalArtifacts": chain.len(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verification_status_is_verified() {
        assert!(VerificationStatus::Verified.is_verified());
        assert!(VerificationStatus::SelfSigned.is_verified());
        assert!(
            !VerificationStatus::Unverified {
                reason: "test".to_string()
            }
            .is_verified()
        );
        assert!(
            !VerificationStatus::Invalid {
                reason: "test".to_string()
            }
            .is_verified()
        );
    }

    #[test]
    fn test_verification_status_is_unverified() {
        assert!(!VerificationStatus::Verified.is_unverified());
        assert!(!VerificationStatus::SelfSigned.is_unverified());
        assert!(
            VerificationStatus::Unverified {
                reason: "test".to_string()
            }
            .is_unverified()
        );
        assert!(
            !VerificationStatus::Invalid {
                reason: "test".to_string()
            }
            .is_unverified()
        );
    }

    #[test]
    fn test_verification_status_is_invalid() {
        assert!(!VerificationStatus::Verified.is_invalid());
        assert!(!VerificationStatus::SelfSigned.is_invalid());
        assert!(
            !VerificationStatus::Unverified {
                reason: "test".to_string()
            }
            .is_invalid()
        );
        assert!(
            VerificationStatus::Invalid {
                reason: "test".to_string()
            }
            .is_invalid()
        );
    }

    #[test]
    fn test_verification_result_creation() {
        let result = VerificationResult {
            status: VerificationStatus::SelfSigned,
            valid: true,
            signer_id: "test-agent".to_string(),
            signer_version: "v1".to_string(),
            artifact_type: "a2a-task".to_string(),
            timestamp: time_utils::now_rfc3339(),
            parent_signatures_valid: true,
            parent_verification_results: vec![],
            original_artifact: json!({"test": "data"}),
            trust_level: None,
            trust_assessment: None,
        };

        assert!(result.valid);
        assert!(result.status.is_verified());
        assert_eq!(result.signer_id, "test-agent");
    }

    #[test]
    fn test_create_chain_of_custody_empty() {
        let chain = create_chain_of_custody(vec![]).unwrap();
        assert_eq!(chain["totalArtifacts"], 0);
    }

    #[test]
    fn test_verification_result_serialization() {
        let result = VerificationResult {
            status: VerificationStatus::Unverified {
                reason: "No public key".to_string(),
            },
            valid: false,
            signer_id: "foreign-agent".to_string(),
            signer_version: "v2".to_string(),
            artifact_type: "a2a-message".to_string(),
            timestamp: "2024-01-01T00:00:00Z".to_string(),
            parent_signatures_valid: true,
            parent_verification_results: vec![],
            original_artifact: json!({"message": "hello"}),
            trust_level: None,
            trust_assessment: None,
        };

        // Should be serializable to JSON
        let json = serde_json::to_string(&result).expect("serialization should succeed");
        assert!(json.contains("Unverified"));
        assert!(json.contains("foreign-agent"));
    }

    // =========================================================================
    // verify_wrapped_artifact_with_policy tests
    // =========================================================================

    use crate::a2a::trust::{A2ATrustPolicy, TrustLevel};
    use crate::a2a::{
        A2A_PROTOCOL_VERSION, AgentCapabilities, AgentCard, AgentExtension, AgentInterface,
        JACS_EXTENSION_URI,
    };

    /// Create a minimal Agent Card for trust policy tests.
    fn make_test_card(
        name: &str,
        with_jacs_extension: bool,
        agent_id: Option<&str>,
        version: Option<&str>,
    ) -> AgentCard {
        let extensions = if with_jacs_extension {
            Some(vec![AgentExtension {
                uri: JACS_EXTENSION_URI.to_string(),
                description: Some("JACS provenance".to_string()),
                required: Some(false),
            }])
        } else {
            None
        };

        let metadata = match (agent_id, version) {
            (Some(id), Some(ver)) => Some(json!({
                "jacsId": id,
                "jacsVersion": ver,
            })),
            (Some(id), None) => Some(json!({ "jacsId": id })),
            _ => None,
        };

        AgentCard {
            name: name.to_string(),
            description: format!("Test agent: {}", name),
            version: "1.0".to_string(),
            protocol_versions: vec![A2A_PROTOCOL_VERSION.to_string()],
            supported_interfaces: vec![AgentInterface {
                url: "https://test.example.com".to_string(),
                protocol_binding: "jsonrpc".to_string(),
                tenant: None,
            }],
            default_input_modes: vec!["text/plain".to_string()],
            default_output_modes: vec!["text/plain".to_string()],
            capabilities: AgentCapabilities {
                streaming: None,
                push_notifications: None,
                extended_agent_card: None,
                extensions,
            },
            skills: vec![],
            provider: None,
            documentation_url: None,
            icon_url: None,
            security_schemes: None,
            security: None,
            signatures: None,
            metadata,
        }
    }

    /// Create a dummy wrapped artifact (not cryptographically valid).
    fn make_dummy_wrapped_artifact(artifact_type: &str, agent_id: &str) -> Value {
        json!({
            "jacsId": "artifact-test-001",
            "jacsVersion": "v1",
            "jacsType": format!("a2a-{}", artifact_type),
            "jacsLevel": "artifact",
            "jacsVersionDate": "2025-01-01T00:00:00Z",
            "$schema": "https://jacs.sh/schemas/header/v1/header.schema.json",
            "a2aArtifact": { "test": "data" },
            "jacsSignature": {
                "agentID": agent_id,
                "agentVersion": "v1",
                "publicKeyHash": "abc123",
                "signature": "deadbeef",
            }
        })
    }

    #[test]
    fn test_policy_open_accepts_non_jacs_agent() {
        let agent = crate::get_empty_agent();
        let card = make_test_card("plain-agent", false, None, None);
        let artifact = make_dummy_wrapped_artifact("task", "foreign-agent");

        let result =
            verify_wrapped_artifact_with_policy(&agent, &artifact, &card, A2ATrustPolicy::Open)
                .unwrap();

        // Open policy always allows — trust level should be Untrusted
        assert_eq!(result.trust_level, Some(TrustLevel::Untrusted));
        assert!(result.trust_assessment.is_some());
        assert!(result.trust_assessment.as_ref().unwrap().allowed);
    }

    #[test]
    fn test_policy_open_accepts_jacs_agent() {
        let agent = crate::get_empty_agent();
        let card = make_test_card("jacs-agent", true, Some("agent-1"), Some("v1"));
        let artifact = make_dummy_wrapped_artifact("message", "agent-1");

        let result =
            verify_wrapped_artifact_with_policy(&agent, &artifact, &card, A2ATrustPolicy::Open)
                .unwrap();

        // Test card has no signatures so card_signature_verified=false → Untrusted.
        // Open policy still allows the agent regardless of trust level.
        assert_eq!(result.trust_level, Some(TrustLevel::Untrusted));
        assert!(result.trust_assessment.as_ref().unwrap().allowed);
    }

    #[test]
    fn test_policy_verified_rejects_non_jacs_agent() {
        let agent = crate::get_empty_agent();
        let card = make_test_card("plain-agent", false, Some("no-jacs"), Some("v1"));
        let artifact = make_dummy_wrapped_artifact("task", "no-jacs");

        let result =
            verify_wrapped_artifact_with_policy(&agent, &artifact, &card, A2ATrustPolicy::Verified)
                .unwrap();

        // Verified policy should reject non-JACS agent
        assert!(!result.valid);
        assert_eq!(result.trust_level, Some(TrustLevel::Untrusted));
        assert!(!result.trust_assessment.as_ref().unwrap().allowed);
        assert!(
            result
                .trust_assessment
                .as_ref()
                .unwrap()
                .reason
                .contains("does not declare JACS provenance")
        );
    }

    #[test]
    fn test_policy_verified_rejects_unsigned_jacs_agent() {
        let agent = crate::get_empty_agent();
        let card = make_test_card("jacs-agent", true, Some("agent-2"), Some("v1"));
        let artifact = make_dummy_wrapped_artifact("task", "agent-2");

        let result =
            verify_wrapped_artifact_with_policy(&agent, &artifact, &card, A2ATrustPolicy::Verified)
                .unwrap();

        // Test card declares JACS extension but has no signatures,
        // so card_signature_verified=false → Untrusted.
        // Verified policy rejects Untrusted agents.
        assert!(!result.valid);
        assert_eq!(result.trust_level, Some(TrustLevel::Untrusted));
        assert!(!result.trust_assessment.as_ref().unwrap().allowed);
    }

    #[test]
    fn test_policy_strict_rejects_jacs_not_trusted_agent() {
        let agent = crate::get_empty_agent();
        let card = make_test_card(
            "jacs-not-trusted",
            true,
            Some("550e8400-e29b-41d4-a716-446655440077"),
            Some("550e8400-e29b-41d4-a716-446655440078"),
        );
        let artifact = make_dummy_wrapped_artifact("task", "550e8400-e29b-41d4-a716-446655440077");

        let result =
            verify_wrapped_artifact_with_policy(&agent, &artifact, &card, A2ATrustPolicy::Strict)
                .unwrap();

        // Strict policy rejects agents not in trust store.
        // Test card has no signatures so trust_level=Untrusted (not JacsVerified).
        assert!(!result.valid);
        assert_eq!(result.trust_level, Some(TrustLevel::Untrusted));
        assert!(!result.trust_assessment.as_ref().unwrap().allowed);
        assert!(
            result
                .trust_assessment
                .as_ref()
                .unwrap()
                .reason
                .contains("not in the local trust store")
        );
    }

    #[test]
    fn test_policy_strict_rejects_non_jacs_agent() {
        let agent = crate::get_empty_agent();
        let card = make_test_card("plain-untrusted", false, None, None);
        let artifact = make_dummy_wrapped_artifact("task", "unknown");

        let result =
            verify_wrapped_artifact_with_policy(&agent, &artifact, &card, A2ATrustPolicy::Strict)
                .unwrap();

        assert!(!result.valid);
        assert_eq!(result.trust_level, Some(TrustLevel::Untrusted));
        assert!(!result.trust_assessment.as_ref().unwrap().allowed);
    }

    #[test]
    fn test_policy_rejection_preserves_artifact_type() {
        let agent = crate::get_empty_agent();
        let card = make_test_card("rejected-agent", false, Some("rej-1"), Some("v1"));
        let artifact = make_dummy_wrapped_artifact("message", "rej-1");

        let result =
            verify_wrapped_artifact_with_policy(&agent, &artifact, &card, A2ATrustPolicy::Verified)
                .unwrap();

        assert!(!result.valid);
        assert_eq!(result.artifact_type, "a2a-message");
        assert_eq!(result.original_artifact, json!({ "test": "data" }));
    }

    #[test]
    fn test_policy_open_proceeds_to_crypto_verification() {
        let agent = crate::get_empty_agent();
        let card = make_test_card("open-agent", false, Some("agent-open"), Some("v1"));
        // Dummy artifact with no valid hash — crypto verification will fail
        let artifact = make_dummy_wrapped_artifact("task", "agent-open");

        let result =
            verify_wrapped_artifact_with_policy(&agent, &artifact, &card, A2ATrustPolicy::Open)
                .unwrap();

        // Trust check passes (Open), but crypto verification should fail
        // (dummy artifact doesn't have a real hash/signature)
        assert!(result.trust_assessment.as_ref().unwrap().allowed);
        assert_eq!(result.trust_level, Some(TrustLevel::Untrusted));
        // Crypto verification fails due to missing/invalid hash
        assert!(!result.valid);
    }

    #[test]
    fn test_verification_result_with_trust_serialization() {
        use crate::a2a::trust::TrustAssessment;

        let result = VerificationResult {
            status: VerificationStatus::Verified,
            valid: true,
            signer_id: "trusted-agent".to_string(),
            signer_version: "v1".to_string(),
            artifact_type: "a2a-task".to_string(),
            timestamp: "2025-01-01T00:00:00Z".to_string(),
            parent_signatures_valid: true,
            parent_verification_results: vec![],
            original_artifact: json!({"data": "test"}),
            trust_level: Some(TrustLevel::JacsVerified),
            trust_assessment: Some(TrustAssessment {
                allowed: true,
                trust_level: TrustLevel::JacsVerified,
                reason: "Verified policy: agent has JACS provenance".to_string(),
                jacs_registered: true,
                agent_id: Some("trusted-agent".to_string()),
                policy: A2ATrustPolicy::Verified,
                first_contact: false,
            }),
        };

        let json_str = serde_json::to_string(&result).expect("should serialize");
        assert!(json_str.contains("trustLevel"));
        assert!(json_str.contains("trustAssessment"));
        assert!(json_str.contains("JacsVerified"));

        // Deserialize back
        let deserialized: VerificationResult =
            serde_json::from_str(&json_str).expect("should deserialize");
        assert_eq!(deserialized.trust_level, Some(TrustLevel::JacsVerified));
        assert!(deserialized.trust_assessment.unwrap().allowed);
    }

    #[test]
    fn test_verification_result_without_trust_omits_fields() {
        let result = VerificationResult {
            status: VerificationStatus::Verified,
            valid: true,
            signer_id: "agent".to_string(),
            signer_version: "v1".to_string(),
            artifact_type: "a2a-task".to_string(),
            timestamp: "2025-01-01T00:00:00Z".to_string(),
            parent_signatures_valid: true,
            parent_verification_results: vec![],
            original_artifact: json!({}),
            trust_level: None,
            trust_assessment: None,
        };

        let json_str = serde_json::to_string(&result).expect("should serialize");
        // When None, these fields should be omitted (skip_serializing_if)
        assert!(!json_str.contains("trustLevel"));
        assert!(!json_str.contains("trustAssessment"));
    }

    // =========================================================================
    // A2A contract schema tests (Task 001)
    // =========================================================================

    /// Validate that VerificationResult serializes to camelCase JSON fields
    /// matching the cross-language contract (TR-3).
    #[test]
    fn test_verification_result_camel_case_contract() {
        let result = VerificationResult {
            status: VerificationStatus::Verified,
            valid: true,
            signer_id: "agent-contract-test".to_string(),
            signer_version: "v1-contract".to_string(),
            artifact_type: "a2a-task".to_string(),
            timestamp: "2025-06-01T00:00:00Z".to_string(),
            parent_signatures_valid: true,
            parent_verification_results: vec![],
            original_artifact: json!({"content": "test"}),
            trust_level: Some(TrustLevel::JacsVerified),
            trust_assessment: Some(crate::a2a::trust::TrustAssessment {
                allowed: true,
                trust_level: TrustLevel::JacsVerified,
                reason: "Contract test".to_string(),
                jacs_registered: true,
                agent_id: Some("agent-contract-test".to_string()),
                policy: A2ATrustPolicy::Verified,
                first_contact: false,
            }),
        };

        let json_value: Value = serde_json::to_value(&result).expect("should serialize to Value");

        // All top-level fields must be camelCase
        assert!(json_value.get("status").is_some(), "missing 'status'");
        assert!(json_value.get("valid").is_some(), "missing 'valid'");
        assert!(json_value.get("signerId").is_some(), "missing 'signerId'");
        assert!(
            json_value.get("signerVersion").is_some(),
            "missing 'signerVersion'"
        );
        assert!(
            json_value.get("artifactType").is_some(),
            "missing 'artifactType'"
        );
        assert!(json_value.get("timestamp").is_some(), "missing 'timestamp'");
        assert!(
            json_value.get("parentSignaturesValid").is_some(),
            "missing 'parentSignaturesValid'"
        );
        assert!(
            json_value.get("parentVerificationResults").is_some(),
            "missing 'parentVerificationResults'"
        );
        assert!(
            json_value.get("originalArtifact").is_some(),
            "missing 'originalArtifact'"
        );
        assert!(
            json_value.get("trustLevel").is_some(),
            "missing 'trustLevel'"
        );
        assert!(
            json_value.get("trustAssessment").is_some(),
            "missing 'trustAssessment'"
        );

        // Verify no snake_case leakage
        assert!(
            json_value.get("signer_id").is_none(),
            "snake_case 'signer_id' should not appear"
        );
        assert!(
            json_value.get("signer_version").is_none(),
            "snake_case 'signer_version' should not appear"
        );
        assert!(
            json_value.get("artifact_type").is_none(),
            "snake_case 'artifact_type' should not appear"
        );
        assert!(
            json_value.get("parent_signatures_valid").is_none(),
            "snake_case 'parent_signatures_valid' should not appear"
        );
        assert!(
            json_value.get("original_artifact").is_none(),
            "snake_case 'original_artifact' should not appear"
        );
        assert!(
            json_value.get("trust_level").is_none(),
            "snake_case 'trust_level' should not appear"
        );
        assert!(
            json_value.get("trust_assessment").is_none(),
            "snake_case 'trust_assessment' should not appear"
        );

        // Verify values
        assert_eq!(json_value["signerId"], "agent-contract-test");
        assert_eq!(json_value["signerVersion"], "v1-contract");
        assert_eq!(json_value["artifactType"], "a2a-task");
        assert_eq!(json_value["valid"], true);
        assert_eq!(json_value["parentSignaturesValid"], true);

        // Trust assessment fields should also be camelCase
        let trust = json_value.get("trustAssessment").unwrap();
        assert!(
            trust.get("trustLevel").is_some(),
            "missing trust.trustLevel"
        );
        assert!(
            trust.get("jacsRegistered").is_some(),
            "missing trust.jacsRegistered"
        );
        assert!(trust.get("agentId").is_some(), "missing trust.agentId");
        assert!(trust.get("policy").is_some(), "missing trust.policy");
        assert!(trust.get("allowed").is_some(), "missing trust.allowed");
        assert!(trust.get("reason").is_some(), "missing trust.reason");
    }

    /// Validate that each VerificationStatus variant produces the expected JSON shape.
    #[test]
    fn test_verification_status_variant_json_shapes() {
        // Verified - simple string
        let verified = serde_json::to_value(&VerificationStatus::Verified).unwrap();
        assert_eq!(verified, json!("Verified"));

        // SelfSigned - simple string
        let self_signed = serde_json::to_value(&VerificationStatus::SelfSigned).unwrap();
        assert_eq!(self_signed, json!("SelfSigned"));

        // Unverified - tagged enum with reason
        let unverified = serde_json::to_value(&VerificationStatus::Unverified {
            reason: "No public key available".to_string(),
        })
        .unwrap();
        assert!(unverified.get("Unverified").is_some());
        assert_eq!(
            unverified["Unverified"]["reason"],
            "No public key available"
        );

        // Invalid - tagged enum with reason
        let invalid = serde_json::to_value(&VerificationStatus::Invalid {
            reason: "Signature mismatch".to_string(),
        })
        .unwrap();
        assert!(invalid.get("Invalid").is_some());
        assert_eq!(invalid["Invalid"]["reason"], "Signature mismatch");
    }

    /// Validate that VerificationResult round-trips correctly through JSON.
    #[test]
    fn test_verification_result_json_round_trip() {
        let original = VerificationResult {
            status: VerificationStatus::Unverified {
                reason: "Foreign key not found".to_string(),
            },
            valid: false,
            signer_id: "foreign-agent-xyz".to_string(),
            signer_version: "v2".to_string(),
            artifact_type: "a2a-message".to_string(),
            timestamp: "2025-06-01T12:00:00Z".to_string(),
            parent_signatures_valid: false,
            parent_verification_results: vec![ParentVerificationResult {
                index: 0,
                artifact_id: "parent-001".to_string(),
                signer_id: "parent-signer".to_string(),
                status: VerificationStatus::Verified,
                verified: true,
            }],
            original_artifact: json!({"message": "hello from foreign agent"}),
            trust_level: None,
            trust_assessment: None,
        };

        let json_str = serde_json::to_string_pretty(&original).unwrap();
        let deserialized: VerificationResult = serde_json::from_str(&json_str).unwrap();

        assert_eq!(deserialized.signer_id, original.signer_id);
        assert_eq!(deserialized.signer_version, original.signer_version);
        assert_eq!(deserialized.artifact_type, original.artifact_type);
        assert_eq!(deserialized.valid, original.valid);
        assert_eq!(
            deserialized.parent_signatures_valid,
            original.parent_signatures_valid
        );
        assert_eq!(
            deserialized.parent_verification_results.len(),
            original.parent_verification_results.len()
        );
        assert_eq!(
            deserialized.parent_verification_results[0].artifact_id,
            "parent-001"
        );
        assert_eq!(
            deserialized.parent_verification_results[0].signer_id,
            "parent-signer"
        );
        assert!(deserialized.parent_verification_results[0].verified);

        // Verify the parent verification result also uses camelCase
        let json_value: Value = serde_json::from_str(&json_str).unwrap();
        let parent = &json_value["parentVerificationResults"][0];
        assert!(
            parent.get("artifactId").is_some(),
            "missing parent.artifactId"
        );
        assert!(parent.get("signerId").is_some(), "missing parent.signerId");
    }

    // =========================================================================
    // Golden serialization tests (Task 006)
    //
    // These tests pin the EXACT JSON output of core verification structs.
    // If any field is renamed, reordered, or its serialization changes,
    // the corresponding golden test will fail — signalling a breaking change
    // to the cross-language contract.
    // =========================================================================

    /// Pin exact JSON for VerificationResult with Verified status.
    #[test]
    fn test_verification_result_golden_verified() {
        let result = VerificationResult {
            status: VerificationStatus::Verified,
            valid: true,
            signer_id: "agent-golden-001".to_string(),
            signer_version: "v1".to_string(),
            artifact_type: "a2a-task".to_string(),
            timestamp: "2025-01-15T10:30:00Z".to_string(),
            parent_signatures_valid: true,
            parent_verification_results: vec![],
            original_artifact: json!({"task": "golden"}),
            trust_level: None,
            trust_assessment: None,
        };

        let actual: Value = serde_json::to_value(&result).unwrap();
        let expected = json!({
            "status": "Verified",
            "valid": true,
            "signerId": "agent-golden-001",
            "signerVersion": "v1",
            "artifactType": "a2a-task",
            "timestamp": "2025-01-15T10:30:00Z",
            "parentSignaturesValid": true,
            "parentVerificationResults": [],
            "originalArtifact": {"task": "golden"}
        });

        assert_eq!(actual, expected, "Golden JSON mismatch for Verified result");
    }

    /// Pin exact JSON for VerificationResult with SelfSigned status.
    #[test]
    fn test_verification_result_golden_self_signed() {
        let result = VerificationResult {
            status: VerificationStatus::SelfSigned,
            valid: true,
            signer_id: "self-signer-001".to_string(),
            signer_version: "v2".to_string(),
            artifact_type: "a2a-message".to_string(),
            timestamp: "2025-02-20T14:00:00Z".to_string(),
            parent_signatures_valid: true,
            parent_verification_results: vec![],
            original_artifact: json!({"msg": "self-signed"}),
            trust_level: None,
            trust_assessment: None,
        };

        let actual: Value = serde_json::to_value(&result).unwrap();
        let expected = json!({
            "status": "SelfSigned",
            "valid": true,
            "signerId": "self-signer-001",
            "signerVersion": "v2",
            "artifactType": "a2a-message",
            "timestamp": "2025-02-20T14:00:00Z",
            "parentSignaturesValid": true,
            "parentVerificationResults": [],
            "originalArtifact": {"msg": "self-signed"}
        });

        assert_eq!(
            actual, expected,
            "Golden JSON mismatch for SelfSigned result"
        );
    }

    /// Pin exact JSON for VerificationResult with Unverified status.
    #[test]
    fn test_verification_result_golden_unverified() {
        let result = VerificationResult {
            status: VerificationStatus::Unverified {
                reason: "Public key not available".to_string(),
            },
            valid: false,
            signer_id: "foreign-agent-xyz".to_string(),
            signer_version: "v3".to_string(),
            artifact_type: "a2a-artifact".to_string(),
            timestamp: "2025-03-10T08:45:00Z".to_string(),
            parent_signatures_valid: true,
            parent_verification_results: vec![],
            original_artifact: json!({"data": "unverified"}),
            trust_level: None,
            trust_assessment: None,
        };

        let actual: Value = serde_json::to_value(&result).unwrap();
        let expected = json!({
            "status": {
                "Unverified": {
                    "reason": "Public key not available"
                }
            },
            "valid": false,
            "signerId": "foreign-agent-xyz",
            "signerVersion": "v3",
            "artifactType": "a2a-artifact",
            "timestamp": "2025-03-10T08:45:00Z",
            "parentSignaturesValid": true,
            "parentVerificationResults": [],
            "originalArtifact": {"data": "unverified"}
        });

        assert_eq!(
            actual, expected,
            "Golden JSON mismatch for Unverified result"
        );
    }

    /// Pin exact JSON for VerificationResult with Invalid status.
    #[test]
    fn test_verification_result_golden_invalid() {
        let result = VerificationResult {
            status: VerificationStatus::Invalid {
                reason: "Signature mismatch".to_string(),
            },
            valid: false,
            signer_id: "bad-actor-agent".to_string(),
            signer_version: "v1".to_string(),
            artifact_type: "a2a-task".to_string(),
            timestamp: "2025-04-01T12:00:00Z".to_string(),
            parent_signatures_valid: false,
            parent_verification_results: vec![],
            original_artifact: json!({"compromised": true}),
            trust_level: None,
            trust_assessment: None,
        };

        let actual: Value = serde_json::to_value(&result).unwrap();
        let expected = json!({
            "status": {
                "Invalid": {
                    "reason": "Signature mismatch"
                }
            },
            "valid": false,
            "signerId": "bad-actor-agent",
            "signerVersion": "v1",
            "artifactType": "a2a-task",
            "timestamp": "2025-04-01T12:00:00Z",
            "parentSignaturesValid": false,
            "parentVerificationResults": [],
            "originalArtifact": {"compromised": true}
        });

        assert_eq!(actual, expected, "Golden JSON mismatch for Invalid result");
    }

    /// Pin exact JSON for VerificationResult with trust fields populated.
    #[test]
    fn test_verification_result_golden_with_trust() {
        use crate::a2a::trust::TrustAssessment;

        let result = VerificationResult {
            status: VerificationStatus::Verified,
            valid: true,
            signer_id: "trusted-agent-abc".to_string(),
            signer_version: "v1".to_string(),
            artifact_type: "a2a-task".to_string(),
            timestamp: "2025-05-01T09:00:00Z".to_string(),
            parent_signatures_valid: true,
            parent_verification_results: vec![],
            original_artifact: json!({"payload": "trusted"}),
            trust_level: Some(TrustLevel::JacsVerified),
            trust_assessment: Some(TrustAssessment {
                allowed: true,
                trust_level: TrustLevel::JacsVerified,
                reason: "Verified policy: agent has JACS provenance extension".to_string(),
                jacs_registered: true,
                agent_id: Some("trusted-agent-abc".to_string()),
                policy: A2ATrustPolicy::Verified,
                first_contact: false,
            }),
        };

        let actual: Value = serde_json::to_value(&result).unwrap();
        let expected = json!({
            "status": "Verified",
            "valid": true,
            "signerId": "trusted-agent-abc",
            "signerVersion": "v1",
            "artifactType": "a2a-task",
            "timestamp": "2025-05-01T09:00:00Z",
            "parentSignaturesValid": true,
            "parentVerificationResults": [],
            "originalArtifact": {"payload": "trusted"},
            "trustLevel": "JacsVerified",
            "trustAssessment": {
                "allowed": true,
                "trustLevel": "JacsVerified",
                "reason": "Verified policy: agent has JACS provenance extension",
                "jacsRegistered": true,
                "agentId": "trusted-agent-abc",
                "policy": "Verified",
                "firstContact": false
            }
        });

        assert_eq!(
            actual, expected,
            "Golden JSON mismatch for result with trust"
        );
    }

    /// Pin exact JSON for ParentVerificationResult.
    #[test]
    fn test_parent_verification_result_golden() {
        let parent = ParentVerificationResult {
            index: 0,
            artifact_id: "parent-artifact-001".to_string(),
            signer_id: "parent-signer-agent".to_string(),
            status: VerificationStatus::Verified,
            verified: true,
        };

        let actual: Value = serde_json::to_value(&parent).unwrap();
        let expected = json!({
            "index": 0,
            "artifactId": "parent-artifact-001",
            "signerId": "parent-signer-agent",
            "status": "Verified",
            "verified": true
        });

        assert_eq!(
            actual, expected,
            "Golden JSON mismatch for ParentVerificationResult"
        );

        // Also verify a parent with Unverified status
        let parent_unverified = ParentVerificationResult {
            index: 2,
            artifact_id: "parent-artifact-003".to_string(),
            signer_id: "unknown-signer".to_string(),
            status: VerificationStatus::Unverified {
                reason: "Key not found".to_string(),
            },
            verified: false,
        };

        let actual2: Value = serde_json::to_value(&parent_unverified).unwrap();
        let expected2 = json!({
            "index": 2,
            "artifactId": "parent-artifact-003",
            "signerId": "unknown-signer",
            "status": {
                "Unverified": {
                    "reason": "Key not found"
                }
            },
            "verified": false
        });

        assert_eq!(
            actual2, expected2,
            "Golden JSON mismatch for ParentVerificationResult (Unverified)"
        );
    }
}
