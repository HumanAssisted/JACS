//! Key management tools: reencrypt key, export agent card,
//! generate well-known, export agent.
//!
//! Note: `jacs_create_agent` was moved to `document.rs` per PRD Section 5.1.1
//! (Issue 013).

use rmcp::model::Tool;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::schema_map;

// =============================================================================
// Request/Response Types
// =============================================================================

/// Parameters for re-encrypting the agent's private key.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct ReencryptKeyParams {
    /// Current password for the private key.
    #[schemars(description = "Current password for the private key")]
    pub old_password: String,

    /// New password to encrypt the private key with.
    #[schemars(
        description = "New password. Must be at least 8 characters with uppercase, lowercase, digit, and special character."
    )]
    pub new_password: String,
}

impl std::fmt::Debug for ReencryptKeyParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReencryptKeyParams")
            .field("old_password", &"[REDACTED]")
            .field("new_password", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ReencryptKeyParams {
    fn drop(&mut self) {
        for secret in [&mut self.old_password, &mut self.new_password] {
            // SAFETY: writing 0x00 to every UTF-8 byte produces valid ASCII NULs.
            unsafe {
                for byte in secret.as_bytes_mut() {
                    std::ptr::write_volatile(byte, 0);
                }
            }
            secret.clear();
        }
    }
}

/// Result of re-encrypting the private key.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ReencryptKeyResult {
    /// Whether the operation succeeded.
    pub success: bool,

    /// Human-readable status message.
    pub message: String,

    /// Error message if the operation failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parameters for rotating the agent's cryptographic keys.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RotateKeysParams {
    /// Signing algorithm for the new keys.
    #[schemars(
        description = "Signing algorithm for the new keys. Omit to preserve the current algorithm (composite stays composite); Ed25519 may upgrade to pq2025 or mldsa87-ecdsa-p384-sha512, pq2025 may upgrade to mldsa87-ecdsa-p384-sha512, and downgrades are rejected."
    )]
    pub algorithm: Option<String>,
}

/// Result of rotating the agent's keys.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RotateKeysResult {
    /// Whether the operation succeeded.
    pub success: bool,

    /// The agent's stable identity (unchanged across rotations).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jacs_id: Option<String>,

    /// The version string before rotation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_version: Option<String>,

    /// The new version string assigned during rotation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_version: Option<String>,

    /// SHA-256 hash of the new public key (hex-encoded).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_public_key_hash: Option<String>,

    /// Whether a transition proof was generated.
    pub has_transition_proof: bool,

    /// Human-readable status message.
    pub message: String,

    /// Error message if the operation failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parameters for exporting the local agent's A2A Agent Card (no params needed).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExportAgentCardParams {}

/// Result of exporting the Agent Card.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExportAgentCardResult {
    /// Whether the operation succeeded.
    pub success: bool,

    /// The Agent Card as a JSON string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_card: Option<String>,

    /// Human-readable status message.
    pub message: String,

    /// Error message if the operation failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parameters for generating well-known documents.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GenerateWellKnownParams {
    /// Omit or select ML-DSA-87/pq2025 for the native root; select ES256
    /// explicitly for the persisted compatibility key and root-signed binding.
    #[schemars(
        description = "Omit or select ML-DSA-87/pq2025 for the stable native PQ root; select ES256 explicitly for compatibility with a root-signed binding. Unsupported choices fail closed."
    )]
    pub a2a_algorithm: Option<String>,
}

/// Result of generating well-known documents.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GenerateWellKnownResult {
    /// Whether the operation succeeded.
    pub success: bool,

    /// The well-known documents as a JSON array of {path, document} objects.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documents: Option<String>,

    /// Number of documents generated.
    pub count: usize,

    /// Human-readable status message.
    pub message: String,

    /// Error message if the operation failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parameters for exporting the local agent's full JSON document (no params needed).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExportAgentParams {}

/// Result of exporting the agent document.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExportAgentResult {
    /// Whether the operation succeeded.
    pub success: bool,

    /// The full agent JSON document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_json: Option<String>,

    /// The agent's ID (UUID).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,

    /// Human-readable status message.
    pub message: String,

    /// Error message if the operation failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// =============================================================================
// Tool Definitions
// =============================================================================

/// Return the `Tool` definitions for the key management family.
pub fn tools() -> Vec<Tool> {
    vec![
        Tool::new(
            "jacs_reencrypt_key",
            "Re-encrypt the agent's private key with a new password. Use this to rotate \
             the password protecting the private key without changing the key itself.",
            schema_map::<ReencryptKeyParams>(),
        ),
        Tool::new(
            "jacs_rotate_keys",
            "Rotate the agent's cryptographic keys monotonically. Generates a new keypair, \
             signs a transition proof with the old key, and re-signs the agent document \
             and config with the new key. Omit algorithm to preserve current PQ/composite \
             algorithm or pass pq2025 / mldsa87-ecdsa-p384-sha512; downgrades and unknown \
             targets are rejected.",
            schema_map::<RotateKeysParams>(),
        ),
        Tool::new(
            "jacs_export_agent_card",
            "Export this agent's A2A Agent Card as JSON. The Agent Card describes the \
             agent's capabilities, endpoints, and identity for A2A discovery.",
            schema_map::<ExportAgentCardParams>(),
        ),
        Tool::new(
            "jacs_generate_well_known",
            "Generate A2A discovery signed directly by the stable ML-DSA-87 root, or explicitly \
             select ES256 compatibility with its native-root-signed binding.",
            schema_map::<GenerateWellKnownParams>(),
        ),
        Tool::new(
            "jacs_export_agent",
            "Export the local agent's full JACS JSON document. This includes the agent's \
             identity, public key hash, and signed metadata.",
            schema_map::<ExportAgentParams>(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plat_m5_reencrypt_key_params_debug_redacts_passwords() {
        let params = ReencryptKeyParams {
            old_password: "OldSecretPassword!123".to_string(),
            new_password: "NewSecretPassword!456".to_string(),
        };
        let dbg = format!("{params:?}");
        assert!(
            !dbg.contains("OldSecretPassword!123"),
            "Debug leaked old_password: {dbg}"
        );
        assert!(
            !dbg.contains("NewSecretPassword!456"),
            "Debug leaked new_password: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"));
    }
}
