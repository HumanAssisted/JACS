//! Document signing and verification tools.

use rmcp::model::Tool;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::schema_map;

// =============================================================================
// Request/Response Types
// =============================================================================

/// Parameters for signing arbitrary content as a JACS document.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignDocumentParams {
    /// The JSON content string to sign.
    #[schemars(
        description = "JSON data nested as content inside an ordinary JACS document; supplied jacsType, schema and signature fields remain data"
    )]
    pub content: String,

    /// Optional MIME type of the content (default: "application/json").
    #[schemars(
        description = "Descriptive MIME type recorded as contentType (default: 'application/json')"
    )]
    pub content_type: Option<String>,
}

/// Result of signing a document.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SignDocumentResult {
    /// Whether the operation succeeded.
    pub success: bool,

    /// The full signed JACS document as a JSON string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_document: Option<String>,

    /// SHA-256 hash of the signed document content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,

    /// The JACS document ID assigned to the signed document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jacs_document_id: Option<String>,

    /// Human-readable status message.
    pub message: String,

    /// Error message if signing failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parameters for verifying a raw signed JACS document string.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyDocumentParams {
    /// The full JACS signed document as a JSON string.
    #[schemars(description = "The full signed JACS document JSON string to verify")]
    pub document: String,

    /// Exact raw public-key bytes selected by the caller. Supplying a key
    /// proves signature integrity only; it does not establish signer trust.
    #[schemars(
        description = "Exact raw Ed25519 (32 B), ML-DSA-87 (2592 B), or RFC 10073 composite ML-DSA-87+P-384 (2689 B) public-key bytes"
    )]
    pub public_key: Vec<u8>,

    /// Exact verification algorithm (`ed25519`, `pq2025`, or `mldsa87-ecdsa-p384-sha512`).
    pub algorithm: String,
}

/// Result of verifying a signed document. The tool also answers
/// `unsigned_sections` when the document holds top-level sections that the
/// signature does not cover.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VerifyDocumentResult {
    /// Whether the operation completed without error.
    pub success: bool,

    /// Whether the document's hash and signature are valid.
    pub valid: bool,

    /// The signer's agent ID, if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,

    /// Human-readable status message.
    pub message: String,

    /// Error message if verification failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parameters for creating a new JACS agent programmatically.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateAgentProgrammaticParams {
    /// Name for the new agent.
    #[schemars(description = "Name for the new agent")]
    pub name: String,

    /// Password for encrypting the private key.
    #[schemars(
        description = "Password for encrypting the private key. Must be at least 8 characters with uppercase, lowercase, digit, and special character."
    )]
    pub password: String,

    /// Cryptographic algorithm. Default: "pq2025" (ML-DSA-87, FIPS-204).
    #[schemars(
        description = "Cryptographic algorithm: 'pq2025' (default, post-quantum ML-DSA-87), 'mldsa87-ecdsa-p384-sha512' (opt-in RFC 10073 hybrid PQ+classical), or 'ed25519'; 'ring-Ed25519' is accepted as a legacy input alias and returned as the canonical Ed25519 wire label"
    )]
    pub algorithm: Option<String>,

    /// Directory for data files. Default: "./jacs_data".
    #[schemars(description = "Directory for data files (default: ./jacs_data)")]
    pub data_directory: Option<String>,

    /// Directory for key files. Default: "./jacs_keys".
    #[schemars(description = "Directory for key files (default: ./jacs_keys)")]
    pub key_directory: Option<String>,

    /// Optional agent type (e.g., "ai", "human").
    #[schemars(description = "Agent type (default: 'ai')")]
    pub agent_type: Option<String>,

    /// Optional description of the agent.
    #[schemars(description = "Description of the agent")]
    pub description: Option<String>,
}

/// Result of creating an agent.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateAgentProgrammaticResult {
    /// Whether the operation succeeded.
    pub success: bool,

    /// The new agent's ID (UUID).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,

    /// The agent name.
    pub name: String,

    /// Human-readable status message.
    pub message: String,

    /// Error message if the operation failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// =============================================================================
// Tool Definitions
// =============================================================================

/// Return the `Tool` definitions for the document family.
pub fn tools() -> Vec<Tool> {
    vec![
        Tool::new(
            "jacs_sign_document",
            "Sign JSON data as content inside an ordinary JACS document using the configured \
             local agent. Caller-supplied protocol fields stay nested data. Requires an explicit \
             local-sign config; returns and persists the signed envelope with hash and document \
             ID. This is agent provenance, not per-action human approval. Arguments are limited to 1 MiB.",
            schema_map::<SignDocumentParams>(),
        ),
        Tool::new(
            "jacs_verify_document",
            "Verify exact submitted JACS document bytes with an explicit caller-selected \
             raw public key and algorithm. This checks integrity only; it does not establish \
             signer identity, trust, authorization, freshness, or revocation status. \
             `unsigned_sections`, when present, names top-level sections that the signature does \
             not cover, such as an agreement added later: others can add or change them.",
            schema_map::<VerifyDocumentParams>(),
        ),
        Tool::new(
            "jacs_create_agent",
            "Create a new JACS agent with cryptographic keys. This is the programmatic \
             equivalent of 'jacs create'. Returns agent ID and key paths. \
             SECURITY: Requires JACS_MCP_ALLOW_REGISTRATION=true environment variable.",
            schema_map::<CreateAgentProgrammaticParams>(),
        ),
    ]
}
