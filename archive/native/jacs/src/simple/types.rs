//! Type definitions for the simplified JACS API.
//!
//! Contains all public types returned by or passed to [`super::SimpleAgent`] methods:
//! agent info, signed documents, verification results, agreement status,
//! creation parameters, key rotation results, and migration results.

use crate::agent::document::JACSDocument;
use crate::error::JacsError;
use crate::schema::utils::ValueExt;
use crate::storage::MultiStorage;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

// =============================================================================
// Types
// =============================================================================

/// Information about a created or loaded agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentInfo {
    /// Unique identifier for the agent (UUID).
    pub agent_id: String,
    /// Human-readable name of the agent.
    pub name: String,
    /// Path to the public key file.
    pub public_key_path: String,
    /// Path to the configuration file.
    pub config_path: String,
    /// Agent version string.
    #[serde(default)]
    pub version: String,
    /// Signing algorithm used.
    #[serde(default)]
    pub algorithm: String,
    /// Path to the private key file.
    #[serde(default)]
    pub private_key_path: String,
    /// Data directory path.
    #[serde(default)]
    pub data_directory: String,
    /// Key directory path.
    #[serde(default)]
    pub key_directory: String,
    /// Agent domain (if configured).
    #[serde(default)]
    pub domain: String,
    /// The DNS TXT record to publish (if domain was configured), as a whole
    /// zone-file line. It does not belong in the value field of a DNS provider:
    /// use [`dns_record_name`](Self::dns_record_name) and
    /// [`dns_record_value`](Self::dns_record_value) there. Empty if the domain has no
    /// DNS name, as with an IP address.
    #[serde(default)]
    pub dns_record: String,
    /// RFC 7638 thumbprint of the ES256 ecosystem compatibility key
    /// (empty when the agent has no compat key, e.g. `--no-compat-key`
    /// or a pre-P2 agent that has not run `add-compat-key`).
    #[serde(default)]
    pub ecosystem_kid: String,
    /// Algorithm of the ecosystem compatibility key (`"ES256"` when
    /// present; empty otherwise).
    #[serde(default)]
    pub ecosystem_algorithm: String,
}

impl AgentInfo {
    /// The name of [`dns_record`](Self::dns_record), e.g. `_v1.agent.jacs.example.com`.
    /// Empty if there is no record.
    #[must_use]
    pub fn dns_record_name(&self) -> String {
        crate::dns::bootstrap::split_plain_bind(&self.dns_record).0
    }

    /// The bare TXT value of [`dns_record`](Self::dns_record), without quotation marks.
    /// Empty if there is no record.
    #[must_use]
    pub fn dns_record_value(&self) -> String {
        crate::dns::bootstrap::split_plain_bind(&self.dns_record).1
    }
}

/// A signed JACS document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedDocument {
    /// The full JSON string of the signed JACS document.
    pub raw: String,
    /// Unique identifier for this document (UUID).
    pub document_id: String,
    /// ID of the agent that signed this document.
    pub agent_id: String,
    /// ISO 8601 timestamp of when the document was signed.
    pub timestamp: String,
}

impl SignedDocument {
    pub(crate) fn from_jacs_document(
        jacs_doc: JACSDocument,
        serialized_kind: &str,
    ) -> Result<Self, JacsError> {
        let raw = serde_json::to_string(&jacs_doc.value).map_err(|e| JacsError::Internal {
            message: format!("Failed to serialize {}: {}", serialized_kind, e),
        })?;

        let timestamp = jacs_doc
            .value
            .get_path_str_or(&["jacsSignature", "date"], "");
        let agent_id = jacs_doc
            .value
            .get_path_str_or(&["jacsSignature", "agentID"], "");

        Ok(Self {
            raw,
            document_id: jacs_doc.id,
            agent_id,
            timestamp,
        })
    }
}

/// Cryptographic integrity result; it does not establish identity authorization.
#[derive(Debug, Clone, Deserialize)]
pub struct VerificationResult {
    /// Whether the signature is valid.
    pub valid: bool,
    /// Local explicit enrollment evidence, not Current/purpose authorization.
    #[serde(default)]
    pub identity_binding_status: crate::trust::IdentityBindingStatus,
    /// The original data on successful integrity verification; null on failure.
    pub data: Value,
    /// Signed agent-ID claim, not an independently authorized identity.
    pub signer_id: String,
    /// Name of the signer (if available in trust store).
    pub signer_name: Option<String>,
    /// ISO 8601 timestamp of when the document was signed.
    pub timestamp: String,
    /// Any file attachments included in the document.
    pub attachments: Vec<Attachment>,
    /// Error messages if verification failed.
    pub errors: Vec<String>,
}

impl Serialize for VerificationResult {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut result = serializer.serialize_struct("VerificationResult", 10)?;
        result.serialize_field("valid", &self.valid)?;
        result.serialize_field("identity_binding_status", &self.identity_binding_status)?;
        result.serialize_field(
            "identity_bound",
            &(self.valid
                && self.identity_binding_status
                    == crate::trust::IdentityBindingStatus::LocallyEnrolled),
        )?;
        result.serialize_field("data", &self.data)?;
        result.serialize_field("signer_id", &self.signer_id)?;
        result.serialize_field("signer_name", &self.signer_name)?;
        result.serialize_field("timestamp", &self.timestamp)?;
        result.serialize_field("attachments", &self.attachments)?;
        result.serialize_field("errors", &self.errors)?;
        result.serialize_field("policy_accepted", &false)?;
        result.end()
    }
}

impl VerificationResult {
    /// Creates a failed verification result with the given error message.
    ///
    /// This is a convenience constructor for creating a `VerificationResult`
    /// that represents a failed verification.
    ///
    /// # Arguments
    ///
    /// * `error` - The error message describing why verification failed
    ///
    /// # Returns
    ///
    /// A `VerificationResult` with `valid: false` and the error in the `errors` field.
    #[must_use]
    pub fn failure(error: String) -> Self {
        Self {
            identity_binding_status: Default::default(),
            valid: false,
            data: json!(null),
            signer_id: String::new(),
            signer_name: None,
            timestamp: String::new(),
            attachments: vec![],
            errors: vec![error],
        }
    }

    /// Creates a successful verification result.
    ///
    /// # Arguments
    ///
    /// * `data` - The verified data/content
    /// * `signer_id` - The ID of the agent that signed the document
    /// * `timestamp` - The timestamp when the document was signed
    ///
    /// # Returns
    ///
    /// A `VerificationResult` with `valid: true` and no errors.
    #[must_use]
    pub fn success(data: Value, signer_id: String, timestamp: String) -> Self {
        Self {
            identity_binding_status: Default::default(),
            valid: true,
            data,
            signer_id,
            signer_name: None,
            timestamp,
            attachments: vec![],
            errors: vec![],
        }
    }
}

/// A file attachment in a signed document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attachment {
    /// Original filename.
    pub filename: String,
    /// MIME type of the file.
    pub mime_type: String,
    /// File content (decoded if it was embedded).
    #[serde(with = "base64_bytes")]
    pub content: Vec<u8>,
    /// SHA-256 hash of the original file.
    pub hash: String,
    /// Whether the file was embedded (true) or referenced (false).
    pub embedded: bool,
}

// Custom serialization for Vec<u8> as base64
mod base64_bytes {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        STANDARD.decode(&s).map_err(serde::de::Error::custom)
    }
}

/// Setup instructions for publishing a JACS agent's DNS record and enabling DNSSEC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupInstructions {
    /// BIND-format DNS record line (e.g. `_v1.agent.jacs.example.com. 3600 IN TXT "..."`)
    pub dns_record_bind: String,
    /// The raw TXT record value (without the owner/TTL/class prefix).
    pub dns_record_value: String,
    /// The DNS owner name (e.g. `_v1.agent.jacs.example.com.`)
    pub dns_owner: String,
    /// Provider-specific CLI/API commands keyed by provider name.
    pub provider_commands: std::collections::HashMap<String, String>,
    /// Provider-specific DNSSEC guidance keyed by provider name.
    pub dnssec_instructions: std::collections::HashMap<String, String>,
    /// Guidance about domain ownership requirements.
    pub tld_requirement: String,
    /// The public key document to serve at `/.well-known/jacs-pubkey.json`.
    pub well_known_json: String,
    /// Human-readable summary of all setup steps.
    pub summary: String,
}

// =============================================================================
// Programmatic Creation Parameters
// =============================================================================

/// Parameters for programmatic agent creation.
///
/// Provides full control over agent creation without interactive prompts.
/// Use `CreateAgentParams::builder()` for a fluent API, or construct directly.
///
/// # Example
///
/// ```rust,ignore
/// use jacs::simple::CreateAgentParams;
///
/// let params = CreateAgentParams::builder()
///     .name("my-agent")
///     .password("MyStr0ng!Pass#2024")
///     .algorithm("pq2025")
///     .build();
///
/// let (agent, info) = SimpleAgent::create_with_params(params)?;
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAgentParams {
    /// Human-readable name for the agent (required).
    pub name: String,
    /// Password for encrypting the private key.
    /// If empty, falls back to JACS_PRIVATE_KEY_PASSWORD env var.
    #[serde(default)]
    pub password: String,
    /// Signing algorithm. Default: "pq2025".
    #[serde(default = "default_algorithm")]
    pub algorithm: String,
    /// Directory for data storage. Default: "./jacs_data".
    #[serde(default = "default_data_directory")]
    pub data_directory: String,
    /// Directory for keys. Default: "./jacs_keys".
    #[serde(default = "default_key_directory")]
    pub key_directory: String,
    /// Path to the config file. Default: "./jacs.config.json".
    #[serde(default = "default_config_path")]
    pub config_path: String,
    /// Agent type (e.g., "ai", "human", "hybrid"). Default: "ai".
    #[serde(default = "default_agent_type")]
    pub agent_type: String,
    /// Description of the agent's purpose.
    #[serde(default)]
    pub description: String,
    /// Agent domain for DNSSEC fingerprint (optional).
    #[serde(default)]
    pub domain: String,
    /// Default storage backend. Default: "fs".
    #[serde(default = "default_storage")]
    pub default_storage: String,
    /// Optional pre-configured storage backend.
    ///
    /// When `Some`, the agent will use this storage backend instead of
    /// creating one from `default_storage` and `data_directory`. This is
    /// useful for testing (in-memory backends) or when the caller has
    /// already configured storage with specific options.
    ///
    /// When `None` (the default), the agent creates its own storage from
    /// the `default_storage` type and `data_directory`.
    ///
    /// # Design Note
    ///
    /// The PRD (Section 4.2.4) specifies `Option<Box<dyn StorageDocumentTraits>>`.
    /// The current implementation uses `Option<MultiStorage>` (concrete type)
    /// because `Agent::set_storage()` accepts `MultiStorage`. `MultiStorage`
    /// already supports `fs`, `memory`, and `aws` backends internally, which
    /// covers all current use cases. Migrating to a trait object would require
    /// refactoring `Agent::set_storage()` and is tracked as a future improvement.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use jacs::storage::MultiStorage;
    /// use jacs::simple::CreateAgentParams;
    ///
    /// let memory_storage = MultiStorage::new("memory".to_string())?;
    /// let params = CreateAgentParams::builder()
    ///     .name("test-agent")
    ///     .password("secret")
    ///     .storage(memory_storage)
    ///     .build();
    /// ```
    #[serde(skip)]
    pub storage: Option<MultiStorage>,
    /// Skip creating the ES256 ecosystem compatibility key at creation
    /// time (minimal / air-gapped agents). Default: false — new agents
    /// get the compat key eagerly. Existing agents NEVER mint keys on
    /// load; they use explicit `add_compat_key` migration.
    #[serde(default)]
    pub no_compat_key: bool,
}

fn default_algorithm() -> String {
    "pq2025".to_string()
}
fn default_data_directory() -> String {
    "./jacs_data".to_string()
}
fn default_key_directory() -> String {
    "./jacs_keys".to_string()
}
fn default_config_path() -> String {
    "./jacs.config.json".to_string()
}
fn default_agent_type() -> String {
    "ai".to_string()
}
fn default_storage() -> String {
    "fs".to_string()
}

impl Default for CreateAgentParams {
    fn default() -> Self {
        Self {
            name: String::new(),
            password: String::new(),
            algorithm: default_algorithm(),
            data_directory: default_data_directory(),
            key_directory: default_key_directory(),
            config_path: default_config_path(),
            agent_type: default_agent_type(),
            description: String::new(),
            domain: String::new(),
            default_storage: default_storage(),
            storage: None,
            no_compat_key: false,
        }
    }
}

impl CreateAgentParams {
    /// Returns a new builder for `CreateAgentParams`.
    pub fn builder() -> CreateAgentParamsBuilder {
        CreateAgentParamsBuilder::default()
    }
}

/// Fluent builder for `CreateAgentParams`.
#[derive(Debug, Clone, Default)]
pub struct CreateAgentParamsBuilder {
    params: CreateAgentParams,
}

impl CreateAgentParamsBuilder {
    pub fn name(mut self, name: &str) -> Self {
        self.params.name = name.to_string();
        self
    }
    pub fn password(mut self, password: &str) -> Self {
        self.params.password = password.to_string();
        self
    }
    pub fn algorithm(mut self, algorithm: &str) -> Self {
        self.params.algorithm = algorithm.to_string();
        self
    }
    pub fn data_directory(mut self, dir: &str) -> Self {
        self.params.data_directory = dir.to_string();
        self
    }
    pub fn key_directory(mut self, dir: &str) -> Self {
        self.params.key_directory = dir.to_string();
        self
    }
    pub fn config_path(mut self, path: &str) -> Self {
        self.params.config_path = path.to_string();
        self
    }
    pub fn agent_type(mut self, agent_type: &str) -> Self {
        self.params.agent_type = agent_type.to_string();
        self
    }
    pub fn description(mut self, desc: &str) -> Self {
        self.params.description = desc.to_string();
        self
    }
    pub fn domain(mut self, domain: &str) -> Self {
        self.params.domain = domain.to_string();
        self
    }
    pub fn default_storage(mut self, storage_type: &str) -> Self {
        self.params.default_storage = storage_type.to_string();
        self
    }
    /// Set a pre-configured storage backend.
    ///
    /// When set, the agent will use this storage instead of creating one
    /// from `default_storage` and `data_directory`. Useful for in-memory
    /// testing or custom storage configurations.
    pub fn storage(mut self, storage: MultiStorage) -> Self {
        self.params.storage = Some(storage);
        self
    }
    /// Skip the eager ES256 ecosystem compatibility key at creation time.
    pub fn no_compat_key(mut self, skip: bool) -> Self {
        self.params.no_compat_key = skip;
        self
    }
    /// Build the `CreateAgentParams`. Name is required.
    pub fn build(self) -> CreateAgentParams {
        self.params
    }
}

/// Status of a single signer in a multi-party agreement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignerStatus {
    /// Unique identifier of the signing agent.
    pub agent_id: String,
    /// Whether this agent has signed the agreement.
    pub signed: bool,
    /// ISO 8601 timestamp when the agent signed (if signed).
    pub signed_at: Option<String>,
}

/// Status of a multi-party agreement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgreementStatus {
    /// Whether all required parties have signed.
    pub complete: bool,
    /// List of signers and their status.
    pub signers: Vec<SignerStatus>,
    /// List of agent IDs that haven't signed yet.
    pub pending: Vec<String>,
}

// =============================================================================
// Key Rotation
// =============================================================================

/// Result of a key rotation operation.
///
/// Returned by [`super::SimpleAgent::rotate()`] after successfully generating new keys,
/// archiving old keys, and producing a new self-signed agent document.
///
/// The `signed_agent_json` field contains the complete, self-signed agent document
/// with the new version and new public key. This is the document that should be
/// sent to HAI for re-registration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationResult {
    /// The agent's stable identity (unchanged across rotations).
    pub jacs_id: String,
    /// The version string of the agent before rotation.
    pub old_version: String,
    /// The new version string assigned during rotation.
    pub new_version: String,
    /// PEM-encoded public key for the new keypair.
    pub new_public_key_pem: String,
    /// SHA-256 hash of the new public key (hex-encoded).
    pub new_public_key_hash: String,
    /// The complete, self-signed agent JSON document with the new version.
    pub signed_agent_json: String,
    /// JSON string of the `jacsKeyRotationProof` object (transition signature
    /// proving the rotation was authorized by the old key holder).
    /// `None` if the rotation was performed without transition proof generation.
    pub transition_proof: Option<String>,
}

/// Result of a legacy agent migration operation.
///
/// Returned by [`super::SimpleAgent::migrate_agent()`] after successfully patching
/// a pre-schema-change agent document to include required `iat` and `jti`
/// fields in `jacsSignature`, then re-signing it as a new version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateResult {
    /// The agent's stable identity (unchanged across migrations).
    pub jacs_id: String,
    /// The version string of the agent before migration.
    pub old_version: String,
    /// The new version string assigned during migration (after re-signing).
    pub new_version: String,
    /// Fields that were patched in the raw JSON before loading (e.g. `["iat", "jti"]`).
    pub patched_fields: Vec<String>,
}

// =============================================================================
// Inline text signature options (Task 05, PRD §4.1)
// =============================================================================

/// Options for [`super::advanced::sign_text_file`].
#[derive(Debug, Clone)]
pub struct SignTextOptions {
    /// When true (default), copy the original file to `<path>.bak` before
    /// overwriting. Disable for a non-backed-up sign (footgun — original is
    /// gone if the write fails mid-flight).
    pub backup: bool,
    /// When true, allow re-signing with the same agent over unchanged content.
    /// Default false: duplicate-signer is a no-op (file unchanged, no second
    /// block written, no error).
    pub allow_duplicate: bool,
    /// PRD §4.2.4b: override the default 0o600 backup permission. None = 0o600.
    /// Mirrors [`SignImageOptions::unsafe_bak_mode`] so both surfaces share
    /// the [`super::advanced::write_backup_or_err`] helper.
    pub unsafe_bak_mode: Option<u32>,
}

impl Default for SignTextOptions {
    fn default() -> Self {
        Self {
            backup: true,
            allow_duplicate: false,
            unsafe_bak_mode: None,
        }
    }
}

/// Outcome of [`super::advanced::sign_text_file`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignTextOutcome {
    /// The path that was signed (echoed back).
    pub path: String,
    /// 1 if a new signature block was written; 0 if the call was a duplicate-
    /// signer no-op.
    pub signers_added: u32,
    /// Path to the backup file, if one was created (`<path>.bak`). `None` if
    /// `SignTextOptions { backup: false }`.
    pub backup_path: Option<String>,
}

// =============================================================================
// Image / media signature types (Task 06, PRD §4.2)
// =============================================================================

/// Options for [`super::advanced::sign_image`].
#[derive(Debug, Clone)]
pub struct SignImageOptions {
    /// When true, hide the signature in the lowest bits of the pixels of a PNG,
    /// where it survives a metadata strip. A JPEG gets a standard signature, see
    /// [`SignedMedia::robust`]. WebP returns `Unsupported` per PRD §9. Default
    /// false (Q4 resolution).
    pub robust: bool,
    /// Optional format hint (forces a specific decode path). None = auto-detect
    /// from the input bytes.
    pub format_hint: Option<String>,
    /// When true, refuse to overwrite an existing JACS signature in the input.
    /// Default false: re-signing overwrites the prior payload.
    pub refuse_overwrite: bool,
    /// PRD §4.2.4a: automatic `.bak` backup. Default true when in_path == out_path
    /// (caller is overwriting their only copy); false otherwise.
    pub backup: bool,
    /// PRD §4.2.4b: override the default 0o600 backup permission. None = 0o600.
    pub unsafe_bak_mode: Option<u32>,
}

impl Default for SignImageOptions {
    fn default() -> Self {
        Self {
            robust: false,
            format_hint: None,
            refuse_overwrite: false,
            backup: true,
            unsafe_bak_mode: None,
        }
    }
}

/// Outcome of [`super::advanced::sign_image`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedMedia {
    /// The output path that was written.
    pub out_path: String,
    /// Agent ID that signed.
    pub signer_id: String,
    /// Detected format: `"png"` | `"jpeg"` | `"webp"`.
    pub format: String,
    /// Whether the signature is robust. `false` for a JPEG, also if the options
    /// asked for it: compression would destroy a signature in the pixels, so it
    /// is a standard one in the metadata.
    pub robust: bool,
    /// Path to the backup file, if one was created. None if no backup taken.
    pub backup_path: Option<String>,
    /// Names of what the robust signature does not cover, because the picture is
    /// too small: `size` (width and height), and `color`, `orientation` and
    /// `pixel_shape` if the file has them. Others can change these. Empty for
    /// every other picture.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsigned_display_data: Vec<String>,
}

/// Per-image verification status. Maps roughly to
/// [`crate::inline::SignatureStatus`] but with image-specific additions
/// (`UnsupportedFormat`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaVerifyStatus {
    Valid,
    InvalidSignature,
    HashMismatch,
    MissingSignature,
    KeyNotFound,
    UnsupportedFormat,
    Malformed(String),
}

/// Result of [`super::advanced::verify_image`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaVerificationResult {
    pub status: MediaVerifyStatus,
    pub signer_id: Option<String>,
    pub algorithm: Option<String>,
    pub format: Option<String>,
    /// `"metadata"` | `"metadata+lsb"` — populated when the verifier knows
    /// which channel(s) carried the payload (Valid only).
    pub embedding_channels: Option<String>,
    /// Names of what the file shows or holds and a robust signature does not
    /// cover: `color`, `orientation`, `pixel_shape`, `chunk:` with the type of a
    /// PNG chunk, or `trailing_data`. With the status `Valid` the pixels are the
    /// signed ones, and others can have added this data. With `HashMismatch` it
    /// can be the reason: it was added or changed after signing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsigned_display_data: Vec<String>,
    /// Names of signed `color`, `orientation` or `pixel_shape` data that the
    /// file does not have any more. Services that strip metadata remove it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_display_data: Vec<String>,
}

impl MediaVerificationResult {
    /// A result with this status and nothing else known.
    pub(crate) fn failed(status: MediaVerifyStatus, format: Option<&str>) -> Self {
        Self {
            status,
            signer_id: None,
            algorithm: None,
            format: format.map(str::to_string),
            embedding_channels: None,
            unsigned_display_data: Vec::new(),
            missing_display_data: Vec::new(),
        }
    }
}

/// Options for [`super::advanced::verify_image`].
#[derive(Debug, Clone, Default)]
pub struct VerifyImageOptions {
    /// Strict and key_dir, reused from inline text path. Strict also refuses a
    /// robust signature for a file with display data that it does not cover.
    pub base: crate::inline::VerifyOptions,
    /// When true, scan the LSB channel if the metadata channel is absent.
    /// Default false (cost: full pixel decode).
    pub scan_robust: bool,
}

/// Options for [`super::advanced::extract_media_signature_with_options`] and
/// [`super::advanced::extract_media_signature_raw_with_options`] (R-011).
///
/// PRD §3.2 documents `extract` as the user-facing inspection verb, and PRD
/// §4.2.4 documents the `--robust` LSB scan as a verify-time fallback. R-011
/// makes both verbs honour the same opt-in: callers can ask `extract` to fall
/// back to LSB recovery when the metadata channel is empty (e.g. an image
/// passed through a metadata-stripping pipeline).
#[derive(Debug, Clone, Copy, Default)]
pub struct ExtractMediaOptions {
    /// When true, fall back to LSB scan if the metadata channel has no
    /// payload. Default false (cost: full pixel decode).
    pub scan_robust: bool,
}
