//! # jacs-binding-core
//!
//! Shared core logic for JACS language bindings (Python, Node.js, etc.).
//!
//! This crate provides the binding-agnostic business logic that can be used
//! by any language binding. Each binding implements the `BindingError` trait
//! to convert errors to their native format.

use base64::{Engine as _, engine::general_purpose};
use jacs::agent::boilerplate::BoilerPlate;
use jacs::agent::document::{DocumentTraits, JACSDocument};
use jacs::agent::payloads::PayloadTraits;
use jacs::agent::{
    AGENT_AGREEMENT_FIELDNAME, AGENT_REGISTRATION_SIGNATURE_FIELDNAME, AGENT_SIGNATURE_FIELDNAME,
    Agent,
};
use jacs::config::Config;
use jacs::crypt::KeyManager;
use jacs::crypt::hash::hash_string as jacs_hash_string;
use reqwest::Url;
use reqwest::blocking::Client as BlockingClient;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[cfg(feature = "agreements")]
pub mod agreement_v2;
pub mod conversion;
pub mod doc_wrapper;
pub mod simple_wrapper;

pub use doc_wrapper::DocumentServiceWrapper;
pub use simple_wrapper::SimpleAgentWrapper;
pub use simple_wrapper::sign_message_json;
pub use simple_wrapper::verify_json;

/// Error type for binding core operations.
///
/// This is the internal error type that binding implementations convert
/// to their native error types (PyErr, napi::Error, etc.).
#[derive(Debug)]
pub struct BindingCoreError {
    pub message: String,
    pub kind: ErrorKind,
}

/// Stable prefix used when a native error crosses a language FFI boundary.
/// The human-readable message follows the machine-readable `ErrorKind`.
pub const PORTABLE_ERROR_KIND_PREFIX: &str = "JACS_ERROR_KIND=";

/// Categories of errors for better handling by bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Failed to acquire a mutex lock
    LockFailed,
    /// Agent loading or configuration failed
    AgentLoad,
    /// Validation failed (agent or document)
    Validation,
    /// Signature operation failed
    SigningFailed,
    /// Verification operation failed
    VerificationFailed,
    /// Document operation failed
    DocumentFailed,
    /// Agreement operation failed
    AgreementFailed,
    /// Serialization/deserialization failed
    SerializationFailed,
    /// Invalid argument provided
    InvalidArgument,
    /// Trust store operation failed
    TrustFailed,
    /// Network operation failed
    NetworkFailed,
    /// Key not found
    KeyNotFound,
    /// No JACS signature found in the target (e.g. inline text / image). Permissive
    /// verify bindings return this as a typed status; strict verify bindings raise / reject.
    MissingSignature,
    /// Generic failure
    Generic,
}

impl ErrorKind {
    /// Stable cross-language spelling for this error category.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LockFailed => "LockFailed",
            Self::AgentLoad => "AgentLoad",
            Self::Validation => "Validation",
            Self::SigningFailed => "SigningFailed",
            Self::VerificationFailed => "VerificationFailed",
            Self::DocumentFailed => "DocumentFailed",
            Self::AgreementFailed => "AgreementFailed",
            Self::SerializationFailed => "SerializationFailed",
            Self::InvalidArgument => "InvalidArgument",
            Self::TrustFailed => "TrustFailed",
            Self::NetworkFailed => "NetworkFailed",
            Self::KeyNotFound => "KeyNotFound",
            Self::MissingSignature => "MissingSignature",
            Self::Generic => "Generic",
        }
    }
}

impl BindingCoreError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind,
        }
    }

    /// Render an error with a stable category that survives Python, Node, and
    /// Go FFI conversion without exposing implementation-specific details.
    pub fn portable_message(&self) -> String {
        format!(
            "{}{}: {}",
            PORTABLE_ERROR_KIND_PREFIX,
            self.kind.as_str(),
            self.message
        )
    }

    pub fn lock_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::LockFailed, message)
    }

    pub fn agent_load(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::AgentLoad, message)
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Validation, message)
    }

    pub fn signing_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::SigningFailed, message)
    }

    pub fn verification_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::VerificationFailed, message)
    }

    pub fn document_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::DocumentFailed, message)
    }

    pub fn agreement_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::AgreementFailed, message)
    }

    pub fn serialization_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::SerializationFailed, message)
    }

    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidArgument, message)
    }

    pub fn trust_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::TrustFailed, message)
    }

    pub fn network_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NetworkFailed, message)
    }

    pub fn key_not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::KeyNotFound, message)
    }

    /// Construct a `MissingSignature` error. Used by strict-mode verify
    /// bindings to signal "file has no JACS signature block" (PRD §4.1.2 / C1).
    /// In permissive mode bindings do NOT construct this — they return a typed
    /// `MissingSignature` status inside a successful result.
    pub fn missing_signature(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::MissingSignature, message)
    }

    pub fn generic(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Generic, message)
    }
}

impl std::fmt::Display for BindingCoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for BindingCoreError {}

impl<T> From<PoisonError<T>> for BindingCoreError {
    fn from(e: PoisonError<T>) -> Self {
        Self::lock_failed(format!("Failed to acquire lock: {}", e))
    }
}

/// Result type for binding core operations.
pub type BindingResult<T> = Result<T, BindingCoreError>;

/// Reject oversized binding inputs before any JSON parser allocates from
/// attacker-controlled structure. All FFI surfaces share the native JACS
/// document-size policy (`JACS_MAX_DOCUMENT_SIZE`, 10 MiB by default).
pub(crate) fn check_binding_json_size(input: &str, context: &str) -> BindingResult<()> {
    jacs::schema::utils::check_document_size(input).map_err(|error| {
        BindingCoreError::validation(format!("{context} exceeds the JSON input limit: {error}"))
    })
}

/// Parse the cross-language `agent_id -> PEM-or-base64-key` map once for every
/// protocol binding. Strict JSON parsing rejects duplicate names before a
/// language-specific parser can collapse them differently.
pub(crate) fn parse_server_public_keys_json(
    input: &str,
    context: &str,
) -> BindingResult<HashMap<String, Vec<u8>>> {
    check_binding_json_size(input, "server keys JSON")?;
    let encoded: HashMap<String, String> = jacs_core::strict_json::deserialize_strict_json(input)
        .map_err(|error| {
        BindingCoreError::serialization_failed(format!(
            "Failed to parse server keys JSON for {context}: {error}"
        ))
    })?;

    encoded
        .into_iter()
        .map(|(agent_id, key)| {
            if agent_id.trim().is_empty() {
                return Err(BindingCoreError::invalid_argument(format!(
                    "Server key ID for {context} must be non-empty"
                )));
            }
            if key.is_empty() {
                return Err(BindingCoreError::invalid_argument(format!(
                    "Server public key for {agent_id} must be non-empty"
                )));
            }
            let bytes = general_purpose::STANDARD
                .decode(&key)
                .unwrap_or_else(|_| key.into_bytes());
            Ok((agent_id, bytes))
        })
        .collect()
}

/// Stateless helper for full-agent language adapters. The canonical public
/// binding method remains on [`SimpleAgentWrapper`].
///
/// Replay preparation depends only on the exact signed-event bytes, pinned
/// server keys, and freshness window; it must not load or imply a local agent
/// identity.
#[doc(hidden)]
pub fn prepare_signed_event_replay_binding_json(
    event_json: &str,
    server_keys_json: &str,
    max_age_seconds: u64,
) -> BindingResult<String> {
    check_binding_json_size(event_json, "signed event JSON")?;
    let keys = parse_server_public_keys_json(server_keys_json, "prepare_signed_event_replay")?;
    let prepared =
        jacs::protocol::prepare_signed_event_replay_json(event_json, &keys, max_age_seconds)
            .map_err(|error| {
                BindingCoreError::verification_failed(format!(
                    "Failed to prepare signed event replay: {error}"
                ))
            })?;
    serde_json::to_string(&prepared).map_err(|error| {
        BindingCoreError::serialization_failed(format!(
            "Failed to serialize signed event replay preparation: {error}"
        ))
    })
}

/// `AgentInfo` as JSON for the bindings. It also holds the name and the bare value of
/// the DNS record, which Rust callers get from the methods of `AgentInfo`.
fn agent_info_value(info: &jacs::simple::AgentInfo) -> BindingResult<Value> {
    let mut value = serde_json::to_value(info).map_err(|e| {
        BindingCoreError::serialization_failed(format!("Failed to serialize AgentInfo: {}", e))
    })?;
    value["dns_record_name"] = json!(info.dns_record_name());
    value["dns_record_value"] = json!(info.dns_record_value());
    Ok(value)
}

fn serialize_agent_info(info: &jacs::simple::AgentInfo) -> BindingResult<String> {
    Ok(agent_info_value(info)?.to_string())
}

fn resolve_existing_config_path(config_path: &str) -> BindingResult<String> {
    let requested = Path::new(config_path);
    let resolved = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| {
                BindingCoreError::agent_load(format!(
                    "Failed to determine current working directory: {}",
                    e
                ))
            })?
            .join(requested)
    };

    if !resolved.exists() {
        return Err(BindingCoreError::agent_load(format!(
            "Config file not found: {}",
            resolved.display()
        )));
    }

    Ok(normalize_path(&resolved).to_string_lossy().into_owned())
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn resolve_path_from_cwd(path: &str) -> BindingResult<PathBuf> {
    let requested = Path::new(path);
    if requested.is_absolute() {
        return Ok(normalize_path(requested));
    }

    Ok(normalize_path(
        &std::env::current_dir()
            .map_err(|e| {
                BindingCoreError::agent_load(format!(
                    "Failed to determine current working directory: {}",
                    e
                ))
            })?
            .join(requested),
    ))
}

fn resolve_relative_to_config(config_path: &Path, candidate: &str) -> PathBuf {
    let candidate_path = Path::new(candidate);
    if candidate_path.is_absolute() {
        return normalize_path(candidate_path);
    }

    let base_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    normalize_path(&base_dir.join(candidate_path))
}

fn read_password_file(path: &Path) -> BindingResult<Option<String>> {
    if !path.exists() {
        return Ok(None);
    }

    #[cfg(unix)]
    {
        let metadata = fs::metadata(path).map_err(|e| {
            BindingCoreError::generic(format!(
                "Failed to inspect password file {}: {}",
                path.display(),
                e
            ))
        })?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(BindingCoreError::generic(format!(
                "Password file {} has insecure permissions (mode {:04o}). \
                 File must not be group-readable or world-readable.",
                path.display(),
                mode
            )));
        }
        if !metadata.is_file() {
            return Err(BindingCoreError::generic(format!(
                "Password file {} is not a regular file.",
                path.display()
            )));
        }
    }

    let contents = fs::read_to_string(path).map_err(|e| {
        BindingCoreError::generic(format!(
            "Failed to read password file {}: {}",
            path.display(),
            e
        ))
    })?;
    let password = contents.trim_end_matches(['\n', '\r']).trim();
    if password.is_empty() {
        return Ok(None);
    }
    Ok(Some(password.to_string()))
}

fn missing_password_message(error: &str) -> bool {
    error.contains("No private key password available")
}

fn truthy_env_var(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|value| {
            let value = value.trim();
            value.eq_ignore_ascii_case("true") || value == "1"
        })
        .unwrap_or(false)
}

const DEFAULT_NETWORK_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_KEYS_BASE_URL: &str = "https://hai.ai";

#[cfg(feature = "a2a")]
fn a2a_default_skills() -> Vec<jacs::a2a::AgentSkill> {
    vec![jacs::a2a::AgentSkill {
        id: "verify-signature".to_string(),
        name: "verify_signature".to_string(),
        description: "Verify JACS document signatures".to_string(),
        tags: vec![
            "jacs".to_string(),
            "verification".to_string(),
            "cryptography".to_string(),
        ],
        examples: Some(vec![
            "Verify a signed JACS document".to_string(),
            "Check document signature integrity".to_string(),
        ]),
        input_modes: Some(vec!["application/json".to_string()]),
        output_modes: Some(vec!["application/json".to_string()]),
        security: None,
    }]
}

#[cfg(feature = "a2a")]
fn slugify_skill_name(name: &str) -> String {
    name.to_lowercase()
        .replace([' ', '_'], "-")
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        .collect()
}

#[cfg(feature = "a2a")]
fn string_array_field(skill: &Value, field: &str) -> Option<Vec<String>> {
    skill
        .get(field)
        .and_then(|v| v.as_array())
        .map(|values| {
            values
                .iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect::<Vec<_>>()
        })
        .filter(|values| !values.is_empty())
}

#[cfg(feature = "a2a")]
fn explicit_a2a_skills(agent_value: &Value) -> Vec<jacs::a2a::AgentSkill> {
    let raw_skills = agent_value
        .get("skills")
        .or_else(|| agent_value.get("a2aSkills"))
        .and_then(|v| v.as_array());

    let Some(raw_skills) = raw_skills else {
        return a2a_default_skills();
    };

    let skills = raw_skills
        .iter()
        .map(|raw| {
            let name = raw
                .get("name")
                .or_else(|| raw.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("unnamed");
            jacs::a2a::AgentSkill {
                id: raw
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| slugify_skill_name(name)),
                name: name.to_string(),
                description: raw
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                tags: string_array_field(raw, "tags").unwrap_or_else(|| vec!["jacs".to_string()]),
                examples: string_array_field(raw, "examples"),
                input_modes: string_array_field(raw, "inputModes")
                    .or_else(|| string_array_field(raw, "input_modes")),
                output_modes: string_array_field(raw, "outputModes")
                    .or_else(|| string_array_field(raw, "output_modes")),
                security: raw
                    .get("security")
                    .and_then(|v| v.as_array())
                    .map(|values| values.to_vec()),
            }
        })
        .collect::<Vec<_>>();

    if skills.is_empty() {
        a2a_default_skills()
    } else {
        skills
    }
}

fn build_blocking_json_client(timeout_ms: u64) -> BindingResult<BlockingClient> {
    BlockingClient::builder()
        .timeout(std::time::Duration::from_millis(timeout_ms.max(1)))
        .build()
        .map_err(|e| {
            BindingCoreError::network_failed(format!("Failed to build HTTP client: {}", e))
        })
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.trim().trim_matches(['[', ']']),
        "localhost" | "127.0.0.1" | "::1"
    )
}

fn validate_network_url(url: &Url, description: &str) -> BindingResult<()> {
    match url.scheme() {
        "https" => Ok(()),
        "http" if url.host_str().is_some_and(is_loopback_host) => Ok(()),
        "http" => Err(BindingCoreError::network_failed(format!(
            "{} must use HTTPS (got '{}'). Only localhost URLs are allowed over HTTP for testing.",
            description, url
        ))),
        other => Err(BindingCoreError::invalid_argument(format!(
            "{} must use http or https (got scheme '{}')",
            description, other
        ))),
    }
}

fn content_type_header(response: &reqwest::blocking::Response) -> String {
    response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn parse_json_object_body(
    body: &str,
    invalid_json_message: String,
    non_object_message: String,
) -> BindingResult<String> {
    let value: Value = jacs_core::strict_json::parse_strict_json(body)
        .map_err(|e| BindingCoreError::validation(format!("{}: {}", invalid_json_message, e)))?;
    if !value.is_object() {
        return Err(BindingCoreError::validation(non_object_message));
    }
    serde_json::to_string(&value).map_err(|e| {
        BindingCoreError::serialization_failed(format!("Failed to serialize JSON response: {}", e))
    })
}

fn resolve_keys_base_url(override_base_url: Option<&str>) -> String {
    if let Some(value) = override_base_url {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return trimmed.trim_end_matches('/').to_string();
        }
    }

    if let Ok(value) = std::env::var("JACS_KEYS_BASE_URL") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return trimmed.trim_end_matches('/').to_string();
        }
    }

    if let Ok(value) = std::env::var("HAI_KEYS_BASE_URL") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return trimmed.trim_end_matches('/').to_string();
        }
    }
    DEFAULT_KEYS_BASE_URL.to_string()
}

fn normalize_public_key_hash(public_key_hash: &str) -> BindingResult<String> {
    let trimmed = public_key_hash.trim();
    if trimmed.is_empty() {
        return Err(BindingCoreError::invalid_argument(
            "public_key_hash cannot be empty",
        ));
    }
    if trimmed.starts_with("sha256:") {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("sha256:{}", trimmed))
    }
}

fn decode_public_key_base64(public_key_b64: &str) -> BindingResult<Vec<u8>> {
    for engine in [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(decoded) = engine.decode(public_key_b64) {
            return Ok(decoded);
        }
    }

    Err(BindingCoreError::invalid_argument(
        "Public key must be valid base64 or base64url text.",
    ))
}

fn build_jwk_set_from_public_key_bytes(
    public_key: &[u8],
    key_algorithm: &str,
    key_id: &str,
) -> BindingResult<Value> {
    let normalized_algorithm = key_algorithm.trim().to_ascii_lowercase();

    if normalized_algorithm.contains("ed25519")
        || (normalized_algorithm.is_empty() && public_key.len() == 32)
    {
        if public_key.len() != 32 {
            return Err(BindingCoreError::invalid_argument(format!(
                "Ed25519 public key must be 32 bytes, got {} bytes.",
                public_key.len()
            )));
        }

        return Ok(json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "x": general_purpose::URL_SAFE_NO_PAD.encode(public_key),
                "kid": key_id,
                "use": "sig",
                "alg": "EdDSA",
            }]
        }));
    }

    Ok(json!({ "keys": [] }))
}

fn resolve_password_context(
    config_path: Option<&str>,
    key_directory: Option<&str>,
) -> BindingResult<(PathBuf, Option<String>)> {
    let mut agent_id = None;

    if let Some(config_path) = config_path {
        let resolved_config_path = resolve_path_from_cwd(config_path)?;
        if resolved_config_path.exists() {
            let config = Config::from_file(resolved_config_path.to_string_lossy().as_ref())
                .map_err(|e| {
                    BindingCoreError::agent_load(format!(
                        "Failed to load config from {}: {}",
                        resolved_config_path.display(),
                        e
                    ))
                })?;
            let has_identity = config
                .jacs_agent_id_and_version()
                .as_deref()
                .is_some_and(|lookup| !lookup.trim().is_empty());
            let integrity_result = if has_identity {
                jacs::agent::Agent::verify_existing_config_before_use(&config)
            } else {
                jacs::agent::Agent::verify_new_config_before_use(&config)
            };
            integrity_result.map_err(|error| {
                BindingCoreError::agent_load(format!(
                    "Refusing password-path resolution from unverified config {}: {}",
                    resolved_config_path.display(),
                    error
                ))
            })?;
            let configured_key_dir = config
                .jacs_key_directory()
                .as_deref()
                .unwrap_or("./jacs_keys");
            let resolved_key_dir =
                resolve_relative_to_config(&resolved_config_path, configured_key_dir);
            agent_id = config.jacs_agent_id_and_version().clone();

            if let Some(key_directory) = key_directory {
                return Ok((resolve_path_from_cwd(key_directory)?, agent_id));
            }
            return Ok((resolved_key_dir, agent_id));
        }

        if let Some(key_directory) = key_directory {
            return Ok((resolve_path_from_cwd(key_directory)?, None));
        }

        return Ok((
            resolve_relative_to_config(&resolved_config_path, "./jacs_keys"),
            None,
        ));
    }

    if let Some(key_directory) = key_directory {
        return Ok((resolve_path_from_cwd(key_directory)?, None));
    }

    Ok((resolve_path_from_cwd("./jacs_keys")?, agent_id))
}

fn generate_private_key_password_value() -> BindingResult<String> {
    use rand::RngExt;

    const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const DIGITS: &[u8] = b"0123456789";
    const SPECIAL: &[u8] = b"!@#$%^&*()-_=+";
    const ALL: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+";

    let mut rng = rand::rng();
    // About 1 in 16,800 uniform draws contains 4+ identical or 5+ sequential
    // characters, which the native policy rejects. Retry against the real
    // validator; fail closed rather than return a password quickstart rejects.
    for _ in 0..16 {
        let mut password = String::with_capacity(32);

        password.push(UPPER[rng.random_range(0..UPPER.len())] as char);
        password.push(LOWER[rng.random_range(0..LOWER.len())] as char);
        password.push(DIGITS[rng.random_range(0..DIGITS.len())] as char);
        password.push(SPECIAL[rng.random_range(0..SPECIAL.len())] as char);

        for _ in 4..32 {
            password.push(ALL[rng.random_range(0..ALL.len())] as char);
        }

        if jacs::crypt::aes_encrypt::check_password_strength(&password).is_ok() {
            return Ok(password);
        }
    }
    Err(BindingCoreError::generic(
        "Failed to generate a private key password that meets JACS requirements",
    ))
}

fn persist_password_file(key_directory: &Path, password: &str) -> BindingResult<()> {
    fs::create_dir_all(key_directory).map_err(|e| {
        BindingCoreError::generic(format!(
            "Failed to create key directory {}: {}",
            key_directory.display(),
            e
        ))
    })?;

    let password_path = key_directory.join(".jacs_password");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        options.mode(0o600);
    }

    let mut file = options.open(&password_path).map_err(|e| {
        BindingCoreError::generic(format!(
            "Failed to create password file {} securely: {}",
            password_path.display(),
            e
        ))
    })?;
    file.write_all(password.as_bytes()).map_err(|e| {
        BindingCoreError::generic(format!(
            "Failed to write password file {}: {}",
            password_path.display(),
            e
        ))
    })?;
    file.sync_all().map_err(|e| {
        BindingCoreError::generic(format!(
            "Failed to flush password file {}: {}",
            password_path.display(),
            e
        ))
    })?;

    #[cfg(unix)]
    {
        let permissions = std::fs::Permissions::from_mode(0o600);
        fs::set_permissions(&password_path, permissions).map_err(|e| {
            BindingCoreError::generic(format!(
                "Failed to set password file permissions on {}: {}",
                password_path.display(),
                e
            ))
        })?;
    }

    Ok(())
}

fn is_editable_level(level: &str) -> bool {
    matches!(level, "artifact" | "config")
}

fn extract_agreement_payload(value: &Value) -> Value {
    if let Some(payload) = value.get("jacsDocument") {
        return payload.clone();
    }
    if let Some(payload) = value.get("content") {
        return payload.clone();
    }
    if let Some(obj) = value.as_object() {
        let mut filtered = serde_json::Map::new();
        for (k, v) in obj {
            if !k.starts_with("jacs") && k != "$schema" {
                filtered.insert(k.clone(), v.clone());
            }
        }
        if !filtered.is_empty() {
            return Value::Object(filtered);
        }
    }
    Value::Null
}

fn create_editable_agreement_document(
    agent: &mut Agent,
    payload: Value,
) -> BindingResult<JACSDocument> {
    let wrapped = json!({
        "jacsType": "artifact",
        "jacsLevel": "artifact",
        "content": payload
    });
    agent
        .create_document_and_load(&wrapped.to_string(), None, None)
        .map_err(|e| {
            BindingCoreError::document_failed(format!(
                "Failed to create editable agreement document: {}",
                e
            ))
        })
}

fn ensure_editable_agreement_document(
    agent: &mut Agent,
    document_string: &str,
) -> BindingResult<JACSDocument> {
    match agent.load_given_document(document_string) {
        Ok(doc) => {
            let level = doc
                .value
                .get("jacsLevel")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if is_editable_level(level) {
                Ok(doc)
            } else {
                let payload = extract_agreement_payload(doc.getvalue());
                create_editable_agreement_document(agent, payload)
            }
        }
        Err(load_err) => {
            if let Ok(parsed) = jacs_core::strict_json::parse_strict_json(document_string)
                && (parsed.get("jacsId").is_some() || parsed.get("jacsVersion").is_some())
            {
                return Err(BindingCoreError::document_failed(format!(
                    "Failed to load document: {}",
                    load_err
                )));
            }
            let payload = jacs_core::strict_json::parse_strict_json(document_string)
                .unwrap_or_else(|_| Value::String(document_string.to_string()));
            create_editable_agreement_document(agent, payload)
        }
    }
}

// =============================================================================
// Wrapper Type for Agent with Arc<Mutex<Agent>>
// =============================================================================

/// Thread-safe wrapper around a JACS Agent.
///
/// This provides the core agent functionality that all bindings share.
/// Bindings wrap this in their own types and convert errors appropriately.
#[derive(Clone)]
pub struct AgentWrapper {
    inner: Arc<Mutex<Agent>>,
    private_key_password: Arc<Mutex<Option<jacs::crypt::private_key::ZeroizingVec>>>,
}

struct AgentWrapperInlineResolver<'a> {
    wrapper: &'a AgentWrapper,
}

impl<'a> jacs::inline::KeyResolver for AgentWrapperInlineResolver<'a> {
    fn resolve(&self, signer_id: &str) -> Option<jacs::inline::ResolvedKey> {
        let agent = self.wrapper.inner.lock().ok()?;
        let my_id = agent
            .get_value()
            .and_then(|value| value.get("jacsId"))
            .and_then(|value| value.as_str())?;
        if my_id != signer_id {
            return None;
        }

        let public_key = agent.get_public_key().ok()?;
        let algorithm = jacs::crypt::detect_algorithm_from_public_key(&public_key)
            .ok()
            .map(binding_inline_algorithm_tag)?;
        Some(jacs::inline::ResolvedKey {
            public_key_pem: public_key,
            algorithm,
        })
    }
}

fn binding_inline_algorithm_tag<T: std::fmt::Display>(algo: T) -> String {
    let s = algo.to_string();
    match s.as_str() {
        "ring-Ed25519" | "ed25519" | "Ed25519" => "ed25519".to_string(),
        "pq2025" | "ML-DSA-87" | "ml-dsa-87" => "pq2025".to_string(),
        _ => s.to_lowercase(),
    }
}

fn binding_should_auto_dispatch_inline_text(content: &str) -> bool {
    let trimmed = content.trim_start();
    content.contains(jacs::inline::BEGIN_MARKER)
        && !trimmed.starts_with('{')
        && !trimmed.starts_with('[')
}

// ScopedPrivateKeyEnv and private_key_env_lock removed:
// Password is now set directly on Agent.password (agent-scoped, no global state).
// See ENV_SECURITY_PRD Task 006.

impl Default for AgentWrapper {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentWrapper {
    /// Create a new empty agent wrapper.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(jacs::get_empty_agent())),
            private_key_password: Arc::new(Mutex::new(None)),
        }
    }

    /// Create an agent wrapper from an existing Arc<Mutex<Agent>>.
    ///
    /// This is used by the Go FFI to share the agent handle's inner agent
    /// with binding-core's attestation methods.
    pub fn from_inner(inner: Arc<Mutex<Agent>>) -> Self {
        Self {
            inner,
            private_key_password: Arc::new(Mutex::new(None)),
        }
    }

    /// Get the inner `Arc<Mutex<Agent>>`.
    ///
    /// Used to share the agent handle with `DocumentServiceWrapper` and other
    /// components that need direct access to the underlying agent.
    pub fn inner_arc(&self) -> Arc<Mutex<Agent>> {
        Arc::clone(&self.inner)
    }

    /// Get a locked reference to the inner agent.
    fn lock(&self) -> BindingResult<MutexGuard<'_, Agent>> {
        self.inner.lock().map_err(BindingCoreError::from)
    }

    fn verify_inline_document(&self, framed: &str) -> BindingResult<bool> {
        let resolver = AgentWrapperInlineResolver { wrapper: self };
        let result = jacs::inline::verify_inline(
            framed,
            &resolver,
            jacs::inline::VerifyOptions {
                strict: false,
                key_dir: None,
            },
        )
        .map_err(|e| {
            BindingCoreError::document_failed(format!("Inline text verify failed: {e}"))
        })?;

        match result {
            jacs::inline::VerifyTextResult::Signed { signatures } => {
                if signatures
                    .iter()
                    .all(|entry| entry.status == jacs::inline::SignatureStatus::Valid)
                {
                    Ok(true)
                } else {
                    let errors: Vec<String> = signatures
                        .iter()
                        .filter_map(|entry| {
                            if entry.status == jacs::inline::SignatureStatus::Valid {
                                None
                            } else {
                                Some(format!("{}: {:?}", entry.signer_id, entry.status))
                            }
                        })
                        .collect();
                    Err(BindingCoreError::verification_failed(format!(
                        "Inline text verification failed: {}",
                        errors.join("; ")
                    )))
                }
            }
            jacs::inline::VerifyTextResult::MissingSignature => Err(
                BindingCoreError::document_failed("No inline JACS signature found".to_string()),
            ),
            jacs::inline::VerifyTextResult::Malformed(detail) => Err(
                BindingCoreError::document_failed(format!("Malformed inline signature: {detail}")),
            ),
        }
    }

    fn with_private_key_password<T>(
        &self,
        operation: impl FnOnce() -> BindingResult<T>,
    ) -> BindingResult<T> {
        // Always sync the wrapper's password state to the Agent's agent-scoped
        // zeroizing password field, including None, without copying secret bytes
        // into an unzeroized `String`. An unchanged password is not set again:
        // that would make the agent forget its unlocked key every time.
        {
            let password = self
                .private_key_password
                .lock()
                .map_err(BindingCoreError::from)?;
            let mut agent = self.lock()?;
            agent
                .ensure_password_bytes(password.as_ref().map(|bytes| bytes.as_slice()))
                .map_err(|e| BindingCoreError::generic(e.to_string()))?;
        }
        operation()
    }

    /// Configure a per-wrapper private-key password for load/sign operations.
    ///
    /// This lets higher-level bindings keep per-instance passwords out of
    /// process-global environment management while the current core library
    /// still resolves decryption passwords through `JACS_PRIVATE_KEY_PASSWORD`.
    ///
    /// It applies to every later call. The agent forgets its unlocked private key
    /// at once, also for `None`.
    pub fn set_private_key_password(&self, password: Option<String>) -> BindingResult<()> {
        let mut slot = self
            .private_key_password
            .lock()
            .map_err(BindingCoreError::from)?;
        *slot = password
            .filter(|value| !value.is_empty())
            .map(|value| jacs::crypt::private_key::ZeroizingVec::new(value.into_bytes()));
        // Not all signing calls go through `with_private_key_password`, so the
        // agent gets the password here as well. Same lock order as there.
        self.lock_even_if_poisoned()
            .set_password_bytes(slot.as_ref().map(|bytes| bytes.as_slice()))
            .map_err(|e| BindingCoreError::generic(e.to_string()))
    }

    /// Forget the unlocked private key at once.
    ///
    /// There is one only if the agent was told to keep it, see
    /// [`Self::set_keep_key_unlocked`]. The next signature unlocks the key from
    /// the password again.
    pub fn forget_unlocked_key(&self) {
        self.lock_even_if_poisoned().forget_unlocked_key();
    }

    /// Switch keeping the unlocked private key between signatures on or off.
    ///
    /// It is off by default. It stays as it is when this wrapper loads another
    /// agent. See [`Agent::set_keep_key_unlocked`] for what it means and for
    /// `JACS_KEEP_KEY_UNLOCKED`, which decides for all agents of the process.
    pub fn set_keep_key_unlocked(&self, keep: bool) {
        self.lock_even_if_poisoned().set_keep_key_unlocked(keep);
    }

    /// Build a [`SimpleAgentWrapper`] sharing this wrapper's live `Agent` lock,
    /// identity, per-instance password state, and unlocked-key retention policy.
    pub fn shared_simple_agent(
        &self,
        config_path: Option<String>,
        strict: bool,
    ) -> SimpleAgentWrapper {
        let simple = jacs::simple::SimpleAgent::from_shared_agent(
            Arc::clone(&self.inner),
            config_path,
            strict,
        );
        SimpleAgentWrapper::from_agent(simple)
    }

    /// Sign a text/markdown file in place using this wrapper's live shared agent.
    pub fn sign_text_file_json(&self, path: &str, opts_json: &str) -> BindingResult<String> {
        self.with_private_key_password(|| {
            self.shared_simple_agent(None, false)
                .sign_text_file_json(path, opts_json)
        })
    }

    /// Verify inline JACS signatures in a text/markdown file using this wrapper's live shared agent.
    pub fn verify_text_file_json(&self, path: &str, opts_json: &str) -> BindingResult<String> {
        self.shared_simple_agent(None, false)
            .verify_text_file_json(path, opts_json)
    }

    /// Sign a PNG / JPEG / WebP image using this wrapper's live shared agent.
    pub fn sign_image_json(
        &self,
        in_path: &str,
        out_path: &str,
        opts_json: &str,
    ) -> BindingResult<String> {
        self.with_private_key_password(|| {
            self.shared_simple_agent(None, false)
                .sign_image_json(in_path, out_path, opts_json)
        })
    }

    /// Verify an embedded JACS signature in an image using this wrapper's live shared agent.
    pub fn verify_image_json(&self, path: &str, opts_json: &str) -> BindingResult<String> {
        self.shared_simple_agent(None, false)
            .verify_image_json(path, opts_json)
    }

    /// Extract the JACS signature payload embedded in a signed image.
    pub fn extract_media_signature_json(
        &self,
        path: &str,
        opts_json: &str,
    ) -> BindingResult<String> {
        self.shared_simple_agent(None, false)
            .extract_media_signature_json(path, opts_json)
    }

    /// To wipe a secret must also work after a panic in another thread.
    fn lock_even_if_poisoned(&self) -> MutexGuard<'_, Agent> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn configured_private_key_password_bytes(
        &self,
    ) -> BindingResult<Option<jacs::crypt::private_key::ZeroizingVec>> {
        self.private_key_password
            .lock()
            .map_err(BindingCoreError::from)
            .map(|password| {
                password.as_ref().map(|bytes| {
                    jacs::crypt::private_key::ZeroizingVec::new(bytes.as_slice().to_vec())
                })
            })
    }

    /// Load agent configuration from a file path.
    ///
    /// Uses `Config::from_file` + `apply_env_overrides` + `Agent::from_config`
    /// to avoid deprecated `load_by_config` and env var side-channels.
    pub fn load(&self, config_path: String) -> BindingResult<String> {
        let password_bytes = self.configured_private_key_password_bytes()?;
        let password = password_bytes
            .as_ref()
            .and_then(|b| std::str::from_utf8(b.as_slice()).ok());
        let new_agent = self.load_agent_from_config(&config_path, true, password)?;
        self.replace_agent(new_agent)?;
        Ok("Agent loaded".to_string())
    }

    /// Load agent configuration from file only, **without** applying env/jenv
    /// overrides. This is the isolation-safe counterpart of [`load`] — the
    /// caller constructs a pristine config file and does not want ambient JACS_*
    /// environment variables to pollute it (Issue 008).
    pub fn load_file_only(&self, config_path: String) -> BindingResult<String> {
        let new_agent = self.load_agent_from_config(&config_path, false, None)?;
        self.replace_agent(new_agent)?;
        Ok("Agent loaded (file-only)".to_string())
    }

    /// Load agent configuration and return canonical loaded-agent metadata.
    pub fn load_with_info(&self, config_path: String) -> BindingResult<String> {
        let resolved_config_path = resolve_existing_config_path(&config_path)?;
        let password_bytes = self.configured_private_key_password_bytes()?;
        let password = password_bytes
            .as_ref()
            .and_then(|b| std::str::from_utf8(b.as_slice()).ok());
        let new_agent = self.load_agent_from_config(&resolved_config_path, true, password)?;
        let info = jacs::simple::build_loaded_agent_info(&new_agent, &resolved_config_path)
            .map_err(|e| BindingCoreError::agent_load(format!("Failed to load agent: {}", e)))?;
        self.replace_agent(new_agent)?;
        serialize_agent_info(&info)
    }

    /// Put a newly loaded agent in the place of the current one. What
    /// `set_keep_key_unlocked` has set stays set.
    fn replace_agent(&self, mut new_agent: Agent) -> BindingResult<()> {
        // Another thread may have set a password while the agent loaded. Same
        // lock order as in `with_private_key_password`.
        let password = self
            .private_key_password
            .lock()
            .map_err(BindingCoreError::from)?;
        new_agent
            .ensure_password_bytes(password.as_ref().map(|bytes| bytes.as_slice()))
            .map_err(|e| BindingCoreError::generic(e.to_string()))?;
        let mut agent = self.lock()?;
        if let Some(keep) = agent.keep_key_unlocked() {
            new_agent.set_keep_key_unlocked(keep);
        }
        *agent = new_agent;
        Ok(())
    }

    /// Internal helper: load an agent from config using the new pattern.
    ///
    /// * `apply_env` - Whether to call `config.apply_env_overrides()` (false for file-only)
    /// * `password` - Optional password to pass directly to Agent::from_config
    fn load_agent_from_config(
        &self,
        config_path: &str,
        apply_env: bool,
        password: Option<&str>,
    ) -> BindingResult<Agent> {
        let mut config = Config::from_file(config_path)
            .map_err(|e| BindingCoreError::agent_load(format!("Failed to load config: {}", e)))?;
        if apply_env {
            config.apply_env_overrides();
        }
        Agent::from_config(config, password)
            .map_err(|e| BindingCoreError::agent_load(format!("Failed to load agent: {}", e)))
    }

    /// Re-root the internal file storage at `root`.
    ///
    /// By default `load_by_config` roots the FS backend at the current
    /// working directory.  `verify_document_standalone` uses this to
    /// re-root at `/` so that absolute data/key directory paths work
    /// regardless of CWD.
    pub fn set_storage_root(&self, root: std::path::PathBuf) -> BindingResult<()> {
        let mut agent = self.lock()?;
        agent
            .set_storage_root(root)
            .map_err(|e| BindingCoreError::generic(format!("Failed to set storage root: {}", e)))?;
        Ok(())
    }

    /// Sign an external agent's document with this agent's registration signature.
    pub fn sign_agent(
        &self,
        agent_string: &str,
        public_key: Vec<u8>,
        public_key_enc_type: String,
    ) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;

            let mut external_agent: Value = agent.validate_agent(agent_string).map_err(|e| {
                BindingCoreError::validation(format!("Agent validation failed: {}", e))
            })?;

            agent
                .signature_verification_procedure(
                    &external_agent,
                    None,
                    AGENT_SIGNATURE_FIELDNAME,
                    public_key,
                    Some(public_key_enc_type),
                    None,
                    None,
                )
                .map_err(|e| {
                    BindingCoreError::verification_failed(format!(
                        "Signature verification failed: {}",
                        e
                    ))
                })?;

            let registration_signature = agent
                .signing_procedure(
                    &external_agent,
                    None,
                    AGENT_REGISTRATION_SIGNATURE_FIELDNAME,
                )
                .map_err(|e| {
                    BindingCoreError::signing_failed(format!("Signing procedure failed: {}", e))
                })?;

            external_agent[AGENT_REGISTRATION_SIGNATURE_FIELDNAME] = registration_signature;
            Ok(external_agent.to_string())
        })
    }

    /// Verify a signature on arbitrary string data.
    pub fn verify_string(
        &self,
        data: &str,
        signature_base64: &str,
        public_key: Vec<u8>,
        public_key_enc_type: String,
    ) -> BindingResult<bool> {
        let agent = self.lock()?;

        if data.is_empty()
            || signature_base64.is_empty()
            || public_key.is_empty()
            || public_key_enc_type.is_empty()
        {
            return Err(BindingCoreError::invalid_argument(format!(
                "One parameter is empty: data={}, signature_base64={}, public_key_enc_type={}",
                data.is_empty(),
                signature_base64.is_empty(),
                public_key_enc_type
            )));
        }

        agent
            .verify_string(
                data,
                signature_base64,
                public_key,
                Some(public_key_enc_type),
            )
            .map_err(|e| {
                BindingCoreError::verification_failed(format!(
                    "Signature verification failed: {}",
                    e
                ))
            })?;

        Ok(true)
    }

    /// Sign arbitrary string data with this agent's private key.
    pub fn sign_string(&self, data: &str) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;
            agent.sign_string(data).map_err(|e| {
                BindingCoreError::signing_failed(format!("Failed to sign string: {}", e))
            })
        })
    }

    /// Sign multiple messages in a single batch, decrypting the private key only once.
    pub fn sign_batch(&self, messages: Vec<String>) -> BindingResult<Vec<String>> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;
            let refs: Vec<&str> = messages.iter().map(|s| s.as_str()).collect();
            agent
                .sign_batch(&refs)
                .map_err(|e| BindingCoreError::signing_failed(format!("Batch sign failed: {}", e)))
        })
    }

    /// Verify this agent's signature and hash.
    pub fn verify_agent(&self, agentfile: Option<String>) -> BindingResult<bool> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;

            if let Some(file) = agentfile {
                let loaded_agent = jacs::load_agent(Some(file)).map_err(|e| {
                    BindingCoreError::agent_load(format!("Failed to load agent: {}", e))
                })?;
                *agent = loaded_agent;
            }

            agent.verify_self_signature().map_err(|e| {
                BindingCoreError::verification_failed(format!(
                    "Failed to verify agent signature: {}",
                    e
                ))
            })?;

            agent.verify_self_hash().map_err(|e| {
                BindingCoreError::verification_failed(format!("Failed to verify agent hash: {}", e))
            })?;

            Ok(true)
        })
    }

    /// Update the agent document with new data.
    pub fn update_agent(&self, new_agent_string: &str) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;
            agent
                .update_self(new_agent_string)
                .map_err(|e| BindingCoreError::agent_load(format!("Failed to update agent: {}", e)))
        })
    }

    /// Verify a document's signature and hash.
    pub fn verify_document(&self, document_string: &str) -> BindingResult<bool> {
        if binding_should_auto_dispatch_inline_text(document_string) {
            return self.verify_inline_document(document_string);
        }

        let mut agent = self.lock()?;

        let value = agent.validate_header(document_string).map_err(|e| {
            BindingCoreError::document_failed(format!("Failed to validate document: {}", e))
        })?;

        // Prefer the currently loaded agent's public key first. This keeps
        // local self-verification fast and avoids falling through to remote key
        // resolution for documents we just signed in the same workspace.
        jacs::trust::verify_document_identity_binding(&value).map_err(|e| {
            BindingCoreError::verification_failed(format!("Identity binding check failed: {e}"))
        })?;
        if agent
            .verify_document_signature_value(&value, None, None, None, None)
            .is_err()
        {
            agent
                .verify_external_document_signature_value(&value)
                .map_err(|e| {
                    BindingCoreError::verification_failed(format!(
                        "Failed to verify document signature: {}",
                        e
                    ))
                })?;
        }

        Ok(true)
    }

    /// Update an existing document.
    pub fn update_document(
        &self,
        document_key: &str,
        new_document_string: &str,
        attachments: Option<Vec<String>>,
        embed: Option<bool>,
    ) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;

            let doc = agent
                .update_document(document_key, new_document_string, attachments, embed)
                .map_err(|e| {
                    BindingCoreError::document_failed(format!("Failed to update document: {}", e))
                })?;

            Ok(doc.to_string())
        })
    }

    /// Verify a document's signature with an optional custom signature field.
    pub fn verify_signature(
        &self,
        document_string: &str,
        signature_field: Option<String>,
    ) -> BindingResult<bool> {
        if signature_field.is_none() && binding_should_auto_dispatch_inline_text(document_string) {
            return self.verify_inline_document(document_string);
        }

        let mut agent = self.lock()?;

        let value = agent.validate_header(document_string).map_err(|e| {
            BindingCoreError::document_failed(format!("Failed to validate document: {}", e))
        })?;
        let sig_field_ref = signature_field.as_ref();

        agent
            .verify_document_signature_value(
                &value,
                sig_field_ref.map(|s| s.as_str()),
                None,
                None,
                None,
            )
            .map_err(|e| {
                BindingCoreError::verification_failed(format!("Failed to verify signature: {}", e))
            })?;

        Ok(true)
    }

    /// Create an agreement on a document.
    pub fn create_agreement(
        &self,
        document_string: &str,
        agentids: Vec<String>,
        question: Option<String>,
        context: Option<String>,
        agreement_fieldname: Option<String>,
    ) -> BindingResult<String> {
        self.create_agreement_with_options(
            document_string,
            agentids,
            question,
            context,
            agreement_fieldname,
            None,
            None,
            None,
            None,
        )
    }

    /// Create an agreement with extended options (timeout, quorum, algorithm constraints).
    ///
    /// All option parameters are optional:
    /// - `timeout`: ISO 8601 deadline after which the agreement expires
    /// - `quorum`: minimum number of signatures required (M-of-N)
    /// - `required_algorithms`: only accept signatures from these algorithms
    /// - `minimum_strength`: "classical" or "post-quantum"
    #[allow(clippy::too_many_arguments)]
    pub fn create_agreement_with_options(
        &self,
        document_string: &str,
        agentids: Vec<String>,
        question: Option<String>,
        context: Option<String>,
        agreement_fieldname: Option<String>,
        timeout: Option<String>,
        quorum: Option<u32>,
        required_algorithms: Option<Vec<String>>,
        minimum_strength: Option<String>,
    ) -> BindingResult<String> {
        use jacs::agent::agreement::AgreementOptions;

        self.with_private_key_password(|| {
            let mut agent = self.lock()?;
            let base_doc = ensure_editable_agreement_document(&mut agent, document_string)?;

            let options = AgreementOptions {
                timeout,
                quorum,
                required_algorithms,
                minimum_strength,
            };

            let agreement_doc = agent
                .create_agreement_on_document(
                    &base_doc,
                    agentids.as_slice(),
                    question.as_deref(),
                    context.as_deref(),
                    agreement_fieldname,
                    &options,
                )
                .map_err(|e| {
                    BindingCoreError::agreement_failed(format!("Failed to create agreement: {}", e))
                })?;

            Ok(agreement_doc.value.to_string())
        })
    }

    /// Sign an agreement on a document.
    pub fn sign_agreement(
        &self,
        document_string: &str,
        agreement_fieldname: Option<String>,
    ) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;
            let doc = agent.read_document(document_string).map_err(|e| {
                BindingCoreError::document_failed(format!("Failed to load document: {}", e))
            })?;
            agent
                .validate_agreement_v1_input(&doc, agreement_fieldname.as_deref())
                .map_err(|e| {
                    BindingCoreError::agreement_failed(format!("Failed to sign agreement: {}", e))
                })?;
            agent.keep_taken_document(&doc).map_err(|e| {
                BindingCoreError::document_failed(format!("Failed to load document: {}", e))
            })?;
            let signed_doc = agent
                .sign_agreement_document(&doc, agreement_fieldname)
                .map_err(|e| {
                    BindingCoreError::agreement_failed(format!("Failed to sign agreement: {}", e))
                })?;

            Ok(signed_doc.value.to_string())
        })
    }

    /// Create a standalone agreement v2 document from JSON input.
    #[cfg(feature = "agreements")]
    pub fn create_agreement_v2_json(&self, input_json: &str) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;
            agreement_v2::create_agreement_v2_json(&mut agent, input_json)
        })
    }

    /// Apply a JSON mutation to an agreement v2 document.
    #[cfg(feature = "agreements")]
    pub fn apply_agreement_v2_json(
        &self,
        document_json: &str,
        mutation_json: &str,
    ) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;
            agreement_v2::apply_agreement_v2_json(&mut agent, document_json, mutation_json)
        })
    }

    /// Sign an agreement v2 document as signer, witness, or notary.
    #[cfg(feature = "agreements")]
    pub fn sign_agreement_v2_json(&self, document_json: &str, role: &str) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;
            agreement_v2::sign_agreement_v2_json(&mut agent, document_json, role)
        })
    }

    /// Verify agreement v2 hashes, signature policy, role membership, and signatures.
    #[cfg(feature = "agreements")]
    pub fn verify_agreement_v2_json(&self, document_json: &str) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;
            agreement_v2::verify_agreement_v2_json(&mut agent, document_json)
        })
    }

    /// Analyze whether two agreement v2 branches are auto-mergeable.
    #[cfg(feature = "agreements")]
    pub fn detect_agreement_v2_branch_conflict_json(
        &self,
        base_document_json: &str,
        left_document_json: &str,
        right_document_json: &str,
    ) -> BindingResult<String> {
        agreement_v2::detect_agreement_v2_branch_conflict_json(
            base_document_json,
            left_document_json,
            right_document_json,
        )
    }

    /// Auto-merge transcript-only agreement v2 branches.
    #[cfg(feature = "agreements")]
    pub fn merge_agreement_v2_transcript_branches_json(
        &self,
        base_document_json: &str,
        left_document_json: &str,
        right_document_json: &str,
    ) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;
            agreement_v2::merge_agreement_v2_transcript_branches_json(
                &mut agent,
                base_document_json,
                left_document_json,
                right_document_json,
            )
        })
    }

    /// Resolve an agreement v2 branch conflict with an explicit mutation.
    #[cfg(feature = "agreements")]
    pub fn resolve_agreement_v2_branch_conflict_json(
        &self,
        base_document_json: &str,
        previous_document_json: &str,
        side_branch_document_json: &str,
        mutation_json: &str,
    ) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;
            agreement_v2::resolve_agreement_v2_branch_conflict_json(
                &mut agent,
                base_document_json,
                previous_document_json,
                side_branch_document_json,
                mutation_json,
            )
        })
    }

    /// Create a new JACS document.
    pub fn create_document(
        &self,
        document_string: &str,
        custom_schema: Option<String>,
        outputfilename: Option<String>,
        no_save: bool,
        attachments: Option<&str>,
        embed: Option<bool>,
    ) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;

            jacs::shared::document_create(
                &mut agent,
                document_string,
                custom_schema,
                outputfilename,
                no_save,
                attachments,
                embed,
            )
            .map_err(|e| {
                BindingCoreError::document_failed(format!("Failed to create document: {}", e))
            })
        })
    }

    /// Persist an already-signed JACS document and return its lookup key.
    ///
    /// Stores the document both in the agent's data directory (for file-based
    /// access) and in the storage index (`documents/`) so that
    /// `list_document_keys()` can find it. If its signature cannot be verified,
    /// the index does not name it, unless `JACS_STORE_UNVERIFIED_DOCUMENTS=true`
    /// is set; `get_document_by_id()` still finds it.
    pub fn save_signed_document(
        &self,
        document_string: &str,
        outputfilename: Option<String>,
        export_embedded: Option<bool>,
        extract_only: Option<bool>,
    ) -> BindingResult<String> {
        let mut agent = self.lock()?;
        let doc = agent.load_given_document(document_string).map_err(|e| {
            BindingCoreError::document_failed(format!("Failed to load signed document: {}", e))
        })?;
        let document_key = doc.getkey();
        agent
            .save_given_document(&doc, outputfilename, export_embedded, extract_only)
            .map_err(|e| {
                BindingCoreError::document_failed(format!(
                    "Failed to persist signed document '{}': {}",
                    document_key, e
                ))
            })?;

        Ok(document_key)
    }

    /// Return all known document lookup keys from the agent's configured storage.
    pub fn list_document_keys(&self) -> BindingResult<Vec<String>> {
        let mut agent = self.lock()?;
        Ok(agent.get_document_keys())
    }

    /// Inspect the present signatures on a legacy Agreement v1 document.
    ///
    /// The returned JSON is the native closed inspection result. It always
    /// reports `complete=false` and `policy_accepted=false`; bindings must not
    /// reconstruct completion from the unauthenticated v1 signer sidecar.
    pub fn check_agreement(
        &self,
        document_string: &str,
        agreement_fieldname: Option<String>,
    ) -> BindingResult<String> {
        let mut agent = self.lock()?;
        let doc = agent.read_document(document_string).map_err(|e| {
            BindingCoreError::document_failed(format!("Failed to load document: {}", e))
        })?;
        let agreement_fieldname_key = agreement_fieldname
            .clone()
            .unwrap_or_else(|| AGENT_AGREEMENT_FIELDNAME.to_string());
        agent
            .validate_agreement_v1_input(&doc, Some(&agreement_fieldname_key))
            .map_err(|e| {
                BindingCoreError::agreement_failed(format!("Failed to check agreement: {}", e))
            })?;
        agent.keep_taken_document(&doc).map_err(|e| {
            BindingCoreError::document_failed(format!("Failed to load document: {}", e))
        })?;

        let inspection = agent
            .check_agreement_document(&doc, Some(agreement_fieldname_key.clone()))
            .map_err(|e| {
                BindingCoreError::agreement_failed(format!("Failed to check agreement: {}", e))
            })?;
        Ok(inspection)
    }

    /// Sign a request payload (wraps in a JACS document).
    pub fn sign_request(&self, payload_value: Value) -> BindingResult<String> {
        self.with_private_key_password(|| {
            let mut agent = self.lock()?;

            let wrapper_value = serde_json::json!({
                "jacs_payload": payload_value
            });

            let wrapper_string = serde_json::to_string(&wrapper_value).map_err(|e| {
                BindingCoreError::serialization_failed(format!(
                    "Failed to serialize wrapper JSON: {}",
                    e
                ))
            })?;

            jacs::shared::document_create(
                &mut agent,
                &wrapper_string,
                None,
                None,
                true, // no_save
                None,
                Some(false),
            )
            .map_err(|e| {
                BindingCoreError::document_failed(format!("Failed to create document: {}", e))
            })
        })
    }

    /// Verify a response payload and return the payload value.
    pub fn verify_response(&self, document_string: String) -> BindingResult<Value> {
        let mut agent = self.lock()?;

        agent
            .verify_payload(document_string, None)
            .map_err(|e| BindingCoreError::verification_failed(e.to_string()))
    }

    /// Verify a response payload and return (payload, agent_id).
    pub fn verify_response_with_agent_id(
        &self,
        document_string: String,
    ) -> BindingResult<(Value, String)> {
        let mut agent = self.lock()?;

        agent
            .verify_payload_with_agent_id(document_string, None)
            .map_err(|e| BindingCoreError::verification_failed(e.to_string()))
    }

    /// Verify a document looked up by its ID from storage.
    ///
    /// This is a convenience method for when you have a document ID rather than
    /// the full JSON string. The document ID should be in "uuid:version" format.
    pub fn verify_document_by_id(&self, document_id: &str) -> BindingResult<bool> {
        use jacs::storage::StorageDocumentTraits;

        // Validate format
        if !document_id.contains(':') {
            return Err(BindingCoreError::invalid_argument(format!(
                "Document ID must be in 'uuid:version' format, got '{}'. \
                Use verify_document() with the full JSON string instead.",
                document_id
            )));
        }

        let storage = jacs::storage::MultiStorage::default_new().map_err(|e| {
            BindingCoreError::generic(format!("Failed to initialize storage: {}", e))
        })?;

        let doc = storage.get_document(document_id).map_err(|e| {
            BindingCoreError::document_failed(format!(
                "Failed to load document '{}' from storage: {}",
                document_id, e
            ))
        })?;

        let doc_str = serde_json::to_string(&doc.value).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize document '{}': {}",
                document_id, e
            ))
        })?;

        self.verify_document(&doc_str)
    }

    /// Load a document by ID from the agent's configured storage.
    ///
    /// The document ID should be in "uuid:version" format.
    pub fn get_document_by_id(&self, document_id: &str) -> BindingResult<String> {
        if !document_id.contains(':') {
            return Err(BindingCoreError::invalid_argument(format!(
                "Document ID must be in 'uuid:version' format, got '{}'.",
                document_id
            )));
        }

        let agent = self.lock()?;
        let doc = agent.get_document(document_id).map_err(|e| {
            BindingCoreError::document_failed(format!(
                "Failed to load document '{}' from storage: {}",
                document_id, e
            ))
        })?;

        serde_json::to_string(&doc.value).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize document '{}': {}",
                document_id, e
            ))
        })
    }

    /// Get the loaded agent's canonical JACS identifier.
    pub fn get_agent_id(&self) -> BindingResult<String> {
        let agent = self.lock()?;
        let value = agent
            .get_value()
            .ok_or_else(|| BindingCoreError::agent_load("Agent not loaded. Call load() first."))?;
        value
            .get("jacsId")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                BindingCoreError::agent_load(
                    "Agent not loaded or has no jacsId. Call load() first.",
                )
            })
    }

    /// Re-encrypt the agent's private key with a new password.
    ///
    /// Reads the encrypted private key file, decrypts with old_password,
    /// validates new_password, re-encrypts, and writes the updated file.
    pub fn reencrypt_key(&self, old_password: &str, new_password: &str) -> BindingResult<()> {
        // Acquire private_key_password BEFORE agent (matching `with_private_key_password` lock
        // order) and hold both across file re-encryption and in-memory replacement so neither a
        // stale wrapper password nor an interleaved reload/rotation can corrupt key state.
        let mut password_slot = self
            .private_key_password
            .lock()
            .map_err(BindingCoreError::from)?;
        let mut agent = self.lock()?;
        agent.forget_unlocked_key();
        let key_paths = agent.key_paths().ok_or_else(|| {
            BindingCoreError::agent_load("Agent has no resolved key paths. Call load() first.")
        })?;
        let key_dir = key_paths.key_directory.clone();
        let key_file = key_paths.private_key_filename.clone();

        // SECURITY (KM-1): reject path traversal in the config-derived filename,
        // then route the read / re-encrypt / write through the shared secure
        // primitive.
        jacs::validation::require_relative_path_safe(&key_file).map_err(|e| {
            BindingCoreError::generic(format!(
                "Invalid private key filename '{}': {}",
                key_file, e
            ))
        })?;
        let key_path = format!("{}/{}", key_dir, key_file);

        let re_encrypted = jacs::crypt::aes_encrypt::reencrypt_private_key_file_bytes(
            &key_path,
            old_password,
            new_password,
        )
        .map_err(|e| BindingCoreError::generic(format!("Re-encryption failed: {}", e)))?;

        // Clear the superseded wrapper password and install the refreshed ciphertext atomically.
        *password_slot = None;
        agent.replace_encrypted_private_key(re_encrypted);

        Ok(())
    }

    /// Rotate the agent's cryptographic keys.
    ///
    /// Rotation always creates a `pq2025` native root. Omit `algorithm` or pass
    /// `pq2025`; Ed25519 and unknown targets are rejected. Uses the full
    /// rotation pipeline (journal, save, config re-sign) via
    /// `advanced::rotate_with_mutex`.
    pub fn rotate_keys(&self, algorithm: Option<&str>) -> BindingResult<String> {
        // Resolve config path from the agent's config_dir
        let config_path = {
            let agent = self.lock()?;
            agent
                .config
                .as_ref()
                .and_then(|c| c.config_dir())
                .map(|dir| dir.join("jacs.config.json").display().to_string())
        };

        let result = jacs::simple::advanced::rotate_with_mutex(
            &self.inner,
            config_path.as_deref(),
            algorithm,
        )
        .map_err(|e| BindingCoreError::generic(format!("Key rotation failed: {}", e)))?;

        serde_json::to_string(&result).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize rotation result: {}",
                e
            ))
        })
    }

    /// Create an ephemeral in-memory agent. No config, no files, no env vars needed.
    ///
    /// Replaces the inner agent with a freshly created ephemeral agent that
    /// lives entirely in memory. Returns a JSON string with agent info
    /// (agent_id, name, version, algorithm). Default algorithm is `pq2025`.
    pub fn ephemeral(&self, algorithm: Option<&str>) -> BindingResult<String> {
        // pq2025 is the default; supported Ed25519 aliases are honored and
        // unknown algorithms are typed errors (same policy as SimpleAgent).
        let algo = jacs::simple::core::resolve_new_agent_algorithm(algorithm.unwrap_or(""))
            .map_err(|e| BindingCoreError::invalid_argument(e.to_string()))?;
        let algo = algo.as_str();

        let mut agent = Agent::ephemeral(algo).map_err(|e| {
            BindingCoreError::agent_load(format!("Failed to create ephemeral agent: {}", e))
        })?;

        let template = jacs::create_minimal_blank_agent("ai".to_string(), None, None, None)
            .map_err(|e| {
                BindingCoreError::agent_load(format!(
                    "Failed to create minimal agent template: {}",
                    e
                ))
            })?;
        let mut agent_json: Value = serde_json::from_str(&template).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to parse agent template JSON: {}",
                e
            ))
        })?;
        if let Some(obj) = agent_json.as_object_mut() {
            obj.insert("name".to_string(), json!("ephemeral"));
            obj.insert("description".to_string(), json!("Ephemeral JACS agent"));
        }

        let instance = agent
            .create_agent_and_load(&agent_json.to_string(), true, Some(algo))
            .map_err(|e| {
                BindingCoreError::agent_load(format!("Failed to initialize ephemeral agent: {}", e))
            })?;

        let agent_id = instance["jacsId"].as_str().unwrap_or("").to_string();
        let version = instance["jacsVersion"].as_str().unwrap_or("").to_string();

        // Replace the inner agent with the ephemeral one
        let mut inner = self.lock()?;
        *inner = agent;

        let info = json!({
            "agent_id": agent_id,
            "name": "ephemeral",
            "version": version,
            "algorithm": algo,
        });

        serde_json::to_string_pretty(&info).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize ephemeral agent info: {}",
                e
            ))
        })
    }

    /// Returns diagnostic information including loaded agent details as a JSON string.
    pub fn diagnostics(&self) -> String {
        let mut info = jacs::simple::diagnostics();

        if let Ok(agent) = self.inner.lock() {
            if agent.ready() {
                info["agent_loaded"] = json!(true);
                info["private_key_in_memory"] =
                    json!(agent.is_ephemeral() || agent.has_unlocked_key());
                if let Some(value) = agent.get_value() {
                    info["agent_id"] = json!(value.get("jacsId").and_then(|v| v.as_str()));
                    info["agent_version"] =
                        json!(value.get("jacsVersion").and_then(|v| v.as_str()));
                }
            }
            if let Some(config) = &agent.config {
                if let Some(dir) = config.jacs_data_directory().as_ref() {
                    info["data_directory"] = json!(dir);
                }
                if let Some(dir) = config.jacs_key_directory().as_ref() {
                    info["key_directory"] = json!(dir);
                }
                if let Some(storage) = config.jacs_default_storage().as_ref() {
                    info["default_storage"] = json!(storage);
                }
                if let Some(algo) = config.jacs_agent_key_algorithm().as_ref() {
                    info["key_algorithm"] = json!(algo);
                }
            }
        }

        serde_json::to_string_pretty(&info).unwrap_or_default()
    }

    /// Returns setup instructions for publishing DNS records and enabling DNSSEC.
    ///
    /// Requires a loaded agent (call `load()` first).
    pub fn get_setup_instructions(&self, domain: &str, ttl: u32) -> BindingResult<String> {
        let agent = self.lock()?;
        serialize_setup_instructions(jacs::simple::advanced::setup_instructions_for_agent(
            &agent, domain, ttl,
        ))
    }

    /// Export the loaded agent's full JSON document.
    pub fn export_agent(&self) -> BindingResult<String> {
        let agent = self.lock()?;
        let value = agent
            .get_value()
            .cloned()
            .ok_or_else(|| BindingCoreError::agent_load("Agent not loaded. Call load() first."))?;
        serde_json::to_string_pretty(&value).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize agent document: {}",
                e
            ))
        })
    }

    /// Get the loaded agent's public key as a PEM string.
    pub fn get_public_key_pem(&self) -> BindingResult<String> {
        let agent = self.lock()?;
        let public_key = BoilerPlate::get_public_key(&*agent)
            .map_err(|e| BindingCoreError::generic(format!("Failed to get public key: {}", e)))?;
        Ok(jacs::crypt::normalize_public_key_pem(&public_key))
    }

    /// Get the agent's JSON representation as a string.
    ///
    /// Returns the agent's full JSON document.
    pub fn get_agent_json(&self) -> BindingResult<String> {
        self.export_agent()
    }
}

#[cfg(feature = "a2a")]
impl AgentWrapper {
    // =========================================================================
    // A2A Protocol Methods
    // =========================================================================

    /// Export this agent as an A2A Agent Card (v0.4.0).
    ///
    /// Returns the Agent Card as a JSON string.
    pub fn export_agent_card(&self) -> BindingResult<String> {
        let agent = self.lock()?;
        let mut card = jacs::a2a::agent_card::export_agent_card(&agent).map_err(|e| {
            BindingCoreError::generic(format!("Failed to export agent card: {}", e))
        })?;
        if let Some(agent_value) = agent.get_value() {
            card.skills = explicit_a2a_skills(agent_value);
        }
        serde_json::to_string_pretty(&card).map_err(|e| {
            BindingCoreError::serialization_failed(format!("Failed to serialize agent card: {}", e))
        })
    }

    /// Generate the stable, identity-bound .well-known A2A document set.
    ///
    /// By default the card and JWKS use the persisted ML-DSA-87 root directly.
    /// Explicit `ES256` retains the compatibility key and its root-signed binding.
    ///
    /// Returns a JSON string containing an array of [path, document] pairs.
    pub fn generate_well_known_documents(
        &self,
        a2a_algorithm: Option<&str>,
        discovery_options_json: Option<&str>,
    ) -> BindingResult<String> {
        let mut agent = self.lock()?;
        let mut card = jacs::a2a::agent_card::export_agent_card(&agent).map_err(|e| {
            BindingCoreError::generic(format!("Failed to export agent card: {}", e))
        })?;
        if let Some(agent_value) = agent.get_value() {
            card.skills = explicit_a2a_skills(agent_value);
        }

        let key_directory = agent
            .key_paths()
            .ok_or_else(|| {
                BindingCoreError::agent_load("Agent has no resolved key paths. Call load() first.")
            })?
            .key_directory
            .clone();

        let documents = jacs::a2a::extension::generate_well_known_documents_with_options(
            &mut agent,
            &key_directory,
            Some(card),
            a2a_algorithm,
            discovery_options_json,
        )
        .map_err(|e| {
            BindingCoreError::generic(format!("Failed to generate well-known documents: {}", e))
        })?;

        // Serialize as JSON array of [path, document] pairs
        let pairs: Vec<Value> = documents
            .into_iter()
            .map(|(path, doc)| serde_json::json!({ "path": path, "document": doc }))
            .collect();
        serde_json::to_string_pretty(&pairs).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize well-known documents: {}",
                e
            ))
        })
    }

    /// Wrap an A2A artifact with JACS provenance signature.
    ///
    /// Returns the signed wrapped artifact as a JSON string.
    #[deprecated(since = "0.9.0", note = "Use sign_artifact() instead")]
    pub fn wrap_a2a_artifact(
        &self,
        artifact_json: &str,
        artifact_type: &str,
        parent_signatures_json: Option<&str>,
    ) -> BindingResult<String> {
        if std::env::var("JACS_SHOW_DEPRECATIONS").is_ok() {
            tracing::warn!("wrap_a2a_artifact is deprecated, use sign_artifact instead");
        }

        let artifact: Value =
            jacs_core::strict_json::parse_strict_json(artifact_json).map_err(|e| {
                BindingCoreError::invalid_argument(format!("Invalid artifact JSON: {}", e))
            })?;

        let parent_signatures: Option<Vec<Value>> = match parent_signatures_json {
            Some(json_str) => {
                let parsed: Vec<Value> = jacs_core::strict_json::deserialize_strict_json(json_str)
                    .map_err(|e| {
                        BindingCoreError::invalid_argument(format!(
                            "Invalid parent signatures JSON array: {}",
                            e
                        ))
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let mut agent = self.lock()?;
        let wrapped = jacs::a2a::provenance::wrap_artifact_with_provenance(
            &mut agent,
            artifact,
            artifact_type,
            parent_signatures,
        )
        .map_err(|e| BindingCoreError::signing_failed(format!("Failed to wrap artifact: {}", e)))?;

        serde_json::to_string_pretty(&wrapped).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize wrapped artifact: {}",
                e
            ))
        })
    }

    /// Sign an A2A artifact with JACS provenance.
    ///
    /// This is the recommended primary API, replacing the deprecated
    /// [`wrap_a2a_artifact`](Self::wrap_a2a_artifact).
    pub fn sign_artifact(
        &self,
        artifact_json: &str,
        artifact_type: &str,
        parent_signatures_json: Option<&str>,
    ) -> BindingResult<String> {
        #[allow(deprecated)]
        self.wrap_a2a_artifact(artifact_json, artifact_type, parent_signatures_json)
    }

    /// Verify a JACS-wrapped A2A artifact.
    ///
    /// Returns the verification result as a JSON string.
    pub fn verify_a2a_artifact(&self, wrapped_json: &str) -> BindingResult<String> {
        let wrapped: Value =
            jacs_core::strict_json::parse_strict_json(wrapped_json).map_err(|e| {
                BindingCoreError::invalid_argument(format!("Invalid wrapped artifact JSON: {}", e))
            })?;

        let agent = self.lock()?;
        let result =
            jacs::a2a::provenance::verify_wrapped_artifact(&agent, &wrapped).map_err(|e| {
                BindingCoreError::verification_failed(format!(
                    "A2A artifact verification error: {}",
                    e
                ))
            })?;

        serde_json::to_string_pretty(&result).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize verification result: {}",
                e
            ))
        })
    }
    /// Assess trust level of a remote A2A agent given its Agent Card JSON.
    ///
    /// Returns the trust assessment as a JSON string.
    pub fn assess_a2a_agent(&self, agent_card_json: &str, policy: &str) -> BindingResult<String> {
        use jacs::a2a::AgentCard;
        use jacs::a2a::trust::{A2ATrustPolicy, assess_a2a_agent};

        let card: AgentCard = jacs_core::strict_json::deserialize_strict_json(agent_card_json)
            .map_err(|e| {
                BindingCoreError::invalid_argument(format!("Invalid Agent Card JSON: {}", e))
            })?;

        let trust_policy = A2ATrustPolicy::from_str_loose(policy).map_err(|e| {
            BindingCoreError::invalid_argument(format!("Invalid trust policy '{}': {}", policy, e))
        })?;

        let agent = self.lock()?;
        let assessment = assess_a2a_agent(&agent, &card, trust_policy);

        serde_json::to_string_pretty(&assessment).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize trust assessment: {}",
                e
            ))
        })
    }

    /// Verify a JACS-wrapped A2A artifact with trust policy enforcement.
    ///
    /// Combines cryptographic signature verification with trust policy evaluation.
    /// The remote agent's Agent Card is assessed against the specified policy,
    /// and the trust level is included in the verification result.
    ///
    /// # Arguments
    ///
    /// * `wrapped_json` - JSON string of the JACS-wrapped artifact
    /// * `agent_card_json` - JSON string of the remote agent's A2A Agent Card
    /// * `policy` - Trust policy name: "open", "verified", or "strict"
    ///
    /// # Returns
    ///
    /// JSON string containing the verification result with trust information.
    pub fn verify_a2a_artifact_with_policy(
        &self,
        wrapped_json: &str,
        agent_card_json: &str,
        policy: &str,
    ) -> BindingResult<String> {
        use jacs::a2a::AgentCard;
        use jacs::a2a::trust::A2ATrustPolicy;

        let wrapped: Value =
            jacs_core::strict_json::parse_strict_json(wrapped_json).map_err(|e| {
                BindingCoreError::invalid_argument(format!("Invalid wrapped artifact JSON: {}", e))
            })?;

        let card: AgentCard = jacs_core::strict_json::deserialize_strict_json(agent_card_json)
            .map_err(|e| {
                BindingCoreError::invalid_argument(format!("Invalid Agent Card JSON: {}", e))
            })?;

        let trust_policy = A2ATrustPolicy::from_str_loose(policy).map_err(|e| {
            BindingCoreError::invalid_argument(format!("Invalid trust policy '{}': {}", policy, e))
        })?;

        let agent = self.lock()?;
        let result = jacs::a2a::provenance::verify_wrapped_artifact_with_policy(
            &agent,
            &wrapped,
            &card,
            trust_policy,
        )
        .map_err(|e| {
            BindingCoreError::verification_failed(format!(
                "A2A artifact verification with policy error: {}",
                e
            ))
        })?;

        serde_json::to_string_pretty(&result).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize verification result: {}",
                e
            ))
        })
    }
}

impl AgentWrapper {
    // =========================================================================
    // Attestation API (gated behind `attestation` feature)
    // =========================================================================

    /// Create a signed attestation document from JSON parameters.
    ///
    /// The `params_json` string must be a JSON object with:
    /// - `subject` (required): `{ type, id, digests: { sha256, ... } }`
    /// - `claims` (required): `[{ name, value, confidence?, assuranceLevel?, ... }]`
    /// - `evidence` (optional): array of evidence references
    /// - `derivation` (optional): derivation/transform receipt
    /// - `policyContext` (optional): policy evaluation context
    ///
    /// Returns the signed attestation document as a JSON string.
    #[cfg(feature = "attestation")]
    pub fn create_attestation(&self, params_json: &str) -> BindingResult<String> {
        use jacs::attestation::AttestationTraits;
        use jacs::attestation::types::*;

        let params: Value =
            jacs_core::strict_json::parse_strict_json(params_json).map_err(|e| {
                BindingCoreError::serialization_failed(format!(
                    "Failed to parse attestation params JSON: {}. \
                 Provide a valid JSON object with 'subject' and 'claims' fields.",
                    e
                ))
            })?;

        // Parse subject (required)
        let subject: AttestationSubject =
            serde_json::from_value(params.get("subject").cloned().ok_or_else(|| {
                BindingCoreError::validation(
                    "Missing required 'subject' field in attestation params",
                )
            })?)
            .map_err(|e| BindingCoreError::validation(format!("Invalid 'subject' field: {}", e)))?;

        // Parse claims (required, at least 1)
        let claims: Vec<Claim> =
            serde_json::from_value(params.get("claims").cloned().ok_or_else(|| {
                BindingCoreError::validation(
                    "Missing required 'claims' field in attestation params",
                )
            })?)
            .map_err(|e| BindingCoreError::validation(format!("Invalid 'claims' field: {}", e)))?;

        // Parse optional evidence
        let evidence: Vec<EvidenceRef> = if let Some(ev) = params.get("evidence") {
            serde_json::from_value(ev.clone()).map_err(|e| {
                BindingCoreError::validation(format!("Invalid 'evidence' field: {}", e))
            })?
        } else {
            vec![]
        };

        // Parse optional derivation
        let derivation: Option<Derivation> = if let Some(d) = params.get("derivation") {
            Some(serde_json::from_value(d.clone()).map_err(|e| {
                BindingCoreError::validation(format!("Invalid 'derivation' field: {}", e))
            })?)
        } else {
            None
        };

        // Parse optional policyContext
        let policy_context: Option<PolicyContext> = if let Some(p) = params.get("policyContext") {
            Some(serde_json::from_value(p.clone()).map_err(|e| {
                BindingCoreError::validation(format!("Invalid 'policyContext' field: {}", e))
            })?)
        } else {
            None
        };

        let mut agent = self.lock()?;
        let jacs_doc = agent
            .create_attestation(
                &subject,
                &claims,
                &evidence,
                derivation.as_ref(),
                policy_context.as_ref(),
            )
            .map_err(|e| {
                BindingCoreError::document_failed(format!("Failed to create attestation: {}", e))
            })?;

        serde_json::to_string_pretty(&jacs_doc.value).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize attestation: {}",
                e
            ))
        })
    }

    /// Verify an attestation using local (crypto-only) verification.
    ///
    /// Takes the attestation JSON, which is checked as given, or the document key of a stored
    /// attestation in "id:version" format.
    /// Returns the verification result as a JSON string.
    #[cfg(feature = "attestation")]
    pub fn verify_attestation(&self, document_key: &str) -> BindingResult<String> {
        let agent = self.lock()?;
        let result = agent
            .verify_attestation_local_impl(document_key)
            .map_err(|e| {
                BindingCoreError::verification_failed(format!(
                    "Attestation local verification failed: {}",
                    e
                ))
            })?;

        serde_json::to_string_pretty(&result).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize verification result: {}",
                e
            ))
        })
    }

    /// Verify an attestation using full verification (evidence + chain).
    ///
    /// Takes the attestation JSON, which is checked as given, or the document key of a stored
    /// attestation in "id:version" format.
    /// Returns the verification result as a JSON string.
    #[cfg(feature = "attestation")]
    pub fn verify_attestation_full(&self, document_key: &str) -> BindingResult<String> {
        let agent = self.lock()?;
        let result = agent
            .verify_attestation_full_impl(document_key)
            .map_err(|e| {
                BindingCoreError::verification_failed(format!(
                    "Attestation full verification failed: {}",
                    e
                ))
            })?;

        serde_json::to_string_pretty(&result).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize verification result: {}",
                e
            ))
        })
    }

    /// Lift an existing signed JACS document into an attestation.
    ///
    /// Takes a signed document JSON string and claims JSON string.
    /// Returns the signed attestation document as a JSON string.
    #[cfg(feature = "attestation")]
    pub fn lift_to_attestation(
        &self,
        signed_doc_json: &str,
        claims_json: &str,
    ) -> BindingResult<String> {
        use jacs::attestation::types::Claim;

        let claims: Vec<Claim> = jacs_core::strict_json::deserialize_strict_json(claims_json)
            .map_err(|e| {
                BindingCoreError::serialization_failed(format!(
                    "Failed to parse claims JSON: {}. \
                 Provide a valid JSON array of claim objects.",
                    e
                ))
            })?;

        let mut agent = self.lock()?;
        let jacs_doc =
            jacs::attestation::migration::lift_to_attestation(&mut agent, signed_doc_json, &claims)
                .map_err(|e| {
                    BindingCoreError::document_failed(format!(
                        "Failed to lift document to attestation: {}",
                        e
                    ))
                })?;

        serde_json::to_string_pretty(&jacs_doc.value).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize attestation: {}",
                e
            ))
        })
    }

    /// Export a signed attestation as a DSSE (Dead Simple Signing Envelope).
    ///
    /// Takes the attestation JSON string and returns a DSSE envelope JSON string.
    #[cfg(feature = "attestation")]
    pub fn export_attestation_dsse(&self, attestation_json: &str) -> BindingResult<String> {
        let att_value: Value = jacs_core::strict_json::parse_strict_json(attestation_json)
            .map_err(|e| {
                BindingCoreError::serialization_failed(format!(
                    "Failed to parse attestation JSON: {}",
                    e
                ))
            })?;

        let envelope = jacs::attestation::dsse::export_dsse(&att_value).map_err(|e| {
            BindingCoreError::document_failed(format!("Failed to export DSSE envelope: {}", e))
        })?;

        serde_json::to_string_pretty(&envelope).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize DSSE envelope: {}",
                e
            ))
        })
    }

    // =========================================================================
    // Protocol helpers (delegates to jacs::protocol)
    // =========================================================================

    /// Build the legacy unbound JACS `Authorization` header.
    ///
    /// This method is retained for source compatibility with HAI and older SDK
    /// consumers. It emits a WARN because it does not bind method, URL, body,
    /// or audience. New integrations should call [`Self::build_request_auth_header`].
    pub fn build_auth_header(&self) -> BindingResult<String> {
        let mut agent = self.lock()?;
        #[allow(deprecated)]
        jacs::protocol::build_auth_header(&mut agent).map_err(|e| {
            BindingCoreError::signing_failed(format!("Failed to build auth header: {}", e))
        })
    }

    /// Build a request-bound JACS v2 `Authorization` header.
    /// `body` must be the exact bytes sent on the wire; use an empty slice for
    /// a request with no body.
    pub fn build_request_auth_header(
        &self,
        method: &str,
        url: &str,
        body: &[u8],
        audience: &str,
    ) -> BindingResult<String> {
        let mut agent = self.lock()?;
        jacs::protocol::build_request_auth_header(&mut agent, method, url, body, audience).map_err(
            |e| {
                BindingCoreError::signing_failed(format!(
                    "Failed to build request auth header: {}",
                    e
                ))
            },
        )
    }

    /// Deterministically serialize a JSON string per RFC 8785 (JCS).
    ///
    /// Accepts a JSON string, parses it, and returns the canonicalized form.
    pub fn canonicalize_json(&self, json_string: &str) -> BindingResult<String> {
        check_binding_json_size(json_string, "canonicalization JSON")?;
        let value: Value = jacs_core::strict_json::parse_strict_json(json_string).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to parse JSON for canonicalization: {}",
                e
            ))
        })?;
        Ok(jacs::protocol::canonicalize_json(&value))
    }

    /// Build and sign a JACS response envelope.
    ///
    /// Accepts a JSON payload string, returns a signed envelope JSON string
    /// containing `version`, `document_type`, `data`, `metadata`, and
    /// `jacsSignature`.
    pub fn sign_response(&self, payload_json: &str) -> BindingResult<String> {
        check_binding_json_size(payload_json, "response payload JSON")?;
        let mut agent = self.lock()?;
        let payload: Value =
            jacs_core::strict_json::parse_strict_json(payload_json).map_err(|e| {
                BindingCoreError::serialization_failed(format!(
                    "Failed to parse payload JSON for sign_response: {}",
                    e
                ))
            })?;
        let result = jacs::protocol::sign_response(&mut agent, &payload).map_err(|e| {
            BindingCoreError::signing_failed(format!("Failed to sign response: {}", e))
        })?;
        serde_json::to_string(&result).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize signed response: {}",
                e
            ))
        })
    }

    /// Encode a document as URL-safe base64 (no padding) for verification.
    ///
    /// SDK clients use this to build verification URLs. JACS does not impose
    /// any URL structure — that is the SDK's responsibility.
    pub fn encode_verify_payload(&self, document: &str) -> BindingResult<String> {
        Ok(jacs::protocol::encode_verify_payload(document))
    }

    /// Decode a URL-safe base64 verification payload back to the original
    /// document string.
    pub fn decode_verify_payload(&self, encoded: &str) -> BindingResult<String> {
        jacs::protocol::decode_verify_payload(encoded).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to decode verify payload: {}",
                e
            ))
        })
    }

    /// Inspect a document ID without verifying the document.
    ///
    /// Checks `jacsDocumentId`, `document_id`, `id` in priority order.
    /// SDK clients use this to build hosted verification URLs. The result is
    /// attacker-controlled until separate verification succeeds and must not
    /// drive authorization, key lookup, replay, or trust decisions.
    pub fn extract_document_id(&self, document: &str) -> BindingResult<String> {
        jacs::protocol::extract_document_id(document)
            .map_err(|e| BindingCoreError::generic(format!("Failed to extract document ID: {}", e)))
    }

    /// Verify and unwrap a fully-bound v2 JACS response event.
    ///
    /// `event_json` is the signed event as a JSON string.
    /// `server_keys_json` is a JSON object mapping agent IDs to canonical PEM
    /// text or base64-encoded raw public-key bytes.
    ///
    /// Returns data only after successful verification, together with
    /// authenticated provenance: `verified`, `status`, `signerId`, `timestamp`,
    /// `algorithm`, and `documentId`. Unknown signers, plain/legacy events, and
    /// invalid envelopes return an error and never expose unverified data.
    pub fn unwrap_signed_event(
        &self,
        event_json: &str,
        server_keys_json: &str,
    ) -> BindingResult<String> {
        check_binding_json_size(event_json, "signed event JSON")?;
        let agent = self.lock()?;
        let event: Value = jacs_core::strict_json::parse_strict_json(event_json).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to parse event JSON for unwrap_signed_event: {}",
                e
            ))
        })?;
        let keys = parse_server_public_keys_json(server_keys_json, "unwrap_signed_event")?;
        let verified =
            jacs::protocol::verify_signed_event_strict(&agent, &event, &keys).map_err(|e| {
                BindingCoreError::verification_failed(format!(
                    "Failed to unwrap signed event: {}",
                    e
                ))
            })?;
        let result = json!({
            "data": verified.data,
            "verified": true,
            "status": "verified",
            "signerId": verified.signer_id,
            "timestamp": verified.timestamp,
            "algorithm": verified.algorithm,
            "documentId": verified.document_id,
        });
        serde_json::to_string(&result).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to serialize unwrap_signed_event result: {}",
                e
            ))
        })
    }
}

// =============================================================================
// Standalone diagnostics (no agent required)
// =============================================================================

/// Returns basic JACS diagnostic info as a pretty-printed JSON string.
/// Does not require a loaded agent.
pub fn diagnostics_standalone() -> String {
    serde_json::to_string_pretty(&jacs::simple::diagnostics()).unwrap_or_default()
}

// =============================================================================
// Standalone verification (no agent required)
// =============================================================================

/// Names of the top-level sections of a signed document that its signature does
/// not cover, such as `jacsAgreement` and `jacsRegistration`. Others can add or
/// change them. Empty for text that is not a signed JSON document.
/// See [`jacs_core::verify::unsigned_sections`].
pub fn unsigned_sections(signed_document: &str) -> Vec<String> {
    jacs_core::strict_json::parse_strict_json(signed_document)
        .map(|document| jacs_core::verify::unsigned_sections(&document))
        .unwrap_or_default()
}

/// Result of verifying a signed JACS document (used by verify_document_standalone).
#[derive(Debug, Clone)]
pub struct VerificationResult {
    /// Whether the document's signature and hash are valid.
    pub valid: bool,
    /// Captured local enrollment evidence; never a Current/purpose decision.
    pub identity_binding_status: jacs::trust::IdentityBindingStatus,
    /// Signed agent-ID claim, not an independently authorized identity. Empty on failure.
    pub signer_id: String,
    /// The signing timestamp from jacsSignature.date (empty if unparseable).
    pub timestamp: String,
    /// Signed version claim, not independently authorized. Empty on failure.
    pub agent_version: String,
}

impl VerificationResult {
    /// True only for a valid signature matched to explicit local enrollment.
    pub fn identity_bound(&self) -> bool {
        self.valid
            && self.identity_binding_status == jacs::trust::IdentityBindingStatus::LocallyEnrolled
    }

    /// This compatibility API never evaluates an authorization policy.
    pub fn policy_accepted(&self) -> bool {
        false
    }
}

/// Verify a signed JACS document without loading an agent.
///
/// Creates a minimal verifier context (config with data/key directories and optional
/// key resolution), runs integrity verification, and returns signed claims.
/// `valid` does not authorize `signer_id`: a hash-addressed cached or discovered
/// key is not an independent identity binding. Identity-sensitive callers must
/// independently select the public key and expected signer claims, or use an
/// authenticated enrollment policy. No cached claim supplies that expectation.
/// Does not persist any state.
///
/// # Arguments
///
/// * `signed_document` - Full signed JACS document JSON string.
/// * `key_resolution` - Optional key resolution order, e.g. "local" or "local,remote" (default "local").
/// * `data_directory` - Optional path for data/trust store (defaults to temp/cwd).
/// * `key_directory` - Optional path for public keys (defaults to temp/cwd).
///
/// # Returns
///
/// * `Ok(VerificationResult { valid: true, signer_id })` when signature and hash are valid.
/// * `Ok(VerificationResult { valid: false, signer_id })` when document parses but verification fails.
/// * `Err` when setup fails (e.g. missing key directory when using local resolution).
pub fn verify_document_standalone(
    signed_document: &str,
    key_resolution: Option<&str>,
    data_directory: Option<&str>,
    key_directory: Option<&str>,
) -> BindingResult<VerificationResult> {
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};

    // Preserve the long-standing standalone contract for ordinary malformed
    // syntax: verification returns valid=false rather than throwing. A
    // duplicate-key document is different: serde_json accepts it and collapses
    // one value, so it must remain a hard error before any metadata extraction.
    if serde_json::from_str::<serde_json::Value>(signed_document).is_err() {
        return Ok(VerificationResult {
            identity_binding_status: Default::default(),
            valid: false,
            signer_id: String::new(),
            timestamp: String::new(),
            agent_version: String::new(),
        });
    }
    let parsed_document =
        jacs_core::strict_json::parse_strict_json(signed_document).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to parse signed document JSON: {}",
                e
            ))
        })?;

    fn absolutize_dir(raw: &str) -> String {
        let p = PathBuf::from(raw);
        let absolute = if p.is_absolute() {
            p
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(p)
        };
        absolute
            .canonicalize()
            .unwrap_or(absolute)
            .to_string_lossy()
            .to_string()
    }

    fn sig_field(doc: &str, field: &str) -> String {
        jacs_core::strict_json::parse_strict_json(doc)
            .ok()
            .and_then(|v| {
                v.get("jacsSignature")
                    .and_then(|s| s.get(field))
                    .and_then(|f| f.as_str())
                    .map(String::from)
            })
            .unwrap_or_default()
    }

    fn has_local_key_cache(root: &Path, key_hash: &str) -> bool {
        if key_hash.is_empty() {
            return false;
        }
        root.join("public_keys")
            .join(format!("{}.pem", key_hash))
            .exists()
            && root
                .join("public_keys")
                .join(format!("{}.enc_type", key_hash))
                .exists()
    }

    fn is_public_key_hash(value: &str) -> bool {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    }

    const MAX_STANDALONE_FIXTURE_BYTES: usize = 64 * 1024;

    fn create_private_temp_dir(prefix: &str) -> BindingResult<PathBuf> {
        use rand::RngExt as _;
        let temp_root = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|_| std::env::temp_dir());
        for _ in 0..16 {
            let random_hex: u128 = rand::rng().random();
            let dir = temp_root.join(format!("{prefix}_{:032x}", random_hex));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => return Ok(dir),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(BindingCoreError::generic(format!(
                        "Failed to create private temporary directory: {e}"
                    )));
                }
            }
        }
        Err(BindingCoreError::generic(
            "Failed to allocate unique private temporary directory".to_string(),
        ))
    }

    fn read_bounded_no_follow(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
        jacs::read_bounded_regular_file_no_follow(path, max_bytes).ok()
    }

    fn write_exclusive_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.write_all(bytes)?;
        file.flush()
    }

    fn build_fixture_key_cache(cache_root: &Path, source_dirs: &[PathBuf]) -> usize {
        let public_keys_dir = cache_root.join("public_keys");
        if std::fs::create_dir_all(&public_keys_dir).is_err() {
            return 0;
        }

        let mut written: HashSet<String> = HashSet::new();
        for dir in source_dirs {
            let entries = match std::fs::read_dir(dir) {
                Ok(v) => v,
                Err(_) => continue,
            };

            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Some(prefix) = name.strip_suffix("_metadata.json") else {
                    continue;
                };

                let metadata = match read_bounded_no_follow(&path, MAX_STANDALONE_FIXTURE_BYTES)
                    .and_then(|b| String::from_utf8(b).ok())
                    .and_then(|s| jacs_core::strict_json::parse_strict_json(&s).ok())
                {
                    Some(v) => v,
                    None => continue,
                };
                let key_hash = metadata
                    .get("public_key_hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let signing_algorithm = metadata
                    .get("signing_algorithm")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if !is_public_key_hash(key_hash) || signing_algorithm.is_empty() {
                    continue;
                }
                if written.contains(key_hash) {
                    continue;
                }

                let key_path = dir.join(format!("{}_public_key.pem", prefix));
                let Some(key_bytes) =
                    read_bounded_no_follow(&key_path, MAX_STANDALONE_FIXTURE_BYTES)
                else {
                    continue;
                };
                // Verify the fixture key bytes actually hash to the declared public_key_hash
                // before staging them into the private verification cache.
                if jacs::crypt::hash::hash_public_key(&key_bytes) != key_hash
                    && jacs::crypt::hash::hash_bytes(&key_bytes) != key_hash
                {
                    continue;
                }

                if write_exclusive_file(
                    &public_keys_dir.join(format!("{}.pem", key_hash)),
                    &key_bytes,
                )
                .is_err()
                {
                    continue;
                }
                if write_exclusive_file(
                    &public_keys_dir.join(format!("{}.enc_type", key_hash)),
                    signing_algorithm.as_bytes(),
                )
                .is_err()
                {
                    continue;
                }

                written.insert(key_hash.to_string());
            }
        }

        written.len()
    }

    let legacy_signature = jacs_core::strict_json::parse_strict_json(signed_document)
        .ok()
        .and_then(|value| value.get("jacsSignature").cloned())
        .is_some_and(|signature| signature.get("signatureContentVersion").is_none());
    // Legacy-v1 compatibility authenticates the payload, not these metadata
    // fields. Keep them empty so a successful compatibility result cannot be
    // mistaken for trusted signer/time/version attribution.
    let (signer_id, timestamp, agent_version) = if legacy_signature {
        (String::new(), String::new(), String::new())
    } else {
        (
            sig_field(signed_document, "agentID"),
            sig_field(signed_document, "date"),
            sig_field(signed_document, "agentVersion"),
        )
    };
    let signer_public_key_hash = sig_field(signed_document, "publicKeyHash");
    if !is_public_key_hash(&signer_public_key_hash) {
        return Ok(VerificationResult {
            identity_binding_status: Default::default(),
            valid: false,
            signer_id: String::new(),
            timestamp: String::new(),
            agent_version: String::new(),
        });
    }

    // Create an exclusive, private (0700) temporary directory for the standalone
    // config and any staged fixture cache. Never fall back to scanning shared /tmp
    // when the caller omits both data_directory and key_directory.
    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let private_work_dir = TempDirGuard(create_private_temp_dir("jacs_standalone_verify")?);

    // Resolve ONLY caller-provided directories to absolute paths.
    let explicit_data_dir = data_directory.map(absolutize_dir);
    let explicit_key_dir = key_directory.map(absolutize_dir);

    // Verification loads public keys from {storage_root}/public_keys.
    // If neither directory is supplied, isolate storage inside our private empty work dir.
    let mut effective_storage_root = explicit_data_dir
        .clone()
        .or_else(|| explicit_key_dir.clone())
        .unwrap_or_else(|| private_work_dir.0.to_string_lossy().to_string());

    // Many cross-language fixture directories store keys as:
    //   <prefix>_metadata.json + <prefix>_public_key.pem
    // rather than public_keys/{hash}.pem.
    // Build a private staged cache ONLY from explicitly provided directories.
    let local_requested = key_resolution.is_none_or(|kr| {
        kr.split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("local"))
    });
    if local_requested && !signer_public_key_hash.is_empty() {
        let current_root = PathBuf::from(&effective_storage_root);
        if !has_local_key_cache(&current_root, &signer_public_key_hash) {
            let mut source_dirs = Vec::new();
            if let Some(ref d) = explicit_data_dir {
                let p = PathBuf::from(d);
                if p.exists() {
                    source_dirs.push(p);
                }
            }
            if let Some(ref k) = explicit_key_dir {
                let p = PathBuf::from(k);
                if p.exists() && !source_dirs.iter().any(|existing| existing == &p) {
                    source_dirs.push(p);
                }
            }

            if !source_dirs.is_empty() {
                let cache_root = private_work_dir.0.join("keycache");
                let _ = build_fixture_key_cache(&cache_root, &source_dirs);
                if has_local_key_cache(&cache_root, &signer_public_key_hash) {
                    effective_storage_root = cache_root.to_string_lossy().to_string();
                }
            }
        }
    }
    let explicit_local_key_available = local_requested
        && !signer_public_key_hash.is_empty()
        && (explicit_data_dir.is_some() || explicit_key_dir.is_some())
        && has_local_key_cache(
            &PathBuf::from(&effective_storage_root),
            &signer_public_key_hash,
        );

    // Re-root storage and keep config dirs empty so path construction stays
    // relative to storage root (e.g. "public_keys/<hash>.pem").
    let data_dir = String::new();
    let key_dir = String::new();

    let config = Config::new(
        Some("false".to_string()),
        Some(data_dir.clone()),
        Some(key_dir.clone()),
        Some("jacs.private.pem.enc".to_string()),
        Some("jacs.public.pem".to_string()),
        Some("pq2025".to_string()),
        None,
        Some("".to_string()),
        Some("fs".to_string()),
    );
    let config_json = serde_json::to_string_pretty(&config).map_err(|e| {
        BindingCoreError::serialization_failed(format!("Failed to serialize config: {}", e))
    })?;

    let config_path = private_work_dir.0.join("jacs.config.json");
    write_exclusive_file(&config_path, config_json.as_bytes())
        .map_err(|e| BindingCoreError::generic(format!("Failed to write temp config: {}", e)))?;

    // Issue 008: Use load_file_only to bypass env/jenv overrides entirely.
    // This eliminates the 16-key JenvGuard save/clear/restore pattern.
    // The config file is authoritative — no ambient JACS_* vars can pollute it.
    //
    // JACS_KEY_RESOLUTION is the only setting that is still read at verification
    // time. The order for this call applies to this thread only.
    let key_resolution = key_resolution
        .map(str::to_string)
        .or_else(|| std::env::var("JACS_KEY_RESOLUTION").ok())
        .unwrap_or_default();

    let verify = || -> BindingResult<VerificationResult> {
        let identity_binding_status =
            jacs::trust::verify_document_identity_binding(&parsed_document).map_err(|e| {
                BindingCoreError::verification_failed(format!("Identity binding check failed: {e}"))
            })?;
        let wrapper = AgentWrapper::new();
        wrapper.load_file_only(config_path.to_string_lossy().to_string())?;
        let _ = wrapper.set_storage_root(PathBuf::from(&effective_storage_root));

        if explicit_local_key_available {
            let key_base = PathBuf::from(&effective_storage_root)
                .join("public_keys")
                .join(&signer_public_key_hash);
            let public_key = jacs::read_bounded_regular_file_no_follow(
                &key_base.with_extension("pem"),
                MAX_STANDALONE_FIXTURE_BYTES,
            )
            .map_err(|e| {
                BindingCoreError::verification_failed(format!(
                    "Failed to load local public key for hash '{}': {}",
                    signer_public_key_hash, e
                ))
            })?;
            let enc_type_bytes = jacs::read_bounded_regular_file_no_follow(
                &key_base.with_extension("enc_type"),
                256,
            )
            .map_err(|e| {
                BindingCoreError::verification_failed(format!(
                    "Failed to load local public key type for hash '{}': {}",
                    signer_public_key_hash, e
                ))
            })?;
            let enc_type = String::from_utf8(enc_type_bytes)
                .map_err(|e| {
                    BindingCoreError::verification_failed(format!(
                        "Invalid UTF-8 in local public key type for hash '{}': {}",
                        signer_public_key_hash, e
                    ))
                })?
                .trim()
                .to_string();

            let mut agent = wrapper.lock()?;
            let value = agent.validate_header(signed_document).map_err(|e| {
                BindingCoreError::document_failed(format!("Failed to validate document: {}", e))
            })?;
            agent
                .verify_document_signature_value(
                    &value,
                    None,
                    None,
                    Some(public_key),
                    Some(enc_type.clone()),
                )
                .map_err(|e| {
                    BindingCoreError::verification_failed(format!(
                        "Failed to verify document signature (enc_type={}): {}",
                        enc_type, e
                    ))
                })?;

            return Ok(VerificationResult {
                identity_binding_status,
                valid: true,
                signer_id: signer_id.clone(),
                timestamp: timestamp.clone(),
                agent_version: agent_version.clone(),
            });
        }

        let valid = wrapper.verify_document(signed_document)?;
        Ok(VerificationResult {
            identity_binding_status,
            valid,
            signer_id: signer_id.clone(),
            timestamp: timestamp.clone(),
            agent_version: agent_version.clone(),
        })
    };
    let result = jacs::config::with_key_resolution(&key_resolution, verify);

    // `private_work_dir` Drop guard cleans up both temp config and staged keycache.
    drop(private_work_dir);

    match result {
        Ok(r) => Ok(r),
        Err(e) => {
            if e.kind == ErrorKind::VerificationFailed
                || e.kind == ErrorKind::DocumentFailed
                || e.kind == ErrorKind::InvalidArgument
            {
                Ok(VerificationResult {
                    identity_binding_status: Default::default(),
                    valid: false,
                    signer_id: String::new(),
                    timestamp: String::new(),
                    agent_version: String::new(),
                })
            } else {
                Err(e)
            }
        }
    }
}

// =============================================================================
// Stateless Utility Functions
// =============================================================================

/// Hash a string using the JACS hash function (SHA-256).
pub fn hash_string(data: &str) -> String {
    jacs_hash_string(data)
}

/// Hash a base64-encoded public key using Rust-owned public-key hashing rules.
pub fn hash_public_key_base64(public_key_b64: &str) -> BindingResult<String> {
    let public_key = decode_public_key_base64(public_key_b64)?;
    Ok(jacs::crypt::hash::hash_public_key(&public_key))
}

/// Build a JWK set from a base64-encoded public key using Rust-owned parsing rules.
pub fn build_jwk_set_from_public_key(
    public_key_b64: &str,
    key_algorithm: &str,
    key_id: &str,
) -> BindingResult<String> {
    let public_key = decode_public_key_base64(public_key_b64)?;
    let jwk_set = build_jwk_set_from_public_key_bytes(&public_key, key_algorithm, key_id)?;
    serde_json::to_string(&jwk_set).map_err(|e| {
        BindingCoreError::serialization_failed(format!("Failed to serialize JWK set: {}", e))
    })
}

/// Enforce the Rust-owned network access policy for a named capability.
pub fn ensure_network_access(capability: &str) -> BindingResult<()> {
    let capability = jacs::config::NetworkCapability::from_str(capability)
        .map_err(BindingCoreError::invalid_argument)?;
    jacs::config::ensure_network_access(capability)
        .map_err(|e| BindingCoreError::network_failed(e.to_string()))
}

/// Fetch an A2A Agent Card JSON object using Rust-owned network policy and HTTP behavior.
pub fn fetch_agent_card(base_url: &str, timeout_ms: Option<u64>) -> BindingResult<String> {
    #[cfg(feature = "a2a")]
    {
        jacs::a2a::trust::fetch_agent_card_json(base_url, timeout_ms).map_err(|error| {
            BindingCoreError::network_failed(format!(
                "Identity-safe Agent Card fetch failed: {error}"
            ))
        })
    }

    #[cfg(not(feature = "a2a"))]
    {
        let _ = (base_url, timeout_ms);
        Err(BindingCoreError::network_failed(
            "Agent Card discovery requires the binding-core 'a2a' feature; refusing the legacy unbounded fetch path",
        ))
    }
}

/// Fetch a remote key lookup JSON object using Rust-owned network policy and HTTP behavior.
pub fn fetch_remote_key_lookup(
    base_url: Option<&str>,
    jacs_id: Option<&str>,
    version: Option<&str>,
    public_key_hash: Option<&str>,
    timeout_ms: Option<u64>,
) -> BindingResult<String> {
    let resolved_base_url = resolve_keys_base_url(base_url);
    let mut parsed_url = Url::parse(&resolved_base_url).map_err(|e| {
        BindingCoreError::invalid_argument(format!(
            "Invalid JACS key base URL '{}': {}",
            resolved_base_url, e
        ))
    })?;
    validate_network_url(&parsed_url, "JACS key lookup base URL")?;

    {
        let mut segments = parsed_url.path_segments_mut().map_err(|_| {
            BindingCoreError::invalid_argument(format!(
                "Invalid JACS key base URL '{}': cannot append path segments",
                resolved_base_url
            ))
        })?;

        if let Some(hash) = public_key_hash
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let normalized_hash = normalize_public_key_hash(hash)?;
            segments.extend(["jacs", "v1", "keys", "by-hash"]);
            segments.push(&normalized_hash);
        } else {
            let agent_id = jacs_id
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    BindingCoreError::invalid_argument(
                        "fetch_remote_key_lookup requires jacs_id or public_key_hash",
                    )
                })?;
            let resolved_version = version
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("latest");
            segments.extend(["jacs", "v1", "agents"]);
            segments.push(agent_id);
            segments.push("keys");
            segments.push(resolved_version);
        }
    }

    jacs::config::ensure_network_access(jacs::config::NetworkCapability::RemoteKeyFetch)
        .map_err(|e| BindingCoreError::network_failed(e.to_string()))?;

    let client = build_blocking_json_client(timeout_ms.unwrap_or(DEFAULT_NETWORK_TIMEOUT_MS))?;
    let response = client
        .get(parsed_url.clone())
        .header(ACCEPT, "application/json")
        .send()
        .map_err(|e| {
            if e.is_timeout() {
                BindingCoreError::network_failed(format!(
                    "Remote key lookup timed out: {}",
                    parsed_url
                ))
            } else {
                BindingCoreError::network_failed(format!(
                    "Failed to reach key lookup endpoint {}: {}",
                    parsed_url, e
                ))
            }
        })?;

    let status = response.status();
    let content_type = content_type_header(&response);
    let body = response.text().map_err(|e| {
        BindingCoreError::network_failed(format!(
            "Failed to read key lookup response from {}: {}",
            parsed_url, e
        ))
    })?;

    if !status.is_success() {
        let detail = if body.trim().is_empty() {
            status.canonical_reason().unwrap_or("unknown error")
        } else {
            body.trim()
        };
        return Err(BindingCoreError::network_failed(format!(
            "HTTP {} from key lookup endpoint: {}",
            status.as_u16(),
            detail
        )));
    }

    if !content_type.is_empty() && !content_type.to_ascii_lowercase().contains("json") {
        return Err(BindingCoreError::validation(format!(
            "Key lookup endpoint returned non-JSON response: {}",
            parsed_url
        )));
    }

    parse_json_object_body(
        &body,
        format!(
            "Key lookup endpoint returned non-JSON response: {}",
            parsed_url
        ),
        format!(
            "Key lookup endpoint returned a non-object response: {}",
            parsed_url
        ),
    )
}

/// Resolve a private-key password using Rust-owned env, keychain, and filesystem rules.
///
/// Returns an empty string when no password source is available.
pub fn resolve_private_key_password(
    config_path: Option<&str>,
    key_directory: Option<&str>,
    explicit_password: Option<&str>,
) -> BindingResult<String> {
    if let Some(password) = explicit_password {
        if password.trim().is_empty() {
            return Err(BindingCoreError::invalid_argument(
                "Explicit password provided but empty or whitespace-only.",
            ));
        }
        return Ok(password.to_string());
    }

    if let Ok(password) = std::env::var("JACS_PRIVATE_KEY_PASSWORD") {
        if password.trim().is_empty() {
            return Err(BindingCoreError::invalid_argument(
                "JACS_PRIVATE_KEY_PASSWORD is set but empty or whitespace-only.",
            ));
        }
        return Ok(password);
    }

    let (resolved_key_directory, agent_id) = resolve_password_context(config_path, key_directory)?;

    match jacs::crypt::aes_encrypt::resolve_private_key_password(None, agent_id.as_deref()) {
        Ok(password) => Ok(password),
        Err(e) if missing_password_message(&e.to_string()) => Ok(read_password_file(
            &resolved_key_directory.join(".jacs_password"),
        )?
        .unwrap_or_default()),
        Err(e) => Err(BindingCoreError::generic(format!(
            "Failed to resolve private key password: {}",
            e
        ))),
    }
}

/// Resolve an existing password for quickstart, or generate and optionally persist one in Rust.
pub fn quickstart_private_key_password(
    config_path: Option<&str>,
    key_directory: Option<&str>,
) -> BindingResult<String> {
    let existing = resolve_private_key_password(config_path, key_directory, None)?;
    if !existing.is_empty() {
        return Ok(existing);
    }

    let password = generate_private_key_password_value()?;
    if truthy_env_var("JACS_SAVE_PASSWORD_FILE") {
        let (resolved_key_directory, _agent_id) =
            resolve_password_context(config_path, key_directory)?;
        persist_password_file(&resolved_key_directory, &password)?;
    }

    Ok(password)
}

/// Create a JACS configuration JSON string.
#[allow(clippy::too_many_arguments)]
pub fn create_config(
    jacs_use_security: Option<String>,
    jacs_data_directory: Option<String>,
    jacs_key_directory: Option<String>,
    jacs_agent_private_key_filename: Option<String>,
    jacs_agent_public_key_filename: Option<String>,
    jacs_agent_key_algorithm: Option<String>,
    jacs_private_key_password: Option<String>,
    jacs_agent_id_and_version: Option<String>,
    jacs_default_storage: Option<String>,
) -> BindingResult<String> {
    let config = Config::new(
        jacs_use_security,
        jacs_data_directory,
        jacs_key_directory,
        jacs_agent_private_key_filename,
        jacs_agent_public_key_filename,
        jacs_agent_key_algorithm,
        jacs_private_key_password,
        jacs_agent_id_and_version,
        jacs_default_storage,
    );

    serde_json::to_string_pretty(&config).map_err(|e| {
        BindingCoreError::serialization_failed(format!("Failed to serialize config: {}", e))
    })
}

// =============================================================================
// Trust Store Functions
// =============================================================================

/// Add an agent to the local trust store.
pub fn trust_agent(agent_json: &str) -> BindingResult<String> {
    jacs::trust::trust_agent(agent_json)
        .map_err(|e| BindingCoreError::trust_failed(format!("Failed to trust agent: {}", e)))
}

/// Add an agent to the local trust store using an explicitly provided public key.
///
/// This is the recommended first-contact bootstrap for secure trust establishment.
pub fn trust_agent_with_key(agent_json: &str, public_key_pem: &str) -> BindingResult<String> {
    if public_key_pem.trim().is_empty() {
        return Err(BindingCoreError::invalid_argument(
            "public_key_pem cannot be empty",
        ));
    }
    jacs::trust::trust_agent_with_key(agent_json, Some(public_key_pem)).map_err(|e| {
        BindingCoreError::trust_failed(format!("Failed to trust agent with explicit key: {}", e))
    })
}

/// List all trusted agent IDs.
pub fn list_trusted_agents() -> BindingResult<Vec<String>> {
    jacs::trust::list_trusted_agents().map_err(|e| {
        BindingCoreError::trust_failed(format!("Failed to list trusted agents: {}", e))
    })
}

/// Remove an agent from the trust store.
pub fn untrust_agent(agent_id: &str) -> BindingResult<()> {
    jacs::trust::untrust_agent(agent_id)
        .map_err(|e| BindingCoreError::trust_failed(format!("Failed to untrust agent: {}", e)))
}

/// Check if an agent is in the trust store.
pub fn is_trusted(agent_id: &str) -> bool {
    jacs::trust::is_trusted(agent_id)
}

/// Get a trusted agent's JSON document.
pub fn get_trusted_agent(agent_id: &str) -> BindingResult<String> {
    jacs::trust::get_trusted_agent(agent_id)
        .map_err(|e| BindingCoreError::trust_failed(format!("Failed to get trusted agent: {}", e)))
}

// =============================================================================
// Audit (security audit and health checks)
// =============================================================================

/// Run a read-only security audit and health checks.
///
/// Returns the audit result as a JSON string (risks, health_checks, summary).
/// Does not modify state. Optional config path and recent document re-verification count.
pub fn audit(config_path: Option<&str>, recent_n: Option<u32>) -> BindingResult<String> {
    use jacs::audit::{AuditOptions, audit as jacs_audit};

    let opts = AuditOptions {
        config_path: config_path.map(String::from),
        recent_verify_count: recent_n.or(AuditOptions::default().recent_verify_count),
        ..Default::default()
    };
    let result =
        jacs_audit(opts).map_err(|e| BindingCoreError::generic(format!("Audit failed: {}", e)))?;
    serde_json::to_string_pretty(&result).map_err(|e| {
        BindingCoreError::serialization_failed(format!("Failed to serialize audit result: {}", e))
    })
}

// =============================================================================
// CLI Utility Functions
// =============================================================================

/// Create a JACS agent programmatically (non-interactive).
///
/// Accepts all creation parameters and returns a JSON string containing agent info.
#[allow(clippy::too_many_arguments)]
pub fn create_agent_programmatic(
    name: &str,
    password: &str,
    algorithm: Option<&str>,
    data_directory: Option<&str>,
    key_directory: Option<&str>,
    config_path: Option<&str>,
    agent_type: Option<&str>,
    description: Option<&str>,
    domain: Option<&str>,
    default_storage: Option<&str>,
) -> BindingResult<String> {
    use jacs::simple::{CreateAgentParams, SimpleAgent};

    let params = CreateAgentParams {
        name: name.to_string(),
        password: password.to_string(),
        algorithm: algorithm.unwrap_or("pq2025").to_string(),
        data_directory: data_directory.unwrap_or("./jacs_data").to_string(),
        key_directory: key_directory.unwrap_or("./jacs_keys").to_string(),
        config_path: config_path.unwrap_or("./jacs.config.json").to_string(),
        agent_type: agent_type.unwrap_or("ai").to_string(),
        description: description.unwrap_or("").to_string(),
        domain: domain.unwrap_or("").to_string(),
        default_storage: default_storage.unwrap_or("fs").to_string(),
        storage: None,
        no_compat_key: false,
    };

    let (_agent, info) = SimpleAgent::create_with_params(params)
        .map_err(|e| BindingCoreError::agent_load(format!("Failed to create agent: {}", e)))?;

    Ok(format!("{:#}", agent_info_value(&info)?))
}

/// Create agent and config files interactively.
pub fn handle_agent_create(filename: Option<&String>, create_keys: bool) -> BindingResult<()> {
    jacs::cli_utils::create::handle_agent_create(filename, create_keys)
        .map_err(|e| BindingCoreError::generic(e.to_string()))
}

/// Like `handle_agent_create` but auto-updates config with the agent ID when
/// `auto_update_config` is true, skipping the interactive prompt.
pub fn handle_agent_create_auto(
    filename: Option<&String>,
    create_keys: bool,
    auto_update_config: bool,
) -> BindingResult<()> {
    jacs::cli_utils::create::handle_agent_create_auto(filename, create_keys, auto_update_config)
        .map_err(|e| BindingCoreError::generic(e.to_string()))
}

/// Create a jacs.config.json file interactively.
pub fn handle_config_create() -> BindingResult<()> {
    jacs::cli_utils::create::handle_config_create()
        .map_err(|e| BindingCoreError::generic(e.to_string()))
}

// =============================================================================
// DNS Publication
// =============================================================================

/// The key document that the owner of `agent` serves at
/// `/.well-known/jacs-pubkey.json`, as JSON. The key is PEM text, which verifiers
/// accept like the base64 text of `jacs::key_resolution::public_key_document`.
pub fn well_known_key_document_json(agent: &AgentWrapper) -> BindingResult<String> {
    let agent = agent.lock()?;
    serialize_key_document(jacs::key_resolution::public_key_document(&agent))
}

/// [`well_known_key_document_json`] for a `SimpleAgentWrapper`, which is what an
/// ephemeral agent is in Python.
pub fn simple_well_known_key_document_json(agent: &SimpleAgentWrapper) -> BindingResult<String> {
    serialize_key_document(jacs::simple::advanced::get_public_key_document(
        agent.inner_ref(),
    ))
}

/// [`AgentWrapper::get_setup_instructions`] for a `SimpleAgentWrapper`.
pub fn simple_setup_instructions_json(
    agent: &SimpleAgentWrapper,
    domain: &str,
    ttl: u32,
) -> BindingResult<String> {
    serialize_setup_instructions(jacs::simple::advanced::get_setup_instructions(
        agent.inner_ref(),
        domain,
        ttl,
    ))
}

fn serialize_key_document(
    document: Result<Value, jacs::error::JacsError>,
) -> BindingResult<String> {
    let load_error = |e: jacs::error::JacsError| BindingCoreError::agent_load(e.to_string());
    let mut document = document.map_err(load_error)?;
    let public_key = document["publicKey"].as_str().unwrap_or_default();
    let public_key = jacs::crypt::base64_decode(public_key).map_err(load_error)?;
    document["publicKey"] = json!(jacs::crypt::normalize_public_key_pem(&public_key));
    serde_json::to_string_pretty(&document).map_err(|e| {
        BindingCoreError::serialization_failed(format!(
            "Failed to serialize the public key document: {}",
            e
        ))
    })
}

fn serialize_setup_instructions(
    instructions: Result<jacs::simple::SetupInstructions, jacs::error::JacsError>,
) -> BindingResult<String> {
    let instructions = instructions.map_err(|e| match e {
        jacs::error::JacsError::AgentNotLoaded => {
            BindingCoreError::agent_load("Agent not loaded or has no jacsId. Call load() first.")
        }
        invalid @ jacs::error::JacsError::DnsRecordInvalid { .. } => {
            BindingCoreError::invalid_argument(invalid.to_string())
        }
        other => BindingCoreError::generic(other.to_string()),
    })?;
    serde_json::to_string_pretty(&instructions).map_err(|e| {
        BindingCoreError::serialization_failed(format!(
            "Failed to serialize setup instructions: {}",
            e
        ))
    })
}

// =============================================================================
// DNS Verification
// =============================================================================

/// Re-export DNS verification result for bindings.
pub use jacs::dns::bootstrap::DnsVerificationResult;

/// Verify v2 document integrity and a DNS publisher's raw public-key fingerprint.
///
/// Resolves the exact-version key, verifies the document signature and its existing
/// key reference, then separately checks the raw SHA-256 digest in the DNS record.
/// Network access remains opt-in and configured DNSSEC strictness applies. Success
/// does not establish independent identity authorization. DNS failures are returned
/// as `verified: false`; malformed input can return an error.
pub fn verify_agent_dns(agent_json: &str, domain: &str) -> BindingResult<DnsVerificationResult> {
    jacs::dns::bootstrap::verify_agent_dns(agent_json, domain).map_err(|e| {
        BindingCoreError::invalid_argument(format!("DNS verification setup failed: {}", e))
    })
}

// =============================================================================
// Re-exports for convenience
// =============================================================================

pub use jacs;

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn cross_language_fixtures_dir() -> Option<PathBuf> {
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()?
            .to_path_buf();
        let dir = workspace.join("jacs/tests/fixtures/cross-language");
        if dir.exists() { Some(dir) } else { None }
    }

    #[test]
    fn generated_quickstart_passwords_satisfy_the_native_policy() {
        // Without the in-generator check about 1 in 16,825 draws is rejected,
        // so 100,000 draws (about 3 s unoptimized) catch its removal with
        // probability above 99.7%. Never print the generated value.
        for _ in 0..100_000 {
            let password = generate_private_key_password_value().expect("generated password");
            assert!(
                jacs::crypt::aes_encrypt::check_password_strength(&password).is_ok(),
                "generated quickstart password violated the native policy"
            );
        }
    }

    #[test]
    fn verify_standalone_invalid_json_returns_valid_false() {
        let result = verify_document_standalone("not json", Some("local"), None, None).unwrap();
        assert!(!result.valid);
        assert_eq!(result.signer_id, "");
        assert!(!result.identity_bound());
        assert!(!result.policy_accepted());
    }

    #[test]
    #[serial(home_env)]
    fn standalone_enrollment_is_explicit_and_distrust_stops_cached_verification() {
        struct TrustEnvironment(Option<std::ffi::OsString>);
        impl Drop for TrustEnvironment {
            fn drop(&mut self) {
                // Serialized with other environment-mutating trust tests.
                unsafe {
                    match &self.0 {
                        Some(value) => std::env::set_var("JACS_TRUST_STORE_DIR", value),
                        None => std::env::remove_var("JACS_TRUST_STORE_DIR"),
                    }
                }
            }
        }
        let directory = tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let _environment = TrustEnvironment(std::env::var_os("JACS_TRUST_STORE_DIR"));
        unsafe {
            std::env::set_var("JACS_TRUST_STORE_DIR", root.join("trusted"));
        }
        let (signer, _) = jacs::simple::SimpleAgent::ephemeral(Some("ring-Ed25519")).unwrap();
        let signed = signer
            .sign_message(&serde_json::json!({"message": "public cached verification"}))
            .unwrap();
        let key = signer.get_public_key().unwrap();
        let hash = jacs::crypt::hash::hash_public_key(&key);
        let cache = root.join("public_keys");
        std::fs::create_dir(&cache).unwrap();
        std::fs::write(cache.join(format!("{hash}.pem")), &key).unwrap();
        std::fs::write(cache.join(format!("{hash}.enc_type")), "ring-Ed25519").unwrap();
        let verify = || {
            verify_document_standalone(&signed.raw, Some("local"), root.to_str(), root.to_str())
                .unwrap()
        };
        let unknown = verify();
        assert!(unknown.valid);
        assert!(!unknown.identity_bound());
        assert_eq!(
            unknown.identity_binding_status,
            jacs::trust::IdentityBindingStatus::Unavailable
        );
        assert!(!root.join("trusted").exists());
        let identity = jacs::trust::trust_agent_with_key(
            &signer.export_agent().unwrap(),
            Some(&signer.get_public_key_pem().unwrap()),
        )
        .unwrap();
        let enrolled = verify();
        assert!(enrolled.valid);
        assert!(enrolled.identity_bound());
        assert!(!enrolled.policy_accepted());
        jacs::trust::untrust_agent(&identity).unwrap();
        let distrusted = verify();
        assert!(!distrusted.valid);
        assert!(!distrusted.identity_bound());
        assert!(distrusted.signer_id.is_empty());
        assert!(cache.join(format!("{hash}.pem")).exists());
    }

    #[test]
    fn standalone_success_is_never_an_identity_authorization_report() {
        let result = VerificationResult {
            identity_binding_status: Default::default(),
            valid: true,
            signer_id: "signed-claim".into(),
            timestamp: String::new(),
            agent_version: "signed-version".into(),
        };
        assert!(!result.identity_bound());
        assert!(!result.policy_accepted());
    }

    #[test]
    fn verify_standalone_duplicate_keys_are_a_hard_error() {
        let error = verify_document_standalone(
            r#"{"jacsSignature":{"agentID":"trusted","agentID":"attacker"}}"#,
            Some("local"),
            None,
            None,
        )
        .expect_err("ambiguous standalone documents must be rejected");
        assert!(error.message.contains("duplicate JSON object key"));
    }

    #[test]
    fn verify_standalone_legacy_tampered_document_suppresses_untrusted_signer_id() {
        let tampered = r#"{"jacsSignature":{"agentID":"golden-test-agent","agentVersion":"v1"},"jacsSha256":"x"}"#;
        let result = verify_document_standalone(tampered, Some("local"), None, None).unwrap();
        assert!(!result.valid);
        assert_eq!(result.signer_id, "");
    }

    #[test]
    fn verify_standalone_golden_invalid_signature_returns_valid_false() {
        let invalid_sig =
            std::fs::read_to_string("../jacs/tests/fixtures/golden/invalid_signature.json")
                .unwrap_or_else(|_| {
                    r#"{"jacsSignature":{"agentID":"golden-test-agent"},"jacsSha256":"x"}"#
                        .to_string()
                });
        let result = verify_document_standalone(
            &invalid_sig,
            Some("local"),
            Some("../jacs/tests/fixtures"),
            Some("../jacs/tests/fixtures/keys"),
        )
        .unwrap();
        assert!(!result.valid);
        assert_eq!(result.signer_id, "");
    }

    #[test]
    fn verify_standalone_nonexistent_key_directory_returns_valid_false() {
        let doc = r#"{"jacsSignature":{"agentID":"some-agent"},"jacsSha256":"x"}"#;
        let result = verify_document_standalone(
            doc,
            Some("local"),
            Some("/nonexistent_data"),
            Some("/nonexistent_keys"),
        )
        .unwrap();
        assert!(!result.valid);
        assert_eq!(result.signer_id, "");
    }

    #[cfg(unix)]
    #[test]
    fn read_password_file_rejects_insecure_permissions() {
        let tmp = tempdir().expect("tempdir");
        let password_path = tmp.path().join(".jacs_password");
        fs::write(&password_path, "TopSecret!123").expect("write password file");
        fs::set_permissions(&password_path, std::fs::Permissions::from_mode(0o644))
            .expect("set insecure permissions");

        let result = read_password_file(&password_path);
        assert!(result.is_err(), "insecure password file should be rejected");
        assert!(
            result.unwrap_err().message.contains("insecure permissions"),
            "error should mention permissions"
        );
    }

    #[cfg(unix)]
    #[test]
    fn persist_password_file_creates_owner_only_password_file() {
        let tmp = tempdir().expect("tempdir");
        persist_password_file(tmp.path(), "TopSecret!123").expect("persist password file");

        let password_path = tmp.path().join(".jacs_password");
        let metadata = fs::metadata(&password_path).expect("stat password file");
        let mode = metadata.permissions().mode() & 0o777;

        assert_eq!(mode, 0o600, "password file should be created with 0600");
        let saved = fs::read_to_string(&password_path).expect("read password file");
        assert_eq!(saved, "TopSecret!123");
    }

    #[test]
    #[serial(jacs_env)]
    fn password_context_rejects_tampered_signed_config_before_using_key_path() {
        let tmp = tempdir().expect("tempdir");
        let root = tmp.path().canonicalize().expect("canonical tempdir");
        let data_dir = root.join("data");
        let key_dir = root.join("keys");
        let config_path = root.join("jacs.config.json");
        let data_dir_string = data_dir.to_string_lossy().into_owned();
        let key_dir_string = key_dir.to_string_lossy().into_owned();
        let config_path_string = config_path.to_string_lossy().into_owned();
        let params = jacs::simple::CreateAgentParams::builder()
            .name("binding-password-config-integrity")
            .password("BindingConfigIntegrity!2026")
            .algorithm("ed25519")
            .data_directory(&data_dir_string)
            .key_directory(&key_dir_string)
            .config_path(&config_path_string)
            .build();
        let _ = jacs::simple::SimpleAgent::create_with_params(params)
            .expect("create signed config fixture");

        let mut config: Value =
            serde_json::from_str(&fs::read_to_string(&config_path).expect("read signed config"))
                .expect("parse signed config");
        let attacker_dir = root.join("attacker-password-dir");
        fs::create_dir_all(&attacker_dir).expect("attacker dir");
        fs::write(attacker_dir.join(".jacs_password"), "attacker-secret")
            .expect("attacker password file");
        config["jacs_key_directory"] = json!(attacker_dir.to_string_lossy());
        fs::write(
            &config_path,
            serde_json::to_string_pretty(&config).expect("serialize tampered config"),
        )
        .expect("write tampered config");

        let error = resolve_password_context(Some(&config_path_string), None)
            .expect_err("tampered config-controlled password path must be rejected");
        assert!(
            error.message.contains("unverified config"),
            "error should identify the config integrity boundary: {}",
            error.message
        );
    }

    #[test]
    fn verify_standalone_accepts_relative_parent_paths_from_subdir() {
        let Some(fixtures_dir) = cross_language_fixtures_dir() else {
            eprintln!("Skipping: cross-language fixtures directory not found");
            return;
        };
        let signed_path = fixtures_dir.join("python_ed25519_signed.json");
        if !signed_path.exists() {
            eprintln!(
                "Skipping: fixture '{}' not found",
                signed_path.to_string_lossy()
            );
            return;
        }
        let signed = std::fs::read_to_string(&signed_path).expect("read python fixture");

        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let jacsnpm_dir = workspace.join("jacsnpm");
        if !jacsnpm_dir.exists() {
            eprintln!("Skipping: jacsnpm directory not found");
            return;
        }

        struct CwdGuard(PathBuf);
        impl Drop for CwdGuard {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }

        let original_cwd = std::env::current_dir().expect("current dir");
        std::env::set_current_dir(&jacsnpm_dir).expect("chdir to jacsnpm");
        let _guard = CwdGuard(original_cwd);

        let rel = "../jacs/tests/fixtures/cross-language";
        let result = verify_document_standalone(&signed, Some("local"), Some(rel), Some(rel))
            .expect("standalone verify should not error");
        assert!(result.valid, "relative parent-path fixture should verify");
    }

    #[test]
    fn verify_standalone_accepts_absolute_fixture_paths() {
        let Some(fixtures_dir) = cross_language_fixtures_dir() else {
            eprintln!("Skipping: cross-language fixtures directory not found");
            return;
        };
        let signed_path = fixtures_dir.join("python_ed25519_signed.json");
        if !signed_path.exists() {
            eprintln!(
                "Skipping: fixture '{}' not found",
                signed_path.to_string_lossy()
            );
            return;
        }
        let signed = std::fs::read_to_string(&signed_path).expect("read python fixture");
        let fixtures_abs = fixtures_dir
            .canonicalize()
            .unwrap_or_else(|_| fixtures_dir.clone());
        let fixtures_abs_str = fixtures_abs.to_string_lossy().to_string();

        let result = verify_document_standalone(
            &signed,
            Some("local"),
            Some(&fixtures_abs_str),
            Some(&fixtures_abs_str),
        )
        .expect("standalone verify should not error");
        assert!(result.valid, "absolute-path fixture should verify");
        assert!(
            !result.identity_bound(),
            "a cached public key is not identity enrollment"
        );
        assert!(
            !result.policy_accepted(),
            "ordinary integrity verification is non-authorizing"
        );
    }

    #[test]
    fn verify_standalone_uses_key_directory_when_data_directory_missing() {
        let Some(fixtures_dir) = cross_language_fixtures_dir() else {
            eprintln!("Skipping: cross-language fixtures directory not found");
            return;
        };
        let signed_path = fixtures_dir.join("python_ed25519_signed.json");
        if !signed_path.exists() {
            eprintln!(
                "Skipping: fixture '{}' not found",
                signed_path.to_string_lossy()
            );
            return;
        }
        let signed = std::fs::read_to_string(&signed_path).expect("read python fixture");
        let fixtures_abs = fixtures_dir
            .canonicalize()
            .unwrap_or_else(|_| fixtures_dir.clone());
        let fixtures_abs_str = fixtures_abs.to_string_lossy().to_string();

        let result =
            verify_document_standalone(&signed, Some("local"), None, Some(&fixtures_abs_str))
                .expect("standalone verify should not error");
        assert!(
            result.valid,
            "key_directory should be usable as standalone storage root when data_directory is omitted"
        );
    }

    #[test]
    fn verify_standalone_ignores_polluting_env_overrides() {
        let Some(fixtures_dir) = cross_language_fixtures_dir() else {
            eprintln!("Skipping: cross-language fixtures directory not found");
            return;
        };
        let signed_path = fixtures_dir.join("python_ed25519_signed.json");
        if !signed_path.exists() {
            eprintln!(
                "Skipping: fixture '{}' not found",
                signed_path.to_string_lossy()
            );
            return;
        }
        let signed = std::fs::read_to_string(&signed_path).expect("read python fixture");
        let fixtures_abs = fixtures_dir
            .canonicalize()
            .unwrap_or_else(|_| fixtures_dir.clone());
        let fixtures_abs_str = fixtures_abs.to_string_lossy().to_string();

        struct EnvRestore(Vec<(&'static str, Option<std::ffi::OsString>)>);
        impl Drop for EnvRestore {
            fn drop(&mut self) {
                for (k, v) in &self.0 {
                    if let Some(val) = v {
                        // SAFETY: test-only env restoration.
                        unsafe { std::env::set_var(k, val) }
                    } else {
                        // SAFETY: removing missing env vars is safe.
                        unsafe { std::env::remove_var(k) }
                    }
                }
            }
        }

        let keys = [
            "JACS_DATA_DIRECTORY",
            "JACS_KEY_DIRECTORY",
            "JACS_DEFAULT_STORAGE",
            "JACS_KEY_RESOLUTION",
        ];
        let mut prev = Vec::new();
        for k in keys {
            prev.push((k, std::env::var_os(k)));
        }
        let _restore = EnvRestore(prev);

        // Simulate pollution from earlier tests in the same process.
        // SAFETY: test-only env manipulation.
        unsafe {
            std::env::set_var("JACS_DATA_DIRECTORY", "/tmp/does-not-exist");
            std::env::set_var("JACS_KEY_DIRECTORY", "/tmp/does-not-exist");
            std::env::set_var("JACS_DEFAULT_STORAGE", "memory");
            std::env::set_var("JACS_KEY_RESOLUTION", "remote");
        }

        let result = verify_document_standalone(
            &signed,
            Some("local"),
            Some(&fixtures_abs_str),
            Some(&fixtures_abs_str),
        )
        .expect("standalone verify should not error");

        assert!(
            result.valid,
            "verification should ignore ambient JACS_* env pollution"
        );
    }

    #[test]
    fn audit_default_returns_ok_json_has_risks_and_health_checks() {
        let json = audit(None, None).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(v.get("risks").is_some(), "audit JSON should have risks");
        assert!(
            v.get("health_checks").is_some(),
            "audit JSON should have health_checks"
        );
    }

    // =========================================================================
    // A2A Protocol Tests
    // =========================================================================

    /// Helper: create an ephemeral AgentWrapper for A2A tests.
    #[cfg(feature = "a2a")]
    fn ephemeral_wrapper() -> AgentWrapper {
        let wrapper = AgentWrapper::new();
        wrapper.ephemeral(Some("pq2025")).unwrap();
        wrapper
    }

    #[cfg(feature = "a2a")]
    #[test]
    fn test_export_agent_card_returns_valid_json() {
        let wrapper = ephemeral_wrapper();
        let card_json = wrapper.export_agent_card().unwrap();
        let card: Value = serde_json::from_str(&card_json).unwrap();
        assert!(card.get("name").is_some());
        assert!(card.get("protocolVersions").is_some());
        assert_eq!(card["protocolVersions"][0], "0.4.0");
    }

    #[cfg(feature = "a2a")]
    #[test]
    #[allow(deprecated)]
    fn test_wrap_and_verify_a2a_artifact() {
        let wrapper = ephemeral_wrapper();
        let artifact = r#"{"content": "hello A2A"}"#;

        let wrapped = wrapper
            .wrap_a2a_artifact(artifact, "message", None)
            .unwrap();
        let wrapped_value: Value = serde_json::from_str(&wrapped).unwrap();
        assert!(wrapped_value.get("jacsId").is_some());
        assert_eq!(wrapped_value["jacsType"], "a2a-message");

        let result_json = wrapper.verify_a2a_artifact(&wrapped).unwrap();
        let result: Value = serde_json::from_str(&result_json).unwrap();
        assert_eq!(result["valid"], true);
        assert_eq!(result["status"], "SelfSigned");
    }

    #[cfg(feature = "a2a")]
    #[test]
    fn test_sign_artifact_alias_matches_wrap() {
        let wrapper = ephemeral_wrapper();
        let artifact = r#"{"data": 42}"#;

        let signed = wrapper.sign_artifact(artifact, "artifact", None).unwrap();
        let value: Value = serde_json::from_str(&signed).unwrap();
        assert_eq!(value["jacsType"], "a2a-artifact");

        let result_json = wrapper.verify_a2a_artifact(&signed).unwrap();
        let result: Value = serde_json::from_str(&result_json).unwrap();
        assert_eq!(result["valid"], true);
    }

    #[cfg(feature = "a2a")]
    #[test]
    #[allow(deprecated)]
    fn test_wrap_a2a_artifact_with_parent_chain() {
        let wrapper = ephemeral_wrapper();

        let first = wrapper
            .wrap_a2a_artifact(r#"{"step": 1}"#, "task", None)
            .unwrap();
        let parents = format!("[{}]", first);
        let second = wrapper
            .wrap_a2a_artifact(r#"{"step": 2}"#, "task", Some(&parents))
            .unwrap();

        let second_value: Value = serde_json::from_str(&second).unwrap();
        let parent_sigs = second_value["jacsParentSignatures"].as_array().unwrap();
        assert_eq!(parent_sigs.len(), 1);
    }

    #[cfg(feature = "a2a")]
    #[test]
    #[allow(deprecated)]
    fn test_wrap_a2a_artifact_invalid_json_error() {
        let wrapper = ephemeral_wrapper();
        let result = wrapper.wrap_a2a_artifact("not json", "artifact", None);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind, ErrorKind::InvalidArgument);
    }

    #[cfg(feature = "a2a")]
    #[test]
    fn test_verify_a2a_artifact_invalid_json_error() {
        let wrapper = ephemeral_wrapper();
        let result = wrapper.verify_a2a_artifact("not json");
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind, ErrorKind::InvalidArgument);
    }

    #[cfg(feature = "a2a")]
    #[test]
    fn test_export_agent_card_unloaded_agent_error() {
        let wrapper = AgentWrapper::new();
        let result = wrapper.export_agent_card();
        assert!(result.is_err());
    }

    // =========================================================================
    // Protocol Wrapper Tests
    // =========================================================================

    /// Helper: create an ephemeral AgentWrapper for protocol tests.
    fn protocol_wrapper() -> AgentWrapper {
        let wrapper = AgentWrapper::new();
        wrapper.ephemeral(Some("pq2025")).unwrap();
        wrapper
    }

    #[test]
    fn protocol_auth_builders_are_additive() {
        let wrapper = protocol_wrapper();
        let legacy = wrapper.build_auth_header().expect("legacy auth header");
        assert!(legacy.starts_with("JACS "));
        let header = wrapper
            .build_request_auth_header(
                "POST",
                "https://api.example.test/v1/jobs?mode=fast",
                br#"{"task":"review"}"#,
                "hai-api",
            )
            .expect("build_request_auth_header failed");
        assert!(
            header.starts_with("JACS v2."),
            "Header must start with 'JACS v2.', got: {header}"
        );
    }

    #[test]
    fn protocol_request_auth_header_rejects_invalid_request_context() {
        let wrapper = protocol_wrapper();
        let error = wrapper
            .build_request_auth_header("", "https://api.example.test", b"", "hai-api")
            .expect_err("empty method must fail");
        assert_eq!(error.kind, ErrorKind::SigningFailed);
    }

    #[test]
    fn protocol_canonicalize_json_sorts_keys() {
        let wrapper = protocol_wrapper();
        let result = wrapper
            .canonicalize_json(r#"{"b":1,"a":2}"#)
            .expect("canonicalize_json failed");
        assert_eq!(result, r#"{"a":2,"b":1}"#);
    }

    #[test]
    fn protocol_canonicalize_json_invalid_input() {
        let wrapper = protocol_wrapper();
        let result = wrapper.canonicalize_json("not json");
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind, ErrorKind::SerializationFailed);
    }

    #[test]
    fn protocol_canonicalize_json_rejects_duplicate_keys() {
        let wrapper = protocol_wrapper();
        let result = wrapper.canonicalize_json(
            r#"{"role":"reader","nested":{"agentID":"trusted","agent\u0049D":"attacker"}}"#,
        );
        let err = result.expect_err("ambiguous JSON must not be canonicalized");
        assert_eq!(err.kind, ErrorKind::SerializationFailed);
        assert!(err.message.contains("duplicate JSON object key"));
    }

    #[test]
    fn protocol_sign_response_has_required_fields() {
        let wrapper = protocol_wrapper();
        let result = wrapper
            .sign_response(r#"{"answer": 42}"#)
            .expect("sign_response failed");
        let envelope: Value = serde_json::from_str(&result).expect("should be valid JSON");
        assert!(envelope.get("version").is_some(), "missing 'version'");
        assert!(
            envelope.get("jacsSignature").is_some(),
            "missing 'jacsSignature'"
        );
        assert_eq!(envelope["version"], "2.0.0");
        assert_eq!(
            envelope["jacsSignature"]["signatureContentVersion"],
            "jacs-response-v2"
        );
    }

    #[test]
    fn protocol_sign_response_invalid_payload() {
        let wrapper = protocol_wrapper();
        let result = wrapper.sign_response("not json");
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind, ErrorKind::SerializationFailed);
    }

    #[test]
    fn protocol_sign_response_rejects_duplicate_keys() {
        let wrapper = protocol_wrapper();
        let result = wrapper.sign_response(r#"{"amount":1,"amount":1000000}"#);
        let err = result.expect_err("ambiguous JSON must never be signed");
        assert_eq!(err.kind, ErrorKind::SerializationFailed);
        assert!(err.message.contains("duplicate JSON object key"));
    }

    #[test]
    fn protocol_encode_verify_payload_round_trips() {
        let wrapper = protocol_wrapper();
        let original = r#"{"test":true}"#;
        let encoded = wrapper
            .encode_verify_payload(original)
            .expect("encode_verify_payload failed");
        assert!(!encoded.contains('+'), "URL-safe base64 must not contain +");
        assert!(!encoded.contains('/'), "URL-safe base64 must not contain /");
        assert!(
            !encoded.contains('='),
            "URL-safe base64 must not have padding"
        );
        let decoded = wrapper
            .decode_verify_payload(&encoded)
            .expect("decode_verify_payload failed");
        assert_eq!(decoded, original);
    }

    #[test]
    fn protocol_extract_document_id_extracts_id() {
        let wrapper = protocol_wrapper();
        let id = wrapper
            .extract_document_id(r#"{"jacsDocumentId":"abc-123"}"#)
            .expect("extract_document_id failed");
        assert_eq!(id, "abc-123");
    }

    #[test]
    fn protocol_extract_document_id_no_id_errors() {
        let wrapper = protocol_wrapper();
        let result = wrapper.extract_document_id(r#"{"name":"no-id"}"#);
        assert!(result.is_err());
    }

    #[test]
    fn protocol_unwrap_signed_event_unknown_agent_fails_closed() {
        let wrapper = protocol_wrapper();
        let event = r#"{"data":{"result":"hello"},"jacsSignature":{"agentID":"unknown:v1","date":"2026-01-01T00:00:00Z","signature":"fakesig"}}"#;
        let keys = r#"{}"#;
        let error = wrapper
            .unwrap_signed_event(event, keys)
            .expect_err("unknown signer must not release data");
        assert_eq!(error.kind, ErrorKind::VerificationFailed);
    }

    #[test]
    fn protocol_unwrap_signed_event_legacy_payload_fails_closed() {
        let wrapper = protocol_wrapper();
        let event = r#"{"payload":{"status":"ok"}}"#;
        let keys = r#"{}"#;
        let error = wrapper
            .unwrap_signed_event(event, keys)
            .expect_err("legacy payload must not release data");
        assert_eq!(error.kind, ErrorKind::VerificationFailed);
    }

    #[test]
    fn protocol_unwrap_signed_event_plain_event_fails_closed() {
        let wrapper = protocol_wrapper();
        let event = r#"{"type":"heartbeat","ts":12345}"#;
        let keys = r#"{}"#;
        let error = wrapper
            .unwrap_signed_event(event, keys)
            .expect_err("plain event must not release data");
        assert_eq!(error.kind, ErrorKind::VerificationFailed);
    }

    #[test]
    fn protocol_unwrap_signed_event_returns_verified_provenance_only() {
        let wrapper = protocol_wrapper();
        let event = wrapper
            .sign_response(r#"{"result":"hello"}"#)
            .expect("sign response");
        let event_value: Value = serde_json::from_str(&event).expect("response JSON");
        let signer_id = event_value["jacsSignature"]["agentID"]
            .as_str()
            .expect("agentID");
        let public_key = wrapper
            .lock()
            .expect("agent lock")
            .get_public_key()
            .expect("public key");
        let keys = serde_json::to_string(&json!({
            (signer_id): base64::engine::general_purpose::STANDARD.encode(public_key),
        }))
        .expect("keys JSON");

        let result = wrapper
            .unwrap_signed_event(&event, &keys)
            .expect("verified response should unwrap");
        let parsed: Value = serde_json::from_str(&result).expect("result JSON");
        assert_eq!(parsed["verified"], true);
        assert_eq!(parsed["status"], "verified");
        assert_eq!(parsed["data"]["result"], "hello");
        assert_eq!(parsed["signerId"], signer_id);
        assert_eq!(parsed["algorithm"], "pq2025");
        assert!(parsed["documentId"].as_str().is_some());
    }

    #[test]
    fn protocol_prepare_signed_event_replay_never_releases_payload() {
        let wrapper = protocol_wrapper();
        let event = wrapper
            .sign_response(r#"{"secret":"pending replay"}"#)
            .expect("sign response");
        let event_value: Value = serde_json::from_str(&event).expect("response JSON");
        let signer_id = event_value["jacsSignature"]["agentID"]
            .as_str()
            .expect("agentID");
        let public_key = wrapper
            .lock()
            .expect("agent lock")
            .get_public_key()
            .expect("public key");
        let keys = serde_json::to_string(&json!({
            (signer_id): base64::engine::general_purpose::STANDARD.encode(public_key),
        }))
        .expect("keys JSON");

        let claim = crate::prepare_signed_event_replay_binding_json(&event, &keys, 300)
            .expect("prepare signed event replay");
        let claim: Value = serde_json::from_str(&claim).expect("claim JSON");
        assert_eq!(claim["status"], "crypto_verified_replay_pending");
        assert_eq!(claim["replayConsumed"], false);
        assert!(claim.get("data").is_none());
        assert!(claim.get("verified").is_none());
        assert!(claim["replayKey"].as_str().is_some());
    }

    #[test]
    fn protocol_server_key_maps_reject_duplicate_or_empty_ids() {
        let duplicate = r#"{"agent":"a","agent":"b"}"#;
        let duplicate_error = crate::prepare_signed_event_replay_binding_json("{}", duplicate, 300)
            .expect_err("duplicate key IDs must fail strict parsing");
        assert_eq!(duplicate_error.kind, ErrorKind::SerializationFailed);

        let empty_error =
            crate::prepare_signed_event_replay_binding_json("{}", r#"{"":"key"}"#, 300)
                .expect_err("empty key IDs must fail before verification");
        assert_eq!(empty_error.kind, ErrorKind::InvalidArgument);
    }

    #[test]
    fn protocol_unwrap_signed_event_invalid_event_json() {
        let wrapper = protocol_wrapper();
        let result = wrapper.unwrap_signed_event("not json", "{}");
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind, ErrorKind::SerializationFailed);
    }

    #[test]
    fn protocol_unwrap_signed_event_invalid_keys_json() {
        let wrapper = protocol_wrapper();
        let result = wrapper.unwrap_signed_event(r#"{"type":"test"}"#, "not json");
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind, ErrorKind::SerializationFailed);
    }

    // =========================================================================
    // Attestation API Tests
    // =========================================================================

    #[cfg(feature = "attestation")]
    mod attestation_tests {
        use super::*;

        fn attestation_wrapper() -> AgentWrapper {
            let wrapper = AgentWrapper::new();
            wrapper.ephemeral(Some("pq2025")).unwrap();
            wrapper
        }

        fn basic_attestation_params() -> String {
            json!({
                "subject": {
                    "type": "artifact",
                    "id": "test-artifact-001",
                    "digests": { "sha256": "abc123" }
                },
                "claims": [{
                    "name": "reviewed",
                    "value": true,
                    "confidence": 0.95,
                    "assuranceLevel": "verified"
                }]
            })
            .to_string()
        }

        #[test]
        fn binding_create_attestation_json() {
            let wrapper = attestation_wrapper();
            let result = wrapper.create_attestation(&basic_attestation_params());
            assert!(
                result.is_ok(),
                "create_attestation should succeed: {:?}",
                result.err()
            );

            let json_str = result.unwrap();
            let doc: Value = serde_json::from_str(&json_str).unwrap();
            assert!(
                doc.get("attestation").is_some(),
                "returned JSON should contain 'attestation' key"
            );
            assert!(
                doc.get("jacsSignature").is_some(),
                "returned JSON should be signed"
            );
        }

        #[test]
        fn binding_verify_attestation_json() {
            let wrapper = attestation_wrapper();
            let att_json = wrapper
                .create_attestation(&basic_attestation_params())
                .unwrap();
            let doc: Value = serde_json::from_str(&att_json).unwrap();
            let key = format!(
                "{}:{}",
                doc["jacsId"].as_str().unwrap(),
                doc["jacsVersion"].as_str().unwrap()
            );

            let result = wrapper.verify_attestation(&key);
            assert!(
                result.is_ok(),
                "verify_attestation should succeed: {:?}",
                result.err()
            );

            let result_json = result.unwrap();
            let result_value: Value = serde_json::from_str(&result_json).unwrap();
            assert_eq!(
                result_value["valid"], true,
                "attestation should verify as valid"
            );
        }

        #[test]
        fn binding_verify_attestation_checks_a_given_attestation() {
            let wrapper = attestation_wrapper();
            let genuine = wrapper
                .create_attestation(&basic_attestation_params())
                .unwrap();
            let mut altered: Value = serde_json::from_str(&genuine).unwrap();
            altered["attestation"]["claims"][0]["value"] = serde_json::json!("changed");
            let altered = altered.to_string();

            for (attestation, valid) in [(&genuine, true), (&altered, false)] {
                for result in [
                    wrapper.verify_attestation(attestation),
                    wrapper.verify_attestation_full(attestation),
                ] {
                    let result: Value = serde_json::from_str(&result.unwrap()).unwrap();
                    assert_eq!(result["valid"], valid);
                }
            }
        }

        #[test]
        fn binding_verify_attestation_full_json() {
            let wrapper = attestation_wrapper();
            let att_json = wrapper
                .create_attestation(&basic_attestation_params())
                .unwrap();
            let doc: Value = serde_json::from_str(&att_json).unwrap();
            let key = format!(
                "{}:{}",
                doc["jacsId"].as_str().unwrap(),
                doc["jacsVersion"].as_str().unwrap()
            );

            let result = wrapper.verify_attestation_full(&key);
            assert!(
                result.is_ok(),
                "verify_attestation_full should succeed: {:?}",
                result.err()
            );

            let result_json = result.unwrap();
            let result_value: Value = serde_json::from_str(&result_json).unwrap();
            assert_eq!(
                result_value["valid"], true,
                "full attestation should verify as valid"
            );
            assert!(
                result_value.get("evidence").is_some(),
                "full verification result should contain 'evidence' array"
            );
        }

        #[test]
        fn binding_lift_to_attestation_json() {
            let wrapper = attestation_wrapper();

            // Create a proper signed JACS document
            let doc_json = json!({"title": "Test Document", "content": "Some content"}).to_string();
            let signed = wrapper
                .create_document(&doc_json, None, None, true, None, None)
                .unwrap();

            let claims_json = json!([{
                "name": "reviewed",
                "value": true
            }])
            .to_string();

            let result = wrapper.lift_to_attestation(&signed, &claims_json);
            assert!(
                result.is_ok(),
                "lift_to_attestation should succeed: {:?}",
                result.err()
            );

            let att_json = result.unwrap();
            let doc: Value = serde_json::from_str(&att_json).unwrap();
            assert!(
                doc.get("attestation").is_some(),
                "lifted result should contain 'attestation' key"
            );
            assert!(
                doc.get("jacsSignature").is_some(),
                "lifted result should be signed"
            );
        }

        #[test]
        fn binding_create_attestation_error_on_bad_json() {
            let wrapper = attestation_wrapper();
            let result = wrapper.create_attestation("not valid json {{{");
            assert!(result.is_err(), "bad JSON should error");
            assert_eq!(
                result.unwrap_err().kind,
                ErrorKind::SerializationFailed,
                "should be SerializationFailed error"
            );
        }

        #[test]
        fn binding_create_attestation_error_on_missing_fields() {
            let wrapper = attestation_wrapper();
            // Valid JSON but missing required 'subject' field
            let params = json!({
                "claims": [{"name": "test", "value": true}]
            })
            .to_string();

            let result = wrapper.create_attestation(&params);
            assert!(result.is_err(), "missing subject should error");
            assert_eq!(
                result.unwrap_err().kind,
                ErrorKind::Validation,
                "should be Validation error"
            );
        }

        #[test]
        fn binding_export_attestation_dsse() {
            let wrapper = attestation_wrapper();
            let att_json = wrapper
                .create_attestation(&basic_attestation_params())
                .unwrap();

            let result = wrapper.export_attestation_dsse(&att_json);
            assert!(
                result.is_ok(),
                "export_attestation_dsse should succeed: {:?}",
                result.err()
            );

            let dsse_json = result.unwrap();
            let envelope: Value = serde_json::from_str(&dsse_json).unwrap();
            assert_eq!(
                envelope["payloadType"].as_str().unwrap(),
                "application/vnd.in-toto+json"
            );
        }
    }

    #[test]
    #[serial_test::serial(standalone_verify)]
    fn plat_h1_standalone_verify_ignores_temp_dir_when_dirs_omitted_and_verifies_explicit_fixture()
    {
        use jacs::agent::boilerplate::BoilerPlate as _;
        let mut agent = jacs::agent::Agent::ephemeral("pq2025").expect("ephemeral pq2025");
        let agent_doc = serde_json::json!({
            "jacsAgentType": "ai",
            "name": "standalone-test",
            "description": "PLAT-H1 standalone verify regression"
        });
        agent
            .create_agent_and_load(&agent_doc.to_string(), true, Some("pq2025"))
            .expect("create agent");
        let pub_key = agent.get_public_key().expect("public key");
        let key_hash = jacs::crypt::hash::hash_public_key(&pub_key);
        let signed = agent
            .create_document_and_load(&serde_json::json!({"msg": "hello"}).to_string(), None, None)
            .expect("sign doc")
            .value
            .to_string();

        // Plant a matching fixture pair in std::env::temp_dir() using randomized
        // exclusive creation (O_CREAT|O_EXCL, never following symlinks or truncating
        // existing files) with an RAII guard so cleanup always runs.
        struct CleanupFiles(Vec<PathBuf>);
        impl Drop for CleanupFiles {
            fn drop(&mut self) {
                for p in &self.0 {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        let nonce: u128 = rand::random();
        let prefix = format!("plat_h1_probe_{}_{nonce:032x}", std::process::id());
        let planted_meta = std::env::temp_dir().join(format!("{prefix}_metadata.json"));
        let planted_pem = std::env::temp_dir().join(format!("{prefix}_public_key.pem"));
        let _cleanup = CleanupFiles(vec![planted_meta.clone(), planted_pem.clone()]);
        {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&planted_meta)
                .expect("create_new planted metadata");
            f.write_all(
                serde_json::json!({
                    "public_key_hash": key_hash,
                    "signing_algorithm": "pq2025"
                })
                .to_string()
                .as_bytes(),
            )
            .expect("write planted metadata");
            let mut f2 = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&planted_pem)
                .expect("create_new planted pem");
            f2.write_all(&pub_key).expect("write planted pem");
        }

        // Omitting both directories MUST NOT scan /tmp to load the planted fixture!
        let omitted_res = verify_document_standalone(&signed, Some("local"), None, None)
            .expect("verify without dirs");

        drop(_cleanup);

        assert!(
            !omitted_res.valid,
            "omitting data_directory and key_directory must NOT harvest keys from temp_dir"
        );

        // Passing an explicit fixture directory with matching metadata+key MUST still succeed.
        let explicit_dir = tempfile::tempdir().expect("explicit fixture dir");
        std::fs::write(
            explicit_dir.path().join("agent_metadata.json"),
            serde_json::json!({
                "public_key_hash": key_hash,
                "signing_algorithm": "pq2025"
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(explicit_dir.path().join("agent_public_key.pem"), &pub_key).unwrap();
        let explicit_res = verify_document_standalone(
            &signed,
            Some("local"),
            Some(explicit_dir.path().to_str().unwrap()),
            None,
        )
        .expect("verify with explicit fixture dir");
        assert!(
            explicit_res.valid,
            "explicit fixture directory with valid metadata+key must verify"
        );
    }
}
