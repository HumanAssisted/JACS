//! Core `SimpleAgent` definition and narrow contract methods.
//!
//! This module contains the `SimpleAgent` struct and the 19 methods that form
//! the narrow public API contract (Section 4.1.2 of `ARCHITECTURE_UPGRADE.md`).
//!
//! Advanced methods (agreements, A2A, attestation, batch, agent management)
//! live in sibling modules: [`super::advanced`], [`super::batch`], etc.

use crate::agent::boilerplate::BoilerPlate;
use crate::agent::document::{DocumentTraits, JACSDocument};
use crate::agent::{Agent, DOCUMENT_AGENT_SIGNATURE_FIELDNAME};
use crate::create_minimal_blank_agent;
use crate::error::JacsError;
use crate::media_signing::{ImageStatement, create_image_signature};
use crate::mime::mime_from_extension;
use crate::schema::utils::{ValueExt, check_document_size};
use crate::validation::text_prefix;
use serde_json::{Value, json};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use tracing::{debug, info, warn};

/// Resolve the signing algorithm for a new agent without substitution.
///
/// The policy now lives in [`crate::crypt::resolve_new_agent_algorithm`] so
/// the low-level `Agent` creation paths apply it too; re-exported here for
/// the binding layers (`jacs-binding-core`) that consume it via
/// `jacs::simple::core`.
pub use crate::crypt::resolve_new_agent_algorithm;

use super::types::*;

// =============================================================================
// Constants (pub(crate) so advanced methods in mod.rs can also use them)
// =============================================================================

pub(crate) const DEFAULT_PRIVATE_KEY_FILENAME: &str = "jacs.private.pem.enc";
pub(crate) const DEFAULT_PUBLIC_KEY_FILENAME: &str = "jacs.public.pem";

// =============================================================================
// Helper Functions
// =============================================================================

pub(crate) fn build_agent_document(
    agent_type: &str,
    name: &str,
    description: &str,
) -> Result<Value, JacsError> {
    let template =
        create_minimal_blank_agent(agent_type.to_string(), None, None, None).map_err(|e| {
            JacsError::Internal {
                message: format!("Failed to create minimal agent template: {}", e),
            }
        })?;

    let mut agent_json: Value =
        serde_json::from_str(&template).map_err(|e| JacsError::Internal {
            message: format!("Failed to parse minimal agent template JSON: {}", e),
        })?;

    let obj = agent_json
        .as_object_mut()
        .ok_or_else(|| JacsError::Internal {
            message: "Generated minimal agent template is not a JSON object".to_string(),
        })?;

    obj.insert("name".to_string(), json!(name));
    obj.insert("description".to_string(), json!(description));
    Ok(agent_json)
}

fn normalize_mime_type(mime_type: &str) -> String {
    mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn is_inline_text_mime(mime_type: &str) -> bool {
    matches!(
        mime_type,
        "text/plain" | "text/markdown" | "text/x-markdown"
    )
}

fn is_json_mime(mime_type: &str) -> bool {
    mime_type == "application/json" || mime_type.ends_with("+json")
}

fn looks_like_inline_text_signature(content: &str) -> bool {
    content.contains(crate::inline::BEGIN_MARKER)
}

fn should_auto_dispatch_inline_text(content: &str) -> bool {
    let trimmed = content.trim_start();
    looks_like_inline_text_signature(content)
        && !trimmed.starts_with('{')
        && !trimmed.starts_with('[')
}

fn inline_status_to_json(
    status: &crate::inline::SignatureStatus,
) -> (&'static str, Option<String>) {
    match status {
        crate::inline::SignatureStatus::Valid => ("valid", None),
        crate::inline::SignatureStatus::InvalidSignature => ("invalid_signature", None),
        crate::inline::SignatureStatus::HashMismatch => ("hash_mismatch", None),
        crate::inline::SignatureStatus::KeyNotFound => ("key_not_found", None),
        crate::inline::SignatureStatus::UnsupportedAlgorithm => ("unsupported_algorithm", None),
        crate::inline::SignatureStatus::Malformed(detail) => ("malformed", Some(detail.clone())),
    }
}

/// Write .gitignore and .dockerignore in the key directory to prevent
/// accidental exposure of private keys and password files.
pub(crate) fn write_key_directory_ignore_files(key_dir: &Path) {
    let ignore_content = "# JACS private key material — do NOT commit or ship\n\
        *.pem\n\
        *.pem.enc\n\
        .jacs_password\n\
        *.key\n\
        *.key.enc\n";

    let gitignore_path = key_dir.join(".gitignore");
    if let Err(e) = crate::secure_io::write_new_file_allow_resolved_parent(
        &gitignore_path,
        ignore_content.as_bytes(),
        0o644,
    ) && e.kind() != std::io::ErrorKind::AlreadyExists
    {
        warn!("Could not write {}: {}", gitignore_path.display(), e);
    }

    let dockerignore_path = key_dir.join(".dockerignore");
    if let Err(e) = crate::secure_io::write_new_file_allow_resolved_parent(
        &dockerignore_path,
        ignore_content.as_bytes(),
        0o644,
    ) && e.kind() != std::io::ErrorKind::AlreadyExists
    {
        warn!("Could not write {}: {}", dockerignore_path.display(), e);
    }
}

/// Resolve strict mode: explicit parameter wins, then env var, then false.
pub(crate) fn resolve_strict(explicit: Option<bool>) -> bool {
    if let Some(s) = explicit {
        return s;
    }
    crate::storage::jenv::get_env_var("JACS_STRICT_MODE", false)
        .ok()
        .flatten()
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false)
}

// CREATE_MUTEX removed: agent-scoped key_paths + password eliminated env var stomping.

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn resolve_config_relative_path(config_path: &Path, candidate: &str) -> PathBuf {
    let candidate_path = Path::new(candidate);
    if candidate_path.is_absolute() {
        normalize_path(candidate_path)
    } else {
        let config_dir = config_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        normalize_path(&config_dir.join(candidate_path))
    }
}

fn resolve_config_relative_directory(
    config_path: &Path,
    candidate: &str,
    field: &str,
) -> Result<PathBuf, JacsError> {
    if candidate.trim().is_empty() || candidate.contains('\0') {
        return Err(JacsError::ConfigError(format!(
            "{field} must be a non-empty filesystem path"
        )));
    }
    if Path::new(candidate)
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(JacsError::ConfigError(format!(
            "{field} contains an unsafe parent-directory segment: '{candidate}'"
        )));
    }
    Ok(resolve_config_relative_path(config_path, candidate))
}

/// Build canonical `AgentInfo` for an agent that has already been loaded.
///
/// The returned filesystem paths are resolved against the config file location
/// so higher-level wrappers do not need to reopen the config to rebuild
/// metadata.
pub fn build_loaded_agent_info(
    agent: &crate::agent::Agent,
    config_path: &str,
) -> Result<AgentInfo, JacsError> {
    let resolved_config_path = if Path::new(config_path).is_absolute() {
        normalize_path(Path::new(config_path))
    } else {
        normalize_path(&std::env::current_dir()?.join(config_path))
    };

    let agent_value = agent
        .get_value()
        .cloned()
        .ok_or(JacsError::AgentNotLoaded)?;
    let config = agent.config.as_ref();

    let default_keys_dir = crate::paths::local_keys_dir()
        .to_string_lossy()
        .into_owned();
    let key_directory = resolve_config_relative_path(
        &resolved_config_path,
        config
            .and_then(|cfg| cfg.jacs_key_directory().as_deref())
            .unwrap_or(&default_keys_dir),
    );
    let data_directory = resolve_config_relative_path(
        &resolved_config_path,
        config
            .and_then(|cfg| cfg.jacs_data_directory().as_deref())
            .unwrap_or("./jacs_data"),
    );
    let public_key_filename = config
        .and_then(|cfg| cfg.jacs_agent_public_key_filename().as_deref())
        .unwrap_or(DEFAULT_PUBLIC_KEY_FILENAME);
    let private_key_filename = config
        .and_then(|cfg| cfg.jacs_agent_private_key_filename().as_deref())
        .unwrap_or(DEFAULT_PRIVATE_KEY_FILENAME);

    // Loading never mints keys; report the compat key only if one already
    // exists on disk. ONE quiet probe — loading is not an export attempt,
    // so a pre-P2 agent gets empty fields, not a
    // `compatibility_key_missing` WARN on every load.
    let (ecosystem_kid, ecosystem_algorithm) =
        crate::keystore::compat::try_ecosystem_key_info(&key_directory.to_string_lossy())
            .map(|c| (c.kid, c.algorithm))
            .unwrap_or_default();

    Ok(AgentInfo {
        agent_id: agent_value["jacsId"].as_str().unwrap_or("").to_string(),
        name: agent_value["name"].as_str().unwrap_or("").to_string(),
        public_key_path: key_directory
            .join(public_key_filename)
            .to_string_lossy()
            .into_owned(),
        config_path: resolved_config_path.to_string_lossy().into_owned(),
        version: agent_value["jacsVersion"]
            .as_str()
            .unwrap_or("")
            .to_string(),
        algorithm: config
            .and_then(|cfg| cfg.jacs_agent_key_algorithm().as_deref())
            .unwrap_or("")
            .to_string(),
        private_key_path: key_directory
            .join(private_key_filename)
            .to_string_lossy()
            .into_owned(),
        data_directory: data_directory.to_string_lossy().into_owned(),
        key_directory: key_directory.to_string_lossy().into_owned(),
        domain: agent_value
            .get("jacsAgentDomain")
            .and_then(|v| v.as_str())
            .or_else(|| agent_value.get("domain").and_then(|v| v.as_str()))
            .or_else(|| config.and_then(|cfg| cfg.jacs_agent_domain().as_deref()))
            .unwrap_or("")
            .to_string(),
        dns_record: String::new(),
        ecosystem_kid,
        ecosystem_algorithm,
    })
}

/// Extracts file attachments from a JACS document.
pub(crate) fn extract_attachments(doc: &Value) -> Vec<Attachment> {
    let mut attachments = Vec::new();

    if let Some(files) = doc.get("jacsFiles").and_then(|f| f.as_array()) {
        for file in files {
            let filename = file["path"].as_str().unwrap_or("unknown").to_string();
            let mime_type = file["mimetype"]
                .as_str()
                .unwrap_or("application/octet-stream")
                .to_string();
            let hash = file["sha256"].as_str().unwrap_or("").to_string();
            let embedded = file["embed"].as_bool().unwrap_or(false);

            let content = if embedded {
                if let Some(contents_b64) = file["contents"].as_str() {
                    use base64::{Engine as _, engine::general_purpose::STANDARD};
                    STANDARD.decode(contents_b64).unwrap_or_default()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            attachments.push(Attachment {
                filename,
                mime_type,
                content,
                hash,
                embedded,
            });
        }
    }

    attachments
}

// =============================================================================
// SimpleAgent - Instance-based API (Recommended)
// =============================================================================

/// A wrapper around the JACS Agent that provides a simplified, instance-based API.
///
/// This struct owns an Agent instance and provides methods for common operations
/// like signing and verification. Unlike the deprecated module-level functions,
/// `SimpleAgent` does not use global mutable state, making it thread-safe when
/// used with appropriate synchronization.
///
/// # Narrow Contract (19 methods)
///
/// These are the ONLY public methods on `SimpleAgent`. This list is the
/// single source of truth (Section 4.1.2 of `ARCHITECTURE_UPGRADE.md`).
/// Advanced operations live in [`super::advanced`], [`super::batch`], etc.
///
/// | # | Method | Purpose |
/// |---|--------|---------|
/// | 1 | [`create`](Self::create) | Create agent with defaults |
/// | 2 | [`create_with_params`](Self::create_with_params) | Create agent with full control |
/// | 3 | [`load`](Self::load) | Load existing agent from disk |
/// | 4 | [`ephemeral`](Self::ephemeral) | Create throwaway agent (no disk) |
/// | 5 | [`verify_self`](Self::verify_self) | Verify own agent document signature |
/// | 6 | [`sign_message`](Self::sign_message) | Sign a JSON value |
/// | 7 | [`sign_raw_bytes`](Self::sign_raw_bytes) | Sign raw byte data |
/// | 8 | [`sign_file`](Self::sign_file) | Sign a file |
/// | 9 | [`verify`](Self::verify) | Verify a signed document string |
/// | 10 | [`verify_with_key`](Self::verify_with_key) | Verify with explicit public key |
/// | 11 | [`verify_by_id`](Self::verify_by_id) | Verify a stored document by ID |
/// | 12 | [`export_agent`](Self::export_agent) | Export agent identity JSON |
/// | 13 | [`get_public_key`](Self::get_public_key) | Get public key as raw bytes |
/// | 14 | [`get_public_key_pem`](Self::get_public_key_pem) | Get public key as PEM string |
/// | 15 | [`get_agent_id`](Self::get_agent_id) | Get agent ID |
/// | 16 | [`key_id`](Self::key_id) | Get key ID |
/// | 17 | [`diagnostics`](Self::diagnostics) | Runtime diagnostic info |
/// | 18 | [`is_strict`](Self::is_strict) | Check strict mode |
/// | 19 | [`config_path`](Self::config_path) | Get config file path |
///
/// # Thread Safety
///
/// `SimpleAgent` uses interior mutability via `Mutex` to allow safe concurrent
/// access to the underlying Agent. Multiple threads can share a `SimpleAgent`
/// wrapped in an `Arc`.
///
/// # Example
///
/// ```rust,ignore
/// use jacs::simple::SimpleAgent;
/// use std::sync::Arc;
///
/// // Create and share across threads
/// let agent = Arc::new(SimpleAgent::create("my-agent", None, None)?);
///
/// let agent_clone = Arc::clone(&agent);
/// std::thread::spawn(move || {
///     let signed = agent_clone.sign_message(&serde_json::json!({"thread": 1})).unwrap();
/// });
/// ```
pub struct SimpleAgent {
    pub(crate) agent: Arc<Mutex<Agent>>,
    pub(crate) config_path: Option<String>,
    /// When true, verification failures return `Err` instead of `Ok(valid=false)`.
    /// Resolved from explicit param > `JACS_STRICT_MODE` env var > false.
    pub(crate) strict: bool,
}

// =============================================================================
// Narrow Contract Methods (19 total -- see doc comment on SimpleAgent)
// =============================================================================

impl SimpleAgent {
    /// Build a view of an agent already loaded by a trusted embedding host.
    ///
    /// This does not read configuration, unlock a second key, or grant any new
    /// authority. The host owns initial loading and authorization. All views
    /// share the same lock and therefore observe the same current identity.
    /// `config_path` is metadata for operations that explicitly need it; media
    /// signing and verification use the shared agent directly.
    #[doc(hidden)]
    pub fn from_shared_agent(
        agent: Arc<Mutex<Agent>>,
        config_path: Option<String>,
        strict: bool,
    ) -> Self {
        Self {
            agent,
            config_path,
            strict,
        }
    }

    /// Construct a keyless verifier for internal explicit-key paths.
    ///
    /// This avoids generating an unrelated ephemeral identity merely to verify
    /// attacker-supplied data with a caller-provided public key.
    pub(crate) fn verification_only(strict: bool) -> Self {
        Self {
            agent: Arc::new(Mutex::new(crate::get_empty_agent())),
            config_path: None,
            strict,
        }
    }

    /// Returns whether this agent is in strict mode.
    pub fn is_strict(&self) -> bool {
        self.strict
    }

    /// Returns the JACS agent ID, used as the signing key identifier.
    /// Derived from the underlying Agent — no cached copy needed.
    pub fn key_id(&self) -> Result<String, JacsError> {
        let agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;
        Ok(agent.get_id().unwrap_or_default())
    }

    /// Creates a new JACS agent with persistent identity.
    ///
    /// This generates cryptographic keys, creates configuration files, and saves
    /// them to the current working directory.
    ///
    /// # Arguments
    ///
    /// * `name` - Human-readable name for the agent
    /// * `purpose` - Optional description of the agent's purpose
    /// * `key_algorithm` - Signing algorithm: "pq2025" (default) or "ed25519"
    ///
    /// # Returns
    ///
    /// A `SimpleAgent` instance ready for use, along with `AgentInfo` containing
    /// the agent ID, name, and file paths.
    ///
    /// # Files Created
    ///
    /// * `./jacs.config.json` - Configuration file
    /// * `./jacs.agent.json` - Signed agent identity (in jacs_data/agent/)
    /// * `./jacs_keys/` - Directory containing public and private keys
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use jacs::simple::SimpleAgent;
    ///
    /// let agent = SimpleAgent::create("my-agent", Some("Signing documents"), None)?;
    /// println!("Agent created successfully");
    /// ```
    #[must_use = "agent creation result must be checked for errors"]
    pub fn create(
        name: &str,
        purpose: Option<&str>,
        key_algorithm: Option<&str>,
    ) -> Result<(Self, AgentInfo), JacsError> {
        // Delegate to create_with_params() to avoid duplicated initialization logic.
        // Uses default paths (./jacs_data, ./jacs_keys, ./jacs.config.json) and
        // falls back to JACS_PRIVATE_KEY_PASSWORD env var for the password.
        let mut builder = CreateAgentParams::builder().name(name);

        if let Some(desc) = purpose {
            builder = builder.description(desc);
        }

        if let Some(algo) = key_algorithm {
            builder = builder.algorithm(algo);
        }

        Self::create_with_params(builder.build())
    }

    /// Creates a new JACS agent with full programmatic control.
    ///
    /// Unlike `create()`, this method accepts all parameters explicitly, making it
    /// suitable for non-interactive use from bindings and automation.
    ///
    /// # Arguments
    ///
    /// * `params` - `CreateAgentParams` with all creation parameters
    ///
    /// # Returns
    ///
    /// A `SimpleAgent` instance and `AgentInfo` with the created agent's details.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use jacs::simple::{SimpleAgent, CreateAgentParams};
    ///
    /// let params = CreateAgentParams::builder()
    ///     .name("my-agent")
    ///     .password("MyStr0ng!Pass#2024")
    ///     .algorithm("pq2025")
    ///     .data_directory("/tmp/test_data")
    ///     .key_directory("/tmp/test_keys")
    ///     .config_path("/tmp/test.config.json")
    ///     .build();
    ///
    /// let (agent, info) = SimpleAgent::create_with_params(params)?;
    /// ```
    #[must_use = "agent creation result must be checked for errors"]
    pub fn create_with_params(params: CreateAgentParams) -> Result<(Self, AgentInfo), JacsError> {
        Self::create_with_params_inner(params, false)
    }

    /// TEST-ONLY: create an Ed25519-rooted pre-compat-key fixture. Public
    /// creation also supports explicit Ed25519 selection; this escape hatch
    /// preserves historical fixture shape for load and migration tests. It is
    /// not exposed through bindings/CLI/MCP.
    #[doc(hidden)]
    pub fn create_legacy_ed25519_agent_for_fixtures(
        params: CreateAgentParams,
    ) -> Result<(Self, AgentInfo), JacsError> {
        Self::create_with_params_inner(params, true)
    }

    fn create_with_params_inner(
        mut params: CreateAgentParams,
        allow_legacy_ed25519: bool,
    ) -> Result<(Self, AgentInfo), JacsError> {
        // Resolve password: params > env var (via canonical resolver) > error
        // If resolution fails, propagate the detailed error describing which
        // sources were tried (env var, password file, keychain) rather than
        // discarding it with unwrap_or_default() (Issue 016).
        let password = if !params.password.is_empty() {
            std::mem::take(&mut params.password)
        } else {
            match crate::crypt::aes_encrypt::resolve_private_key_password(None, None) {
                Ok(pw) if !pw.is_empty() => pw,
                Ok(_) => {
                    return Err(JacsError::ConfigError(
                        "Password is required for agent creation. \
                        Pass it in CreateAgentParams.password, or set JACS_PRIVATE_KEY_PASSWORD, \
                        JACS_PASSWORD_FILE, or configure the OS keychain."
                            .to_string(),
                    ));
                }
                Err(e) => {
                    return Err(JacsError::ConfigError(format!(
                        "Password is required for agent creation. \
                        Pass it in CreateAgentParams.password, or set JACS_PRIVATE_KEY_PASSWORD, \
                        JACS_PASSWORD_FILE, or configure the OS keychain. \
                        Resolution failed: {}",
                        e
                    )));
                }
            }
        };
        let password = zeroize::Zeroizing::new(password);

        let algorithm = if allow_legacy_ed25519 {
            // Fixture-only path (see create_legacy_ed25519_agent_for_fixtures).
            match params.algorithm.as_str() {
                "" | "ed25519" | "ring-Ed25519" => "ring-Ed25519".to_string(),
                other => {
                    return Err(JacsError::ConfigError(format!(
                        "legacy fixture builder only supports Ed25519, got '{}'",
                        other
                    )));
                }
            }
        } else {
            resolve_new_agent_algorithm(&params.algorithm)?
        };
        crate::crypt::ensure_private_key_operation_allowed(&algorithm, "key generation")?;

        info!(
            "Creating new agent '{}' with algorithm '{}' (programmatic)",
            params.name, algorithm
        );

        // If a config path already exists, authenticate those exact bytes
        // before creating directories, keys, compatibility material, or agent
        // files. The retained Value is reused below to avoid a verify/read
        // race that could otherwise swap the config after preflight.
        let config_path = Path::new(&params.config_path);
        let preflight_existing_config = match std::fs::symlink_metadata(config_path) {
            Ok(_) => {
                let config = crate::config::Config::from_file(&params.config_path)?;
                crate::agent::Agent::verify_new_config_before_use(&config)?;
                Some(config.raw_json.clone().ok_or_else(|| {
                    JacsError::ConfigError(format!(
                        "Existing config '{}' lost its parsed source bytes during preflight.",
                        params.config_path
                    ))
                })?)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(JacsError::ConfigError(format!(
                    "Could not inspect config path '{}': {}",
                    params.config_path, error
                )));
            }
        };

        // Refuse conflicting algorithm templates before generating any keys so
        // creation never writes a config whose algorithm disagrees with its keys.
        if let Some(existing_algo) = preflight_existing_config
            .as_ref()
            .and_then(|config| config.get("jacs_agent_key_algorithm"))
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
        {
            let existing_canonical = resolve_new_agent_algorithm(existing_algo)?;
            if existing_canonical != algorithm {
                return Err(JacsError::ConfigError(format!(
                    "Existing config '{}' declares jacs_agent_key_algorithm='{}', which conflicts with requested algorithm '{}'.",
                    params.config_path, existing_algo, algorithm
                )));
            }
        }

        // Directory settings are interpreted relative to the config file, not
        // process CWD. If an authenticated existing config is being reused,
        // its retained values are authoritative over the creation parameters.
        let effective_key_directory = preflight_existing_config
            .as_ref()
            .and_then(|config| config.get("jacs_key_directory"))
            .and_then(Value::as_str)
            .unwrap_or(&params.key_directory);
        let effective_data_directory = preflight_existing_config
            .as_ref()
            .and_then(|config| config.get("jacs_data_directory"))
            .and_then(Value::as_str)
            .unwrap_or(&params.data_directory);
        let keys_dir = resolve_config_relative_directory(
            config_path,
            effective_key_directory,
            "jacs_key_directory",
        )?;
        let data_dir = resolve_config_relative_directory(
            config_path,
            effective_data_directory,
            "jacs_data_directory",
        )?;
        let key_directory = keys_dir.to_string_lossy().into_owned();
        let data_directory = data_dir.to_string_lossy().into_owned();

        // Create directories (including agent/ and public_keys/ subdirs that save() expects)
        fs::create_dir_all(&keys_dir).map_err(|e| JacsError::DirectoryCreateFailed {
            path: keys_dir.to_string_lossy().to_string(),
            reason: e.to_string(),
        })?;
        fs::create_dir_all(data_dir.join("agent")).map_err(|e| {
            JacsError::DirectoryCreateFailed {
                path: data_dir.join("agent").to_string_lossy().to_string(),
                reason: e.to_string(),
            }
        })?;
        fs::create_dir_all(data_dir.join("public_keys")).map_err(|e| {
            JacsError::DirectoryCreateFailed {
                path: data_dir.join("public_keys").to_string_lossy().to_string(),
                reason: e.to_string(),
            }
        })?;

        // Protect key directory from accidental git commits / Docker inclusion
        write_key_directory_ignore_files(&keys_dir);

        // Create a minimal agent JSON
        let description = if params.description.is_empty() {
            "JACS agent".to_string()
        } else {
            params.description.clone()
        };

        let agent_json = build_agent_document(&params.agent_type, &params.name, &description)?;

        // Build the creation context entirely from agent-scoped values. Do not
        // publish temporary paths or algorithms through jenv: another thread
        // loading an unrelated identity must never observe this agent's config.
        let creation_config = crate::config::Config::builder()
            .key_algorithm(&algorithm)
            .key_directory(&key_directory)
            .data_directory(&data_directory)
            .private_key_filename(DEFAULT_PRIVATE_KEY_FILENAME)
            .public_key_filename(DEFAULT_PUBLIC_KEY_FILENAME)
            .default_storage(&params.default_storage)
            .use_security(false)
            .build();
        let mut agent = crate::agent::Agent::from_config(creation_config, Some(&password))?;
        if allow_legacy_ed25519 {
            // Fixture-only path preserves pre-compat-key construction
            // semantics without changing the public algorithm resolver.
            agent.allow_legacy_ed25519_keygen_for_fixtures();
        }
        let instance = agent
            .create_agent_and_load(&agent_json.to_string(), true, Some(&algorithm))
            .map_err(|e| JacsError::Internal {
                message: format!("Failed to create agent: {}", e),
            })?;

        // Extract agent info
        let agent_id = instance["jacsId"].as_str().unwrap_or("unknown").to_string();
        let version = instance["jacsVersion"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();

        // P2 Task 002: NEW agents get the ES256 ecosystem compatibility key
        // eagerly (role: ecosystem_signing), stored with the same password
        // and envelope as the native root — unless creation opts out.
        // Existing agents NEVER mint keys on load; they use the explicit
        // add_compat_key migration. The legacy Ed25519 fixture builder
        // models a PRE-P2 agent, which by definition has no compat key.
        if !params.no_compat_key && !allow_legacy_ed25519 {
            let native_public_key = agent.get_public_key().map_err(|e| JacsError::Internal {
                message: format!("Failed to read native public key for keyring: {}", e),
            })?;
            let native_kid = crate::crypt::hash::hash_public_key(&native_public_key);
            crate::keystore::compat::create_ecosystem_key(
                &key_directory,
                &password,
                &algorithm,
                &native_kid,
            )?;
        }

        let lookup_id = format!("{}:{}", agent_id, version);

        // Resolve the config: if one already exists at config_path, read it
        // and only update the agent ID. Log differences between existing values
        // and params so the caller knows. If no config exists, create one fresh.
        let _persisted_config_json = if let Some(mut existing) = preflight_existing_config {
            // Log differences between existing config and params
            let check = |field: &str, existing_val: Option<&str>, param_val: &str| {
                if let Some(ev) = existing_val
                    && ev != param_val
                {
                    warn!(
                        "Config '{}' differs: existing='{}', param='{}'. Keeping existing value.",
                        field, ev, param_val
                    );
                }
            };
            check(
                "jacs_data_directory",
                existing.get("jacs_data_directory").and_then(|v| v.as_str()),
                &params.data_directory,
            );
            check(
                "jacs_key_directory",
                existing.get("jacs_key_directory").and_then(|v| v.as_str()),
                &params.key_directory,
            );
            check(
                "jacs_agent_key_algorithm",
                existing
                    .get("jacs_agent_key_algorithm")
                    .and_then(|v| v.as_str()),
                &algorithm,
            );
            check(
                "jacs_default_storage",
                existing
                    .get("jacs_default_storage")
                    .and_then(|v| v.as_str()),
                &params.default_storage,
            );

            // Only update the agent ID (the new agent we just created)
            if let Some(obj) = existing.as_object_mut() {
                obj.insert("jacs_agent_id_and_version".to_string(), json!(lookup_id));
            }

            // DID-origin fix: stamp the creation domain when the existing
            // config has none (an existing domain wins, consistent with the
            // field checks above). See the fresh-config branch below for why
            // DNS enforcement stays opt-in.
            if !params.domain.is_empty() {
                let existing_domain = existing
                    .get("jacs_agent_domain")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                match existing_domain.as_deref() {
                    Some(existing_domain) if existing_domain != params.domain => warn!(
                        "Config 'jacs_agent_domain' differs: existing='{}', param='{}'. Keeping existing value.",
                        existing_domain, params.domain
                    ),
                    Some(_) => {}
                    None => {
                        if let Some(obj) = existing.as_object_mut() {
                            obj.insert("jacs_agent_domain".to_string(), json!(params.domain));
                            obj.entry("jacs_dns_validate").or_insert(json!(false));
                            obj.entry("jacs_dns_required").or_insert(json!(false));
                        }
                    }
                }
            }

            // If the config already has a jacsSignature, use update_config to
            // bump the version; otherwise sign_config creates the initial signature.
            let signed_config = if existing.get("jacsSignature").is_some() {
                agent
                    .update_config(&existing)
                    .map_err(|e| JacsError::Internal {
                        message: format!("Failed to re-sign config: {}", e),
                    })?
            } else {
                agent
                    .sign_config(&existing)
                    .map_err(|e| JacsError::Internal {
                        message: format!("Failed to sign config: {}", e),
                    })?
            };
            let updated_str =
                serde_json::to_string_pretty(&signed_config).map_err(|e| JacsError::Internal {
                    message: format!("Failed to serialize updated config: {}", e),
                })?;
            crate::secure_io::write_atomic_replace_no_symlink(
                config_path,
                updated_str.as_bytes(),
                0o644,
                true,
            )
            .map_err(|e| JacsError::Internal {
                message: format!("Failed to write config to '{}': {}", params.config_path, e),
            })?;
            info!(
                "Updated existing config '{}' with new agent ID {}",
                params.config_path, lookup_id
            );
            updated_str
        } else {
            // No config exists -- create config with all required fields
            let mut config_map = serde_json::Map::new();
            config_map.insert(
                "$schema".to_string(),
                json!("https://hai.ai/schemas/jacs.config.schema.json"),
            );
            config_map.insert("jacs_agent_id_and_version".to_string(), json!(lookup_id));
            config_map.insert("jacs_agent_key_algorithm".to_string(), json!(algorithm));
            config_map.insert(
                "jacs_data_directory".to_string(),
                json!(params.data_directory),
            );
            config_map.insert(
                "jacs_key_directory".to_string(),
                json!(params.key_directory),
            );
            config_map.insert(
                "jacs_default_storage".to_string(),
                json!(params.default_storage),
            );
            // DID-origin fix: stamp the creation domain into the config so
            // DID/W3C exports derive `https://<domain>` as the default origin
            // (PublicAgentProjection reads `jacs_agent_domain` as fallback).
            // DNS TXT enforcement stays opt-in: the record emitted at
            // creation must be published before it can validate, so
            // verification keeps using the embedded fingerprint until the
            // operator flips `jacs_dns_validate` to true.
            if !params.domain.is_empty() {
                config_map.insert("jacs_agent_domain".to_string(), json!(params.domain));
                config_map.insert("jacs_dns_validate".to_string(), json!(false));
                config_map.insert("jacs_dns_required".to_string(), json!(false));
            }
            config_map.insert(
                "jacs_agent_private_key_filename".to_string(),
                json!(DEFAULT_PRIVATE_KEY_FILENAME),
            );
            config_map.insert(
                "jacs_agent_public_key_filename".to_string(),
                json!(DEFAULT_PUBLIC_KEY_FILENAME),
            );
            let config_json = Value::Object(config_map);
            let signed_config =
                agent
                    .sign_config(&config_json)
                    .map_err(|e| JacsError::Internal {
                        message: format!("Failed to sign config: {}", e),
                    })?;

            let new_str =
                serde_json::to_string_pretty(&signed_config).map_err(|e| JacsError::Internal {
                    message: format!("Failed to serialize config: {}", e),
                })?;
            // Create parent directories if needed
            if let Some(parent) = config_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| JacsError::DirectoryCreateFailed {
                    path: parent.to_string_lossy().to_string(),
                    reason: e.to_string(),
                })?;
            }
            crate::secure_io::write_new_file(config_path, new_str.as_bytes(), 0o644).map_err(
                |e| JacsError::Internal {
                    message: format!("Failed to write config to '{}': {}", params.config_path, e),
                },
            )?;
            info!(
                "Created new config '{}' for agent {}",
                params.config_path, lookup_id
            );
            new_str
        };

        // Re-read and authenticate the exact persisted bytes, then install the
        // verified config context so save() uses its normalized directories and
        // keeps runtime signature provenance.
        let persisted_config = crate::config::Config::from_file(&params.config_path)?;
        agent.install_verified_config_context(persisted_config, &params.config_path)?;

        // Save the agent (uses directories from the resolved config)
        agent.save().map_err(|e| JacsError::Internal {
            message: format!("Failed to save agent: {}", e),
        })?;

        // If a custom storage backend was provided, inject it now.
        // The agent.save() above uses the default filesystem storage to persist
        // the agent identity. After that, we switch to the caller's storage
        // for all subsequent document operations.
        if let Some(custom_storage) = params.storage.clone() {
            agent.set_storage(custom_storage);
        }

        // The configured domain may also be an address without a DNS name. Use the
        // effective domain retained in config (not the requested param if an existing
        // config kept an earlier domain).
        let effective_domain = agent
            .config
            .as_ref()
            .and_then(|c| c.jacs_agent_domain().as_deref())
            .filter(|d| !d.is_empty())
            .unwrap_or(&params.domain);
        let dns_record = crate::dns::bootstrap::configured_dns_domain(effective_domain)
            .and_then(|domain| {
                crate::dns::bootstrap::build_agent_dns_record(
                    &domain,
                    3600,
                    &agent_id,
                    &agent.get_public_key().ok()?,
                    crate::dns::bootstrap::DigestEncoding::Base64,
                )
                .ok()
            })
            .map(|record| crate::dns::bootstrap::emit_plain_bind(&record))
            .unwrap_or_default();

        info!(
            "Agent '{}' created successfully with ID {} (programmatic)",
            params.name, agent_id
        );

        let mut info = build_loaded_agent_info(&agent, &params.config_path)?;
        info.dns_record = dns_record;

        Ok((
            Self {
                agent: Arc::new(Mutex::new(agent)),
                config_path: Some(params.config_path),

                strict: resolve_strict(None),
            },
            info,
        ))
    }

    /// Loads an existing agent from a configuration file.
    ///
    /// # Arguments
    ///
    /// * `config_path` - Path to the configuration file (default: "./jacs.config.json")
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use jacs::simple::SimpleAgent;
    ///
    /// let agent = SimpleAgent::load(None, None)?;  // Load from ./jacs.config.json
    /// // or with strict mode:
    /// let agent = SimpleAgent::load(Some("./my-agent/jacs.config.json"), Some(true))?;
    /// ```
    #[must_use = "agent loading result must be checked for errors"]
    pub fn load(config_path: Option<&str>, strict: Option<bool>) -> Result<Self, JacsError> {
        Self::load_with_config_policy(config_path, strict, true)
    }

    /// Load an identity from an explicit caller-owned configuration and password.
    ///
    /// A programmatic [`crate::config::ConfigBuilder`] is trusted application
    /// input, not persisted configuration. A `Config` read from disk retains
    /// its raw bytes and undergoes the same signature and identity checks as
    /// [`Agent::from_config`]; this method never clears that provenance or
    /// applies ambient configuration overrides. Key loading and the agent's
    /// self-signature verification remain owned by JACS.
    #[must_use = "agent loading result must be checked for errors"]
    pub fn from_config(
        config: crate::config::Config,
        password: Option<&str>,
        strict: Option<bool>,
    ) -> Result<Self, JacsError> {
        let config_path = config
            .source_path()
            .map(|path| {
                path.to_str().map(str::to_string).ok_or_else(|| {
                    JacsError::ConfigError("Config path must be valid UTF-8".to_string())
                })
            })
            .transpose()?;
        let agent = Agent::from_config(config, password)?;
        Ok(Self {
            agent: Arc::new(Mutex::new(agent)),
            config_path,
            strict: resolve_strict(strict),
        })
    }

    fn load_with_config_policy(
        config_path: Option<&str>,
        strict: Option<bool>,
        apply_environment_overrides: bool,
    ) -> Result<Self, JacsError> {
        let (path, resolved_path) = Self::resolve_load_config_path(config_path)?;

        debug!("Loading agent from config: {}", path);

        let mut agent = crate::get_empty_agent();
        let load_result = if apply_environment_overrides {
            agent.load_by_config(resolved_path.to_string_lossy().into_owned())
        } else {
            agent.load_by_config_file_only(resolved_path.to_string_lossy().into_owned())
        };
        load_result.map_err(|e| JacsError::ConfigInvalid {
            field: "config".to_string(),
            reason: e.to_string(),
        })?;

        info!(
            environment_overrides = apply_environment_overrides,
            "Agent loaded successfully from {}",
            resolved_path.display()
        );

        Ok(Self {
            agent: Arc::new(Mutex::new(agent)),
            config_path: Some(resolved_path.to_string_lossy().into_owned()),
            strict: resolve_strict(strict),
        })
    }

    fn resolve_load_config_path(config_path: Option<&str>) -> Result<(&str, PathBuf), JacsError> {
        let path = config_path.unwrap_or("./jacs.config.json");
        let resolved_path = if Path::new(path).is_absolute() {
            normalize_path(Path::new(path))
        } else {
            normalize_path(&std::env::current_dir()?.join(path))
        };
        if !resolved_path.exists() {
            return Err(JacsError::ConfigNotFound {
                path: path.to_string(),
            });
        }
        Ok((path, resolved_path))
    }

    /// Loads an existing agent from a configuration file without ambient
    /// `JACS_*` or jenv overrides.
    ///
    /// Use this when the caller has already built or selected an authoritative
    /// configuration at a trust boundary. Signature/schema validation and key
    /// loading are identical to [`Self::load`]; only environment merging is
    /// skipped.
    #[must_use = "agent loading result must be checked for errors"]
    pub fn load_file_only(
        config_path: Option<&str>,
        strict: Option<bool>,
    ) -> Result<Self, JacsError> {
        Self::load_with_config_policy(config_path, strict, false)
    }

    /// Loads an authoritative signed config while relocating its filesystem
    /// material to caller-owned absolute runtime directories.
    ///
    /// The exact config bytes remain the signature-verification source. Only
    /// the in-memory key/data locations are replaced, and ambient `JACS_*`
    /// overrides are never applied. This is intended for read-only secret
    /// mounts copied into an isolated process-owned workspace.
    #[must_use = "agent loading result must be checked for errors"]
    pub fn load_file_only_with_runtime_directories(
        config_path: Option<&str>,
        data_directory: &str,
        key_directory: &str,
        strict: Option<bool>,
    ) -> Result<Self, JacsError> {
        let (_, resolved_path) = Self::resolve_load_config_path(config_path)?;
        let resolved_path_str = resolved_path
            .to_str()
            .ok_or_else(|| JacsError::ConfigError("Config path must be valid UTF-8".to_string()))?;
        let mut config = crate::config::Config::from_file(resolved_path_str)?;
        config.set_runtime_filesystem_directories(data_directory, key_directory)?;
        let agent = Agent::from_config(config, None)?;

        info!(
            data_directory,
            key_directory,
            "Agent loaded from authoritative config with isolated runtime directories"
        );
        Ok(Self {
            agent: Arc::new(Mutex::new(agent)),
            config_path: Some(resolved_path.to_string_lossy().into_owned()),
            strict: resolve_strict(strict),
        })
    }

    /// Returns canonical metadata for the currently loaded agent.
    pub fn loaded_info(&self) -> Result<AgentInfo, JacsError> {
        let config_path = self
            .config_path
            .as_deref()
            .ok_or(JacsError::AgentNotLoaded)?
            .to_string();
        let agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;
        build_loaded_agent_info(&agent, &config_path)
    }

    /// Creates an ephemeral in-memory agent. No config file, no directories,
    /// no environment variables, no password needed.
    ///
    /// # Arguments
    ///
    /// * `algorithm` - Signing algorithm: "pq2025" (default) or "ed25519"
    ///
    /// # Returns
    ///
    /// A `SimpleAgent` instance with in-memory keys, along with `AgentInfo`.
    /// Keys are lost when the agent is dropped.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use jacs::simple::SimpleAgent;
    ///
    /// let (agent, info) = SimpleAgent::ephemeral(None)?;
    /// let signed = agent.sign_message(&serde_json::json!({"hello": "world"}))?;
    /// ```
    #[must_use = "ephemeral agent result must be checked for errors"]
    pub fn ephemeral(algorithm: Option<&str>) -> Result<(Self, AgentInfo), JacsError> {
        // pq2025 is the default; explicit Ed25519 selection is honored and
        // unknown algorithms are a typed error.
        let algo = resolve_new_agent_algorithm(algorithm.unwrap_or(""))?;
        Self::ephemeral_with_algo(&algo, false)
    }

    /// TEST-ONLY: build a pre-compat-key Ed25519 fixture for historical and
    /// mixed-algorithm coverage. Public ephemeral creation also supports
    /// Ed25519. This helper is not exposed through bindings/CLI/MCP.
    #[doc(hidden)]
    pub fn ephemeral_legacy_ed25519_for_fixtures() -> Result<(Self, AgentInfo), JacsError> {
        Self::ephemeral_with_algo("ring-Ed25519", true)
    }

    /// Shared preamble of the compatibility-surface methods below: lock
    /// the inner agent and resolve its configured key directory
    /// (defaulting to [`crate::paths::local_keys_dir`]).
    fn locked_with_key_dir(&self) -> Result<(MutexGuard<'_, Agent>, String), JacsError> {
        let inner = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;
        if inner.is_ephemeral() {
            return Err(JacsError::ValidationError(
                "ephemeral agents are memory-only; compatibility keys are disk artifacts"
                    .to_string(),
            ));
        }
        let key_directory = inner
            .key_paths()
            .ok_or(JacsError::AgentNotLoaded)?
            .key_directory
            .clone();
        Ok((inner, key_directory))
    }

    /// Explicit migration: add the ES256 `ecosystem_signing` compatibility
    /// key to an EXISTING agent (P2 Task 002). Loading never mints key
    /// material; this is the only way a pre-existing agent gains the
    /// compat key. Errors if one already exists (no silent re-mint;
    /// ES256 key rotation is out of P2 scope) or if the agent is
    /// ephemeral (compat keys are disk artifacts).
    pub fn add_compat_key(&self) -> Result<crate::keystore::compat::CompatKeyInfo, JacsError> {
        let (inner, key_directory) = self.locked_with_key_dir()?;
        let config = inner.config.as_ref().ok_or(JacsError::AgentNotLoaded)?;
        let native_algorithm = config.get_key_algorithm()?;
        let password = zeroize::Zeroizing::new(inner.resolve_password()?);
        let native_public_key = inner.get_public_key()?;
        let native_kid = crate::crypt::hash::hash_public_key(&native_public_key);
        crate::keystore::compat::create_ecosystem_key(
            &key_directory,
            &password,
            &native_algorithm,
            &native_kid,
        )
    }

    /// Issue (or re-issue) the native-root-signed compatibility key binding
    /// (P2 Task 003). `scopes = None` grants the default identity scopes;
    /// content scopes (`ap2-mandate`, `agreement-vc`) must be requested
    /// explicitly — granting them always requires this native-root signature.
    pub fn issue_compat_binding(
        &self,
        scopes: Option<&[&str]>,
        expires_at: Option<&str>,
    ) -> Result<serde_json::Value, JacsError> {
        let (mut inner, key_directory) = self.locked_with_key_dir()?;
        crate::compatibility::binding::issue_compat_binding(
            &mut inner,
            &key_directory,
            scopes.unwrap_or(crate::compatibility::binding::DEFAULT_IDENTITY_SCOPES),
            expires_at,
        )
    }

    /// Load and verify the CURRENT compatibility binding. Returns the
    /// binding document plus its verified scopes; errors if none exists
    /// or verification fails (superseded root, tampered, expired).
    pub fn compat_binding(&self) -> Result<(serde_json::Value, Vec<String>), JacsError> {
        let (inner, key_directory) = self.locked_with_key_dir()?;
        let binding = crate::compatibility::binding::load_compat_binding(&key_directory)?
            .ok_or_else(|| {
                JacsError::ValidationError(
                    "no compatibility binding issued; call issue_compat_binding first".to_string(),
                )
            })?;
        let verdict =
            crate::compatibility::binding::verify_compat_binding(&inner, &key_directory, &binding)?;
        if !verdict.valid {
            return Err(JacsError::ValidationError(format!(
                "compatibility binding invalid: {}",
                verdict.reason
            )));
        }
        Ok((binding, verdict.scopes))
    }

    /// Export the compatibility JWKS (ES256 public key only; PQ material
    /// is never published here). Gated by the `jwks` binding scope;
    /// auto-issues the default identity binding on first use.
    pub fn export_compatibility_jwks(&self) -> Result<serde_json::Value, JacsError> {
        let (mut inner, key_directory) = self.locked_with_key_dir()?;
        crate::compatibility::exports::export_compatibility_jwks(&mut inner, &key_directory)
    }

    /// Export the A2A agent card signed with the ES256 compatibility key
    /// (typ "JOSE" header, binding referenced by content hash). Gated by
    /// the `a2a-agent-card` binding scope.
    #[cfg(feature = "a2a")]
    pub fn export_a2a_agent_card(&self) -> Result<serde_json::Value, JacsError> {
        let (mut inner, key_directory) = self.locked_with_key_dir()?;
        crate::compatibility::exports::export_a2a_agent_card(&mut inner, &key_directory)
    }

    /// Export the AP2 merchant-authorization mandate for a UCP checkout
    /// (detached ES256 JWS, spec revision pinned in
    /// `compatibility::ap2::AP2_SPEC_REVISION`). Requires the explicit
    /// `ap2-mandate` binding scope — content exports never auto-issue.
    pub fn export_ap2_mandate(&self, checkout_json: &str) -> Result<serde_json::Value, JacsError> {
        let (mut inner, key_directory) = self.locked_with_key_dir()?;
        crate::compatibility::ap2::export_ap2_mandate(&mut inner, &key_directory, checkout_json)
    }

    /// Export an Agreement-v2 JSON document as a Verifiable Credential
    /// with an `ecdsa-jcs-2019` Data Integrity proof (Multikey
    /// verification method). Requires the explicit `agreement-vc`
    /// binding scope — content exports never auto-issue.
    #[cfg(feature = "agreements")]
    pub fn export_agreement_v2_as_vc(
        &self,
        agreement_json: &str,
    ) -> Result<serde_json::Value, JacsError> {
        let (mut inner, key_directory) = self.locked_with_key_dir()?;
        crate::compatibility::vc::export_agreement_v2_as_vc(
            &mut inner,
            &key_directory,
            agreement_json,
        )
    }

    /// Export the current (verified) compatibility key binding document.
    /// Auto-issues the default identity binding on first use.
    pub fn export_compatibility_key_binding(&self) -> Result<serde_json::Value, JacsError> {
        let (mut inner, key_directory) = self.locked_with_key_dir()?;
        crate::compatibility::exports::export_compatibility_key_binding(&mut inner, &key_directory)
    }

    /// Describe the agent's ES256 ecosystem compatibility key. Typed
    /// key-not-found error (pointing at `add-compat-key`) when absent.
    pub fn ecosystem_key_info(&self) -> Result<crate::keystore::compat::CompatKeyInfo, JacsError> {
        let (_inner, key_directory) = self.locked_with_key_dir()?;
        crate::keystore::compat::ecosystem_key_info(&key_directory)
    }

    fn ephemeral_with_algo(
        algo: &str,
        legacy_ed25519_fixture: bool,
    ) -> Result<(Self, AgentInfo), JacsError> {
        crate::crypt::ensure_private_key_operation_allowed(algo, "key generation")?;

        // The fixture hatch uses the matching Agent-level compatibility path.
        let mut agent = if legacy_ed25519_fixture {
            Agent::ephemeral_legacy_ed25519_for_fixtures()
        } else {
            Agent::ephemeral(algo)
        }
        .map_err(|e| JacsError::Internal {
            message: format!("Failed to create ephemeral agent: {}", e),
        })?;

        let agent_json = build_agent_document("ai", "ephemeral", "Ephemeral JACS agent")?;
        let instance = agent
            .create_agent_and_load(&agent_json.to_string(), true, Some(algo))
            .map_err(|e| JacsError::Internal {
                message: format!("Failed to initialize ephemeral agent: {}", e),
            })?;

        let agent_id = instance["jacsId"].as_str().unwrap_or("").to_string();
        let version = instance["jacsVersion"].as_str().unwrap_or("").to_string();
        let info = AgentInfo {
            agent_id,
            name: "ephemeral".to_string(),
            public_key_path: String::new(),
            config_path: String::new(),
            version,
            algorithm: algo.to_string(),
            private_key_path: String::new(),
            data_directory: String::new(),
            key_directory: String::new(),
            domain: String::new(),
            dns_record: String::new(),
            // Ephemeral agents are memory-only: compat keys are disk
            // artifacts, so none is minted (add_compat_key also refuses).
            ecosystem_kid: String::new(),
            ecosystem_algorithm: String::new(),
        };

        Ok((
            Self {
                agent: Arc::new(Mutex::new(agent)),
                config_path: None,

                strict: resolve_strict(None),
            },
            info,
        ))
    }

    /// Verifies the loaded agent's own identity.
    ///
    /// This checks:
    /// 1. Self-signature validity
    /// 2. Document hash integrity
    /// 3. DNS TXT record (if domain is configured)
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use jacs::simple::SimpleAgent;
    ///
    /// let agent = SimpleAgent::load(None)?;
    /// let result = agent.verify_self()?;
    /// assert!(result.valid);
    /// ```
    #[must_use = "self-verification result must be checked"]
    pub fn verify_self(&self) -> Result<VerificationResult, JacsError> {
        let mut agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;

        // Verify self-signature
        let sig_result = agent.verify_self_signature();
        let hash_result = agent.verify_self_hash();

        let mut errors = Vec::new();

        if let Err(e) = sig_result {
            errors.push(format!("Signature verification failed: {}", e));
        }

        if let Err(e) = hash_result {
            errors.push(format!("Hash verification failed: {}", e));
        }

        let valid = errors.is_empty();

        // In strict mode, verification failure is a hard error
        if self.strict && !valid {
            return Err(JacsError::SignatureVerificationFailed {
                reason: errors.join("; "),
            });
        }

        // Extract agent info
        let agent_value = agent.get_value().cloned().unwrap_or(json!({}));
        let agent_id = agent_value.get_str_or("jacsId", "");
        let agent_name = agent_value.get_str("name");
        let timestamp = agent_value.get_str_or("jacsVersionDate", "");

        Ok(VerificationResult {
            identity_binding_status: Default::default(),
            valid,
            data: agent_value,
            signer_id: agent_id.clone(),
            signer_name: agent_name,
            timestamp,
            attachments: vec![],
            errors,
        })
    }

    /// Signs arbitrary data as a JACS message.
    ///
    /// # IMPORTANT: Signing is Sacred
    ///
    /// **Signing a document is an irreversible, permanent commitment.** Once signed:
    /// - The signature creates cryptographic proof binding you to the content
    /// - You cannot deny having signed (non-repudiation)
    /// - The signed document can be verified by anyone forever
    /// - You are accountable for the content you signed
    ///
    /// **Before signing, always:**
    /// - Read and understand the complete document content
    /// - Verify the data represents your actual intent
    /// - Confirm you have authority to make this commitment
    ///
    /// The data can be a JSON object, string, or any serializable value.
    ///
    /// # Arguments
    ///
    /// * `data` - The data to sign (will be JSON-serialized)
    ///
    /// # Returns
    ///
    /// A `SignedDocument` containing the full signed document.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use jacs::simple::SimpleAgent;
    /// use serde_json::json;
    ///
    /// let agent = SimpleAgent::load(None)?;
    /// // Review data carefully before signing!
    /// let signed = agent.sign_message(&json!({"action": "approve", "amount": 100}))?;
    /// println!("Document ID: {}", signed.document_id);
    /// ```
    #[must_use = "signed document must be used or stored"]
    pub fn sign_message(&self, data: &Value) -> Result<SignedDocument, JacsError> {
        let mut agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;
        Self::sign_message_locked(&mut agent, data, |agent, document| {
            agent.create_document_and_load(document, None, None)
        })
    }

    /// Build the key-bound claim of an image and sign it without allowing
    /// shared-handle rotation to select a different key between those two
    /// operations. Only this makes a signature that counts for an image.
    /// `statement` comes from [`crate::media_signing::image_signature_statement`].
    pub(crate) fn sign_image_claim_with_current_key(
        &self,
        statement: &ImageStatement,
        build_claim: impl FnOnce(&[u8]) -> Result<Value, JacsError>,
    ) -> Result<SignedDocument, JacsError> {
        let mut agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;
        let claim = build_claim(&agent.get_public_key()?)?;
        Self::sign_message_locked(&mut agent, &claim, |agent, document| {
            create_image_signature(agent, document, statement)
        })
    }

    fn sign_message_locked(
        agent: &mut Agent,
        data: &Value,
        create: impl FnOnce(&mut Agent, &str) -> Result<JACSDocument, JacsError>,
    ) -> Result<SignedDocument, JacsError> {
        debug!("sign_message() called");

        // Preserve the long-standing sign_message type label for compatibility.
        let doc_content = json!({
            "jacsType": "message",
            "jacsLevel": "raw",
            "content": data
        });

        // Check document size before processing
        let doc_string = doc_content.to_string();
        check_document_size(&doc_string)?;

        let jacs_doc = create(agent, &doc_string).map_err(|e| JacsError::SigningFailed {
            reason: format!(
                "{}. Ensure the agent is properly initialized with load() or create() and has valid keys.",
                e
            ),
        })?;

        info!("Message signed: document_id={}", jacs_doc.id);

        SignedDocument::from_jacs_document(jacs_doc, "document")
    }

    /// Sign a fully bound JACS v2 response envelope.
    ///
    /// This covers response metadata and payload in one signature and keeps
    /// callers out of the internal agent mutex.
    #[must_use = "signed response envelope must be used or transmitted"]
    pub fn sign_response(&self, payload: &Value) -> Result<Value, JacsError> {
        let mut agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {e}"),
        })?;
        crate::protocol::sign_response(&mut agent, payload)
    }

    /// Sign a response or asynchronous event with the closed TP-34 context.
    pub fn sign_response_with_context(
        &self,
        data: &crate::response_context::ResponseData,
        operation: crate::response_context::ResponseOperation,
    ) -> Result<Value, JacsError> {
        let mut agent = self.agent.lock().map_err(|error| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {error}"),
        })?;
        crate::protocol::sign_response_with_context(&mut agent, data, operation)
    }

    /// Build the legacy unbound JACS Authorization credential.
    ///
    /// Retained for compatibility; new integrations should call
    /// [`Self::build_request_auth_header`] with the exact request context.
    #[must_use = "Authorization header must be sent or discarded explicitly"]
    #[allow(deprecated)]
    pub fn build_auth_header(&self) -> Result<String, JacsError> {
        let mut agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {e}"),
        })?;
        crate::protocol::build_auth_header(&mut agent)
    }

    /// Build a request-bound JACS v2 Authorization credential.
    #[must_use = "request Authorization header must be sent with its bound request"]
    pub fn build_request_auth_header(
        &self,
        method: &str,
        url: &str,
        body: &[u8],
        audience: &str,
    ) -> Result<String, JacsError> {
        let mut agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {e}"),
        })?;
        crate::protocol::build_request_auth_header(&mut agent, method, url, body, audience)
    }

    /// Sign raw bytes and return the raw signature bytes.
    ///
    /// This is a low-level signing method used by JACS email signing and other
    /// protocols that need to sign arbitrary data (not JSON documents).
    /// The data must be valid UTF-8 (JACS canonical payloads always are).
    ///
    /// Returns the raw signature bytes (decoded from the base64 output of the
    /// underlying crypto module).
    pub fn sign_raw_bytes(&self, data: &[u8]) -> Result<Vec<u8>, JacsError> {
        use crate::crypt::KeyManager;
        use base64::Engine;

        let data_str = std::str::from_utf8(data).map_err(|e| JacsError::Internal {
            message: format!("Data is not valid UTF-8: {}", e),
        })?;

        let mut agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;

        let sig_b64 = agent
            .sign_string(data_str)
            .map_err(|e| JacsError::SigningFailed {
                reason: format!("Raw byte signing failed: {}", e),
            })?;

        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(&sig_b64)
            .map_err(|e| JacsError::Internal {
                message: format!("Failed to decode signature base64: {}", e),
            })?;

        Ok(sig_bytes)
    }

    /// Get the JACS agent ID.
    ///
    /// Returns the agent's unique identifier from the exported agent JSON.
    pub fn get_agent_id(&self) -> Result<String, JacsError> {
        // Use export_agent which returns the agent document JSON
        let agent_json = self.export_agent()?;
        let doc: serde_json::Value =
            serde_json::from_str(&agent_json).map_err(|e| JacsError::Internal {
                message: format!("Failed to parse agent JSON: {}", e),
            })?;

        // Try to extract the agent ID from the document.
        // The canonical field is "jacsId"; also check legacy field names.
        let agent_id = doc
            .pointer("/jacsId")
            .or_else(|| doc.pointer("/jacsAgentID"))
            .or_else(|| doc.pointer("/id"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JacsError::Internal {
                message: "Agent ID not found in agent document".to_string(),
            })?;

        Ok(agent_id.to_string())
    }

    /// Replace the agent's document storage backend.
    ///
    /// After loading an agent from a filesystem config, call this with a
    /// `"memory"` backend to avoid filesystem writes for subsequent
    /// `sign_message()` / `create_document_and_load()` calls.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use jacs::storage::MultiStorage;
    ///
    /// let agent = SimpleAgent::load(Some("./jacs.config.json"), None)?;
    /// let mem = MultiStorage::new("memory".to_string())?;
    /// agent.set_storage(mem)?;
    /// // sign_message() now persists documents in-memory only
    /// ```
    pub fn set_storage(&self, storage: crate::storage::MultiStorage) -> Result<(), JacsError> {
        let mut agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;
        agent.set_storage(storage);
        Ok(())
    }

    /// Signs a file with optional content embedding.
    ///
    /// # IMPORTANT: Signing is Sacred
    ///
    /// **Signing a file is an irreversible, permanent commitment.** Your signature:
    /// - Cryptographically binds you to the file's exact contents
    /// - Cannot be revoked or denied (non-repudiation)
    /// - Creates permanent proof that you attested to this file
    /// - Makes you accountable for the file content forever
    ///
    /// **Before signing any file:**
    /// - Review the complete file contents
    /// - Verify the file has not been tampered with
    /// - Confirm you intend to attest to this specific file
    /// - Understand your signature is permanent and verifiable
    ///
    /// # Arguments
    ///
    /// * `file_path` - Path to the file to sign
    /// * `embed` - If true, embed file content; if false, store only hash reference. An ephemeral
    ///   agent can only attach a file when `embed` is true.
    ///
    /// # Returns
    ///
    /// A `SignedDocument` containing the signed file reference or embedded content.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use jacs::simple::SimpleAgent;
    ///
    /// let agent = SimpleAgent::load(None)?;
    ///
    /// // Review file before signing! Embed the file content
    /// let signed = agent.sign_file("contract.pdf", true)?;
    ///
    /// // Or just reference it by hash
    /// let signed = agent.sign_file("large-video.mp4", false)?;
    /// ```
    #[must_use = "signed document must be used or stored"]
    pub fn sign_file(&self, file_path: &str, embed: bool) -> Result<SignedDocument, JacsError> {
        // Check file exists
        if !Path::new(file_path).exists() {
            return Err(JacsError::FileNotFound {
                path: file_path.to_string(),
            });
        }

        let mime_type = mime_from_extension(file_path);
        let filename = Path::new(file_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");

        let mut agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;

        // Create document with file attachment
        let doc_content = json!({
            "jacsType": "file",
            "jacsLevel": "raw",
            "filename": filename,
            "mimetype": mime_type
        });

        let attachment = vec![file_path.to_string()];

        let jacs_doc = agent
            .create_document_and_load(&doc_content.to_string(), Some(attachment), Some(embed))
            .map_err(|e| JacsError::SigningFailed {
                reason: format!(
                    "File signing failed for '{}': {}. Verify the file exists and the agent has valid keys.",
                    file_path, e
                ),
            })?;

        SignedDocument::from_jacs_document(jacs_doc, "document")
    }

    /// Verifies a signed document and extracts its content.
    ///
    /// This function auto-detects whether the input is a signed JSON JACS
    /// document or an inline-signed text/markdown body. Inline text dispatch is
    /// marker-based so callers that receive `text/markdown` bytes do not
    /// accidentally run the JSON verifier and miss the footer signature.
    ///
    /// # Arguments
    ///
    /// * `signed_document` - The JSON string of the signed document
    ///
    /// # Returns
    ///
    /// A `VerificationResult` with the verification status and extracted content.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use jacs::simple::SimpleAgent;
    ///
    /// let agent = SimpleAgent::load(None)?;
    /// let result = agent.verify(&signed_json)?;
    /// if result.valid {
    ///     println!("Content: {}", result.data);
    /// } else {
    ///     println!("Verification failed: {:?}", result.errors);
    /// }
    /// ```
    #[must_use = "verification result must be checked"]
    pub fn verify(&self, signed_document: &str) -> Result<VerificationResult, JacsError> {
        debug!("verify() called");
        if should_auto_dispatch_inline_text(signed_document) {
            return self.verify_inline_text_document(signed_document, None, None);
        }

        self.verify_json_document(signed_document)
    }

    /// Verifies content using an explicit MIME type.
    ///
    /// `application/json` uses normal signed-JACS-document verification.
    /// `text/plain`, `text/markdown`, and `text/x-markdown` use inline text
    /// verification, which checks both the embedded JACS footer signature/hash
    /// and the footer's `content.signedContentHash` against the current
    /// canonical text body.
    ///
    /// For inline text, `valid` needs every signature to be valid for the text as
    /// it is now. `data["valid"]` repeats it, and `data["status"]` is
    /// [`VerifyTextResult::status`](crate::inline::VerifyTextResult::status).
    #[must_use = "verification result must be checked"]
    pub fn verify_with_mime(
        &self,
        content: &str,
        mime_type: &str,
    ) -> Result<VerificationResult, JacsError> {
        debug!("verify_with_mime() called mime_type={}", mime_type);
        let normalized_mime = normalize_mime_type(mime_type);
        if is_inline_text_mime(&normalized_mime) {
            return self.verify_inline_text_document(content, Some(mime_type), None);
        }
        if is_json_mime(&normalized_mime) {
            return self.verify_json_document(content);
        }
        if should_auto_dispatch_inline_text(content) {
            return self.verify_inline_text_document(content, Some(mime_type), None);
        }
        self.verify_json_document(content)
    }

    fn verify_json_document(&self, signed_document: &str) -> Result<VerificationResult, JacsError> {
        let parsed = Self::parse_json_input(signed_document)?;
        if parsed
            .pointer("/jacsSignature/signatureContentVersion")
            .and_then(Value::as_str)
            == Some(crate::protocol::RESPONSE_SIGNATURE_CONTENT_VERSION)
        {
            let public_key = self.get_public_key()?;
            return self.verify_bound_response_with_key(signed_document, &parsed, &public_key);
        }

        let mut agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;

        // Validate the submitted bytes without importing them into storage.
        let value =
            agent
                .validate_header(signed_document)
                .map_err(|e| JacsError::DocumentMalformed {
                    field: "document".to_string(),
                    reason: e.to_string(),
                })?;

        // Verify the parsed input value directly. Storage keeps document
        // versions immutable, so looking up by id:version here can return an
        // earlier stored copy instead of the caller-provided bytes.
        let mut errors = Vec::new();
        if let Err(e) = agent.verify_document_files(&value) {
            errors.push(e.to_string());
        }

        if let Err(e) = agent.verify_external_document_signature_value(&value) {
            errors.push(e.to_string());
        }

        // Verify hash
        if let Err(e) = agent.verify_hash(&value) {
            errors.push(format!("Hash verification failed: {}", e));
        }

        self.build_verification_result(&value, errors, "Document verified")
    }

    fn verify_inline_text_document(
        &self,
        framed: &str,
        mime_type: Option<&str>,
        key_dir: Option<PathBuf>,
    ) -> Result<VerificationResult, JacsError> {
        let opts = crate::inline::VerifyOptions {
            strict: self.strict,
            key_dir,
        };
        let key_dir_owned = opts.key_dir.clone();
        let resolver = super::advanced::DefaultKeyResolver::new(self, key_dir_owned.as_deref());

        match crate::inline::verify_inline(framed, &resolver, opts) {
            Ok(result) => self.build_inline_verification_result(result, mime_type),
            Err(crate::inline::InlineVerifyError::MissingSignature) => {
                Err(JacsError::MissingSignature("inline text".to_string()))
            }
            Err(crate::inline::InlineVerifyError::Malformed(s)) => Err(JacsError::ValidationError(
                format!("malformed signature block: {}", s),
            )),
        }
    }

    fn build_inline_verification_result(
        &self,
        result: crate::inline::VerifyTextResult,
        mime_type: Option<&str>,
    ) -> Result<VerificationResult, JacsError> {
        let (text_status, text_valid) = (result.status(), result.is_valid());
        match result {
            crate::inline::VerifyTextResult::MissingSignature => {
                if self.strict {
                    return Err(JacsError::MissingSignature("inline text".to_string()));
                }
                Ok(VerificationResult {
                    identity_binding_status: Default::default(),
                    valid: false,
                    data: json!({
                        "verificationType": "inline-text",
                        "mimeType": mime_type.unwrap_or("text/plain"),
                        "status": text_status,
                        "valid": text_valid,
                    }),
                    signer_id: String::new(),
                    signer_name: None,
                    timestamp: String::new(),
                    attachments: vec![],
                    errors: vec!["missing_signature".to_string()],
                })
            }
            crate::inline::VerifyTextResult::Malformed(detail) => {
                if self.strict {
                    return Err(JacsError::ValidationError(format!(
                        "malformed signature block: {}",
                        detail
                    )));
                }
                Ok(VerificationResult {
                    identity_binding_status: Default::default(),
                    valid: false,
                    data: json!({
                        "verificationType": "inline-text",
                        "mimeType": mime_type.unwrap_or("text/plain"),
                        "status": text_status,
                        "valid": text_valid,
                        "error": detail,
                    }),
                    signer_id: String::new(),
                    signer_name: None,
                    timestamp: String::new(),
                    attachments: vec![],
                    errors: vec!["malformed".to_string()],
                })
            }
            crate::inline::VerifyTextResult::Signed { signatures } => {
                let entries: Vec<Value> = signatures
                    .iter()
                    .map(|entry| {
                        let (status, error) = inline_status_to_json(&entry.status);
                        let mut value = json!({
                            "signerId": entry.signer_id,
                            "algorithm": entry.algorithm,
                            "timestamp": entry.timestamp,
                            "status": status,
                        });
                        if let Some(error) = error {
                            value["error"] = Value::String(error);
                        }
                        value
                    })
                    .collect();
                let errors: Vec<String> = signatures
                    .iter()
                    .filter_map(|entry| {
                        let (status, error) = inline_status_to_json(&entry.status);
                        if status == "valid" {
                            None
                        } else {
                            Some(match error {
                                Some(detail) => {
                                    format!("{}: {} ({})", entry.signer_id, status, detail)
                                }
                                None => format!("{}: {}", entry.signer_id, status),
                            })
                        }
                    })
                    .collect();
                let valid = text_valid;

                if self.strict && !valid {
                    return Err(JacsError::SignatureVerificationFailed {
                        reason: errors.join("; "),
                    });
                }

                let signer_id = signatures
                    .iter()
                    .find(|entry| entry.status == crate::inline::SignatureStatus::Valid)
                    .or_else(|| signatures.first())
                    .map(|entry| entry.signer_id.clone())
                    .unwrap_or_default();
                let timestamp = signatures
                    .iter()
                    .find(|entry| entry.status == crate::inline::SignatureStatus::Valid)
                    .or_else(|| signatures.first())
                    .map(|entry| entry.timestamp.clone())
                    .unwrap_or_default();

                Ok(VerificationResult {
                    identity_binding_status: Default::default(),
                    valid,
                    data: json!({
                        "verificationType": "inline-text",
                        "mimeType": mime_type.unwrap_or("text/plain"),
                        "status": text_status,
                        "valid": text_valid,
                        "signatures": entries,
                    }),
                    signer_id,
                    signer_name: None,
                    timestamp,
                    attachments: vec![],
                    errors,
                })
            }
        }
    }

    /// Verifies a signed JACS document using a provided public key.
    ///
    /// This is identical to [`verify()`](Self::verify) but uses the supplied
    /// `public_key` bytes instead of the agent's own key. This allows any
    /// agent to verify documents signed by a different agent, given the
    /// signer's public key (e.g., from a registry or trust store).
    ///
    /// # Arguments
    ///
    /// * `signed_document` - The JSON string of the signed JACS document
    /// * `public_key` - The signer's public key bytes (PEM file content)
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// // agent_b verifies a document that agent_a signed
    /// let result = agent_b.verify_with_key(&signed_doc, agent_a_pubkey)?;
    /// if result.valid {
    ///     println!("Verified: signed by {}", result.signer_id);
    /// }
    /// ```
    #[must_use = "verification result must be checked"]
    pub fn verify_with_key(
        &self,
        signed_document: &str,
        public_key: Vec<u8>,
    ) -> Result<VerificationResult, JacsError> {
        debug!("verify_with_key() called");
        let parsed = Self::parse_json_input(signed_document)?;
        if parsed
            .pointer("/jacsSignature/signatureContentVersion")
            .and_then(Value::as_str)
            == Some(crate::protocol::RESPONSE_SIGNATURE_CONTENT_VERSION)
        {
            return self.verify_bound_response_with_key(signed_document, &parsed, &public_key);
        }

        let mut agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;

        let mut errors = Vec::new();

        // Validate without storing. In non-strict mode, if validation fails (e.g.
        // hash mismatch on a tampered doc), we still want to report the failure
        // as a verification result rather than a hard error.
        let value = match agent.validate_header(signed_document) {
            Ok(value) => value,
            Err(e) if !self.strict => {
                // Fall back to parsing the JSON directly so we can still
                // extract signer info and report the error softly.
                let value: Value = jacs_core::strict_json::parse_strict_json(signed_document)
                    .map_err(|parse_err| JacsError::DocumentMalformed {
                        field: "json".to_string(),
                        reason: parse_err.to_string(),
                    })?;
                errors.push(format!("Document load failed: {}", e));
                return self.build_verification_result(&value, errors, "Document load failed");
            }
            Err(e) => {
                return Err(JacsError::DocumentMalformed {
                    field: "document".to_string(),
                    reason: e.to_string(),
                });
            }
        };

        // Verify the parsed input value directly. Storage keeps document
        // versions immutable, so looking up by id:version here can return an
        // earlier stored copy instead of the caller-provided bytes.
        if let Err(e) = agent.verify_document_files(&value) {
            errors.push(e.to_string());
        }

        if let Err(e) = agent.signature_verification_procedure(
            &value,
            None,
            DOCUMENT_AGENT_SIGNATURE_FIELDNAME,
            public_key,
            None,
            None,
            None,
        ) {
            errors.push(e.to_string());
        }

        // Verify hash
        if let Err(e) = agent.verify_hash(&value) {
            errors.push(format!("Hash verification failed: {}", e));
        }

        self.build_verification_result(&value, errors, "Document verified with key")
    }

    fn verify_bound_response_with_key(
        &self,
        signed_document: &str,
        envelope: &Value,
        public_key: &[u8],
    ) -> Result<VerificationResult, JacsError> {
        match crate::protocol::verify_response_json_with_trusted_key(signed_document, public_key) {
            Ok(data) => {
                let signer_id = envelope
                    .pointer("/jacsSignature/agentID")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let timestamp = envelope
                    .pointer("/jacsSignature/date")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let attachments = extract_attachments(&data);
                info!(
                    "Bound response verified with key: valid=true, signer={}",
                    signer_id
                );
                Ok(VerificationResult {
                    identity_binding_status: Default::default(),
                    valid: true,
                    data,
                    signer_id,
                    signer_name: None,
                    timestamp,
                    attachments,
                    errors: Vec::new(),
                })
            }
            Err(error) if self.strict => Err(JacsError::SignatureVerificationFailed {
                reason: error.to_string(),
            }),
            Err(error) => Ok(VerificationResult {
                identity_binding_status: Default::default(),
                valid: false,
                data: Value::Null,
                signer_id: String::new(),
                signer_name: None,
                timestamp: String::new(),
                attachments: Vec::new(),
                errors: vec![error.to_string()],
            }),
        }
    }

    /// Parse a bounded strict-JSON input suitable for verification dispatch.
    fn parse_json_input(signed_document: &str) -> Result<Value, JacsError> {
        let trimmed = signed_document.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('{') && !trimmed.starts_with('[') {
            return Err(JacsError::DocumentMalformed {
                field: "json".to_string(),
                reason: format!(
                    "Input does not appear to be a JSON document. \
                    If you have a document ID (e.g., 'uuid:version'), use verify_by_id() instead. \
                    Received: '{}'",
                    text_prefix(trimmed, 60)
                ),
            });
        }

        check_document_size(signed_document)?;

        jacs_core::strict_json::parse_strict_json(signed_document).map_err(|e| {
            JacsError::DocumentMalformed {
                field: "json".to_string(),
                reason: e.to_string(),
            }
        })
    }

    /// Builds a `VerificationResult` from a document value and accumulated errors.
    ///
    /// Handles strict mode enforcement, signer info extraction, content extraction,
    /// and attachment extraction. Used by `verify()`, `verify_with_key()`, and
    /// the `verify_with_key()` fallback path.
    fn build_verification_result(
        &self,
        doc_value: &Value,
        mut errors: Vec<String>,
        log_label: &str,
    ) -> Result<VerificationResult, JacsError> {
        let identity_binding_status = if errors.is_empty() {
            match crate::trust::verify_document_identity_binding(doc_value) {
                Ok(status) => status,
                Err(error) => {
                    errors.push(error.to_string());
                    Default::default()
                }
            }
        } else {
            Default::default()
        };
        let valid = errors.is_empty();

        // In strict mode, verification failure is a hard error
        if self.strict && !valid {
            return Err(JacsError::SignatureVerificationFailed {
                reason: errors.join("; "),
            });
        }

        if !valid {
            warn!(
                event = "document_verification_failed",
                "Document integrity verification failed"
            );
            return Ok(VerificationResult {
                identity_binding_status: Default::default(),
                valid: false,
                data: Value::Null,
                signer_id: String::new(),
                signer_name: None,
                timestamp: String::new(),
                attachments: Vec::new(),
                errors,
            });
        }

        // Legacy-v1 cryptographic compatibility authenticates payload fields
        // only. Never surface its mutable signer/time metadata in a successful
        // result, even when the caller explicitly enabled compatibility.
        let legacy_signature = doc_value
            .get("jacsSignature")
            .and_then(|signature| signature.get("signatureContentVersion"))
            .is_none();
        let (signer_id, timestamp) = if legacy_signature {
            (String::new(), String::new())
        } else {
            (
                doc_value.get_path_str_or(&["jacsSignature", "agentID"], ""),
                doc_value.get_path_str_or(&["jacsSignature", "date"], ""),
            )
        };

        info!("{}: valid={}, signer={}", log_label, valid, signer_id);

        let data = if let Some(content) = doc_value.get("content") {
            content.clone()
        } else {
            doc_value.clone()
        };

        let attachments = extract_attachments(doc_value);

        Ok(VerificationResult {
            identity_binding_status,
            valid,
            data,
            signer_id,
            signer_name: None,
            timestamp,
            attachments,
            errors,
        })
    }

    /// Verifies a signed document looked up by its document ID from storage.
    ///
    /// This is a convenience method for when you have a document ID (e.g., "uuid:version")
    /// rather than the full JSON string.
    ///
    /// # Arguments
    ///
    /// * `document_id` - The document ID in "uuid:version" format
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use jacs::simple::SimpleAgent;
    ///
    /// let agent = SimpleAgent::load(None)?;
    /// let result = agent.verify_by_id("abc123:1")?;
    /// assert!(result.valid);
    /// ```
    #[must_use = "verification result must be checked"]
    pub fn verify_by_id(&self, document_id: &str) -> Result<VerificationResult, JacsError> {
        debug!("verify_by_id() called with id: {}", document_id);

        // Validate document_id format
        let parts: Vec<&str> = document_id.splitn(2, ':').collect();
        if parts.len() != 2 {
            return Err(JacsError::DocumentMalformed {
                field: "document_id".to_string(),
                reason: format!(
                    "Expected format 'uuid:version', got '{}'. \
                    Use verify() with the full JSON document string instead.",
                    document_id
                ),
            });
        }

        // Load from the already-configured agent storage backend (fs, memory, s3, etc.).
        let doc_str = {
            let agent = self.agent.lock().map_err(|e| JacsError::Internal {
                message: format!("Failed to acquire agent lock: {}", e),
            })?;
            let jacs_doc = agent
                .get_document(document_id)
                .map_err(|e| JacsError::Internal {
                    message: format!(
                        "Failed to load document '{}' from agent storage: {}",
                        document_id, e
                    ),
                })?;

            serde_json::to_string(&jacs_doc.value).map_err(|e| JacsError::Internal {
                message: format!("Failed to serialize document '{}': {}", document_id, e),
            })?
        };

        self.verify(&doc_str)
    }

    /// Exports the agent's identity JSON for P2P exchange.
    #[must_use = "exported agent data must be used"]
    pub fn export_agent(&self) -> Result<String, JacsError> {
        let agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;

        let value = agent
            .get_value()
            .cloned()
            .ok_or(JacsError::AgentNotLoaded)?;
        serde_json::to_string_pretty(&value).map_err(|e| JacsError::Internal {
            message: format!("Failed to serialize agent: {}", e),
        })
    }

    /// Returns the agent's public key bytes from memory.
    ///
    /// This returns the raw public key bytes as stored in the agent's internal
    /// state. The format depends on the algorithm (e.g., raw 32 bytes for
    /// Ed25519). These bytes are the same format expected by
    /// [`verify_with_key()`](Self::verify_with_key) and
    /// [`verify_document_signature()`](crate::agent::document::DocumentTraits::verify_document_signature).
    #[must_use = "public key data must be used"]
    pub fn get_public_key(&self) -> Result<Vec<u8>, JacsError> {
        let agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;
        use crate::agent::boilerplate::BoilerPlate;
        agent.get_public_key().map_err(|e| JacsError::Internal {
            message: format!("Failed to get public key: {}", e),
        })
    }

    /// Returns the agent's configured key algorithm, e.g. `"ring-Ed25519"` or
    /// `"pq2025"`. This is the same value that was passed to
    /// `SimpleAgent::ephemeral` or set on the loaded agent's config. Useful
    /// for deriving the algorithm tag on inline-text signature blocks
    /// without the heuristic-based `detect_algorithm_from_public_key` path.
    pub fn get_key_algorithm(&self) -> Result<String, JacsError> {
        let agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;
        agent
            .get_key_algorithm()
            .cloned()
            .ok_or_else(|| JacsError::Internal {
                message: "Agent key algorithm is not set".to_string(),
            })
    }

    /// Returns the agent's public key in PEM format.
    #[must_use = "public key data must be used"]
    pub fn get_public_key_pem(&self) -> Result<String, JacsError> {
        let agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;
        let public_key = agent.get_public_key().map_err(|e| JacsError::Internal {
            message: format!("Failed to get public key: {}", e),
        })?;
        Ok(crate::crypt::normalize_public_key_pem(&public_key))
    }

    /// Returns diagnostic information including loaded agent details.
    pub fn diagnostics(&self) -> serde_json::Value {
        let mut info = super::diagnostics(); // call the standalone version

        if let Ok(agent) = self.agent.lock() {
            if agent.ready() {
                info["agent_loaded"] = serde_json::json!(true);
                info["private_key_in_memory"] =
                    serde_json::json!(agent.is_ephemeral() || agent.has_unlocked_key());
                if let Some(value) = agent.get_value() {
                    info["agent_id"] =
                        serde_json::json!(value.get("jacsId").and_then(|v| v.as_str()));
                    info["agent_version"] =
                        serde_json::json!(value.get("jacsVersion").and_then(|v| v.as_str()));
                }
            }
            if let Some(config) = &agent.config {
                if let Some(dir) = config.jacs_data_directory().as_ref() {
                    let resolved = config
                        .resolve_config_relative_path(dir)
                        .unwrap_or_else(|_| std::path::PathBuf::from(dir));
                    info["data_directory"] = serde_json::json!(resolved);
                }
                if let Some(storage) = config.jacs_default_storage().as_ref() {
                    info["default_storage"] = serde_json::json!(storage);
                }
                if let Some(algo) = config.jacs_agent_key_algorithm().as_ref() {
                    info["key_algorithm"] = serde_json::json!(algo);
                }
            }
            if let Some(paths) = agent.key_paths() {
                info["key_directory"] = serde_json::json!(paths.key_directory);
            }
        }

        info
    }

    /// Returns the path to the configuration file, if available.
    pub fn config_path(&self) -> Option<&str> {
        self.config_path.as_deref()
    }

    /// Edit-and-re-sign the loaded config's filesystem directories.
    ///
    /// JACS documents — configs included — are edited by re-signing, never by
    /// mutating signed bytes in place: a deployed config must be byte-exactly
    /// what was signed or hash verification fails closed. Provisioning
    /// pipelines that point the deployed copy at deployment paths (for
    /// example `/etc/hai/keys`) must therefore produce a fresh signature over
    /// the edited fields. This helper re-reads the config file this agent was
    /// loaded from, applies the directory edits, and delegates to
    /// [`Agent::update_config`] (bumps `jacsVersion`, chains
    /// `jacsPreviousVersion`, re-signs, re-hashes) followed by a
    /// [`Agent::verify_config`] self-check. The caller writes the returned
    /// document to its destination.
    pub fn resign_config_with_directories(
        &self,
        key_directory: Option<&str>,
        data_directory: Option<&str>,
    ) -> Result<Value, JacsError> {
        let config_path = self.config_path.as_deref().ok_or_else(|| {
            JacsError::ConfigError(
                "resign_config_with_directories requires an agent loaded from a config file"
                    .to_string(),
            )
        })?;
        let raw = fs::read_to_string(config_path)
            .map_err(|e| JacsError::ConfigError(format!("read config {config_path}: {e}")))?;
        let mut config_value: Value = serde_json::from_str(&raw)
            .map_err(|e| JacsError::ConfigError(format!("parse config {config_path}: {e}")))?;
        if let Some(dir) = key_directory {
            config_value["jacs_key_directory"] = Value::String(dir.to_string());
        }
        if let Some(dir) = data_directory {
            config_value["jacs_data_directory"] = Value::String(dir.to_string());
        }
        let mut agent = self.agent.lock().map_err(|e| JacsError::Internal {
            message: format!("Failed to acquire agent lock: {}", e),
        })?;
        let signed = agent.update_config(&config_value)?;
        agent.verify_config(&signed)?;
        Ok(signed)
    }
}

#[cfg(test)]
mod explicit_config_tests {
    use super::*;
    use crate::config::Config;

    const PASSWORD: &str = "ExplicitConfigTest!2026";

    fn fixture() -> (tempfile::TempDir, SimpleAgent, PathBuf) {
        let dir = tempfile::tempdir().expect("isolated workspace");
        let root = dir.path().canonicalize().expect("canonical workspace");
        let config_path = root.join("jacs.config.json");
        let (agent, _) = SimpleAgent::create_with_params(
            CreateAgentParams::builder()
                .name("explicit-config-test")
                .algorithm("ed25519")
                .password(PASSWORD)
                .data_directory(root.join("data").to_str().unwrap())
                .key_directory(root.join("keys").to_str().unwrap())
                .config_path(config_path.to_str().unwrap())
                .build(),
        )
        .expect("create signed identity and config");
        (dir, agent, config_path)
    }

    #[test]
    fn programmatic_config_loads_exact_identity_and_signs() {
        let (_dir, original, path) = fixture();
        let identity: Value = serde_json::from_str(&original.export_agent().unwrap()).unwrap();
        let lookup = format!(
            "{}:{}",
            identity["jacsId"].as_str().unwrap(),
            identity["jacsVersion"].as_str().unwrap()
        );
        let mut config = Config::builder()
            .agent_id_and_version(&lookup)
            .key_algorithm("ring-Ed25519")
            .data_directory("./data")
            .key_directory("./keys")
            .private_key_filename(DEFAULT_PRIVATE_KEY_FILENAME)
            .public_key_filename(DEFAULT_PUBLIC_KEY_FILENAME)
            .default_storage("fs")
            .build();
        config.set_config_dir(Some(path.parent().unwrap().to_path_buf()));
        assert!(config.raw_json.is_none());
        let loaded = SimpleAgent::from_config(config, Some(PASSWORD), Some(true))
            .expect("explicit programmatic config");
        assert!(loaded.config_path().is_none());
        assert_eq!(
            loaded.export_agent().unwrap(),
            original.export_agent().unwrap()
        );
        assert_eq!(
            loaded.get_public_key().unwrap(),
            original.get_public_key().unwrap()
        );
        let signed = loaded.sign_message(&json!({"explicit": true})).unwrap();
        assert!(
            original
                .verify_with_key(&signed.raw, original.get_public_key().unwrap())
                .unwrap()
                .valid
        );
    }

    #[test]
    fn explicit_constructor_preserves_signed_file_verification() {
        let (_dir, original, path) = fixture();
        let config = Config::from_file(path.to_str().unwrap()).unwrap();
        let loaded = SimpleAgent::from_config(config, Some(PASSWORD), Some(true))
            .expect("unaltered signed config");
        assert_eq!(loaded.config_path(), path.to_str());
        assert_eq!(
            loaded.get_public_key().unwrap(),
            original.get_public_key().unwrap()
        );

        let mut value: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        value["jacs_data_directory"] = json!("./different-data");
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        let config = Config::from_file(path.to_str().unwrap()).unwrap();
        assert!(SimpleAgent::from_config(config, Some(PASSWORD), None).is_err());
    }

    #[test]
    fn explicit_constructor_refuses_unsigned_persisted_identity() {
        let (_dir, _original, path) = fixture();
        let mut value: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("jacsSignature");
        value.as_object_mut().unwrap().remove("jacsSha256");
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        let config = Config::from_file(path.to_str().unwrap()).unwrap();
        assert!(config.raw_json.is_some());
        let error = SimpleAgent::from_config(config, Some(PASSWORD), None)
            .err()
            .expect("unsigned persisted identity must remain refused");
        assert!(
            error.to_string().contains("unsigned agent config"),
            "{error}"
        );
    }
}
