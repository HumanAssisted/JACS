//! Trust store management for JACS agents.
//!
//! This module provides functions for managing trusted agents,
//! enabling P2P key exchange and verification without a central authority.

use crate::agent::{
    AGENT_SIGNATURE_FIELDNAME, SIGNATURE_CONTENT_VERSION_FIELDNAME, SIGNATURE_CONTENT_VERSION_V2,
    SignatureContentMode, build_signature_content, build_signature_content_v2,
    extract_signature_fields, legacy_signature_content_allowed, legacy_signature_refusal,
};
use crate::crypt::hash::hash_public_key;
use crate::crypt::{
    CryptoSigningAlgorithm, detect_algorithm_from_public_key, normalize_public_key_pem,
};
use crate::error::JacsError;
use crate::paths::trust_store_dir;
use crate::schema::utils::ValueExt;
use crate::time_utils;
use crate::validation::{require_relative_path_safe, validate_agent_id};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// Validates an agent ID is safe for use in filesystem paths.
///
/// This checks that the agent ID:
/// 1. Is a valid JACS agent ID (UUID:UUID format)
/// 2. Does not contain path traversal sequences
///
/// This is a security boundary function -- all trust store operations that
/// construct file paths from agent IDs MUST call this first.
fn validate_agent_id_for_path(agent_id: &str) -> Result<(), JacsError> {
    // Primary defense: validate UUID:UUID format (rejects all special characters)
    validate_agent_id(agent_id)?;
    let (identity, version) = agent_id.split_once(':').ok_or_else(|| {
        JacsError::ValidationError("Trust lookup requires identity:version".into())
    })?;
    jacs_core::identity::validate_legacy_lookup(identity, version, agent_id)
        .map_err(|error| JacsError::ValidationError(error.to_string()))?;

    // Secondary defense: explicitly reject path traversal patterns
    if agent_id.contains("..")
        || agent_id.contains('/')
        || agent_id.contains('\\')
        || agent_id.contains('\0')
    {
        return Err(JacsError::ValidationError(format!(
            "Agent ID '{}' contains unsafe path characters",
            agent_id
        )));
    }

    Ok(())
}

/// Validates that a constructed path is within the trust store directory.
///
/// Defense-in-depth: even after agent ID validation, verify the resolved
/// path doesn't escape the trust store.
fn validate_path_within_trust_dir(path: &Path, trust_dir: &Path) -> Result<(), JacsError> {
    // For existing files, canonicalize and check containment
    if path.exists() {
        let canonical_path = path.canonicalize().map_err(|e| JacsError::Internal {
            message: format!("Failed to canonicalize path: {}", e),
        })?;
        let canonical_trust = trust_dir.canonicalize().map_err(|e| JacsError::Internal {
            message: format!("Failed to canonicalize trust dir: {}", e),
        })?;
        if !canonical_path.starts_with(&canonical_trust) {
            return Err(JacsError::ValidationError(
                "Path traversal detected: resolved path is outside trust store".to_string(),
            ));
        }
    }
    Ok(())
}

/// Information about a trusted agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedAgent {
    /// The agent's unique identifier.
    pub agent_id: String,
    /// The agent's human-readable name.
    pub name: Option<String>,
    /// The agent's public key in PEM format.
    pub public_key_pem: String,
    /// Hash of the public key for quick lookups.
    pub public_key_hash: String,
    /// When this agent was trusted.
    pub trusted_at: String,
    /// Whether this entry was cryptographically verified before being trusted.
    #[serde(default)]
    pub verified: bool,
}

/// Captured identity-to-key evidence, separate from document integrity and from
/// Current/lifecycle, revocation, purpose, or application authorization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityBindingStatus {
    /// No independently enrolled, exact-version native binding was available.
    #[default]
    Unavailable,
    /// The signature matched an explicitly enrolled native identity and key.
    LocallyEnrolled,
}

impl std::fmt::Display for IdentityBindingStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "unavailable",
            Self::LocallyEnrolled => "locally_enrolled",
        })
    }
}

/// Verify a document-v2 signature against independently enrolled local identity
/// evidence. Cache discovery and A2A bookmarks alone return `Unavailable`.
/// An enrolled-key conflict or local distrust is an error, never a discovery
/// fallback. This reads existing enrollment state; it never enrolls or pins.
///
/// This checks the signature and its identity binding, not the document hash,
/// attachments, freshness, lifecycle, or an application authorization policy.
pub fn verify_document_identity_binding(
    document: &Value,
) -> Result<IdentityBindingStatus, JacsError> {
    let signature = &document[AGENT_SIGNATURE_FIELDNAME];
    if signature[SIGNATURE_CONTENT_VERSION_FIELDNAME].as_str() != Some(SIGNATURE_CONTENT_VERSION_V2)
    {
        return Ok(IdentityBindingStatus::Unavailable);
    }
    let identity = signature.get_str_required("agentID")?;
    let version = signature.get_str_required("agentVersion")?;
    let lookup = format!("{identity}:{version}");
    validate_agent_id_for_path(&lookup)?;
    ensure_not_distrusted(&lookup)?;

    let pin_file = identity_state_dir().join(format!("{identity}.pin"));
    match fs::symlink_metadata(&pin_file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // In particular, do not migrate old metadata or establish a first
            // pin while verifying attacker-supplied input.
            return Ok(IdentityBindingStatus::Unavailable);
        }
        Err(error) => return Err(JacsError::TrustError(error.to_string())),
        Ok(_) => {}
    }
    // Explicit enrollment leaves a persistent identity lock. Require it to
    // exist before using the shared lock primitive; verification does not set
    // up trust-store directories or first-use state.
    let lock_file = identity_state_dir().join(format!(".{identity}.lock"));
    crate::secure_io::read_no_follow(&lock_file)
        .map_err(|error| JacsError::TrustError(format!("Enrollment lock unavailable: {error}")))?;

    with_identity_lock(&lookup, || {
        ensure_not_distrusted(&lookup)?;
        let pinned = crate::secure_io::read_to_string_no_follow(&pin_file)
            .map_err(|error| JacsError::TrustError(error.to_string()))?;
        let claimed_hash = signature.get_str_required("publicKeyHash")?;
        let same_reference = pinned.trim() == claimed_hash;
        let key_conflict = || {
            JacsError::TrustError(
                "Document public key conflicts with the enrolled identity key".into(),
            )
        };
        // A different reference is not a discovery fallback. Only authenticated
        // evidence for this exact enrolled version may establish a raw-key alias.
        let unavailable = || {
            if same_reference {
                Ok(IdentityBindingStatus::Unavailable)
            } else {
                Err(key_conflict())
            }
        };
        let Some(metadata) = read_trusted_agent_metadata(&lookup)? else {
            return unavailable();
        };
        if !metadata.verified {
            return unavailable();
        }
        let enrolled = jacs_core::strict_json::parse_strict_json(&get_trusted_agent(&lookup)?)?;
        if enrolled[AGENT_SIGNATURE_FIELDNAME][SIGNATURE_CONTENT_VERSION_FIELDNAME].as_str()
            != Some(SIGNATURE_CONTENT_VERSION_V2)
        {
            return unavailable();
        }
        let public_key = get_trusted_public_key(&lookup)?;
        // The legacy publicKeyHash normalizes text and is only a lookup hint.
        // Bind the cached canonical key bytes to the independently retained
        // enrollment key, not merely to that legacy hash.
        if normalize_public_key_pem(&public_key) != metadata.public_key_pem {
            return Err(JacsError::TrustError(
                "Cached public key bytes differ from the explicitly enrolled public key".into(),
            ));
        }
        let enrolled_algorithm =
            enrolled[AGENT_SIGNATURE_FIELDNAME].get_str_required("signingAlgorithm")?;
        let claimed_algorithm = signature.get_str_required("signingAlgorithm")?;
        let algorithm = crate::verification::matching_algorithm(
            Some(&claimed_algorithm),
            Some(&enrolled_algorithm),
        )?
        .ok_or_else(|| JacsError::TrustError("Enrollment algorithm unavailable".into()))?;
        // Canonical key validation, not an unverified metadata flag, precedes
        // both self-signature and submitted-signature checks.
        jacs_core::identity::canonical_key_id(&algorithm, &public_key)?;
        verify_agent_self_signature(&enrolled, &public_key, Some(&algorithm))?;
        if !same_reference
            && (pinned.trim() != hash_public_key(&public_key)
                || claimed_hash != jacs_core::verify::sha256_hex(&public_key))
        {
            return Err(key_conflict());
        }
        // The v2 raw digest is an alternate reference to these exact retained
        // bytes, not a replacement pin. Verify the submitted signature below;
        // neither successful verification nor failure writes enrollment state.
        let algorithm = jacs_core::sign::SigningAlgorithm::from_wire_str(&algorithm)
            .ok_or_else(|| JacsError::TrustError("Unsupported enrollment algorithm".into()))?;
        let result = jacs_core::verify::verify_document(
            document,
            &public_key,
            algorithm,
            AGENT_SIGNATURE_FIELDNAME,
        )?;
        if !result.valid {
            return Err(JacsError::SignatureVerificationFailed {
                reason: "Document signature does not verify with its enrolled identity key".into(),
            });
        }
        Ok(IdentityBindingStatus::LocallyEnrolled)
    })
    .inspect_err(|error| {
        warn!(event = "verification_identity_binding_failed", agent_id = %identity,
            error = %error, "Local enrolled identity binding verification failed");
    })
}

// Compatibility trust state is keyed by stable identity. This deny marker is
// local administrative distrust, not authoritative key revocation or the new
// lifecycle ledger. Ordinary import cannot supersede it.
#[derive(Serialize)]
struct LocalDistrustRecord {
    identity: String,
    denied_public_key_hashes: Vec<String>,
    distrusted_at: String,
}

fn stable_identity(agent_id: &str) -> &str {
    agent_id.split(':').next().unwrap_or(agent_id)
}

fn identity_state_dir() -> std::path::PathBuf {
    trust_store_dir().join("identity_state")
}

fn ensure_not_distrusted(agent_id: &str) -> Result<(), JacsError> {
    let marker =
        identity_state_dir().join(format!("{}.distrusted.json", stable_identity(agent_id)));
    match fs::symlink_metadata(&marker) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(JacsError::FileReadFailed {
            path: marker.to_string_lossy().into_owned(),
            reason: error.to_string(),
        }),
        Ok(_) => {
            warn!(
                event = "trust_identity_distrusted",
                agent_id, "identity is locally distrusted"
            );
            Err(JacsError::TrustError(format!(
                "Identity '{}' is locally distrusted; ordinary trust enrollment cannot supersede this decision",
                stable_identity(agent_id)
            )))
        }
    }
}

fn with_identity_lock<T>(
    agent_id: &str,
    operation: impl FnOnce() -> Result<T, JacsError>,
) -> Result<T, JacsError> {
    with_a2a_pin_lock(&identity_state_dir(), stable_identity(agent_id), operation)
}

fn identity_key_hashes(agent_id: &str) -> Result<Vec<String>, JacsError> {
    let prefix = format!("{}:", stable_identity(agent_id));
    let mut hashes = std::collections::BTreeSet::new();
    let entries = fs::read_dir(trust_store_dir())
        .map_err(|error| JacsError::TrustError(error.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|error| JacsError::TrustError(error.to_string()))?;
        let filename = entry.file_name();
        let Some(filename) = filename.to_str() else {
            continue;
        };
        let Some(key) = filename.strip_suffix(".meta.json") else {
            continue;
        };
        if key.starts_with(&prefix) {
            validate_agent_id_for_path(key)?;
            if let Some(metadata) = read_trusted_agent_metadata(key)?
                && metadata.verified
            {
                hashes.insert(metadata.public_key_hash);
            }
        }
    }
    Ok(hashes.into_iter().collect())
}

fn pin_identity_key(agent_id: &str, public_key_hash: &str) -> Result<(), JacsError> {
    // Check pre-existing version-scoped trust before creating a stable pin, so
    // upgrading a store cannot silently discard its earlier identity binding.
    if identity_key_hashes(agent_id)?
        .iter()
        .any(|hash| hash != public_key_hash)
    {
        return Err(JacsError::TrustError(format!(
            "Trust key pin mismatch for identity '{}'",
            stable_identity(agent_id)
        )));
    }
    let pin_file = identity_state_dir().join(format!("{}.pin", stable_identity(agent_id)));
    if let A2aPinOutcome::Mismatch { pinned } = check_or_create_key_pin(&pin_file, public_key_hash)?
    {
        warn!(
            event = "trust_identity_pin_mismatch",
            agent_id,
            pinned,
            presented = public_key_hash,
            "rejected trust enrollment that changes the pinned identity key"
        );
        return Err(JacsError::TrustError(format!(
            "Trust key pin mismatch for identity '{}'",
            stable_identity(agent_id)
        )));
    }
    Ok(())
}

/// Adds an agent to the local trust store.
///
/// The agent JSON must be a valid, self-signed JACS agent document.
/// The self-signature is verified before trusting.
///
/// # Arguments
///
/// * `agent_json` - The full agent JSON string
///
/// # Returns
///
/// The agent ID if successfully trusted.
///
/// # Example
///
/// ```rust,ignore
/// use jacs::trust::trust_agent;
///
/// // Receive agent file from another party
/// let agent_json = std::fs::read_to_string("other-agent.json")?;
/// let agent_id = trust_agent(&agent_json)?;
/// println!("Now trusting agent: {}", agent_id);
/// ```
///
/// # Security
///
/// This function requires the public key to be provided separately via
/// `trust_agent_with_key` for first enrollment. This version can refresh an
/// existing verified enrollment using its cached key; cached material alone
/// cannot establish first trust.
#[must_use = "trust operation result must be checked for errors"]
pub fn trust_agent(agent_json: &str) -> Result<String, JacsError> {
    // Refresh an existing enrollment using its verified cached public key.
    trust_agent_with_key(agent_json, None)
}

/// Adds an agent to the local trust store with explicit public key.
///
/// This is the preferred method for P2P trust establishment where you
/// receive both the agent document and their public key.
///
/// # Arguments
///
/// * `agent_json` - The full agent JSON string
/// * `public_key_pem` - Optional PEM-encoded public key. If not provided,
///   refreshes an existing verified enrollment using its cached public key.
///
/// # Returns
///
/// The agent ID if successfully trusted.
///
/// # Security
///
/// The caller explicitly accepts first use of the supplied identity and key.
/// A self-signature proves internal consistency, not independent identity.
/// A different key cannot replace an existing stable-identity pin through this
/// API, and local distrust always takes precedence over import or cached keys.
#[must_use = "trust operation result must be checked for errors"]
pub fn trust_agent_with_key(
    agent_json: &str,
    public_key_pem: Option<&str>,
) -> Result<String, JacsError> {
    // Parse the agent JSON
    let agent_value: Value =
        jacs_core::strict_json::parse_strict_json(agent_json).map_err(|e| {
            JacsError::DocumentMalformed {
                field: "agent_json".to_string(),
                reason: e.to_string(),
            }
        })?;

    // Extract required fields. Canonical agent documents store jacsId and jacsVersion
    // separately; trust store filenames use UUID:VERSION_UUID.
    let raw_agent_id = agent_value.get_str_required("jacsId")?;
    let agent_id = if raw_agent_id.contains(':') {
        raw_agent_id
    } else {
        let version = agent_value.get_str_required("jacsVersion")?;
        format!("{}:{}", raw_agent_id, version)
    };

    // Validate agent ID is safe for filesystem paths (prevents path traversal)
    validate_agent_id_for_path(&agent_id)?;
    ensure_not_distrusted(&agent_id)?;

    let name = agent_value.get_str("name");

    // Extract public key hash from signature
    let public_key_hash = agent_value.get_path_str_required(&["jacsSignature", "publicKeyHash"])?;

    // Extract signing algorithm from signature
    // Note: signingAlgorithm is now required in the schema, but we handle legacy documents
    // that may not have it by falling back to algorithm detection with a warning
    let signing_algorithm = agent_value.get_path_str(&["jacsSignature", "signingAlgorithm"]);

    if public_key_pem.is_none()
        && !read_trusted_agent_metadata(&agent_id)?.is_some_and(|metadata| metadata.verified)
    {
        return Err(JacsError::TrustError(
            "First enrollment requires an explicitly supplied public key via trust_agent_with_key; cached discovery material alone cannot establish trust".into(),
        ));
    }

    if signing_algorithm.is_none() {
        warn!(
            agent_id = %agent_id,
            "SECURITY WARNING: Agent signature missing signingAlgorithm field. \
            Falling back to algorithm detection. This is insecure and deprecated. \
            Re-sign this agent document to include the signingAlgorithm field."
        );
    }

    // Get the public key bytes.
    //
    // For binary keys wrapped in PEM armor (Ed25519, pq2025), we need to
    // extract the base64 body and decode to get the original raw bytes.
    // We try both representations and use whichever matches the expected hash.
    let public_key_bytes: Vec<u8> = match public_key_pem {
        Some(pem) => {
            let text_bytes = pem.as_bytes().to_vec();
            if let Ok(raw_composite) = crate::crypt::decode_composite_public_key_bytes(&text_bytes)
            {
                raw_composite
            } else if hash_public_key(&text_bytes) == public_key_hash {
                text_bytes
            } else if pem.trim().starts_with("-----BEGIN") {
                // PEM-armored binary key — enforce strict PUBLIC KEY PEM parsing
                // (never silently fall back to raw PEM ASCII on corrupt base64 or
                // non-public PEM tags such as PRIVATE KEY / CERTIFICATE).
                let block = pem::parse(pem.trim()).map_err(|e| {
                    JacsError::TrustError(format!(
                        "Malformed public key PEM for agent '{agent_id}': {e}"
                    ))
                })?;
                if block.tag() != "PUBLIC KEY" {
                    return Err(JacsError::TrustError(format!(
                        "Unsupported PEM block tag '{}' for agent '{agent_id}' (expected PUBLIC KEY)",
                        block.tag()
                    )));
                }
                let decoded = block.into_contents();
                if decoded.len() == jacs_core::composite::COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE {
                    jacs_core::composite::CompositeMldsa87P384Signer::decode_spki_der(&decoded)
                        .map_err(JacsError::from)?
                } else {
                    decoded
                }
            } else {
                text_bytes
            }
        }
        None => {
            // Try to load from trust store key cache
            let cached = load_public_key_from_cache(&public_key_hash)?;
            if let Ok(raw_composite) = crate::crypt::decode_composite_public_key_bytes(&cached) {
                raw_composite
            } else {
                cached
            }
        }
    };

    // Verify the public key hash matches (supporting both native legacy
    // normalization hash and portable canonical raw SHA-256 hash).
    let computed_hash = hash_public_key(&public_key_bytes);
    let raw_hash = jacs_core::verify::sha256_hex(&public_key_bytes);
    if computed_hash != public_key_hash && raw_hash != public_key_hash {
        return Err(JacsError::SignatureVerificationFailed {
            reason: format!(
                "Public key hash mismatch for agent '{}': the provided public key (hash: '{}') \
                does not match the key hash in the agent's signature (expected: '{}'). \
                This could mean: (1) the wrong public key was provided, \
                (2) the agent document was modified after signing, or \
                (3) the agent's keys have been rotated. \
                Verify you have the correct public key for this agent.",
                agent_id, computed_hash, public_key_hash
            ),
        });
    }

    // Verify the self-signature
    verify_agent_self_signature(
        &agent_value,
        &public_key_bytes,
        signing_algorithm.as_deref(),
    )?;

    with_identity_lock(&agent_id, || {
        ensure_not_distrusted(&agent_id)?;
        pin_identity_key(&agent_id, &public_key_hash)?;

        // Create trust store directory if it doesn't exist
        let trust_dir = trust_store_dir();
        fs::create_dir_all(&trust_dir).map_err(|e| JacsError::DirectoryCreateFailed {
            path: trust_dir.to_string_lossy().to_string(),
            reason: e.to_string(),
        })?;

        // Save the agent file
        let agent_file = trust_dir.join(format!("{}.json", agent_id));
        crate::secure_io::write_atomic_replace_no_symlink(
            &agent_file,
            agent_json.as_bytes(),
            0o644,
            false,
        )
        .map_err(|e| JacsError::FileWriteFailed {
            path: agent_file.to_string_lossy().to_string(),
            reason: e.to_string(),
        })?;

        // Save the public key to the key cache for future verifications
        save_public_key_to_cache(
            &public_key_hash,
            &public_key_bytes,
            signing_algorithm.as_deref(),
        )?;

        // Also save a metadata file for quick lookups
        let trusted_agent = TrustedAgent {
            agent_id: agent_id.clone(),
            name,
            public_key_pem: normalize_public_key_pem(&public_key_bytes),
            public_key_hash,
            trusted_at: time_utils::now_rfc3339(),
            verified: true,
        };

        let metadata_file = trust_dir.join(format!("{}.meta.json", agent_id));
        let metadata_json =
            serde_json::to_string_pretty(&trusted_agent).map_err(|e| JacsError::Internal {
                message: format!("Failed to serialize metadata: {}", e),
            })?;
        crate::secure_io::write_atomic_replace_no_symlink(
            &metadata_file,
            metadata_json.as_bytes(),
            0o644,
            false,
        )
        .map_err(|e| JacsError::Internal {
            message: format!("Failed to write metadata file: {}", e),
        })?;

        info!("Trusted agent {} added to trust store", agent_id);
        Ok(agent_id.clone())
    })
}

/// Lists all trusted agent IDs.
///
/// # Returns
///
/// A vector of agent IDs that are in the trust store.
///
/// # Example
///
/// ```rust,ignore
/// use jacs::trust::list_trusted_agents;
///
/// let agents = list_trusted_agents()?;
/// for agent_id in agents {
///     println!("Trusted: {}", agent_id);
/// }
/// ```
#[must_use = "list of trusted agents must be used"]
pub fn list_trusted_agents() -> Result<Vec<String>, JacsError> {
    let trust_dir = trust_store_dir();

    if !trust_dir.exists() {
        return Ok(Vec::new());
    }

    let mut agents = Vec::new();

    let entries = fs::read_dir(&trust_dir).map_err(|e| JacsError::Internal {
        message: format!("Failed to read trust store directory: {}", e),
    })?;

    for entry in entries {
        let entry = entry.map_err(|e| JacsError::Internal {
            message: format!("Failed to read directory entry: {}", e),
        })?;

        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "json")
            && !path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".meta.json"))
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && is_trusted(stem)
        {
            agents.push(stem.to_string());
        }
    }

    Ok(agents)
}

/// Persistently distrusts every version of an identity in the local trust store.
/// Existing documents and keys remain available as historical evidence; a
/// stable-identity deny marker prevents cached material from restoring trust.
///
/// # Arguments
///
/// * `agent_id` - The ID of the agent to untrust
///
/// # Example
///
/// ```rust,ignore
/// use jacs::trust::untrust_agent;
///
/// untrust_agent("agent-123-uuid")?;
/// ```
#[must_use = "untrust operation result must be checked for errors"]
pub fn untrust_agent(agent_id: &str) -> Result<(), JacsError> {
    // Validate agent ID is safe for filesystem paths (prevents path traversal)
    validate_agent_id_for_path(agent_id)?;

    with_identity_lock(agent_id, || {
        ensure_not_distrusted(agent_id)?;
        let trust_dir = trust_store_dir();

        let agent_file = trust_dir.join(format!("{}.json", agent_id));

        validate_path_within_trust_dir(&agent_file, &trust_dir)?;

        if !agent_file.exists() {
            return Err(JacsError::AgentNotTrusted {
                agent_id: agent_id.to_string(),
            });
        }

        let record = LocalDistrustRecord {
            identity: stable_identity(agent_id).to_string(),
            denied_public_key_hashes: identity_key_hashes(agent_id)?,
            distrusted_at: time_utils::now_rfc3339(),
        };
        let marker =
            identity_state_dir().join(format!("{}.distrusted.json", stable_identity(agent_id)));
        crate::secure_io::write_atomic_replace_no_symlink(
            &marker,
            &serde_json::to_vec_pretty(&record)?,
            0o600,
            false,
        )
        .map_err(|error| JacsError::FileWriteFailed {
            path: marker.to_string_lossy().into_owned(),
            reason: error.to_string(),
        })?;
        info!(
            event = "trust_identity_distrusted",
            agent_id, "recorded persistent local identity distrust"
        );
        Ok(())
    })
}

/// Retrieves a trusted agent's information.
///
/// # Arguments
///
/// * `agent_id` - The ID of the agent to look up
///
/// # Returns
///
/// The full agent JSON if the agent is trusted.
#[must_use = "trusted agent data must be used"]
pub fn get_trusted_agent(agent_id: &str) -> Result<String, JacsError> {
    // Validate agent ID is safe for filesystem paths (prevents path traversal)
    validate_agent_id_for_path(agent_id)?;

    let trust_dir = trust_store_dir();
    let agent_file = trust_dir.join(format!("{}.json", agent_id));

    validate_path_within_trust_dir(&agent_file, &trust_dir)?;

    if !agent_file.exists() {
        return Err(JacsError::TrustError(format!(
            "Agent '{}' is not in the trust store. Use trust_agent() or trust_agent_with_key() \
            to add the agent first. Use list_trusted_agents() to see currently trusted agents. \
            Expected file at: {}",
            agent_id,
            agent_file.to_string_lossy()
        )));
    }

    let metadata = match read_trusted_agent_metadata(agent_id)? {
        Some(metadata) if metadata.verified => metadata,
        Some(_) => {
            return Err(JacsError::TrustError(format!(
                "Agent '{}' is stored only as an unverified A2A bookmark, not a trusted agent. \
                 Use a cryptographically verified trust flow before treating it as trusted.",
                agent_id
            )));
        }
        None => {
            return Err(JacsError::TrustError(format!(
                "Agent '{}' is missing trust metadata and cannot be treated as trusted.",
                agent_id
            )));
        }
    };

    let agent_json = crate::secure_io::read_to_string_no_follow(&agent_file).map_err(|e| {
        JacsError::FileReadFailed {
            path: agent_file.to_string_lossy().to_string(),
            reason: e.to_string(),
        }
    })?;
    crate::schema::utils::check_document_size(&agent_json)?;
    let document = jacs_core::strict_json::parse_strict_json(&agent_json)
        .map_err(|error| JacsError::TrustError(error.to_string()))?;
    validate_agent_signature_identity(&document)?;
    let document_id = document.get_str_required("jacsId")?;
    let document_version = document.get_str_required("jacsVersion")?;
    if format!("{}:{}", stable_identity(&document_id), document_version) != agent_id
        || document.get_path_str_required(&["jacsSignature", "publicKeyHash"])?
            != metadata.public_key_hash
    {
        return Err(JacsError::TrustError(
            "Trust document does not match its pinned metadata".into(),
        ));
    }
    Ok(agent_json)
}

/// Retrieves the public key for a trusted agent.
///
/// # Arguments
///
/// * `agent_id` - The ID of the agent
///
/// # Returns
///
/// The public key hash for looking up the actual key.
#[must_use = "public key hash must be used"]
pub fn get_trusted_public_key_hash(agent_id: &str) -> Result<String, JacsError> {
    // Validation is performed inside get_trusted_agent, but validate here too
    // for defense in depth in case the call chain changes
    validate_agent_id_for_path(agent_id)?;

    let agent_json = get_trusted_agent(agent_id)?;
    let agent_value: Value =
        jacs_core::strict_json::parse_strict_json(&agent_json).map_err(|e| {
            JacsError::DocumentMalformed {
                field: "agent_json".to_string(),
                reason: e.to_string(),
            }
        })?;

    agent_value.get_path_str_required(&["jacsSignature", "publicKeyHash"])
}

/// Load the exact native public-key bytes for a cryptographically verified
/// trust-store identity.
///
/// The key cache is populated only by [`trust_agent_with_key`] after the agent
/// self-signature verifies. The hash is rechecked on read so a replaced cache
/// file cannot silently become the trusted key. A2A strict verification uses
/// this key to validate native-root-signed compatibility bindings.
#[must_use = "trusted public key bytes must be used for verification"]
pub fn get_trusted_public_key(agent_id: &str) -> Result<Vec<u8>, JacsError> {
    let expected_hash = get_trusted_public_key_hash(agent_id)?;
    let public_key = load_public_key_from_cache(&expected_hash)?;
    let canonical = crate::crypt::decode_composite_public_key_bytes(&public_key)
        .unwrap_or_else(|_| public_key.clone());
    let actual_hash = hash_public_key(&canonical);
    let raw_hash = jacs_core::verify::sha256_hex(&canonical);
    if actual_hash != expected_hash
        && raw_hash != expected_hash
        && hash_public_key(&public_key) != expected_hash
        && jacs_core::verify::sha256_hex(&public_key) != expected_hash
    {
        return Err(JacsError::TrustError(format!(
            "Trusted key cache integrity failure for agent '{agent_id}': expected hash \
             '{expected_hash}', got '{actual_hash}'"
        )));
    }
    Ok(canonical)
}

/// Outcome of pinning (trust-on-first-use) an A2A verifying-key hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum A2aPinOutcome {
    /// No prior pin existed; the key hash was recorded.
    FirstUse,
    /// The presented key hash matches the pinned value.
    Match,
    /// The presented key hash differs from the pinned value (possible key
    /// substitution). The existing pin is left unchanged.
    Mismatch {
        /// The previously pinned key hash.
        pinned: String,
    },
}

/// Directory holding A2A trust-on-first-use key pins (a subdirectory of the
/// trust store).
fn a2a_pin_dir() -> std::path::PathBuf {
    trust_store_dir().join("a2a_pins")
}

const TRUST_PIN_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

struct TrustPinLockGuard {
    _file: std::fs::File,
}

fn with_a2a_pin_lock<T>(
    directory: &Path,
    agent_key: &str,
    operation: impl FnOnce() -> Result<T, JacsError>,
) -> Result<T, JacsError> {
    let lock_path = directory.join(format!(".{agent_key}.lock"));
    let deadline = Instant::now() + TRUST_PIN_LOCK_TIMEOUT;
    let file = crate::secure_io::open_private_lock_file_no_follow(&lock_path).map_err(|error| {
        JacsError::FileWriteFailed {
            path: lock_path.to_string_lossy().into_owned(),
            reason: format!("failed to open persistent A2A trust pin lock: {error}"),
        }
    })?;
    loop {
        match file.try_lock() {
            Ok(()) => {
                let _guard = TrustPinLockGuard { _file: file };
                return operation();
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    warn!(
                        event = "a2a_trust_pin_lock_timeout",
                        agent_id = agent_key,
                        path = %lock_path.display(),
                        timeout_ms = TRUST_PIN_LOCK_TIMEOUT.as_millis() as u64,
                        "timed out waiting for an A2A trust pin update"
                    );
                    return Err(JacsError::TrustError(format!(
                        "timed out after {} ms waiting for A2A trust pin lock '{}'",
                        TRUST_PIN_LOCK_TIMEOUT.as_millis(),
                        lock_path.display()
                    )));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(JacsError::FileWriteFailed {
                    path: lock_path.to_string_lossy().into_owned(),
                    reason: format!("failed to acquire A2A trust pin lock: {error}"),
                });
            }
        }
    }
}

/// Record or check an A2A verifying-key hash for `agent_key` on a
/// trust-on-first-use (TOFU) basis.
///
/// `agent_key` is the trust-store key (`"jacsId:jacsVersion"`) of the remote
/// agent whose Agent Card just verified; `public_key_hash` is the hash of the
/// JWKS key that verified it.
///
/// - First contact: the hash is pinned (`0o600`) and [`A2aPinOutcome::FirstUse`]
///   is returned.
/// - Later contact, same key: [`A2aPinOutcome::Match`].
/// - Later contact, different key: [`A2aPinOutcome::Mismatch`] — the pin is
///   **not** overwritten, so a substituted key cannot silently replace it.
///
/// Pins are keyed by the full `id:version`, so a legitimate key rotation
/// (which produces a new agent version) creates a fresh pin rather than a
/// false-positive mismatch.
pub fn pin_a2a_key(agent_key: &str, public_key_hash: &str) -> Result<A2aPinOutcome, JacsError> {
    validate_agent_id_for_path(agent_key)?;
    with_identity_lock(agent_key, || {
        ensure_not_distrusted(agent_key)?;
        let dir = a2a_pin_dir();
        let pin_file = dir.join(format!("{}.pin", agent_key));
        with_a2a_pin_lock(&dir, agent_key, || {
            check_or_create_key_pin(&pin_file, public_key_hash)
        })
    })
}

// Shared non-overwriting pin primitive. The caller holds the appropriate
// persistent identity/pin lock for the entire read/compare/write operation.
fn check_or_create_key_pin(
    pin_file: &Path,
    public_key_hash: &str,
) -> Result<A2aPinOutcome, JacsError> {
    if pin_file.exists() {
        let existing = crate::secure_io::read_to_string_no_follow(pin_file).map_err(|e| {
            JacsError::Internal {
                message: format!("Failed to read A2A key pin '{}': {}", pin_file.display(), e),
            }
        })?;
        let existing = existing.trim();
        if existing == public_key_hash {
            Ok(A2aPinOutcome::Match)
        } else {
            Ok(A2aPinOutcome::Mismatch {
                pinned: existing.to_string(),
            })
        }
    } else {
        crate::secure_io::write_atomic_replace_no_symlink(
            pin_file,
            public_key_hash.as_bytes(),
            0o600,
            false,
        )
        .map_err(|e| JacsError::FileWriteFailed {
            path: pin_file.to_string_lossy().to_string(),
            reason: e.to_string(),
        })?;
        Ok(A2aPinOutcome::FirstUse)
    }
}

/// Result of checking a Strict-mode A2A compatibility-binding lifecycle pin.
#[cfg(feature = "a2a")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum A2aBindingLifecycleOutcome {
    /// No binding had been observed for this explicitly trusted identity.
    FirstUse,
    /// The same binding remains current.
    Match,
    /// A newer native-root-signed binding atomically superseded the old pin.
    Advanced,
}

#[cfg(feature = "a2a")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct A2aBindingLifecyclePin {
    binding_hash: String,
    kid: String,
    issued_at: String,
}

#[cfg(feature = "a2a")]
fn a2a_binding_pin_dir() -> std::path::PathBuf {
    trust_store_dir().join("a2a_binding_pins")
}

/// Enforce monotonic compatibility-binding state for an explicitly trusted
/// native `id:version`.
///
/// The binding has already passed native-root verification before this is
/// called. First use is pinned durably; a strictly newer signed `issuedAt`
/// advances the pin; equal/older different bindings fail closed. A filesystem
/// lock serializes processes so concurrent updates cannot roll the pin back.
#[cfg(feature = "a2a")]
pub(crate) fn enforce_a2a_binding_lifecycle(
    agent_key: &str,
    binding_hash: &str,
    kid: &str,
    issued_at: &str,
) -> Result<A2aBindingLifecycleOutcome, JacsError> {
    validate_agent_id_for_path(agent_key)?;
    ensure_not_distrusted(agent_key)?;
    let presented_at = chrono::DateTime::parse_from_rfc3339(issued_at).map_err(|error| {
        JacsError::TrustError(format!(
            "A2A compatibility binding issuedAt '{issued_at}' is invalid: {error}"
        ))
    })?;
    if binding_hash.trim().is_empty() || kid.trim().is_empty() {
        return Err(JacsError::TrustError(
            "A2A compatibility binding lifecycle pin requires non-empty hash and kid".to_string(),
        ));
    }

    let dir = a2a_binding_pin_dir();
    let pin_file = dir.join(format!("{agent_key}.json"));
    with_a2a_pin_lock(&dir, agent_key, || {
        let next = A2aBindingLifecyclePin {
            binding_hash: binding_hash.to_string(),
            kid: kid.to_string(),
            issued_at: issued_at.to_string(),
        };
        if !pin_file.exists() {
            let bytes = serde_json::to_vec_pretty(&next)?;
            crate::secure_io::write_atomic_replace_no_symlink(&pin_file, &bytes, 0o600, false)
                .map_err(|error| JacsError::FileWriteFailed {
                    path: pin_file.to_string_lossy().into_owned(),
                    reason: error.to_string(),
                })?;
            info!(
                event = "a2a_binding_lifecycle_pinned",
                agent_id = agent_key,
                binding_hash,
                kid,
                issued_at,
                "pinned the first native-root-verified A2A compatibility binding"
            );
            return Ok(A2aBindingLifecycleOutcome::FirstUse);
        }

        let raw = crate::secure_io::read_to_string_no_follow(&pin_file).map_err(|error| {
            JacsError::FileReadFailed {
                path: pin_file.to_string_lossy().into_owned(),
                reason: error.to_string(),
            }
        })?;
        crate::schema::utils::check_document_size(&raw)?;
        let pinned: A2aBindingLifecyclePin = jacs_core::strict_json::deserialize_strict_json(&raw)
            .map_err(|error| {
                JacsError::TrustError(format!(
                    "A2A binding lifecycle pin '{}' is invalid: {error}",
                    pin_file.display()
                ))
            })?;
        let pinned_at =
            chrono::DateTime::parse_from_rfc3339(&pinned.issued_at).map_err(|error| {
                JacsError::TrustError(format!(
                    "A2A binding lifecycle pin '{}' has invalid issuedAt '{}': {error}",
                    pin_file.display(),
                    pinned.issued_at
                ))
            })?;

        if pinned.binding_hash == binding_hash && pinned.kid == kid {
            if pinned_at != presented_at {
                return Err(JacsError::TrustError(format!(
                    "A2A binding lifecycle pin integrity failure: hash/kid match but issuedAt changed from '{}' to '{}'",
                    pinned.issued_at, issued_at
                )));
            }
            return Ok(A2aBindingLifecycleOutcome::Match);
        }

        if presented_at > pinned_at {
            let bytes = serde_json::to_vec_pretty(&next)?;
            crate::secure_io::write_atomic_replace_no_symlink(&pin_file, &bytes, 0o600, false)
                .map_err(|error| JacsError::FileWriteFailed {
                    path: pin_file.to_string_lossy().into_owned(),
                    reason: error.to_string(),
                })?;
            info!(
                event = "a2a_binding_lifecycle_advanced",
                agent_id = agent_key,
                previous_binding_hash = %pinned.binding_hash,
                previous_kid = %pinned.kid,
                previous_issued_at = %pinned.issued_at,
                binding_hash,
                kid,
                issued_at,
                "advanced the A2A compatibility binding lifecycle pin"
            );
            Ok(A2aBindingLifecycleOutcome::Advanced)
        } else {
            warn!(
                event = "a2a_binding_rollback_rejected",
                agent_id = agent_key,
                pinned_binding_hash = %pinned.binding_hash,
                pinned_kid = %pinned.kid,
                pinned_issued_at = %pinned.issued_at,
                presented_binding_hash = binding_hash,
                presented_kid = kid,
                presented_issued_at = issued_at,
                "rejected an older or ambiguous A2A compatibility binding"
            );
            Err(JacsError::TrustError(format!(
                "A2A compatibility binding rollback rejected for '{agent_key}': presented binding '{binding_hash}' ({issued_at}) is not newer than pinned binding '{}' ({})",
                pinned.binding_hash, pinned.issued_at
            )))
        }
    })
}

/// Checks if an agent is in the trust store.
///
/// # Arguments
///
/// Trust an A2A Agent Card by adding it to the local trust store.
///
/// Unlike `trust_agent()`, this function does NOT require the agent document
/// to have a JACS signature. It stores the Agent Card JSON directly in the
/// trust store, keyed by `jacsId:jacsVersion` from the card's metadata.
///
/// # Arguments
///
/// * `agent_id` - The agent's trust store key (format: "id:version")
/// * `card_json` - The serialized Agent Card JSON
///
/// # Returns
///
/// The agent ID if successfully trusted.
pub fn trust_a2a_card(agent_id: &str, card_json: &str) -> Result<String, JacsError> {
    validate_agent_id_for_path(agent_id)?;
    with_identity_lock(agent_id, || {
        ensure_not_distrusted(agent_id)?;
        if read_trusted_agent_metadata(agent_id)?.is_some_and(|metadata| metadata.verified) {
            return Err(JacsError::TrustError(
                "An unverified A2A bookmark cannot replace a verified trust entry".into(),
            ));
        }

        // SECURITY WARNING: A2A Agent Cards are NOT cryptographically verified
        // by this function. Unlike trust_agent() / trust_agent_with_key(), which
        // verify the agent's self-signature before trusting, this function stores
        // the card as-is. Callers MUST NOT treat trust_a2a_card entries as
        // identity-verified — they are unverified bookmarks only.
        warn!(
            agent_id = %agent_id,
            "SECURITY: Trusting A2A card WITHOUT cryptographic verification. \
            This card has not been signature-checked. Do not treat this entry \
            as identity-verified. Use trust_agent_with_key() for verified trust."
        );

        let trust_dir = trust_store_dir();
        fs::create_dir_all(&trust_dir).map_err(|e| JacsError::DirectoryCreateFailed {
            path: trust_dir.to_string_lossy().to_string(),
            reason: e.to_string(),
        })?;

        // Save the agent card file
        let agent_file = trust_dir.join(format!("{}.json", agent_id));
        crate::secure_io::write_atomic_replace_no_symlink(
            &agent_file,
            card_json.as_bytes(),
            0o644,
            false,
        )
        .map_err(|e| JacsError::FileWriteFailed {
            path: agent_file.to_string_lossy().to_string(),
            reason: e.to_string(),
        })?;

        // Save metadata for quick lookups
        let trusted_agent = TrustedAgent {
            agent_id: agent_id.to_string(),
            name: None,
            public_key_pem: String::new(),
            public_key_hash: String::new(),
            trusted_at: time_utils::now_rfc3339(),
            verified: false,
        };

        let metadata_file = trust_dir.join(format!("{}.meta.json", agent_id));
        let metadata_json =
            serde_json::to_string_pretty(&trusted_agent).map_err(|e| JacsError::Internal {
                message: format!("Failed to serialize metadata: {}", e),
            })?;
        crate::secure_io::write_atomic_replace_no_symlink(
            &metadata_file,
            metadata_json.as_bytes(),
            0o644,
            false,
        )
        .map_err(|e| JacsError::Internal {
            message: format!("Failed to write metadata file: {}", e),
        })?;

        info!("Trusted A2A agent {} added to trust store", agent_id);
        Ok(agent_id.to_string())
    })
}

/// * `agent_id` - The ID of the agent to check
///
/// # Returns
///
/// `true` if the agent is trusted, `false` otherwise.
pub fn is_trusted(agent_id: &str) -> bool {
    get_trusted_agent(agent_id).is_ok()
}

/// Checks whether an agent has a verified trust entry.
pub fn is_verified_trusted(agent_id: &str) -> bool {
    is_trusted(agent_id)
}

fn read_trusted_agent_metadata(agent_id: &str) -> Result<Option<TrustedAgent>, JacsError> {
    ensure_not_distrusted(agent_id)?;
    let trust_dir = trust_store_dir();
    let metadata_file = trust_dir.join(format!("{}.meta.json", agent_id));

    validate_path_within_trust_dir(&metadata_file, &trust_dir)?;

    if !metadata_file.exists() {
        return Ok(None);
    }

    let metadata_json =
        crate::secure_io::read_to_string_no_follow(&metadata_file).map_err(|e| {
            JacsError::FileReadFailed {
                path: metadata_file.to_string_lossy().to_string(),
                reason: e.to_string(),
            }
        })?;

    crate::schema::utils::check_document_size(&metadata_json)?;
    let metadata = jacs_core::strict_json::deserialize_strict_json::<TrustedAgent>(&metadata_json)
        .map_err(|error| JacsError::DocumentMalformed {
            field: "trust_metadata".to_string(),
            reason: format!(
                "Failed to parse trust metadata '{}': {}",
                metadata_file.display(),
                error
            ),
        })?;

    if metadata.agent_id != agent_id {
        return Err(JacsError::TrustError(
            "Trust metadata identity does not match its lookup identity".into(),
        ));
    }
    let pin_file = identity_state_dir().join(format!("{}.pin", stable_identity(agent_id)));
    if metadata.verified && pin_file.exists() {
        let pinned = crate::secure_io::read_to_string_no_follow(&pin_file)
            .map_err(|error| JacsError::TrustError(error.to_string()))?;
        if pinned.trim() != metadata.public_key_hash {
            return Err(JacsError::TrustError(
                "Trust metadata key does not match its stable identity pin".into(),
            ));
        }
    }
    Ok(Some(metadata))
}

// =============================================================================
// Internal Helper Functions
// =============================================================================

/// Loads a public key from the trust store's key cache.
fn load_public_key_from_cache(public_key_hash: &str) -> Result<Vec<u8>, JacsError> {
    require_relative_path_safe(public_key_hash)?;

    let trust_dir = trust_store_dir();
    let keys_dir = trust_dir.join("keys");
    let key_file = keys_dir.join(format!("{}.pem", public_key_hash));

    if !key_file.exists() {
        return Err(JacsError::TrustError(format!(
            "Public key not found in trust store cache for hash '{}'. \
            To trust this agent, call trust_agent_with_key() and provide the agent's public key PEM. \
            Expected key at: {}",
            public_key_hash,
            key_file.to_string_lossy()
        )));
    }

    crate::secure_io::read_no_follow(&key_file).map_err(|e| JacsError::FileReadFailed {
        path: key_file.to_string_lossy().to_string(),
        reason: e.to_string(),
    })
}

/// Saves a public key to the trust store's key cache.
fn save_public_key_to_cache(
    public_key_hash: &str,
    public_key_bytes: &[u8],
    algorithm: Option<&str>,
) -> Result<(), JacsError> {
    require_relative_path_safe(public_key_hash)?;

    let trust_dir = trust_store_dir();
    let keys_dir = trust_dir.join("keys");

    fs::create_dir_all(&keys_dir).map_err(|e| JacsError::DirectoryCreateFailed {
        path: keys_dir.to_string_lossy().to_string(),
        reason: e.to_string(),
    })?;

    // Save the public key
    let key_file = keys_dir.join(format!("{}.pem", public_key_hash));
    crate::secure_io::write_atomic_replace_no_symlink(&key_file, public_key_bytes, 0o644, false)
        .map_err(|e| JacsError::FileWriteFailed {
            path: key_file.to_string_lossy().to_string(),
            reason: e.to_string(),
        })?;

    // Save the algorithm type if provided
    if let Some(algo) = algorithm {
        let algo_file = keys_dir.join(format!("{}.algo", public_key_hash));
        crate::secure_io::write_atomic_replace_no_symlink(
            &algo_file,
            algo.as_bytes(),
            0o644,
            false,
        )
        .map_err(|e| JacsError::FileWriteFailed {
            path: algo_file.to_string_lossy().to_string(),
            reason: e.to_string(),
        })?;
    }

    Ok(())
}

/// Validates a signature timestamp using centralized time utilities.
///
/// This is a thin wrapper around `time_utils::validate_signature_timestamp`
/// for use within this module.
fn validate_signature_timestamp(timestamp_str: &str) -> Result<(), JacsError> {
    time_utils::validate_signature_timestamp(timestamp_str)
}

/// Verifies an agent's self-signature.
///
/// This function extracts the signature from the agent document and verifies it
/// against the provided public key. It also validates the signature timestamp.
fn verify_agent_self_signature(
    agent_value: &Value,
    public_key_bytes: &[u8],
    algorithm: Option<&str>,
) -> Result<(), JacsError> {
    validate_agent_signature_identity(agent_value)?;
    // Extract and validate signature timestamp
    let signature_date = agent_value.get_path_str_required(&["jacsSignature", "date"])?;
    validate_signature_timestamp(&signature_date)?;
    let iat = agent_value
        .get_path(&["jacsSignature", "iat"])
        .and_then(Value::as_i64)
        .ok_or_else(|| JacsError::SignatureVerificationFailed {
            reason: "Missing or invalid jacsSignature.iat in agent signature.".to_string(),
        })?;
    let jti = agent_value
        .get_path_str(&["jacsSignature", "jti"])
        .ok_or_else(|| JacsError::SignatureVerificationFailed {
            reason: "Missing jacsSignature.jti in agent signature.".to_string(),
        })?;
    if jti.trim().is_empty() {
        return Err(JacsError::SignatureVerificationFailed {
            reason: "Invalid jacsSignature.jti: nonce cannot be empty.".to_string(),
        });
    }
    // Intentionally NO iat-skew check here. Agent self-signatures are
    // archival identity proofs, not freshness claims. See the note in
    // `agent::mod::validate_signature_temporal_claims` for the boundary
    // between document/identity verification (no time check) and HTTP
    // payload replay protection (handled in `crate::replay`).
    let _ = iat;

    // Extract signature components
    let signature_b64 = agent_value.get_path_str_required(&["jacsSignature", "signature"])?;
    let _fields = agent_value.get_path_array_required(&["jacsSignature", "fields"])?;
    let signature_fields = extract_signature_fields(agent_value, AGENT_SIGNATURE_FIELDNAME);

    // Determine the algorithm
    let algo = match algorithm {
        Some(a) => CryptoSigningAlgorithm::from_str(a).map_err(|_| {
            JacsError::SignatureVerificationFailed {
                reason: format!(
                    "Unknown signing algorithm '{}'. Supported algorithms are: \
                'ring-Ed25519', 'pq2025'. \
                The agent document may have been signed with an unsupported algorithm version.",
                    a
                ),
            }
        })?,
        None => {
            let allow_legacy_detection =
                crate::storage::jenv::get_env_var("JACS_ALLOW_LEGACY_ALGORITHM_DETECTION", false)
                    .ok()
                    .flatten()
                    .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
                    .unwrap_or(false);
            if !allow_legacy_detection {
                return Err(JacsError::SignatureVerificationFailed {
                    reason: "Signature missing signingAlgorithm field. \
                        Re-sign the agent document to include the signingAlgorithm field, or set \
                        JACS_ALLOW_LEGACY_ALGORITHM_DETECTION=true to verify legacy documents."
                        .to_string(),
                });
            }
            warn!(
                "SECURITY: signingAlgorithm not provided for agent self-signature verification. \
                Legacy auto-detection is enabled by JACS_ALLOW_LEGACY_ALGORITHM_DETECTION."
            );

            // Try to detect from the public key
            detect_algorithm_from_public_key(public_key_bytes).map_err(|e| {
                JacsError::SignatureVerificationFailed {
                    reason: format!(
                        "Could not detect signing algorithm from public key: {}. \
                        The agent document is missing the 'signingAlgorithm' field and \
                        automatic detection failed. Re-sign the agent document to include \
                        the signingAlgorithm field, or verify the public key format is correct.",
                        e
                    ),
                }
            })?
        }
    };

    let verify_with_payload = |payload: &str| -> Result<(), JacsError> {
        match algo {
            CryptoSigningAlgorithm::RingEd25519 => crate::crypt::ringwrapper::verify_string(
                public_key_bytes.to_vec(),
                payload,
                &signature_b64,
            ),
            CryptoSigningAlgorithm::Pq2025 => crate::crypt::pq2025::verify_string(
                public_key_bytes.to_vec(),
                payload,
                &signature_b64,
            ),
            CryptoSigningAlgorithm::CompositeMldsa87P384 => crate::crypt::composite::verify_string(
                public_key_bytes.to_vec(),
                payload,
                &signature_b64,
            ),
        }
    };

    let signature_content_version = agent_value
        .get_path(&["jacsSignature", SIGNATURE_CONTENT_VERSION_FIELDNAME])
        .and_then(Value::as_str);
    let canonical_payload = match signature_content_version {
        Some(SIGNATURE_CONTENT_VERSION_V2) => {
            let fields =
                signature_fields.ok_or_else(|| JacsError::SignatureVerificationFailed {
                    reason: "Missing jacsSignature.fields for v2 agent signature.".to_string(),
                })?;
            build_signature_content_v2(
                agent_value,
                fields,
                AGENT_SIGNATURE_FIELDNAME,
                &agent_value[AGENT_SIGNATURE_FIELDNAME],
            )?
        }
        Some(other) => {
            return Err(JacsError::SignatureVerificationFailed {
                reason: format!("Unsupported signature content version '{}'.", other),
            });
        }
        None => {
            if !legacy_signature_content_allowed() {
                return Err(legacy_signature_refusal(AGENT_SIGNATURE_FIELDNAME));
            }
            warn!(
                event = "legacy_agent_signature_content_verified",
                "Verifying explicitly enabled legacy v1 agent signature content without \
                 authenticated metadata"
            );
            let (payload, _) = build_signature_content(
                agent_value,
                signature_fields.clone(),
                AGENT_SIGNATURE_FIELDNAME,
                SignatureContentMode::CanonicalV2,
            )?;
            payload
        }
    };

    verify_with_payload(&canonical_payload).map_err(|e| {
        JacsError::SignatureVerificationFailed {
            reason: format!(
                "Cryptographic signature verification failed using {} algorithm: {}. \
            This typically means: (1) the agent document was modified after signing, \
            (2) the wrong public key is being used, or (3) the signature is corrupted. \
            Verify the agent document integrity and ensure the correct public key is provided.",
                algo, e
            ),
        }
    })?;

    info!("Agent self-signature verified successfully");
    Ok(())
}

fn validate_agent_signature_identity(agent_value: &Value) -> Result<(), JacsError> {
    let document_id = agent_value.get_str_required("jacsId")?;
    let document_version = agent_value.get_str_required("jacsVersion")?;
    let identity = stable_identity(&document_id);
    let signature_id = agent_value.get_path_str_required(&["jacsSignature", "agentID"])?;
    let signature_version =
        agent_value.get_path_str_required(&["jacsSignature", "agentVersion"])?;
    if signature_id != identity
        || signature_version != document_version
        || document_id
            .split_once(':')
            .is_some_and(|(_, version)| version != document_version)
    {
        warn!(
            event = "trust_self_signature_identity_mismatch",
            agent_id = identity,
            "agent self-signature identity or version differs from its document"
        );
        return Err(JacsError::SignatureVerificationFailed {
            reason: "Agent self-signature identity and version must match jacsId and jacsVersion"
                .into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time_utils::{now_rfc3339, now_utc};
    use serial_test::serial;
    use std::env;
    use tempfile::TempDir;

    const LEGACY_TRUST_METADATA_WITHOUT_VERIFIED: &str = r#"{
        "agent_id":"550e8400-e29b-41d4-a716-446655440000:550e8400-e29b-41d4-a716-446655440001",
        "name":"legacy entry",
        "public_key_pem":"public-key",
        "public_key_hash":"hash",
        "trusted_at":"2026-07-10T00:00:00Z"
    }"#;

    #[test]
    fn self_signature_identity_fields_must_match_the_document() {
        let mut document = serde_json::json!({
            "jacsId": "550e8400-e29b-41d4-a716-446655440000",
            "jacsVersion": "550e8400-e29b-41d4-a716-446655440001",
            "jacsSignature": {
                "agentID": "550e8400-e29b-41d4-a716-446655440000",
                "agentVersion": "550e8400-e29b-41d4-a716-446655440001"
            }
        });
        validate_agent_signature_identity(&document).expect("matching identity and version");
        document["jacsSignature"]["agentVersion"] =
            serde_json::json!("550e8400-e29b-41d4-a716-446655440002");
        assert!(validate_agent_signature_identity(&document).is_err());
        document["jacsSignature"]["agentVersion"] = document["jacsVersion"].clone();
        document["jacsSignature"]["agentID"] =
            serde_json::json!("550e8400-e29b-41d4-a716-446655440002");
        assert!(validate_agent_signature_identity(&document).is_err());
    }

    #[test]
    #[serial(home_env)]
    fn explicit_enrollment_is_idempotent_and_distrust_blocks_cached_refresh() {
        let _temp = setup_test_trust_dir();
        let (agent, _) =
            crate::simple::SimpleAgent::ephemeral(Some("ring-Ed25519")).expect("create identity");
        let document = agent.export_agent().expect("export identity");
        let pem = agent.get_public_key_pem().expect("export public key");
        let agent_id = trust_agent_with_key(&document, Some(&pem)).expect("explicit enrollment");
        assert_eq!(
            trust_agent(&document).expect("refresh same identity"),
            agent_id
        );
        assert!(is_trusted(&agent_id));
        get_trusted_public_key(&agent_id).expect("trusted key is available");
        assert!(
            trust_a2a_card(&agent_id, "{}").is_err(),
            "bookmark cannot overwrite verified enrollment"
        );

        untrust_agent(&agent_id).expect("persist local distrust");
        assert!(!is_trusted(&agent_id));
        assert!(list_trusted_agents().expect("list trust").is_empty());
        assert!(get_trusted_agent(&agent_id).is_err());
        assert!(trust_agent(&document).is_err());
        assert!(trust_agent_with_key(&document, Some(&pem)).is_err());
        let next_version = format!(
            "{}:550e8400-e29b-41d4-a716-446655440099",
            stable_identity(&agent_id)
        );
        assert!(pin_a2a_key(&next_version, "candidate-key").is_err());
        assert!(trust_a2a_card(&next_version, "{}").is_err());
        assert!(
            trust_store_dir().join(format!("{agent_id}.json")).exists(),
            "historical evidence is retained"
        );
    }

    #[test]
    #[serial(home_env)]
    fn stable_identity_pin_rejects_key_changes_across_versions() {
        let _temp = setup_test_trust_dir();
        let first = "550e8400-e29b-41d4-a716-446655440000:550e8400-e29b-41d4-a716-446655440001";
        let second = "550e8400-e29b-41d4-a716-446655440000:550e8400-e29b-41d4-a716-446655440002";
        with_identity_lock(first, || pin_identity_key(first, "first-key"))
            .expect("first stable pin");
        with_identity_lock(second, || pin_identity_key(second, "first-key"))
            .expect("same key in next version");
        assert!(with_identity_lock(second, || pin_identity_key(second, "different-key")).is_err());
        with_identity_lock(first, || pin_identity_key(first, "first-key"))
            .expect("original pin retained");
    }

    #[test]
    #[serial(home_env)]
    fn cached_key_alone_does_not_establish_first_enrollment() {
        let _temp = setup_test_trust_dir();
        let (agent, _) =
            crate::simple::SimpleAgent::ephemeral(Some("ring-Ed25519")).expect("create identity");
        let key = agent.get_public_key().expect("public key");
        save_public_key_to_cache(&hash_public_key(&key), &key, Some("ring-Ed25519"))
            .expect("cache candidate");
        assert!(trust_agent(&agent.export_agent().expect("export identity")).is_err());
    }

    #[test]
    #[serial(home_env)]
    fn document_verification_captures_explicit_enrollment_and_respects_distrust() {
        let _temp = setup_test_trust_dir();
        let (agent, _) = crate::simple::SimpleAgent::ephemeral(Some("ring-Ed25519")).unwrap();
        let signed = agent
            .sign_message(&serde_json::json!({"message": "ordinary document"}))
            .unwrap();
        let public_key = agent.get_public_key().unwrap();
        let value = jacs_core::strict_json::parse_strict_json(&signed.raw).unwrap();
        assert_eq!(
            verify_document_identity_binding(&value).unwrap(),
            IdentityBindingStatus::Unavailable
        );
        assert!(
            !identity_state_dir().exists(),
            "inspection must not create enrollment state"
        );
        let unbound = agent.verify(&signed.raw).unwrap();
        assert!(unbound.valid);
        assert_eq!(
            unbound.identity_binding_status,
            IdentityBindingStatus::Unavailable
        );

        let enrolled_id = trust_agent_with_key(
            &agent.export_agent().unwrap(),
            Some(&agent.get_public_key_pem().unwrap()),
        )
        .unwrap();
        let bound = agent
            .verify_with_key(&signed.raw, public_key.clone())
            .unwrap();
        assert!(bound.valid);
        assert_eq!(
            bound.identity_binding_status,
            IdentityBindingStatus::LocallyEnrolled
        );
        let serialized = serde_json::to_value(&bound).unwrap();
        assert_eq!(serialized["identity_bound"], true);
        assert_eq!(serialized["policy_accepted"], false);

        untrust_agent(&enrolled_id).unwrap();
        assert!(verify_document_identity_binding(&value).is_err());
        assert!(
            agent
                .verify_with_key(&signed.raw, public_key.clone())
                .map(|result| !result.valid)
                .unwrap_or(true)
        );
        // Explicit public-key-only inspection remains available and makes no
        // local trust or identity claim, even for historical distrusted data.
        let integrity = crate::verification::NonSigningVerifier::new()
            .unwrap()
            .verify_with_key(&signed.raw, &public_key, "ed25519", None)
            .unwrap();
        assert!(integrity.integrity_valid);
        assert!(!integrity.identity_bound);
    }

    #[test]
    #[serial(home_env)]
    fn enrolled_key_accepts_signed_raw_v2_reference_without_migrating_pin() {
        use crate::crypt::KeyManager;
        let _temp = setup_test_trust_dir();
        let (agent, _) = crate::simple::SimpleAgent::ephemeral(Some("pq2025")).unwrap();
        let key = agent.get_public_key().unwrap();
        let legacy_hash = hash_public_key(&key);
        let raw_hash = jacs_core::verify::sha256_hex(&key);
        assert_ne!(legacy_hash, raw_hash);
        let enrolled_id = trust_agent_with_key(
            &agent.export_agent().unwrap(),
            Some(&agent.get_public_key_pem().unwrap()),
        )
        .unwrap();
        let pin_file = identity_state_dir().join(format!("{}.pin", stable_identity(&enrolled_id)));
        let metadata_file = trust_store_dir().join(format!("{enrolled_id}.meta.json"));
        let enrollment_file = trust_store_dir().join(format!("{enrolled_id}.json"));
        let original_pin = fs::read(&pin_file).unwrap();
        let original_metadata = fs::read(&metadata_file).unwrap();
        let original_enrollment = fs::read(&enrollment_file).unwrap();
        let signed = agent
            .sign_message(&serde_json::json!({"message": "portable raw reference"}))
            .unwrap();
        let mut document = jacs_core::strict_json::parse_strict_json(&signed.raw).unwrap();
        let resign = |document: &mut Value| {
            let fields = extract_signature_fields(document, AGENT_SIGNATURE_FIELDNAME)
                .expect("signed document field list");
            let input = build_signature_content_v2(
                document,
                fields,
                AGENT_SIGNATURE_FIELDNAME,
                &document[AGENT_SIGNATURE_FIELDNAME],
            )
            .unwrap();
            let signature = agent.agent.lock().unwrap().sign_string(&input).unwrap();
            document[AGENT_SIGNATURE_FIELDNAME]["signature"] = serde_json::json!(signature);
        };
        document[AGENT_SIGNATURE_FIELDNAME]["publicKeyHash"] = serde_json::json!(raw_hash);
        // Merely replacing a signed fingerprint must still fail.
        assert!(verify_document_identity_binding(&document).is_err());
        resign(&mut document);
        assert_eq!(
            verify_document_identity_binding(&document).unwrap(),
            IdentityBindingStatus::LocallyEnrolled
        );

        let mut unknown_version = document.clone();
        unknown_version[AGENT_SIGNATURE_FIELDNAME]["agentVersion"] =
            serde_json::json!(uuid::Uuid::new_v4().to_string());
        resign(&mut unknown_version);
        assert!(verify_document_identity_binding(&unknown_version).is_err());
        let mut wrong_hash = document.clone();
        wrong_hash[AGENT_SIGNATURE_FIELDNAME]["publicKeyHash"] = serde_json::json!("00".repeat(32));
        resign(&mut wrong_hash);
        assert!(verify_document_identity_binding(&wrong_hash).is_err());

        // A bookmark cannot authorize the alias even when its bytes agree.
        let mut metadata: Value = serde_json::from_slice(&original_metadata).unwrap();
        metadata["verified"] = serde_json::json!(false);
        crate::secure_io::write_atomic_replace_no_symlink(
            &metadata_file,
            &serde_json::to_vec(&metadata).unwrap(),
            0o600,
            false,
        )
        .unwrap();
        assert!(verify_document_identity_binding(&document).is_err());
        crate::secure_io::write_atomic_replace_no_symlink(
            &metadata_file,
            &original_metadata,
            0o600,
            false,
        )
        .unwrap();

        // The retained enrollment self-signature is checked on every alias use.
        let mut enrollment: Value = serde_json::from_slice(&original_enrollment).unwrap();
        enrollment[AGENT_SIGNATURE_FIELDNAME]["signature"] = serde_json::json!("AA==");
        crate::secure_io::write_atomic_replace_no_symlink(
            &enrollment_file,
            &serde_json::to_vec(&enrollment).unwrap(),
            0o600,
            false,
        )
        .unwrap();
        assert!(verify_document_identity_binding(&document).is_err());
        crate::secure_io::write_atomic_replace_no_symlink(
            &enrollment_file,
            &original_enrollment,
            0o600,
            false,
        )
        .unwrap();
        assert_eq!(
            verify_document_identity_binding(&document).unwrap(),
            IdentityBindingStatus::LocallyEnrolled
        );
        assert_eq!(fs::read(&pin_file).unwrap(), original_pin);
        assert_eq!(fs::read(&metadata_file).unwrap(), original_metadata);
        assert_eq!(fs::read(&enrollment_file).unwrap(), original_enrollment);
        untrust_agent(&enrolled_id).unwrap();
        assert!(verify_document_identity_binding(&document).is_err());
    }

    #[test]
    #[serial(home_env)]
    fn enrolled_binding_rechecks_cached_public_key_bytes() {
        let _temp = setup_test_trust_dir();
        let (agent, _) = crate::simple::SimpleAgent::ephemeral(Some("ring-Ed25519")).unwrap();
        let (other, _) = crate::simple::SimpleAgent::ephemeral(Some("ring-Ed25519")).unwrap();
        let signed = agent
            .sign_message(&serde_json::json!({"message": "key cache consistency"}))
            .unwrap();
        let value = jacs_core::strict_json::parse_strict_json(&signed.raw).unwrap();
        trust_agent_with_key(
            &agent.export_agent().unwrap(),
            Some(&agent.get_public_key_pem().unwrap()),
        )
        .unwrap();
        let expected_hash = hash_public_key(agent.get_public_key().unwrap());
        let key_file = trust_store_dir()
            .join("keys")
            .join(format!("{expected_hash}.pem"));
        crate::secure_io::write_atomic_replace_no_symlink(
            &key_file,
            &other.get_public_key().unwrap(),
            0o600,
            false,
        )
        .unwrap();
        assert!(verify_document_identity_binding(&value).is_err());
        assert!(
            agent
                .verify(&signed.raw)
                .map(|result| !result.valid)
                .unwrap_or(true)
        );
    }

    #[test]
    fn missing_trust_verification_marker_fails_closed() {
        let metadata: TrustedAgent =
            jacs_core::strict_json::deserialize_strict_json(LEGACY_TRUST_METADATA_WITHOUT_VERIFIED)
                .expect("legacy metadata remains readable for explicit re-trust migration");
        assert!(
            !metadata.verified,
            "missing verified must never elevate a legacy/bookmark entry"
        );
    }

    #[test]
    fn trust_metadata_rejects_duplicate_or_unknown_fields() {
        let duplicate = LEGACY_TRUST_METADATA_WITHOUT_VERIFIED.replace(
            "\"trusted_at\":\"2026-07-10T00:00:00Z\"",
            "\"verified\":false,\"verified\":true,\"trusted_at\":\"2026-07-10T00:00:00Z\"",
        );
        assert!(
            jacs_core::strict_json::deserialize_strict_json::<TrustedAgent>(&duplicate).is_err()
        );

        let unknown = LEGACY_TRUST_METADATA_WITHOUT_VERIFIED.replace(
            "\"trusted_at\":\"2026-07-10T00:00:00Z\"",
            "\"trusted_at\":\"2026-07-10T00:00:00Z\",\"verifiedByAttacker\":true",
        );
        assert!(jacs_core::strict_json::deserialize_strict_json::<TrustedAgent>(&unknown).is_err());
    }

    /// RAII guard for test isolation that ensures HOME is restored even on panic.
    ///
    /// This struct:
    /// - Saves the original HOME environment variable
    /// - Creates a temporary directory and sets HOME to point to it
    /// - On drop (including panic unwinding): restores the original HOME
    /// - The TempDir is automatically cleaned up when dropped
    struct TrustTestGuard {
        _temp_dir: TempDir,
        original_home: Option<String>,
        original_trust_store_dir: Option<String>,
    }

    impl TrustTestGuard {
        /// Creates a new test guard that sets up an isolated trust store environment.
        ///
        /// # Panics
        ///
        /// Panics if the temporary directory cannot be created.
        fn new() -> Self {
            // Save original HOME before modifying
            let original_home = env::var("HOME").ok();
            let original_trust_store_dir = env::var("JACS_TRUST_STORE_DIR").ok();

            let temp_dir = TempDir::new().expect("Failed to create temp directory for test");
            let temp_home = temp_dir
                .path()
                .canonicalize()
                .expect("Failed to canonicalize temporary HOME for test");

            // SAFETY: `env::set_var` is unsafe in Rust 2024+ due to potential data races when
            // other threads read environment variables concurrently. This is safe here because:
            // 1. This function is only called from #[serial(home_env)] tests which run single-threaded
            // 2. No other threads are spawned before this call completes
            // 3. The HOME variable is read only after this setup completes
            // 4. The TempDir lifetime ensures the path remains valid for the test duration
            // If these invariants are violated (e.g., parallel test execution), undefined
            // behavior could occur from concurrent env access.
            unsafe {
                env::set_var("HOME", temp_home.to_str().unwrap());
                env::remove_var("JACS_TRUST_STORE_DIR");
            }

            Self {
                _temp_dir: temp_dir,
                original_home,
                original_trust_store_dir,
            }
        }
    }

    impl Drop for TrustTestGuard {
        fn drop(&mut self) {
            // Restore original HOME even during panic unwinding.
            // SAFETY: Same rationale as in new() - tests are #[serial(home_env)] so no concurrent access.
            unsafe {
                match &self.original_home {
                    Some(home) => env::set_var("HOME", home),
                    None => env::remove_var("HOME"),
                }
                match &self.original_trust_store_dir {
                    Some(dir) => env::set_var("JACS_TRUST_STORE_DIR", dir),
                    None => env::remove_var("JACS_TRUST_STORE_DIR"),
                }
            }
        }
    }

    /// Sets up an isolated trust store environment for testing.
    ///
    /// Returns a guard that must be kept alive for the duration of the test.
    /// When the guard is dropped (including on panic), the original HOME
    /// environment variable is restored.
    fn setup_test_trust_dir() -> TrustTestGuard {
        TrustTestGuard::new()
    }

    #[test]
    #[serial(home_env)]
    fn concurrent_a2a_tofu_first_use_allows_only_one_differing_key() {
        let _temp = setup_test_trust_dir();
        let agent_key = "550e8400-e29b-41d4-a716-446655440070:550e8400-e29b-41d4-a716-446655440071";
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let attempt = |key_hash: &'static str, barrier: std::sync::Arc<std::sync::Barrier>| {
            std::thread::spawn(move || {
                barrier.wait();
                pin_a2a_key(agent_key, key_hash)
            })
        };
        let first = attempt("key-hash-one", barrier.clone());
        let second = attempt("key-hash-two", barrier);
        let outcomes = [
            first.join().expect("first pin thread").expect("first pin"),
            second
                .join()
                .expect("second pin thread")
                .expect("second pin"),
        ];

        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, A2aPinOutcome::FirstUse))
                .count(),
            1,
            "exactly one concurrent differing key may win first use: {outcomes:?}"
        );
        let winner = outcomes
            .iter()
            .find_map(|outcome| match outcome {
                A2aPinOutcome::Mismatch { pinned } => Some(pinned.as_str()),
                _ => None,
            })
            .expect("the losing attempt reports the durable winner");
        assert!(matches!(
            pin_a2a_key(agent_key, winner).expect("winner remains pinned"),
            A2aPinOutcome::Match
        ));
    }

    #[test]
    #[cfg(unix)]
    #[serial(home_env)]
    fn a2a_pin_lock_rejects_symlink_and_hardlink_targets_without_touching_them() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        let _temp = setup_test_trust_dir();
        let pin_dir = a2a_pin_dir();
        fs::create_dir_all(&pin_dir).expect("create A2A pin directory");

        let symlink_agent =
            "550e8400-e29b-41d4-a716-446655440074:550e8400-e29b-41d4-a716-446655440075";
        let symlink_target = pin_dir.join("symlink-sensitive-target");
        fs::write(&symlink_target, b"symlink target must remain unchanged")
            .expect("write symlink target");
        fs::set_permissions(&symlink_target, fs::Permissions::from_mode(0o640))
            .expect("set symlink target mode");
        let symlink_lock = pin_dir.join(format!(".{symlink_agent}.lock"));
        symlink(&symlink_target, &symlink_lock).expect("install malicious lock symlink");

        assert!(
            pin_a2a_key(symlink_agent, "attacker-key").is_err(),
            "A2A pinning must reject a symlink lock path"
        );
        assert_eq!(
            fs::read(&symlink_target).expect("read symlink target"),
            b"symlink target must remain unchanged"
        );
        assert_eq!(
            fs::metadata(&symlink_target)
                .expect("symlink target metadata")
                .mode()
                & 0o777,
            0o640,
            "the rejected lock must not chmod its symlink target"
        );

        let hardlink_agent =
            "550e8400-e29b-41d4-a716-446655440076:550e8400-e29b-41d4-a716-446655440077";
        let hardlink_target = pin_dir.join("hardlink-sensitive-target");
        fs::write(&hardlink_target, b"hardlink target must remain unchanged")
            .expect("write hardlink target");
        fs::set_permissions(&hardlink_target, fs::Permissions::from_mode(0o640))
            .expect("set hardlink target mode");
        let hardlink_lock = pin_dir.join(format!(".{hardlink_agent}.lock"));
        fs::hard_link(&hardlink_target, &hardlink_lock).expect("install malicious lock hardlink");
        assert_eq!(
            fs::metadata(&hardlink_target)
                .expect("hardlink target metadata")
                .nlink(),
            2
        );

        assert!(
            pin_a2a_key(hardlink_agent, "attacker-key").is_err(),
            "A2A pinning must reject a multiply-linked lock inode"
        );
        assert_eq!(
            fs::read(&hardlink_target).expect("read hardlink target"),
            b"hardlink target must remain unchanged"
        );
        assert_eq!(
            fs::metadata(&hardlink_target)
                .expect("hardlink target metadata")
                .mode()
                & 0o777,
            0o640,
            "the rejected lock must not chmod its hardlink target"
        );
    }

    #[test]
    #[cfg(feature = "a2a")]
    #[serial(home_env)]
    fn concurrent_a2a_binding_pin_updates_never_roll_back() {
        let _temp = setup_test_trust_dir();
        let agent_key = "550e8400-e29b-41d4-a716-446655440072:550e8400-e29b-41d4-a716-446655440073";
        enforce_a2a_binding_lifecycle(agent_key, "binding-old", "kid-old", "2026-07-10T10:00:00Z")
            .expect("pin initial binding");

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let advance = |binding_hash: &'static str,
                       kid: &'static str,
                       issued_at: &'static str,
                       barrier: std::sync::Arc<std::sync::Barrier>| {
            std::thread::spawn(move || {
                barrier.wait();
                enforce_a2a_binding_lifecycle(agent_key, binding_hash, kid, issued_at)
            })
        };
        let middle = advance(
            "binding-middle",
            "kid-middle",
            "2026-07-10T11:00:00Z",
            barrier.clone(),
        );
        let newest = advance(
            "binding-newest",
            "kid-newest",
            "2026-07-10T12:00:00Z",
            barrier,
        );
        let _ = middle.join().expect("middle update thread");
        newest
            .join()
            .expect("newest update thread")
            .expect("newest binding must win or remain current");

        assert!(
            enforce_a2a_binding_lifecycle(
                agent_key,
                "binding-middle",
                "kid-middle",
                "2026-07-10T11:00:00Z",
            )
            .is_err(),
            "a concurrent older update must never roll the lifecycle pin back"
        );
        assert!(matches!(
            enforce_a2a_binding_lifecycle(
                agent_key,
                "binding-newest",
                "kid-newest",
                "2026-07-10T12:00:00Z",
            )
            .expect("newest binding remains current"),
            A2aBindingLifecycleOutcome::Match
        ));
    }

    // ==================== Timestamp Validation Tests ====================

    #[test]
    fn test_valid_recent_timestamp() {
        // A timestamp from just now should be valid
        let now = now_rfc3339();
        let result = validate_signature_timestamp(&now);
        assert!(
            result.is_ok(),
            "Recent timestamp should be valid: {:?}",
            result
        );
    }

    #[test]
    fn test_valid_past_timestamp() {
        // A timestamp from 1 hour ago should be valid (within 90-day default expiry)
        let past = (now_utc() - chrono::Duration::hours(1)).to_rfc3339();
        let result = validate_signature_timestamp(&past);
        assert!(
            result.is_ok(),
            "Past timestamp within expiry should be valid: {:?}",
            result
        );
    }

    #[test]
    #[serial(home_env)]
    fn test_valid_old_timestamp() {
        // A timestamp from a year ago should be valid by default (no expiration)
        // JACS documents are designed to be idempotent and eternal
        let old = (now_utc() - chrono::Duration::days(365)).to_rfc3339();
        let result = validate_signature_timestamp(&old);
        assert!(
            result.is_ok(),
            "Old timestamp should be valid by default (no expiration): {:?}",
            result
        );
    }

    #[test]
    fn test_timestamp_slight_future_allowed() {
        // A timestamp a few seconds in the future should be allowed (clock drift)
        let slight_future = (now_utc() + chrono::Duration::seconds(30)).to_rfc3339();
        let result = validate_signature_timestamp(&slight_future);
        assert!(
            result.is_ok(),
            "Slight future timestamp should be allowed for clock drift: {:?}",
            result
        );
    }

    #[test]
    fn test_timestamp_far_future_rejected() {
        // A timestamp 10 minutes in the future should be rejected
        let far_future = (now_utc() + chrono::Duration::minutes(10)).to_rfc3339();
        let result = validate_signature_timestamp(&far_future);
        assert!(result.is_err(), "Far future timestamp should be rejected");
        if let Err(JacsError::SignatureVerificationFailed { reason }) = result {
            assert!(
                reason.contains("future"),
                "Error should mention future timestamp: {}",
                reason
            );
        } else {
            panic!("Expected SignatureVerificationFailed error");
        }
    }

    #[test]
    fn test_timestamp_invalid_format_rejected() {
        // Invalid timestamp formats should be rejected
        let invalid_timestamps = [
            "not-a-timestamp",
            "2024-13-01T00:00:00Z", // Invalid month
            "2024-01-32T00:00:00Z", // Invalid day
            "01/01/2024",           // Wrong format
            "",                     // Empty
        ];

        for invalid in invalid_timestamps {
            let result = validate_signature_timestamp(invalid);
            assert!(
                result.is_err(),
                "Invalid timestamp '{}' should be rejected",
                invalid
            );
            if let Err(JacsError::SignatureVerificationFailed { reason }) = result {
                assert!(
                    reason.contains("Invalid") || reason.contains("format"),
                    "Error should mention invalid format for '{}': {}",
                    invalid,
                    reason
                );
            }
        }
    }

    #[test]
    fn test_timestamp_various_valid_formats() {
        // Various valid RFC 3339 formats should work
        let now = now_utc();
        let valid_timestamps = [
            (now - chrono::Duration::hours(1)).to_rfc3339(),
            (now - chrono::Duration::days(1)).to_rfc3339(),
            (now - chrono::Duration::days(30)).to_rfc3339(),
        ];

        for valid in &valid_timestamps {
            let result = validate_signature_timestamp(valid);
            assert!(
                result.is_ok(),
                "Valid timestamp format '{}' should be accepted: {:?}",
                valid,
                result
            );
        }
    }

    // ==================== Trust Store Tests ====================

    #[test]
    #[serial(home_env)]
    fn test_list_empty_trust_store() {
        let _temp = setup_test_trust_dir();
        let agents = list_trusted_agents().unwrap();
        assert!(agents.is_empty());
    }

    #[test]
    #[serial(home_env)]
    fn test_is_trusted_unknown() {
        let _temp = setup_test_trust_dir();
        assert!(!is_trusted("unknown-agent-id"));
    }

    #[test]
    #[serial(home_env)]
    fn test_trust_agent_rejects_missing_signature() {
        let _temp = setup_test_trust_dir();

        // Agent without jacsSignature should fail
        let agent_json = r#"{
            "jacsId": "550e8400-e29b-41d4-a716-446655440000:550e8400-e29b-41d4-a716-446655440001",
            "name": "Test Agent"
        }"#;

        let result = trust_agent(agent_json);
        assert!(result.is_err());
        match result {
            Err(JacsError::DocumentMalformed { field, .. }) => {
                assert!(field.contains("publicKeyHash"));
            }
            _ => panic!("Expected DocumentMalformed error, got: {:?}", result),
        }
    }

    #[test]
    #[serial(home_env)]
    fn test_trust_agent_rejects_invalid_public_key_hash() {
        let _temp = setup_test_trust_dir();

        // Agent with signature but wrong public key hash
        let agent_json = r#"{
            "jacsId": "550e8400-e29b-41d4-a716-446655440000:550e8400-e29b-41d4-a716-446655440001",
            "name": "Test Agent",
            "jacsSignature": {
                "agentID": "test-agent-id",
                "agentVersion": "v1",
                "date": "2024-01-01T00:00:00Z",
                "signature": "dGVzdHNpZw==",
                "publicKeyHash": "wrong-hash",
                "signingAlgorithm": "ring-Ed25519",
                "fields": ["name"]
            }
        }"#;

        // This should fail because no public key exists for "wrong-hash"
        let result = trust_agent(agent_json);
        assert!(result.is_err());
    }

    #[test]
    #[serial(home_env)]
    fn test_trust_agent_accepts_split_jacs_id_and_version() {
        let _temp = setup_test_trust_dir();

        // Canonical agent docs use separate jacsId + jacsVersion fields.
        // This should pass ID parsing and fail later on missing key material.
        let agent_json = r#"{
            "jacsId": "550e8400-e29b-41d4-a716-446655440000",
            "jacsVersion": "550e8400-e29b-41d4-a716-446655440001",
            "name": "Split ID Agent",
            "jacsSignature": {
                "agentID": "test-agent-id",
                "agentVersion": "v1",
                "date": "2024-01-01T00:00:00Z",
                "signature": "dGVzdHNpZw==",
                "publicKeyHash": "missing-hash",
                "signingAlgorithm": "ring-Ed25519",
                "fields": ["name"]
            }
        }"#;

        let result = trust_agent(agent_json);
        assert!(result.is_err());
        if let Err(JacsError::ValidationError(msg)) = &result {
            assert!(
                !msg.contains("UUID:VERSION_UUID"),
                "split jacsId+jacsVersion should not fail ID format validation: {}",
                msg
            );
        }
    }

    #[test]
    #[serial(home_env)]
    fn test_save_and_load_public_key_cache() {
        let _temp = setup_test_trust_dir();

        let test_key = b"test-public-key-content";
        let hash = "test-hash-123";

        // Save the key
        let save_result = save_public_key_to_cache(hash, test_key, Some("ring-Ed25519"));
        assert!(save_result.is_ok());

        // Load it back
        let load_result = load_public_key_from_cache(hash);
        assert!(load_result.is_ok());
        assert_eq!(load_result.unwrap(), test_key);
    }

    #[test]
    #[serial(home_env)]
    fn test_load_missing_public_key_cache() {
        let _temp = setup_test_trust_dir();

        let result = load_public_key_from_cache("nonexistent-hash");
        assert!(result.is_err());
        match result {
            Err(JacsError::TrustError(msg)) => {
                assert!(
                    msg.contains("nonexistent-hash"),
                    "Error should contain the hash"
                );
                assert!(
                    msg.contains("trust_agent_with_key"),
                    "Error should suggest trust_agent_with_key"
                );
            }
            _ => panic!("Expected TrustError error"),
        }
    }

    /// Document-controlled publicKeyHash with path traversal must be rejected when resolving key from cache (verification/trust path).
    #[test]
    #[serial(home_env)]
    fn test_load_public_key_from_cache_rejects_path_traversal_hash() {
        let _temp = setup_test_trust_dir();
        let result = load_public_key_from_cache("public_keys/../etc/passwd");
        assert!(
            result.is_err(),
            "path traversal in publicKeyHash should be rejected"
        );
        assert!(
            matches!(result, Err(JacsError::ValidationError(_))),
            "expected ValidationError, got {:?}",
            result
        );
    }

    // ==================== Additional Negative Tests for Security ====================

    #[test]
    fn test_timestamp_empty_string_rejected() {
        let result = validate_signature_timestamp("");
        assert!(result.is_err(), "Empty timestamp should be rejected");
        if let Err(JacsError::SignatureVerificationFailed { reason }) = result {
            assert!(
                reason.contains("Invalid") || reason.contains("format"),
                "Error should mention invalid format: {}",
                reason
            );
        }
    }

    #[test]
    fn test_timestamp_whitespace_only_rejected() {
        let whitespace_timestamps = ["   ", "\t\t", "\n\n", "  \t\n  "];
        for ts in whitespace_timestamps {
            let result = validate_signature_timestamp(ts);
            assert!(
                result.is_err(),
                "Whitespace-only timestamp '{}' should be rejected",
                ts.escape_debug()
            );
        }
    }

    #[test]
    fn test_timestamp_extremely_far_future_rejected() {
        // Year 3000 - definitely too far in the future
        let far_future = "3000-01-01T00:00:00Z";
        let result = validate_signature_timestamp(far_future);
        assert!(
            result.is_err(),
            "Extremely far future timestamp should be rejected"
        );
    }

    #[test]
    fn test_timestamp_truly_invalid_formats_rejected() {
        // Formats that are definitely invalid for RFC 3339
        let invalid_timestamps = [
            "2024/01/01T00:00:00Z", // Wrong date separator
            "Jan 01, 2024",         // Human readable format
            "1704067200",           // Unix timestamp
            "2024-W01",             // ISO week format
        ];

        for ts in invalid_timestamps {
            let result = validate_signature_timestamp(ts);
            assert!(
                result.is_err(),
                "Invalid timestamp format '{}' should be rejected",
                ts
            );
        }
    }

    #[test]
    fn test_timestamp_with_injection_attempt() {
        // Timestamps with potential injection characters
        let injection_attempts = [
            "2024-01-01T00:00:00Z; DROP TABLE users;",
            "2024-01-01T00:00:00Z<script>",
            "2024-01-01T00:00:00Z\x00null",
            "2024-01-01T00:00:00Z' OR '1'='1",
        ];

        for ts in injection_attempts {
            let result = validate_signature_timestamp(ts);
            assert!(
                result.is_err(),
                "Timestamp with injection attempt '{}' should be rejected",
                ts.escape_debug()
            );
        }
    }

    #[test]
    #[serial(home_env)]
    fn test_timestamp_unix_epoch_valid_by_default() {
        // Unix epoch (1970-01-01) should be valid by default (no expiration)
        // JACS documents are eternal
        let epoch = "1970-01-01T00:00:00Z";
        let result = validate_signature_timestamp(epoch);
        assert!(
            result.is_ok(),
            "Unix epoch should be valid by default (no expiration): {:?}",
            result
        );
    }

    #[test]
    fn test_timestamp_y2k38_boundary() {
        // Test around the Y2K38 boundary (2038-01-19)
        let y2k38 = "2038-01-19T03:14:07Z";
        let result = validate_signature_timestamp(y2k38);
        // This should be valid (it's in the past from 2026 perspective when test runs,
        // or slightly in the future - either way, within normal bounds)
        // Just ensure it doesn't panic
        let _ = result;
    }

    #[test]
    #[serial(home_env)]
    fn test_trust_agent_rejects_invalid_json() {
        let _temp = setup_test_trust_dir();

        let invalid_json_cases = [
            "",                             // Empty
            "not json at all",              // Plain text
            "{",                            // Unclosed brace
            "[}",                           // Mismatched brackets
            "{'invalid': 'single quotes'}", // Single quotes
            "{\"incomplete\":",             // Incomplete
        ];

        for invalid_json in invalid_json_cases {
            let result = trust_agent(invalid_json);
            assert!(
                result.is_err(),
                "Invalid JSON '{}' should be rejected",
                invalid_json.escape_debug()
            );
        }
    }

    #[test]
    #[serial(home_env)]
    fn test_trust_agent_rejects_missing_jacs_id() {
        let _temp = setup_test_trust_dir();

        // Valid JSON but missing jacsId
        let agent_json = r#"{
            "name": "Test Agent",
            "jacsSignature": {
                "signature": "dGVzdA==",
                "publicKeyHash": "abc123",
                "date": "2024-01-01T00:00:00Z",
                "fields": ["name"]
            }
        }"#;

        let result = trust_agent(agent_json);
        assert!(result.is_err());
        match result {
            Err(JacsError::DocumentMalformed { field, .. }) => {
                assert!(
                    field.contains("jacsId"),
                    "Error should mention jacsId: {}",
                    field
                );
            }
            _ => panic!("Expected DocumentMalformed error for missing jacsId"),
        }
    }

    #[test]
    #[serial(home_env)]
    fn test_trust_agent_rejects_null_fields() {
        let _temp = setup_test_trust_dir();

        // JSON with null values where strings expected
        let agent_json = r#"{
            "jacsId": null,
            "name": "Test Agent",
            "jacsSignature": {
                "signature": "dGVzdA==",
                "publicKeyHash": "abc123",
                "date": "2024-01-01T00:00:00Z",
                "fields": ["name"]
            }
        }"#;

        let result = trust_agent(agent_json);
        assert!(result.is_err(), "Null jacsId should be rejected");
    }

    #[test]
    #[serial(home_env)]
    fn test_trust_agent_rejects_wrong_type_fields() {
        let _temp = setup_test_trust_dir();

        // jacsId as number instead of string
        let agent_json = r#"{
            "jacsId": 12345,
            "name": "Test Agent",
            "jacsSignature": {
                "signature": "dGVzdA==",
                "publicKeyHash": "abc123",
                "date": "2024-01-01T00:00:00Z",
                "fields": ["name"]
            }
        }"#;

        let result = trust_agent(agent_json);
        assert!(result.is_err(), "Non-string jacsId should be rejected");
    }

    #[test]
    #[serial(home_env)]
    fn test_trust_agent_rejects_empty_signature() {
        let _temp = setup_test_trust_dir();

        let agent_json = r#"{
            "jacsId": "550e8400-e29b-41d4-a716-446655440000:550e8400-e29b-41d4-a716-446655440001",
            "name": "Test Agent",
            "jacsSignature": {
                "signature": "",
                "publicKeyHash": "abc123",
                "date": "2024-01-01T00:00:00Z",
                "signingAlgorithm": "ring-Ed25519",
                "fields": ["name"]
            }
        }"#;

        let result = trust_agent(agent_json);
        // This will fail because empty signature can't be verified
        // and there's no public key for "abc123" hash
        assert!(result.is_err());
    }

    #[test]
    #[serial(home_env)]
    fn test_trust_agent_rejects_malformed_base64_signature() {
        let _temp = setup_test_trust_dir();

        let agent_json = r#"{
            "jacsId": "550e8400-e29b-41d4-a716-446655440000:550e8400-e29b-41d4-a716-446655440001",
            "name": "Test Agent",
            "jacsSignature": {
                "signature": "!!!not-valid-base64!!!",
                "publicKeyHash": "abc123",
                "date": "2024-01-01T00:00:00Z",
                "signingAlgorithm": "ring-Ed25519",
                "fields": ["name"]
            }
        }"#;

        let result = trust_agent(agent_json);
        assert!(result.is_err());
    }

    #[test]
    #[serial(home_env)]
    fn test_untrust_nonexistent_agent() {
        let _temp = setup_test_trust_dir();

        let nonexistent_id =
            "550e8400-e29b-41d4-a716-446655440099:550e8400-e29b-41d4-a716-446655440098";
        let result = untrust_agent(nonexistent_id);
        assert!(result.is_err());
        match result {
            Err(JacsError::AgentNotTrusted { agent_id }) => {
                assert_eq!(agent_id, nonexistent_id, "Error should contain agent ID");
            }
            _ => panic!("Expected AgentNotTrusted error, got: {:?}", result),
        }
    }

    #[test]
    #[serial(home_env)]
    fn test_get_trusted_agent_nonexistent() {
        let _temp = setup_test_trust_dir();

        let nonexistent_id =
            "550e8400-e29b-41d4-a716-446655440099:550e8400-e29b-41d4-a716-446655440098";
        let result = get_trusted_agent(nonexistent_id);
        assert!(result.is_err());
        match result {
            Err(JacsError::TrustError(msg)) => {
                assert!(
                    msg.contains(nonexistent_id),
                    "Error should contain agent ID"
                );
                assert!(
                    msg.contains("not in the trust store"),
                    "Error should explain the issue"
                );
                assert!(
                    msg.contains("trust_agent"),
                    "Error should suggest using trust_agent"
                );
            }
            _ => panic!("Expected TrustError error, got: {:?}", result),
        }
    }

    #[test]
    #[serial(home_env)]
    fn test_trust_agent_rejects_future_signature_timestamp() {
        let _temp = setup_test_trust_dir();

        // Create test key and save it
        let test_key = b"test-public-key";
        let hash = "test-future-hash";
        save_public_key_to_cache(hash, test_key, Some("ring-Ed25519")).unwrap();

        // Agent with far future timestamp
        let far_future = (now_utc() + chrono::Duration::hours(1)).to_rfc3339();
        let agent_json = format!(
            r#"{{
            "jacsId": "550e8400-e29b-41d4-a716-446655440000:550e8400-e29b-41d4-a716-446655440001",
            "name": "Test Agent",
            "jacsSignature": {{
                "signature": "dGVzdA==",
                "publicKeyHash": "{}",
                "date": "{}",
                "signingAlgorithm": "ring-Ed25519",
                "fields": ["name"]
            }}
        }}"#,
            hash, far_future
        );

        let result = trust_agent(&agent_json);
        // This should fail because the timestamp is too far in the future
        assert!(result.is_err());
    }

    #[test]
    fn test_algorithm_detection_with_empty_key() {
        use crate::crypt::detect_algorithm_from_public_key;

        let result = detect_algorithm_from_public_key(&[]);
        assert!(result.is_err(), "Empty public key should fail detection");
    }

    #[test]
    fn test_algorithm_detection_with_very_short_key() {
        use crate::crypt::detect_algorithm_from_public_key;

        let short_keys = [vec![0u8; 1], vec![0u8; 10], vec![0u8; 20]];

        for key in short_keys {
            // These may succeed with Ed25519 detection or fail
            // The important thing is no panic
            let _ = detect_algorithm_from_public_key(&key);
        }
    }

    // ==================== Path Traversal Security Tests ====================

    #[test]
    #[serial(home_env)]
    fn test_trust_agent_rejects_path_traversal_agent_id() {
        let _temp = setup_test_trust_dir();

        let path_traversal_ids = [
            "../../etc/passwd",
            "../../../etc/shadow",
            "valid-uuid:../../escape",
            "foo/bar",
            "foo\\bar",
            "foo\0bar:baz",
        ];

        for malicious_id in path_traversal_ids {
            let agent_json = format!(
                r#"{{
                "jacsId": "{}",
                "name": "Malicious Agent",
                "jacsSignature": {{
                    "signature": "dGVzdA==",
                    "publicKeyHash": "abc123",
                    "date": "2024-01-01T00:00:00Z",
                    "signingAlgorithm": "ring-Ed25519",
                    "fields": ["name"]
                }}
            }}"#,
                malicious_id
            );

            let result = trust_agent(&agent_json);
            assert!(
                result.is_err(),
                "Path traversal agent ID '{}' should be rejected",
                malicious_id.escape_debug()
            );
        }
    }

    #[test]
    #[serial(home_env)]
    fn test_untrust_rejects_path_traversal() {
        let _temp = setup_test_trust_dir();

        let path_traversal_ids = [
            "../../etc/passwd",
            "../important-file",
            "foo/bar",
            "foo\\bar",
        ];

        for malicious_id in path_traversal_ids {
            let result = untrust_agent(malicious_id);
            assert!(
                result.is_err(),
                "Path traversal agent ID '{}' should be rejected by untrust_agent",
                malicious_id.escape_debug()
            );
        }
    }

    #[test]
    #[serial(home_env)]
    fn test_get_trusted_agent_rejects_path_traversal() {
        let _temp = setup_test_trust_dir();

        let path_traversal_ids = [
            "../../etc/passwd",
            "../important-file",
            "foo/bar",
            "foo\\bar",
        ];

        for malicious_id in path_traversal_ids {
            let result = get_trusted_agent(malicious_id);
            assert!(
                result.is_err(),
                "Path traversal agent ID '{}' should be rejected by get_trusted_agent",
                malicious_id.escape_debug()
            );
        }
    }

    #[test]
    #[serial(home_env)]
    fn test_is_trusted_rejects_path_traversal() {
        let _temp = setup_test_trust_dir();

        // is_trusted returns false for invalid IDs instead of error
        assert!(!is_trusted("../../etc/passwd"));
        assert!(!is_trusted("../important-file"));
        assert!(!is_trusted("foo/bar"));
        assert!(!is_trusted("foo\\bar"));
    }

    #[test]
    #[serial(home_env)]
    fn test_public_key_cache_rejects_path_traversal_hash() {
        let _temp = setup_test_trust_dir();

        // Only path segments that require_relative_path_safe rejects: empty, ".", "..", or null.
        let malicious_hashes = [
            "../../etc/passwd",
            "../escape",
            "public_keys/../etc/passwd",
            "..",
        ];

        for malicious_hash in malicious_hashes {
            let save_result =
                save_public_key_to_cache(malicious_hash, b"key-data", Some("ring-Ed25519"));
            assert!(
                save_result.is_err(),
                "Path traversal hash '{}' should be rejected by save_public_key_to_cache",
                malicious_hash.escape_debug()
            );

            let load_result = load_public_key_from_cache(malicious_hash);
            assert!(
                load_result.is_err(),
                "Path traversal hash '{}' should be rejected by load_public_key_from_cache",
                malicious_hash.escape_debug()
            );
        }
    }
}
