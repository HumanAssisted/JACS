//! JACS MCP tools for data provenance and cryptographic signing.
//!
//! This module provides MCP tools for signing, verification, agreements,
//! A2A interoperability, agent management, and trust store management.
//!
//! ## Tech Debt (Issue 017)
//!
//! This file contains all tool handler implementations in a single monolith.
//! TASK_038 split **type definitions and tool registration**
//! into per-family modules under `tools/`, but the actual handler methods
//! remain here.
//!
//! A future refactoring should move handler methods into their respective
//! `tools/*.rs` modules (e.g., `tools::memory::handle_memory_save()`),
//! leaving only the `JacsMcpServer` struct, `ServerHandler` impl, and
//! shared helper functions in this file. This will require either:
//! - A facade pattern where `jacs_tools.rs` delegates to module functions, or
//! - Adjusting the `#[tool_router]` / `#[tool_handler]` macros from rmcp
//!   to support handlers spread across multiple modules.

use jacs::document::DocumentService;
use jacs::validation::require_relative_path_safe;
use jacs_binding_core::AgentWrapper;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
// rmcp 3.4 deprecated the `ServerInfo` alias and added `ServerConfig`. Both
// name `InitializeResult`; using it directly keeps `-D warnings` release builds
// passing without requiring the newer alias.
use rmcp::model::{
    CacheScope, Implementation, InitializeResult, ServerCapabilities, Tool, ToolsCapability,
};
use rmcp::{ServerHandler, tool, tool_router};
use sha2::{Digest, Sha256};

use crate::tools::*;
use std::sync::Arc;

const TOOLS_LIST_CACHE_TTL_MS: u64 = 300_000;

// =============================================================================
// Helper Functions
// =============================================================================

/// Check if registration is allowed via environment variable.
/// Registration requires explicit opt-in for security.
fn is_registration_allowed() -> bool {
    std::env::var("JACS_MCP_ALLOW_REGISTRATION")
        .map(|v| v.to_lowercase() == "true" || v == "1")
        .unwrap_or(false)
}

/// Check if untrusting agents is allowed via environment variable.
/// Untrusting requires explicit opt-in to prevent prompt injection attacks
/// from removing trusted agents without user consent.
fn is_untrust_allowed() -> bool {
    std::env::var("JACS_MCP_ALLOW_UNTRUST")
        .map(|v| v.to_lowercase() == "true" || v == "1")
        .unwrap_or(false)
}

fn inline_secrets_allowed() -> bool {
    std::env::var("JACS_MCP_ALLOW_INLINE_SECRETS")
        .map(|v| v.to_lowercase() == "true" || v == "1")
        .unwrap_or(false)
}

/// Check if key rotation is allowed via environment variable.
///
/// Rotation is destructive: it re-keys the agent's cryptographic identity,
/// re-signs the agent document and config, and invalidates every remote that
/// pinned the old key (A2A pins, trust stores, DNS). A prompt-injected client
/// must not be able to force it. Requires explicit opt-in.
fn is_key_rotation_allowed() -> bool {
    std::env::var("JACS_MCP_ALLOW_KEY_ROTATION")
        .map(|v| v.to_lowercase() == "true" || v == "1")
        .unwrap_or(false)
}

fn validate_optional_relative_path(label: &str, path: Option<&String>) -> Result<(), String> {
    if let Some(path) = path {
        require_relative_path_safe(path)
            .map_err(|e| format!("{} path validation failed: {}", label, e))?;
    }
    Ok(())
}

#[cfg(not(feature = "agreement-tools"))]
fn agreement_v2_document_tools_unavailable() -> String {
    let result = AgreementV2DocumentResult {
        success: false,
        agreement: None,
        error: Some(
            "Agreement v2 tools are not compiled. Rebuild jacs-mcp with --features agreement-tools or --features full-tools."
                .to_string(),
        ),
    };
    let serialized =
        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
    inject_meta(&serialized, None)
}

#[cfg(not(feature = "agreement-tools"))]
fn agreement_v2_value_tools_unavailable() -> String {
    let result = AgreementV2ValueResult {
        success: false,
        result: None,
        error: Some(
            "Agreement v2 tools are not compiled. Rebuild jacs-mcp with --features agreement-tools or --features full-tools."
                .to_string(),
        ),
    };
    let serialized =
        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
    inject_meta(&serialized, None)
}

/// Build a stable storage lookup key (`jacsId:jacsVersion`) from a signed document.
fn extract_document_lookup_key(doc: &serde_json::Value) -> Option<String> {
    let id = doc
        .get("jacsId")
        .or_else(|| doc.get("id"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    let version = doc
        .get("jacsVersion")
        .or_else(|| doc.get("version"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    match (id, version) {
        (Some(i), Some(v)) => Some(format!("{}:{}", i, v)),
        (Some(i), None) => Some(i.to_string()),
        _ => None,
    }
}

/// Parse a signed document JSON string and return its stable lookup key.
fn extract_document_lookup_key_from_str(document_json: &str) -> Option<String> {
    jacs::strict_json::parse_strict_json(document_json)
        .ok()
        .and_then(|v| extract_document_lookup_key(&v))
}

fn value_string(doc: &serde_json::Value, field: &str) -> Option<String> {
    doc.get(field).and_then(|v| v.as_str()).map(str::to_string)
}

/// Extract verification validity from `verify_a2a_artifact` details JSON.
/// Defaults to `false` on malformed/missing fields to avoid optimistic trust.
fn extract_verify_a2a_valid(details_json: &str) -> bool {
    jacs::strict_json::parse_strict_json(details_json)
        .ok()
        .and_then(|v| v.get("valid").and_then(|b| b.as_bool()))
        .unwrap_or(false)
}

// =============================================================================
// MCP Server
// =============================================================================

/// JACS MCP Server providing tools for data provenance, cryptographic signing,
/// agreements, A2A interoperability, and trust store management.
#[derive(Clone)]
#[allow(dead_code)]
pub struct JacsMcpServer {
    /// The local agent identity.
    agent: Arc<AgentWrapper>,
    /// Unified document service resolved from the loaded agent config.
    document_service: Option<Arc<dyn DocumentService>>,
    /// File helpers share the already-authorized agent, never a second
    /// configuration load or private-key decryption.
    simple_agent: Option<Arc<jacs::simple::SimpleAgent>>,
    /// Tool router for MCP tool dispatch.
    tool_router: ToolRouter<Self>,
    /// Whether agent creation is allowed (from JACS_MCP_ALLOW_REGISTRATION env var).
    registration_allowed: bool,
    /// Whether untrusting agents is allowed (from JACS_MCP_ALLOW_UNTRUST env var).
    untrust_allowed: bool,
    /// Runtime tool profile controlling which tools are registered.
    profile: crate::profile::Profile,
    /// Present only after explicit, authenticated local configuration loading.
    local_signing: Option<crate::local_signing::LocalSigningScope>,
}

#[allow(dead_code)]
impl JacsMcpServer {
    /// Construct the default MCP process without reading configuration or
    /// loading/decrypting any private key. Only tools in the closed
    /// verification-only inventory are dispatchable from this instance.
    pub fn verification_only() -> Self {
        let registration_allowed = false;
        let untrust_allowed = false;
        let profile = crate::profile::Profile::VerifyOnly;
        tracing::info!(profile = %profile, "Tool profile active without a signing identity");
        Self {
            agent: Arc::new(AgentWrapper::new()),
            document_service: None,
            simple_agent: None,
            tool_router: Self::tool_router(),
            registration_allowed,
            untrust_allowed,
            profile,
            local_signing: None,
        }
    }

    /// Create a new JACS MCP server with the given agent and the safe
    /// `verify-only`
    /// profile.
    ///
    /// This embedding constructor is intentionally deterministic and does not
    /// read process-global environment state. CLI hosts should resolve their
    /// fallible CLI/environment boundary with [`crate::profile::Profile::resolve`]
    /// and pass the result to [`Self::with_profile`].
    ///
    /// # Arguments
    ///
    /// * `agent` - The local JACS agent wrapper
    ///
    /// # Environment Variables
    ///
    /// * `JACS_MCP_ALLOW_REGISTRATION` - Set to "true" to enable the jacs_create_agent tool
    /// * `JACS_MCP_ALLOW_UNTRUST` - Set to "true" to enable the jacs_untrust_agent tool
    pub fn new(agent: AgentWrapper) -> Self {
        Self::with_profile(agent, crate::profile::Profile::VerifyOnly)
    }

    /// Create a new JACS MCP server with an explicit runtime profile.
    ///
    /// Use this when the profile has been parsed from a CLI flag.
    pub fn with_profile(agent: AgentWrapper, profile: crate::profile::Profile) -> Self {
        let registration_allowed = is_registration_allowed();
        let untrust_allowed = is_untrust_allowed();
        let document_service = match jacs::document::service_from_agent(agent.inner_arc()) {
            Ok(service) => Some(service),
            Err(err) => {
                tracing::warn!("Document service unavailable for MCP server: {}", err);
                None
            }
        };

        // An embedding profile name alone never selects a signer or file root.
        let simple_agent = None;

        tracing::info!(profile = %profile, "Tool profile active");

        Self {
            agent: Arc::new(agent),
            document_service,
            simple_agent,
            tool_router: Self::tool_router(),
            registration_allowed,
            untrust_allowed,
            profile,
            local_signing: None,
        }
    }

    /// Authorize a fixed local JSON/Agreement signer from an existing signed
    /// config. This grants the MCP client agent signing, never human approval.
    /// Documents persist under `<config directory>/documents`; no tool may
    /// select another key, config, storage backend or arbitrary output path.
    pub fn local_signing_from_config(path: impl AsRef<std::path::Path>) -> anyhow::Result<Self> {
        let (agent, scope) = crate::local_signing::LocalSigningScope::load(path.as_ref())?;
        let mut server = Self::with_profile(agent, crate::profile::Profile::LocalSign);
        if scope.files.is_some() {
            server.simple_agent = Some(Arc::new(jacs::simple::SimpleAgent::from_shared_agent(
                server.agent.inner_arc(),
                None,
                false,
            )));
        }
        server.registration_allowed = false;
        server.untrust_allowed = false;
        server.local_signing = Some(scope);
        Ok(server)
    }

    /// Get the list of all compiled-in tools (ignores runtime profile).
    ///
    /// Use this for contract snapshots and tests that need the full surface.
    pub fn tools() -> Vec<Tool> {
        crate::tools::all_tools()
    }

    /// Get the list of tools for the active runtime profile.
    ///
    /// This is what should be advertised to MCP clients.
    pub fn active_tools(&self) -> Vec<Tool> {
        if let Some(scope) = &self.local_signing {
            crate::tools::all_tools()
                .into_iter()
                .filter(|tool| scope.allows_tool(tool.name.as_ref()))
                .collect()
        } else {
            self.profile.tools()
        }
    }

    /// The same closed scope applies to direct embedding calls, not just the
    /// JSON-RPC router. No body, secret, or credential is logged on rejection.
    fn local_signing_denial(&self, tool: &str, params: &impl serde::Serialize) -> Option<String> {
        let authorization = (|| -> anyhow::Result<()> {
            let scope = self.local_signing.as_ref().ok_or_else(|| {
                anyhow::anyhow!("Start local-sign with an existing signed config")
            })?;
            let agent_arc = self.agent.inner_arc();
            let agent = agent_arc
                .lock()
                .map_err(|_| anyhow::anyhow!("Local signer lock unavailable"))?;
            scope.authorize(tool, &agent)?;
            anyhow::ensure!(
                serde_json::to_vec(params)?.len() <= crate::local_signing::MAX_ARGUMENT_BYTES,
                "Local signing arguments exceed the 1 MiB limit"
            );
            Ok(())
        })();
        authorization.err().map(|error| {
            tracing::warn!(event = "mcp_local_signing_denied", tool, reason = %error,
                "Local MCP operation rejected before signing");
            inject_meta(
                &serde_json::json!({
                    "success": false, "valid": false, "error": "LOCAL_SIGNING_NOT_AUTHORIZED",
                    "message": error.to_string()
                })
                .to_string(),
                None,
            )
        })
    }

    fn file_policy(&self) -> Result<&crate::path_policy::LocalFilePolicy, jacs::JacsError> {
        self.local_signing
            .as_ref()
            .and_then(|scope| scope.files.as_ref())
            .ok_or_else(|| {
                jacs::JacsError::ValidationError(
                    "MCP file tools require an explicit content directory at startup".into(),
                )
            })
    }

    fn resolve_file_path(
        &self,
        raw: &str,
        kind: crate::path_policy::PathKind,
    ) -> Result<std::path::PathBuf, jacs::JacsError> {
        self.file_policy()?.resolve(raw, kind)
    }

    fn check_file_backup(&self, raw: &str) -> Result<(), jacs::JacsError> {
        self.file_policy()?.check_backup(raw)
    }

    fn resolve_key_dir_override(
        &self,
        raw: Option<&str>,
    ) -> Result<Option<std::path::PathBuf>, String> {
        self.file_policy().map_err(|e| e.to_string())?.key_dir(raw)
    }

    /// Get a reference to the active runtime profile.
    pub fn profile(&self) -> &crate::profile::Profile {
        &self.profile
    }

    /// Build initialization instructions from the exact active tool inventory.
    ///
    /// Keeping this derived from [`Self::active_tools`] prevents a core-profile
    /// server from advertising advanced tools that it will reject at dispatch.
    fn active_instructions(&self) -> String {
        let mut names: Vec<String> = self
            .active_tools()
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect();
        names.sort();

        let tool_list = names
            .iter()
            .map(|name| format!("- {name}"))
            .collect::<Vec<_>>()
            .join("\n");

        format!(
            "JACS MCP profile '{}' exposes {} authorized tools. The default is verification-only. Local signing uses the explicitly configured agent and does not prove per-action human approval. File tools, when listed, accept relative paths only within the operator-selected content directory. In-place signing keeps original plaintext in sibling .bak files by default; these backups may be refreshed. Only call tools listed below; use tools/list for their current schemas and descriptions.\n\nActive tools:\n{}",
            self.profile.as_str(),
            names.len(),
            tool_list
        )
    }

    fn with_agent<T>(
        &self,
        f: impl FnOnce(&jacs::agent::Agent) -> Result<T, jacs::JacsError>,
    ) -> Result<T, String> {
        let agent_arc = self.agent.inner_arc();
        let agent = agent_arc
            .lock()
            .map_err(|e| format!("Failed to acquire agent lock: {}", e))?;
        f(&agent).map_err(|e| e.to_string())
    }

    fn with_agent_mut<T>(
        &self,
        f: impl FnOnce(&mut jacs::agent::Agent) -> Result<T, jacs::JacsError>,
    ) -> Result<T, String> {
        let agent_arc = self.agent.inner_arc();
        let mut agent = agent_arc
            .lock()
            .map_err(|e| format!("Failed to acquire agent lock: {}", e))?;
        f(&mut agent).map_err(|e| e.to_string())
    }
}

// Implement the tool router for the server
#[tool_router]
impl JacsMcpServer {
    /// Create a new JACS agent programmatically.
    ///
    /// This is the programmatic equivalent of `jacs create`. It generates
    /// a new agent with cryptographic keys and returns the agent info.
    /// Requires JACS_MCP_ALLOW_REGISTRATION=true for security.
    #[tool(
        name = "jacs_create_agent",
        description = "Create a new JACS agent with cryptographic keys (programmatic)."
    )]
    pub async fn jacs_create_agent(
        &self,
        Parameters(params): Parameters<CreateAgentProgrammaticParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_create_agent", &params) {
            return denied;
        }
        // Require explicit opt-in for agent creation (same gate as registration)
        if !self.registration_allowed {
            let result = CreateAgentProgrammaticResult {
                success: false,
                agent_id: None,
                name: params.name,
                message: "Agent creation is disabled. Set JACS_MCP_ALLOW_REGISTRATION=true \
                          environment variable to enable."
                    .to_string(),
                error: Some("REGISTRATION_NOT_ALLOWED".to_string()),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        if !inline_secrets_allowed() {
            let result = CreateAgentProgrammaticResult {
                success: false,
                agent_id: None,
                name: params.name,
                message: "Inline passwords are disabled for MCP. Use an operator-provided \
                          secret channel or set JACS_MCP_ALLOW_INLINE_SECRETS=true to opt in."
                    .to_string(),
                error: Some("INLINE_SECRET_DISABLED".to_string()),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        if let Err(e) =
            validate_optional_relative_path("data_directory", params.data_directory.as_ref())
        {
            let result = CreateAgentProgrammaticResult {
                success: false,
                agent_id: None,
                name: params.name,
                message: "Agent creation directory validation failed".to_string(),
                error: Some(format!("PATH_TRAVERSAL_BLOCKED: {}", e)),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        if let Err(e) =
            validate_optional_relative_path("key_directory", params.key_directory.as_ref())
        {
            let result = CreateAgentProgrammaticResult {
                success: false,
                agent_id: None,
                name: params.name,
                message: "Agent creation directory validation failed".to_string(),
                error: Some(format!("PATH_TRAVERSAL_BLOCKED: {}", e)),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        let result = match jacs_binding_core::create_agent_programmatic(
            &params.name,
            &params.password,
            params.algorithm.as_deref(),
            params.data_directory.as_deref(),
            params.key_directory.as_deref(),
            None, // config_path
            params.agent_type.as_deref(),
            params.description.as_deref(),
            None, // domain
            None, // default_storage
        ) {
            Ok(info_json) => {
                // Parse the info JSON to extract agent_id
                let agent_id = jacs::strict_json::parse_strict_json(&info_json)
                    .ok()
                    .and_then(|v| v.get("agent_id").and_then(|a| a.as_str()).map(String::from));

                CreateAgentProgrammaticResult {
                    success: true,
                    agent_id,
                    name: params.name,
                    message: "Agent created successfully".to_string(),
                    error: None,
                }
            }
            Err(e) => CreateAgentProgrammaticResult {
                success: false,
                agent_id: None,
                name: params.name,
                message: "Failed to create agent".to_string(),
                error: Some(e.to_string()),
            },
        };

        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
    }

    /// Re-encrypt the agent's private key with a new password.
    ///
    /// Decrypts the private key with the old password and re-encrypts it
    /// with the new password. The key itself does not change.
    #[tool(
        name = "jacs_reencrypt_key",
        description = "Re-encrypt the agent's private key with a new password."
    )]
    pub async fn jacs_reencrypt_key(
        &self,
        Parameters(params): Parameters<ReencryptKeyParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_reencrypt_key", &params) {
            return denied;
        }
        if !inline_secrets_allowed() {
            let result = ReencryptKeyResult {
                success: false,
                message: "Inline passwords are disabled for MCP. Use an operator-provided \
                          secret channel or set JACS_MCP_ALLOW_INLINE_SECRETS=true to opt in."
                    .to_string(),
                error: Some("INLINE_SECRET_DISABLED".to_string()),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        let result = match self
            .agent
            .reencrypt_key(&params.old_password, &params.new_password)
        {
            Ok(()) => ReencryptKeyResult {
                success: true,
                message: "Private key re-encrypted successfully with new password".to_string(),
                error: None,
            },
            Err(e) => ReencryptKeyResult {
                success: false,
                message: "Failed to re-encrypt private key".to_string(),
                error: Some(e.to_string()),
            },
        };

        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
    }

    /// Rotate the agent's cryptographic keys.
    ///
    /// Generates a new keypair, signs a transition proof with the old key,
    /// re-signs the agent document and config with the new key.
    #[tool(
        name = "jacs_rotate_keys",
        description = "Rotate the agent's cryptographic keys with optional algorithm change."
    )]
    pub async fn jacs_rotate_keys(
        &self,
        Parameters(params): Parameters<key::RotateKeysParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_rotate_keys", &params) {
            return denied;
        }
        // SECURITY: rotation re-keys the agent identity and invalidates every
        // remote that pinned the old key. Default-deny so a prompt-injected
        // client cannot force it; require explicit operator opt-in.
        if !is_key_rotation_allowed() {
            tracing::warn!(
                event = "key_rotation_blocked",
                "jacs_rotate_keys called while disabled; set JACS_MCP_ALLOW_KEY_ROTATION=true to enable"
            );
            let result = key::RotateKeysResult {
                success: false,
                jacs_id: None,
                old_version: None,
                new_version: None,
                new_public_key_hash: None,
                has_transition_proof: false,
                message: "Key rotation is disabled. Set JACS_MCP_ALLOW_KEY_ROTATION=true to \
                          enable (rotation re-keys the agent identity and invalidates remotes \
                          that pinned the old key)."
                    .to_string(),
                error: Some("KEY_ROTATION_DISABLED".to_string()),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        let result = match self.agent.rotate_keys(params.algorithm.as_deref()) {
            Ok(json_str) => {
                let parsed: serde_json::Value =
                    jacs::strict_json::parse_strict_json(&json_str).unwrap_or_default();
                key::RotateKeysResult {
                    success: true,
                    jacs_id: parsed["jacs_id"].as_str().map(String::from),
                    old_version: parsed["old_version"].as_str().map(String::from),
                    new_version: parsed["new_version"].as_str().map(String::from),
                    new_public_key_hash: parsed["new_public_key_hash"].as_str().map(String::from),
                    has_transition_proof: parsed["transition_proof"].is_string(),
                    message: "Key rotation successful".to_string(),
                    error: None,
                }
            }
            Err(e) => key::RotateKeysResult {
                success: false,
                jacs_id: None,
                old_version: None,
                new_version: None,
                new_public_key_hash: None,
                has_transition_proof: false,
                message: "Key rotation failed".to_string(),
                error: Some(e.to_string()),
            },
        };

        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
    }

    /// Search across all signed documents using the configured document service.
    #[tool(
        name = "jacs_search",
        description = "Search across all signed documents using the unified search interface."
    )]
    pub async fn jacs_search(&self, Parameters(params): Parameters<SearchParams>) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_search", &params) {
            return denied;
        }
        let Some(service) = self.document_service.as_ref() else {
            let result = SearchResult {
                success: false,
                results: Vec::new(),
                total: 0,
                search_method: None,
                message: "Document service is not available for the configured storage backend"
                    .to_string(),
                error: Some("document_service_unavailable".to_string()),
            };
            let serialized =
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
            return inject_meta(&serialized, None);
        };

        let query_text = params.query.clone();
        let query = jacs::search::SearchQuery {
            query: params.query,
            jacs_type: params.jacs_type,
            agent_id: params.agent_id,
            field_filter: params.field_filter.map(|filter| jacs::search::FieldFilter {
                field_path: filter.field_path,
                value: filter.value,
            }),
            limit: params.limit.unwrap_or(20) as usize,
            offset: params.offset.unwrap_or(0) as usize,
            min_score: params.min_score,
        };

        let search_results = match service.search(query) {
            Ok(results) => results,
            Err(err) => {
                let result = SearchResult {
                    success: false,
                    results: Vec::new(),
                    total: 0,
                    search_method: None,
                    message: "Search failed".to_string(),
                    error: Some(err.to_string()),
                };
                let serialized = serde_json::to_string_pretty(&result)
                    .unwrap_or_else(|e| format!("Error: {}", e));
                return inject_meta(&serialized, None);
            }
        };

        let search_method = match search_results.method {
            jacs::search::SearchMethod::FullText => "fulltext",
            jacs::search::SearchMethod::Vector => "vector",
            jacs::search::SearchMethod::Hybrid => "hybrid",
            jacs::search::SearchMethod::FieldMatch => "field_match",
            jacs::search::SearchMethod::Unsupported => "unsupported",
        }
        .to_string();

        let results = search_results
            .results
            .into_iter()
            .map(|hit| {
                let doc = &hit.document.value;
                let name = value_string(doc, "jacsName")
                    .or_else(|| value_string(doc, "title"))
                    .or_else(|| value_string(doc, "name"));
                let snippet = value_string(doc, "jacsDescription")
                    .or_else(|| value_string(doc, "description"))
                    .or_else(|| value_string(doc, "content"));

                SearchResultEntry {
                    jacs_document_id: hit.document.getkey(),
                    jacs_type: Some(hit.document.jacs_type.clone()),
                    name,
                    snippet,
                    score: Some(hit.score),
                    search_method: Some(search_method.clone()),
                }
            })
            .collect::<Vec<_>>();

        let total = search_results.total_count;
        let result = SearchResult {
            success: true,
            results,
            total,
            search_method: Some(search_method),
            message: format!("Found {} documents matching '{}'", total, query_text),
            error: None,
        };

        let serialized =
            serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
        inject_meta(&serialized, None)
    }

    /// Create a multi-party agreement that other agents can co-sign.
    ///
    /// The agreement specifies which agents must sign, optional quorum (M-of-N),
    /// timeout, and algorithm constraints. The returned document should be passed
    /// to other agents for signing via `jacs_sign_agreement`.
    #[tool(
        name = "jacs_create_agreement",
        description = "Create a multi-party cryptographic agreement. Specify which agents must sign, \
                       optional quorum (e.g., 2-of-3), timeout deadline, and algorithm constraints. \
                       Returns a signed agreement document to pass to other agents for co-signing."
    )]
    pub async fn jacs_create_agreement(
        &self,
        Parameters(params): Parameters<CreateAgreementParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_create_agreement", &params) {
            return denied;
        }
        // Create the base document first
        let signed_doc = match self.agent.create_document(
            &params.document,
            None, // custom_schema
            None, // outputfilename
            true, // no_save
            None, // attachments
            None, // embed
        ) {
            Ok(doc) => doc,
            Err(e) => {
                let result = CreateAgreementResult {
                    success: false,
                    agreement_id: None,
                    signed_agreement: None,
                    error: Some(format!("Failed to create document: {}", e)),
                };
                return serde_json::to_string_pretty(&result)
                    .unwrap_or_else(|e| format!("Error: {}", e));
            }
        };

        // Create the agreement on the document
        let result = match self.agent.create_agreement_with_options(
            &signed_doc,
            params.agent_ids,
            params.question,
            params.context,
            None, // agreement_fieldname (use default)
            params.timeout,
            params.quorum,
            params.required_algorithms,
            params.minimum_strength,
        ) {
            Ok(agreement_string) => {
                let agreement_id = extract_document_lookup_key_from_str(&agreement_string)
                    .unwrap_or_else(|| "unknown".to_string());

                CreateAgreementResult {
                    success: true,
                    agreement_id: Some(agreement_id),
                    signed_agreement: Some(agreement_string),
                    error: None,
                }
            }
            Err(e) => CreateAgreementResult {
                success: false,
                agreement_id: None,
                signed_agreement: None,
                error: Some(format!("Failed to create agreement: {}", e)),
            },
        };

        let serialized =
            serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
        inject_meta(&serialized, None)
    }

    /// Co-sign an existing agreement.
    ///
    /// Adds this agent's cryptographic signature to the agreement. The agent's
    /// algorithm must satisfy any constraints specified when the agreement was created.
    #[tool(
        name = "jacs_sign_agreement",
        description = "Co-sign an existing agreement. Adds your agent's cryptographic signature. \
                       The agreement may have algorithm constraints that your agent must satisfy."
    )]
    pub async fn jacs_sign_agreement(
        &self,
        Parameters(params): Parameters<SignAgreementParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_sign_agreement", &params) {
            return denied;
        }
        let result = match self
            .agent
            .sign_agreement(&params.signed_agreement, params.agreement_fieldname)
        {
            Ok(signed_string) => {
                // Count signatures
                let sig_count = if let Ok(v) = jacs::strict_json::parse_strict_json(&signed_string)
                {
                    v.get("jacsAgreement")
                        .and_then(|a| a.get("signatures"))
                        .and_then(|s| s.as_array())
                        .map(|arr| arr.len())
                        .unwrap_or(0)
                } else {
                    0
                };

                SignAgreementResult {
                    success: true,
                    signed_agreement: Some(signed_string),
                    signature_count: Some(sig_count),
                    error: None,
                }
            }
            Err(e) => SignAgreementResult {
                success: false,
                signed_agreement: None,
                signature_count: None,
                error: Some(format!("Failed to sign agreement: {}", e)),
            },
        };

        let serialized =
            serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
        inject_meta(&serialized, None)
    }

    /// Inspect legacy v1 signature mathematics and claimed status metadata.
    ///
    /// Claimed participants, quorum, timeout, and completion policy are not
    /// authenticated by the v1 proof, so this endpoint always returns
    /// `complete=false` and `policy_accepted=false`.
    #[tool(
        name = "jacs_check_agreement",
        description = "Inspect present signatures and claimed status metadata on a legacy \
                       Agreement v1 document. V1 policy is unauthenticated, so this tool \
                       never reports agreement completion or policy acceptance."
    )]
    pub async fn jacs_check_agreement(
        &self,
        Parameters(params): Parameters<CheckAgreementParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_check_agreement", &params) {
            return denied;
        }
        let fieldname = params
            .agreement_fieldname
            .unwrap_or_else(|| "jacsAgreement".to_string());

        let inspection = match self
            .agent
            .check_agreement(&params.signed_agreement, Some(fieldname.clone()))
        {
            Ok(report) => report,
            Err(e) => {
                let result = CheckAgreementResult {
                    mathematical_checks_valid: false,
                    success: false,
                    complete: false,
                    policy_authenticated: false,
                    policy_accepted: false,
                    overall_scope: "legacy_v1_present_signature_inspection".to_string(),
                    total_agents: 0,
                    signatures_collected: 0,
                    signatures_required: 0,
                    quorum_met: false,
                    expired: false,
                    signed_by: None,
                    unsigned: None,
                    timeout: None,
                    error: Some(format!("Failed to check agreement: {}", e)),
                    warnings: Some(vec![
                        "Agreement v1 cannot produce an actionable or complete verdict".to_string(),
                    ]),
                };
                return serde_json::to_string_pretty(&result)
                    .unwrap_or_else(|e| format!("Error: {}", e));
            }
        };

        let mathematical_checks_valid = match jacs::strict_json::parse_strict_json(&inspection) {
            Ok(report) => report
                .get("mathematical_checks_valid")
                .and_then(|value| value.as_bool())
                .unwrap_or(false),
            Err(e) => {
                let result = CheckAgreementResult {
                    mathematical_checks_valid: false,
                    success: false,
                    complete: false,
                    policy_authenticated: false,
                    policy_accepted: false,
                    overall_scope: "legacy_v1_present_signature_inspection".to_string(),
                    total_agents: 0,
                    signatures_collected: 0,
                    signatures_required: 0,
                    quorum_met: false,
                    expired: false,
                    signed_by: None,
                    unsigned: None,
                    timeout: None,
                    error: Some(format!(
                        "Legacy agreement inspector returned an invalid report: {}",
                        e
                    )),
                    warnings: Some(vec![
                        "Agreement v1 cannot produce an actionable or complete verdict".to_string(),
                    ]),
                };
                return serde_json::to_string_pretty(&result)
                    .unwrap_or_else(|e| format!("Error: {}", e));
            }
        };

        // Parse the verified agreement to extract status details.
        let doc: serde_json::Value =
            match jacs::strict_json::parse_strict_json(&params.signed_agreement) {
                Ok(v) => v,
                Err(e) => {
                    let result = CheckAgreementResult {
                        mathematical_checks_valid: false,
                        success: false,
                        complete: false,
                        policy_authenticated: false,
                        policy_accepted: false,
                        overall_scope: "legacy_v1_present_signature_inspection".to_string(),
                        total_agents: 0,
                        signatures_collected: 0,
                        signatures_required: 0,
                        quorum_met: false,
                        expired: false,
                        signed_by: None,
                        unsigned: None,
                        timeout: None,
                        error: Some(format!("Failed to parse agreement JSON: {}", e)),
                        warnings: Some(vec![
                            "Agreement v1 cannot produce an actionable or complete verdict"
                                .to_string(),
                        ]),
                    };
                    return serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|e| format!("Error: {}", e));
                }
            };

        let agreement = match doc.get(&fieldname) {
            Some(a) => a,
            None => {
                let result = CheckAgreementResult {
                    mathematical_checks_valid: false,
                    success: false,
                    complete: false,
                    policy_authenticated: false,
                    policy_accepted: false,
                    overall_scope: "legacy_v1_present_signature_inspection".to_string(),
                    total_agents: 0,
                    signatures_collected: 0,
                    signatures_required: 0,
                    quorum_met: false,
                    expired: false,
                    signed_by: None,
                    unsigned: None,
                    timeout: None,
                    error: Some(format!("No '{}' field found in document", fieldname)),
                    warnings: Some(vec![
                        "Agreement v1 cannot produce an actionable or complete verdict".to_string(),
                    ]),
                };
                return serde_json::to_string_pretty(&result)
                    .unwrap_or_else(|e| format!("Error: {}", e));
            }
        };

        // Extract agent IDs
        let agent_ids: Vec<String> = agreement
            .get("agentIDs")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        // Extract signatures
        let signatures = agreement
            .get("signatures")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let signed_by: Vec<String> = signatures
            .iter()
            .filter_map(|sig| {
                sig.get("agentID")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            })
            .collect();

        let signed_set: std::collections::HashSet<&str> =
            signed_by.iter().map(|s| s.as_str()).collect();
        let unsigned: Vec<String> = agent_ids
            .iter()
            .filter(|id| !signed_set.contains(id.as_str()))
            .cloned()
            .collect();

        // Quorum
        let quorum = agreement
            .get("quorum")
            .and_then(|v| v.as_u64())
            .map(|q| q as usize)
            .unwrap_or(agent_ids.len());
        let quorum_met = signed_by.len() >= quorum;

        // Timeout
        let timeout_str = agreement
            .get("timeout")
            .and_then(|v| v.as_str())
            .map(String::from);
        let expired = timeout_str
            .as_ref()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
            .map(|deadline| chrono::Utc::now() > deadline)
            .unwrap_or(false);

        let result = CheckAgreementResult {
            mathematical_checks_valid,
            success: mathematical_checks_valid,
            complete: false,
            policy_authenticated: false,
            policy_accepted: false,
            overall_scope: "legacy_v1_present_signature_inspection".to_string(),
            total_agents: agent_ids.len(),
            signatures_collected: signed_by.len(),
            signatures_required: quorum,
            // `quorum` is part of the unsigned v1 sidecar. Keep the claimed
            // counts above as migration diagnostics, but never promote the
            // derived comparison to an authenticated quorum decision.
            quorum_met: false,
            expired,
            signed_by: Some(signed_by),
            unsigned: Some(unsigned),
            timeout: timeout_str,
            error: None,
            warnings: Some(vec![format!(
                "Agreement v1 policy is unauthenticated; claimed quorum comparison was {} and cannot authorize an action",
                quorum_met
            )]),
        };

        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
    }

    /// Create a standalone agreement v2 artifact.
    #[tool(
        name = "jacs_create_agreement_v2",
        description = "Create a standalone JACS agreement v2 document for verifiable consent to terms."
    )]
    pub async fn jacs_create_agreement_v2(
        &self,
        Parameters(params): Parameters<CreateAgreementV2Params>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_create_agreement_v2", &params) {
            return denied;
        }
        #[cfg(not(feature = "agreement-tools"))]
        {
            let _ = params;
            agreement_v2_document_tools_unavailable()
        }
        #[cfg(feature = "agreement-tools")]
        {
            let input_json = match serde_json::to_string(&params.input) {
                Ok(json) => json,
                Err(e) => {
                    let result = AgreementV2DocumentResult {
                        success: false,
                        agreement: None,
                        error: Some(format!("Failed to serialize agreement v2 input: {}", e)),
                    };
                    return serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|e| format!("Error: {}", e));
                }
            };

            let result = match self.agent.create_agreement_v2_json(&input_json) {
                Ok(agreement) => AgreementV2DocumentResult {
                    success: true,
                    agreement: Some(agreement),
                    error: None,
                },
                Err(e) => AgreementV2DocumentResult {
                    success: false,
                    agreement: None,
                    error: Some(e.to_string()),
                },
            };
            let serialized =
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
            inject_meta(&serialized, None)
        }
    }

    /// Apply a typed mutation to a standalone agreement v2 artifact.
    #[tool(
        name = "jacs_apply_agreement_v2",
        description = "Apply an agreement v2 mutation and emit a successor version."
    )]
    pub async fn jacs_apply_agreement_v2(
        &self,
        Parameters(params): Parameters<ApplyAgreementV2Params>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_apply_agreement_v2", &params) {
            return denied;
        }
        #[cfg(not(feature = "agreement-tools"))]
        {
            let _ = params;
            agreement_v2_document_tools_unavailable()
        }
        #[cfg(feature = "agreement-tools")]
        {
            let mutation_json = match serde_json::to_string(&params.mutation) {
                Ok(json) => json,
                Err(e) => {
                    let result = AgreementV2DocumentResult {
                        success: false,
                        agreement: None,
                        error: Some(format!("Failed to serialize agreement v2 mutation: {}", e)),
                    };
                    return serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|e| format!("Error: {}", e));
                }
            };

            let result = match self
                .agent
                .apply_agreement_v2_json(&params.agreement, &mutation_json)
            {
                Ok(agreement) => AgreementV2DocumentResult {
                    success: true,
                    agreement: Some(agreement),
                    error: None,
                },
                Err(e) => AgreementV2DocumentResult {
                    success: false,
                    agreement: None,
                    error: Some(e.to_string()),
                },
            };
            let serialized =
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
            inject_meta(&serialized, None)
        }
    }

    /// Add this agent's signer, witness, or notary agreement signature.
    #[tool(
        name = "jacs_sign_agreement_v2",
        description = "Add this agent's signer, witness, or notary signature to an agreement v2 document."
    )]
    pub async fn jacs_sign_agreement_v2(
        &self,
        Parameters(params): Parameters<SignAgreementV2Params>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_sign_agreement_v2", &params) {
            return denied;
        }
        #[cfg(not(feature = "agreement-tools"))]
        {
            let _ = params;
            agreement_v2_document_tools_unavailable()
        }
        #[cfg(feature = "agreement-tools")]
        {
            let role = params.role.unwrap_or_else(|| "signer".to_string());
            let result = match self.agent.sign_agreement_v2_json(&params.agreement, &role) {
                Ok(agreement) => AgreementV2DocumentResult {
                    success: true,
                    agreement: Some(agreement),
                    error: None,
                },
                Err(e) => AgreementV2DocumentResult {
                    success: false,
                    agreement: None,
                    error: Some(e.to_string()),
                },
            };
            let serialized =
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
            inject_meta(&serialized, None)
        }
    }

    /// Inspect exact Agreement v2 bytes and mathematical signature coverage.
    #[tool(
        name = "jacs_verify_agreement_v2",
        description = "Inspect exact standalone JACS agreement v2 bytes. Returns consent-signature coverage only; v2 cannot authenticate role, quorum, lineage, notary status, or policy acceptance."
    )]
    pub async fn jacs_verify_agreement_v2(
        &self,
        Parameters(params): Parameters<VerifyAgreementV2Params>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_verify_agreement_v2", &params) {
            return denied;
        }
        #[cfg(not(feature = "agreement-tools"))]
        {
            let _ = params;
            agreement_v2_value_tools_unavailable()
        }
        #[cfg(feature = "agreement-tools")]
        {
            // Extract the agreement id once for any failure log (fail soft to "unknown").
            let agreement_id = jacs::strict_json::parse_strict_json(&params.agreement)
                .ok()
                .and_then(|v| v.get("jacsId").and_then(|id| id.as_str()).map(String::from))
                .unwrap_or_else(|| "unknown".to_string());

            let result = match self.with_agent_mut(|agent| {
                jacs::agreements::v2::inspect_with_agent(agent, &params.agreement)
            }) {
                Ok(report) => match serde_json::to_value(report) {
                    Ok(report_value) => VerifyAgreementV2Result {
                        success: true,
                        // Compatibility field is deliberately fail-closed:
                        // inspect `result.cryptographicResult` for math only.
                        valid: false,
                        result: Some(report_value),
                        error: None,
                    },
                    Err(e) => VerifyAgreementV2Result {
                        success: false,
                        valid: false,
                        result: None,
                        error: Some(format!("Failed to serialize agreement v2 coverage: {e}")),
                    },
                },
                Err(e) => {
                    tracing::warn!(
                        event = "agreement_v2_inspection_failed",
                        agreement_id = %agreement_id,
                        error = %e,
                        "agreement v2 coverage inspection failed"
                    );
                    VerifyAgreementV2Result {
                        success: false,
                        valid: false,
                        result: None,
                        error: Some(e.to_string()),
                    }
                }
            };
            let serialized =
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
            inject_meta(&serialized, None)
        }
    }

    /// Detect whether two agreement v2 branches are transcript-only mergeable.
    #[tool(
        name = "jacs_detect_agreement_v2_branch_conflict",
        description = "Analyze two agreement v2 successor versions for branch conflicts."
    )]
    pub async fn jacs_detect_agreement_v2_branch_conflict(
        &self,
        Parameters(params): Parameters<DetectAgreementV2BranchConflictParams>,
    ) -> String {
        if let Some(denied) =
            self.local_signing_denial("jacs_detect_agreement_v2_branch_conflict", &params)
        {
            return denied;
        }
        #[cfg(not(feature = "agreement-tools"))]
        {
            let _ = params;
            agreement_v2_value_tools_unavailable()
        }
        #[cfg(feature = "agreement-tools")]
        {
            let result = match self.agent.detect_agreement_v2_branch_conflict_json(
                &params.base,
                &params.left,
                &params.right,
            ) {
                Ok(analysis_json) => AgreementV2ValueResult {
                    success: true,
                    result: jacs::strict_json::parse_strict_json(&analysis_json).ok(),
                    error: None,
                },
                Err(e) => AgreementV2ValueResult {
                    success: false,
                    result: None,
                    error: Some(e.to_string()),
                },
            };
            let serialized =
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
            inject_meta(&serialized, None)
        }
    }

    /// Auto-merge two transcript-only agreement v2 branches.
    #[tool(
        name = "jacs_merge_agreement_v2_transcript_branches",
        description = "Auto-merge two transcript-only agreement v2 branches."
    )]
    pub async fn jacs_merge_agreement_v2_transcript_branches(
        &self,
        Parameters(params): Parameters<MergeAgreementV2TranscriptBranchesParams>,
    ) -> String {
        if let Some(denied) =
            self.local_signing_denial("jacs_merge_agreement_v2_transcript_branches", &params)
        {
            return denied;
        }
        #[cfg(not(feature = "agreement-tools"))]
        {
            let _ = params;
            agreement_v2_document_tools_unavailable()
        }
        #[cfg(feature = "agreement-tools")]
        {
            let result = match self.agent.merge_agreement_v2_transcript_branches_json(
                &params.base,
                &params.left,
                &params.right,
            ) {
                Ok(agreement) => AgreementV2DocumentResult {
                    success: true,
                    agreement: Some(agreement),
                    error: None,
                },
                Err(e) => AgreementV2DocumentResult {
                    success: false,
                    agreement: None,
                    error: Some(e.to_string()),
                },
            };
            let serialized =
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
            inject_meta(&serialized, None)
        }
    }

    /// Resolve a conflicting agreement v2 branch with an explicit mutation.
    #[tool(
        name = "jacs_resolve_agreement_v2_branch_conflict",
        description = "Resolve an agreement v2 branch conflict by applying an explicit mutation."
    )]
    pub async fn jacs_resolve_agreement_v2_branch_conflict(
        &self,
        Parameters(params): Parameters<ResolveAgreementV2BranchConflictParams>,
    ) -> String {
        if let Some(denied) =
            self.local_signing_denial("jacs_resolve_agreement_v2_branch_conflict", &params)
        {
            return denied;
        }
        #[cfg(not(feature = "agreement-tools"))]
        {
            let _ = params;
            agreement_v2_document_tools_unavailable()
        }
        #[cfg(feature = "agreement-tools")]
        {
            let mutation_json = match serde_json::to_string(&params.mutation) {
                Ok(json) => json,
                Err(e) => {
                    let result = AgreementV2DocumentResult {
                        success: false,
                        agreement: None,
                        error: Some(format!(
                            "Failed to serialize agreement v2 resolution mutation: {}",
                            e
                        )),
                    };
                    return serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|e| format!("Error: {}", e));
                }
            };

            let result = match self.agent.resolve_agreement_v2_branch_conflict_json(
                &params.base,
                &params.previous,
                &params.side_branch,
                &mutation_json,
            ) {
                Ok(agreement) => AgreementV2DocumentResult {
                    success: true,
                    agreement: Some(agreement),
                    error: None,
                },
                Err(e) => AgreementV2DocumentResult {
                    success: false,
                    agreement: None,
                    error: Some(e.to_string()),
                },
            };
            let serialized =
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e));
            inject_meta(&serialized, None)
        }
    }

    // =========================================================================
    // Document Sign / Verify tools
    // =========================================================================

    /// Sign arbitrary JSON content to create a cryptographically signed JACS document.
    #[tool(
        name = "jacs_sign_document",
        description = "Sign arbitrary JSON content to create a signed JACS document for attestation."
    )]
    pub async fn jacs_sign_document(
        &self,
        Parameters(params): Parameters<SignDocumentParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_sign_document", &params) {
            return denied;
        }
        // Validate content is valid JSON
        let content_value: serde_json::Value =
            match jacs::strict_json::parse_strict_json(&params.content) {
                Ok(v) => v,
                Err(e) => {
                    let result = SignDocumentResult {
                        success: false,
                        signed_document: None,
                        content_hash: None,
                        jacs_document_id: None,
                        message: "Content is not valid JSON".to_string(),
                        error: Some(e.to_string()),
                    };
                    return serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|e| format!("Error: {}", e));
                }
            };

        // The local MCP grant is content provenance, not authority to mint
        // caller-selected identity/config/protocol documents. Preserve every
        // supplied field as nested content; JACS owns the outer envelope.
        let doc_to_sign = serde_json::json!({
            "jacsType": "document",
            "jacsLevel": "raw",
            "content": content_value,
            "contentType": params.content_type.as_deref().unwrap_or("application/json"),
        })
        .to_string();

        // Sign via create_document (no_save=true)
        match self
            .agent
            .create_document(&doc_to_sign, None, None, true, None, None)
        {
            Ok(signed_doc_string) => {
                // Extract document ID and compute content hash
                let doc_id = extract_document_lookup_key_from_str(&signed_doc_string);

                let hash = hex::encode(Sha256::digest(signed_doc_string.as_bytes()));

                let result = SignDocumentResult {
                    success: true,
                    signed_document: Some(signed_doc_string),
                    content_hash: Some(hash),
                    jacs_document_id: doc_id,
                    message:
                        "Content signed by the configured local agent; this is provenance, not human approval or proof that the content is true"
                            .to_string(),
                    error: None,
                };
                let serialized = serde_json::to_string_pretty(&result)
                    .unwrap_or_else(|e| format!("Error: {}", e));
                inject_meta(&serialized, Some(&content_value))
            }
            Err(e) => {
                let result = SignDocumentResult {
                    success: false,
                    signed_document: None,
                    content_hash: None,
                    jacs_document_id: None,
                    message: "Failed to sign document".to_string(),
                    error: Some(e.to_string()),
                };
                let serialized = serde_json::to_string_pretty(&result)
                    .unwrap_or_else(|e| format!("Error: {}", e));
                inject_meta(&serialized, None)
            }
        }
    }

    /// Verify a signed JACS document given its full JSON string.
    #[tool(
        name = "jacs_verify_document",
        description = "Verify exact submitted JACS document bytes with a caller-selected raw public key and algorithm. Integrity only; does not establish identity or authorization. `unsigned_sections` names top-level sections that the signature does not cover."
    )]
    pub async fn jacs_verify_document(
        &self,
        Parameters(params): Parameters<VerifyDocumentParams>,
    ) -> String {
        if params.document.is_empty() {
            tracing::warn!(
                event = "mcp_verification_failed",
                tool = "jacs_verify_document",
                reason = "empty_document",
                "MCP document verification rejected"
            );
            let result = VerifyDocumentResult {
                success: false,
                valid: false,
                signer_id: None,
                message: "Document string is empty".to_string(),
                error: Some("EMPTY_DOCUMENT".to_string()),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        // Verification-only MCP never loads a signing identity. The caller
        // selects exact public bytes and the reduced verifier checks those
        // submitted document bytes directly without storage or key discovery.
        let verification = jacs::verification::NonSigningVerifier::new().and_then(|verifier| {
            verifier.verify_with_key(
                &params.document,
                &params.public_key,
                &params.algorithm,
                None,
            )
        });
        match verification {
            Ok(report) => {
                if !report.integrity_valid {
                    tracing::warn!(
                        event = "mcp_verification_failed",
                        tool = "jacs_verify_document",
                        reason = "integrity_check_failed",
                        "MCP document verification failed"
                    );
                }
                // Try to extract signer ID from the document
                let document = jacs::strict_json::parse_strict_json(&params.document).ok();
                let signer_id = document.as_ref().and_then(|v| {
                    v.get("jacsSignature")
                        .and_then(|sig| sig.get("agentId").or_else(|| sig.get("agentID")))
                        .and_then(|id| id.as_str())
                        .map(String::from)
                });
                let unsigned = document
                    .filter(|_| report.integrity_valid)
                    .map(|v| jacs::verification::unsigned_sections(&v))
                    .unwrap_or_default();

                let result = VerifyDocumentResult {
                    success: true,
                    valid: report.integrity_valid,
                    signer_id,
                    message: if report.integrity_valid {
                        "Document integrity verified with the supplied key; identity, trust, authorization, human approval, truth, freshness and revocation are not established".to_string()
                    } else {
                        "Document signature verification failed".to_string()
                    },
                    error: (!report.errors.is_empty()).then(|| report.errors.join("; ")),
                };
                if unsigned.is_empty() {
                    return serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|e| format!("Error: {}", e));
                }
                // Added to the JSON only: outside code can build the struct.
                let mut value = serde_json::to_value(&result).unwrap_or_default();
                value["unsigned_sections"] = serde_json::json!(unsigned);
                serde_json::to_string_pretty(&value).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Err(e) => {
                tracing::warn!(
                    event = "mcp_verification_failed",
                    tool = "jacs_verify_document",
                    reason = "verification_rejected",
                    "MCP document verification rejected"
                );
                let result = VerifyDocumentResult {
                    success: false,
                    valid: false,
                    signer_id: None,
                    message: format!("Verification failed: {}", e),
                    error: Some(e.to_string()),
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
        }
    }

    // =========================================================================
    // A2A Artifact Wrapping/Verification Tools
    // =========================================================================

    /// Wrap an A2A artifact with JACS provenance signature.
    #[tool(
        name = "jacs_wrap_a2a_artifact",
        description = "Wrap an A2A artifact with JACS provenance signature."
    )]
    pub async fn jacs_wrap_a2a_artifact(
        &self,
        Parameters(params): Parameters<WrapA2aArtifactParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_wrap_a2a_artifact", &params) {
            return denied;
        }
        if params.artifact_json.is_empty() {
            let result = WrapA2aArtifactResult {
                success: false,
                wrapped_artifact: None,
                message: "Artifact JSON is empty".to_string(),
                error: Some("EMPTY_ARTIFACT".to_string()),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        #[allow(deprecated)]
        match self.agent.wrap_a2a_artifact(
            &params.artifact_json,
            &params.artifact_type,
            params.parent_signatures.as_deref(),
        ) {
            Ok(wrapped_json) => {
                let result = WrapA2aArtifactResult {
                    success: true,
                    wrapped_artifact: Some(wrapped_json),
                    message: "Artifact wrapped with JACS provenance".to_string(),
                    error: None,
                };
                let serialized = serde_json::to_string_pretty(&result)
                    .unwrap_or_else(|e| format!("Error: {}", e));
                inject_meta(&serialized, None)
            }
            Err(e) => {
                let result = WrapA2aArtifactResult {
                    success: false,
                    wrapped_artifact: None,
                    message: "Failed to wrap artifact".to_string(),
                    error: Some(e.to_string()),
                };
                let serialized = serde_json::to_string_pretty(&result)
                    .unwrap_or_else(|e| format!("Error: {}", e));
                inject_meta(&serialized, None)
            }
        }
    }

    /// Verify a JACS-wrapped A2A artifact.
    #[tool(
        name = "jacs_verify_a2a_artifact",
        description = "Verify a JACS-wrapped A2A artifact's signature and hash."
    )]
    pub async fn jacs_verify_a2a_artifact(
        &self,
        Parameters(params): Parameters<VerifyA2aArtifactParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_verify_a2a_artifact", &params) {
            return denied;
        }
        if params.wrapped_artifact.is_empty() {
            let result = VerifyA2aArtifactResult {
                success: false,
                valid: false,
                verification_details: None,
                message: "Wrapped artifact JSON is empty".to_string(),
                error: Some("EMPTY_ARTIFACT".to_string()),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        match self.agent.verify_a2a_artifact(&params.wrapped_artifact) {
            Ok(details_json) => {
                let valid = extract_verify_a2a_valid(&details_json);
                let result = VerifyA2aArtifactResult {
                    success: true,
                    valid,
                    verification_details: Some(details_json),
                    message: if valid {
                        "Artifact verified successfully".to_string()
                    } else {
                        "Artifact verification found issues".to_string()
                    },
                    error: None,
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Err(e) => {
                let result = VerifyA2aArtifactResult {
                    success: false,
                    valid: false,
                    verification_details: None,
                    message: "Artifact verification failed".to_string(),
                    error: Some(e.to_string()),
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
        }
    }

    /// Assess the trust level of a remote A2A agent.
    #[tool(
        name = "jacs_assess_a2a_agent",
        description = "Assess trust level of a remote A2A agent given its Agent Card."
    )]
    pub async fn jacs_assess_a2a_agent(
        &self,
        Parameters(params): Parameters<AssessA2aAgentParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_assess_a2a_agent", &params) {
            return denied;
        }
        if params.agent_card_json.is_empty() {
            let result = AssessA2aAgentResult {
                success: false,
                allowed: false,
                trust_level: None,
                first_contact: false,
                policy: None,
                reason: None,
                message: "Agent Card JSON is empty".to_string(),
                error: Some("EMPTY_AGENT_CARD".to_string()),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        let policy_str = params.policy.as_deref().unwrap_or("verified");

        match self
            .agent
            .assess_a2a_agent(&params.agent_card_json, policy_str)
        {
            Ok(assessment_json) => {
                // Parse the assessment to extract fields for our result type
                let assessment: serde_json::Value =
                    jacs::strict_json::parse_strict_json(&assessment_json).unwrap_or_default();
                let allowed = assessment
                    .get("allowed")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                // TrustAssessment serializes camelCase; accept snake_case too
                // for robustness against older payloads.
                let trust_level = assessment
                    .get("trustLevel")
                    .or_else(|| assessment.get("trust_level"))
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let policy = assessment
                    .get("policy")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let reason = assessment
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                // SECURITY (A2A-1): surface first-contact so the client can
                // refuse to treat origin-control as proof of identity.
                let first_contact = assessment
                    .get("firstContact")
                    .or_else(|| assessment.get("first_contact"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                let result = AssessA2aAgentResult {
                    success: true,
                    allowed,
                    trust_level,
                    first_contact,
                    policy,
                    reason: reason.clone(),
                    message: reason.unwrap_or_else(|| "Assessment complete".to_string()),
                    error: None,
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Err(e) => {
                let result = AssessA2aAgentResult {
                    success: false,
                    allowed: false,
                    trust_level: None,
                    first_contact: false,
                    policy: Some(policy_str.to_string()),
                    reason: None,
                    message: "Trust assessment failed".to_string(),
                    error: Some(e.to_string()),
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
        }
    }

    // =========================================================================
    // Agent Card & Well-Known Tools
    // =========================================================================

    /// Export this agent's A2A Agent Card.
    #[tool(
        name = "jacs_export_agent_card",
        description = "Export this agent's A2A Agent Card as JSON for discovery."
    )]
    pub async fn jacs_export_agent_card(
        &self,
        Parameters(_params): Parameters<ExportAgentCardParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_export_agent_card", &_params) {
            return denied;
        }
        match self.agent.export_agent_card() {
            Ok(card_json) => {
                let result = ExportAgentCardResult {
                    success: true,
                    agent_card: Some(card_json),
                    message: "Agent Card exported successfully".to_string(),
                    error: None,
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Err(e) => {
                let result = ExportAgentCardResult {
                    success: false,
                    agent_card: None,
                    message: "Failed to export Agent Card".to_string(),
                    error: Some(e.to_string()),
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
        }
    }

    /// Generate the stable, identity-bound .well-known documents for A2A discovery.
    #[tool(
        name = "jacs_generate_well_known",
        description = "Generate A2A discovery signed directly by the stable ML-DSA-87 root, or explicitly select ES256 compatibility with its native-root-signed binding."
    )]
    pub async fn jacs_generate_well_known(
        &self,
        Parameters(params): Parameters<GenerateWellKnownParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_generate_well_known", &params) {
            return denied;
        }
        match self
            .agent
            .generate_well_known_documents(params.a2a_algorithm.as_deref(), None)
        {
            Ok(docs_json) => {
                // Parse to count documents
                let count = jacs::strict_json::parse_strict_json(&docs_json)
                    .ok()
                    .and_then(|value| value.as_array().map(Vec::len))
                    .unwrap_or(0);
                let result = GenerateWellKnownResult {
                    success: true,
                    documents: Some(docs_json),
                    count,
                    message: format!("{} well-known document(s) generated", count),
                    error: None,
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Err(e) => {
                let result = GenerateWellKnownResult {
                    success: false,
                    documents: None,
                    count: 0,
                    message: "Failed to generate well-known documents".to_string(),
                    error: Some(e.to_string()),
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
        }
    }

    /// Export this agent's W3C did:wba identifier.
    #[tool(
        name = "jacs_w3c_export_did",
        description = "Export this agent's did:wba identifier for W3C AI Agent Protocol interop."
    )]
    pub async fn jacs_w3c_export_did(
        &self,
        Parameters(params): Parameters<W3cOriginParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_w3c_export_did", &params) {
            return denied;
        }
        let result = match self.with_agent(|agent| {
            jacs::w3c::export_did_identifier_with_options(
                agent,
                jacs::w3c::W3cDidOptions {
                    origin: params.origin,
                },
            )
        }) {
            Ok(did) => W3cDidResult {
                success: true,
                did: Some(did),
                message: "W3C DID exported successfully".to_string(),
                error: None,
            },
            Err(e) => W3cDidResult {
                success: false,
                did: None,
                message: "Failed to export W3C DID".to_string(),
                error: Some(e),
            },
        };
        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
    }

    /// Export this agent's W3C DID document.
    #[tool(
        name = "jacs_w3c_export_did_document",
        description = "Export this agent's W3C did:wba DID document."
    )]
    pub async fn jacs_w3c_export_did_document(
        &self,
        Parameters(params): Parameters<W3cOriginParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_w3c_export_did_document", &params) {
            return denied;
        }
        let result = match self.with_agent(|agent| {
            jacs::w3c::export_did_document(
                agent,
                jacs::w3c::W3cDidOptions {
                    origin: params.origin,
                },
            )
        }) {
            Ok(document) => W3cJsonDocumentResult {
                success: true,
                document: Some(document),
                message: "W3C DID document exported successfully".to_string(),
                error: None,
            },
            Err(e) => W3cJsonDocumentResult {
                success: false,
                document: None,
                message: "Failed to export W3C DID document".to_string(),
                error: Some(e),
            },
        };
        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
    }

    /// Export this agent's W3C agent description.
    #[tool(
        name = "jacs_w3c_export_agent_description",
        description = "Export this agent's W3C agent description document."
    )]
    pub async fn jacs_w3c_export_agent_description(
        &self,
        Parameters(params): Parameters<W3cOriginParams>,
    ) -> String {
        if let Some(denied) =
            self.local_signing_denial("jacs_w3c_export_agent_description", &params)
        {
            return denied;
        }
        let result = match self.with_agent(|agent| {
            jacs::w3c::export_agent_description(
                agent,
                jacs::w3c::W3cDidOptions {
                    origin: params.origin,
                },
            )
        }) {
            Ok(document) => W3cJsonDocumentResult {
                success: true,
                document: Some(document),
                message: "W3C agent description exported successfully".to_string(),
                error: None,
            },
            Err(e) => W3cJsonDocumentResult {
                success: false,
                document: None,
                message: "Failed to export W3C agent description".to_string(),
                error: Some(e),
            },
        };
        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
    }

    /// Generate W3C well-known discovery documents.
    #[tool(
        name = "jacs_w3c_generate_well_known",
        description = "Generate W3C well-known discovery documents keyed by path."
    )]
    pub async fn jacs_w3c_generate_well_known(
        &self,
        Parameters(params): Parameters<W3cOriginParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_w3c_generate_well_known", &params) {
            return denied;
        }
        let result = match self.with_agent(|agent| {
            jacs::w3c::generate_w3c_well_known_documents(
                agent,
                jacs::w3c::W3cDidOptions {
                    origin: params.origin,
                },
            )
        }) {
            Ok(documents) => {
                let count = documents.len();
                let mut by_path = serde_json::Map::new();
                for (path, document) in documents {
                    by_path.insert(path, document);
                }
                W3cWellKnownResult {
                    success: true,
                    documents: Some(serde_json::Value::Object(by_path)),
                    count,
                    message: format!("{} W3C discovery document(s) generated", count),
                    error: None,
                }
            }
            Err(e) => W3cWellKnownResult {
                success: false,
                documents: None,
                count: 0,
                message: "Failed to generate W3C discovery documents".to_string(),
                error: Some(e),
            },
        };
        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
    }

    /// Create a request-bound DID authentication proof.
    #[tool(
        name = "jacs_w3c_sign_request",
        description = "Create a request-bound DID authentication proof for a concrete HTTP request."
    )]
    pub async fn jacs_w3c_sign_request(
        &self,
        Parameters(params): Parameters<W3cSignRequestParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_w3c_sign_request", &params) {
            return denied;
        }
        let result = match self.with_agent_mut(|agent| {
            jacs::w3c::build_request_proof(
                agent,
                jacs::w3c::W3cRequestProofParams {
                    method: params.method,
                    url: params.url,
                    body: params.body,
                    nonce: params.nonce,
                    created: params.created,
                    origin: params.origin,
                },
            )
        }) {
            Ok(proof) => W3cRequestProofResult {
                success: true,
                proof: Some(proof),
                message: "W3C request proof signed successfully".to_string(),
                error: None,
            },
            Err(e) => W3cRequestProofResult {
                success: false,
                proof: None,
                message: "Failed to sign W3C request proof".to_string(),
                error: Some(e),
            },
        };
        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
    }

    /// Verify a request-bound DID authentication proof.
    #[tool(
        name = "jacs_w3c_verify_request",
        description = "Verify a request-bound DID authentication proof against a resolved DID document."
    )]
    pub async fn jacs_w3c_verify_request(
        &self,
        Parameters(params): Parameters<W3cVerifyRequestParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_w3c_verify_request", &params) {
            return denied;
        }
        let verifier = jacs::get_empty_agent();
        let result = match jacs::w3c::verify_request_proof_for_request(
            &verifier,
            &params.proof_json,
            &params.did_document_json,
            params.body.as_deref(),
            params.max_age_seconds.unwrap_or(300),
            params.method.as_deref(),
            params.url.as_deref(),
        ) {
            Ok(verification) => W3cVerifyRequestResult {
                success: true,
                verification: Some(verification),
                // SECURITY: the DID document was supplied by the caller and was
                // NOT independently resolved or trust-pinned, so this is
                // proof-of-possession only — it does not establish that the
                // signer owns the claimed DID.
                did_document_trusted: false,
                message: "W3C request proof cryptographically verified against the \
                          CALLER-SUPPLIED DID document (proof-of-possession). The DID document \
                          was NOT independently resolved or trust-pinned, so this does not by \
                          itself prove the signer's identity."
                    .to_string(),
                error: None,
            },
            Err(e) => W3cVerifyRequestResult {
                success: false,
                verification: None,
                did_document_trusted: false,
                message: "Failed to verify W3C request proof".to_string(),
                error: Some(e.to_string()),
            },
        };
        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
    }

    /// Export the local agent's full JACS JSON document.
    #[tool(
        name = "jacs_export_agent",
        description = "Export the local agent's full JACS JSON document."
    )]
    pub async fn jacs_export_agent(
        &self,
        Parameters(_params): Parameters<ExportAgentParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_export_agent", &_params) {
            return denied;
        }
        match self.agent.get_agent_json() {
            Ok(agent_json) => {
                // Try to extract the agent ID from the JSON
                let agent_id = jacs::strict_json::parse_strict_json(&agent_json)
                    .ok()
                    .and_then(|v| v.get("jacsId").and_then(|id| id.as_str()).map(String::from));
                let result = ExportAgentResult {
                    success: true,
                    agent_json: Some(agent_json),
                    agent_id,
                    message: "Agent document exported successfully".to_string(),
                    error: None,
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Err(e) => {
                let result = ExportAgentResult {
                    success: false,
                    agent_json: None,
                    agent_id: None,
                    message: "Failed to export agent document".to_string(),
                    error: Some(e.to_string()),
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
        }
    }

    // =========================================================================
    // Trust Store Tools
    // =========================================================================

    /// Add an agent to the local trust store.
    ///
    /// The agent's self-signature is cryptographically verified before it is
    /// added. If verification fails, the agent is NOT trusted.
    #[tool(
        name = "jacs_trust_agent",
        description = "Add an agent to the local trust store after verifying its self-signature."
    )]
    pub async fn jacs_trust_agent(
        &self,
        Parameters(params): Parameters<TrustAgentParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_trust_agent", &params) {
            return denied;
        }
        if params.agent_json.is_empty() {
            let result = TrustAgentResult {
                success: false,
                agent_id: None,
                message: "Agent JSON is empty".to_string(),
                error: Some("EMPTY_AGENT_JSON".to_string()),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        match jacs_binding_core::trust_agent(&params.agent_json) {
            Ok(agent_id) => {
                let result = TrustAgentResult {
                    success: true,
                    agent_id: Some(agent_id.clone()),
                    message: format!("Agent {} added to trust store", agent_id),
                    error: None,
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Err(e) => {
                let result = TrustAgentResult {
                    success: false,
                    agent_id: None,
                    message: "Failed to trust agent".to_string(),
                    error: Some(e.to_string()),
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
        }
    }

    /// Remove an agent from the local trust store.
    ///
    /// # Security
    ///
    /// Untrusting requires `JACS_MCP_ALLOW_UNTRUST=true` environment variable.
    /// This prevents prompt injection attacks from removing trusted agents
    /// without user consent.
    #[tool(
        name = "jacs_untrust_agent",
        description = "Remove an agent from the local trust store. Requires JACS_MCP_ALLOW_UNTRUST=true."
    )]
    pub async fn jacs_untrust_agent(
        &self,
        Parameters(params): Parameters<UntrustAgentParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_untrust_agent", &params) {
            return denied;
        }
        // Security check: Untrusting must be explicitly enabled
        if !self.untrust_allowed {
            let result = UntrustAgentResult {
                success: false,
                agent_id: params.agent_id.clone(),
                message: "Untrusting is disabled for security. \
                          To enable, set JACS_MCP_ALLOW_UNTRUST=true environment variable \
                          when starting the MCP server."
                    .to_string(),
                error: Some("UNTRUST_DISABLED".to_string()),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        if params.agent_id.is_empty() {
            let result = UntrustAgentResult {
                success: false,
                agent_id: params.agent_id.clone(),
                message: "Agent ID is empty".to_string(),
                error: Some("EMPTY_AGENT_ID".to_string()),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        match jacs_binding_core::untrust_agent(&params.agent_id) {
            Ok(()) => {
                let result = UntrustAgentResult {
                    success: true,
                    agent_id: params.agent_id.clone(),
                    message: format!("Agent {} removed from trust store", params.agent_id),
                    error: None,
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Err(e) => {
                let result = UntrustAgentResult {
                    success: false,
                    agent_id: params.agent_id.clone(),
                    message: "Failed to untrust agent".to_string(),
                    error: Some(e.to_string()),
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
        }
    }

    /// List all trusted agent IDs in the local trust store.
    #[tool(
        name = "jacs_list_trusted_agents",
        description = "List all agent IDs in the local trust store."
    )]
    pub async fn jacs_list_trusted_agents(
        &self,
        Parameters(_params): Parameters<ListTrustedAgentsParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_list_trusted_agents", &_params) {
            return denied;
        }
        match jacs_binding_core::list_trusted_agents() {
            Ok(agent_ids) => {
                let count = agent_ids.len();
                let result = ListTrustedAgentsResult {
                    success: true,
                    agent_ids,
                    count,
                    message: format!("{} trusted agent(s) found", count),
                    error: None,
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Err(e) => {
                let result = ListTrustedAgentsResult {
                    success: false,
                    agent_ids: vec![],
                    count: 0,
                    message: "Failed to list trusted agents".to_string(),
                    error: Some(e.to_string()),
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
        }
    }

    /// Check whether a specific agent is in the local trust store.
    #[tool(
        name = "jacs_is_trusted",
        description = "Check whether a specific agent is in the local trust store."
    )]
    pub async fn jacs_is_trusted(&self, Parameters(params): Parameters<IsTrustedParams>) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_is_trusted", &params) {
            return denied;
        }
        if params.agent_id.is_empty() {
            let result = IsTrustedResult {
                success: false,
                agent_id: params.agent_id.clone(),
                trusted: false,
                message: "Agent ID is empty".to_string(),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        let trusted = jacs_binding_core::is_trusted(&params.agent_id);
        let result = IsTrustedResult {
            success: true,
            agent_id: params.agent_id.clone(),
            trusted,
            message: if trusted {
                format!("Agent {} is trusted", params.agent_id)
            } else {
                format!("Agent {} is NOT trusted", params.agent_id)
            },
        };
        serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
    }

    /// Retrieve the full agent JSON document for a trusted agent.
    #[tool(
        name = "jacs_get_trusted_agent",
        description = "Retrieve the full agent JSON for a trusted agent from the local trust store."
    )]
    pub async fn jacs_get_trusted_agent(
        &self,
        Parameters(params): Parameters<GetTrustedAgentParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_get_trusted_agent", &params) {
            return denied;
        }
        if params.agent_id.is_empty() {
            let result = GetTrustedAgentResult {
                success: false,
                agent_id: params.agent_id.clone(),
                agent_json: None,
                message: "Agent ID is empty".to_string(),
                error: Some("EMPTY_AGENT_ID".to_string()),
            };
            return serde_json::to_string_pretty(&result)
                .unwrap_or_else(|e| format!("Error: {}", e));
        }

        match jacs_binding_core::get_trusted_agent(&params.agent_id) {
            Ok(agent_json) => {
                let result = GetTrustedAgentResult {
                    success: true,
                    agent_id: params.agent_id.clone(),
                    agent_json: Some(agent_json),
                    message: format!("Retrieved trusted agent {}", params.agent_id),
                    error: None,
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Err(e) => {
                let result = GetTrustedAgentResult {
                    success: false,
                    agent_id: params.agent_id.clone(),
                    agent_json: None,
                    message: "Failed to get trusted agent".to_string(),
                    error: Some(e.to_string()),
                };
                serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
            }
        }
    }

    // =========================================================================
    // Attestation Tools (requires `attestation` feature)
    // =========================================================================

    /// Create a signed attestation document with subject, claims, and optional evidence.
    ///
    /// Requires the binary to be built with the `attestation` feature.
    #[tool(
        name = "jacs_attest_create",
        description = "Create a signed attestation document. Provide a JSON string with: subject (type, id, digests), claims (name, value, confidence, assuranceLevel), and optional evidence, derivation, and policyContext."
    )]
    pub async fn jacs_attest_create(
        &self,
        Parameters(params): Parameters<AttestCreateParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_attest_create", &params) {
            return denied;
        }
        #[cfg(feature = "attestation")]
        {
            match self.agent.create_attestation(&params.params_json) {
                Ok(result) => result,
                Err(e) => {
                    let error = serde_json::json!({
                        "error": true,
                        "message": format!("Failed to create attestation: {}", e),
                    });
                    serde_json::to_string_pretty(&error).unwrap_or_else(|e| format!("Error: {}", e))
                }
            }
        }
        #[cfg(not(feature = "attestation"))]
        {
            let _ = params;
            serde_json::json!({
                "error": true,
                "message": "Attestation feature not available. Rebuild with --features attestation."
            })
            .to_string()
        }
    }

    /// Verify an attestation document's cryptographic validity and optionally check evidence.
    ///
    /// Local tier: checks signature + hash only (fast).
    /// Full tier (full=true): also checks evidence digests, freshness, and derivation chain.
    #[tool(
        name = "jacs_attest_verify",
        description = "Verify an attestation document. Provide a document_key in 'jacsId:jacsVersion' format. Set full=true for evidence and chain verification."
    )]
    pub async fn jacs_attest_verify(
        &self,
        Parameters(params): Parameters<AttestVerifyParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_attest_verify", &params) {
            return denied;
        }
        #[cfg(feature = "attestation")]
        {
            let result = if params.full {
                self.agent.verify_attestation_full(&params.document_key)
            } else {
                self.agent.verify_attestation(&params.document_key)
            };

            match result {
                Ok(json) => json,
                Err(e) => {
                    let error = serde_json::json!({
                        "error": true,
                        "valid": false,
                        "message": format!("Failed to verify attestation: {}", e),
                    });
                    serde_json::to_string_pretty(&error).unwrap_or_else(|e| format!("Error: {}", e))
                }
            }
        }
        #[cfg(not(feature = "attestation"))]
        {
            let _ = params;
            serde_json::json!({
                "error": true,
                "valid": false,
                "message": "Attestation feature not available. Rebuild with --features attestation."
            })
            .to_string()
        }
    }

    /// Lift an existing signed document into an attestation with additional claims.
    ///
    /// Takes a signed JACS document and wraps it in an attestation that references
    /// the original document as its subject.
    #[tool(
        name = "jacs_attest_lift",
        description = "Lift an existing signed JACS document into an attestation. Provide the signed document JSON and a JSON array of claims."
    )]
    pub async fn jacs_attest_lift(
        &self,
        Parameters(params): Parameters<AttestLiftParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_attest_lift", &params) {
            return denied;
        }
        #[cfg(feature = "attestation")]
        {
            match self
                .agent
                .lift_to_attestation(&params.signed_doc_json, &params.claims_json)
            {
                Ok(result) => result,
                Err(e) => {
                    let error = serde_json::json!({
                        "error": true,
                        "message": format!("Failed to lift to attestation: {}", e),
                    });
                    serde_json::to_string_pretty(&error).unwrap_or_else(|e| format!("Error: {}", e))
                }
            }
        }
        #[cfg(not(feature = "attestation"))]
        {
            let _ = params;
            serde_json::json!({
                "error": true,
                "message": "Attestation feature not available. Rebuild with --features attestation."
            })
            .to_string()
        }
    }
    /// Export a signed attestation as a DSSE (Dead Simple Signing Envelope) for
    /// in-toto/SLSA compatibility.
    #[tool(
        name = "jacs_attest_export_dsse",
        description = "Export an attestation as a DSSE envelope for in-toto/SLSA compatibility."
    )]
    pub async fn jacs_attest_export_dsse(
        &self,
        Parameters(params): Parameters<AttestExportDsseParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_attest_export_dsse", &params) {
            return denied;
        }
        #[cfg(feature = "attestation")]
        {
            match self.agent.export_attestation_dsse(&params.attestation_json) {
                Ok(result) => result,
                Err(e) => {
                    let error = serde_json::json!({
                        "error": true,
                        "message": format!("Failed to export DSSE envelope: {}", e),
                    });
                    serde_json::to_string_pretty(&error).unwrap_or_else(|e| format!("Error: {}", e))
                }
            }
        }
        #[cfg(not(feature = "attestation"))]
        {
            let _ = params;
            serde_json::json!({
                "error": true,
                "message": "Attestation feature not available. Rebuild with --features attestation."
            })
            .to_string()
        }
    }

    /// Sign a text/markdown file in place by appending an inline JACS signature
    /// block (PRD §4.1).
    #[tool(
        name = "jacs_sign_text",
        description = "Sign a text/markdown file in place with an inline JACS signature block."
    )]
    pub async fn jacs_sign_text(&self, Parameters(params): Parameters<SignTextParams>) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_sign_text", &params) {
            return denied;
        }
        let resolved_input =
            match self.resolve_file_path(&params.file_path, crate::path_policy::PathKind::Input) {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(e) => {
                    return inline_text_error_envelope(
                        &params.file_path,
                        "Path validation failed",
                        format!("PATH_POLICY_BLOCKED: {}", e),
                    );
                }
            };
        if !params.no_backup.unwrap_or(false)
            && let Err(error) = self.check_file_backup(&params.file_path)
        {
            return inline_text_error_envelope(
                &params.file_path,
                "Backup path validation failed",
                format!("PATH_POLICY_BLOCKED: {error}"),
            );
        }

        let simple_agent = match self.simple_agent.as_ref() {
            Some(sa) => Arc::clone(sa),
            None => {
                return inline_text_error_envelope(
                    &params.file_path,
                    "MCP server has no SimpleAgent loaded",
                    "MCP_SERVER_NOT_INITIALIZED: set JACS_CONFIG to a valid agent config"
                        .to_string(),
                );
            }
        };

        let opts = jacs::simple::SignTextOptions {
            backup: !params.no_backup.unwrap_or(false),
            allow_duplicate: false,
            unsafe_bak_mode: None,
        };

        let file_path = resolved_input;
        let result = tokio::task::spawn_blocking(move || {
            jacs::simple::advanced::sign_text_file(&simple_agent, &file_path, opts)
        })
        .await;

        let outcome = match result {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => {
                return inline_text_error_envelope(
                    &params.file_path,
                    "Failed to sign text file",
                    e.to_string(),
                );
            }
            Err(join_err) => {
                return inline_text_error_envelope(
                    &params.file_path,
                    "Sign worker panicked",
                    join_err.to_string(),
                );
            }
        };

        let signer_id = self
            .simple_agent
            .as_ref()
            .and_then(|sa| sa.key_id().ok())
            .filter(|s| !s.is_empty());
        let result = SignTextResult {
            success: true,
            file_path: outcome.path,
            signers_added: outcome.signers_added,
            backup_path: outcome.backup_path,
            message: if outcome.signers_added == 0 {
                "File already signed by this agent (idempotent no-op)".to_string()
            } else {
                "Inline JACS signature appended".to_string()
            },
            error: None,
        };
        // Override signer_id from header (the wrapper outcome doesn't carry it).
        let mut value = serde_json::to_value(&result).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(sid) = signer_id
            && let Some(obj) = value.as_object_mut()
        {
            obj.insert("signer_id".to_string(), serde_json::Value::String(sid));
        }
        serde_json::to_string_pretty(&value).unwrap_or_else(|e| format!("Error: {}", e))
    }

    /// Verify inline JACS signatures in a text/markdown file (PRD §4.1, C1).
    #[tool(
        name = "jacs_verify_text",
        description = "Verify inline JACS signatures in a text/markdown file. Check `valid` and who signed, not `status`: `valid` is true when every signature is valid for the current text. Permissive by default; pass strict:true for hard-fail on missing signature."
    )]
    pub async fn jacs_verify_text(
        &self,
        Parameters(params): Parameters<VerifyTextParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_verify_text", &params) {
            return denied;
        }
        // PRD §4.2.6 / R-003: full six-layer path policy.
        let resolved_input =
            match self.resolve_file_path(&params.file_path, crate::path_policy::PathKind::Input) {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(e) => {
                    return verify_text_error_envelope(
                        &params.file_path,
                        "Path validation failed",
                        format!("PATH_POLICY_BLOCKED: {}", e),
                    );
                }
            };

        let simple_agent = match self.simple_agent.as_ref() {
            Some(sa) => Arc::clone(sa),
            None => {
                return verify_text_error_envelope(
                    &params.file_path,
                    "MCP server has no SimpleAgent loaded",
                    "MCP_SERVER_NOT_INITIALIZED".to_string(),
                );
            }
        };

        let strict = params.strict.unwrap_or(false);
        // SECURITY (verify-trust bypass): a caller-supplied key_dir is consulted
        // ahead of the trust store and would let an attacker shadow a trusted
        // signer's key. Default-deny; confine to the base dir when opted in.
        let key_dir = match self.resolve_key_dir_override(params.key_dir.as_deref()) {
            Ok(k) => k,
            Err(e) => {
                return verify_text_error_envelope(
                    &params.file_path,
                    "key_dir override rejected",
                    e,
                );
            }
        };
        let opts = jacs::inline::VerifyOptions { strict, key_dir };

        let file_path = resolved_input;
        let result = tokio::task::spawn_blocking(move || {
            jacs::simple::advanced::verify_text_file(&simple_agent, &file_path, opts)
        })
        .await;

        match result {
            Ok(Ok(result)) => verify_text_envelope(&result),
            Ok(Err(jacs::error::JacsError::MissingSignature(p))) if strict => {
                let envelope = VerifyTextResult {
                    success: false,
                    status: "missing_signature".to_string(),
                    signatures: vec![],
                    message: "Strict verification: no JACS signature block found".to_string(),
                    error: Some(format!("no JACS signature found in {}", p)),
                };
                verify_text_json(&envelope, false)
            }
            Ok(Err(e)) => {
                verify_text_error_envelope(&params.file_path, "Verification failed", e.to_string())
            }
            Err(join_err) => verify_text_error_envelope(
                &params.file_path,
                "Verify worker panicked",
                join_err.to_string(),
            ),
        }
    }

    /// Sign an image (PNG/JPEG/WebP) by embedding a JACS signature
    /// (PRD §4.2).
    #[tool(
        name = "jacs_sign_image",
        description = "Sign a PNG/JPEG/WebP image by embedding a JACS signature in format-native metadata. Robust mode hides it in the pixels of a PNG instead; a JPEG gets a standard signature."
    )]
    pub async fn jacs_sign_image(&self, Parameters(params): Parameters<SignImageParams>) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_sign_image", &params) {
            return denied;
        }
        // In-place signing is an explicit write. Distinct existing outputs
        // additionally require the operator's captured overwrite permission;
        // the caller's refuse_overwrite flag cannot grant that permission.
        let resolved_input =
            match self.resolve_file_path(&params.input_path, crate::path_policy::PathKind::Input) {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(e) => {
                    return sign_image_error_envelope(
                        &params.output_path,
                        "Path validation failed",
                        format!("PATH_POLICY_BLOCKED: {}", e),
                    );
                }
            };
        // For output, use resolve_output_path when it differs from input (a
        // distinct write target is governed by overwrite policy). When equal,
        // the operation is in-place and resolve_input_path applies.
        let resolved_output = if params.input_path == params.output_path {
            resolved_input.clone()
        } else {
            match self.resolve_file_path(&params.output_path, crate::path_policy::PathKind::Output)
            {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(e) => {
                    return sign_image_error_envelope(
                        &params.output_path,
                        "Path validation failed",
                        format!("PATH_POLICY_BLOCKED: {}", e),
                    );
                }
            }
        };
        if (params.input_path == params.output_path
            || std::path::Path::new(&resolved_output).exists())
            && let Err(error) = self.check_file_backup(&params.output_path)
        {
            return sign_image_error_envelope(
                &params.output_path,
                "Backup path validation failed",
                format!("PATH_POLICY_BLOCKED: {error}"),
            );
        }

        let simple_agent = match self.simple_agent.as_ref() {
            Some(sa) => Arc::clone(sa),
            None => {
                return sign_image_error_envelope(
                    &params.output_path,
                    "MCP server has no SimpleAgent loaded",
                    "MCP_SERVER_NOT_INITIALIZED".to_string(),
                );
            }
        };

        let opts = jacs::simple::SignImageOptions {
            robust: params.robust.unwrap_or(false),
            format_hint: params.format.clone(),
            refuse_overwrite: params.refuse_overwrite.unwrap_or(false),
            // PRD §4.2.4a: leave automatic backup decision to the lower layer
            // (default true on in-place, false on different out path).
            backup: true,
            unsafe_bak_mode: None,
        };

        let in_path = resolved_input;
        let out_path = resolved_output;
        let result = tokio::task::spawn_blocking(move || {
            jacs::simple::advanced::sign_image(&simple_agent, &in_path, &out_path, opts)
        })
        .await;

        match result {
            Ok(Ok(signed)) => {
                let envelope = SignImageResult {
                    success: true,
                    out_path: signed.out_path,
                    signer_id: Some(signed.signer_id),
                    format: Some(signed.format),
                    robust: signed.robust,
                    unsigned_display_data: signed.unsigned_display_data,
                    message: "Image signed".to_string(),
                    error: None,
                };
                serde_json::to_string_pretty(&envelope).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Ok(Err(e)) => sign_image_error_envelope(
                &params.output_path,
                "Failed to sign image",
                e.to_string(),
            ),
            Err(join_err) => sign_image_error_envelope(
                &params.output_path,
                "Sign-image worker panicked",
                join_err.to_string(),
            ),
        }
    }

    /// Verify an embedded JACS signature in an image (PRD §4.2, C1).
    #[tool(
        name = "jacs_verify_image",
        description = "Verify an embedded JACS signature in a PNG/JPEG/WebP image. Permissive by default; pass strict:true for hard-fail on missing signature or on data that a robust signature does not cover (unsigned_display_data)."
    )]
    pub async fn jacs_verify_image(
        &self,
        Parameters(params): Parameters<VerifyImageParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_verify_image", &params) {
            return denied;
        }
        // PRD §4.2.6 / R-003.
        let resolved_input =
            match self.resolve_file_path(&params.file_path, crate::path_policy::PathKind::Input) {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(e) => {
                    return verify_image_error_envelope(
                        &params.file_path,
                        "Path validation failed",
                        format!("PATH_POLICY_BLOCKED: {}", e),
                    );
                }
            };

        let simple_agent = match self.simple_agent.as_ref() {
            Some(sa) => Arc::clone(sa),
            None => {
                return verify_image_error_envelope(
                    &params.file_path,
                    "MCP server has no SimpleAgent loaded",
                    "MCP_SERVER_NOT_INITIALIZED".to_string(),
                );
            }
        };

        let strict = params.strict.unwrap_or(false);
        // SECURITY (verify-trust bypass): see jacs_verify_text. Default-deny a
        // caller-supplied key_dir; confine to the base dir when opted in.
        let key_dir = match self.resolve_key_dir_override(params.key_dir.as_deref()) {
            Ok(k) => k,
            Err(e) => {
                return verify_image_error_envelope(
                    &params.file_path,
                    "key_dir override rejected",
                    e,
                );
            }
        };
        let opts = jacs::simple::VerifyImageOptions {
            base: jacs::inline::VerifyOptions { strict, key_dir },
            scan_robust: params.robust.unwrap_or(false),
        };

        let file_path = resolved_input;
        let result = tokio::task::spawn_blocking(move || {
            jacs::simple::advanced::verify_image(&simple_agent, &file_path, opts)
        })
        .await;

        match result {
            Ok(Ok(media)) => {
                let status = media_status_string(&media.status);
                let success = matches!(
                    media.status,
                    jacs::simple::MediaVerifyStatus::Valid
                        | jacs::simple::MediaVerifyStatus::MissingSignature
                );
                let message = match &media.status {
                    jacs::simple::MediaVerifyStatus::Valid
                        if !media.unsigned_display_data.is_empty() =>
                    {
                        format!(
                            "Image signature valid, but it does not cover this data of the file: {}",
                            media.unsigned_display_data.join(", ")
                        )
                    }
                    jacs::simple::MediaVerifyStatus::Valid => "Image signature valid".to_string(),
                    jacs::simple::MediaVerifyStatus::InvalidSignature => {
                        "Image signature is invalid".to_string()
                    }
                    jacs::simple::MediaVerifyStatus::HashMismatch => {
                        "Image hash mismatch (content was modified)".to_string()
                    }
                    jacs::simple::MediaVerifyStatus::MissingSignature => {
                        "No JACS signature found in image".to_string()
                    }
                    jacs::simple::MediaVerifyStatus::KeyNotFound => {
                        "Signer's public key could not be resolved".to_string()
                    }
                    jacs::simple::MediaVerifyStatus::UnsupportedFormat => {
                        "Unsupported image format".to_string()
                    }
                    jacs::simple::MediaVerifyStatus::Malformed(s) => {
                        format!("Malformed signature: {}", s)
                    }
                };
                let error = match &media.status {
                    jacs::simple::MediaVerifyStatus::Malformed(s) => Some(s.clone()),
                    _ => None,
                };
                let envelope = VerifyImageResult {
                    success,
                    status,
                    signer_id: media.signer_id,
                    algorithm: media.algorithm,
                    format: media.format,
                    embedding_channels: media.embedding_channels,
                    unsigned_display_data: media.unsigned_display_data,
                    missing_display_data: media.missing_display_data,
                    message,
                    error,
                };
                serde_json::to_string_pretty(&envelope).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Ok(Err(jacs::error::JacsError::MissingSignature(p))) if strict => {
                let envelope = VerifyImageResult {
                    success: false,
                    status: "missing_signature".to_string(),
                    signer_id: None,
                    algorithm: None,
                    format: None,
                    embedding_channels: None,
                    unsigned_display_data: vec![],
                    missing_display_data: vec![],
                    message: "Strict verification: no JACS signature found in image".to_string(),
                    error: Some(format!("no JACS signature found in {}", p)),
                };
                serde_json::to_string_pretty(&envelope).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Ok(Err(e)) => {
                verify_image_error_envelope(&params.file_path, "Verification failed", e.to_string())
            }
            Err(join_err) => verify_image_error_envelope(
                &params.file_path,
                "Verify-image worker panicked",
                join_err.to_string(),
            ),
        }
    }

    /// Extract the JACS signature payload from a signed image (PRD §3.2).
    #[tool(
        name = "jacs_extract_media_signature",
        description = "Extract the JACS signature payload embedded in a PNG/JPEG/WebP image. Returns decoded JSON by default; pass raw_payload:true for the base64url wire form."
    )]
    pub async fn jacs_extract_media_signature(
        &self,
        Parameters(params): Parameters<ExtractMediaSignatureParams>,
    ) -> String {
        if let Some(denied) = self.local_signing_denial("jacs_extract_media_signature", &params) {
            return denied;
        }
        // PRD §4.2.6 / R-003.
        let resolved_input =
            match self.resolve_file_path(&params.file_path, crate::path_policy::PathKind::Input) {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(e) => {
                    return extract_media_error_envelope(
                        "Path validation failed",
                        format!("PATH_POLICY_BLOCKED: {}", e),
                    );
                }
            };

        let raw = params.raw_payload.unwrap_or(false);
        // R-011: scan_robust opt-in for the extract verb (parity with verify).
        let extract_opts = jacs::simple::types::ExtractMediaOptions {
            scan_robust: params.robust.unwrap_or(false),
        };
        let file_path = resolved_input;
        let result = tokio::task::spawn_blocking(move || {
            if raw {
                jacs::simple::advanced::extract_media_signature_raw_with_options(
                    &file_path,
                    extract_opts,
                )
            } else {
                jacs::simple::advanced::extract_media_signature_with_options(
                    &file_path,
                    extract_opts,
                )
            }
        })
        .await;

        match result {
            Ok(Ok(payload)) => {
                let envelope = ExtractMediaSignatureResult {
                    success: true,
                    present: payload.is_some(),
                    payload: payload.clone(),
                    message: if payload.is_some() {
                        "Extracted JACS signature payload".to_string()
                    } else {
                        "No JACS signature payload found in image".to_string()
                    },
                    error: None,
                };
                serde_json::to_string_pretty(&envelope).unwrap_or_else(|e| format!("Error: {}", e))
            }
            Ok(Err(e)) => extract_media_error_envelope("Extraction failed", e.to_string()),
            Err(join_err) => {
                extract_media_error_envelope("Extract worker panicked", join_err.to_string())
            }
        }
    }
}

// =============================================================================
// Helpers for the inline-text + media handlers (Task 09).
// =============================================================================

fn signature_status_string(s: &jacs::inline::SignatureStatus) -> String {
    match s {
        jacs::inline::SignatureStatus::Valid => "valid".to_string(),
        jacs::inline::SignatureStatus::InvalidSignature => "invalid_signature".to_string(),
        jacs::inline::SignatureStatus::HashMismatch => "hash_mismatch".to_string(),
        jacs::inline::SignatureStatus::KeyNotFound => "key_not_found".to_string(),
        jacs::inline::SignatureStatus::UnsupportedAlgorithm => "unsupported_algorithm".to_string(),
        jacs::inline::SignatureStatus::Malformed(_) => "malformed".to_string(),
    }
}

fn media_status_string(s: &jacs::simple::MediaVerifyStatus) -> String {
    match s {
        jacs::simple::MediaVerifyStatus::Valid => "valid".to_string(),
        jacs::simple::MediaVerifyStatus::InvalidSignature => "invalid_signature".to_string(),
        jacs::simple::MediaVerifyStatus::HashMismatch => "hash_mismatch".to_string(),
        jacs::simple::MediaVerifyStatus::MissingSignature => "missing_signature".to_string(),
        jacs::simple::MediaVerifyStatus::KeyNotFound => "key_not_found".to_string(),
        jacs::simple::MediaVerifyStatus::UnsupportedFormat => "unsupported_format".to_string(),
        jacs::simple::MediaVerifyStatus::Malformed(_) => "malformed".to_string(),
    }
}

fn inline_text_error_envelope(file_path: &str, message: &str, error: String) -> String {
    let result = SignTextResult {
        success: false,
        file_path: file_path.to_string(),
        signers_added: 0,
        backup_path: None,
        message: message.to_string(),
        error: Some(error),
    };
    serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
}

/// Answer of a completed text verification. As for images, `success` needs valid
/// signatures, or no signature at all (which `strict` turns into an error).
fn verify_text_envelope(result: &jacs::inline::VerifyTextResult) -> String {
    use jacs::inline::{SignatureStatus, VerifyTextResult as Outcome};
    let valid = result.is_valid();
    let (signatures, error) = match result {
        Outcome::Signed { signatures } => (signatures.as_slice(), None),
        Outcome::MissingSignature => (&[][..], None),
        Outcome::Malformed(reason) => (&[][..], Some(reason.clone())),
    };
    let valid_count = signatures
        .iter()
        .filter(|s| s.status == SignatureStatus::Valid)
        .count();
    let message = match result.status() {
        "missing_signature" => "No JACS signature block found in file".to_string(),
        "malformed" => "Signature block is malformed".to_string(),
        "hash_mismatch" => "Text hash mismatch (content was modified)".to_string(),
        "invalid_signature" => "Text signature is invalid".to_string(),
        _ if valid_count == signatures.len() => {
            format!("Verified {valid_count} signature block(s)")
        }
        _ if valid_count > 0 => format!(
            "{valid_count} of {} signature blocks valid for the current text",
            signatures.len()
        ),
        _ => "No signature could be checked: unknown signer key or algorithm".to_string(),
    };
    let envelope = VerifyTextResult {
        success: valid || matches!(result, Outcome::MissingSignature),
        status: result.status().to_string(),
        signatures: signatures
            .iter()
            .map(|s| SignatureEntry {
                signer_id: s.signer_id.clone(),
                algorithm: s.algorithm.clone(),
                timestamp: s.timestamp.clone(),
                status: signature_status_string(&s.status),
            })
            .collect(),
        message,
        error,
    };
    verify_text_json(&envelope, valid)
}

/// Adds `valid` to the JSON: outside code can build `VerifyTextResult`, so the
/// struct keeps its fields.
fn verify_text_json(result: &VerifyTextResult, valid: bool) -> String {
    let mut value = serde_json::to_value(result).unwrap_or_else(|_| serde_json::json!({}));
    value["valid"] = serde_json::Value::Bool(valid);
    serde_json::to_string_pretty(&value).unwrap_or_else(|e| format!("Error: {}", e))
}

fn verify_text_error_envelope(_file_path: &str, message: &str, error: String) -> String {
    let result = VerifyTextResult {
        success: false,
        status: "error".to_string(),
        signatures: vec![],
        message: message.to_string(),
        error: Some(error),
    };
    verify_text_json(&result, false)
}

fn sign_image_error_envelope(out_path: &str, message: &str, error: String) -> String {
    let result = SignImageResult {
        success: false,
        out_path: out_path.to_string(),
        signer_id: None,
        format: None,
        robust: false,
        unsigned_display_data: vec![],
        message: message.to_string(),
        error: Some(error),
    };
    serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
}

fn verify_image_error_envelope(_file_path: &str, message: &str, error: String) -> String {
    let result = VerifyImageResult {
        success: false,
        status: "error".to_string(),
        signer_id: None,
        algorithm: None,
        format: None,
        embedding_channels: None,
        unsigned_display_data: vec![],
        missing_display_data: vec![],
        message: message.to_string(),
        error: Some(error),
    };
    serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
}

fn extract_media_error_envelope(message: &str, error: String) -> String {
    let result = ExtractMediaSignatureResult {
        success: false,
        present: false,
        payload: None,
        message: message.to_string(),
        error: Some(error),
    };
    serde_json::to_string_pretty(&result).unwrap_or_else(|e| format!("Error: {}", e))
}

// Implement the tool handler for the server.
//
// We intentionally do NOT use #[tool_handler(router = ...)] here because
// the macro generates list_tools/call_tool that expose ALL compiled-in tools,
// ignoring the runtime profile. Instead we manually implement list_tools to
// return only profile-filtered tools, and call_tool to reject tools outside
// the active profile before delegating to the router.
impl ServerHandler for JacsMcpServer {
    fn get_info(&self) -> InitializeResult {
        let mut info = InitializeResult::default();
        let mut capabilities = ServerCapabilities::default();
        let mut tools = ToolsCapability::default();
        tools.list_changed = Some(false);
        capabilities.tools = Some(tools);
        info.capabilities = capabilities;
        info.server_info = Implementation::new("jacs-mcp", env!("CARGO_PKG_VERSION"))
            .with_title("JACS MCP Server")
            .with_website_url("https://humanassisted.github.io/JACS/");
        info.instructions = Some(self.active_instructions());
        info
    }

    /// Return only the tools that belong to the active runtime profile.
    ///
    /// This replaces the `#[tool_handler]`-generated `list_tools` which would
    /// expose ALL compiled-in tools regardless of the profile.
    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, rmcp::model::ErrorData> {
        Ok(
            rmcp::model::ListToolsResult::with_all_items(self.active_tools())
                .with_ttl_ms(TOOLS_LIST_CACHE_TTL_MS)
                .with_cache_scope(CacheScope::Public),
        )
    }

    /// Dispatch a tool call, but only if the tool is in the active profile.
    ///
    /// Tools outside the active profile are rejected with a descriptive error
    /// rather than being silently executed.
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, rmcp::model::ErrorData> {
        // Check that the requested tool is in the active profile.
        let active = self.active_tools();
        let tool_allowed = active.iter().any(|t| t.name == request.name);
        if !tool_allowed {
            // Never log arbitrary client strings or arguments: an unknown tool
            // name can contain content or credentials just like its arguments.
            // RMCP also logs returned JSON-RPC errors at WARN, so the wire error
            // must use the same safe name as our own diagnostic.
            let known_tool = Self::tools()
                .into_iter()
                .find(|tool| tool.name == request.name)
                .map(|tool| tool.name);
            tracing::warn!(
                event = "mcp_tool_scope_denied",
                tool = known_tool.as_deref().unwrap_or("unknown"),
                profile = self.profile().as_str(),
                reason = "tool_not_in_active_scope",
                "MCP tool call rejected before dispatch"
            );
            return Err(rmcp::model::ErrorData::invalid_params(
                format!(
                    "Tool '{}' is not available in the '{}' profile. Use tools/list for the authorized inventory. Local signing requires an explicitly loaded signed config; file tools additionally require JACS_MCP_BASE_DIR at startup. Key/trust administration is unavailable.",
                    known_tool.as_deref().unwrap_or("unknown"),
                    self.profile().as_str(),
                ),
                None,
            ));
        }
        let tcc = rmcp::handler::server::tool::ToolCallContext::new(self, request, context);
        self.tool_router.call(tcc).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tools_list_matches_compiled_features() {
        let available_tools = JacsMcpServer::tools();
        let names: Vec<&str> = available_tools.iter().map(|t| &*t.name).collect();

        // Total should match the compiled-in tool count
        assert_eq!(
            available_tools.len(),
            crate::tools::total_tool_count(),
            "tools() count should match total_tool_count()"
        );

        #[cfg(feature = "document-tools")]
        {
            assert!(names.contains(&"jacs_create_agent"));
            assert!(names.contains(&"jacs_sign_document"));
            assert!(names.contains(&"jacs_verify_document"));
        }

        #[cfg(feature = "key-tools")]
        {
            assert!(names.contains(&"jacs_reencrypt_key"));
            assert!(names.contains(&"jacs_export_agent_card"));
            assert!(names.contains(&"jacs_generate_well_known"));
            assert!(names.contains(&"jacs_export_agent"));
            assert!(names.contains(&"jacs_w3c_export_did"));
            assert!(names.contains(&"jacs_w3c_generate_well_known"));
        }

        #[cfg(feature = "search-tools")]
        assert!(names.contains(&"jacs_search"));

        #[cfg(feature = "trust-tools")]
        {
            assert!(names.contains(&"jacs_trust_agent"));
            assert!(names.contains(&"jacs_untrust_agent"));
            assert!(names.contains(&"jacs_list_trusted_agents"));
            assert!(names.contains(&"jacs_is_trusted"));
            assert!(names.contains(&"jacs_get_trusted_agent"));
        }

        // Retired schema-specific families are not exposed.
        assert!(!names.iter().any(|name| name.starts_with("jacs_message_")));
        assert!(!names.iter().any(|name| name.starts_with("jacs_memory_")));
        assert!(!names.iter().any(|name| name.starts_with("jacs_audit")));

        #[cfg(feature = "agreement-tools")]
        assert!(names.contains(&"jacs_create_agreement"));
        #[cfg(not(feature = "agreement-tools"))]
        assert!(!names.contains(&"jacs_create_agreement"));

        #[cfg(feature = "a2a-tools")]
        assert!(names.contains(&"jacs_wrap_a2a_artifact"));
        #[cfg(not(feature = "a2a-tools"))]
        assert!(!names.contains(&"jacs_wrap_a2a_artifact"));

        #[cfg(feature = "attestation-tools")]
        assert!(names.contains(&"jacs_attest_create"));
        #[cfg(not(feature = "attestation-tools"))]
        assert!(!names.contains(&"jacs_attest_create"));
    }

    #[test]
    fn test_create_agent_params_schema() {
        let schema = schemars::schema_for!(CreateAgentProgrammaticParams);
        let json = serde_json::to_string_pretty(&schema).unwrap();
        assert!(json.contains("name"));
        assert!(json.contains("password"));
        assert!(json.contains("algorithm"));
        assert!(json.contains("data_directory"));
        assert!(json.contains("key_directory"));
    }

    #[test]
    fn test_reencrypt_key_params_schema() {
        let schema = schemars::schema_for!(ReencryptKeyParams);
        let json = serde_json::to_string_pretty(&schema).unwrap();
        assert!(json.contains("old_password"));
        assert!(json.contains("new_password"));
    }

    #[test]
    fn test_extract_verify_a2a_valid_true() {
        assert!(extract_verify_a2a_valid(r#"{"valid":true}"#));
    }

    #[test]
    fn test_extract_verify_a2a_valid_missing_defaults_false() {
        assert!(!extract_verify_a2a_valid(r#"{"status":"ok"}"#));
    }

    #[test]
    fn test_extract_verify_a2a_valid_invalid_json_defaults_false() {
        assert!(!extract_verify_a2a_valid("not-json"));
    }

    #[test]
    fn test_is_registration_allowed_default() {
        // When env var is not set, should return false
        // SAFETY: This test runs in isolation and modifies test-specific env vars
        unsafe {
            std::env::remove_var("JACS_MCP_ALLOW_REGISTRATION");
        }
        assert!(!is_registration_allowed());
    }

    // SECURITY (#3): destructive key rotation must be opt-in, default-deny.
    #[test]
    #[serial_test::serial(mcp_env_gates)]
    fn test_is_key_rotation_disabled_by_default() {
        // SAFETY: serial-guarded env mutation.
        unsafe {
            std::env::remove_var("JACS_MCP_ALLOW_KEY_ROTATION");
        }
        assert!(!is_key_rotation_allowed());
    }

    #[test]
    #[serial_test::serial(mcp_env_gates)]
    fn test_is_key_rotation_allowed_opt_in() {
        // SAFETY: serial-guarded env mutation.
        unsafe {
            std::env::set_var("JACS_MCP_ALLOW_KEY_ROTATION", "true");
        }
        assert!(is_key_rotation_allowed());
        unsafe {
            std::env::remove_var("JACS_MCP_ALLOW_KEY_ROTATION");
        }
    }

    #[test]
    fn test_create_agreement_params_schema() {
        let schema = schemars::schema_for!(CreateAgreementParams);
        let json = serde_json::to_string_pretty(&schema).unwrap();
        assert!(json.contains("document"));
        assert!(json.contains("agent_ids"));
        assert!(json.contains("timeout"));
        assert!(json.contains("quorum"));
        assert!(json.contains("required_algorithms"));
        assert!(json.contains("minimum_strength"));
    }

    #[test]
    fn test_sign_agreement_params_schema() {
        let schema = schemars::schema_for!(SignAgreementParams);
        let json = serde_json::to_string_pretty(&schema).unwrap();
        assert!(json.contains("signed_agreement"));
        assert!(json.contains("agreement_fieldname"));
    }

    #[test]
    fn test_check_agreement_params_schema() {
        let schema = schemars::schema_for!(CheckAgreementParams);
        let json = serde_json::to_string_pretty(&schema).unwrap();
        assert!(json.contains("signed_agreement"));
    }

    #[cfg(feature = "agreement-tools")]
    #[test]
    fn test_tool_list_includes_agreement_tools() {
        // Verify the 3 agreement tools are registered when agreement-tools is enabled
        let compiled_tools = JacsMcpServer::tools();
        let names: Vec<&str> = compiled_tools
            .iter()
            .map(|tool| tool.name.as_ref())
            .collect();
        assert!(
            names.contains(&"jacs_create_agreement"),
            "Missing jacs_create_agreement"
        );
        assert!(
            names.contains(&"jacs_sign_agreement"),
            "Missing jacs_sign_agreement"
        );
        assert!(
            names.contains(&"jacs_check_agreement"),
            "Missing jacs_check_agreement"
        );
    }
}
