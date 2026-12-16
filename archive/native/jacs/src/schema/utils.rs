use crate::config::{NetworkCapability, ensure_network_access};
use crate::error::JacsError;
use jsonschema::Retrieve;
use serde_json::Value;
use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};
use tracing::{debug, warn};

// The embedded schema strings, the $id → short-name map, and the embedded
// config schema live in `jacs-core::schema` so the wasm build sees the
// same bytes. We re-export them here for source-compat with everything
// that already imports `jacs::schema::utils::*` (PRD §4.4).
pub use jacs_core::schema::{CONFIG_SCHEMA_STRING, DEFAULT_SCHEMA_STRINGS, SCHEMA_SHORT_NAME};

/// Whether to accept invalid TLS certificates when fetching remote schemas.
///
/// **Default behavior**: strict TLS is enabled (`JACS_STRICT_TLS=true`).
/// Invalid certificates are rejected unless `JACS_STRICT_TLS` is explicitly set to `false`.
///
/// To disable certificate validation (not recommended), set:
/// `JACS_STRICT_TLS=false`
///
/// **Security Warning**: Accepting invalid certificates allows MITM attacks.
pub const STRICT_TLS_DEFAULT: bool = true;

/// Default allowed domains for remote schema fetching.
///
/// Only URLs from these domains will be fetched when resolving remote schemas.
/// Additional domains can be added via the `JACS_SCHEMA_ALLOWED_DOMAINS` environment variable.
pub const DEFAULT_ALLOWED_SCHEMA_DOMAINS: &[&str] = &["hai.ai", "schema.hai.ai", "jacs.sh"];

/// Default maximum document size in bytes (10MB).
pub const DEFAULT_MAX_DOCUMENT_SIZE: usize = 10 * 1024 * 1024;

/// Returns the maximum allowed document size in bytes.
///
/// The default is 10MB (10 * 1024 * 1024 bytes). This can be overridden by setting
/// the `JACS_MAX_DOCUMENT_SIZE` environment variable to a number of bytes.
///
/// # Example
/// ```bash
/// # Set max document size to 50MB
/// export JACS_MAX_DOCUMENT_SIZE=52428800
/// ```
pub fn max_document_size() -> usize {
    crate::storage::jenv::get_env_var("JACS_MAX_DOCUMENT_SIZE", false)
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_MAX_DOCUMENT_SIZE)
}

/// Checks if a document's size is within the allowed limit.
///
/// # Arguments
/// * `data` - The document data as a string slice
///
/// # Returns
/// * `Ok(())` if the document size is within limits
/// * `Err(JacsError::DocumentTooLarge)` if the document exceeds the maximum size
///
/// # Example
/// ```rust,ignore
/// use jacs::schema::utils::check_document_size;
///
/// let large_doc = "x".repeat(100_000_000); // 100MB
/// assert!(check_document_size(&large_doc).is_err());
/// ```
pub fn check_document_size(data: &str) -> Result<(), JacsError> {
    let max = max_document_size();
    let size = data.len();
    if size > max {
        return Err(JacsError::DocumentTooLarge {
            size,
            max_size: max,
        });
    }
    Ok(())
}

/// Extra allowed domains parsed from `JACS_SCHEMA_ALLOWED_DOMAINS`, cached once.
static EXTRA_ALLOWED_SCHEMA_DOMAINS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

fn get_extra_allowed_domains() -> &'static Vec<String> {
    EXTRA_ALLOWED_SCHEMA_DOMAINS.get_or_init(|| {
        std::env::var("JACS_SCHEMA_ALLOWED_DOMAINS")
            .map(|env_domains| {
                env_domains
                    .split(',')
                    .map(|d| d.trim().to_string())
                    .filter(|d| !d.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    })
}

fn schema_allowed_domains() -> Vec<String> {
    DEFAULT_ALLOWED_SCHEMA_DOMAINS
        .iter()
        .map(|domain| (*domain).to_string())
        .chain(get_extra_allowed_domains().iter().cloned())
        .collect()
}

fn is_schema_url_allowed(url: &str) -> Result<(), JacsError> {
    // Parse the URL to extract the host
    let parsed = url::Url::parse(url)
        .map_err(|e| JacsError::SchemaError(format!("Invalid remote schema URL: {}", e)))?;

    let host = parsed
        .host_str()
        .ok_or_else(|| JacsError::SchemaError("Remote schema URL has no host".to_string()))?;

    // Build the list of allowed domains from defaults + cached env var
    let allowed_domains = schema_allowed_domains();

    // Check if the host matches any allowed domain
    let host_lower = host.to_lowercase();
    for allowed in &allowed_domains {
        let allowed_lower = allowed.to_lowercase();
        // Match exactly or as a subdomain (e.g., "foo.hai.ai" matches "hai.ai")
        if host_lower == allowed_lower || host_lower.ends_with(&format!(".{}", allowed_lower)) {
            return Ok(());
        }
    }

    Err(JacsError::SchemaError(format!(
        "Remote schema host '{}' is not an allowed domain. \
        Allowed domains: {:?}. \
        To add additional domains, set JACS_SCHEMA_ALLOWED_DOMAINS environment variable (comma-separated).",
        host, allowed_domains
    )))
}

/// Returns whether to accept invalid TLS certificates.
///
/// Strict TLS is enabled by default (`JACS_STRICT_TLS=true`).
/// Invalid certificates are accepted only when `JACS_STRICT_TLS=false`.
#[cfg(not(target_arch = "wasm32"))]
fn should_accept_invalid_certs() -> bool {
    let strict_tls = match std::env::var("JACS_STRICT_TLS") {
        Ok(val) => match val.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => true,
            "false" | "0" | "no" => false,
            other => {
                warn!(
                    "Invalid JACS_STRICT_TLS value '{}'; defaulting to strict TLS validation.",
                    other
                );
                STRICT_TLS_DEFAULT
            }
        },
        Err(_) => STRICT_TLS_DEFAULT,
    };

    if strict_tls {
        false
    } else {
        warn!(
            "SECURITY WARNING: JACS_STRICT_TLS=false. Accepting invalid TLS certificates increases MITM risk."
        );
        true
    }
}

/// Check TLS strictness considering verification claim.
///
/// Verified claims (`verified`, `verified-registry`) ALWAYS require strict TLS.
/// The deprecated `verified-hai.ai` alias is also handled during the deprecation period.
/// This enforces the principle: "If you claim it, you must prove it."
///
/// # Arguments
/// * `claim` - The agent's verification claim, if any
///
/// # Returns
/// * `false` for verified claims (never accept invalid certs)
/// * Falls back to `should_accept_invalid_certs()` for unverified/missing claims
///
/// # Security
///
/// This function ensures that agents claiming verified status cannot have their
/// connections intercepted via MITM attacks using invalid TLS certificates.
///
/// # Example
/// ```rust,ignore
/// use jacs::schema::utils::should_accept_invalid_certs_for_claim;
///
/// // Verified agents always require strict TLS
/// assert!(!should_accept_invalid_certs_for_claim(Some("verified")));
/// assert!(!should_accept_invalid_certs_for_claim(Some("verified-registry")));
///
/// // Unverified agents use env-var based logic
/// let result = should_accept_invalid_certs_for_claim(None);
/// let result2 = should_accept_invalid_certs_for_claim(Some("unverified"));
/// ```
#[cfg(not(target_arch = "wasm32"))]
pub fn should_accept_invalid_certs_for_claim(claim: Option<&str>) -> bool {
    // Verified claims ALWAYS require strict TLS
    match claim {
        // "verified-hai.ai" kept as fallback during deprecation period
        Some("verified") | Some("verified-registry") | Some("verified-hai.ai") => false,
        _ => should_accept_invalid_certs(), // existing env-var check
    }
}

/// WASM version of claim-aware TLS check.
/// Always returns false (strict TLS) since WASM doesn't support relaxed TLS.
#[cfg(target_arch = "wasm32")]
pub fn should_accept_invalid_certs_for_claim(_claim: Option<&str>) -> bool {
    false
}
pub fn get_short_name(jacs_document: &Value) -> Result<String, JacsError> {
    let id: String = jacs_document
        .get_str("$id")
        .unwrap_or((&"document").to_string());
    Ok(SCHEMA_SHORT_NAME
        .get(&id)
        .unwrap_or(&"document")
        .to_string())
}

// Error type for future schema resolution error handling
#[derive(Debug)]
#[allow(dead_code)]
struct SchemaResolverErrorWrapper(String);

impl fmt::Display for SchemaResolverErrorWrapper {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl Error for SchemaResolverErrorWrapper {}

/// Extension trait for `serde_json::Value` providing convenient accessor methods.
///
/// These helpers reduce boilerplate for common JSON access patterns like:
/// - `value.get("field").and_then(|v| v.as_str())` -> `value.get_str("field")`
/// - `value["a"]["b"].as_str().unwrap_or("")` -> `value.get_path_str_or(&["a", "b"], "")`
/// - `value["a"]["b"].as_str().ok_or_else(...)` -> `value.get_path_str_required(&["a", "b"])`
pub trait ValueExt {
    /// Gets a string field, returning `Some(String)` if present and a string.
    fn get_str(&self, field: &str) -> Option<String>;

    /// Gets a string field, returning the provided default if missing or not a string.
    fn get_str_or(&self, field: &str, default: &str) -> String;

    /// Gets a required string field, returning an error if missing.
    fn get_str_required(&self, field: &str) -> Result<String, JacsError>;

    /// Gets an i64 field, returning `Some(i64)` if present and numeric.
    fn get_i64(&self, key: &str) -> Option<i64>;

    /// Gets a bool field, returning `Some(bool)` if present and boolean.
    fn get_bool(&self, key: &str) -> Option<bool>;

    /// Serializes the value to a pretty-printed JSON string.
    fn as_string(&self) -> String;

    /// Traverses a path of keys and returns the value at that path.
    ///
    /// # Example
    /// ```ignore
    /// let sig = value.get_path(&["jacsSignature", "publicKeyHash"]);
    /// ```
    fn get_path(&self, path: &[&str]) -> Option<&Value>;

    /// Traverses a path of keys and returns the string value at that path.
    ///
    /// # Example
    /// ```ignore
    /// let hash = value.get_path_str(&["jacsSignature", "publicKeyHash"]);
    /// ```
    fn get_path_str(&self, path: &[&str]) -> Option<String>;

    /// Traverses a path and returns the string value, or a default if not found.
    ///
    /// # Example
    /// ```ignore
    /// let agent_id = value.get_path_str_or(&["jacsSignature", "agentID"], "");
    /// ```
    fn get_path_str_or(&self, path: &[&str], default: &str) -> String;

    /// Traverses a path and returns a required string value, or an error.
    ///
    /// The error message includes the full dotted path for debugging.
    ///
    /// # Example
    /// ```ignore
    /// let hash = value.get_path_str_required(&["jacsSignature", "publicKeyHash"])?;
    /// ```
    fn get_path_str_required(&self, path: &[&str]) -> Result<String, JacsError>;

    /// Traverses a path and returns the array value at that path.
    fn get_path_array(&self, path: &[&str]) -> Option<&Vec<Value>>;

    /// Traverses a path and returns a required array, or an error.
    fn get_path_array_required(&self, path: &[&str]) -> Result<&Vec<Value>, JacsError>;
}

impl ValueExt for Value {
    fn as_string(&self) -> String {
        serde_json::to_string_pretty(self)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize JSON: {}\"}}", e))
    }

    fn get_str(&self, field: &str) -> Option<String> {
        self.get(field)?.as_str().map(String::from)
    }

    fn get_str_or(&self, field: &str, default: &str) -> String {
        self.get(field)
            .and_then(|v| v.as_str())
            .unwrap_or(default)
            .to_string()
    }

    fn get_str_required(&self, field: &str) -> Result<String, JacsError> {
        self.get_str(field)
            .ok_or_else(|| JacsError::DocumentMalformed {
                field: field.to_string(),
                reason: format!("Missing or invalid field: {}", field),
            })
    }

    fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(|v| v.as_i64())
    }

    fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(|v| v.as_bool())
    }

    fn get_path(&self, path: &[&str]) -> Option<&Value> {
        let mut current = self;
        for key in path {
            current = current.get(key)?;
        }
        Some(current)
    }

    fn get_path_str(&self, path: &[&str]) -> Option<String> {
        self.get_path(path)?.as_str().map(String::from)
    }

    fn get_path_str_or(&self, path: &[&str], default: &str) -> String {
        self.get_path_str(path)
            .unwrap_or_else(|| default.to_string())
    }

    fn get_path_str_required(&self, path: &[&str]) -> Result<String, JacsError> {
        let dotted_path = path.join(".");
        self.get_path_str(path)
            .ok_or_else(|| JacsError::DocumentMalformed {
                field: dotted_path.clone(),
                reason: format!("Missing or invalid field: {}", dotted_path),
            })
    }

    fn get_path_array(&self, path: &[&str]) -> Option<&Vec<Value>> {
        self.get_path(path)?.as_array()
    }

    fn get_path_array_required(&self, path: &[&str]) -> Result<&Vec<Value>, JacsError> {
        let dotted_path = path.join(".");
        self.get_path_array(path)
            .ok_or_else(|| JacsError::DocumentMalformed {
                field: dotted_path.clone(),
                reason: format!("Missing or invalid array field: {}", dotted_path),
            })
    }
}

/// A schema retriever that preserves the source and access policy of each reference.
pub struct EmbeddedSchemaResolver {
    config: Option<crate::config::Config>,
}

impl Default for EmbeddedSchemaResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl EmbeddedSchemaResolver {
    pub fn new() -> Self {
        EmbeddedSchemaResolver { config: None }
    }

    /// Create a resolver that carries an agent's config for filesystem schema access checks.
    pub fn with_config(config: &crate::config::Config) -> Self {
        EmbeddedSchemaResolver {
            config: Some(config.clone()),
        }
    }
}

impl Retrieve for EmbeddedSchemaResolver {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn Error + Send + Sync>> {
        let config = self.config.as_ref();
        let schema = match uri.scheme().as_str() {
            // Never interpret an untrusted authority's path as local or embedded.
            "http" | "https" if uri.authority().is_some_and(|a| !a.as_str().is_empty()) => {
                resolve_schema_with_config(uri.as_str(), config)
            }
            // jsonschema uses this base for relative references without a retrieval URI.
            // It must not grant permission to read files with matching absolute paths.
            "json-schema"
                if uri.as_str().starts_with("json-schema:///") && uri.query().is_none() =>
            {
                return jacs_core::schema::EmbeddedSchemaResolver::resolve(uri.path().as_str())
                    .map_err(|e| e.to_string().into());
            }
            #[cfg(any(unix, windows))]
            "file"
                if uri.authority().is_none_or(|a| a.as_str().is_empty())
                    && uri.query().is_none()
                    && uri.path().as_str().starts_with('/')
                    && !uri.path().as_str().starts_with("//") =>
            {
                let path = url::Url::parse(uri.as_str())?
                    .to_file_path()
                    .map_err(|_| "invalid local schema file URI")?;
                resolve_filesystem_schema(path.to_str().ok_or("invalid schema path")?, config)
            }
            _ => return Err("unsupported schema reference scheme or authority".into()),
        };
        schema
            .map(|value| (*value).clone())
            .map_err(|e| e.to_string().into())
    }
}

/// Fetches a schema from a remote URL using reqwest.
///
/// # Security
///
/// Strict TLS is enabled by default (`JACS_STRICT_TLS=true`).
/// Set `JACS_STRICT_TLS=false` only for controlled local development.
///
/// **Warning**: Accepting invalid certificates allows MITM attacks.
///
/// Not available in WASM builds.
#[cfg(not(target_arch = "wasm32"))]
fn get_remote_schema(url: &str) -> Result<Arc<Value>, JacsError> {
    let policy = crate::secure_fetch::SecureFetchPolicy::new(
        "remote schema",
        1024 * 1024,
        &["application/json", "application/schema+json"],
    )
    .redirect_scope(crate::secure_fetch::RedirectScope::AllowedHosts(
        schema_allowed_domains(),
    ))
    .allow_exact_loopback(crate::secure_fetch::is_exact_textual_loopback_endpoint(url))
    .accept_invalid_certs(should_accept_invalid_certs());
    let response =
        crate::secure_fetch::secure_get(url, "application/schema+json, application/json", &policy)
            .map_err(|e| {
                JacsError::NetworkError(format!("Failed to fetch remote schema: {}", e))
            })?;

    if response.status.is_success() {
        let body = response.body;
        let schema_value: Value =
            jacs_core::strict_json::parse_strict_json_slice(&body).map_err(|e| {
                JacsError::SchemaError(format!("Failed to parse remote schema JSON: {}", e))
            })?;
        Ok(Arc::new(schema_value))
    } else {
        Err(JacsError::SchemaError(format!(
            "Remote schema endpoint returned status {}",
            response.status
        )))
    }
}

/// Disabled version of remote schema fetching for WASM targets.
/// Always returns an error indicating remote schemas are not supported.
#[cfg(target_arch = "wasm32")]
fn get_remote_schema(_url: &str) -> Result<Arc<Value>, JacsError> {
    Err(JacsError::SchemaError(
        "Remote URL schemas are disabled in WASM".to_string(),
    ))
}

/// Build a normalized absolute path for access checks.
///
/// Uses canonicalization when possible (resolves symlinks), then falls back to
/// lexical normalization anchored at current working directory.
fn normalize_access_path(path: &str) -> Result<std::path::PathBuf, JacsError> {
    let path_obj = std::path::Path::new(path);

    if let Ok(canonical) = path_obj.canonicalize() {
        return Ok(canonical);
    }

    let absolute = if path_obj.is_absolute() {
        path_obj.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| JacsError::SchemaError(format!("Failed to read current dir: {}", e)))?
            .join(path_obj)
    };

    let mut normalized = std::path::PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    Ok(normalized)
}

/// Check if filesystem schema access is allowed and the path is safe.
///
/// Filesystem schema access is disabled by default. To enable it, set:
/// `JACS_ALLOW_FILESYSTEM_SCHEMAS=true`
///
/// When enabled, paths are restricted to:
/// - The `JACS_DATA_DIRECTORY` if set
/// - The `JACS_SCHEMA_DIRECTORY` if set
/// - Paths must not contain path traversal sequences (`..`)
///
/// # Arguments
/// * `path` - The filesystem path to check
///
/// # Returns
/// * `Ok(())` if filesystem access is allowed and the path is safe
/// * `Err(JacsError)` if access is denied or the path is unsafe
fn check_filesystem_schema_access(
    path: &str,
    config: Option<&crate::config::Config>,
) -> Result<(std::path::PathBuf, std::path::PathBuf), JacsError> {
    // Check if filesystem schemas are enabled (process-level feature gate, stays as env read)
    let fs_enabled = std::env::var("JACS_ALLOW_FILESYSTEM_SCHEMAS")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false);

    if !fs_enabled {
        return Err(JacsError::SchemaError(format!(
            "Filesystem schema access is disabled. Path '{}' cannot be loaded. \
            To enable filesystem schemas, set JACS_ALLOW_FILESYSTEM_SCHEMAS=true",
            path
        )));
    }

    // Block path traversal attempts
    if path.contains("..") {
        return Err(JacsError::SchemaError(format!(
            "Path traversal detected in schema path '{}'. \
            Schema paths must not contain '..' sequences.",
            path
        )));
    }

    // Get allowed directories — prefer Config values, fall back to env
    let data_dir = config
        .and_then(|c| c.jacs_data_directory().clone())
        .or_else(|| std::env::var("JACS_DATA_DIRECTORY").ok())
        .filter(|d| !d.trim().is_empty());
    let schema_dir = std::env::var("JACS_SCHEMA_DIRECTORY")
        .ok()
        .filter(|d| !d.trim().is_empty());

    // Fail closed if filesystem schemas are enabled without at least one explicit root.
    if data_dir.is_none() && schema_dir.is_none() {
        return Err(JacsError::SchemaError(format!(
            "Filesystem schema access requires JACS_DATA_DIRECTORY or JACS_SCHEMA_DIRECTORY to be configured before loading '{}'.",
            path
        )));
    }

    let candidate = normalize_access_path(path)?;
    let mut matched_root: Option<std::path::PathBuf> = None;

    if let Some(ref data) = data_dir {
        let allowed_root = normalize_access_path(data)?;
        if candidate.starts_with(&allowed_root) {
            matched_root = Some(allowed_root);
        }
    }

    if matched_root.is_none()
        && let Some(ref schema) = schema_dir
    {
        let allowed_root = normalize_access_path(schema)?;
        if candidate.starts_with(&allowed_root) {
            matched_root = Some(allowed_root);
        }
    }

    let Some(allowed_root) = matched_root else {
        return Err(JacsError::SchemaError(format!(
            "Schema path '{}' is outside allowed directories. \
            Schemas must be within JACS_DATA_DIRECTORY ({:?}) or JACS_SCHEMA_DIRECTORY ({:?}).",
            path, data_dir, schema_dir
        )));
    };

    Ok((allowed_root, candidate))
}

const MAX_FILESYSTEM_SCHEMA_BYTES: usize = 1024 * 1024;
const MAX_DYNAMIC_SCHEMA_CACHE_ENTRIES: usize = 256;

#[cfg(unix)]
fn open_regular_file_anchored_unix(
    root: &std::path::Path,
    rel_path: &std::path::Path,
) -> std::io::Result<std::fs::File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::FromRawFd as _;

    struct OwnedFd(libc::c_int);
    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    let root_c = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in root path"))?;
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut current = OwnedFd(root_fd);

    let components: Vec<&std::ffi::OsStr> = rel_path
        .components()
        .map(|c| match c {
            std::path::Component::Normal(name) => Ok(name),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "schema relative path contains non-normal component",
            )),
        })
        .collect::<std::io::Result<_>>()?;
    if components.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "schema path points to root directory",
        ));
    }

    for dir_name in &components[..components.len() - 1] {
        let name_c = CString::new(dir_name.as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path component")
        })?;
        let next_fd = unsafe {
            libc::openat(
                current.0,
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        current = OwnedFd(next_fd);
    }

    let file_c = CString::new(components[components.len() - 1].as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in file name"))?;
    let file_fd = unsafe {
        libc::openat(
            current.0,
            file_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if file_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let file = unsafe { std::fs::File::from_raw_fd(file_fd) };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "schema path is not a regular file",
        ));
    }
    Ok(file)
}

fn read_bounded_schema_file(
    allowed_root: &std::path::Path,
    path: &std::path::Path,
) -> Result<Vec<u8>, JacsError> {
    use std::io::Read as _;
    let rel_path = path.strip_prefix(allowed_root).map_err(|_| {
        JacsError::SchemaError(format!(
            "Schema path '{}' escapes authorized root '{}'",
            path.display(),
            allowed_root.display()
        ))
    })?;
    #[cfg(unix)]
    let file = open_regular_file_anchored_unix(allowed_root, rel_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            JacsError::FileNotFound {
                path: path.to_string_lossy().into_owned(),
            }
        } else {
            JacsError::SchemaError(format!(
                "Failed to securely open schema file '{}': {}",
                path.display(),
                e
            ))
        }
    })?;
    #[cfg(not(unix))]
    let file = {
        let metadata = std::fs::symlink_metadata(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                JacsError::FileNotFound {
                    path: path.to_string_lossy().into_owned(),
                }
            } else {
                JacsError::SchemaError(format!(
                    "Failed to inspect schema file '{}': {}",
                    path.display(),
                    e
                ))
            }
        })?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Err(JacsError::SchemaError(format!(
                "Schema path '{}' must be a regular non-symlink file",
                path.display()
            )));
        }
        std::fs::File::open(path).map_err(|e| {
            JacsError::SchemaError(format!(
                "Failed to open schema file '{}': {}",
                path.display(),
                e
            ))
        })?
    };
    let mut buf = Vec::new();
    let limit = (MAX_FILESYSTEM_SCHEMA_BYTES as u64) + 1;
    file.take(limit).read_to_end(&mut buf).map_err(|e| {
        JacsError::SchemaError(format!(
            "Failed to read schema file '{}': {}",
            path.display(),
            e
        ))
    })?;
    if buf.len() > MAX_FILESYSTEM_SCHEMA_BYTES {
        return Err(JacsError::SchemaError(format!(
            "Schema file '{}' exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_FILESYSTEM_SCHEMA_BYTES
        )));
    }
    Ok(buf)
}

/// Resolve a schema without an agent config context.
///
/// Equivalent to `resolve_schema_with_config(rawpath, None)`.
pub fn resolve_schema(rawpath: &str) -> Result<Arc<Value>, JacsError> {
    resolve_schema_with_config(rawpath, None)
}

/// Resolve a schema, optionally using an agent's [`Config`] for filesystem
/// access checks (allowed directories).
///
/// When `config` is `Some`, `check_filesystem_schema_access` can use the
/// agent's configured `jacs_data_directory` instead of falling back to
/// `std::env::var("JACS_DATA_DIRECTORY")`.
pub fn resolve_schema_with_config(
    rawpath: &str,
    config: Option<&crate::config::Config>,
) -> Result<Arc<Value>, JacsError> {
    let is_remote = rawpath.starts_with("http://") || rawpath.starts_with("https://");
    debug!(
        schema_source = if is_remote { "remote" } else { "local" },
        "Resolving schema"
    );
    let embedded_alias = rawpath.strip_prefix('/');

    // 1. Check immutable embedded schemas first (always allowed; separate cache namespace).
    let embedded_key = DEFAULT_SCHEMA_STRINGS
        .get(rawpath)
        .map(|_| rawpath)
        .or_else(|| {
            embedded_alias.and_then(|alias| DEFAULT_SCHEMA_STRINGS.get(alias).map(|_| alias))
        })
        .or_else(|| {
            rawpath
                .strip_prefix("https://hai.ai/")
                .and_then(|rel| DEFAULT_SCHEMA_STRINGS.get(rel).map(|_| rel))
        });
    if let Some(key) = embedded_key {
        let cache_key = format!("embedded:{key}");
        if let Some(cached) = get_cached_schema(&cache_key) {
            return Ok(cached);
        }
        let schema_json = DEFAULT_SCHEMA_STRINGS[key];
        let schema_value: Value = serde_json::from_str(schema_json)?;
        return Ok(cache_schema(cache_key, Arc::new(schema_value)));
    }

    // 2. Authorize every remote lookup, even a cache hit.
    if is_remote {
        debug!("Attempting to fetch allowlisted remote schema");
        if rawpath.starts_with("https://hai.ai") {
            return Err(JacsError::SchemaError(format!(
                "Remote HAI schema path was not found in embedded schemas. Available schemas: {:?}",
                DEFAULT_SCHEMA_STRINGS.keys().collect::<Vec<_>>()
            )));
        }
        is_schema_url_allowed(rawpath)?;
        ensure_network_access(NetworkCapability::RemoteSchemaFetch)?;
        let cache_key = format!("remote:{rawpath}");
        if let Some(cached) = get_cached_schema(&cache_key) {
            return Ok(cached);
        }
        let resolved = get_remote_schema(rawpath)?;
        return Ok(cache_schema(cache_key, resolved));
    }

    resolve_filesystem_schema(rawpath, config)
}

fn resolve_filesystem_schema(
    rawpath: &str,
    config: Option<&crate::config::Config>,
) -> Result<Arc<Value>, JacsError> {
    // Authorize against the current gate and roots before any cache lookup.
    let (allowed_root, checked_path) = check_filesystem_schema_access(rawpath, config)?;
    run_schema_access_test_hook(rawpath);
    let canonical_key = format!("fs:{}", checked_path.to_string_lossy());
    if let Some(cached) = get_cached_schema(&canonical_key) {
        return Ok(cached);
    }

    let file_bytes = read_bounded_schema_file(&allowed_root, &checked_path)?;
    let schema_json = String::from_utf8(file_bytes).map_err(|e| {
        JacsError::SchemaError(format!(
            "Schema file '{}' contains invalid UTF-8: {}",
            checked_path.display(),
            e
        ))
    })?;
    let schema_value: Value = jacs_core::strict_json::parse_strict_json(&schema_json)?;
    Ok(cache_schema(canonical_key, Arc::new(schema_value)))
}

fn schema_cache() -> &'static RwLock<HashMap<String, Arc<Value>>> {
    static SCHEMA_CACHE: OnceLock<RwLock<HashMap<String, Arc<Value>>>> = OnceLock::new();
    SCHEMA_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn get_cached_schema(key: &str) -> Option<Arc<Value>> {
    schema_cache().read().ok()?.get(key).cloned()
}

#[cfg(test)]
fn set_schema_access_test_hook<F>(path: String, hook: F) -> SchemaAccessHookGuard
where
    F: Fn() + Send + Sync + 'static,
{
    let slot = SCHEMA_ACCESS_TEST_HOOK.get_or_init(|| std::sync::Mutex::new(None));
    *slot.lock().expect("schema hook mutex") = Some((path, Arc::new(hook)));
    SchemaAccessHookGuard
}

#[cfg(test)]
fn run_schema_access_test_hook(path: &str) {
    let hook = SCHEMA_ACCESS_TEST_HOOK
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .expect("schema hook mutex")
        .clone();
    if let Some((expected_path, hook)) = hook
        && expected_path == path
    {
        hook();
    }
}

#[cfg(not(test))]
fn run_schema_access_test_hook(_path: &str) {}

#[cfg(test)]
struct SchemaAccessHookGuard;

#[cfg(test)]
impl Drop for SchemaAccessHookGuard {
    fn drop(&mut self) {
        if let Some(slot) = SCHEMA_ACCESS_TEST_HOOK.get() {
            *slot.lock().expect("schema hook mutex") = None;
        }
    }
}

#[cfg(test)]
type SchemaTestHook = std::sync::Mutex<Option<(String, Arc<dyn Fn() + Send + Sync + 'static>)>>;
#[cfg(test)]
static SCHEMA_ACCESS_TEST_HOOK: OnceLock<SchemaTestHook> = OnceLock::new();

fn cache_schema(key: String, schema: Arc<Value>) -> Arc<Value> {
    if let Ok(mut cache) = schema_cache().write() {
        if let Some(existing) = cache.get(&key) {
            return existing.clone();
        }
        if !key.starts_with("embedded:") {
            let dynamic_count = cache.keys().filter(|k| !k.starts_with("embedded:")).count();
            if dynamic_count >= MAX_DYNAMIC_SCHEMA_CACHE_ENTRIES {
                cache.retain(|k, _| k.starts_with("embedded:"));
            }
        }
        cache.insert(key, schema.clone());
    }
    schema
}

#[cfg(test)]
mod tests {
    use super::{resolve_schema, set_schema_access_test_hook};
    use serial_test::serial;
    use std::sync::Arc;

    #[test]
    fn resolve_schema_embedded_path_is_cached() {
        let first = resolve_schema("schemas/agent/v1/agent.schema.json").expect("first resolve");
        let second = resolve_schema("schemas/agent/v1/agent.schema.json").expect("second resolve");

        assert!(
            Arc::ptr_eq(&first, &second),
            "embedded schema should be returned from cache"
        );
    }

    #[test]
    fn resolve_schema_hai_url_and_relative_path_share_cache_entry() {
        let relative = resolve_schema("schemas/header/v1/header.schema.json")
            .expect("relative path resolve should succeed");
        let via_url = resolve_schema("https://hai.ai/schemas/header/v1/header.schema.json")
            .expect("hai url resolve should succeed");

        assert!(
            Arc::ptr_eq(&relative, &via_url),
            "relative and hai URL lookups should share cached schema"
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn resolve_schema_allows_absolute_path_within_allowed_directory() {
        let temp = tempfile::tempdir().expect("create tempdir");
        let allowed_dir = temp.path().join("fixtures");
        std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");

        let schema_path = allowed_dir.join("absolute.schema.json");
        std::fs::write(
            &schema_path,
            r#"{"$schema":"http://json-schema.org/draft-07/schema#","type":"object"}"#,
        )
        .expect("write schema");

        // SAFETY: serial test; env var mutations are isolated to this test's phase.
        unsafe {
            std::env::set_var("JACS_ALLOW_FILESYSTEM_SCHEMAS", "true");
            std::env::set_var(
                "JACS_DATA_DIRECTORY",
                allowed_dir.to_string_lossy().to_string(),
            );
            std::env::remove_var("JACS_SCHEMA_DIRECTORY");
        }

        let result = resolve_schema(schema_path.to_string_lossy().as_ref());

        // SAFETY: serial test; cleanup mirrors setup above.
        unsafe {
            std::env::remove_var("JACS_ALLOW_FILESYSTEM_SCHEMAS");
            std::env::remove_var("JACS_DATA_DIRECTORY");
            std::env::remove_var("JACS_SCHEMA_DIRECTORY");
        }

        assert!(
            result.is_ok(),
            "absolute schema path inside allowed directory should resolve"
        );
    }

    #[test]
    #[cfg(unix)]
    #[serial(jacs_env)]
    fn resolve_schema_reads_prevalidated_canonical_path_after_symlink_swap() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("create tempdir");
        let allowed_dir = temp.path().join("fixtures");
        let outside_dir = temp.path().join("outside");
        std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");

        let safe_schema = allowed_dir.join("safe.schema.json");
        std::fs::write(
            &safe_schema,
            r#"{"$schema":"http://json-schema.org/draft-07/schema#","type":"object"}"#,
        )
        .expect("write safe schema");
        let outside_schema = outside_dir.join("outside.schema.json");
        std::fs::write(
            &outside_schema,
            r#"{"$schema":"http://json-schema.org/draft-07/schema#","type":"string"}"#,
        )
        .expect("write outside schema");
        let link_schema = allowed_dir.join("link.schema.json");
        symlink(&safe_schema, &link_schema).expect("create schema symlink");

        // SAFETY: serial test; env var mutations are isolated to this test's phase.
        unsafe {
            std::env::set_var("JACS_ALLOW_FILESYSTEM_SCHEMAS", "true");
            std::env::set_var(
                "JACS_DATA_DIRECTORY",
                allowed_dir.to_string_lossy().to_string(),
            );
            std::env::remove_var("JACS_SCHEMA_DIRECTORY");
        }

        let link_for_hook = link_schema.clone();
        let outside_for_hook = outside_schema.clone();
        let _hook_guard =
            set_schema_access_test_hook(link_schema.to_string_lossy().to_string(), move || {
                std::fs::remove_file(&link_for_hook).expect("remove checked symlink");
                symlink(&outside_for_hook, &link_for_hook).expect("swap schema symlink");
            });

        let result = resolve_schema(link_schema.to_string_lossy().as_ref());

        // SAFETY: serial test; cleanup mirrors setup above.
        unsafe {
            std::env::remove_var("JACS_ALLOW_FILESYSTEM_SCHEMAS");
            std::env::remove_var("JACS_DATA_DIRECTORY");
            std::env::remove_var("JACS_SCHEMA_DIRECTORY");
        }

        let schema = result.expect("schema should resolve from the prevalidated target");
        assert_eq!(
            schema.get("type").and_then(|v| v.as_str()),
            Some("object"),
            "resolver must not read the swapped symlink target"
        );
    }
}
