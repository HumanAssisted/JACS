#![allow(dead_code)]

use jacs::agent::Agent;
use jacs::agent::boilerplate::BoilerPlate;
use jacs::agent::document::DocumentTraits;
use jacs::config::Config;
use jacs::create_minimal_blank_agent;
use log::debug;
use secrecy::ExposeSecret;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::env;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

#[cfg(test)]
static LEGACY_FIXTURE_LOAD_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
struct ScopedTestEnv {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

#[cfg(test)]
impl ScopedTestEnv {
    fn set(key: &'static str, value: &str) -> Self {
        let previous = env::var_os(key);
        // SAFETY: callers hold the fixture environment lock for this scope.
        unsafe { env::set_var(key, value) };
        Self { key, previous }
    }
}

#[cfg(test)]
impl Drop for ScopedTestEnv {
    fn drop(&mut self) {
        // SAFETY: restore the process environment while the fixture lock is
        // still held, including during panic unwinding.
        unsafe {
            if let Some(previous) = &self.previous {
                env::set_var(self.key, previous);
            } else {
                env::remove_var(self.key);
            }
        }
    }
}

// ============================================================================
// Centralized test password constants for JACS test suite.
//
// These standardized test passwords meet the minimum security requirements
// (40+ bits of entropy, 8+ characters, multiple character classes).
// ============================================================================

/// Standard test password that meets entropy requirements.
/// - Length: 13 characters
/// - Character classes: lowercase, uppercase, digits, symbols
/// - Entropy: ~70 bits (well above 40-bit minimum)
pub const TEST_PASSWORD: &str = "TestP@ss123!#";

/// Alternative test password for multi-key scenarios.
/// - Length: 15 characters
pub const TEST_PASSWORD_ALT: &str = "AltP@ssw0rd456$";

/// Minimal test password that just barely meets requirements (8 chars).
pub const TEST_PASSWORD_MINIMAL: &str = "xK9m$pL2";

/// Legacy test password for backward compatibility tests.
/// Note: This still meets current entropy requirements.
pub const TEST_PASSWORD_LEGACY: &str = "secretpassord";

/// Strong test password with high entropy for security-critical tests.
pub const TEST_PASSWORD_STRONG: &str = "MyStr0ng!Pass#2024";

/// Password used for test fixture encrypted keys (ring, pq configs).
/// This matches the password that was used to encrypt the test key files
/// in tests/fixtures/keys/.
pub const TEST_PASSWORD_FIXTURES: &str = "testpassword";

/// Environment variable name for the private key password.
pub const PASSWORD_ENV_VAR: &str = "JACS_PRIVATE_KEY_PASSWORD";

// ============================================================================
// Centralized test fixture path helpers for JACS test suite.
//
// These functions provide the single source of truth for test fixture paths.
// All tests should use these helpers instead of hardcoded path strings.
// ============================================================================

/// Returns the path to the fixtures directory.
/// This is the single source of truth for fixture path resolution.
pub fn find_fixtures_dir() -> PathBuf {
    static FIXTURES_DIR: OnceLock<PathBuf> = OnceLock::new();

    FIXTURES_DIR
        .get_or_init(|| {
            let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join("fixtures");
            assert!(
                fixtures_dir.exists(),
                "Could not find fixtures directory at {}",
                fixtures_dir.display()
            );
            fixtures_dir
        })
        .clone()
}

/// Returns the path to the fixtures/keys directory.
pub fn fixtures_keys_dir() -> PathBuf {
    find_fixtures_dir().join("keys")
}

/// Returns the path to the fixtures/raw directory.
pub fn fixtures_raw_dir() -> PathBuf {
    find_fixtures_dir().join("raw")
}

/// Returns the path to the fixtures/documents directory.
pub fn fixtures_documents_dir() -> PathBuf {
    find_fixtures_dir().join("documents")
}

/// Returns the path to the fixtures/golden directory.
pub fn fixtures_golden_dir() -> PathBuf {
    find_fixtures_dir().join("golden")
}

/// Returns the full path to a file in the fixtures directory.
///
/// # Arguments
/// * `relative` - Relative path from the fixtures directory
///
/// # Example
/// ```ignore
/// let path = fixture_path("raw/myagent.new.json");
/// ```
pub fn fixture_path(relative: &str) -> PathBuf {
    find_fixtures_dir().join(relative)
}

/// Returns the full path to a file in the fixtures/raw directory.
///
/// # Arguments
/// * `name` - Filename within the raw directory
///
/// # Example
/// ```ignore
/// let path = raw_fixture("myagent.new.json");
/// ```
pub fn raw_fixture(name: &str) -> PathBuf {
    fixtures_raw_dir().join(name)
}

/// Returns the full path to a file in the fixtures/keys directory.
///
/// # Arguments
/// * `name` - Filename within the keys directory
pub fn keys_fixture(name: &str) -> PathBuf {
    fixtures_keys_dir().join(name)
}

/// Returns the full path to a file in the fixtures/documents directory.
///
/// # Arguments
/// * `name` - Filename within the documents directory
pub fn documents_fixture(name: &str) -> PathBuf {
    fixtures_documents_dir().join(name)
}

/// Returns the full path to a file in the fixtures/golden directory.
///
/// # Arguments
/// * `name` - Filename within the golden directory
pub fn golden_fixture(name: &str) -> PathBuf {
    fixtures_golden_dir().join(name)
}

/// Returns the fixtures directory path as a string.
/// Useful for setting environment variables that expect string paths.
pub fn fixtures_dir_string() -> String {
    find_fixtures_dir().to_string_lossy().to_string()
}

/// Returns the fixtures/keys directory path as a string.
/// Useful for setting JACS_KEY_DIRECTORY environment variable.
pub fn fixtures_keys_dir_string() -> String {
    fixtures_keys_dir().to_string_lossy().to_string()
}

// Legacy static paths - these now use the centralized helpers internally
// but are kept for backward compatibility with existing tests.

pub static TESTFILE_MODIFIED: &str = "tests/fixtures/documents/MODIFIED_f89b737d-9fb6-417e-b4b8-e89150d69624:913ce948-3765-4bd4-9163-ccdbc7e11e8e.json";

pub static DOCTESTFILE: &str = "tests/fixtures/documents/f89b737d-9fb6-417e-b4b8-e89150d69624:913ce948-3765-4bd4-9163-ccdbc7e11e8e.json";

pub static AGENTONE: &str =
    "22dbef6c-b85e-40e5-b82e-f95a4259339a:a51ece55-0fa1-4576-b9d6-eea351bb132a";

#[cfg(test)]
pub fn generate_new_docs_with_attachments(save: bool) {
    let mut agent = load_test_agent_one_ed25519();
    let mut document_string =
        load_local_document(&raw_fixture("embed-xml.json").to_string_lossy().to_string()).unwrap();
    let mut document = agent
        .create_document_and_load(
            &document_string,
            vec![
                raw_fixture("plants.xml").to_string_lossy().to_string(),
                raw_fixture("breakfast.xml").to_string_lossy().to_string(),
            ]
            .into(),
            Some(false),
        )
        .unwrap();
    let mut document_key = document.getkey();

    println!("document_key {}", document_key);
    // document_ref = agent.get_document(&document_key).unwrap();
    _ = agent.save_document(&document_key, None, None, None);

    document_string = load_local_document(
        &raw_fixture("image-embed.json")
            .to_string_lossy()
            .to_string(),
    )
    .unwrap();
    document = agent
        .create_document_and_load(
            &document_string,
            vec![raw_fixture("mobius.jpeg").to_string_lossy().to_string()].into(),
            Some(true),
        )
        .unwrap();
    document_key = document.getkey();
    println!("document_key {}", document_key);
    // document_ref = agent.get_document(&document_key).unwrap();
    if save {
        let export_embedded = true;
        _ = agent.save_document(&document_key, None, Some(export_embedded), None);
    }
}

#[cfg(test)]
pub fn generate_new_docs() {
    let mut agent = load_test_agent_one();
    let mut document_string = load_local_document(
        &raw_fixture("favorite-fruit.json")
            .to_string_lossy()
            .to_string(),
    )
    .unwrap();
    let mut document = agent
        .create_document_and_load(&document_string, None, None)
        .unwrap();
    let mut document_key = document.getkey();
    println!("document_key {}", document_key);
    // let mut document_ref = agent.get_document(&document_key).unwrap();
    let _ = agent.save_document(&document_key, None, None, None);

    document_string =
        load_local_document(&raw_fixture("gpt-lsd.json").to_string_lossy().to_string()).unwrap();
    document = agent
        .create_document_and_load(&document_string, None, None)
        .unwrap();
    document_key = document.getkey();
    println!("document_key {}", document_key);
    // document_ref = agent.get_document(&document_key).unwrap();
    let _ = agent.save_document(&document_key, None, None, None);

    document_string =
        load_local_document(&raw_fixture("json-ld.json").to_string_lossy().to_string()).unwrap();
    document = agent
        .create_document_and_load(&document_string, None, None)
        .unwrap();
    document_key = document.getkey();
    println!("document_key {}", document_key);
    // document_ref = agent.get_document(&document_key).unwrap();
    _ = agent.save_document(&document_key, None, None, None);
}

pub fn set_min_test_env_vars() {
    // Use relative paths from CARGO_MANIFEST_DIR (the jacs crate root, which
    // is also the CWD when `cargo test -p jacs` runs). The FS storage backend
    // roots at CWD, so absolute paths cause doubling when the storage prepends
    // its root to paths that are already absolute.
    unsafe {
        env::set_var("JACS_USE_SECURITY", "false");
        env::set_var(PASSWORD_ENV_VAR, TEST_PASSWORD_LEGACY);
        env::set_var("JACS_KEY_DIRECTORY", "tests/fixtures/keys");
        env::set_var(
            "JACS_AGENT_PRIVATE_KEY_FILENAME",
            "agent-ed25519.private.pem.enc",
        );
        env::set_var("JACS_AGENT_PUBLIC_KEY_FILENAME", "agent-ed25519.public.pem");
        env::set_var("JACS_AGENT_KEY_ALGORITHM", "ring-Ed25519");
        env::set_var("JACS_DATA_DIRECTORY", "tests/fixtures");
        env::set_var("JACS_SCHEMA_DIRECTORY", "tests/fixtures");
        // Fixture signatures are historical; disable iat skew enforcement in fixture-based tests.
        env::set_var("JACS_MAX_IAT_SKEW_SECONDS", "0");
        // Enable filesystem schema loading for tests that use custom schemas
        env::set_var("JACS_ALLOW_FILESYSTEM_SCHEMAS", "true");
    }
}

#[cfg(test)]
pub fn load_test_agent_one() -> Agent {
    // The committed agent-one fixture predates signatureContentVersion.
    // Route all fixture use through the scoped compatibility loader so the
    // process-wide default remains fail closed and is restored immediately.
    load_test_agent_one_ed25519()
}

#[cfg(test)]
pub fn load_test_agent_two() -> Agent {
    load_test_agent_two_ed25519()
}

#[cfg(test)]
pub fn load_local_document(filepath: &String) -> Result<String, Box<dyn Error>> {
    let document_path = Path::new(filepath);
    let resolved_path = if document_path.is_absolute() {
        document_path.to_path_buf()
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(document_path)
    };
    let json_data = fs::read_to_string(&resolved_path);
    match json_data {
        Ok(data) => {
            let mut value: serde_json::Value = serde_json::from_str(&data)?;
            let mut touched_signature = false;

            if let Some(signature) = value
                .get_mut("jacsSignature")
                .and_then(|v| v.as_object_mut())
            {
                let now_iat = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs() as i64;

                if !signature.contains_key("iat") {
                    signature.insert("iat".to_string(), json!(now_iat));
                    touched_signature = true;
                }
                if !signature.contains_key("jti") {
                    signature.insert(
                        "jti".to_string(),
                        json!(format!("fixture-{}-{}", now_iat, std::process::id())),
                    );
                    touched_signature = true;
                }
            }

            if touched_signature && value.get("jacsSha256").is_some() {
                let mut to_hash = value.clone();
                if let Some(obj) = to_hash.as_object_mut() {
                    obj.remove("jacsSha256");
                }
                let canonical = serde_json_canonicalizer::to_string(&to_hash)?;
                let mut hasher = Sha256::new();
                hasher.update(canonical.as_bytes());
                value["jacsSha256"] = json!(hex::encode(hasher.finalize()));
            }

            let serialized = serde_json::to_string(&value)?;
            debug!("testing data {}", serialized);
            Ok(serialized)
        }
        Err(e) => {
            panic!("Failed to find file: {} {}", resolved_path.display(), e);
        }
    }
}

#[cfg(test)]
pub fn create_owned_config_fixture_document(agent: &mut Agent) -> String {
    // Start with the tracked unsigned input. The documents directory only
    // contains local output and may be absent in a clean checkout.
    agent
        .create_document_and_load(include_str!("fixtures/raw/favorite-fruit.json"), None, None)
        .expect("create owned config fixture document")
        .getkey()
}

#[cfg(test)]
pub fn set_test_env_vars() {
    let keys_dir = fixtures_keys_dir_string();
    unsafe {
        env::set_var("JACS_USE_SECURITY", "false");
        env::set_var("JACS_DATA_DIRECTORY", ".");
        env::set_var("JACS_KEY_DIRECTORY", &keys_dir);
        env::set_var(
            "JACS_AGENT_PRIVATE_KEY_FILENAME",
            "test-ring-Ed25519-private.pem.enc",
        );
        env::set_var(
            "JACS_AGENT_PUBLIC_KEY_FILENAME",
            "test-ring-Ed25519-public.pem",
        );
        env::set_var("JACS_AGENT_KEY_ALGORITHM", "ring-Ed25519");
        env::set_var(PASSWORD_ENV_VAR, TEST_PASSWORD);
        env::set_var(
            "JACS_AGENT_ID_AND_VERSION",
            "123e4567-e89b-12d3-a456-426614174000:123e4567-e89b-12d3-a456-426614174001",
        );
        // Fixture-based test signatures may be older than replay window.
        env::set_var("JACS_MAX_IAT_SKEW_SECONDS", "0");
        // Enable filesystem schema loading for tests that use custom schemas
        env::set_var("JACS_ALLOW_FILESYSTEM_SCHEMAS", "true");
    }
}

#[cfg(test)]
pub fn clear_test_env_vars() {
    // Clear from both actual env and the thread-safe override store
    let vars = [
        "JACS_USE_SECURITY",
        "JACS_DATA_DIRECTORY",
        "JACS_KEY_DIRECTORY",
        "JACS_AGENT_PRIVATE_KEY_FILENAME",
        "JACS_AGENT_PUBLIC_KEY_FILENAME",
        "JACS_AGENT_KEY_ALGORITHM",
        PASSWORD_ENV_VAR,
        "JACS_AGENT_ID_AND_VERSION",
        "JACS_DEFAULT_STORAGE",
        "JACS_AGENT_DOMAIN",
        "JACS_DNS_VALIDATE",
        "JACS_DNS_STRICT",
        "JACS_DNS_REQUIRED",
        "JACS_MAX_IAT_SKEW_SECONDS",
        "JACS_ALLOW_FILESYSTEM_SCHEMAS",
    ];
    for var in vars {
        // Clear from thread-safe override store (used by jenv)
        let _ = jacs::storage::jenv::clear_env_var(var);
        // Also clear from actual process environment (fallback reads)
        unsafe {
            env::remove_var(var);
        }
    }
}

/// Returns the default algorithm for tests.
/// - Without `pq-tests` feature: returns "ed25519" (fast keygen)
/// - With `pq-tests` feature: returns "pq2025" (slow, full PQ coverage)
pub fn test_algorithm() -> &'static str {
    if cfg!(feature = "pq-tests") {
        "pq2025"
    } else {
        "ed25519"
    }
}

// ============================================================================
// Centralized test agent creation helpers for JACS test suite.
//
// These helpers consolidate the repeated patterns of creating agents
// with specific configurations, reducing boilerplate in test files.
// ============================================================================

/// Default schema versions used by most tests.
pub const DEFAULT_AGENT_VERSION: &str = "v1";
pub const DEFAULT_HEADER_VERSION: &str = "v1";
pub const DEFAULT_SIGNATURE_VERSION: &str = "v1";

/// Creates a new Agent with the default v1 schema versions.
///
/// This is the most common test setup pattern. The agent is instantiated
/// but not loaded with any identity or keys.
///
/// # Example
/// ```ignore
/// let mut agent = create_agent_v1().unwrap();
/// agent.load_by_config(config_path)?;
/// ```
#[cfg(test)]
pub fn create_agent_v1() -> Result<Agent, Box<dyn Error>> {
    create_agent(
        DEFAULT_AGENT_VERSION,
        DEFAULT_HEADER_VERSION,
        DEFAULT_SIGNATURE_VERSION,
    )
}

/// Creates a new Agent with the specified schema versions.
///
/// # Arguments
/// * `agent_version` - Agent schema version (e.g., "v1")
/// * `header_version` - Header schema version (e.g., "v1")
/// * `signature_version` - Signature schema version (e.g., "v1")
#[cfg(test)]
pub fn create_agent(
    agent_version: &str,
    header_version: &str,
    signature_version: &str,
) -> Result<Agent, Box<dyn Error>> {
    let agent = Agent::new(agent_version, header_version, signature_version)?;
    Ok(agent)
}

/// Returns the path to the ring config file and sets up the password env var.
///
/// This sets `JACS_PRIVATE_KEY_PASSWORD` to the fixture password that was
/// used to encrypt the ring test keys.
#[cfg(test)]
pub fn get_ring_config() -> String {
    unsafe {
        env::set_var(PASSWORD_ENV_VAR, TEST_PASSWORD_FIXTURES);
    }
    raw_fixture("ring.jacs.config.json")
        .to_string_lossy()
        .to_string()
}

/// Returns the path to the pq-dilithium config file and sets up the password env var.
///
/// This sets `JACS_PRIVATE_KEY_PASSWORD` to the fixture password that was
/// used to encrypt the pq test keys.
#[cfg(test)]
pub fn get_pq_config() -> String {
    unsafe {
        env::remove_var(PASSWORD_ENV_VAR);
        env::set_var(PASSWORD_ENV_VAR, TEST_PASSWORD_FIXTURES);
    }
    raw_fixture("pq.jacs.config.json")
        .to_string_lossy()
        .to_string()
}

/// Creates and configures an Agent for ring/Ed25519 tests.
///
/// This helper:
/// 1. Creates a v1 agent
/// 2. Sets up the password environment variable
/// 3. Loads the ring configuration
///
/// # Example
/// ```ignore
/// let mut agent = create_ring_test_agent()?;
/// let json_data = read_new_agent_fixture()?;
/// agent.create_agent_and_load(&json_data, false, None)?;
/// ```
#[cfg(test)]
pub fn create_ring_test_agent() -> Result<Agent, Box<dyn Error>> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);
    // SystemTime nanos are not unique across parallel test threads on fast
    // machines — two threads can read the same value in the same syscall
    // window. Combine with a monotonic atomic counter to guarantee a unique
    // scratch path per call (avoids `os error 17 File exists` races).
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time should be after UNIX_EPOCH")
        .as_nanos();
    let counter = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
    let base = std::path::PathBuf::from("tests")
        .join("scratch")
        .join(format!(
            "jacs-ring-{}-{nonce}-{counter}",
            std::process::id()
        ));
    let data_dir = base.join("data");
    let key_dir = base.join("keys");
    std::fs::create_dir_all(&data_dir).expect("failed to create ring data directory");
    std::fs::create_dir_all(&key_dir).expect("failed to create ring key directory");

    unsafe {
        env::set_var("JACS_USE_SECURITY", "false");
        env::set_var(
            "JACS_DATA_DIRECTORY",
            data_dir.to_string_lossy().to_string(),
        );
        env::set_var("JACS_KEY_DIRECTORY", key_dir.to_string_lossy().to_string());
        env::set_var(
            "JACS_AGENT_PRIVATE_KEY_FILENAME",
            "test-ring-Ed25519-private.pem.enc",
        );
        env::set_var(
            "JACS_AGENT_PUBLIC_KEY_FILENAME",
            "test-ring-Ed25519-public.pem",
        );
        env::set_var("JACS_AGENT_KEY_ALGORITHM", "ring-Ed25519");
        env::set_var(PASSWORD_ENV_VAR, TEST_PASSWORD_FIXTURES);
        env::set_var("JACS_ALLOW_FILESYSTEM_SCHEMAS", "true");
    }

    let mut agent = create_agent_v1()?;
    // Build the config from the values chosen above rather than reading the
    // environment back: tests in other modules mutate these process-global
    // variables concurrently, and a read-back could point key generation at
    // the shared fixture directory (`File exists` on the committed keys).
    let config = Config::new(
        Some("false".to_string()),
        Some(data_dir.to_string_lossy().to_string()),
        Some(key_dir.to_string_lossy().to_string()),
        Some("test-ring-Ed25519-private.pem.enc".to_string()),
        Some("test-ring-Ed25519-public.pem".to_string()),
        Some("ring-Ed25519".to_string()),
        Some(TEST_PASSWORD_FIXTURES.to_string()),
        None,
        Some("fs".to_string()),
    );
    agent.config = Some(config);
    Ok(agent)
}

/// Reconstruct a genuine v1 identity with the committed historical test key.
/// The old agent JSON is absent in a clean checkout. Keep this deterministic and
/// independent of generated v2 cross-language documents or developer files.
#[cfg(test)]
pub fn legacy_ed25519_fixture() -> (String, Vec<u8>) {
    // Only the signed document and public key survive reconstruction.
    static PUBLIC_FIXTURE: OnceLock<(String, Vec<u8>)> = OnceLock::new();
    PUBLIC_FIXTURE
        .get_or_init(build_legacy_ed25519_fixture)
        .clone()
}

#[cfg(test)]
fn build_legacy_ed25519_fixture() -> (String, Vec<u8>) {
    use jacs_core::DetachedSigner;
    let private = jacs::crypt::aes_encrypt::decrypt_private_key_secure_with_password(
        include_bytes!("fixtures/keys/agent-ed25519.private.pem.enc"),
        TEST_PASSWORD_LEGACY,
    )
    .expect("decrypt committed test-only Ed25519 key");
    let signer = jacs_core::Ed25519DalekSigner::from_pkcs8(private.as_slice()).unwrap();
    let public = signer.public_key().to_vec();
    assert_eq!(
        public,
        include_bytes!("fixtures/keys/agent-ed25519.public.pem")
    );
    let mut document = json!({
        "$schema": "https://hai.ai/schemas/agent/v1/agent.schema.json",
        "jacsId": "22dbef6c-b85e-40e5-b82e-f95a4259339a",
        "jacsVersion": "a51ece55-0fa1-4576-b9d6-eea351bb132a",
        "jacsOriginalVersion": "a51ece55-0fa1-4576-b9d6-eea351bb132a",
        "jacsVersionDate": "2024-07-31T15:52:17.465433+00:00",
        "jacsOriginalDate": "2024-07-31T15:52:17.465433+00:00",
        "jacsType": "agent", "jacsLevel": "config", "jacsAgentType": "ai",
        "name": "agent-ed25519", "description": "Legacy signature guardrail fixture"
    });
    let mut fields: Vec<_> = document.as_object().unwrap().keys().cloned().collect();
    fields.sort();
    // V1 authenticates the canonical field values only, unlike v2's metadata
    // binding. Do not create v2 bytes then merely remove its version marker.
    let payload = fields
        .iter()
        .map(|field| jacs_core::canonical::canonicalize_json_try(&document[field]).unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    let signature = signer.sign(payload.as_bytes()).unwrap();
    jacs_core::Ed25519DalekSigner::verify(&public, payload.as_bytes(), &signature).unwrap();
    document["jacsSignature"] = json!({
        "agentID": document["jacsId"], "agentVersion": document["jacsVersion"],
        "date": "2024-07-31T15:52:17.465433+00:00",
        "iat": 1722441137, "jti": "legacy-ed25519-guardrail-fixture",
        "signingAlgorithm": "ring-Ed25519", "publicKeyHash": jacs::crypt::hash::hash_public_key(&public),
        "fields": fields, "signature": jacs::crypt::base64_encode(&signature)
    });
    document["jacsSha256"] = json!(jacs_core::document_hash_v1(&document).unwrap());
    jacs::schema::Schema::new("v1", "v1", "v1")
        .unwrap()
        .validate_signature(&document["jacsSignature"])
        .expect("reconstructed v1 signature must satisfy the current metadata schema");
    (document.to_string(), public)
}

/// Load the same historical identity used by the v1 verification guardrails.
#[cfg(test)]
pub fn load_test_agent_one_ed25519() -> Agent {
    // The compatibility switch is process-global while Rust tests run in
    // parallel. Serialize the complete fixture load so one test cannot restore
    // the environment while another is still verifying the legacy signature.
    let _legacy_fixture_load_guard = LEGACY_FIXTURE_LOAD_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    set_min_test_env_vars();
    // Override the algorithm + key filenames to point at the Ed25519 fixture.
    // PASSWORD stays at TEST_PASSWORD_LEGACY ("secretpassord") — the Ed25519
    // private-key fixture was encrypted with that password (see jacs-mcp's
    // prepare_temp_workspace_ed25519 / TEST_PASSWORD constant in
    // jacs-mcp/tests/support/mod.rs).
    unsafe {
        env::set_var(
            "JACS_AGENT_PRIVATE_KEY_FILENAME",
            "agent-ed25519.private.pem.enc",
        );
        env::set_var("JACS_AGENT_PUBLIC_KEY_FILENAME", "agent-ed25519.public.pem");
        env::set_var("JACS_AGENT_KEY_ALGORITHM", "ring-Ed25519");
    }

    let agent_version = "v1".to_string();
    let header_version = "v1".to_string();
    let signature_version = "v1".to_string();

    let mut agent = jacs::agent::Agent::new(&agent_version, &header_version, &signature_version)
        .expect("Agent schema should have instantiated");
    // Reconstruct the signed public document in memory. Keep legacy acceptance
    // limited to loading this fixture and verify it with the committed keys.
    let (document, _) = legacy_ed25519_fixture();
    {
        let _legacy = ScopedTestEnv::set("JACS_ALLOW_LEGACY_SIGNATURE_CONTENT", "true");
        agent
            .load(&document)
            .expect("Ed25519 fixture agent should load via explicit compatibility mode");
    }
    assert_eq!(
        agent.get_lookup_id().unwrap(),
        "22dbef6c-b85e-40e5-b82e-f95a4259339a:a51ece55-0fa1-4576-b9d6-eea351bb132a"
    );
    if let Some(config) = agent.config.as_mut() {
        config
            .set_key_algorithm("ring-Ed25519".to_string())
            .expect("Ed25519 fixture config should accept ring-Ed25519");
    }
    agent
}

#[cfg(test)]
#[derive(Clone)]
struct Ed25519GeneratedFixture {
    agent_json: String,
    private_key: Vec<u8>,
    public_key: Vec<u8>,
}

#[cfg(test)]
fn generated_agent_two_ed25519() -> Ed25519GeneratedFixture {
    static AGENT_TWO: OnceLock<Ed25519GeneratedFixture> = OnceLock::new();
    AGENT_TWO
        .get_or_init(|| {
            // Historical fixture path keeps this generated agent independent
            // of current compatibility-key bootstrap behavior.
            let mut agent = Agent::ephemeral_legacy_ed25519_for_fixtures()
                .expect("create generated Ed25519 fixture agent");
            let agent_json = create_minimal_blank_agent(
                "ai".to_string(),
                Some("Agent Two".to_string()),
                None,
                None,
            )
            .expect("create generated Ed25519 fixture JSON");
            agent
                .create_agent_and_load(&agent_json, true, Some("ring-Ed25519"))
                .expect("sign generated Ed25519 fixture agent");
            let agent_json = serde_json::to_string(
                agent
                    .get_value()
                    .expect("generated Ed25519 fixture agent value"),
            )
            .expect("serialize generated Ed25519 fixture agent");
            let private_key = agent
                .get_private_key()
                .expect("generated Ed25519 fixture private key")
                .expose_secret()
                .clone();
            let public_key = agent
                .get_public_key()
                .expect("generated Ed25519 fixture public key")
                .clone();
            Ed25519GeneratedFixture {
                agent_json,
                private_key,
                public_key,
            }
        })
        .clone()
}

#[cfg(test)]
pub fn load_test_agent_two_ed25519() -> Agent {
    let generated = generated_agent_two_ed25519();
    // Fixture hatch: the agent must carry a ring-Ed25519 config to match
    // the generated Ed25519 key material set below.
    let mut agent =
        Agent::ephemeral_legacy_ed25519_for_fixtures().expect("create Ed25519 test agent");
    agent
        .set_keys_raw(generated.private_key, generated.public_key, "ring-Ed25519")
        .expect("set Ed25519 raw keys");
    agent
        .load(&generated.agent_json)
        .expect("generated Ed25519 fixture agent should load");
    agent
}

/// Creates and configures an Agent for pq-dilithium tests.
///
/// This helper:
/// 1. Sets up isolated pq-dilithium test environment variables
/// 2. Creates a v1 agent
/// 3. Applies pq-dilithium config directly from env values
///
/// # Example
/// ```ignore
/// let mut agent = create_pq_test_agent()?;
/// let json_data = read_new_agent_fixture()?;
/// agent.create_agent_and_load(&json_data, false, None)?;
/// ```
#[cfg(test)]
pub fn create_pq_test_agent() -> Result<Agent, Box<dyn Error>> {
    // Use isolated scratch paths for pq-dilithium tests so they do not rely on
    // committed fixture keys (which may have legacy formats).
    unsafe {
        env::set_var("JACS_USE_SECURITY", "false");
        env::set_var("JACS_DATA_DIRECTORY", "tests/scratch/pq_dilithium_data");
        env::set_var("JACS_KEY_DIRECTORY", "tests/scratch/pq_dilithium_keys");
        env::set_var(
            "JACS_AGENT_PRIVATE_KEY_FILENAME",
            "pq_dilithium_private.bin.enc",
        );
        env::set_var("JACS_AGENT_PUBLIC_KEY_FILENAME", "pq_dilithium_public.bin");
        env::set_var("JACS_AGENT_KEY_ALGORITHM", "pq-dilithium");
        env::set_var(PASSWORD_ENV_VAR, TEST_PASSWORD_ALT);
        env::set_var("JACS_ALLOW_FILESYSTEM_SCHEMAS", "true");
    }

    let mut agent = create_agent_v1()?;

    // Build config directly from explicit env values to avoid unrelated env
    // leakage from other tests.
    let config = Config::new(
        Some("false".to_string()),
        Some(std::env::var("JACS_DATA_DIRECTORY").unwrap_or_default()),
        Some(std::env::var("JACS_KEY_DIRECTORY").unwrap_or_default()),
        Some(std::env::var("JACS_AGENT_PRIVATE_KEY_FILENAME").unwrap_or_default()),
        Some(std::env::var("JACS_AGENT_PUBLIC_KEY_FILENAME").unwrap_or_default()),
        Some("pq-dilithium".to_string()),
        Some(std::env::var(PASSWORD_ENV_VAR).unwrap_or_default()),
        None,
        Some("fs".to_string()),
    );
    agent.config = Some(config);

    Ok(agent)
}

/// Sets up the environment for pq2025 (ML-DSA-87) tests.
///
/// This configures environment variables for the post-quantum 2025 algorithm.
/// Paths are made unique per invocation to avoid key-file collisions across
/// test binaries (for example, `pq2025_tests` then `pq_tests` in one run).
#[cfg(test)]
pub fn setup_pq2025_env() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time should be after UNIX_EPOCH")
        .as_nanos();
    let base = std::path::PathBuf::from("tests")
        .join("scratch")
        .join(format!("jacs-pq2025-{}-{nonce}", std::process::id()));
    let data_dir = base.join("data");
    let key_dir = base.join("keys");
    std::fs::create_dir_all(&data_dir).expect("failed to create pq2025 data directory");
    std::fs::create_dir_all(&key_dir).expect("failed to create pq2025 key directory");

    unsafe {
        env::set_var("JACS_USE_SECURITY", "false");
        env::set_var(
            "JACS_DATA_DIRECTORY",
            data_dir.to_string_lossy().to_string(),
        );
        env::set_var("JACS_KEY_DIRECTORY", key_dir.to_string_lossy().to_string());
        env::set_var("JACS_AGENT_PRIVATE_KEY_FILENAME", "pq2025_private.bin.enc");
        env::set_var("JACS_AGENT_PUBLIC_KEY_FILENAME", "pq2025_public.bin");
        env::set_var("JACS_AGENT_KEY_ALGORITHM", "pq2025");
        env::set_var(PASSWORD_ENV_VAR, TEST_PASSWORD);
    }
}

/// Creates and configures an Agent for pq2025 (ML-DSA-87) tests.
///
/// This helper:
/// 1. Sets up pq2025 environment variables
/// 2. Creates a v1 agent
/// 3. Configures it with pq2025 algorithm settings
///
/// # Example
/// ```ignore
/// let mut agent = create_pq2025_test_agent()?;
/// agent.generate_keys()?;
/// let signature = agent.sign_string(&"test data".to_string())?;
/// ```
#[cfg(test)]
pub fn create_pq2025_test_agent() -> Result<Agent, Box<dyn Error>> {
    setup_pq2025_env();
    let mut agent = create_agent_v1()?;

    // Override config with env vars for pq2025 testing
    let config = Config::new(
        Some("false".to_string()), // jacs_use_security
        Some(std::env::var("JACS_DATA_DIRECTORY").unwrap_or_default()),
        Some(std::env::var("JACS_KEY_DIRECTORY").unwrap_or_default()),
        Some(std::env::var("JACS_AGENT_PRIVATE_KEY_FILENAME").unwrap_or_default()),
        Some(std::env::var("JACS_AGENT_PUBLIC_KEY_FILENAME").unwrap_or_default()),
        Some(std::env::var("JACS_AGENT_KEY_ALGORITHM").unwrap_or_default()),
        Some(std::env::var(PASSWORD_ENV_VAR).unwrap_or_default()),
        None,                   // jacs_agent_id_and_version
        Some("fs".to_string()), // jacs_default_storage
    );
    agent.config = Some(config);

    Ok(agent)
}

/// Reads the standard new agent fixture file (myagent.new.json).
///
/// This is the most common fixture used for creating new test agents.
///
/// # Example
/// ```ignore
/// let mut agent = create_ring_test_agent()?;
/// let json_data = read_new_agent_fixture()?;
/// agent.create_agent_and_load(&json_data, false, None)?;
/// ```
#[cfg(test)]
pub fn read_new_agent_fixture() -> Result<String, Box<dyn Error>> {
    let path = raw_fixture("myagent.new.json");
    let content = fs::read_to_string(&path)?;
    Ok(content)
}

/// Reads a fixture file from the raw fixtures directory.
///
/// # Arguments
/// * `filename` - Name of the file in the fixtures/raw directory
///
/// # Example
/// ```ignore
/// let json_data = read_raw_fixture("mysecondagent.new.json")?;
/// ```
#[cfg(test)]
pub fn read_raw_fixture(filename: &str) -> Result<String, Box<dyn Error>> {
    let path = raw_fixture(filename);
    let content = fs::read_to_string(&path)?;
    Ok(content)
}

/// Collect all `*.json` files from a directory (non-recursive), sorted by path.
///
/// Returns an empty Vec if the directory does not exist.
pub fn collect_json_files(dir: &Path) -> Vec<PathBuf> {
    if !dir.exists() {
        return vec![];
    }
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .expect("should be able to read directory")
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let path = entry.path();
            if path.is_file() && path.extension().is_some_and(|ext| ext == "json") {
                Some(path)
            } else {
                None
            }
        })
        .collect();
    files.sort();
    files
}
