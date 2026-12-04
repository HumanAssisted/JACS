//! P2 Task 006 — legacy verify + scope guardrails (core lane).
//!
//! Proves P2 did NOT reopen the old broad projection design:
//!
//! * a deterministic legacy Ed25519 fixture reconstructed from a committed test key
//!   and a generated true-v1 pq2025
//!   fixture are denied by default and remain available only through explicit
//!   compatibility/migration mode;
//! * the native signature schema enum stays exactly
//!   `["ring-Ed25519", "ed25519", "pq2025", "es256"]` — canonical portable
//!   Ed25519 and historical native signatures both remain schema-valid;
//! * native key creation still rejects ES256; portable/platform ES256 keys
//!   verify natively only with the canonical `"es256"` wire spelling and the
//!   explicitly trusted public key; uppercase/ring aliases remain schema-invalid;
//! * native documents never carry a `jacsProjections` field, and the
//!   targeted content exporters (AP2 mandate, Agreement-v2-as-VC) never
//!   mutate the native document.
//!
//! These tests add no product behavior — they pin the walls added by
//! Tasks 001–005 so a regression reopening the old projection surface
//! fails loudly.

mod utils;

use jacs::agent::Agent;
use jacs::agent::boilerplate::BoilerPlate;
use jacs::agent::document::DocumentTraits;
use jacs::crypt::KeyManager;
use jacs::error::JacsError;
use jacs::simple::SimpleAgent;
use jacs_binding_core::verify_document_standalone;
use jacs_core::{CoreAgent, CoreError, SigningAlgorithm};
use serde_json::{Value, json};
use serial_test::serial;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// The one and only native signature algorithm enum, pinned.
const NATIVE_SIGNING_ALGORITHMS: [&str; 5] = [
    "ring-Ed25519",
    "ed25519",
    "pq2025",
    "es256",
    "mldsa87-ecdsa-p384-sha512",
];

/// The jacs crate's copy of the signature component schema (the jacs-core
/// copy is compared against it in `legacy_lowercase_ed25519_wire_form_is_pinned`).
const SIGNATURE_SCHEMA_JSON: &str =
    include_str!("../schemas/components/signature/v1/signature.schema.json");

const IAT_SKEW_ENV_VAR: &str = "JACS_MAX_IAT_SKEW_SECONDS";
const ALLOW_LEGACY_SIGNATURE_ENV_VAR: &str = "JACS_ALLOW_LEGACY_SIGNATURE_CONTENT";
const REJECT_LEGACY_SIGNATURE_ENV_VAR: &str = "JACS_REJECT_LEGACY_SIGNATURE_CONTENT";

struct EnvVarGuard {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

impl EnvVarGuard {
    fn set(key: &'static str, value: &str) -> Self {
        let previous = std::env::var_os(key);
        // SAFETY: callers are #[serial(jacs_env, cwd_env)], so env mutation
        // is single-threaded here.
        unsafe {
            std::env::set_var(key, value);
        }
        Self { key, previous }
    }

    fn remove(key: &'static str) -> Self {
        let previous = std::env::var_os(key);
        // SAFETY: callers are #[serial(jacs_env, cwd_env)], so env mutation
        // is single-threaded here.
        unsafe {
            std::env::remove_var(key);
        }
        Self { key, previous }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        if let Some(prev) = &self.previous {
            // SAFETY: restoring process env var in serial test context.
            unsafe { std::env::set_var(self.key, prev) }
        } else {
            // SAFETY: removing a missing key is a no-op.
            unsafe { std::env::remove_var(self.key) }
        }
    }
}

/// Reconstruct a genuine v1 identity with the committed historical test key.
/// The old agent JSON was never tracked. Keep this fixture deterministic and
/// independent of generated v2 cross-language documents or developer files.
fn legacy_ed25519_fixture() -> (String, Vec<u8>) {
    use jacs_core::DetachedSigner;
    let private = jacs::crypt::aes_encrypt::decrypt_private_key_secure_with_password(
        include_bytes!("fixtures/keys/agent-ed25519.private.pem.enc"),
        utils::TEST_PASSWORD_LEGACY,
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

fn verify_legacy_fixture(signed_doc: &str, raw_key_bytes: &[u8], fixture_label: &str) {
    // Committed fixtures are intentionally stable snapshots; disable iat
    // skew enforcement like the cross-language suite does.
    let _iat_guard = EnvVarGuard::set(IAT_SKEW_ENV_VAR, "0");
    let _allow_legacy_guard = EnvVarGuard::set(ALLOW_LEGACY_SIGNATURE_ENV_VAR, "true");
    let _reject_legacy_guard = EnvVarGuard::remove(REJECT_LEGACY_SIGNATURE_ENV_VAR);

    let document: Value =
        serde_json::from_str(signed_doc).expect("fixture document should be valid JSON");
    let signature = document["jacsSignature"]
        .as_object()
        .expect("fixture should carry jacsSignature");
    assert!(
        !signature.contains_key("signatureContentVersion"),
        "legacy guardrail fixture must remain v1: {fixture_label}"
    );
    let public_key_hash = signature["publicKeyHash"]
        .as_str()
        .expect("signature should include publicKeyHash");
    let signing_algorithm = signature["signingAlgorithm"]
        .as_str()
        .expect("signature should include signingAlgorithm");
    // Committed legacy fixtures only ever carry native wire forms.
    assert!(
        NATIVE_SIGNING_ALGORITHMS.contains(&signing_algorithm),
        "fixture algorithm '{}' is not a native wire form",
        signing_algorithm
    );
    // Isolated local key cache from the committed artifacts.
    let cache = tempfile::tempdir().expect("create temp key cache");
    let cache_root = cache.path().canonicalize().expect("canonical temp dir");
    let cache_pk = cache_root.join("public_keys");
    fs::create_dir_all(&cache_pk).expect("create public_keys dir");
    fs::write(
        cache_pk.join(format!("{}.pem", public_key_hash)),
        raw_key_bytes,
    )
    .expect("write hash-indexed public key");
    fs::write(
        cache_pk.join(format!("{}.enc_type", public_key_hash)),
        signing_algorithm,
    )
    .expect("write hash-indexed enc_type");

    let out_str = cache_root.to_str().unwrap();
    let result =
        verify_document_standalone(signed_doc, Some("local"), Some(out_str), Some(out_str))
            .expect("standalone verify should not error");
    // The standalone binding result intentionally omits diagnostics. On a
    // failure, use the public explicit-key verifier to expose the native error
    // without generating an unrelated identity or touching signed bytes.
    let diagnostics = (!result.valid).then(|| {
        SimpleAgent::from_shared_agent(
            std::sync::Arc::new(std::sync::Mutex::new(jacs::get_empty_agent())),
            None,
            false,
        )
        .verify_with_key(signed_doc, raw_key_bytes.to_vec())
        .map(|report| report.errors)
    });
    assert!(
        result.valid,
        "{fixture_label} verification failed. signer_id={}, timestamp={}, native_errors={diagnostics:?}, result={result:?}",
        result.signer_id, result.timestamp
    );
    assert!(
        result.signer_id.is_empty()
            && result.timestamp.is_empty()
            && result.agent_version.is_empty(),
        "legacy compatibility verification must not surface unauthenticated metadata: {result:?}"
    );
}

#[test]
#[serial(jacs_env, cwd_env)]
fn legacy_fixture_is_rejected_by_default() {
    let _iat_guard = EnvVarGuard::set(IAT_SKEW_ENV_VAR, "0");
    let _allow_legacy_guard = EnvVarGuard::remove(ALLOW_LEGACY_SIGNATURE_ENV_VAR);
    let _reject_legacy_guard = EnvVarGuard::remove(REJECT_LEGACY_SIGNATURE_ENV_VAR);

    let (signed_doc, raw_key) = legacy_ed25519_fixture();
    let document: Value = serde_json::from_str(&signed_doc).expect("parse signed fixture");
    let signature = &document["jacsSignature"];
    let public_key_hash = signature["publicKeyHash"].as_str().expect("key hash");
    let signing_algorithm = signature["signingAlgorithm"].as_str().expect("algorithm");

    let cache = tempfile::tempdir().expect("create key cache");
    let public_keys = cache.path().join("public_keys");
    fs::create_dir_all(&public_keys).expect("create public key directory");
    fs::write(public_keys.join(format!("{public_key_hash}.pem")), raw_key)
        .expect("write fixture key");
    fs::write(
        public_keys.join(format!("{public_key_hash}.enc_type")),
        signing_algorithm,
    )
    .expect("write key type");

    let root = cache.path().to_str().expect("temp path");
    let result = verify_document_standalone(&signed_doc, Some("local"), Some(root), Some(root))
        .expect("verification should return a typed result");
    assert!(!result.valid, "legacy v1 must be denied by default");
    assert!(result.signer_id.is_empty());
    assert!(result.timestamp.is_empty());
    assert!(result.agent_version.is_empty());
}

// ---------------------------------------------------------------------------
// 1 + 2 — grandfathered fixtures remain usable only through explicit
// compatibility mode, and their unauthenticated metadata is never surfaced.
// ---------------------------------------------------------------------------

#[test]
#[serial(jacs_env, cwd_env)]
fn legacy_ed25519_fixture_still_verifies() {
    let (signed_doc, raw_key) = legacy_ed25519_fixture();
    verify_legacy_fixture(
        &signed_doc,
        &raw_key,
        "reconstructed committed-key Ed25519 v1 fixture",
    );
}

#[test]
#[serial(jacs_env, cwd_env)]
fn legacy_pq2025_fixture_still_verifies() {
    // Generate a true v1 payload with current PQ keys. The primary
    // cross-language fixture is intentionally regenerated as v2, so using it
    // here would either test the wrong protocol or require stale key material.
    let mut agent = Agent::ephemeral("pq2025").expect("create PQ agent");
    let agent_json = jacs::create_minimal_blank_agent("ai".to_string(), None, None, None)
        .expect("create agent template");
    agent
        .create_agent_and_load(&agent_json, true, Some("pq2025"))
        .expect("load PQ agent");

    let mut legacy = agent
        .sign_config(&json!({
            "jacs_data_directory": "/data",
            "jacs_key_directory": "/keys",
            "jacs_agent_private_key_filename": "priv.pem",
            "jacs_agent_public_key_filename": "pub.pem",
            "jacs_agent_key_algorithm": "pq2025",
            "jacs_default_storage": "memory",
            "agent_email": "legacy-pq-fixture@hai.ai"
        }))
        .expect("create v2 source document");

    let fields = legacy["jacsSignature"]["fields"]
        .as_array()
        .expect("signature fields")
        .iter()
        .map(|field| field.as_str().expect("field name").to_string())
        .collect::<Vec<_>>();
    legacy["jacsSignature"]
        .as_object_mut()
        .expect("signature object")
        .remove("signatureContentVersion");

    let payload = fields
        .iter()
        .filter_map(|field| legacy.get(field))
        .map(|value| {
            jacs_core::canonical::canonicalize_json_try(value)
                .expect("canonicalize legacy signed field")
        })
        .collect::<Vec<_>>()
        .join(" ");
    legacy["jacsSignature"]["signature"] =
        json!(agent.sign_string(&payload).expect("sign v1 PQ payload"));
    legacy["jacsSha256"] = json!(agent.hash_doc(&legacy).expect("hash v1 PQ document"));

    let signed_doc = serde_json::to_string(&legacy).expect("serialize v1 PQ document");
    let public_key = agent.get_public_key().expect("PQ public key");
    verify_legacy_fixture(&signed_doc, &public_key, "generated pq2025 v1 fixture");
}

// ---------------------------------------------------------------------------
// 3 — canonical portable Ed25519 and historical native aliases both validate.
// ---------------------------------------------------------------------------

#[test]
fn legacy_lowercase_ed25519_wire_form_is_pinned() {
    // A jacs-core-layer document carries the lowercase wire form...
    let mut core_agent = CoreAgent::ephemeral(SigningAlgorithm::Ed25519).expect("core ephemeral");
    let public_key = core_agent.public_key().to_vec();
    let signed = core_agent
        .sign_message(&json!({ "layer": "jacs-core" }))
        .expect("core sign");
    assert_eq!(
        signed["jacsSignature"]["signingAlgorithm"].as_str(),
        Some("ed25519"),
        "jacs-core wire form is the lowercase short name"
    );

    // ...and crypto-verifies at the jacs-core layer...
    let outcome = jacs_core::verify::verify_document(
        &signed,
        &public_key,
        SigningAlgorithm::Ed25519,
        "jacsSignature",
    )
    .expect("core verify runs");
    assert!(outcome.valid, "core verify errors: {:?}", outcome.errors);

    // The portable spelling is accepted without rewriting any signed bytes.
    let schema = jacs::schema::Schema::new("v1", "v1", "v1").expect("native schema");
    schema
        .validate_signature(&signed["jacsSignature"])
        .expect("canonical 'ed25519' must pass the native signature schema");

    // Historical spelling remains schema-valid as well.
    let mut native_form = signed["jacsSignature"].clone();
    native_form["signingAlgorithm"] = json!("ring-Ed25519");
    schema
        .validate_signature(&native_form)
        .expect("'ring-Ed25519' form passes the native signature schema");

    // Pin the enum exactly, in both the jacs copy and the jacs-core copy
    // (the embedded strings the runtime validator is built from).
    let jacs_schema: Value = serde_json::from_str(SIGNATURE_SCHEMA_JSON).expect("schema parses");
    assert_eq!(
        jacs_schema["properties"]["signingAlgorithm"]["enum"],
        json!(NATIVE_SIGNING_ALGORITHMS),
        "native verification schema enum must stay exactly ring-Ed25519 | ed25519 | pq2025 | es256 | mldsa87-ecdsa-p384-sha512"
    );
    let core_schema_str = jacs_core::schema::DEFAULT_SCHEMA_STRINGS
        .get("schemas/components/signature/v1/signature.schema.json")
        .expect("jacs-core embeds the signature schema");
    let core_schema: Value = serde_json::from_str(core_schema_str).expect("core schema parses");
    assert_eq!(
        core_schema, jacs_schema,
        "jacs and jacs-core signature schema copies drifted"
    );
}

// ---------------------------------------------------------------------------
// 4 — the legacy native key-creation API still excludes ES256. Portable
// CoreAgent and platform signers own ES256 creation.
// ---------------------------------------------------------------------------

#[test]
fn new_native_es256_signing_is_unavailable() {
    for requested in ["ES256", "es256", "ring-ES256"] {
        // Shared creation resolver (used by SimpleAgent::create_with_params,
        // quickstart, and the binding layers): typed ConfigError.
        let err = jacs::simple::core::resolve_new_agent_algorithm(requested)
            .expect_err("resolver must reject ES256 for new agents");
        assert!(
            matches!(err, JacsError::ConfigError(_)),
            "typed ConfigError expected for '{requested}', got {err:?}"
        );
        assert!(
            err.to_string().contains("Unsupported algorithm") && err.to_string().contains("pq2025"),
            "error names the policy for '{requested}': {err}"
        );

        // SimpleAgent::ephemeral goes through the same resolver.
        let err = SimpleAgent::ephemeral(Some(requested))
            .err()
            .unwrap_or_else(|| panic!("SimpleAgent::ephemeral(Some({requested:?})) must fail"));
        assert!(
            matches!(err, JacsError::ConfigError(_)),
            "typed ConfigError expected for '{requested}', got {err:?}"
        );

        // Low-level Agent::ephemeral hits the same creation resolver at
        // construction time (FR1): typed ConfigError naming the policy —
        // an ES256 agent can no longer even be constructed.
        let err = Agent::ephemeral(requested)
            .expect_err("low-level ephemeral construction must reject ES256");
        assert!(
            matches!(err, JacsError::ConfigError(_)),
            "typed ConfigError expected for '{requested}', got {err:?}"
        );
        assert!(
            err.to_string().contains("Unsupported algorithm") && err.to_string().contains("pq2025"),
            "error names the creation policy for '{requested}': {err}"
        );
    }
}

// ---------------------------------------------------------------------------
// 4b — low-level creation preserves explicit supported algorithm selection.
// The returned metadata, key shape, persisted configuration, and emitted
// signature must all agree; silent substitution is never acceptable.
// ---------------------------------------------------------------------------

#[test]
fn agent_ephemeral_honors_ed25519_without_substitution() {
    let mut agent = Agent::ephemeral("ring-Ed25519").expect("supported Ed25519 creation");
    let agent_json = jacs::create_minimal_blank_agent("ai".to_string(), None, None, None)
        .expect("minimal agent template");
    let created = agent
        .create_agent_and_load(&agent_json, true, None)
        .expect("create Ed25519 agent");

    assert_eq!(
        agent.get_key_algorithm().map(String::as_str),
        Some("ring-Ed25519")
    );
    assert_eq!(agent.get_public_key().expect("public key").len(), 32);
    assert_eq!(created["jacsSignature"]["signingAlgorithm"], "ring-Ed25519");
}

#[test]
#[serial(jacs_env, cwd_env)]
fn create_agent_and_load_honors_configured_ed25519() {
    let _pw_guard = EnvVarGuard::set("JACS_PRIVATE_KEY_PASSWORD", TEST_PASSWORD);
    let tmp = tempfile::tempdir().expect("create temp dir");
    let root = tmp.path().canonicalize().expect("canonical temp dir");
    let data_dir = root.join("jacs_data");
    let key_dir = root.join("jacs_keys");
    fs::create_dir_all(data_dir.join("agent")).expect("create agent dir");
    fs::create_dir_all(data_dir.join("public_keys")).expect("create public_keys dir");
    fs::create_dir_all(&key_dir).expect("create key dir");

    // A crates.io consumer's config explicitly requests ring-Ed25519 for a
    // brand-new agent. Every observable surface must preserve that choice.
    let config = jacs::config::Config::builder()
        .key_algorithm("ring-Ed25519")
        .data_directory(data_dir.to_str().expect("utf-8 path"))
        .key_directory(key_dir.to_str().expect("utf-8 path"))
        .default_storage("fs")
        .build();
    let mut agent = Agent::from_config(config, Some(TEST_PASSWORD)).expect("agent from config");
    assert_eq!(
        agent
            .config
            .as_ref()
            .expect("config present")
            .get_key_algorithm()
            .expect("config algorithm"),
        "ring-Ed25519",
        "precondition: the config really requests Ed25519"
    );

    let agent_json = jacs::create_minimal_blank_agent("ai".to_string(), None, None, None)
        .expect("minimal agent template");
    let created = agent
        .create_agent_and_load(&agent_json, true, None)
        .expect("configured Ed25519 creation");

    assert_eq!(
        agent.get_key_algorithm().map(String::as_str),
        Some("ring-Ed25519")
    );
    assert_eq!(agent.get_public_key().expect("public key").len(), 32);
    assert_eq!(
        agent
            .config
            .as_ref()
            .expect("config present")
            .get_key_algorithm()
            .expect("config algorithm"),
        "ring-Ed25519",
        "configured algorithm must not be silently rewritten"
    );
    assert!(key_dir.join("jacs.public.pem").exists());
    assert_eq!(created["jacsSignature"]["signingAlgorithm"], "ring-Ed25519");
}

// ---------------------------------------------------------------------------
// 5 — native ES256 verification requires the canonical lowercase spelling.
// ---------------------------------------------------------------------------

#[test]
fn native_schema_does_not_accept_ring_es256() {
    let (agent, _info) = SimpleAgent::ephemeral(None).expect("ephemeral agent");
    let signed = agent
        .sign_message(&json!({ "guardrail": "schema" }))
        .expect("sign");
    let doc: Value = serde_json::from_str(&signed.raw).expect("signed doc parses");
    let schema = jacs::schema::Schema::new("v1", "v1", "v1").expect("native schema");

    // Baseline: the untampered document passes both layers, so the
    // rejections below cannot be vacuous.
    schema
        .validate_signature(&doc["jacsSignature"])
        .expect("genuine pq2025 signature object is schema-valid");
    schema
        .validate_header(&signed.raw)
        .expect("genuine signed document is header-schema-valid");

    for bogus in ["ring-ES256", "ES256"] {
        // Component layer: the signature object alone is rejected.
        let mut sig = doc["jacsSignature"].clone();
        sig["signingAlgorithm"] = json!(bogus);
        let err = schema
            .validate_signature(&sig)
            .expect_err("ES256 signature object must fail the component schema");
        assert!(
            err.to_string().contains("signingAlgorithm"),
            "component rejection for '{bogus}' names the field: {err}"
        );

        // Document layer: the header schema $refs the same component, so a
        // full document carrying the algorithm is rejected too.
        let mut mutated = doc.clone();
        mutated["jacsSignature"]["signingAlgorithm"] = json!(bogus);
        let err = schema
            .validate_header(&mutated.to_string())
            .expect_err("document carrying ES256 must fail header validation");
        assert!(
            err.to_string().contains("signingAlgorithm"),
            "header rejection for '{bogus}' names the field: {err}"
        );
    }
}

// ---------------------------------------------------------------------------
// 6 — native verification rejects non-native algorithms with typed errors
// at BOTH layers (jacs-core dispatch and the jacs crate's schema wall).
// ---------------------------------------------------------------------------

#[test]
fn native_verify_rejects_non_native_signing_algorithm() {
    // Wall (a): jacs-core verify returns CoreError::UnsupportedAlgorithm
    // for an ecosystem algorithm before any signature bytes are examined.
    let doc = json!({
        "jacsSignature": {
            "signingAlgorithm": "ES384",
            "signature": "AAAA",
            "fields": [],
        }
    });
    let err = jacs_core::verify::verify_document(
        &doc,
        &[0u8; 32],
        SigningAlgorithm::Pq2025,
        "jacsSignature",
    )
    .expect_err("jacs-core must reject ES384");
    assert!(
        matches!(err, CoreError::UnsupportedAlgorithm(_)),
        "expected CoreError::UnsupportedAlgorithm, got {err:?}"
    );

    // Wall (b): the jacs crate rejects a signed document whose
    // signingAlgorithm was mutated to "ES384" with its own typed error —
    // DocumentMalformed from the schema wall, naming the field.
    let (agent, _info) = SimpleAgent::ephemeral(None).expect("ephemeral agent");
    let signed = agent
        .sign_message(&json!({ "guardrail": "verify" }))
        .expect("sign");
    let mut mutated: Value = serde_json::from_str(&signed.raw).expect("signed doc parses");
    mutated["jacsSignature"]["signingAlgorithm"] = json!("ES384");

    let err = agent
        .verify(&mutated.to_string())
        .expect_err("native verification of an ES384-labelled document must fail");
    assert!(
        matches!(err, JacsError::DocumentMalformed { .. }),
        "expected JacsError::DocumentMalformed, got {err:?}"
    );
    assert!(
        err.to_string().contains("signingAlgorithm"),
        "rejection names the signingAlgorithm wall: {err}"
    );
}

// ---------------------------------------------------------------------------
// 7 — portable ES256 signatures verify natively with an explicitly trusted key.
// Wire aliases, wrong algorithm expectations, wrong keys and tampering fail.
// ---------------------------------------------------------------------------

#[test]
fn native_es256_verification_preserves_algorithm_key_and_schema_boundaries() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use jacs_core::{DetachedSigner, P256Signer};

    let (agent, _info) = SimpleAgent::ephemeral(None).expect("ephemeral agent");
    let signed = agent
        .sign_message(&json!({ "guardrail": "dispatch" }))
        .expect("sign");
    let mut doc: Value = serde_json::from_str(&signed.raw).expect("signed doc parses");
    let signer = P256Signer::generate().expect("portable ES256 signer");
    let public_key = signer.public_key().to_vec();

    // Preserve a complete native document while replacing its signature with
    // portable ES256. Native metadata pins its established fingerprint profile.
    doc["jacsSignature"]["signingAlgorithm"] = json!("es256");
    doc["jacsSignature"]["publicKeyHash"] = json!(jacs::crypt::hash::hash_public_key(&public_key));
    let fields: Vec<String> = doc["jacsSignature"]["fields"]
        .as_array()
        .expect("signed fields")
        .iter()
        .map(|field| field.as_str().expect("field name").to_owned())
        .collect();
    let resign = |document: &mut Value| {
        let canonical = jacs_core::verify::build_signature_content_v2(
            document,
            &fields,
            "jacsSignature",
            &document["jacsSignature"],
        )
        .expect("canonical payload");
        let signature = signer.sign(canonical.as_bytes()).expect("ES256 signature");
        P256Signer::verify(&public_key, canonical.as_bytes(), &signature)
            .expect("valid fixture signature");
        document["jacsSignature"]["signature"] = json!(STANDARD.encode(signature));
        document["jacsSha256"] =
            json!(jacs_core::document_hash_v1(document).expect("document hash"));
    };
    resign(&mut doc);

    let native = agent
        .verify_with_key(&doc.to_string(), public_key.clone())
        .expect("native ES256 verification");
    assert!(native.valid, "native ES256 errors: {:?}", native.errors);
    let portable = CoreAgent::verify_with_key(&doc, &public_key, SigningAlgorithm::Es256)
        .expect("portable ES256 verification");
    assert!(
        portable.valid,
        "portable ES256 errors: {:?}",
        portable.errors
    );

    let mismatch = CoreAgent::verify_with_key(&doc, &public_key, SigningAlgorithm::Pq2025)
        .expect_err("an ES256 document must not satisfy a PQ algorithm expectation");
    assert!(
        matches!(mismatch, CoreError::AlgorithmMismatch { .. }),
        "typed algorithm mismatch: {mismatch:?}"
    );

    let wrong_key = P256Signer::generate()
        .expect("different signer")
        .public_key()
        .to_vec();
    let wrong_key_result = agent
        .verify_with_key(&doc.to_string(), wrong_key)
        .expect("non-strict verifier reports the key failure");
    assert!(!wrong_key_result.valid);
    assert_eq!(wrong_key_result.data, Value::Null);
    assert!(
        wrong_key_result
            .errors
            .iter()
            .any(|error| error.to_ascii_lowercase().contains("public key")),
        "wrong key must produce a key-related refusal: {:?}",
        wrong_key_result.errors
    );
    assert!(wrong_key_result.signer_id.is_empty());
    assert!(wrong_key_result.signer_name.is_none());
    assert!(wrong_key_result.timestamp.is_empty());
    assert!(wrong_key_result.attachments.is_empty());

    let mut tampered = doc.clone();
    tampered["content"]["guardrail"] = json!("tampered");
    // Recompute the public checksum so signature verification itself must reject.
    tampered["jacsSha256"] = json!(jacs_core::document_hash_v1(&tampered).expect("tampered hash"));
    let tamper_result = agent
        .verify_with_key(&tampered.to_string(), public_key.clone())
        .expect("non-strict verifier reports signature failure");
    assert!(!tamper_result.valid);
    assert_eq!(tamper_result.data, Value::Null);
    assert!(!tamper_result.errors.is_empty());

    // Uppercase ES256 is a recognized portable alias but not the native wire
    // spelling. Re-sign correctly so the native rejection proves the schema wall.
    let mut alias = doc.clone();
    alias["jacsSignature"]["signingAlgorithm"] = json!("ES256");
    resign(&mut alias);
    assert!(
        CoreAgent::verify_with_key(&alias, &public_key, SigningAlgorithm::Es256)
            .expect("portable alias verification")
            .valid
    );
    let alias_error = agent
        .verify(&alias.to_string())
        .expect_err("native ES256 alias must fail schema validation");
    assert!(
        matches!(alias_error, JacsError::DocumentMalformed { .. }),
        "typed schema failure: {alias_error:?}"
    );
    assert!(alias_error.to_string().contains("signingAlgorithm"));
}

// ---------------------------------------------------------------------------
// 8 — native documents never carry a jacsProjections field, and injecting
// one breaks both the hash and the v2 signature walls.
// ---------------------------------------------------------------------------

#[test]
fn native_documents_do_not_accept_jacs_projections() {
    let (agent, _info) = SimpleAgent::ephemeral(None).expect("ephemeral agent");
    let signed = agent
        .sign_message(&json!({ "guardrail": "projections" }))
        .expect("sign");

    // Native signing output never emits the old broad-projection field.
    assert!(
        !signed.raw.contains("jacsProjections"),
        "sign_message output must not mention jacsProjections"
    );
    let doc: Value = serde_json::from_str(&signed.raw).expect("signed doc parses");
    assert!(doc.get("jacsProjections").is_none());

    // Injecting the field (without touching the hash) breaks the hash wall:
    // load_document re-hashes and refuses the document outright.
    let mut injected = doc.clone();
    injected["jacsProjections"] = json!({ "es256": { "alg": "ES256" } });
    let err = agent
        .verify(&injected.to_string())
        .expect_err("stale hash + injected field must be rejected");
    assert!(
        matches!(err, JacsError::DocumentMalformed { .. }),
        "expected JacsError::DocumentMalformed, got {err:?}"
    );
    assert!(
        err.to_string().contains("Hashes don't match"),
        "hash wall names the mismatch: {err}"
    );

    // Even an attacker who recomputes jacsSha256 hits the v2 signature
    // wall: an unsigned top-level field is never authenticated.
    let mut hash_input = injected.clone();
    hash_input.as_object_mut().unwrap().remove("jacsSha256");
    injected["jacsSha256"] = json!(jacs::crypt::hash::hash_string(
        &jacs::protocol::canonicalize_json(&hash_input)
    ));
    let result = agent
        .verify(&injected.to_string())
        .expect("non-strict verify returns a result");
    assert!(!result.valid, "injected jacsProjections must not verify");
    let joined = result.errors.join("; ");
    assert!(
        joined.contains("Unsigned top-level field 'jacsProjections'"),
        "signature wall names the injected field: {joined}"
    );
}

// ---------------------------------------------------------------------------
// 9 — the targeted content exporters never mutate the native document.
// ---------------------------------------------------------------------------

struct CwdGuard {
    saved: PathBuf,
}
impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.saved);
    }
}

const TEST_PASSWORD: &str = "GuardrailsTest!2026";

fn setup_agent(name: &str) -> (SimpleAgent, tempfile::TempDir, CwdGuard) {
    let saved_cwd = std::env::current_dir().expect("get cwd");
    let tmp = tempfile::tempdir().expect("create temp dir");
    let tmp_root = tmp.path().canonicalize().expect("canonical temp dir");
    std::env::set_current_dir(&tmp_root).expect("cd to temp dir");
    let guard = CwdGuard { saved: saved_cwd };
    unsafe {
        std::env::set_var("JACS_PRIVATE_KEY_PASSWORD", TEST_PASSWORD);
    }
    let params = jacs::simple::CreateAgentParams::builder()
        .name(name)
        .password(TEST_PASSWORD)
        .data_directory("./jacs_data")
        .key_directory("./jacs_keys")
        .config_path("./jacs.config.json")
        .build();
    let (agent, _info) = SimpleAgent::create_with_params(params).expect("create agent");
    (agent, tmp, guard)
}

/// Byte-exact snapshot of every file under `root` (recursive).
fn snapshot_dir(root: &str) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.insert(path.clone(), fs::read(&path).unwrap_or_default());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(Path::new(root), &mut out);
    out
}

/// Create a real (signed, schema-valid) Agreement-v2 document.
#[cfg(feature = "agreements")]
fn sample_agreement(agent: &SimpleAgent) -> String {
    let agent_id = agent.get_agent_id().expect("agent id");
    let input = jacs::agreements::v2::CreateAgreementV2 {
        title: "Guardrails export test agreement".to_string(),
        description: "Agreement used to prove content exports do not mutate.".to_string(),
        terms: "Party agrees the native document stays untouched.".to_string(),
        terms_format: "text/plain".to_string(),
        status: "draft".to_string(),
        effective_from: None,
        expires_at: None,
        parties: vec![json!({
            "agentId": agent_id,
            "agentType": "ai",
            "role": "signer"
        })],
        signature_policy: json!({"partyQuorum": "all"}),
        agreement_signatures: vec![],
        transcript: vec![],
        all_previous_versions: vec![],
        links: vec![],
        controllers: vec![agent_id],
        owners: vec![],
    };
    jacs::agreements::v2::create(agent, input)
        .expect("create agreement v2")
        .raw
}

#[test]
#[serial(jacs_env, cwd_env)]
fn targeted_content_export_does_not_mutate_native_document() {
    let (agent, _tmp, _guard) = setup_agent("guardrails-content-export");

    // Content scopes are never auto-issued; grant them explicitly (plus the
    // identity scopes so identity exports keep working).
    agent
        .issue_compat_binding(
            Some(&[
                "jwks",
                "did",
                "a2a-agent-card",
                "w3c-agent-identity",
                "ap2-mandate",
                "agreement-vc",
            ]),
            None,
        )
        .expect("issue binding with both content scopes");

    // Native material signed BEFORE the exports run.
    #[cfg(feature = "agreements")]
    let agreement = sample_agreement(&agent);
    let signed = agent
        .sign_message(&json!({ "native": "untouched-by-exports" }))
        .expect("sign native doc");
    let native_before: Value = serde_json::from_str(&signed.raw).expect("native doc parses");

    // Byte-exact snapshot of everything on disk before any export.
    let data_before = snapshot_dir("./jacs_data");
    let keys_before = snapshot_dir("./jacs_keys");
    assert!(!data_before.is_empty(), "agent material exists on disk");

    // Exporter 1: AP2 mandate (detached ES256 JWS).
    let checkout = json!({
        "id": "checkout_guardrails_001",
        "status": "ready_for_payment",
        "currency": "USD",
        "line_items": [
            {
                "id": "li_1",
                "title": "Widget",
                "quantity": 1,
                "base_amount": 1000,
                "total_amount": 1000
            }
        ],
        "totals": [
            { "type": "total", "display_text": "Total", "amount": 1000 }
        ]
    });
    let ap2_export = agent
        .export_ap2_mandate(&checkout.to_string())
        .expect("export ap2 mandate");
    assert_eq!(ap2_export["format"], "ap2-mandate");

    // Exporter 2: Agreement-v2-as-VC (ecdsa-jcs-2019 Data Integrity proof).
    #[cfg(feature = "agreements")]
    {
        let vc_export = agent
            .export_agreement_v2_as_vc(&agreement)
            .expect("export agreement vc");
        assert_eq!(vc_export["format"], "agreement-vc");
        assert_eq!(vc_export["vc"]["proof"]["cryptosuite"], "ecdsa-jcs-2019");

        // The agreement is embedded VERBATIM, and the native agreement
        // still verifies through the native agreement verifier.
        let agreement_value: Value = serde_json::from_str(&agreement).unwrap();
        assert_eq!(
            vc_export["vc"]["credentialSubject"]["jacsAgreementV2"],
            agreement_value
        );
        assert!(agreement_value.get("jacsProjections").is_none());
        assert!(agreement_value.get("proof").is_none());
        let report = jacs::agreements::v2::verify(&agent, &agreement).expect("verify agreement");
        assert!(report.mathematical_checks_valid, "{:?}", report.errors);
    }

    // Neither exporter wrote, rewrote, or annotated ANY native artifact:
    // documents, agent material, keys, keyring, and binding are byte-equal.
    assert_eq!(
        data_before,
        snapshot_dir("./jacs_data"),
        "content exports must not touch jacs_data"
    );
    assert_eq!(
        keys_before,
        snapshot_dir("./jacs_keys"),
        "content exports must not touch jacs_keys"
    );

    // The signed native document is unchanged and still verifies natively.
    let native_after: Value = serde_json::from_str(&signed.raw).expect("native doc parses");
    assert_eq!(native_before, native_after, "native doc value unchanged");
    assert!(native_after.get("jacsProjections").is_none());
    assert_eq!(native_after["jacsSignature"]["signingAlgorithm"], "pq2025");
    let verification = agent.verify(&signed.raw).expect("verify native doc");
    assert!(verification.valid, "{:?}", verification.errors);
}
