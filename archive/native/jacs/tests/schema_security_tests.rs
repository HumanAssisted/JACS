//! Security-focused tests for schema resolution boundaries.

use jacs::schema::utils::{EmbeddedSchemaResolver, resolve_schema};
use serial_test::serial;
use std::fs;
use std::path::Path;
use tempfile::Builder;

fn write_minimal_schema(path: &Path) {
    fs::write(
        path,
        r#"{"$schema":"http://json-schema.org/draft-07/schema#","type":"object"}"#,
    )
    .expect("failed to write test schema");
}

#[test]
fn shared_validator_has_no_implicit_io() {
    // Cargo unifies jsonschema's features across the native SDK and jacs-core.
    // Require the disabled resolver error, not a failed connection or missing file.
    for (uri, feature) in [
        ("http://127.0.0.1:0/schema.json", "resolve-http"),
        ("file:///schema.json", "resolve-file"),
    ] {
        let error = jsonschema::validator_for(&serde_json::json!({"$ref": uri}))
            .expect_err("external references require an explicit resolver");
        assert!(error.to_string().contains(feature), "{error}");
    }
}

#[test]
fn native_validator_keeps_idn_format_validation() {
    let validator = jsonschema::options()
        .should_validate_formats(true)
        .build(&serde_json::json!({"format": "idn-hostname"}))
        .unwrap();
    assert!(validator.is_valid(&serde_json::json!("bücher.example")));
    assert!(!validator.is_valid(&serde_json::json!("invalid host")));
}

#[test]
fn native_schema_fetch_requires_opt_in_and_resolves_embedded_refs() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::process::Command;

    // The domain allowlist is cached for the process lifetime. Keep loopback
    // authorization local to this test without mutating the shared environment.
    const CHILD: &str = "JACS_TEST_SCHEMA_FETCH_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let dir = tempfile::tempdir().unwrap();
        write_minimal_schema(&dir.path().join("allowed.json"));
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native_schema_fetch_requires_opt_in_and_resolves_embedded_refs",
            ])
            .env(CHILD, "1")
            .env("JACS_SCHEMA_ALLOWED_DOMAINS", "127.0.0.1")
            .env("JACS_ALLOW_NETWORK", "false")
            .env("JACS_ALLOW_REMOTE_SCHEMA_FETCH", "false")
            .env("JACS_ALLOW_FILESYSTEM_SCHEMAS", "true")
            .env("JACS_SCHEMA_DIRECTORY", dir.path())
            .env_remove("JACS_DATA_DIRECTORY")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let compile_ref = |reference: &str| {
        jsonschema::options()
            .with_draft(jsonschema::Draft::Draft7)
            .with_retriever(EmbeddedSchemaResolver::new())
            .build(&serde_json::json!({"$ref": reference}))
    };
    let embedded = "schemas/components/signature/v1/signature.schema.json";
    let validator = compile_ref(embedded).expect("relative embedded reference");
    assert!(validator.is_valid(&base_signature(Some("pq2025"))));
    assert!(!validator.is_valid(&serde_json::json!({})));

    // A permitted file or bundled path does not make a foreign URI trustworthy.
    let dir = std::env::var_os("JACS_SCHEMA_DIRECTORY").unwrap();
    let file = url::Url::from_file_path(Path::new(&dir).join("allowed.json")).unwrap();
    compile_ref(file.as_str()).expect("authorized local file reference");
    for reference in [
        format!("https://untrusted.invalid{}", file.path()),
        format!("https://untrusted.invalid/{embedded}"),
        format!("file://untrusted.invalid{}", file.path()),
        format!("ftp://untrusted.invalid/{embedded}"),
        format!("json-schema://untrusted.invalid/{embedded}"),
        format!("json-schema://{}", file.path()),
    ] {
        assert!(compile_ref(&reference).is_err(), "accepted {reference}");
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/schemas", listener.local_addr().unwrap());
    let url = format!("{base}/schema.json");
    let denied = resolve_schema(&url).expect_err("domain allowlisting alone is insufficient");
    assert!(
        denied
            .to_string()
            .contains("JACS_ALLOW_REMOTE_SCHEMA_FETCH")
    );

    let child = format!("{base}/child.json");
    assert!(compile_ref(&child).is_err());
    jacs::storage::jenv::set_env_var("JACS_ALLOW_REMOTE_SCHEMA_FETCH", "true").unwrap();
    let server = std::thread::spawn(move || {
        for (name, body) in [
            ("schema.json", r#"{"$ref":"child.json"}"#),
            (
                "child.json",
                r#"{"$ref":"https://hai.ai/schemas/components/signature/v1/signature.schema.json"}"#,
            ),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut headers = BufReader::new(&stream).lines();
            assert_eq!(
                headers.next().unwrap().unwrap(),
                format!("GET /schemas/{name} HTTP/1.1")
            );
            assert!(headers.any(|line| line.unwrap().is_empty()));
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/schema+json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let mut agent = jacs::agent::Agent::ephemeral("pq2025").unwrap();
    agent
        .load_custom_schemas(std::slice::from_ref(&url))
        .expect("relative remote reference");
    server.join().unwrap();
    let validator = compile_ref(&child).expect("cached remote schema with embedded reference");
    assert!(validator.is_valid(&base_signature(Some("pq2025"))));
    assert!(!validator.is_valid(&serde_json::json!({})));
    jacs::storage::jenv::set_env_var("JACS_ALLOW_REMOTE_SCHEMA_FETCH", "false").unwrap();
    assert!(resolve_schema(&url).is_err());
    assert!(compile_ref(&child).is_err());
}

#[test]
#[serial]
fn resolve_schema_rejects_prefix_overlap_outside_allowed_directory() {
    let cwd = std::env::current_dir().expect("failed to get cwd");
    let temp = Builder::new()
        .prefix("jacs-schema-security-")
        .tempdir_in(&cwd)
        .expect("failed to create temp dir");

    let allowed_dir = temp.path().join("allowed");
    let outside_dir = temp.path().join("allowed_evil");
    fs::create_dir_all(&allowed_dir).expect("failed to create allowed dir");
    fs::create_dir_all(&outside_dir).expect("failed to create outside dir");

    let outside_schema = outside_dir.join("outside.schema.json");
    write_minimal_schema(&outside_schema);

    let allowed_rel = allowed_dir
        .strip_prefix(&cwd)
        .expect("allowed dir should be under cwd")
        .to_string_lossy()
        .to_string();
    let outside_rel = outside_schema
        .strip_prefix(&cwd)
        .expect("outside schema should be under cwd")
        .to_string_lossy()
        .to_string();

    // SAFETY: serial test; env var mutations are isolated to this test's process phase.
    unsafe {
        std::env::set_var("JACS_ALLOW_FILESYSTEM_SCHEMAS", "true");
        std::env::set_var("JACS_DATA_DIRECTORY", &allowed_rel);
        std::env::remove_var("JACS_SCHEMA_DIRECTORY");
    }

    let result = resolve_schema(&outside_rel);

    // SAFETY: serial test; cleanup mirrors setup above.
    unsafe {
        std::env::remove_var("JACS_ALLOW_FILESYSTEM_SCHEMAS");
        std::env::remove_var("JACS_DATA_DIRECTORY");
        std::env::remove_var("JACS_SCHEMA_DIRECTORY");
    }

    assert!(
        result.is_err(),
        "schema path with shared prefix should be rejected: {}",
        outside_rel
    );
    let err = result.expect_err("error expected").to_string();
    assert!(
        err.contains("outside allowed directories"),
        "unexpected error: {}",
        err
    );
}

#[test]
#[serial]
fn resolve_schema_allows_paths_within_allowed_directory() {
    let cwd = std::env::current_dir().expect("failed to get cwd");
    let temp = Builder::new()
        .prefix("jacs-schema-allowed-")
        .tempdir_in(&cwd)
        .expect("failed to create temp dir");

    let allowed_dir = temp.path().join("allowed");
    fs::create_dir_all(&allowed_dir).expect("failed to create allowed dir");

    let inside_schema = allowed_dir.join("inside.schema.json");
    write_minimal_schema(&inside_schema);

    let allowed_rel = allowed_dir
        .strip_prefix(&cwd)
        .expect("allowed dir should be under cwd")
        .to_string_lossy()
        .to_string();
    let inside_rel = inside_schema
        .strip_prefix(&cwd)
        .expect("inside schema should be under cwd")
        .to_string_lossy()
        .to_string();

    // SAFETY: serial test; env var mutations are isolated to this test's process phase.
    unsafe {
        std::env::set_var("JACS_ALLOW_FILESYSTEM_SCHEMAS", "true");
        std::env::set_var("JACS_DATA_DIRECTORY", &allowed_rel);
        std::env::remove_var("JACS_SCHEMA_DIRECTORY");
    }

    let result = resolve_schema(&inside_rel);

    // SAFETY: serial test; cleanup mirrors setup above.
    unsafe {
        std::env::remove_var("JACS_ALLOW_FILESYSTEM_SCHEMAS");
        std::env::remove_var("JACS_DATA_DIRECTORY");
        std::env::remove_var("JACS_SCHEMA_DIRECTORY");
    }

    assert!(
        result.is_ok(),
        "schema path within allowed directory should be permitted: {}",
        inside_rel
    );
}

// =========================================================================
// P2 Task 001 — the native algorithm schema wall (jacs schema copy).
//
// Native verification accepts exactly the canonical wire algorithms. Portable
// ES256 uses lowercase `es256`; uppercase/ring aliases are not native wire
// tokens. `signingAlgorithm` stays OPTIONAL so legacy documents that omit it
// still validate. The jacs-core schema copy is pinned by its schema tests.
// =========================================================================

fn base_signature(algorithm: Option<&str>) -> serde_json::Value {
    let mut sig = serde_json::json!({
        "agentID": "8c8a1b90-0000-4000-8000-000000000001",
        "agentVersion": "8c8a1b90-0000-4000-8000-000000000002",
        "date": "2026-06-28T00:00:00Z",
        "iat": 1782600000u64,
        "jti": "p2-task001-nonce",
        "signature": "AAAA",
        "publicKeyHash": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        "fields": ["jacsId"]
    });
    if let Some(a) = algorithm {
        sig["signingAlgorithm"] = serde_json::json!(a);
    }
    sig
}

#[test]
fn native_signature_schema_accepts_only_canonical_verification_algorithms() {
    let schema = jacs::schema::Schema::new("v1", "v1", "v1").expect("schema init");

    // These are verification capabilities, independent of native key creation.
    for canonical in ["ring-Ed25519", "ed25519", "pq2025", "es256"] {
        schema
            .validate_signature(&base_signature(Some(canonical)))
            .unwrap_or_else(|error| panic!("canonical '{canonical}' must validate: {error}"));
    }

    // Aliases, other algorithms, whitespace and unknown values still fail at
    // this boundary, even if some aliases are understood by raw crypto helpers.
    for bad in [
        "ring-ES256",
        "ES256",
        "ES384",
        "rsa",
        "RSA",
        "rsa-pss",
        "RSA-PSS",
        "rsa-pss-sha256",
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "PS384",
        "PS512",
        "es256 ",
        "unknown",
        "",
    ] {
        let error = schema
            .validate_signature(&base_signature(Some(bad)))
            .expect_err("noncanonical algorithm must fail the native signature schema");
        assert!(
            error.to_string().contains("signingAlgorithm"),
            "'{bad}' must fail the algorithm enum: {error}"
        );
    }
}

#[test]
fn agent_rotation_proof_schema_rejects_rsa_algorithms() {
    let schema = jacs::schema::Schema::new("v1", "v1", "v1").expect("schema init");
    let make_agent = |rotation_alg: &str| {
        serde_json::json!({
            "$schema": "https://hai.ai/schemas/agent/v1/agent.schema.json",
            "jacsId": "550e8400-e29b-41d4-a716-446655440000",
            "jacsVersion": "550e8400-e29b-41d4-a716-446655440001",
            "jacsType": "agent",
            "jacsLevel": "raw",
            "jacsVersionDate": "2026-01-01T00:00:00Z",
            "jacsOriginalVersion": "550e8400-e29b-41d4-a716-446655440000",
            "jacsOriginalDate": "2026-01-01T00:00:00Z",
            "jacsAgentType": "ai",
            "jacsKeyRotationProof": {
                "transitionMessage": "JACS_KEY_ROTATION:test",
                "signature": "AAAA",
                "signingAlgorithm": rotation_alg,
                "oldPublicKeyHash": "deadbeef",
                "newPublicKeyHash": "cafebabe",
                "timestamp": "2026-01-01T00:00:00Z"
            }
        })
        .to_string()
    };

    for canonical in ["ring-Ed25519", "ed25519", "pq2025", "es256"] {
        schema
            .validate_agent(&make_agent(canonical))
            .unwrap_or_else(|e| {
                panic!("canonical rotation algorithm '{canonical}' must validate: {e}")
            });
    }
    for rsa in ["rsa", "RSA-PSS", "rsa-pss-sha256", "RS256", "PS256"] {
        let error = schema
            .validate_agent(&make_agent(rsa))
            .expect_err("agent schema must reject RSA rotation proof signingAlgorithm");
        assert!(
            error.to_string().contains("signingAlgorithm"),
            "'{rsa}' must fail the signingAlgorithm enum: {error}"
        );
    }
}

#[test]
fn legacy_signature_without_signing_algorithm_still_validates() {
    let schema = jacs::schema::Schema::new("v1", "v1", "v1").expect("schema init");
    schema
        .validate_signature(&base_signature(None))
        .expect("legacy signature without signingAlgorithm must still validate");
}
