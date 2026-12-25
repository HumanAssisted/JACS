#![cfg(feature = "mcp")]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use jacs_core::sign::SigningAlgorithm;
use jacs_mcp::{JacsMcpServer, Profile, contract, vault};
use serde_json::json;
#[cfg(unix)]
use zeroize::Zeroizing;

#[cfg(unix)]
fn private_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

#[tokio::test]
async fn default_profile_cannot_reach_any_local_operation() {
    let server = JacsMcpServer::default();
    assert_eq!(server.profile(), Profile::VerifyOnly);
    assert_eq!(server.active_tools().len(), 1);
    assert_eq!(server.active_tools()[0].name, "jacs_verify_document");
    for name in contract::TOOL_NAMES
        .iter()
        .filter(|name| **name != "jacs_verify_document")
    {
        assert!(server.execute(name, json!({})).await.is_err());
    }
    for removed in [
        "jacs_trust_agent",
        "jacs_search",
        "jacs_sign_image",
        "jacs_sign_email",
        "jacs_create_agreement",
        "jacs_a2a_discover",
        "jacs_attest",
    ] {
        assert!(server.execute(removed, json!({})).await.is_err());
    }
    for invalid in ["full", "core", "trust-admin", "legacy-core", " local-sign"] {
        assert!(Profile::parse(invalid).is_err());
    }
}

#[tokio::test]
#[cfg(unix)]
async fn local_scope_create_sign_export_reencrypt_and_verify() {
    let directory = private_dir();
    let path = directory.path().join("identity.json");
    let server = JacsMcpServer::local_sign(
        path.clone(),
        Zeroizing::new("synthetic-old-password".into()),
        Some(Zeroizing::new("synthetic-new-password".into())),
    )
    .unwrap();
    assert_eq!(server.active_tools().len(), 7);
    assert!(
        server
            .execute(
                "jacs_create_agent",
                json!({"password":"must-not-be-accepted"})
            )
            .await
            .is_err()
    );
    let public = server
        .execute("jacs_create_agent", json!({}))
        .await
        .unwrap();
    assert_eq!(public["algorithm"], "pq2025");
    assert!(
        server
            .execute("jacs_create_agent", json!({}))
            .await
            .is_err()
    );
    let signed = server
        .execute("jacs_sign_document", json!({"document":"{\"test\":true}"}))
        .await
        .unwrap();
    assert_eq!(signed["algorithm"], "pq2025");
    let verifier = JacsMcpServer::verify_only();
    let result = verifier.execute("jacs_verify_document", json!({"document":signed["document"].to_string(), "public_key":public["public_key"], "algorithm":"pq2025"})).await.unwrap();
    assert_eq!(result["valid"], true);
    server
        .execute("jacs_reencrypt_key", json!({}))
        .await
        .unwrap();
    let material = vault::read_material(&path).unwrap();
    assert!(vault::unlock(&material, "synthetic-old-password").is_err());
    assert!(vault::unlock(&material, "synthetic-new-password").is_ok());
    assert!(
        server
            .execute("jacs_reencrypt_key", json!({}))
            .await
            .is_err()
    );
    let exported = server
        .execute("jacs_export_encrypted_agent", json!({}))
        .await
        .unwrap();
    assert_eq!(exported["material"]["algorithm"], "pq2025");
    assert!(exported["material"]["encrypted_private_key"].is_string());
    assert!(
        server
            .execute(
                "jacs_sign_document",
                json!({"document":"{\"test\":true,\"test\":false}"})
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn verification_requires_the_explicit_matching_key_and_algorithm() {
    let material = vault::create_material(SigningAlgorithm::Ed25519, "synthetic-password").unwrap();
    let signed = vault::unlock(&material, "synthetic-password")
        .unwrap()
        .sign_message(&json!({"data":42}))
        .unwrap();
    let server = JacsMcpServer::verify_only();
    assert!(server.execute("jacs_verify_document", json!({"document":signed.to_string(), "public_key":STANDARD.encode(&material.public_key), "algorithm":"pq2025"})).await.is_err());
    assert!(server.execute("jacs_verify_document", json!({"document":"x".repeat(1024 * 1024 + 1), "public_key":"", "algorithm":"pq2025"})).await.is_err());
}

#[tokio::test]
async fn verification_names_the_sections_that_the_signature_leaves_out() {
    let mut agent = jacs_core::CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let signed = agent.sign_message(&json!({"amount":100})).unwrap();
    let key = STANDARD.encode(agent.public_key());
    let server = JacsMcpServer::verify_only();
    let verify = |document: serde_json::Value| {
        server.execute(
            "jacs_verify_document",
            json!({"document":document.to_string(), "public_key":key, "algorithm":"pq2025"}),
        )
    };
    let result = verify(signed.clone()).await.unwrap();
    assert_eq!(result["valid"], true);
    assert_eq!(result.get("unsigned_sections"), None);

    let mut extended = signed.clone();
    extended["jacsAgreement"] = json!({"note":"approved"});
    extended["jacsRegistration"] = json!({"note":"registered"});
    let result = verify(extended).await.unwrap();
    assert_eq!(result["valid"], true);
    assert_eq!(
        result["unsigned_sections"],
        json!(["jacsAgreement", "jacsRegistration"])
    );
}

#[tokio::test]
#[cfg(unix)]
async fn startup_scope_rejects_an_external_identity_even_with_the_same_password() {
    let directory = private_dir();
    let path = directory.path().join("identity.json");
    let password = "synthetic-shared-password";
    let original = vault::create_material(SigningAlgorithm::Ed25519, password).unwrap();
    vault::write_material(&path, &original).unwrap();
    let server =
        JacsMcpServer::local_sign(path.clone(), Zeroizing::new(password.into()), None).unwrap();
    let other = vault::create_material(SigningAlgorithm::Ed25519, password).unwrap();
    vault::replace_material(&path, &original, &other).unwrap();
    assert!(
        server
            .execute("jacs_sign_document", json!({"document":"{}"}))
            .await
            .is_err()
    );
    assert!(
        server
            .execute("jacs_export_encrypted_agent", json!({}))
            .await
            .is_err()
    );
    assert!(server.execute("jacs_rotate_keys", json!({})).await.is_err());
}

#[tokio::test]
#[cfg(unix)]
async fn configured_vault_stays_in_the_directory_resolved_at_startup() {
    use std::os::unix::fs::{DirBuilderExt, symlink};

    let initial = private_dir();
    let later = private_dir();
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(initial.path().join("vault")).unwrap();
    builder.create(later.path().join("vault")).unwrap();
    let alias_dir = private_dir();
    let alias = alias_dir.path().join("configured-location");
    symlink(initial.path(), &alias).unwrap();

    let server = JacsMcpServer::local_sign(
        alias.join("vault/identity.json"),
        Zeroizing::new("synthetic-local-password".into()),
        None,
    )
    .unwrap();

    std::fs::remove_file(&alias).unwrap();
    symlink(later.path(), &alias).unwrap();
    server
        .execute("jacs_create_agent", json!({}))
        .await
        .unwrap();
    assert!(vault::read_material(&initial.path().join("vault/identity.json")).is_ok());
    assert!(!later.path().join("vault/identity.json").exists());
}

#[tokio::test]
#[cfg(unix)]
async fn encrypted_import_checks_password_and_never_overwrites() {
    let directory = private_dir();
    let path = directory.path().join("identity.json");
    let material =
        vault::create_material(SigningAlgorithm::Pq2025, "synthetic-import-password").unwrap();
    let args = json!({"material_json":serde_json::to_string(&material).unwrap()});
    let rejected =
        JacsMcpServer::local_sign(path.clone(), Zeroizing::new("wrong-password".into()), None)
            .unwrap();
    assert!(
        rejected
            .execute("jacs_import_encrypted_agent", args.clone())
            .await
            .is_err()
    );
    assert!(!path.exists());
    let server = JacsMcpServer::local_sign(
        path.clone(),
        Zeroizing::new("synthetic-import-password".into()),
        None,
    )
    .unwrap();
    server
        .execute("jacs_import_encrypted_agent", args.clone())
        .await
        .unwrap();
    assert_eq!(
        vault::read_material(&path).unwrap().public_key,
        material.public_key
    );
    assert!(
        server
            .execute("jacs_import_encrypted_agent", args)
            .await
            .is_err()
    );
}

#[tokio::test]
#[cfg(unix)]
async fn failed_persistence_preserves_current_password_and_pending_replacement_password() {
    let directory = private_dir();
    let path = directory.path().join("identity.json");
    let current =
        vault::create_material(SigningAlgorithm::Ed25519, "synthetic-old-password").unwrap();
    vault::write_material(&path, &current).unwrap();
    let server = JacsMcpServer::local_sign(
        path.clone(),
        Zeroizing::new("synthetic-old-password".into()),
        Some(Zeroizing::new("synthetic-new-password".into())),
    )
    .unwrap();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(directory.path().join("identity.json.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    for tool in ["jacs_reencrypt_key", "jacs_rotate_keys"] {
        let error = server.execute(tool, json!({})).await.unwrap_err();
        assert!(error.message.contains("busy"));
        assert_eq!(vault::read_material(&path).unwrap(), current);
        assert!(
            server
                .execute("jacs_sign_document", json!({"document":"{}"}))
                .await
                .is_ok()
        );
    }
    drop(lock);
    server
        .execute("jacs_reencrypt_key", json!({}))
        .await
        .unwrap();
    let replaced = vault::read_material(&path).unwrap();
    assert_eq!(replaced.agent, current.agent);
    assert!(vault::unlock(&replaced, "synthetic-old-password").is_err());
    assert!(vault::unlock(&replaced, "synthetic-new-password").is_ok());
}

#[test]
fn checked_in_contract_matches_the_only_registered_surface() {
    let snapshot: serde_json::Value =
        serde_json::from_str(include_str!("../contract/jacs-mcp-contract.json")).unwrap();
    assert_eq!(snapshot, contract::canonical_contract_snapshot());
    for name in ["jacs_sign_document", "jacs_verify_document"] {
        let tool = snapshot["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap();
        assert_eq!(
            tool["inputSchema"]["properties"]["document"]["maxLength"],
            json!(1024 * 1024)
        );
    }
}

#[tokio::test]
async fn mcp_rejects_all_rsa_algorithms_for_verify_document() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let server = JacsMcpServer::verify_only();
    let mut agent = jacs_core::CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let signed = agent.sign_message(&json!({"msg": "test"})).unwrap();
    let key_b64 = STANDARD.encode(agent.public_key());

    for alg in [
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
    ] {
        let err = server
            .execute(
                "jacs_verify_document",
                json!({
                    "document": signed.to_string(),
                    "public_key": key_b64,
                    "algorithm": alg
                }),
            )
            .await
            .expect_err("MCP jacs_verify_document must reject RSA algorithms");
        assert!(
            err.message.contains("unsupported algorithm"),
            "expected unsupported algorithm for '{alg}', got: {}",
            err.message
        );
    }
}

#[tokio::test]
#[cfg(unix)]
async fn mcp_signs_verifies_and_preserves_rfc10073_composite_algorithm() {
    let directory = private_dir();
    let path = directory.path().join("composite-identity.json");
    let password = "synthetic-composite-password";
    let material =
        vault::create_material(SigningAlgorithm::CompositeMldsa87P384, password).unwrap();
    vault::write_material(&path, &material).unwrap();

    let server =
        JacsMcpServer::local_sign(path.clone(), Zeroizing::new(password.into()), None).unwrap();
    let signed = server
        .execute(
            "jacs_sign_document",
            json!({"document":"{\"hybrid\":true}"}),
        )
        .await
        .unwrap();
    assert_eq!(signed["algorithm"], "mldsa87-ecdsa-p384-sha512");

    let verifier = JacsMcpServer::verify_only();
    let verified = verifier
        .execute(
            "jacs_verify_document",
            json!({
                "document": signed["document"].to_string(),
                "public_key": STANDARD.encode(&material.public_key),
                "algorithm": "mldsa87-ecdsa-p384-sha512"
            }),
        )
        .await
        .unwrap();
    assert_eq!(verified["valid"], true);

    // Algorithm confusion (declaring pq2025 for a composite signature) must fail.
    assert!(
        verifier
            .execute(
                "jacs_verify_document",
                json!({
                    "document": signed["document"].to_string(),
                    "public_key": STANDARD.encode(&material.public_key),
                    "algorithm": "pq2025"
                }),
            )
            .await
            .is_err()
    );

    // MCP key rotation on a composite vault preserves composite (never downgrades to pq2025).
    let rotated = server.execute("jacs_rotate_keys", json!({})).await.unwrap();
    assert_eq!(rotated["algorithm"], "mldsa87-ecdsa-p384-sha512");
}
