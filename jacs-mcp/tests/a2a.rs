#![cfg(all(unix, feature = "mcp", feature = "a2a"))]

use jacs_core::SigningAlgorithm::{CompositeMldsa87P384, Pq2025};
use jacs_mcp::{JacsMcpServer, Profile, contract, protocol, vault};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions, Permissions},
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const URI: &str = "https://agent.example/.well-known/agent-card.json";
const ROOT_PASSWORD: &str = "synthetic-owner-password";
const NEW_ROOT_PASSWORD: &str = "synthetic-reencrypted-owner-password";
const KEY_PASSWORD: &str = "synthetic-scoped-key-password";
const CAPABILITIES: &str = "jacs_a2a_capabilities";
const SIGN: &str = "jacs_a2a_sign";
const VERIFY: &str = "jacs_a2a_verify";

// Keep this test runnable from the published jacs-mcp package.
const TEMPLATE: &str = r#"{
    "name":"Reports", "description":"Return one report",
    "supportedInterfaces":[{"url":"https://agent.example/a2a","protocolBinding":"JSONRPC","protocolVersion":"1.0"}],
    "capabilities":{"streaming":false,"pushNotifications":false,"extendedAgentCard":false},
    "defaultInputModes":["text/plain"], "defaultOutputModes":["application/json"],
    "skills":[{"id":"report","name":"Report","description":"Return a report","tags":["report"]}]
}"#;

async fn check_contract(server: &JacsMcpServer) {
    assert_eq!(server.profile(), Profile::A2a);
    let tools = server.active_tools();
    let names: Vec<&str> = tools.iter().map(|tool| tool.name.as_ref()).collect();
    assert_eq!(names, [CAPABILITIES, SIGN, VERIFY]);
    assert_eq!(names, contract::A2A_TOOL_NAMES);
    for tool in tools {
        let schema = if tool.name == CAPABILITIES {
            json!({"type":"object","properties":{},"additionalProperties":false})
        } else {
            json!({"type":"object","properties":{"card":{"type":"string","maxLength":1024 * 1024}},
                "required":["card"],"additionalProperties":false})
        };
        assert_eq!(tool.input_schema.as_ref(), schema.as_object().unwrap());
    }
    for name in contract::TOOL_NAMES {
        assert!(server.execute(name, json!({})).await.is_err());
    }
    let verify_only = JacsMcpServer::default();
    for name in [CAPABILITIES, SIGN, VERIFY] {
        assert!(verify_only.execute(name, json!({})).await.is_err());
    }
    let capabilities = server.execute(CAPABILITIES, json!({})).await.unwrap();
    assert_eq!(capabilities["a2a"]["scopedMlDsa87"], true);
    assert_eq!(
        capabilities["a2a"]["scopedEs256"],
        cfg!(feature = "a2a-es256")
    );
    assert_eq!(capabilities["automaticProvisioning"], false);
    assert!(
        server
            .execute(CAPABILITIES, json!({"kid":"other"}))
            .await
            .is_err()
    );
}

async fn reject_injections(server: &JacsMcpServer, tool: &str, card: &str) {
    for name in [
        "algorithm",
        "kid",
        "card_uri",
        "agent",
        "path",
        "password",
        "private_key",
    ] {
        let mut args = json!({"card":card});
        args[name] = json!("untrusted-override");
        let error = server.execute(tool, args).await.unwrap_err();
        assert!(!error.message.contains("untrusted-override"));
    }
    let duplicate = card.replacen(r#""name":"#, r#""n\u0061me":"override","name":"#, 1);
    for invalid in [
        json!({}),
        json!({"card":{}}),
        json!({"card":duplicate}),
        json!({"card":"x".repeat(1024 * 1024 + 1)}),
    ] {
        assert!(server.execute(tool, invalid).await.is_err());
    }
}

async fn assert_session_denied(server: &JacsMcpServer, signed: &str, code: &str) {
    for (tool, card) in [(SIGN, TEMPLATE), (VERIFY, signed)] {
        let error = server
            .execute(tool, json!({"card":card}))
            .await
            .unwrap_err();
        assert_eq!(error.data.unwrap()["code"], code, "{tool}");
    }
}

async fn check_slot_replacement(server: &JacsMcpServer, signed: &str, slot: &Path) {
    let backup = slot.with_extension("backup");
    fs::rename(slot, &backup).unwrap();
    assert_session_denied(server, signed, "VaultError").await;

    // Even links to the authentic, owner-only key must fail.
    symlink(&backup, slot).unwrap();
    assert_session_denied(server, signed, "VaultError").await;
    fs::remove_file(slot).unwrap();
    fs::hard_link(&backup, slot).unwrap();
    assert_session_denied(server, signed, "VaultError").await;
    fs::remove_file(slot).unwrap();

    let mut corrupt = tempfile::NamedTempFile::new_in(slot.parent().unwrap()).unwrap();
    corrupt.write_all(b"{}").unwrap();
    corrupt.persist(slot).unwrap();
    assert_session_denied(server, signed, "MalformedDocument").await;
    fs::rename(backup, slot).unwrap();
    server
        .execute(VERIFY, json!({"card":signed}))
        .await
        .unwrap();
}

#[tokio::test]
async fn scoped_session_rechecks_the_live_owner_and_key_on_every_call() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("owner.json");
    let owner = vault::create_material(CompositeMldsa87P384, ROOT_PASSWORD).unwrap();
    vault::write_material(&path, &owner).unwrap();
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    assert!(matches!(
        protocol::provision(&path, ROOT_PASSWORD, ROOT_PASSWORD, URI, Pq2025, expires),
        Err(protocol::ProtocolError::SharedPassword)
    ));
    let grant =
        protocol::provision(&path, ROOT_PASSWORD, KEY_PASSWORD, URI, Pq2025, expires).unwrap();
    let kid = grant["kid"].as_str().unwrap();
    let start = |password: &str| {
        JacsMcpServer::a2a(
            path.clone(),
            Zeroizing::new(password.into()),
            URI.into(),
            Pq2025,
            Some(kid.into()),
        )
    };
    assert!(matches!(
        start(ROOT_PASSWORD),
        Err(protocol::ProtocolError::Core(
            jacs_core::CoreError::InvalidPassword
        ))
    ));
    let template: Value = serde_json::from_str(TEMPLATE).unwrap();
    assert_eq!(
        protocol::sign(&path, ROOT_PASSWORD, URI, Pq2025, Some(kid), &template)
            .unwrap_err()
            .code(),
        "InvalidPassword"
    );
    let server = start(KEY_PASSWORD).unwrap();
    check_contract(&server).await;
    reject_injections(&server, SIGN, TEMPLATE).await;
    let card = server
        .execute(SIGN, json!({"card": TEMPLATE}))
        .await
        .unwrap();
    let signed = card.to_string();
    let evidence = server
        .execute(VERIFY, json!({"card":signed}))
        .await
        .unwrap();
    assert_eq!(evidence["valid"], true);
    assert_eq!(evidence["algorithm"], "pq2025");
    assert_eq!(evidence["issuerAlgorithm"], CompositeMldsa87P384.as_str());
    assert_eq!(evidence["kid"], kid);
    assert_eq!(evidence["scope"], "local_only");
    assert_eq!(evidence["freshness"], "unchecked");
    assert_eq!(
        protocol::verify(&path, URI, Pq2025, Some(kid), &card).unwrap(),
        evidence
    );
    reject_injections(&server, VERIFY, &signed).await;
    let mut altered = card.clone();
    altered["name"] = json!("Substitute");
    assert!(
        server
            .execute(VERIFY, json!({"card":altered.to_string()}))
            .await
            .is_err()
    );

    // Re-encryption invalidates the existing session. The independently
    // encrypted key is still usable in a newly authorized session.
    let updated = vault::reencrypt(&owner, ROOT_PASSWORD, NEW_ROOT_PASSWORD).unwrap();
    vault::replace_material(&path, &owner, &updated).unwrap();
    assert_session_denied(&server, &signed, "Conflict").await;
    drop(server);
    let server = start(KEY_PASSWORD).unwrap();
    server
        .execute(VERIFY, json!({"card":signed}))
        .await
        .unwrap();
    let fresh = server
        .execute(SIGN, json!({"card":TEMPLATE}))
        .await
        .unwrap();
    protocol::verify(&path, URI, Pq2025, Some(kid), &fresh).unwrap();

    // The open session cannot follow a different identity, even one
    // supporting direct ML-DSA signing at the same URI.
    let saved = dir.path().join("saved.json");
    fs::rename(&path, &saved).unwrap();
    assert_session_denied(&server, &signed, "VaultError").await;
    let other = vault::create_material(Pq2025, NEW_ROOT_PASSWORD).unwrap();
    vault::write_material(&path, &other).unwrap();
    assert_session_denied(&server, &signed, "Conflict").await;
    assert!(matches!(
        protocol::sign(&path, KEY_PASSWORD, URI, Pq2025, None, &template),
        Err(protocol::ProtocolError::Vault(
            vault::VaultError::UnlockFailed
        ))
    ));
    let direct = protocol::sign(&path, NEW_ROOT_PASSWORD, URI, Pq2025, None, &template).unwrap();
    assert_eq!(
        protocol::verify(&path, URI, Pq2025, None, &direct).unwrap()["scope"],
        "direct_root"
    );
    vault::replace_material(&path, &other, &updated).unwrap();

    // The alias has a different vault lock but shares this key's lock and
    // terminal record. Contention must fail before any signing or retirement.
    let slot = dir.path().join(format!("jacs-a2a-{kid}.key"));
    let snapshot = fs::read(&slot).unwrap();
    check_slot_replacement(&server, &signed, &slot).await;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(slot.with_extension("key.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    assert_session_denied(&server, &signed, "Busy").await;
    assert_eq!(
        protocol::retire(&saved, NEW_ROOT_PASSWORD, URI, Pq2025, kid)
            .unwrap_err()
            .code(),
        "Busy"
    );
    drop(lock);
    server
        .execute(VERIFY, json!({"card":signed}))
        .await
        .unwrap();

    // A separate host retires this key between calls on the still-open MCP session.
    assert!(matches!(
        protocol::retire(&saved, KEY_PASSWORD, URI, Pq2025, kid),
        Err(protocol::ProtocolError::Vault(
            vault::VaultError::UnlockFailed
        ))
    ));
    let retired = protocol::retire(&saved, NEW_ROOT_PASSWORD, URI, Pq2025, kid).unwrap();
    assert_eq!(retired["kid"], kid);
    assert!(slot.with_extension("retired").is_file());
    assert_session_denied(&server, &signed, "KeyRetired").await;
    let mut replay = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
    replay.write_all(&snapshot).unwrap();
    replay.persist(&slot).unwrap();
    assert_session_denied(&server, &signed, "KeyRetired").await;
    assert!(matches!(
        start(KEY_PASSWORD),
        Err(protocol::ProtocolError::Retired)
    ));
    assert_eq!(
        protocol::verify(&path, URI, Pq2025, Some(kid), &card)
            .unwrap_err()
            .code(),
        "KeyRetired"
    );
}
