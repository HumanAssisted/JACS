//! Browser tests for `CoreAgentHandle` (Task 016).
//!
//! Run with `wasm-pack test --headless --chrome jacs-wasm --test agent`.
//! These exercise the wasm-bindgen-facing API and validate that the
//! generated `.d.ts` names line up with the PRD §4.3 contract.

#![cfg(target_arch = "wasm32")]

use jacs_wasm::{create_ephemeral, create_verifier, import_encrypted_agent, init_jacs_wasm};
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

#[wasm_bindgen_test]
fn prepared_document_checks_frozen_input_and_owned_key() {
    use base64::Engine as _;
    use serde_json::{Value, json};
    let handle = jacs_wasm::create_human().unwrap();
    let identity: Value = serde_json::from_str(&handle.export_agent().unwrap()).unwrap();
    let key = base64::engine::general_purpose::STANDARD
        .decode(handle.get_public_key_base64().unwrap())
        .unwrap();
    let scope = jacs_core::SigningKeyScope::from_public_key(
        identity["jacsId"].as_str().unwrap(),
        identity["jacsVersion"].as_str().unwrap(),
        jacs_core::SigningAlgorithm::Pq2025,
        &key,
        [
            jacs_core::SigningPurpose::Document,
            jacs_core::SigningPurpose::LegacyRaw,
        ],
        jacs_core::PurposeIsolationAssurance::SharedRawCapable,
    )
    .unwrap();
    let prepared = jacs_core::prepare_message_v2(
        &scope,
        &json!({"frozen":"browser document"}),
        jacs_core::SignatureMetadataV2::now(),
    )
    .unwrap();
    let serialized = serde_json::to_string(&prepared).unwrap();
    let signed: Value =
        serde_json::from_str(&handle.sign_prepared_document(&serialized).unwrap()).unwrap();
    assert!(
        jacs_core::CoreAgent::verify_with_key(&signed, &key, jacs_core::SigningAlgorithm::Pq2025)
            .unwrap()
            .valid
    );
    assert_eq!(
        signed["jacsSha256"],
        jacs_core::document_hash_v1(&signed).unwrap()
    );
    let mut unsigned = signed;
    unsigned.as_object_mut().unwrap().remove("jacsSha256");
    unsigned["jacsSignature"]["signature"] = json!("");
    assert_eq!(&unsigned, prepared.unsigned_envelope());
    for pointer in [
        "/envelope/content/frozen",
        "/envelope/jacsSignature/jti",
        "/signingRequestContext/identity",
    ] {
        let mut changed = serde_json::to_value(&prepared).unwrap();
        *changed.pointer_mut(pointer).unwrap() = json!("changed");
        assert!(handle.sign_prepared_document(&changed.to_string()).is_err());
    }
    let other = jacs_wasm::create_human().unwrap();
    assert!(other.sign_prepared_document(&serialized).is_err());
    let duplicate = format!("{{\"profile\":\"duplicate\",{}", &serialized[1..]);
    assert!(handle.sign_prepared_document(&duplicate).is_err());
    handle.clear_secrets().unwrap();
    assert!(handle.sign_prepared_document(&serialized).is_err());
}

fn json_get<'a>(parsed: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
    parsed.get(key).expect(key)
}

#[wasm_bindgen_test]
fn ephemeral_ed25519_signs_and_verifies() {
    init_jacs_wasm();
    let handle = create_ephemeral("ed25519").expect("create");
    let signed = handle
        .sign_message_json(r#"{"hello":"world"}"#)
        .expect("sign");
    let verified = handle.verify_json(&signed).expect("verify");
    let outcome: serde_json::Value = serde_json::from_str(&verified).expect("outcome");
    assert!(json_get(&outcome, "valid").as_bool().unwrap_or(false));
}

#[wasm_bindgen_test]
fn ephemeral_pq2025_signs_and_verifies() {
    init_jacs_wasm();
    let handle = create_ephemeral("pq2025").expect("create");
    let signed = handle
        .sign_message_json(r#"{"purpose":"wasm-test"}"#)
        .expect("sign");
    let verified = handle.verify_json(&signed).expect("verify");
    let outcome: serde_json::Value = serde_json::from_str(&verified).expect("outcome");
    assert!(json_get(&outcome, "valid").as_bool().unwrap_or(false));
}

#[wasm_bindgen_test]
fn raw_json_entry_points_reject_duplicate_decoded_keys() {
    init_jacs_wasm();
    let handle = create_ephemeral("ed25519").expect("create");

    let sign_result = handle.sign_message_json(
        r#"{"decision":"deny","decision":"allow","agentID":"one","agent\u0049D":"two"}"#,
    );
    assert!(sign_result.is_err(), "ambiguous payload must not be signed");
    drop(sign_result.err());

    let signed = handle
        .sign_message_json(r#"{"decision":"allow"}"#)
        .expect("sign unambiguous payload");
    let ambiguous = format!(
        "{{\"content\":{{\"decision\":\"deny\"}},{}",
        signed.strip_prefix('{').expect("signed document object")
    );
    let verify_result = handle.verify_json(&ambiguous);
    assert!(
        verify_result.is_err(),
        "ambiguous signed bytes must not be verified"
    );
    drop(verify_result.err());
}

#[wasm_bindgen_test]
fn unsupported_algorithm_returns_jacs_wasm_error_with_unsupported_code() {
    init_jacs_wasm();
    let result = create_ephemeral("rsa");
    assert!(result.is_err(), "rsa is not supported in the browser");
    // Discard the error itself — wasm-bindgen's `JsError` does not impl
    // `Debug`, so the assertion above is the load-bearing one. The JSON
    // payload shape (`{ code, message }`) is validated by JS callers via
    // `try { … } catch (e) { JSON.parse(e.message).code }` in real
    // applications and by the TypeScript smoke test in Task 020.
    drop(result.err());
}

#[wasm_bindgen_test]
fn create_verifier_returns_handle_that_can_verify_but_not_sign() {
    init_jacs_wasm();
    let signer = create_ephemeral("ed25519").expect("signer");
    let pk_b64 = signer.get_public_key_base64().expect("pk b64");
    let signed = signer.sign_message_json(r#"{"a":1}"#).expect("sign");

    let verifier = create_verifier(&pk_b64, "ed25519").expect("create verifier");
    let verified = verifier.verify_json(&signed).expect("verify_json");
    let outcome: serde_json::Value = serde_json::from_str(&verified).expect("outcome");
    assert!(json_get(&outcome, "valid").as_bool().unwrap_or(false));

    // sign must fail (Locked). `expect_err` would need `Debug` on the
    // Ok variant; assert on `is_err()` and drop the JsError instead.
    let sign_result = verifier.sign_message_json(r#"{"x":1}"#);
    assert!(sign_result.is_err(), "sign on verifier must fail");
    drop(sign_result.err());
}

#[wasm_bindgen_test]
fn is_unlocked_reflects_clear_secrets() {
    init_jacs_wasm();
    let handle = create_ephemeral("ed25519").expect("create");
    assert!(handle.is_unlocked().expect("is_unlocked"));
    handle.clear_secrets().expect("clear");
    assert!(!handle.is_unlocked().expect("is_unlocked after clear"));
}

#[wasm_bindgen_test]
fn export_agent_returns_json_string_with_jacs_id() {
    init_jacs_wasm();
    let handle = create_ephemeral("ed25519").expect("create");
    let agent_str = handle.export_agent().expect("export");
    let parsed: serde_json::Value = serde_json::from_str(&agent_str).expect("parse");
    assert!(parsed.get("jacsId").and_then(|v| v.as_str()).is_some());
}

#[wasm_bindgen_test]
fn encrypted_export_import_round_trips_in_browser() {
    init_jacs_wasm();
    let password = "browser export roundtrip password";
    let original = create_ephemeral("ed25519").expect("create");
    let original_public_key = original.get_public_key_base64().expect("public key");
    let original_agent: serde_json::Value =
        serde_json::from_str(&original.export_agent().expect("public agent")).expect("agent JSON");

    let material_json = original
        .export_encrypted_agent(password.to_owned())
        .expect("encrypted export");
    let material: serde_json::Value =
        serde_json::from_str(&material_json).expect("AgentMaterial JSON");
    assert_eq!(material["algorithm"], serde_json::Value::from("ed25519"));
    assert!(
        material["encrypted_private_key"]
            .as_str()
            .is_some_and(|value| !value.is_empty()),
        "encrypted private-key envelope is base64 encoded"
    );

    let restored = import_encrypted_agent(&material_json, password).expect("encrypted import");
    assert_eq!(
        restored.get_public_key_base64().expect("restored key"),
        original_public_key
    );
    let restored_agent: serde_json::Value =
        serde_json::from_str(&restored.export_agent().expect("restored public agent"))
            .expect("restored agent JSON");
    assert_eq!(restored_agent["jacsId"], original_agent["jacsId"]);

    let signed = restored
        .sign_message_json(r#"{"restored":true}"#)
        .expect("restored signer works");
    let outcome: serde_json::Value = serde_json::from_str(
        &restored
            .verify_json(&signed)
            .expect("restored verifier works"),
    )
    .expect("verification outcome JSON");
    assert_eq!(outcome["valid"], serde_json::Value::Bool(true));
}

#[wasm_bindgen_test]
fn encrypted_export_rejects_wrong_password_without_partial_handle() {
    init_jacs_wasm();
    let original = create_ephemeral("ed25519").expect("create");
    let material_json = original
        .export_encrypted_agent("correct browser password".to_owned())
        .expect("encrypted export");

    let result = import_encrypted_agent(&material_json, "wrong browser password");
    assert!(result.is_err(), "wrong password must fail closed");
    drop(result.err());
}

#[wasm_bindgen_test]
fn encrypted_export_refuses_locked_handle() {
    init_jacs_wasm();
    let handle = create_ephemeral("ed25519").expect("create");
    handle.clear_secrets().expect("clear");
    let result = handle.export_encrypted_agent("unused password".to_owned());
    assert!(
        result.is_err(),
        "locked handles must not export key material"
    );
    drop(result.err());
}

#[wasm_bindgen_test]
fn get_public_key_base64_round_trips_to_32_bytes_for_ed25519() {
    use base64::Engine;
    init_jacs_wasm();
    let handle = create_ephemeral("ed25519").expect("create");
    let pk_b64 = handle.get_public_key_base64().expect("pk b64");
    let pk = base64::engine::general_purpose::STANDARD
        .decode(pk_b64.as_bytes())
        .expect("decode");
    assert_eq!(pk.len(), 32);
}

#[wasm_bindgen_test]
fn es256_pinned_transfer_rejects_substitution_and_reused_secret() {
    use jacs_wasm::{
        generate_transfer_code, import_encrypted_agent_pinned, reencrypt_transferred_agent,
    };
    let original = create_ephemeral("es256").expect("ES256 agent");
    let code = generate_transfer_code().expect("transfer code");
    let material = original
        .export_encrypted_agent(code.clone())
        .expect("transfer envelope");
    let agent: serde_json::Value = serde_json::from_str(&original.export_agent().unwrap()).unwrap();
    let id = agent["jacsId"].as_str().unwrap();
    let key = original.get_public_key_base64().unwrap();

    let received = import_encrypted_agent_pinned(&material, code.clone(), id, &key, "es256")
        .expect("pinned import");
    let signed = received.sign_message_json(r#"{"browser":true}"#).unwrap();
    let outcome: serde_json::Value =
        serde_json::from_str(&original.verify_json(&signed).unwrap()).unwrap();
    assert_eq!(outcome["valid"], true);
    assert!(
        import_encrypted_agent_pinned(&material, code.clone(), "other-agent", &key, "es256")
            .is_err()
    );
    let other_key = create_ephemeral("es256")
        .unwrap()
        .get_public_key_base64()
        .unwrap();
    assert!(
        import_encrypted_agent_pinned(&material, code.clone(), id, &other_key, "es256").is_err()
    );
    assert!(import_encrypted_agent_pinned(&material, code.clone(), id, &key, "ed25519").is_err());
    assert!(
        import_encrypted_agent_pinned(&material, "wrong code".into(), id, &key, "es256").is_err()
    );
    assert!(reencrypt_transferred_agent(&material, code.clone(), id, &key, "es256", code).is_err());

    let mut tampered: serde_json::Value = serde_json::from_str(&material).unwrap();
    tampered["agent"]["name"] = serde_json::json!("Unsigned impersonation");
    assert!(
        import_encrypted_agent_pinned(&tampered.to_string(), "unused".into(), id, &key, "es256")
            .is_err()
    );
    received.clear_secrets().unwrap();
    assert!(received.sign_string("auth challenge").is_err());
    assert!(received.update_agent_json(&agent.to_string()).is_err());
}

#[wasm_bindgen_test]
fn ephemeral_composite_mldsa87_p384_signs_verifies_and_transfers_in_browser() {
    use base64::Engine;
    use jacs_wasm::{
        generate_transfer_code, import_encrypted_agent_pinned, reencrypt_transferred_agent,
    };
    init_jacs_wasm();
    let original = create_ephemeral("mldsa87-ecdsa-p384-sha512").expect("composite agent");
    assert_eq!(original.algorithm().unwrap(), "mldsa87-ecdsa-p384-sha512");
    let pk_b64 = original.get_public_key_base64().expect("pk b64");
    let pk = base64::engine::general_purpose::STANDARD
        .decode(pk_b64.as_bytes())
        .expect("decode");
    assert_eq!(pk.len(), 2689);
    assert!(
        original
            .get_public_key_pem()
            .unwrap()
            .starts_with("-----BEGIN PUBLIC KEY-----")
    );

    let signed = original
        .sign_message_json(r#"{"purpose":"rfc10073-wasm"}"#)
        .expect("sign");
    let verifier = create_verifier(&pk_b64, "mldsa87-ecdsa-p384-sha512").expect("verifier");
    let verified: serde_json::Value =
        serde_json::from_str(&verifier.verify_json(&signed).expect("verify")).expect("json");
    assert_eq!(verified["valid"], serde_json::Value::Bool(true));

    let code = generate_transfer_code().expect("transfer code");
    let material = original
        .export_encrypted_agent(code.clone())
        .expect("transfer envelope");
    let agent: serde_json::Value = serde_json::from_str(&original.export_agent().unwrap()).unwrap();
    let id = agent["jacsId"].as_str().unwrap();

    let received = import_encrypted_agent_pinned(
        &material,
        code.clone(),
        id,
        &pk_b64,
        "mldsa87-ecdsa-p384-sha512",
    )
    .expect("pinned composite import");
    let signed2 = received
        .sign_message_json(r#"{"transferred":true}"#)
        .unwrap();
    let outcome: serde_json::Value =
        serde_json::from_str(&original.verify_json(&signed2).unwrap()).unwrap();
    assert_eq!(outcome["valid"], serde_json::Value::Bool(true));

    // Reject algorithm mismatch and reused transfer code.
    assert!(import_encrypted_agent_pinned(&material, code.clone(), id, &pk_b64, "pq2025").is_err());
    assert!(
        reencrypt_transferred_agent(
            &material,
            code.clone(),
            id,
            &pk_b64,
            "mldsa87-ecdsa-p384-sha512",
            code,
        )
        .is_err()
    );
    received.clear_secrets().unwrap();
    assert!(received.sign_string("after clear").is_err());
}
