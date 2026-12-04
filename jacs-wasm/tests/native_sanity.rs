//! Native sanity tests for jacs-wasm. These exercise the wasm-bindgen
//! wrapper code paths that **do not** require `target_arch = "wasm32"` —
//! i.e. the pure Rust logic of `CoreAgentHandle` and its constructors.
//! The same handle types are exercised under `wasm-pack test --headless
//! --chrome` (tests/web.rs) once the toolchain ships a matching
//! chromedriver in CI; running them here keeps a Rust-only regression
//! suite green during local development.

#![cfg(not(target_arch = "wasm32"))]

use jacs_wasm::{
    CoreAgentHandle, create_ephemeral, create_verifier, import_encrypted_agent,
    validate_encrypted_material_shape,
};
use serde_json::{Value, json};
use std::path::Path;

const AGREEMENT_V2_SCENARIO: &str =
    include_str!("../../tests/fixtures/native_compat/agreement_v2_scenarios.json");

#[allow(dead_code)]
fn extract_code(err: &wasm_bindgen::JsError) -> Option<String> {
    // wasm-bindgen's JsError stores the message; we can't introspect it
    // without a wasm context. For the native test surface we settle for
    // round-tripping through `format!` and parsing the JSON, which
    // matches the shape `map_core_err` writes.
    let msg = format!("{:?}", err);
    let start = msg.find("{")?;
    let end = msg.rfind("}")? + 1;
    let json_part = &msg[start..end];
    let v: Value = serde_json::from_str(json_part).ok()?;
    v.get("code").and_then(|c| c.as_str()).map(str::to_string)
}

#[test]
fn create_ephemeral_ed25519_signs_and_verifies_via_handle() {
    let handle = create_ephemeral("ed25519").expect("create ephemeral");
    let signed = handle
        .sign_message_json(r#"{"hello":"world"}"#)
        .expect("sign");
    let verified = handle.verify_json(&signed).expect("verify");
    let outcome: Value = serde_json::from_str(&verified).expect("verify json parse");
    assert_eq!(outcome["valid"], Value::Bool(true));
}

#[test]
fn create_ephemeral_pq2025_signs_and_verifies_via_handle() {
    let handle = create_ephemeral("pq2025").expect("create ephemeral");
    let signed = handle
        .sign_message_json(r#"{"purpose":"test"}"#)
        .expect("sign");
    let verified = handle.verify_json(&signed).expect("verify");
    let outcome: Value = serde_json::from_str(&verified).expect("verify json parse");
    assert_eq!(outcome["valid"], Value::Bool(true));
}

#[test]
fn create_ephemeral_composite_mldsa87_p384_signs_verifies_and_exports_via_handle() {
    use base64::Engine as _;

    let handle = create_ephemeral("mldsa87-ecdsa-p384-sha512").expect("create ephemeral composite");
    let key_b64 = handle.get_public_key_base64().unwrap();
    let key = base64::engine::general_purpose::STANDARD
        .decode(&key_b64)
        .unwrap();
    assert_eq!(
        key.len(),
        jacs_core::composite::COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE
    );
    let pem = handle.get_public_key_pem().unwrap();
    assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));

    let signed = handle
        .sign_message_json(r#"{"purpose":"rfc10073-wasm-test"}"#)
        .expect("sign");
    let verified = handle.verify_json(&signed).expect("verify");
    let outcome: Value = serde_json::from_str(&verified).expect("verify json parse");
    assert_eq!(outcome["valid"], Value::Bool(true));

    let verifier = create_verifier(&key_b64, "mldsa87-ecdsa-p384-sha512").unwrap();
    let verified_ext = verifier.verify_json(&signed).expect("external verify");
    let ext_outcome: Value = serde_json::from_str(&verified_ext).unwrap();
    assert_eq!(ext_outcome["valid"], Value::Bool(true));

    let encrypted = handle
        .export_encrypted_agent("Wasm-Composite-Pass-2026!".to_string())
        .unwrap();
    assert!(validate_encrypted_material_shape(&encrypted).is_ok());
    let restored = import_encrypted_agent(&encrypted, "Wasm-Composite-Pass-2026!").unwrap();
    assert_eq!(restored.get_public_key_base64().unwrap(), key_b64);
}

#[test]
fn stored_composite_fixture_verifies_and_rejects_tampering() {
    use base64::Engine as _;

    let raw_pk: &[u8] = include_bytes!(
        "../../tests/fixtures/native_compat/wasm_compat/mldsa87-ecdsa-p384-sha512.public.bin"
    );
    let signed_doc_str: &str = include_str!(
        "../../tests/fixtures/native_compat/wasm_compat/mldsa87-ecdsa-p384-sha512.document.json"
    );
    let pk_b64 = base64::engine::general_purpose::STANDARD.encode(raw_pk);
    let verifier = create_verifier(&pk_b64, "mldsa87-ecdsa-p384-sha512").unwrap();

    let verified: Value =
        serde_json::from_str(&verifier.verify_json(signed_doc_str).unwrap()).unwrap();
    assert_eq!(verified["valid"], Value::Bool(true));

    let mut tampered: Value = serde_json::from_str(signed_doc_str).unwrap();
    tampered["content"]["purpose"] = json!("tampered-wasm-fixture");
    let rejected: Value =
        serde_json::from_str(&verifier.verify_json(&tampered.to_string()).unwrap()).unwrap();
    assert_eq!(rejected["valid"], Value::Bool(false));
}

#[test]
fn es256_identity_update_raw_sign_and_pinned_transfer_round_trip() {
    use base64::Engine as _;
    use jacs_core::{CoreAgent, SigningAlgorithm};
    use jacs_wasm::{
        generate_transfer_code, import_encrypted_agent_pinned, reencrypt_transferred_agent,
    };

    let original = create_ephemeral("es256").expect("ES256 agent");
    let original_doc: Value = serde_json::from_str(&original.export_agent().unwrap()).unwrap();
    let mut edited = original_doc.clone();
    edited["name"] = json!("Phone identity");
    let updated: Value =
        serde_json::from_str(&original.update_agent_json(&edited.to_string()).unwrap()).unwrap();
    assert_eq!(updated["jacsId"], original_doc["jacsId"]);
    assert_ne!(updated["jacsVersion"], original_doc["jacsVersion"]);
    assert_eq!(updated["name"], "Phone identity");

    let key_b64 = original.get_public_key_base64().unwrap();
    let key = base64::engine::general_purpose::STANDARD
        .decode(&key_b64)
        .unwrap();
    assert_eq!(key.len(), 65);
    assert_eq!(
        original.get_public_key_hash().unwrap(),
        jacs_core::verify::sha256_hex(&key)
    );
    let pem = original.get_public_key_pem().unwrap();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(original.get_public_key_pem_base64().unwrap())
            .unwrap(),
        pem.as_bytes(),
    );
    let verifier = create_verifier(&key_b64, "es256").unwrap();
    assert_eq!(verifier.get_public_key_pem().unwrap(), pem);
    assert_eq!(
        verifier.get_public_key_hash().unwrap(),
        original.get_public_key_hash().unwrap()
    );
    let message = "HAI auth: café 🗝";
    let signature = base64::engine::general_purpose::STANDARD
        .decode(original.sign_string(message).unwrap())
        .unwrap();
    assert!(
        CoreAgent::verify_raw_bytes_with_key(
            &key,
            SigningAlgorithm::Es256,
            message.as_bytes(),
            &signature,
        )
        .unwrap()
    );
    assert!(
        !CoreAgent::verify_raw_bytes_with_key(
            &key,
            SigningAlgorithm::Es256,
            b"altered",
            &signature,
        )
        .unwrap()
    );

    let code = generate_transfer_code().unwrap();
    assert_eq!(code.split_whitespace().count(), 6);
    let transferred = original.export_encrypted_agent(code.clone()).unwrap();
    let id = updated["jacsId"].as_str().unwrap();
    let restored =
        import_encrypted_agent_pinned(&transferred, code.clone(), id, &key_b64, "es256").unwrap();
    assert_eq!(
        restored.export_agent().unwrap(),
        original.export_agent().unwrap()
    );
    restored.clear_secrets().unwrap();

    let local = reencrypt_transferred_agent(
        &transferred,
        code,
        id,
        &key_b64,
        "es256",
        "distinct browser secret".into(),
    )
    .unwrap();
    assert_ne!(local, transferred);
    let browser = import_encrypted_agent(&local, "distinct browser secret").unwrap();
    let signed = browser.sign_message_json(r#"{"linked":true}"#).unwrap();
    let outcome: Value = serde_json::from_str(&original.verify_json(&signed).unwrap()).unwrap();
    assert_eq!(outcome["valid"], true);
}

#[test]
fn prepared_identity_update_keeps_request_auth_on_old_version_until_commit() {
    let handle = create_ephemeral("ed25519").unwrap();
    let before: Value = serde_json::from_str(&handle.export_agent().unwrap()).unwrap();
    let candidate = handle
        .prepare_agent_update_json(r#"{"name":"Updated registered identity"}"#)
        .unwrap();
    let prepared: Value = serde_json::from_str(&candidate).unwrap();
    assert_eq!(prepared["jacsId"], before["jacsId"]);
    assert_ne!(prepared["jacsVersion"], before["jacsVersion"]);
    assert_eq!(
        serde_json::from_str::<Value>(&handle.export_agent().unwrap()).unwrap(),
        before,
        "a candidate must not mutate the authenticated current identity",
    );
    let auth = handle
        .build_request_auth_header(
            "POST",
            "https://hai.ai/api/v1/agents/register",
            candidate.as_bytes(),
            "hai.ai",
        )
        .unwrap();
    let claims = jacs_core::request_auth::inspect_unverified_request_auth_header(&auth).unwrap();
    assert_eq!(
        claims.key_id,
        format!(
            "{}:{}",
            before["jacsId"].as_str().unwrap(),
            before["jacsVersion"].as_str().unwrap()
        ),
    );
    assert_eq!(
        handle.commit_agent_update_json(&candidate).unwrap(),
        candidate
    );
    assert_eq!(
        serde_json::from_str::<Value>(&handle.export_agent().unwrap()).unwrap(),
        prepared,
    );
    let after_auth = handle
        .build_request_auth_header("GET", "https://hai.ai/api/v1/agents/me", &[], "hai.ai")
        .unwrap();
    let after_claims =
        jacs_core::request_auth::inspect_unverified_request_auth_header(&after_auth).unwrap();
    assert_eq!(
        after_claims.key_id,
        format!(
            "{}:{}",
            prepared["jacsId"].as_str().unwrap(),
            prepared["jacsVersion"].as_str().unwrap()
        ),
    );
}

// NOTE: The error-returning constructor paths build `JsError` values via
// `wasm-bindgen` imports that panic on non-wasm targets (see
// `wasm-bindgen-0.2`'s `lib.rs:1196`). The behavior they exercise is
// validated under `wasm-pack test` in `tests/web.rs`; we skip them on the
// native test runner to keep `cargo test -p jacs-wasm` green.
#[test]
#[ignore = "JsError construction panics on native targets; covered by web.rs under wasm-pack test"]
fn create_ephemeral_unknown_algorithm_returns_unsupported_error() {
    let result = create_ephemeral("rsa");
    let err = result.err().expect("must fail");
    let code = extract_code(&err).expect("code present");
    assert_eq!(code, "UnsupportedAlgorithm", "got code: {}", code);
}

#[test]
fn is_unlocked_reflects_clear_secrets() {
    let handle = create_ephemeral("ed25519").expect("create ephemeral");
    assert!(handle.is_unlocked().expect("is_unlocked"));
    handle.clear_secrets().expect("clear");
    assert!(!handle.is_unlocked().expect("is_unlocked after clear"));
}

#[test]
#[ignore = "JsError construction panics on native targets; covered by web.rs under wasm-pack test"]
fn sign_after_clear_secrets_returns_locked_error() {
    let handle = create_ephemeral("ed25519").expect("create ephemeral");
    handle.clear_secrets().expect("clear");
    let err = handle
        .sign_message_json(r#"{"x":1}"#)
        .expect_err("sign after clear must error");
    let code = extract_code(&err).expect("code present");
    assert_eq!(code, "Locked", "got code: {}", code);
}

#[test]
fn verify_with_key_works_without_unlocking() {
    let signer = create_ephemeral("ed25519").expect("create");
    let pk_b64 = signer.get_public_key_base64().expect("pk b64");
    let signed = signer.sign_message_json(r#"{"a":1}"#).expect("sign");

    // Make a verifier-only handle and use verifyWithKeyJson (static path).
    let verifier = create_verifier(&pk_b64, "ed25519").expect("create verifier");
    let outcome_json = verifier
        .verify_with_key_json(&signed, &pk_b64, "ed25519")
        .expect("verify_with_key");
    let outcome: Value = serde_json::from_str(&outcome_json).unwrap();
    assert_eq!(outcome["valid"], Value::Bool(true));
}

#[test]
#[ignore = "JsError construction panics on native targets; covered by web.rs under wasm-pack test"]
fn create_verifier_handle_cannot_sign() {
    let signer = create_ephemeral("ed25519").expect("create");
    let pk_b64 = signer.get_public_key_base64().expect("pk b64");
    let verifier = create_verifier(&pk_b64, "ed25519").expect("create verifier");

    let err = verifier
        .sign_message_json(r#"{"x":1}"#)
        .expect_err("sign on verifier handle must error");
    let code = extract_code(&err).expect("code present");
    assert_eq!(code, "Locked", "got code: {}", code);
}

#[test]
fn create_verifier_advertises_override_public_key_and_algorithm() {
    let signer = create_ephemeral("pq2025").expect("create");
    let pk_b64 = signer.get_public_key_base64().expect("pk b64");
    let verifier = create_verifier(&pk_b64, "pq2025").expect("create verifier");
    assert_eq!(verifier.get_public_key_base64().expect("pk b64"), pk_b64);
    assert_eq!(verifier.algorithm().expect("algo"), "pq2025");
}

#[test]
fn export_agent_returns_json_with_jacs_id() {
    let handle: CoreAgentHandle = create_ephemeral("ed25519").expect("create");
    let agent_str = handle.export_agent().expect("export");
    let agent: Value = serde_json::from_str(&agent_str).expect("agent json parse");
    assert!(agent["jacsId"].as_str().is_some(), "jacsId present");
}

#[test]
fn encrypted_export_import_round_trips_via_wasm_handle() {
    let password = "native wasm-handle roundtrip password";
    let original = create_ephemeral("ed25519").expect("create");
    let original_public_key = original.get_public_key_base64().expect("public key");
    let original_agent: Value =
        serde_json::from_str(&original.export_agent().expect("public agent")).unwrap();

    let material_json = original
        .export_encrypted_agent(password.to_owned())
        .expect("encrypted export");
    validate_encrypted_material_shape(&material_json)
        .expect("exported material is accepted by localStore");
    let material: Value = serde_json::from_str(&material_json).expect("AgentMaterial JSON");
    assert_eq!(material["algorithm"], Value::from("ed25519"));
    assert!(
        material["encrypted_private_key"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );

    let restored = import_encrypted_agent(&material_json, password).expect("encrypted import");
    assert_eq!(
        restored.get_public_key_base64().expect("restored key"),
        original_public_key
    );
    let restored_agent: Value =
        serde_json::from_str(&restored.export_agent().expect("restored agent")).unwrap();
    assert_eq!(restored_agent["jacsId"], original_agent["jacsId"]);

    let signed = restored
        .sign_message_json(r#"{"restored":true}"#)
        .expect("restored signer works");
    let outcome: Value = serde_json::from_str(
        &restored
            .verify_json(&signed)
            .expect("restored verifier works"),
    )
    .unwrap();
    assert_eq!(outcome["valid"], Value::Bool(true));
}

#[test]
fn agreement_v2_create_sign_verify_round_trips_on_wasm_handle() {
    let handle = create_ephemeral("ed25519").expect("create");
    let agent_id = wasm_agent_id(&handle);
    let pk_b64 = handle.get_public_key_base64().expect("pk b64");
    let signers_json = wasm_agreement_v2_signers_json(&agent_id, &pk_b64);

    let created = handle
        .create_agreement_v2_json(&wasm_agreement_v2_input(&agent_id).to_string())
        .expect("create agreement v2");
    let signed = handle
        .sign_agreement_v2_json(&created, "signer")
        .expect("sign agreement v2");
    let report_json = handle
        .verify_agreement_v2_json(&signed, &signers_json)
        .expect("verify agreement v2");
    let report: Value = serde_json::from_str(&report_json).unwrap();
    for (field, value) in wasm_expected()["coverageReport"]
        .as_object()
        .expect("public handle coverage expectations")
    {
        assert_eq!(&report[field], value, "coverage report field {field}");
    }
    assert!(report.get("valid").is_none());
    assert_eq!(report["partyProofs"].as_array().unwrap().len(), 1);
    assert_eq!(report["partyProofs"][0]["partyId"], json!(agent_id));
    assert_eq!(
        report["partyProofs"][0]["cryptographicResult"],
        json!("valid")
    );
}

#[test]
fn agreement_v2_forged_signature_is_rejected_and_not_counted() {
    use base64::Engine as _;

    let handle = create_ephemeral("ed25519").expect("create");
    let agent_id = wasm_agent_id(&handle);
    let pk_b64 = handle.get_public_key_base64().expect("pk b64");
    let signers_json = wasm_agreement_v2_signers_json(&agent_id, &pk_b64);

    let created = handle
        .create_agreement_v2_json(&wasm_agreement_v2_input(&agent_id).to_string())
        .expect("create agreement v2");
    let signed = handle
        .sign_agreement_v2_json(&created, "signer")
        .expect("sign agreement v2");
    let mut forged: Value = serde_json::from_str(&signed).expect("signed agreement json");
    let mut forged_entry = forged["agreementSignatures"][0].clone();
    forged_entry["signature"]["signature"] =
        json!(base64::engine::general_purpose::STANDARD.encode([0u8; 64]));
    forged["agreementSignatures"] = json!([forged_entry]);
    forged["status"] = json!("final");

    let report_json = handle
        .verify_agreement_v2_json(&forged.to_string(), &signers_json)
        .expect("verify forged agreement v2");
    let report: Value = serde_json::from_str(&report_json).unwrap();
    assert_eq!(report["cryptographicResult"], json!("invalid"));
    assert_eq!(report["partyProofs"][0]["partyId"], json!(agent_id));
    assert_eq!(
        report["partyProofs"][0]["cryptographicResult"],
        json!("invalid")
    );
    assert_eq!(
        report["roleBinding"],
        json!("not_authenticated_by_v2_party_proof")
    );
    assert!(report.get("valid").is_none());
    assert!(report.get("signerCount").is_none());
    assert!(report["partyProofs"][0].get("role").is_none());
}

fn wasm_agent_id(handle: &CoreAgentHandle) -> String {
    let agent: Value = serde_json::from_str(&handle.export_agent().expect("agent")).unwrap();
    agent["jacsId"].as_str().unwrap().to_string()
}

fn wasm_agreement_v2_fixture() -> Value {
    serde_json::from_str(AGREEMENT_V2_SCENARIO).expect("agreement v2 scenario fixture")
}

fn wasm_expected() -> Value {
    wasm_agreement_v2_fixture()["expected"].clone()
}

fn wasm_agreement_v2_input(agent_id: &str) -> Value {
    let scenario = wasm_agreement_v2_fixture();
    let mut input = scenario["base_input"].clone();
    input["parties"] = json!([
        {"agentId": agent_id, "agentType": "ai", "role": "signer"}
    ]);
    input["controllers"] = json!([agent_id]);
    input
}

fn wasm_agreement_v2_signers_json(agent_id: &str, public_key_base64: &str) -> String {
    json!([{
        "agentId": agent_id,
        "publicKeyBase64": public_key_base64,
        "algorithm": "ed25519"
    }])
    .to_string()
}

fn wasm_transcript_ref(name: &str) -> Value {
    wasm_agreement_v2_fixture()["transcript_refs"][name].clone()
}

fn wasm_terms(name: &str) -> String {
    wasm_agreement_v2_fixture()["terms_conflict"][name]
        .as_str()
        .expect("terms conflict value")
        .to_string()
}

#[test]
fn agreement_v2_declared_wasm_surface_tracks_canonical_fixture() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(
            manifest_dir.join("../tests/fixtures/native_compat/method_parity.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let declarations = std::fs::read_to_string(manifest_dir.join("jacs_wasm.d.ts")).unwrap();
    let agent_handle_src =
        std::fs::read_to_string(manifest_dir.join("src/agent_handle.rs")).unwrap();

    // SOURCE OF TRUTH for the expected camelCase js_name of each agreement v2
    // method. If the Rust source declares a *different* js_name (drift), the
    // test fails at the parsed-vs-expected check below.
    //
    // `None` = a deliberate NOT-ON-WASM decision: the fixture method is
    // excluded from the browser surface, and the test enforces that it is
    // NOT declared (an undocumented wasm exposure fails loud, and a new
    // fixture method with no entry here still panics below).
    let expected_js_names: [(&str, Option<&str>); 8] = [
        ("create_agreement_v2_json", Some("createAgreementV2Json")),
        ("apply_agreement_v2_json", Some("applyAgreementV2Json")),
        ("sign_agreement_v2_json", Some("signAgreementV2Json")),
        ("verify_agreement_v2_json", Some("verifyAgreementV2Json")),
        (
            "detect_agreement_v2_branch_conflict_json",
            Some("detectAgreementV2BranchConflictJson"),
        ),
        (
            "merge_agreement_v2_transcript_branches_json",
            Some("mergeAgreementV2TranscriptBranchesJson"),
        ),
        (
            "resolve_agreement_v2_branch_conflict_json",
            Some("resolveAgreementV2BranchConflictJson"),
        ),
        // P2 Task 004c exporter: signs with the ES256 ecosystem compatibility
        // key, which lives in the ON-DISK keystore (jacs_keys/) gated by an
        // on-disk PQ-root-signed binding — machinery browser builds do not
        // have. Excluded from the wasm surface by decision, not omission.
        ("export_agreement_v2_as_vc_json", None),
    ];

    // Parse src/agent_handle.rs into rust_fn_name -> js_name by scanning for
    // `#[wasm_bindgen(js_name = <JsName>)]` followed by the next `fn <name>(`.
    let declared_js_names = parse_wasm_bindgen_js_names(&agent_handle_src);

    let agreement_methods = fixture["feature_gated_methods"]["agreements"]
        .as_array()
        .expect("agreement methods");

    for method in agreement_methods {
        let rust_name = method.as_str().expect("method name");
        let expected = expected_js_names
            .iter()
            .find_map(|(rust, js)| (*rust == rust_name).then_some(*js))
            .unwrap_or_else(|| {
                panic!("test mapping missing expected js_name for {rust_name}; update the test")
            });

        let Some(expected) = expected else {
            // Documented not-on-wasm exclusion: it must stay absent from the
            // declared surface — exposing it requires updating this decision.
            assert!(
                !declared_js_names.contains_key(rust_name),
                "{rust_name} is excluded from the wasm surface by decision, \
                 but src/agent_handle.rs declares it; update the test mapping"
            );
            continue;
        };

        let actual = declared_js_names.get(rust_name).unwrap_or_else(|| {
            panic!("src/agent_handle.rs has no #[wasm_bindgen(js_name = ...)] for {rust_name}")
        });

        assert_eq!(
            actual, expected,
            "js_name drift for {rust_name}: source declares {actual}, expected {expected}"
        );

        assert!(
            declarations.contains(&format!("{expected}(")),
            "missing {expected} declaration in jacs_wasm.d.ts for {rust_name}"
        );
    }
}

/// Deterministic, dependency-free parser: scans Rust source for
/// `#[wasm_bindgen(js_name = <JsName>)]` attributes and binds each to the
/// next `fn <rust_name>(` declaration that follows. Returns a map of
/// rust_fn_name -> js_name.
fn parse_wasm_bindgen_js_names(src: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let mut pending: Option<String> = None;
    for line in src.lines() {
        if let Some(idx) = line.find("#[wasm_bindgen(js_name =") {
            let after = &line[idx + "#[wasm_bindgen(js_name =".len()..];
            let token: String = after
                .trim_start()
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != ')' && *c != ']')
                .collect();
            let token = token.trim().to_string();
            if !token.is_empty() {
                pending = Some(token);
            }
            continue;
        }
        if let Some(js_name) = pending.clone()
            && let Some(fidx) = line.find("fn ")
        {
            let after = &line[fidx + "fn ".len()..];
            let fn_name: String = after
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '(' && *c != '<')
                .collect();
            let fn_name = fn_name.trim().to_string();
            if !fn_name.is_empty() {
                map.insert(fn_name, js_name);
                pending = None;
            }
        }
    }
    map
}

#[test]
fn agreement_v2_notary_and_branch_methods_round_trip_on_wasm_handle() {
    let handle = create_ephemeral("ed25519").expect("create");
    let agent_id = wasm_agent_id(&handle);
    let base = handle
        .create_agreement_v2_json(&wasm_agreement_v2_input(&agent_id).to_string())
        .expect("create agreement v2");
    let left = handle
        .apply_agreement_v2_json(
            &base,
            &json!({"type": "appendTranscript", "entry": wasm_transcript_ref("left")}).to_string(),
        )
        .expect("left transcript");
    let right = handle
        .apply_agreement_v2_json(
            &base,
            &json!({"type": "appendTranscript", "entry": wasm_transcript_ref("right")}).to_string(),
        )
        .expect("right transcript");

    let analysis: Value = serde_json::from_str(
        &handle
            .detect_agreement_v2_branch_conflict_json(&base, &left, &right)
            .expect("detect branch conflict"),
    )
    .unwrap();
    assert_eq!(
        analysis["autoMergeable"],
        wasm_expected()["transcriptMerge"]["autoMergeable"]
    );

    let merged: Value = serde_json::from_str(
        &handle
            .merge_agreement_v2_transcript_branches_json(&base, &left, &right)
            .expect("merge transcript branches"),
    )
    .unwrap();
    assert_eq!(
        merged["transcript"].as_array().unwrap().len(),
        wasm_expected()["transcriptMerge"]["mergedTranscriptLength"]
            .as_u64()
            .unwrap() as usize
    );

    let left_terms = handle
        .apply_agreement_v2_json(
            &base,
            &json!({"type": "updateTerms", "terms": wasm_terms("left")}).to_string(),
        )
        .expect("left terms");
    let right_terms = handle
        .apply_agreement_v2_json(
            &base,
            &json!({"type": "updateTerms", "terms": wasm_terms("right")}).to_string(),
        )
        .expect("right terms");
    let resolved: Value = serde_json::from_str(
        &handle
            .resolve_agreement_v2_branch_conflict_json(
                &base,
                &left_terms,
                &right_terms,
                &json!({"type": "updateTerms", "terms": wasm_terms("resolved")}).to_string(),
            )
            .expect("resolve branch conflict"),
    )
    .unwrap();
    let right_terms_doc: Value = serde_json::from_str(&right_terms).unwrap();
    assert_eq!(resolved["terms"], Value::String(wasm_terms("resolved")));

    // The resolution link binds the merged-in (right) branch by content hash:
    // canonical JSON with `jacsSha256` stripped, then sha256 hex (matches the
    // engine's own content hashing and native `hash_doc`).
    let mut right_for_hash = right_terms_doc.clone();
    right_for_hash.as_object_mut().unwrap().remove("jacsSha256");
    let expected_link_hash = jacs_core::verify::sha256_hex(
        jacs_core::canonical::canonicalize_json_try(&right_for_hash)
            .expect("canonicalize right branch")
            .as_bytes(),
    );
    assert_eq!(resolved["links"][0]["jacsId"], right_terms_doc["jacsId"]);
    assert_eq!(
        resolved["links"][0]["jacsVersion"],
        right_terms_doc["jacsVersion"]
    );
    assert_eq!(
        resolved["links"][0]["jacsSha256"].as_str(),
        Some(expected_link_hash.as_str()),
        "branch-resolution link must bind the merged branch content hash"
    );

    let notary = create_ephemeral("ed25519").expect("notary");
    let notary_id = wasm_agent_id(&notary);
    let mut input = wasm_agreement_v2_input(&agent_id);
    input["parties"] = json!([
        {"agentId": agent_id, "agentType": "ai", "role": "signer"},
        {"agentId": notary_id, "agentType": "ai", "role": "notary"}
    ]);
    input["signaturePolicy"]["notaryRequired"] = json!(1);
    let created = handle
        .create_agreement_v2_json(&input.to_string())
        .expect("create notary agreement");
    let notarized: Value = serde_json::from_str(
        &notary
            .sign_agreement_v2_json(&created, "notary")
            .expect("notary sign"),
    )
    .unwrap();
    assert_eq!(
        notarized["agreementSignatures"][0]["role"],
        wasm_expected()["notary"]["role"]
    );
}

#[test]
fn get_public_key_base64_decodes_to_32_bytes_for_ed25519() {
    use base64::Engine;
    let handle = create_ephemeral("ed25519").expect("create");
    let pk_b64 = handle.get_public_key_base64().expect("pk b64");
    let pk = base64::engine::general_purpose::STANDARD
        .decode(pk_b64.as_bytes())
        .expect("decode");
    assert_eq!(pk.len(), 32);
}

// ---------------------------------------------------------------------------
// Issue 006 / Task 031 — metrics() + JACS_WASM_DEBUG behaviour
// ---------------------------------------------------------------------------

#[test]
fn metrics_starts_at_zero_and_increments_on_sign_and_verify() {
    let handle = create_ephemeral("ed25519").expect("create");

    let initial: Value =
        serde_json::from_str(&handle.metrics_json().expect("metrics")).expect("metrics json parse");
    assert_eq!(initial["signCount"], Value::from(0));
    assert_eq!(initial["verifyCount"], Value::from(0));
    assert_eq!(initial["lastSignDurationMs"], Value::from(0.0));
    assert_eq!(initial["lastVerifyDurationMs"], Value::from(0.0));

    let signed = handle.sign_message_json(r#"{"x":1}"#).expect("sign");
    let _ = handle.verify_json(&signed).expect("verify");
    let _ = handle.verify_json(&signed).expect("verify-2");

    let after: Value =
        serde_json::from_str(&handle.metrics_json().expect("metrics")).expect("metrics json parse");
    assert_eq!(after["signCount"], Value::from(1));
    assert_eq!(after["verifyCount"], Value::from(2));
    // Durations are non-negative (we can't assert > 0 reliably because
    // the native fallback uses real time and can round to 0 on a fast
    // run).
    assert!(after["lastSignDurationMs"].as_f64().unwrap() >= 0.0);
    assert!(after["lastVerifyDurationMs"].as_f64().unwrap() >= 0.0);
}

#[test]
fn metrics_are_per_handle_independent() {
    let h1 = create_ephemeral("ed25519").expect("h1");
    let h2 = create_ephemeral("ed25519").expect("h2");

    let _ = h1.sign_message_json(r#"{"k":"a"}"#).expect("h1 sign");
    let _ = h1.sign_message_json(r#"{"k":"b"}"#).expect("h1 sign 2");

    let m1: Value = serde_json::from_str(&h1.metrics_json().expect("m1")).expect("m1 parse");
    let m2: Value = serde_json::from_str(&h2.metrics_json().expect("m2")).expect("m2 parse");
    assert_eq!(m1["signCount"], Value::from(2));
    assert_eq!(m2["signCount"], Value::from(0));
}

#[test]
fn metrics_verifier_handle_increments_verify_count() {
    use base64::Engine;
    let signer = create_ephemeral("ed25519").expect("signer");
    let signed = signer
        .sign_message_json(r#"{"hello":"world"}"#)
        .expect("sign");
    let pk_b64 = signer.get_public_key_base64().expect("pk");

    let verifier = create_verifier(&pk_b64, "ed25519").expect("verifier");
    let _ = verifier.verify_json(&signed).expect("verify");
    let _ = verifier
        .verify_with_key_json(&signed, &pk_b64, "ed25519")
        .expect("verify-with-key");

    let m: Value = serde_json::from_str(&verifier.metrics_json().expect("m")).expect("m parse");
    assert_eq!(m["verifyCount"], Value::from(2));
    assert_eq!(m["signCount"], Value::from(0));

    // Discard base64 binding so unused-import lint doesn't fire.
    let _ = base64::engine::general_purpose::STANDARD.encode([0u8]);
}

#[test]
fn human_recovery_crosses_wasm_facade_and_core_without_changing_identity() {
    use base64::Engine as _;
    use jacs_core::{CoreAgent, SigningAlgorithm};
    let wasm = jacs_wasm::create_human().unwrap();
    let identity: Value = serde_json::from_str(&wasm.export_agent().unwrap()).unwrap();
    assert_eq!(identity["jacsAgentType"], "human");
    assert_eq!(wasm.algorithm().unwrap(), "pq2025");
    let public_key = base64::engine::general_purpose::STANDARD
        .decode(wasm.get_public_key_base64().unwrap())
        .unwrap();
    assert!(
        CoreAgent::verify_with_key(&identity, &public_key, SigningAlgorithm::Pq2025)
            .unwrap()
            .valid
    );
    let backup: Value = serde_json::from_str(&wasm.export_recovery().unwrap()).unwrap();
    let core = jacs_core::recovery::import_recovery(
        serde_json::from_str(backup["materialJson"].as_str().unwrap()).unwrap(),
        backup["code"].as_str().unwrap(),
        identity["jacsId"].as_str().unwrap(),
        &public_key,
        SigningAlgorithm::Pq2025,
    )
    .unwrap();
    assert_eq!(core.export_agent(), identity);
    let exported = jacs_core::recovery::export_recovery(&core).unwrap();
    let restored = jacs_wasm::import_recovery(
        &serde_json::to_string(&exported.material).unwrap(),
        exported.code.to_lowercase(),
        identity["jacsId"].as_str().unwrap(),
        &wasm.get_public_key_base64().unwrap(),
        "pq2025",
    )
    .unwrap();
    assert_eq!(
        restored.export_agent().unwrap(),
        wasm.export_agent().unwrap()
    );
    assert!(
        core.verify(&serde_json::from_str(&restored.sign_message_json("{}").unwrap()).unwrap())
            .unwrap()
            .valid
    );
}
