//! Tests for document signing and verification via binding-core.
//!
//! These validate the underlying APIs that jacs-mcp's jacs_sign_document
//! and jacs_verify_document tools delegate to.

use jacs_binding_core::AgentWrapper;
use serde_json::{Value, json};

fn create_ephemeral_wrapper() -> AgentWrapper {
    let wrapper = AgentWrapper::new();
    wrapper
        .ephemeral(Some("pq2025"))
        .expect("Failed to create ephemeral agent");
    wrapper
}

#[test]
fn supplied_bytes_verification_does_not_import_documents() {
    let wrapper = create_ephemeral_wrapper();
    let signed = wrapper.create_document(
        &json!({"jacsType": "document", "jacsLevel": "raw", "content": {"message": "independent storage"}}).to_string(),
        None, None, true, None, None,
    ).unwrap();
    wrapper
        .inner_arc()
        .lock()
        .unwrap()
        .set_storage(jacs::storage::MultiStorage::new("memory".to_string()).unwrap());
    assert!(wrapper.list_document_keys().unwrap().is_empty());
    assert!(wrapper.verify_document(&signed).unwrap());
    assert!(wrapper.verify_signature(&signed, None).unwrap());
    assert!(wrapper.list_document_keys().unwrap().is_empty());
}

#[test]
fn test_sign_document_and_verify_valid() {
    let wrapper = create_ephemeral_wrapper();

    let content = json!({
        "jacsType": "document",
        "jacsLevel": "raw",
        "content": {"hello": "world"}
    });

    // Sign (create_document with no_save=true)
    let signed = wrapper
        .create_document(&content.to_string(), None, None, true, None, None)
        .expect("create_document should succeed");

    assert!(!signed.is_empty(), "signed document should not be empty");

    // Parse to confirm it's valid JSON with JACS fields
    let parsed: Value = serde_json::from_str(&signed).expect("signed doc should be valid JSON");
    assert!(
        parsed.get("id").is_some() || parsed.get("jacsId").is_some(),
        "signed doc should have an id field"
    );

    // Verify using verify_signature (self-signed ephemeral agent)
    let valid = wrapper
        .verify_signature(&signed, None)
        .expect("verify_signature should succeed");
    assert!(valid, "document should verify as valid");
}

#[test]
fn test_verify_document_invalid_garbage() {
    let wrapper = create_ephemeral_wrapper();

    // Garbage string should fail verification
    let result = wrapper.verify_document("not-a-valid-jacs-document");
    assert!(result.is_err(), "garbage input should return an error");
}

#[test]
fn test_verify_document_tampered() {
    let wrapper = create_ephemeral_wrapper();

    let content = json!({
        "jacsType": "document",
        "jacsLevel": "raw",
        "content": {"data": "original"}
    });

    let signed = wrapper
        .create_document(&content.to_string(), None, None, true, None, None)
        .expect("create_document should succeed");

    // Tamper with the signed document by modifying the signed payload.
    let mut parsed: Value = serde_json::from_str(&signed).unwrap();
    let content_obj = parsed
        .get_mut("content")
        .expect("signed document should contain a top-level content field");
    *content_obj = json!({"data": "tampered"});
    let tampered = serde_json::to_string(&parsed).unwrap();

    // Tampered document should fail hash verification
    let result = wrapper.verify_document(&tampered);
    assert!(
        result.is_err(),
        "tampered document should fail verification"
    );
}

#[test]
fn test_sign_batch_returns_signatures_for_each_message() {
    let wrapper = create_ephemeral_wrapper();

    let messages = vec![
        "message one".to_string(),
        "message two".to_string(),
        "message three".to_string(),
    ];
    let signatures = wrapper
        .sign_batch(messages.clone())
        .expect("sign_batch should succeed");

    assert_eq!(
        signatures.len(),
        messages.len(),
        "should return one signature per message"
    );
    for (i, sig) in signatures.iter().enumerate() {
        assert!(!sig.is_empty(), "signature {} should not be empty", i);
    }

    // Each signature should be unique (different messages -> different sigs)
    let unique: std::collections::HashSet<&String> = signatures.iter().collect();
    assert_eq!(
        unique.len(),
        signatures.len(),
        "all signatures should be distinct"
    );
}

#[test]
fn test_sign_batch_empty_input() {
    let wrapper = create_ephemeral_wrapper();
    let signatures = wrapper
        .sign_batch(vec![])
        .expect("sign_batch with empty input should succeed");
    assert!(
        signatures.is_empty(),
        "empty input should return empty output"
    );
}

#[test]
fn test_sign_document_roundtrip() {
    let wrapper = create_ephemeral_wrapper();

    let content = json!({
        "jacsType": "document",
        "jacsLevel": "raw",
        "content": {"task": "test roundtrip", "value": 42}
    });

    // Sign
    let signed = wrapper
        .create_document(&content.to_string(), None, None, true, None, None)
        .expect("create_document should succeed");

    // Verify via verify_signature (self-signed)
    let valid = wrapper
        .verify_signature(&signed, None)
        .expect("verify_signature should succeed");
    assert!(valid, "roundtrip: signed document should verify");
}

/// The Node, Python and Go helpers are checked against the same cases.
#[test]
fn unsigned_sections_follow_the_shared_cases() {
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("fixtures/unsigned_sections.json")).unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let mut sections = jacs_binding_core::unsigned_sections(&case["document"].to_string());
        sections.sort();
        assert_eq!(serde_json::json!(sections), case["sections"], "{case}");
    }
}

/// The same signed document with other values in its agreement, which its signature does not cover.
fn with_agreement(document: &str, agreement: Value) -> String {
    let mut document: Value = serde_json::from_str(document).expect("JSON");
    document["jacsAgreement"] = agreement;
    document["jacsSha256"] = jacs_core::document_hash_v1(&document).expect("hash").into();
    document.to_string()
}

#[test]
fn calls_use_the_given_document_although_a_copy_with_another_agreement_is_stored() {
    use jacs::agent::{document::DocumentTraits, loaders::FileLoader};

    let wrapper = create_ephemeral_wrapper();
    let agent = wrapper.inner_arc();
    let forget = |document: &str| {
        let document: Value = serde_json::from_str(document).expect("JSON");
        let part = |name: &str| document[name].as_str().expect("header field").to_string();
        let key = format!("{}:{}", part("jacsId"), part("jacsVersion"));
        let mut agent = agent.lock().expect("agent");
        agent.remove_document(&key).expect("remove");
        key
    };
    let agreement = |context: &str| json!({"agentIDs": ["someone"], "signatures": [], "question": "", "context": context});
    let content = json!({"jacsType": "artifact", "jacsLevel": "artifact", "content": "genuine"});
    let genuine = wrapper
        .create_document(&content.to_string(), None, None, true, None, None)
        .expect("document");
    let key = forget(&genuine);
    let edited = with_agreement(&genuine, agreement("added"));
    wrapper
        .save_signed_document(&edited, None, None, None)
        .expect("store the edited copy");

    let agents = vec!["someone else".to_string()];
    let created = wrapper
        .create_agreement(&genuine, agents, None, None, None)
        .expect("create an agreement on the genuine document");
    let stored = wrapper.get_document_by_id(&key).expect("stored document");
    assert_eq!(
        serde_json::from_str::<Value>(&stored).expect("JSON"),
        serde_json::from_str::<Value>(&genuine).expect("JSON"),
        "the document without the added section is stored"
    );

    // For an agreement, nothing tells which copy is genuine. The first one stays stored.
    let key = forget(&created);
    let edited = with_agreement(&created, agreement("edited"));
    wrapper
        .save_signed_document(&edited, None, None, None)
        .expect("store the edited copy");
    let saved_key = wrapper
        .save_signed_document(&created, Some("given.json".to_string()), None, None)
        .expect("save the genuine agreement");
    assert_eq!(saved_key, key);
    let saved = {
        let agent = agent.lock().expect("agent");
        let path = agent.make_data_directory_path("given.json").expect("path");
        agent.storage_ref().get_file(&path, None).expect("file")
    };
    let saved: Value = serde_json::from_slice(&saved).expect("JSON");
    assert_eq!(saved["jacsAgreement"]["agentIDs"], json!(["someone else"]));
    let signed = wrapper.sign_agreement(&created, None).expect("sign");
    let signed: Value = serde_json::from_str(&signed).expect("JSON");
    assert_eq!(signed["jacsAgreement"]["context"], "");
}

#[test]
fn an_agreement_that_not_all_have_signed_is_found_by_its_id_after_its_check() {
    let content = json!({"jacsType": "artifact", "jacsLevel": "artifact", "content": "genuine"});
    let owner = create_ephemeral_wrapper();
    let document = owner
        .create_document(&content.to_string(), None, None, true, None, None)
        .expect("document");
    let agents = vec!["someone else".to_string()];
    let agreement = owner
        .create_agreement(&document, agents, None, None, None)
        .expect("agreement");
    let value: Value = serde_json::from_str(&agreement).expect("JSON");
    let part = |name: &str| value[name].as_str().expect("header field").to_string();
    let key = format!("{}:{}", part("jacsId"), part("jacsVersion"));

    let receiver = create_ephemeral_wrapper();
    receiver
        .check_agreement(&agreement, None)
        .expect_err("not all have signed");
    let found = receiver.get_document_by_id(&key).expect("found by its ID");
    assert_eq!(serde_json::from_str::<Value>(&found).expect("JSON"), value);
}
