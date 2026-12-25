//! What the bindings tell an owner to publish: the DNS record and the key document.

use jacs::key_resolution::public_key_document;
use jacs::simple::advanced::setup_instructions_for_agent;
use jacs_binding_core::{AgentWrapper, ErrorKind, well_known_key_document_json};
use serde_json::{Value, json};

fn without_timestamp(document: &str) -> Value {
    let mut document: Value = serde_json::from_str(document).unwrap();
    let fields = document.as_object_mut().unwrap();
    assert!(fields.remove("timestamp").is_some());
    document
}

#[test]
fn setup_instructions_come_from_the_shared_implementation() {
    let wrapper = AgentWrapper::new();
    let error = wrapper
        .get_setup_instructions("example.com", 3600)
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::AgentLoad);
    assert_eq!(
        error.message,
        "Agent not loaded or has no jacsId. Call load() first."
    );

    wrapper.ephemeral(Some("ed25519")).unwrap();
    let setup = wrapper.get_setup_instructions("example.com", 600).unwrap();
    let mut setup: Value = serde_json::from_str(&setup).unwrap();
    let agent = wrapper.inner_arc();
    let shared = setup_instructions_for_agent(&agent.lock().unwrap(), "example.com", 600).unwrap();
    let mut shared = serde_json::to_value(shared).unwrap();
    // Each call stamps the key document with the current time.
    for value in [&mut setup, &mut shared] {
        let document = without_timestamp(value["well_known_json"].as_str().unwrap());
        assert_eq!(document["algorithm"], "ring-Ed25519");
        value["well_known_json"] = json!(document);
    }
    assert_eq!(setup, shared);
}

/// The Rust tests of `jacs::key_resolution` give both forms to the resolver.
#[test]
fn the_well_known_document_is_the_key_document_with_a_pem_key() {
    let wrapper = AgentWrapper::new();
    let error = well_known_key_document_json(&wrapper).unwrap_err();
    assert_eq!(error.kind, ErrorKind::AgentLoad);

    for algorithm in ["pq2025", "mldsa87-ecdsa-p384-sha512", "ed25519"] {
        wrapper.ephemeral(Some(algorithm)).unwrap();
        let document = without_timestamp(&well_known_key_document_json(&wrapper).unwrap());
        let agent = wrapper.inner_arc();
        let expected = public_key_document(&agent.lock().unwrap()).unwrap();
        let mut expected = without_timestamp(&expected.to_string());
        expected["publicKey"] = json!(wrapper.get_public_key_pem().unwrap());
        assert_eq!(document, expected);
    }
}
