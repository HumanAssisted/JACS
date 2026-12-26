//! What the bindings tell an owner to publish: the DNS record and the key document.

use jacs::dns::bootstrap::{parse_agent_txt, record_matches_public_key};
use jacs::key_resolution::public_key_document;
use jacs::simple::advanced::setup_instructions_for_agent;
use jacs_binding_core::{
    AgentWrapper, ErrorKind, SimpleAgentWrapper, create_agent_programmatic,
    simple_setup_instructions_json, simple_well_known_key_document_json,
    well_known_key_document_json,
};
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

    let error = wrapper
        .get_setup_instructions("https://example.com", 600)
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::InvalidArgument);
    assert!(
        error.message.contains("bare DNS hostname such as"),
        "{}",
        error.message
    );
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

/// Python's ephemeral agents are `SimpleAgentWrapper`s.
#[test]
fn a_simple_agent_gives_the_same_record_and_document() {
    for algorithm in ["pq2025", "mldsa87-ecdsa-p384-sha512", "ed25519"] {
        let (simple, _) = SimpleAgentWrapper::ephemeral(Some(algorithm)).unwrap();
        let setup = simple_setup_instructions_json(&simple, "example.com", 600).unwrap();
        let setup: Value = serde_json::from_str(&setup).unwrap();
        let record = parse_agent_txt(setup["dns_record_value"].as_str().unwrap()).unwrap();
        let document = simple_well_known_key_document_json(&simple).unwrap();
        let document = without_timestamp(&document);
        assert_eq!(document["agentId"], record.jacs_agent_id);
        assert_eq!(document["publicKey"], simple.get_public_key_pem().unwrap());
        let key = document["publicKey"].as_str().unwrap();
        assert!(record_matches_public_key(&record, key.as_bytes()));
        let published = without_timestamp(setup["well_known_json"].as_str().unwrap());
        for field in ["agentId", "agentVersion", "algorithm", "publicKeyHash"] {
            assert_eq!(document[field], published[field], "{field}");
        }

        let error = simple_setup_instructions_json(&simple, "https://example.com", 600);
        assert_eq!(error.unwrap_err().kind, ErrorKind::InvalidArgument);
    }
}

/// The zone-file line does not belong in the value field of a DNS provider.
#[test]
fn creation_gives_the_record_name_and_the_bare_value() {
    let directory = tempfile::TempDir::new().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let path = |name: &str| root.join(name).to_str().unwrap().to_string();
    let (domain, password) = ("agent.example.com", "TestP@ss123!#");
    let first = create_agent_programmatic(
        "dns-first",
        password,
        Some("ed25519"),
        Some(&path("first_data")),
        Some(&path("first_keys")),
        Some(&path("first.config.json")),
        None,
        None,
        Some(domain),
        None,
    )
    .unwrap();
    let params = json!({
        "name": "dns-second",
        "password": password,
        "data_directory": path("second_data"),
        "key_directory": path("second_keys"),
        "config_path": path("second.config.json"),
        "domain": domain,
    });
    let (_, second) = SimpleAgentWrapper::create_with_params(&params.to_string()).unwrap();
    for info in [first, second] {
        let info: Value = serde_json::from_str(&info).unwrap();
        let text = |field: &str| info[field].as_str().unwrap();
        let value = text("dns_record_value");
        assert_eq!(text("dns_record_name"), "_v1.agent.jacs.agent.example.com");
        assert_eq!(
            text("dns_record"),
            format!("_v1.agent.jacs.agent.example.com. 3600 IN TXT \"{value}\"")
        );
        let record = parse_agent_txt(value).unwrap();
        assert_eq!(record.jacs_agent_id, text("agent_id"));
        let key = std::fs::read(text("public_key_path")).unwrap();
        assert!(record_matches_public_key(&record, &key));
    }

    // The domain of an agent may also be an origin or an address. The record is that of
    // the DNS name in it, if there is one.
    for (number, domain, name) in [
        (
            3,
            "https://agent.example.com",
            "_v1.agent.jacs.agent.example.com",
        ),
        (4, "agent.example.com.", "_v1.agent.jacs.agent.example.com"),
        (5, "https://127.0.0.1:8443", ""),
    ] {
        let params = json!({
            "name": "dns-other",
            "password": password,
            "data_directory": path(&format!("data_{number}")),
            "key_directory": path(&format!("keys_{number}")),
            "config_path": path(&format!("{number}.config.json")),
            "domain": domain,
        });
        let (_, info) = SimpleAgentWrapper::create_with_params(&params.to_string()).unwrap();
        let info: Value = serde_json::from_str(&info).unwrap();
        assert_eq!(info["dns_record_name"], name, "{domain}");
        assert_eq!(info["dns_record"] == "", name.is_empty(), "{domain}");
        assert_eq!(info["domain"], domain);
    }

    // Without a domain there is no record.
    let (_, info) = SimpleAgentWrapper::ephemeral(Some("ed25519")).unwrap();
    let info: Value = serde_json::from_str(&info).unwrap();
    for field in ["dns_record", "dns_record_name", "dns_record_value"] {
        assert_eq!(info[field], "", "{field}");
    }
}
