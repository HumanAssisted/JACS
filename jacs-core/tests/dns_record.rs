//! The DNS record builder against the vectors that JACS and haiai share. The file
//! lives outside this package; see `tests/fixtures/README.md` at the repository root.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use jacs_core::SigningAlgorithm;
use jacs_core::dns_record::agent_dns_record;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/fixtures/dns_record_vectors.json")).unwrap()
}

/// Every agent of the file. Its `valid_spki` list also has the SPKI form of each key.
fn agents(vectors: &Value) -> Vec<&Value> {
    ["valid", "valid_spki"]
        .into_iter()
        .flat_map(|name| {
            let agents = vectors[name].as_array().unwrap();
            assert!(!agents.is_empty(), "{name}");
            agents
        })
        .collect()
}

/// Agent ID, algorithm and raw key of a valid vector.
fn identity(valid: &Value) -> (&str, SigningAlgorithm, Vec<u8>) {
    let text = |field: &str| valid[field].as_str().unwrap();
    (
        text("agent_id"),
        SigningAlgorithm::from_wire_str(text("algorithm")).unwrap(),
        B64.decode(text("public_key_raw_base64")).unwrap(),
    )
}

#[test]
fn valid_vectors_are_built_byte_for_byte() {
    let vectors = vectors();
    for vector in agents(&vectors) {
        let (id, algorithm, key) = identity(vector);
        for domain in ["agent.example.com", "agent.example.com."] {
            let record = agent_dns_record(domain, id, algorithm, &key).unwrap();
            assert_eq!(record.name, vectors["record_name"]);
            assert_eq!(record.value, vector["txt_value"]);
        }
    }
}

#[test]
fn only_a_raw_key_of_the_stated_algorithm_is_accepted() {
    let vectors = vectors();
    for vector in agents(&vectors) {
        let (id, algorithm, key) = identity(vector);
        let pem = vector["public_key_pem"].as_str().unwrap().as_bytes();
        let der = vector["public_key_spki_der_base64"].as_str().unwrap_or("");
        let der = B64.decode(der).unwrap();
        let short = &key[..key.len() - 1];
        for wrong in [pem, &der, short, b"".as_slice()] {
            assert!(agent_dns_record("agent.example.com", id, algorithm, wrong).is_err());
        }
        for other in ["pq2025", "ed25519", "es256", "mldsa87-ecdsa-p384-sha512"] {
            let other = SigningAlgorithm::from_wire_str(other).unwrap();
            assert_eq!(
                agent_dns_record("agent.example.com", id, other, &key).is_ok(),
                other == algorithm
            );
        }
    }
}

#[test]
fn an_agent_id_cannot_change_the_record() {
    let vectors = vectors();
    let (id, algorithm, key) = identity(&vectors["valid"][0]);
    for wrong in [
        "",
        "agent",
        &id.to_uppercase(),
        &format!("{id}; uri=https://other.example"),
        &format!(" {id}"),
        &format!("{id}\n"),
    ] {
        assert!(
            agent_dns_record("agent.example.com", wrong, algorithm, &key).is_err(),
            "accepted {wrong:?}"
        );
    }
}

/// The native crate checks the same list against `validate_agent_domain`.
#[test]
fn a_domain_is_a_bare_dns_name() {
    let vectors = vectors();
    let (id, algorithm, key) = identity(&vectors["valid"][0]);
    let accepts = |domain: &str| agent_dns_record(domain, id, algorithm, &key).is_ok();
    // "_v1.agent.jacs." takes 15 of the 253 bytes that a name can have.
    let label = "a".repeat(63);
    let longest = [label.as_str(), &label, &label, &"a".repeat(46)].join(".");
    assert_eq!(longest.len(), 238);
    for domain in [
        "example.com",
        "agent.example.com.",
        "xn--bcher-kva.example",
        "localhost",
        &longest,
    ] {
        assert!(accepts(domain), "refused {domain}");
    }
    for domain in [
        "",
        ".",
        "https://example.com",
        "example.com/path",
        "example.com:443",
        "user@example.com",
        "127.0.0.1",
        "::1",
        "[::1]",
        "-bad.example",
        "bad-.example",
        "a..example",
        "example.com..",
        "_v1.agent.jacs.example.com",
        "example.com 3600 IN TXT",
        "example.com\n",
        "b\u{fc}cher.example",
        &format!("{label}a.example"),
        &format!("{longest}a"),
    ] {
        assert!(!accepts(domain), "accepted {domain:?}");
    }
}
