use jacs::crypt::hash::{hash_public_key, hash_string};

mod utils;

use utils::fixture_path;

const EXPECTED_RAW_HASH_WITH_TRAILING_NEWLINE: &str =
    "121f7692ddecc38d90b0782109aa197ce8f77d7e50339bb84a3af410ea52b65b";
const EXPECTED_NORMALIZED_PUBLIC_KEY_HASH: &str =
    "d7c385dec55a072476b6331058ea96efd1e13eac20fa637b62f2de2522fcab6f";

#[test]
fn hash_string_matches_fixture_golden_value() {
    let public_key_with_newline =
        std::fs::read_to_string(fixture_path("public_key_with_newline.pem")).unwrap();
    let expected_hash =
        std::fs::read_to_string(fixture_path("public_key_expected_hash.txt")).unwrap();

    assert_eq!(
        hash_string(&public_key_with_newline),
        expected_hash.trim(),
        "hash_string() should remain byte-for-byte stable for the fixture input",
    );
    assert_eq!(
        expected_hash.trim(),
        EXPECTED_RAW_HASH_WITH_TRAILING_NEWLINE
    );
}

#[test]
fn hash_public_key_normalizes_equivalent_pem_encodings() {
    let public_key_with_newline =
        std::fs::read_to_string(fixture_path("public_key_with_newline.pem")).unwrap();
    let public_key_no_newline =
        std::fs::read_to_string(fixture_path("public_key_no_newline.pem")).unwrap();

    assert_eq!(
        hash_public_key(public_key_with_newline.as_bytes()),
        EXPECTED_NORMALIZED_PUBLIC_KEY_HASH,
    );
    assert_eq!(
        hash_public_key(public_key_no_newline.as_bytes()),
        EXPECTED_NORMALIZED_PUBLIC_KEY_HASH,
    );
    assert_eq!(
        hash_public_key(public_key_with_newline.as_bytes()),
        hash_public_key(public_key_no_newline.as_bytes()),
        "hash_public_key() should ignore trailing newline differences",
    );
    assert_ne!(
        hash_string(&public_key_with_newline),
        hash_public_key(public_key_with_newline.as_bytes()),
        "raw hashing and public-key hashing should stay intentionally distinct",
    );
}

#[test]
fn modified_agent_fixture_has_valid_ed25519_signature_and_hash() {
    let document: serde_json::Value = serde_json::from_str(include_str!(
        "fixtures/raw/modified-agent-for-updating.json"
    ))
    .expect("parse modified-agent-for-updating.json");
    let public_key = include_bytes!("fixtures/keys/agent-ed25519.public.pem");
    assert_eq!(
        document["jacsSignature"]["publicKeyHash"].as_str(),
        Some(hash_public_key(public_key).as_str()),
        "fixture publicKeyHash must match committed agent-ed25519.public.pem"
    );
    let fields: Vec<String> =
        serde_json::from_value(document["jacsSignature"]["fields"].clone()).unwrap();
    let payload = jacs_core::verify::build_signature_content_v2(
        &document,
        &fields,
        "jacsSignature",
        &document["jacsSignature"],
    )
    .expect("canonical v2 signing payload");
    let signature = document["jacsSignature"]["signature"]
        .as_str()
        .expect("signature string");
    let expected_hash = jacs_core::document_hash_v1(&document).expect("document hash");
    assert_eq!(
        document["jacsSha256"].as_str(),
        Some(expected_hash.as_str()),
        "fixture jacsSha256 must match document_hash_v1"
    );
    jacs::crypt::verify_string_with_algorithm(
        public_key.to_vec(),
        &payload,
        signature,
        "ring-Ed25519",
    )
    .expect("fixture Ed25519 signature must verify cryptographically");
}
