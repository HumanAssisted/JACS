use jacs::agent::Agent;
use jacs::agent::document::DocumentTraits;
use jacs::agent::payloads::PayloadTraits;
use jacs::error::JacsError;
use jacs::replay::{ReplayStore, ReplayStoreScope, install_replay_store};
use serde_json::{Value, json};
use serial_test::serial;
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod utils;
use utils::load_test_agent_one_ed25519;

struct EnvVarGuard {
    key: &'static str,
    previous: Option<String>,
}

impl EnvVarGuard {
    fn set(key: &'static str, value: &str) -> Self {
        let previous = std::env::var(key).ok();
        // SAFETY: this test module is serial; env mutation is isolated.
        unsafe {
            std::env::set_var(key, value);
        }
        Self { key, previous }
    }

    fn unset(key: &'static str) -> Self {
        let previous = std::env::var(key).ok();
        // SAFETY: this test module is serial; env mutation is isolated.
        unsafe {
            std::env::remove_var(key);
        }
        Self { key, previous }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        // SAFETY: this test module is serial; env mutation is isolated.
        unsafe {
            if let Some(value) = &self.previous {
                std::env::set_var(self.key, value);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }
}

#[test]
#[serial]
fn verify_payload_default_window_allows_recent_message() {
    let _guard = EnvVarGuard::unset("JACS_PAYLOAD_MAX_REPLAY_SECONDS");
    let mut agent = load_test_agent_one_ed25519();
    let signed = agent
        .sign_payload(json!({ "test": "default-window" }))
        .expect("payload signing should succeed");

    std::thread::sleep(Duration::from_secs(2));

    let payload = agent
        .verify_payload(signed, None)
        .expect("default 5-minute replay window should accept a 2-second-old payload");
    assert_eq!(payload["test"], "default-window");
}

#[test]
#[serial]
fn verify_payload_env_override_can_be_strict() {
    let _guard = EnvVarGuard::set("JACS_PAYLOAD_MAX_REPLAY_SECONDS", "1");
    let mut agent = load_test_agent_one_ed25519();
    let signed = agent
        .sign_payload(json!({ "test": "strict-env-window" }))
        .expect("payload signing should succeed");

    std::thread::sleep(Duration::from_secs(2));

    let err = agent
        .verify_payload(signed, None)
        .expect_err("strict 1-second env replay window should reject old payload");
    assert!(
        matches!(err, jacs::error::JacsError::ValidationError(_))
            && err.to_string().contains("too old"),
        "unexpected error: {}",
        err
    );
}

#[test]
#[serial]
fn verify_payload_explicit_argument_overrides_env_window() {
    let _guard = EnvVarGuard::set("JACS_PAYLOAD_MAX_REPLAY_SECONDS", "1");
    let mut agent = load_test_agent_one_ed25519();
    let signed = agent
        .sign_payload(json!({ "test": "explicit-override" }))
        .expect("payload signing should succeed");

    std::thread::sleep(Duration::from_secs(2));

    let payload = agent
        .verify_payload(signed, Some(300))
        .expect("explicit replay window should override strict env setting");
    assert_eq!(payload["test"], "explicit-override");
}

#[test]
#[serial]
fn verify_payload_replay_nonce_retention_tracks_payload_window() {
    let _guard_payload = EnvVarGuard::set("JACS_PAYLOAD_MAX_REPLAY_SECONDS", "5");
    let _guard_iat = EnvVarGuard::set("JACS_MAX_IAT_SKEW_SECONDS", "1");
    let mut agent = load_test_agent_one_ed25519();
    let signed = agent
        .sign_payload(json!({ "test": "replay-window-alignment" }))
        .expect("payload signing should succeed");

    agent
        .verify_payload(signed.clone(), None)
        .expect("first verification should succeed");

    std::thread::sleep(Duration::from_secs(2));

    let err = agent
        .verify_payload(signed, None)
        .expect_err("replay nonce should remain blocked for the full payload window");
    assert!(
        err.to_string().contains("Replay attack detected"),
        "unexpected error: {}",
        err
    );
}

/// Change a signed message the way someone without the signing key can: new
/// content, a fresh nonce and a recomputed document hash, which has no key.
fn alter_without_key(agent: &Agent, signed: &str, payload: Value) -> String {
    let mut value: Value = serde_json::from_str(signed).expect("signed payload is JSON");
    value["jacs_payload"] = payload;
    value["jacsSignature"]["jti"] = json!("7d0f8a52-5d0c-4a52-9f43-3a4c8a1f9b10");
    value["jacsSha256"] = json!(agent.hash_doc(&value).expect("recompute document hash"));
    value.to_string()
}

#[test]
#[serial]
fn verify_payload_rejects_an_altered_copy_of_an_accepted_message() {
    let _guard = EnvVarGuard::unset("JACS_PAYLOAD_MAX_REPLAY_SECONDS");
    let mut agent = load_test_agent_one_ed25519();
    let signed = agent
        .sign_payload(json!({ "amount": 1 }))
        .expect("payload signing should succeed");
    let altered = alter_without_key(&agent, &signed, json!({ "amount": 1_000_000 }));

    let accepted = agent
        .verify_payload(signed, None)
        .expect("the genuine message should verify");
    assert_eq!(accepted["amount"], 1);
    assert!(
        agent.verify_payload(altered, None).is_err(),
        "an altered copy must not verify against the stored genuine message"
    );
}

#[test]
#[serial]
fn verify_payload_does_not_let_a_rejected_copy_block_the_genuine_message() {
    let _guard = EnvVarGuard::unset("JACS_PAYLOAD_MAX_REPLAY_SECONDS");
    let mut agent = load_test_agent_one_ed25519();
    let signed = agent
        .sign_payload(json!({ "amount": 1 }))
        .expect("payload signing should succeed");
    let altered = alter_without_key(&agent, &signed, json!({ "amount": 1_000_000 }));

    assert!(agent.verify_payload(altered, None).is_err());
    let accepted = agent
        .verify_payload(signed, None)
        .expect("a rejected copy must not be stored in place of the genuine message");
    assert_eq!(accepted["amount"], 1);
}

#[test]
#[serial]
fn long_non_ascii_header_values_are_rejected_without_a_panic() {
    let mut agent = load_test_agent_one_ed25519();
    let signed = agent
        .sign_payload(json!({ "amount": 1 }))
        .expect("payload signing should succeed");
    let (reader, _) =
        jacs::simple::SimpleAgent::ephemeral(Some("ed25519")).expect("in-memory agent");
    // Move a two-byte character across every possible cut position.
    for ascii_prefix in 0..4 {
        let mut value: Value = serde_json::from_str(&signed).expect("signed payload is JSON");
        value["jacsLevel"] = json!("a".repeat(ascii_prefix) + &"\u{e9}".repeat(60));
        assert!(agent.verify_payload(value.to_string(), None).is_err());
        let not_json = "a".repeat(ascii_prefix) + &"\u{e9}".repeat(60);
        assert!(reader.verify(&not_json).is_err());
    }
}

#[test]
#[serial]
fn long_non_ascii_file_hashes_are_rejected_without_a_panic() {
    let mut agent = load_test_agent_one_ed25519();
    let signed = agent
        .create_document_and_load(r#"{"amount":1}"#, None, None)
        .expect("document signing should succeed");
    let (reader, _) =
        jacs::simple::SimpleAgent::ephemeral(Some("ed25519")).expect("in-memory agent");
    for ascii_prefix in 0..4 {
        let mut value = signed.value.clone();
        value["jacsFiles"] = json!([{
            "mimetype": "text/plain",
            "path": "report.txt",
            "embed": true,
            "contents": "",
            "sha256": "a".repeat(ascii_prefix) + &"\u{20ac}".repeat(30),
        }]);
        value["jacsSha256"] = json!(agent.hash_doc(&value).expect("recompute document hash"));
        let result = reader
            .verify(&value.to_string())
            .expect("a wrong file hash is a verification result");
        assert!(!result.valid);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.contains("Hash mismatch")),
            "unexpected errors: {:?}",
            result.errors
        );
    }
}

/// Remembers which signer and key JACS gives to a replay store.
#[derive(Default)]
struct RecordingReplayStore(Mutex<Vec<(String, String)>>);

impl ReplayStore for RecordingReplayStore {
    fn consume(&self, _key: &str, _ttl: Duration) -> Result<bool, JacsError> {
        panic!("the store must hear who signed the message")
    }

    fn consume_for_signer(
        &self,
        signer: &str,
        key: &str,
        _ttl: Duration,
    ) -> Result<bool, JacsError> {
        let mut calls = self.0.lock().expect("recorded calls");
        calls.push((signer.to_string(), key.to_string()));
        Ok(true)
    }

    fn name(&self) -> &'static str {
        "recording-payload-test"
    }

    fn scope(&self) -> ReplayStoreScope {
        ReplayStoreScope::Shared
    }
}

#[test]
#[serial]
fn verify_payload_counts_a_message_for_the_key_that_signed_it() {
    let _guard = EnvVarGuard::unset("JACS_PAYLOAD_MAX_REPLAY_SECONDS");
    let mut agent = load_test_agent_one_ed25519();
    let signed = agent
        .sign_payload(json!({ "test": "signer" }))
        .expect("payload signing should succeed");
    let signature = serde_json::from_str::<Value>(&signed).expect("JSON")["jacsSignature"].clone();

    let store = Arc::new(RecordingReplayStore::default());
    let previous = install_replay_store(store.clone()).expect("install replay store");
    let result = agent.verify_payload(signed, None);
    install_replay_store(previous).expect("restore replay store");
    result.expect("the genuine message should verify");

    let calls = store.0.lock().expect("recorded calls");
    let [(signer, key)] = calls.as_slice() else {
        panic!("one message, one nonce: {calls:?}");
    };
    assert_eq!(signature["publicKeyHash"], signer.as_str());
    // The key that decides what a replay is has the same form as before.
    let field = |name: &str| signature[name].as_str().expect("signature field");
    let scope = format!("{}:{}", field("agentID"), field("agentVersion"));
    let expected = format!("jacs-replay-v1:{}:{scope}:{}", scope.len(), field("jti"));
    assert_eq!(*key, expected);
}
