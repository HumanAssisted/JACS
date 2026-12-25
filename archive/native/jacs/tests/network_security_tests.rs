//! Security-focused tests for network endpoint policy.

use jacs::dns::bootstrap::verify_registry_registration_sync;
use serial_test::serial;
use std::io::{Read, Write};

const TEST_AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

#[test]
#[serial]
fn verify_registry_registration_rejects_non_https_api_url() {
    // SAFETY: serial test; env var mutation is isolated for this test.
    unsafe {
        std::env::set_var("JACS_REGISTRY_URL", "ftp://example.com");
    }

    let result = verify_registry_registration_sync(TEST_AGENT_ID, "deadbeef");

    // SAFETY: serial test cleanup.
    unsafe {
        std::env::remove_var("JACS_REGISTRY_URL");
    }

    assert!(result.is_err(), "non-HTTPS URL must be rejected");
    let err = result.expect_err("expected policy error");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("must use HTTPS"),
        "unexpected error message: {}",
        err_msg
    );
}

#[test]
#[serial]
fn verify_registry_registration_allows_localhost_http_for_testing() {
    // SAFETY: serial test; env var mutation is isolated for this test.
    unsafe {
        std::env::set_var("JACS_REGISTRY_URL", "http://localhost:1");
    }

    let result = verify_registry_registration_sync(TEST_AGENT_ID, "deadbeef");

    // SAFETY: serial test cleanup.
    unsafe {
        std::env::remove_var("JACS_REGISTRY_URL");
    }

    // localhost over HTTP is allowed for tests/dev, so failure should be network-related,
    // not a scheme policy failure.
    assert!(
        result.is_err(),
        "localhost test URL should still fail without a server"
    );
    let err = result.expect_err("expected connection error");
    let err_msg = err.to_string();
    assert!(
        !err_msg.contains("must use HTTPS"),
        "localhost HTTP should be allowed, got: {}",
        err_msg
    );
}

#[test]
#[serial]
fn verify_registry_registration_reports_a_non_ascii_key_hash_without_a_panic() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind registry");
    let url = format!(
        "http://{}",
        listener.local_addr().expect("registry address")
    );
    // Three-byte characters put the cut of the shortened hash inside a character.
    let hash = "\u{20ac}".repeat(20);
    let body = serde_json::json!({ "verified": true, "public_key_hash": hash }).to_string();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("registry request");
        let _ = stream.read(&mut [0_u8; 4096]);
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
    });

    // SAFETY: serial test; env var mutation is isolated for this test.
    unsafe {
        std::env::set_var("JACS_REGISTRY_URL", &url);
        std::env::set_var("JACS_ALLOW_REGISTRY", "true");
    }

    let result = verify_registry_registration_sync(TEST_AGENT_ID, "deadbeef");

    // SAFETY: serial test cleanup.
    unsafe {
        std::env::remove_var("JACS_REGISTRY_URL");
        std::env::remove_var("JACS_ALLOW_REGISTRY");
    }

    server.join().expect("registry server");
    let error = result.expect_err("a different key hash must be rejected");
    assert!(
        error.to_string().contains("Public key mismatch"),
        "unexpected error: {error}"
    );
}
