//! `jacs-compat attest verify` answers about the file it is given.

use assert_cmd::Command;
use jacs::agent::document::DocumentTraits;
use predicates::prelude::*;
use tempfile::TempDir;

fn cmd(dir: &TempDir) -> Command {
    let mut command = Command::cargo_bin("jacs-compat").expect("jacs binary should exist");
    command
        .env("JACS_PRIVATE_KEY_PASSWORD", "TestP@ss123!#")
        .current_dir(dir.path());
    command
}

#[test]
fn attest_verify_checks_the_file_and_not_the_stored_attestation() {
    let dir = TempDir::new().expect("temp dir");
    cmd(&dir)
        .args([
            "quickstart",
            "--name",
            "attest-test",
            "--domain",
            "example.test",
        ])
        .args(["--algorithm", "ed25519"])
        .assert()
        .success();
    cmd(&dir)
        .args(["attest", "create", "--subject-type", "artifact"])
        .args(["--subject-id", "report", "--subject-digest", "abc123"])
        .args(["--claims", r#"[{"name":"reviewed","value":false}]"#])
        .args(["-o", "attestation.json"])
        .assert()
        .success();

    let path = dir.path().join("attestation.json");
    let genuine = std::fs::read_to_string(&path).expect("read attestation");
    let mut altered: serde_json::Value = serde_json::from_str(&genuine).expect("JSON");
    altered["attestation"]["claims"][0]["value"] = true.into();
    // The checksum needs no key.
    let anybody = jacs::agent::Agent::ephemeral("ring-Ed25519").expect("in-memory agent");
    altered["jacsSha256"] = anybody.hash_doc(&altered).expect("hash").into();
    std::fs::write(dir.path().join("altered.json"), altered.to_string()).expect("write");

    for extra in [&[][..], &["--full"][..]] {
        cmd(&dir)
            .args(["attest", "verify", "attestation.json"])
            .args(extra)
            .assert()
            .success()
            .stdout(predicate::str::contains("Status:    VALID"));
        cmd(&dir)
            .args(["attest", "verify", "altered.json"])
            .args(extra)
            .assert()
            .failure()
            .stdout(predicate::str::contains("Status:    INVALID"));
    }
}
