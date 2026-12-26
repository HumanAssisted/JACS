use assert_cmd::Command;
use jacs::crypt::hash::hash_public_key;
use jacs::keystore::RotationJournal;
use predicates::prelude::*;
use serial_test::serial;
use tempfile::TempDir;

const TEST_PASSWORD: &str = "CliConfigPaths!2026";

fn temp_root() -> TempDir {
    tempfile::Builder::new()
        .prefix("jacs-cli-config-paths-")
        .tempdir_in(
            std::env::temp_dir()
                .canonicalize()
                .expect("canonical temp dir"),
        )
        .expect("temp root")
}

fn cmd() -> Command {
    let mut command = Command::cargo_bin("jacs-compat").expect("jacs binary should exist");
    command.env("JACS_PRIVATE_KEY_PASSWORD", TEST_PASSWORD);
    command.env_remove("JACS_ALLOW_UNSIGNED_AGENT_CONFIG");
    command
}

fn bootstrap_project(root: &TempDir) -> std::path::PathBuf {
    let project = root.path().join("project");
    std::fs::create_dir(&project).expect("create nested project");
    cmd()
        .current_dir(&project)
        .args([
            "quickstart",
            "--name",
            "config-path-test",
            "--domain",
            "example.test",
            "--algorithm",
            "pq2025",
        ])
        .assert()
        .success();
    project
}

#[test]
#[serial]
fn keys_list_resolves_relative_key_directory_from_config_location() {
    let root = temp_root();
    let project = bootstrap_project(&root);

    cmd()
        .current_dir(root.path())
        .args(["agent", "keys-list", "--config", "project/jacs.config.json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Active:"))
        .stdout(predicate::str::contains("jacs.public.pem"))
        .stdout(predicate::str::contains("no public key found").not());

    assert!(project.join("jacs_keys/jacs.public.pem").is_file());
}

#[test]
#[serial]
fn repair_resolves_relative_journal_from_config_location() {
    let root = temp_root();
    let project = bootstrap_project(&root);
    let config_path = project.join("jacs.config.json");
    let key_dir = project.join("jacs_keys");

    let stale_config = std::fs::read_to_string(&config_path).expect("read initial config");
    let stale_value: serde_json::Value =
        serde_json::from_str(&stale_config).expect("parse initial config");
    let lookup = stale_value["jacs_agent_id_and_version"]
        .as_str()
        .expect("signed config lookup");
    let (agent_id, old_version) = lookup.split_once(':').expect("agent ID and version");
    let old_public_key =
        std::fs::read(key_dir.join("jacs.public.pem")).expect("read old public key");
    let old_key_hash = hash_public_key(&old_public_key);

    cmd()
        .current_dir(&project)
        .args(["agent", "rotate-keys"])
        .assert()
        .success();

    std::fs::write(&config_path, stale_config).expect("restore stale signed config");
    let mut journal = RotationJournal::create(
        key_dir.to_str().expect("UTF-8 key directory"),
        agent_id,
        old_version,
        &old_key_hash,
        "pq2025",
        config_path.to_str().expect("UTF-8 config path"),
    )
    .expect("create recovery journal");
    journal
        .advance("agent_saved")
        .expect("model crash after rotated agent save");

    cmd()
        .current_dir(root.path())
        .args(["agent", "repair", "--config", "project/jacs.config.json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Config repaired successfully"));

    assert!(
        !std::path::Path::new(&RotationJournal::journal_path(
            key_dir.to_str().expect("UTF-8 key directory")
        ))
        .exists(),
        "repair should remove the config-relative journal"
    );
}

/// Without a local configuration, `JACS_CONFIG` names the agent for commands
/// that check something in the same way as for commands that sign.
#[test]
#[serial]
fn commands_without_a_config_option_use_the_agent_that_jacs_config_names() {
    let root = temp_root();
    let project = bootstrap_project(&root);
    let config = std::fs::read_to_string(project.join("jacs.config.json")).expect("read config");
    let config: serde_json::Value = serde_json::from_str(&config).expect("config JSON");
    let agent = config["jacs_agent_id_and_version"].as_str().expect("agent");
    let elsewhere = root.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).expect("create folder");
    std::fs::write(elsewhere.join("note.md"), "Reviewed.\n").expect("write note");

    let claims = r#"[{"name":"reviewed","value":true}]"#;
    let subject = "--subject-type artifact --subject-id note --subject-digest abc";
    for (command, extra, expected) in [
        ("config read", None, agent),
        ("agent keys-list", None, "Active:"),
        ("agent export-jwks", None, "\"keys\""),
        ("agent repair", None, ""),
        ("sign-text note.md", None, ""),
        ("verify-text note.md --json", None, "\"valid\": true"),
        (
            &format!("attest create {subject} -o note.json --claims"),
            Some(claims),
            "",
        ),
        ("attest verify note.json", None, "Status:    VALID"),
        ("verify note.json", None, "Status:    VALID"),
    ] {
        cmd()
            .current_dir(&elsewhere)
            .env("JACS_CONFIG", "../project/jacs.config.json")
            .args(command.split(' ').chain(extra))
            .assert()
            .success()
            .stdout(predicate::str::contains(expected))
            .stderr(predicate::str::contains("temporary").not());
    }

    // A local configuration goes first, with a warning about the other one.
    for command in ["verify-text ../elsewhere/note.md", "config read"] {
        cmd()
            .current_dir(&project)
            .env("JACS_CONFIG", "missing.json")
            .args(command.split(' '))
            .assert()
            .success()
            .stderr(predicate::str::contains("JACS_CONFIG=missing.json"));
    }
}

/// Checking a signature needs no key of its own, so it goes on without the
/// configured agent. It says so, because that agent's own key is then unknown.
#[test]
#[serial]
fn verifying_goes_on_with_a_warning_if_the_configured_agent_cannot_be_loaded() {
    let root = temp_root();
    let project = bootstrap_project(&root);
    let note = root.path().join("note.md");
    std::fs::write(&note, "Reviewed.\n").expect("write note");
    let signed = cmd()
        .current_dir(&project)
        .args(["sign-text", "../note.md", "--json"])
        .assert()
        .success();
    let signed: serde_json::Value =
        serde_json::from_slice(&signed.get_output().stdout).expect("JSON");
    assert_eq!(signed["signers_added"], 1);
    let text = std::fs::read_to_string(&note).expect("read note");
    let signer = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("agentID: "))
        .expect("signer ID")
        .trim_matches('"');
    let keys = root.path().join("keys");
    std::fs::create_dir(&keys).expect("create key folder");
    std::fs::copy(
        project.join("jacs_keys/jacs.public.pem"),
        keys.join(format!("{signer}.public.pem")),
    )
    .expect("copy public key");

    let verify = |arguments: &[&str]| {
        cmd()
            .current_dir(root.path())
            .env("JACS_CONFIG", "missing.json")
            .args(["verify-text", "note.md"])
            .args(arguments)
            .assert()
            .stderr(predicate::str::contains(
                "Could not load the agent from missing.json",
            ))
    };
    verify(&["--key-dir", "keys"])
        .success()
        .stdout(predicate::str::contains("Status:    VALID"));
    verify(&[])
        .code(1)
        .stdout(predicate::str::contains("KEY NOT FOUND"));
}
