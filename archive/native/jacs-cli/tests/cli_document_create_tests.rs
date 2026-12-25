use assert_cmd::Command;
use jacs::agent::document::DocumentTraits;
use predicates::prelude::*;
use serial_test::serial;
use tempfile::TempDir;

const TEST_PASSWORD: &str = "DocumentCreateTest!2026";

fn cmd() -> Command {
    let mut command = Command::cargo_bin("jacs-compat").expect("jacs binary should exist");
    command.env("JACS_PRIVATE_KEY_PASSWORD", TEST_PASSWORD);
    command
}

fn bootstrap_agent(directory: &TempDir) {
    cmd()
        .current_dir(directory.path())
        .args([
            "quickstart",
            "--name",
            "document-create-test",
            "--domain",
            "example.test",
            "--algorithm",
            "ed25519",
        ])
        .assert()
        .success();
}

#[test]
fn document_create_requires_an_input_at_parse_time() {
    cmd()
        .args(["document", "create"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("required arguments"))
        .stderr(predicate::str::contains("-f <filename>"));
}

#[test]
#[serial]
fn document_create_missing_file_is_clean_failure_not_panic() {
    let directory = TempDir::new().expect("temp dir");
    bootstrap_agent(&directory);

    cmd()
        .current_dir(directory.path())
        .args(["document", "create", "-f", "missing.json"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Failed to load document file"))
        .stderr(predicate::str::contains("panicked").not());
}

#[test]
#[serial]
fn document_create_reports_saved_path_and_that_path_verifies() {
    let directory = TempDir::new().expect("temp dir");
    bootstrap_agent(&directory);
    std::fs::write(
        directory.path().join("input.json"),
        r#"{"action":"approve"}"#,
    )
    .expect("write input");

    let output = cmd()
        .current_dir(directory.path())
        .args(["document", "create", "-f", "input.json", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output).expect("JSON result");
    assert_eq!(result["status"], "created");
    let saved_path = result["documents"][0]["saved_path"]
        .as_str()
        .expect("saved path");
    assert!(
        directory.path().join(saved_path).is_file(),
        "reported path must exist: {saved_path}"
    );

    cmd()
        .current_dir(directory.path())
        .args(["verify", saved_path])
        .assert()
        .success()
        .stdout(predicate::str::contains("VALID"));

    cmd()
        .current_dir(directory.path())
        .args([
            "document",
            "create",
            "-f",
            "input.json",
            "--output",
            "signed-document.json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Saved signed document: jacs_data/signed-document.json",
        ));
}

/// A folder with an agent in `agent/`, and another folder `elsewhere/`.
fn agent_and_other_folder() -> TempDir {
    let directory = TempDir::new().expect("temp dir");
    for name in ["agent", "elsewhere"] {
        std::fs::create_dir(directory.path().join(name)).expect("create folder");
    }
    create_agent(&directory.path().join("agent"));
    directory
}

fn create_agent(folder: &std::path::Path) {
    cmd()
        .current_dir(folder)
        .args([
            "quickstart",
            "--name",
            "document-attach-test",
            "--domain",
            "example.test",
            "--algorithm",
            "ed25519",
        ])
        .assert()
        .success();
}

/// Extracts the only file of a signed document into the data folder of the agent and reads it.
fn embedded_text(agent_folder: &std::path::Path, signed: &std::process::Output) -> String {
    let document: serde_json::Value =
        serde_json::from_slice(&signed.stdout).expect("signed document on stdout");
    let files = document["jacsFiles"].as_array().expect("jacsFiles");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["path"], "report.txt");

    std::fs::write(agent_folder.join("signed.json"), &signed.stdout).expect("write document");
    cmd()
        .current_dir(agent_folder)
        .args(["document", "extract", "-f", "signed.json"])
        .assert()
        .success();
    std::fs::read_to_string(agent_folder.join("jacs_data/report.txt")).expect("extracted file")
}

#[test]
#[serial]
fn document_create_attaches_the_named_file() {
    let directory = agent_and_other_folder();
    let root = directory.path().canonicalize().expect("canonical temp dir");
    let agent_folder = root.join("agent");
    std::fs::write(root.join("elsewhere/report.txt"), "elsewhere").expect("write file");
    let create = |folder: &str, file: &str| {
        cmd()
            .current_dir(root.join(folder))
            .env("JACS_CONFIG", agent_folder.join("jacs.config.json"))
            .args(["document", "create", "--no-save", "--embed", "true"])
            .args(["--attach", file])
            .assert()
            .success()
            .get_output()
            .clone()
    };

    for (folder, file) in [
        ("agent", "../elsewhere/report.txt"),
        ("elsewhere", "report.txt"),
    ] {
        let signed = create(folder, file);
        assert_eq!(embedded_text(&agent_folder, &signed), "elsewhere");
    }

    // A file of the agent with the same name comes first, as always, but not without a word.
    std::fs::write(agent_folder.join("report.txt"), "agent").expect("write file");
    let signed = create("elsewhere", "report.txt");
    assert_eq!(embedded_text(&agent_folder, &signed), "agent");
    let stderr = String::from_utf8_lossy(&signed.stderr);
    assert!(
        stderr.contains("Warning: attaching") && stderr.contains("elsewhere/report.txt"),
        "{stderr}"
    );
}

#[test]
#[serial]
fn a_document_without_its_attachment_is_a_clean_failure() {
    let directory = agent_and_other_folder();

    for missing in ["missing.txt", "../missing.txt"] {
        cmd()
            .current_dir(directory.path().join("agent"))
            .args(["document", "create", "--no-save", "--attach", missing])
            .assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains("FileNotFound"))
            .stderr(predicate::str::contains(missing))
            .stderr(predicate::str::contains("panicked").not());
    }
}

#[test]
#[serial]
fn document_extract_does_not_replace_identities_keys_or_trust() {
    let directory = agent_and_other_folder();
    let root = directory.path().canonicalize().expect("canonical temp dir");
    let (agent_folder, sender) = (root.join("agent"), root.join("elsewhere"));
    create_agent(&sender);

    // The trust store of this agent is in its data folder.
    let trust_store = agent_folder.join("jacs_data/trusted");
    std::fs::create_dir(&trust_store).expect("trust store");
    for name in ["agent/new.json", "public_keys/new.pem", "trusted/new.json"] {
        let attached = sender.join("jacs_data").join(name);
        std::fs::create_dir_all(attached.parent().expect("folder")).expect("create folder");
        std::fs::write(&attached, "from the sender").expect("write file");
        let signed = cmd()
            .current_dir(&sender)
            .args(["document", "create", "--no-save", "--embed", "true"])
            .arg("--attach")
            .arg(&attached)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let document: serde_json::Value = serde_json::from_slice(&signed).expect("document");
        assert_eq!(document["jacsFiles"][0]["path"], name);
        std::fs::write(agent_folder.join("received.json"), &signed).expect("write document");

        cmd()
            .current_dir(&agent_folder)
            .env("JACS_TRUST_STORE_DIR", &trust_store)
            .args(["document", "extract", "-f", "received.json"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("Refusing to extract"))
            .stderr(predicate::str::contains(name))
            .stderr(predicate::str::contains("panicked").not());
        assert!(!agent_folder.join("jacs_data").join(name).exists());
    }
}

#[test]
#[serial]
fn document_extract_writes_the_files_of_the_given_document() {
    let directory = TempDir::new().expect("temp dir");
    bootstrap_agent(&directory);
    let folder = directory.path();
    let run = |action: &str, file: &str| {
        cmd()
            .current_dir(folder)
            .args(["document", action, "-f", file])
            .assert()
    };
    let attached = folder.join("jacs_data/report.txt");
    let mut documents = Vec::new();
    for content in ["genuine", "changed"] {
        std::fs::write(&attached, content).expect("write file");
        let signed = cmd()
            .current_dir(folder)
            .args(["document", "create", "--no-save", "--embed", "true"])
            .arg("--attach")
            .arg(&attached)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let document: serde_json::Value = serde_json::from_slice(&signed).expect("document");
        documents.push(document);
    }
    let (genuine, mut changed) = (documents.remove(0), documents.remove(0));
    for name in ["jacsId", "jacsVersion"] {
        changed[name] = genuine[name].clone();
    }
    // The checksum needs no key.
    let anybody = jacs::agent::Agent::ephemeral("ring-Ed25519").expect("in-memory agent");
    changed["jacsSha256"] = anybody.hash_doc(&changed).expect("hash").into();
    // Start without a stored copy of the genuine document.
    std::fs::remove_dir_all(folder.join("documents")).expect("remove documents");
    std::fs::write(folder.join("genuine.json"), genuine.to_string()).expect("write document");
    std::fs::write(folder.join("changed.json"), changed.to_string()).expect("write document");
    let extracted = || std::fs::read_to_string(&attached).expect("read file");
    std::fs::remove_file(&attached).expect("remove file");

    // A rejected document does not take the place of the genuine one.
    run("verify", "changed.json").failure();
    run("verify", "genuine.json").success();
    run("extract", "genuine.json").success();
    assert_eq!(extracted(), "genuine");

    run("extract", "changed.json")
        .failure()
        .stderr(predicate::str::contains("differs from"))
        .stderr(predicate::str::contains("panicked").not());
    run("extract", "genuine.json").success();
    assert_eq!(extracted(), "genuine");
}

#[test]
fn documented_quickstarts_verify_the_path_document_create_writes() {
    let documented_create = "jacs document create -f mydata.json --output signed-document.json";
    let documented_verify = "jacs verify jacs_data/signed-document.json";
    let readmes = [
        ("README.md", include_str!("../../README.md")),
        ("jacs/README.md", include_str!("../../jacs/README.md")),
        ("jacs-cli/README.md", include_str!("../README.md")),
    ];

    for (path, readme) in readmes {
        assert!(
            readme.contains(documented_create),
            "{path} must document the canonical create command"
        );
        assert!(
            readme.contains(documented_verify),
            "{path} must verify the path emitted by document create"
        );
    }
}
