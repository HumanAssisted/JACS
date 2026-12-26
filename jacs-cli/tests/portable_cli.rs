#[cfg(unix)]
use jacs_core::{AgentMaterial, UnlockSecret};
use jacs_core::{CoreAgent, SigningAlgorithm};
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const OLD: &str = "test-only-source-passphrase-5mK7w";
const NEW: &str = "test-only-destination-passphrase-4pN8a";
const SCOPED: &str = "test-only-scoped-passphrase-Q94vy";

fn private_directory() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    temp
}

fn run(args: &[&str], old: Option<&str>, new: Option<&str>, stdin: Option<&str>) -> Output {
    run_with_protocol(args, old, new, None, stdin)
}

fn run_with_protocol(
    args: &[&str],
    old: Option<&str>,
    new: Option<&str>,
    protocol: Option<&str>,
    stdin: Option<&str>,
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_jacs"));
    command
        .args(args)
        .env_remove("JACS_PRIVATE_KEY_PASSWORD")
        .env_remove("JACS_NEW_PRIVATE_KEY_PASSWORD")
        .env_remove("JACS_PROTOCOL_KEY_PASSWORD")
        .env("RUST_LOG", "info")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(secret) = old {
        command.env("JACS_PRIVATE_KEY_PASSWORD", secret);
    }
    if let Some(secret) = new {
        command.env("JACS_NEW_PRIVATE_KEY_PASSWORD", secret);
    }
    if let Some(secret) = protocol {
        command.env("JACS_PROTOCOL_KEY_PASSWORD", secret);
    }
    let mut child = command.spawn().unwrap();
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    } else {
        drop(child.stdin.take());
    }
    child.wait_with_output().unwrap()
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_no_secret(&output);
    serde_json::from_slice(&output.stdout).expect("stdout must contain exactly one JSON value")
}

fn assert_no_secret(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        let stream = String::from_utf8_lossy(stream);
        assert!(!stream.contains(OLD));
        assert!(!stream.contains(NEW));
        assert!(!stream.contains(SCOPED));
        assert!(!stream.contains("encrypted_private_key"));
    }
}

#[cfg(unix)]
fn material(path: &Path) -> AgentMaterial {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[cfg(unix)]
fn create(path: &Path, algorithm: Option<&str>) -> Value {
    let mut args = vec!["create", "--output", text(path)];
    if let Some(algorithm) = algorithm {
        args.extend(["--algorithm", algorithm]);
    }
    success(run(&args, Some(OLD), None, None))
}

#[test]
#[cfg(unix)]
fn pq_default_sign_verify_public_identity_and_tamper_rejection() {
    let temp = private_directory();
    let path = temp.path().join("agent.json");
    let public = create(&path, None);
    assert_eq!(public["algorithm"], "pq2025");
    assert_eq!(material(&path).algorithm, SigningAlgorithm::Pq2025);
    let public_path = temp.path().join("public.json");
    fs::write(&public_path, public.to_string()).unwrap();
    let signed = success(run(
        &["sign", "--agent", text(&path), "--input", "-"],
        Some(OLD),
        None,
        Some(r#"{"hello":"portable"}"#),
    ));
    let signed_text = signed.to_string();
    let verified = success(run(
        &[
            "verify",
            "--public-identity",
            text(&public_path),
            "--input",
            "-",
        ],
        None,
        None,
        Some(&signed_text),
    ));
    assert_eq!(verified["valid"], true);
    let verified = success(run(
        &["verify", "--agent", text(&path), "--input", "-"],
        None,
        None,
        Some(&signed_text),
    ));
    assert_eq!(verified["valid"], true);
    assert_eq!(verified.get("unsigned_sections"), None);

    let mut extended = signed.clone();
    extended["jacsAgreement"] = json!({"note":"approved"});
    extended["jacsRegistration"] = json!({"note":"registered"});
    let output = run(
        &["verify", "--agent", text(&path), "--input", "-"],
        None,
        None,
        Some(&extended.to_string()),
    );
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let verified = success(output);
    assert_eq!(verified["valid"], true);
    assert_eq!(
        verified["unsigned_sections"],
        json!(["jacsAgreement", "jacsRegistration"])
    );
    assert_eq!(stderr.trim_end().lines().count(), 1, "{stderr}");
    assert!(stderr.contains("jacsRegistration"), "{stderr}");

    let mut tampered = signed;
    tampered["content"]["hello"] = json!("changed");
    let output = run(
        &["verify", "--agent", text(&path), "--input", "-"],
        None,
        None,
        Some(&tampered.to_string()),
    );
    assert!(!output.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["valid"],
        false
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("WARN"));

    let mut other_id = public;
    other_id["agent_id"] = json!("not-the-trusted-agent");
    fs::write(&public_path, other_id.to_string()).unwrap();
    assert!(
        !run(
            &[
                "verify",
                "--public-identity",
                text(&public_path),
                "--input",
                "-"
            ],
            None,
            None,
            Some(&signed_text)
        )
        .status
        .success()
    );
}

#[test]
#[cfg(unix)]
fn reencrypt_export_import_preserve_identity_and_replace_password() {
    let temp = private_directory();
    let source = temp.path().join("agent.json");
    create(&source, None);
    let original = material(&source);
    let mut previous = source;
    let mut password = OLD;
    for (command, input_flag, next_password) in [
        ("reencrypt", "--agent", NEW),
        ("export", "--agent", OLD),
        ("import", "--input", NEW),
    ] {
        let next = temp.path().join(format!("{command}.json"));
        success(run(
            &[
                command,
                input_flag,
                text(&previous),
                "--output",
                text(&next),
            ],
            Some(password),
            Some(next_password),
            None,
        ));
        let imported = material(&next);
        assert_eq!(imported.agent, original.agent);
        assert_eq!(imported.public_key, original.public_key);
        assert_ne!(
            imported.encrypted_private_key,
            material(&previous).encrypted_private_key
        );
        assert!(
            CoreAgent::from_encrypted_material(
                imported.clone(),
                UnlockSecret::Password(next_password)
            )
            .is_ok()
        );
        assert!(
            CoreAgent::from_encrypted_material(imported, UnlockSecret::Password(password)).is_err()
        );
        previous = next;
        password = next_password;
    }
}

#[test]
#[cfg(unix)]
fn rotation_is_pq_authorized_by_old_key_and_refuses_downgrade() {
    let temp = private_directory();
    let source = temp.path().join("agent.json");
    let destination = temp.path().join("rotated.json");
    create(&source, Some("ed25519"));
    let old = material(&source);
    let old_agent =
        CoreAgent::from_encrypted_material(old.clone(), UnlockSecret::Password(OLD)).unwrap();
    success(run(
        &[
            "rotate",
            "--agent",
            text(&source),
            "--output",
            text(&destination),
        ],
        Some(OLD),
        Some(NEW),
        None,
    ));
    let rotated = material(&destination);
    assert_eq!(rotated.algorithm, SigningAlgorithm::Pq2025);
    assert_eq!(old.agent["jacsId"], rotated.agent["jacsId"]);
    assert_ne!(old.agent["jacsVersion"], rotated.agent["jacsVersion"]);
    assert_ne!(old.public_key, rotated.public_key);
    old_agent
        .verify_key_rotation(&rotated.agent, &rotated.public_key, rotated.algorithm)
        .unwrap();
    let signed = success(run(
        &["sign", "--agent", text(&destination), "--input", "-"],
        Some(NEW),
        None,
        Some(r#"{"rotated":true}"#),
    ));
    assert!(
        CoreAgent::verify_with_key(&signed, &rotated.public_key, rotated.algorithm)
            .unwrap()
            .valid
    );
    let denied = temp.path().join("downgraded.json");
    let output = run(
        &[
            "rotate",
            "--agent",
            text(&destination),
            "--output",
            text(&denied),
            "--algorithm",
            "ed25519",
        ],
        Some(NEW),
        Some(OLD),
        None,
    );
    assert!(!output.status.success());
    assert!(!denied.exists());
    assert_no_secret(&output);
}

#[test]
#[cfg(unix)]
fn wrong_password_duplicate_json_and_overwrite_never_emit_keys() {
    let temp = private_directory();
    let source = temp.path().join("agent.json");
    let destination = temp.path().join("must-not-exist.json");
    create(&source, Some("es256"));
    let original = fs::read(&source).unwrap();
    for args in [
        vec![
            "sign",
            "--agent",
            text(&source),
            "--input",
            "-",
            "--output",
            text(&destination),
        ],
        vec![
            "reencrypt",
            "--agent",
            text(&source),
            "--output",
            text(&destination),
        ],
    ] {
        let output = run(&args, Some("wrong-secret"), Some(NEW), Some("{}"));
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!destination.exists());
        assert_no_secret(&output);
        assert!(!String::from_utf8_lossy(&output.stderr).contains("wrong-secret"));
    }
    let output = run(
        &["sign", "--agent", text(&source), "--input", "-"],
        Some(OLD),
        None,
        Some(r#"{"x":1,"x":2}"#),
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let output = run(
        &["create", "--output", text(&source)],
        Some(NEW),
        None,
        None,
    );
    assert!(!output.status.success());
    assert_eq!(original, fs::read(&source).unwrap());
}

#[test]
#[cfg(unix)]
fn private_permissions_and_plaintext_import_rejection() {
    use std::os::unix::fs::PermissionsExt;
    let temp = private_directory();
    let path = temp.path().join("agent.json");
    create(&path, None);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mut plaintext = serde_json::to_value(material(&path)).unwrap();
    plaintext["encrypted_private_key"] = json!("cGxhaW50ZXh0");
    fs::write(&path, plaintext.to_string()).unwrap();
    let output_path = temp.path().join("import.json");
    let output = run(
        &[
            "import",
            "--input",
            text(&path),
            "--output",
            text(&output_path),
        ],
        Some(OLD),
        Some(NEW),
        None,
    );
    assert!(!output.status.success());
    assert!(!output_path.exists());
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let output = run(
        &["create", "--output", text(&output_path)],
        Some(OLD),
        None,
        None,
    );
    assert!(!output.status.success());
    assert!(!output_path.exists());
}

#[test]
fn mcp_profile_requires_explicit_local_authority() {
    for args in [
        vec!["mcp", "--profile", "local-sign"],
        vec!["mcp", "--agent", "not-loaded.json"],
    ] {
        let output = run(&args, Some(OLD), Some(NEW), None);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_no_secret(&output);
    }
}

#[test]
fn public_verification_is_available_without_private_storage() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let temp = private_directory();
    let mut agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let public = json!({"agent_id":agent.export_agent()["jacsId"], "public_key":STANDARD.encode(agent.public_key()), "algorithm":"pq2025"});
    let public_path = temp.path().join("public.json");
    fs::write(&public_path, public.to_string()).unwrap();
    let signed = agent.sign_message(&json!({"portable":true})).unwrap();
    let output = success(run(
        &[
            "verify",
            "--public-identity",
            text(&public_path),
            "--input",
            "-",
        ],
        None,
        None,
        Some(&signed.to_string()),
    ));
    assert_eq!(output["valid"], true);
}

/// The vectors that JACS and haiai share; see `tests/fixtures/README.md` at the
/// repository root. The published package has this test without that file, so it is
/// read only when the test runs.
fn dns_record_vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tests/fixtures/dns_record_vectors.json"
    );
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn dns_shows_name_and_value_from_the_public_identity_alone() {
    let vectors = dns_record_vectors();
    let temp = private_directory();
    let path = temp.path().join("public.json");
    let name = vectors["record_name"].as_str().unwrap();
    let agents = ["valid", "valid_spki"].map(|name| vectors[name].as_array().unwrap());
    for valid in agents.into_iter().flatten() {
        let identity = json!({
            "agent_id": valid["agent_id"],
            "algorithm": valid["algorithm"],
            "public_key": valid["public_key_raw_base64"],
        });
        fs::write(&path, identity.to_string()).unwrap();
        // No password, no terminal and no agent file.
        let dns = |more: &[&str]| {
            let args = ["dns", "--public-identity", text(&path), "--domain"];
            run(&[&args, more].concat(), None, None, None)
        };
        let value = valid["txt_value"].as_str().unwrap();
        assert_eq!(
            success(dns(&["agent.example.com", "--json"])),
            json!({"name": name, "type": "TXT", "value": value})
        );
        let output = dns(&["agent.example.com"]);
        assert!(output.status.success());
        let shown = String::from_utf8(output.stdout).unwrap();
        let record = format!("Name:  {name}\nType:  TXT\nValue: {value}\n\n");
        assert!(shown.starts_with(&record), "{shown}");
        for domain in ["https://agent.example.com", "127.0.0.1", ""] {
            let output = dns(&[domain]);
            assert!(!output.status.success(), "accepted {domain:?}");
            assert!(output.stdout.is_empty());
        }
    }
    // A key of another form or another algorithm would give a record that nobody accepts.
    let valid = &vectors["valid"][0];
    for (field, wrong) in [
        (
            "public_key",
            vectors["valid"][1]["public_key_raw_base64"].clone(),
        ),
        ("agent_id", json!("agent; uri=https://other.example")),
        ("algorithm", json!("unknown")),
    ] {
        let mut identity = json!({
            "agent_id": valid["agent_id"],
            "algorithm": valid["algorithm"],
            "public_key": valid["public_key_raw_base64"],
        });
        identity[field] = wrong;
        fs::write(&path, identity.to_string()).unwrap();
        let args = ["dns", "--public-identity", text(&path), "--domain"];
        let output = run(
            &[&args[..], &["agent.example.com"]].concat(),
            None,
            None,
            None,
        );
        assert!(!output.status.success(), "accepted a wrong {field}");
        assert!(output.stdout.is_empty());
    }
}

#[test]
#[cfg(unix)]
fn dns_reads_the_output_of_create() {
    let temp = private_directory();
    let path = temp.path().join("public.json");
    for algorithm in ["pq2025", "ed25519", "es256", "mldsa87-ecdsa-p384-sha512"] {
        let agent = temp.path().join(algorithm);
        let public = create(&agent, Some(algorithm));
        fs::write(&path, public.to_string()).unwrap();
        let args = ["dns", "--public-identity", text(&path), "--domain"];
        let args = [&args[..], &["agent.example.com", "--json"]].concat();
        let record = success(run(&args, None, None, None));
        let expected = jacs_core::dns_record::agent_dns_record(
            "agent.example.com",
            public["agent_id"].as_str().unwrap(),
            SigningAlgorithm::from_wire_str(algorithm).unwrap(),
            &material(&agent).public_key,
        )
        .unwrap();
        assert_eq!(record["name"], expected.name);
        assert_eq!(record["value"], expected.value);
    }
}

#[test]
fn stored_composite_public_verification_fixture_verifies_and_rejects_tampering() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/composite_public_verification.json")).unwrap();
    assert_eq!(
        fixture["public_identity"]["algorithm"],
        "mldsa87-ecdsa-p384-sha512"
    );

    let temp = private_directory();
    let public_path = temp.path().join("composite_public.json");
    fs::write(&public_path, fixture["public_identity"].to_string()).unwrap();

    let verified = success(run(
        &[
            "verify",
            "--public-identity",
            text(&public_path),
            "--input",
            "-",
        ],
        None,
        None,
        Some(&fixture["signed_document"].to_string()),
    ));
    assert_eq!(verified["valid"], true);

    let mut tampered = fixture["signed_document"].clone();
    tampered["content"]["purpose"] = json!("tampered-cli-fixture");
    let rejected = run(
        &[
            "verify",
            "--public-identity",
            text(&public_path),
            "--input",
            "-",
        ],
        None,
        None,
        Some(&tampered.to_string()),
    );
    assert!(!rejected.status.success());
}

#[test]
fn cli_rejects_all_rsa_algorithms_for_create_and_verify() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let temp = private_directory();
    let mut agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let signed = agent.sign_message(&json!({"portable": true})).unwrap();

    for alg in [
        "rsa", "RSA", "rsa-pss", "RSA-PSS", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
    ] {
        let out_path = temp.path().join(format!("should-not-create-{alg}.json"));
        let create_out = run(
            &["create", "--algorithm", alg, "--output", text(&out_path)],
            Some(OLD),
            None,
            None,
        );
        assert!(
            !create_out.status.success(),
            "jacs create --algorithm {alg} must fail"
        );
        assert!(!out_path.exists());

        let public = json!({
            "agent_id": agent.export_agent()["jacsId"],
            "public_key": STANDARD.encode(agent.public_key()),
            "algorithm": alg
        });
        let public_path = temp.path().join(format!("public-{alg}.json"));
        fs::write(&public_path, public.to_string()).unwrap();
        let verify_out = run(
            &[
                "verify",
                "--public-identity",
                text(&public_path),
                "--input",
                "-",
            ],
            None,
            None,
            Some(&signed.to_string()),
        );
        assert!(
            !verify_out.status.success(),
            "jacs verify with RSA public identity '{alg}' must fail"
        );
    }
}

#[test]
#[cfg(unix)]
fn cli_supports_rfc10073_composite_create_sign_verify_and_refuses_downgrade() {
    let temp = private_directory();
    let source = temp.path().join("composite-agent.json");
    let rotated_path = temp.path().join("composite-rotated.json");
    let denied_pq = temp.path().join("composite-downgrade-pq.json");
    let denied_ed = temp.path().join("composite-downgrade-ed.json");

    let created = create(&source, Some("mldsa87-ecdsa-p384-sha512"));
    assert_eq!(created["algorithm"], "mldsa87-ecdsa-p384-sha512");

    let signed = success(run(
        &["sign", "--agent", text(&source), "--input", "-"],
        Some(OLD),
        None,
        Some(r#"{"msg":"cli-rfc10073-composite"}"#),
    ));
    assert_eq!(
        signed["jacsSignature"]["signingAlgorithm"],
        "mldsa87-ecdsa-p384-sha512"
    );

    let verified = success(run(
        &["verify", "--agent", text(&source), "--input", "-"],
        None,
        None,
        Some(&signed.to_string()),
    ));
    assert_eq!(verified["valid"], true);

    // Rotation without --algorithm preserves composite (never downgrades to pq2025).
    success(run(
        &[
            "rotate",
            "--agent",
            text(&source),
            "--output",
            text(&rotated_path),
        ],
        Some(OLD),
        Some(NEW),
        None,
    ));
    let rotated = material(&rotated_path);
    assert_eq!(rotated.algorithm, SigningAlgorithm::CompositeMldsa87P384);

    // Hot-key downgrade to pq2025 or ed25519 must be rejected.
    for (alg, out_path) in [("pq2025", &denied_pq), ("ed25519", &denied_ed)] {
        let output = run(
            &[
                "rotate",
                "--agent",
                text(&rotated_path),
                "--output",
                text(out_path),
                "--algorithm",
                alg,
            ],
            Some(NEW),
            Some(OLD),
            None,
        );
        assert!(
            !output.status.success(),
            "downgrade from composite to {alg} must fail"
        );
        assert!(!out_path.exists());
        assert_no_secret(&output);
    }
}

mod a2a {
    use super::*;

    const URI: &str = "https://agent.example/.well-known/agent-card.json";
    #[cfg(all(unix, feature = "a2a"))]
    const CARD: &str = include_str!("fixtures/a2a-card.json");

    fn rejected(output: Output) -> String {
        assert!(!output.status.success());
        assert_no_secret(&output);
        String::from_utf8(output.stderr).unwrap()
    }

    #[test]
    fn capabilities_and_errors_respect_the_compiled_profiles_before_unlock() {
        let available = success(run(&["a2a", "capabilities"], Some(""), None, None));
        assert_eq!(available["identityDefault"], "pq2025");
        assert_eq!(available["rsa"], false);
        assert_eq!(available["automaticProvisioning"], false);
        assert_eq!(available["a2a"]["directMlDsa87"], cfg!(feature = "a2a"));
        assert_eq!(available["a2a"]["scopedMlDsa87"], cfg!(feature = "a2a"));
        assert_eq!(available["a2a"]["scopedEs256"], cfg!(feature = "a2a-es256"));
        for (label, code) in [
            ("PS256", "AlgorithmForbidden"),
            ("ed25519", "ScopeMismatch"),
            ("untrusted-label", "UnsupportedAlgorithm"),
            ("es256", "ScopeMismatch"),
        ] {
            let diagnostic = rejected(run(
                &[
                    "a2a",
                    "mcp",
                    "--agent",
                    "missing",
                    "--card-uri",
                    URI,
                    "--algorithm",
                    label,
                ],
                Some(""),
                None,
                None,
            ));
            assert!(diagnostic.contains(code), "{diagnostic}");
            assert!(!diagnostic.contains(label));
        }
    }

    // No agent, no document and a password that would be rejected on use.
    // A disabled command must reach policy checks, not clap or the vault.
    fn preflight(action: &str, algorithm: &str, kid: Option<&str>, code: &str) {
        let mut args = vec![
            "a2a",
            action,
            "--agent",
            "missing",
            "--card-uri",
            URI,
            "--algorithm",
            algorithm,
        ];
        if let Some(kid) = kid {
            args.extend(["--kid", kid]);
        }
        match action {
            "sign" | "verify" => args.extend(["--input", "missing-input"]),
            "provision" => args.extend(["--expires-at", "123"]),
            _ => {}
        }
        let output = run_with_protocol(&args, Some(""), None, Some(""), None);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(output.stdout.is_empty());
        let diagnostic = rejected(output);
        assert!(diagnostic.contains(code), "{args:?}: {diagnostic}");
    }

    #[test]
    fn signing_scope_and_retirement_are_independent_of_available_adapters() {
        let kid = "A".repeat(43);
        for algorithm in ["es256", "pq2025"] {
            // A valid retirement request always reaches the password boundary.
            preflight(
                "retire",
                algorithm,
                Some(&kid),
                "JACS_PRIVATE_KEY_PASSWORD must not be empty",
            );
            preflight("retire", algorithm, Some(""), "ScopeMismatch");
            let enabled = match algorithm {
                "es256" => cfg!(feature = "a2a-es256"),
                _ => cfg!(feature = "a2a"),
            };
            if !enabled {
                preflight("provision", algorithm, None, "ProfileUnavailable");
            }
            for action in ["sign", "verify", "mcp"] {
                if algorithm == "es256" {
                    preflight(action, algorithm, None, "ScopeMismatch");
                } else if !enabled {
                    preflight(action, algorithm, None, "ProfileUnavailable");
                }
                if enabled {
                    for invalid in ["", "malformed", &"!".repeat(43)] {
                        preflight(action, algorithm, Some(invalid), "ScopeMismatch");
                    }
                } else {
                    preflight(action, algorithm, Some(&kid), "ProfileUnavailable");
                }
            }
        }
    }

    #[cfg(feature = "a2a")]
    #[test]
    fn ambiguous_card_json_is_rejected_before_unlock() {
        let diagnostic = rejected(run(
            &[
                "a2a",
                "sign",
                "--agent",
                "missing",
                "--card-uri",
                URI,
                "--input",
                "-",
            ],
            Some(""),
            None,
            Some(r#"{"name":"private-marker","name":"duplicate"}"#),
        ));
        assert!(diagnostic.contains("unambiguous I-JSON"));
        assert!(!diagnostic.contains("private-marker"));
    }

    #[cfg(all(unix, feature = "a2a"))]
    #[test]
    fn direct_pq_card_uses_its_pinned_uri_and_verify_never_unlocks() {
        let dir = private_directory();
        let path = dir.path().join("agent.json");
        let output = dir.path().join("signed-card.json");
        create(&path, None);
        let signed = run(
            &[
                "a2a",
                "sign",
                "--agent",
                text(&path),
                "--card-uri",
                URI,
                "--input",
                "-",
                "--output",
                text(&output),
            ],
            Some(OLD),
            None,
            Some(CARD),
        );
        assert!(
            signed.status.success(),
            "{}",
            String::from_utf8_lossy(&signed.stderr)
        );
        assert_no_secret(&signed);
        assert!(signed.stdout.is_empty());
        let mut card: Value = serde_json::from_slice(&fs::read(&output).unwrap()).unwrap();
        assert_eq!(card["name"], "Report");
        assert!(card["signatures"][0]["signature"].is_string());
        let verify = |uri| {
            run(
                &[
                    "a2a",
                    "verify",
                    "--agent",
                    text(&path),
                    "--card-uri",
                    uri,
                    "--input",
                    text(&output),
                ],
                Some(""),
                None,
                None,
            )
        };
        let result = success(verify(URI));
        assert_eq!(result["valid"], true);
        assert_eq!(result["cardUri"], URI);
        assert_eq!(result["scope"], "direct_root");
        assert_eq!(result["algorithm"], "pq2025");
        rejected(verify("https://agent.example/other-agent-card.json"));
        card["name"] = json!("Tampered");
        fs::write(&output, card.to_string()).unwrap();
        rejected(verify(URI));
    }

    #[cfg(all(unix, feature = "a2a"))]
    #[test]
    fn grant_output_failure_reports_a_usable_public_kid_across_password_changes() {
        use std::os::{fd::OwnedFd, unix::net::UnixStream};
        use std::time::{SystemTime, UNIX_EPOCH};
        let dir = private_directory();
        let original = dir.path().join("agent.json");
        let rewrapped = dir.path().join("rewrapped.json");
        let rotated = dir.path().join("rotated.json");
        create(&original, None);
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        // Close the reader before launching the CLI. Writing the grant to
        // this socket must fail with a broken pipe after the key commits.
        let (writer, reader) = UnixStream::pair().unwrap();
        drop(reader);
        let output = Command::new(env!("CARGO_BIN_EXE_jacs"))
            .args(["a2a", "provision", "--agent"])
            .arg(&original)
            .args(["--card-uri", URI, "--algorithm", "pq2025", "--expires-at"])
            .arg(expires.to_string())
            .env("JACS_PRIVATE_KEY_PASSWORD", OLD)
            .env("JACS_PROTOCOL_KEY_PASSWORD", SCOPED)
            .env("RUST_LOG", "info")
            .stdout(OwnedFd::from(writer))
            .output()
            .unwrap();
        let diagnostic = rejected(output);
        let kid = diagnostic
            .split_once("--kid ")
            .unwrap()
            .1
            .split_whitespace()
            .next()
            .unwrap();
        let sign = |path: &Path| {
            run_with_protocol(
                &[
                    "a2a",
                    "sign",
                    "--agent",
                    text(path),
                    "--card-uri",
                    URI,
                    "--kid",
                    kid,
                    "--input",
                    "-",
                ],
                None,
                None,
                Some(SCOPED),
                Some(CARD),
            )
        };
        success(run(
            &[
                "reencrypt",
                "--agent",
                text(&original),
                "--output",
                text(&rewrapped),
            ],
            Some(OLD),
            Some(NEW),
            None,
        ));
        assert!(success(sign(&rewrapped))["signatures"][0]["signature"].is_string());
        success(run(
            &[
                "rotate",
                "--agent",
                text(&rewrapped),
                "--output",
                text(&rotated),
            ],
            Some(NEW),
            Some(NEW),
            None,
        ));
        rejected(sign(&rotated));
    }

    #[cfg(all(unix, feature = "a2a"))]
    #[test]
    fn scoped_cards_require_the_live_grant_and_never_replace_the_identity() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let dir = private_directory();
        let path = dir.path().join("agent.json");
        let hybrid = "mldsa87-ecdsa-p384-sha512";
        create(&path, Some(hybrid));
        let original = fs::read(&path).unwrap();
        let expires = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600)
            .to_string();
        for algorithm in ["pq2025", "es256"] {
            let grant_path = dir.path().join(format!("{algorithm}.json"));
            let provision = |password, key_password, destination: &Path| {
                run_with_protocol(
                    &[
                        "a2a",
                        "provision",
                        "--agent",
                        text(&path),
                        "--card-uri",
                        URI,
                        "--algorithm",
                        algorithm,
                        "--expires-at",
                        &expires,
                        "--output",
                        text(destination),
                    ],
                    Some(password),
                    None,
                    Some(key_password),
                    None,
                )
            };
            if algorithm == "es256" && !cfg!(feature = "a2a-es256") {
                assert!(rejected(provision("", "", &grant_path)).contains("ProfileUnavailable"));
                assert!(!grant_path.exists());
                continue;
            }
            let missing = dir.path().join("missing/grant.json");
            assert!(
                rejected(provision("", "", &missing))
                    .contains("Output must be a new writable file")
            );
            rejected(provision(OLD, OLD, &grant_path));
            assert!(!grant_path.exists());
            let created = provision(OLD, SCOPED, &grant_path);
            assert!(
                created.status.success(),
                "{}",
                String::from_utf8_lossy(&created.stderr)
            );
            assert_no_secret(&created);
            assert!(created.stdout.is_empty());
            let bytes = fs::read(&grant_path).unwrap();
            let grant: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(grant["scope"], "local_only");
            assert_eq!(grant["algorithm"], algorithm);
            assert_eq!(grant["issuerAlgorithm"], hybrid);
            assert_eq!(grant["cardUri"], URI);
            assert_eq!(grant["jwk"]["kid"], grant["kid"]);
            assert!(grant["jwk"].get("d").is_none());
            assert!(grant["jwk"].get("priv").is_none());
            let kid = grant["kid"].as_str().unwrap();
            assert!(
                rejected(provision("", "", &grant_path))
                    .contains("Output must be a new writable file")
            );
            assert_eq!(fs::read(&grant_path).unwrap(), bytes);

            let invoke =
                |action: &str, input: Option<&str>, root: Option<&str>, scoped: Option<&str>| {
                    let mut args = vec![
                        "a2a",
                        action,
                        "--agent",
                        text(&path),
                        "--card-uri",
                        URI,
                        "--algorithm",
                        algorithm,
                        "--kid",
                        kid,
                    ];
                    if input.is_some() {
                        args.extend(["--input", "-"]);
                    }
                    run_with_protocol(&args, root, None, scoped, input)
                };
            rejected(invoke("sign", Some(CARD), Some(OLD), Some(OLD)));
            assert!(
                rejected(invoke("sign", Some(CARD), Some(OLD), Some("")))
                    .contains("JACS_PROTOCOL_KEY_PASSWORD must not be empty")
            );
            let card = success(invoke("sign", Some(CARD), None, Some(SCOPED))).to_string();
            let verified = success(invoke("verify", Some(&card), Some(""), Some("")));
            assert_eq!(verified["valid"], true);
            assert_eq!(verified["scope"], "local_only");
            assert_eq!(verified["kid"], kid);
            assert_eq!(verified["jwk"], grant["jwk"]);
            rejected(run(
                &[
                    "a2a",
                    "verify",
                    "--agent",
                    text(&path),
                    "--card-uri",
                    URI,
                    "--input",
                    "-",
                ],
                Some(""),
                None,
                Some(&card),
            ));

            success(invoke("retire", None, Some(OLD), None));
            rejected(invoke("verify", Some(&card), Some(""), Some("")));
            rejected(invoke("sign", Some(CARD), None, Some(SCOPED)));
            assert_eq!(fs::read(&path).unwrap(), original);
        }
    }
}
