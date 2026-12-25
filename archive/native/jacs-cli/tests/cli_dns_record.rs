//! The DNS record that the CLI tells the owner of a domain to publish.

use assert_cmd::Command;
use jacs::dns::bootstrap::{parse_agent_txt, record_matches_public_key};
use serde_json::json;
use std::fs;
use tempfile::TempDir;

fn output(directory: &TempDir, answers: &str, args: &[&str]) -> std::process::Output {
    Command::cargo_bin("jacs-compat")
        .unwrap()
        .current_dir(directory.path())
        .env("JACS_PRIVATE_KEY_PASSWORD", "TestP@ss123!#")
        .args(args)
        .write_stdin(answers)
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .unwrap()
}

fn run(directory: &TempDir, answers: &str, args: &[&str]) -> String {
    let output = output(directory, answers, args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// The rest of the line that starts with `label`.
fn after<'a>(output: &'a str, label: &str) -> &'a str {
    output
        .lines()
        .find_map(|line| line.strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label:?} line in:\n{output}"))
        .trim()
}

fn write_config(directory: &TempDir, domain: &str) {
    let config = json!({
        "jacs_agent_domain": domain,
        "jacs_dns_validate": false,
        "jacs_dns_required": false,
        "jacs_agent_key_algorithm": "pq2025",
        "jacs_agent_private_key_filename": "jacs.private.pem.enc",
        "jacs_agent_public_key_filename": "jacs.public.pem",
        "jacs_data_directory": "./jacs_data",
        "jacs_default_storage": "fs",
        "jacs_key_directory": "./jacs_keys",
    });
    fs::write(
        directory.path().join("jacs.config.json"),
        config.to_string(),
    )
    .unwrap();
}

/// Create an agent whose configuration holds `domain`. Returns what the CLI printed.
fn create(directory: &TempDir, domain: &str) -> String {
    write_config(directory, domain);
    // Four defaults, then "yes": this agent becomes the one in the configuration.
    run(
        directory,
        "\n\n\n\nyes\n",
        &["agent", "create", "--create-keys", "true"],
    )
}

#[test]
fn the_printed_record_names_the_new_agent_and_its_key() {
    let directory = TempDir::new().unwrap();
    let created = create(&directory, "agent.example.com");
    let id = created
        .lines()
        .find(|line| line.ends_with(" created successfully!"))
        .and_then(|line| line.strip_prefix("Agent ")?.split(':').next())
        .unwrap();
    let key = fs::read(directory.path().join("jacs_keys/jacs.public.pem")).unwrap();

    let value = after(&created, "Value:");
    let record = parse_agent_txt(value).unwrap();
    assert_eq!(record.jacs_agent_id, id);
    assert!(record_matches_public_key(&record, &key));
    assert_eq!(after(&created, "Name:"), "_v1.agent.jacs.agent.example.com");
    let zone_line = format!("_v1.agent.jacs.agent.example.com. 3600 IN TXT \"{value}\"");
    assert!(created.lines().any(|line| line == zone_line), "{created}");

    // `agent dns` shows the same record for this agent.
    let shown = run(
        &directory,
        "",
        &["agent", "dns", "--domain", "agent.example.com"],
    );
    assert!(shown.lines().any(|line| line == zone_line), "{shown}");
    assert_eq!(after(&shown, "Value:"), value);
}

#[test]
fn the_domain_may_be_an_origin_in_the_configuration_but_must_have_a_dns_name() {
    let directory = TempDir::new().unwrap();
    let created = create(&directory, "https://agent.example.com");
    let value = after(&created, "Value:");
    assert_eq!(after(&created, "Name:"), "_v1.agent.jacs.agent.example.com");

    let shown = run(&directory, "", &["agent", "dns", "--provider", "azure"]);
    assert_eq!(after(&shown, "Name:"), "_v1.agent.jacs.agent.example.com");
    assert_eq!(after(&shown, "Value:"), value);
    let zone = " -g $RESOURCE_GROUP -z agent.example.com -n _v1.agent.jacs ";
    assert_eq!(shown.matches(zone).count(), 2, "{shown}");
    let with_dot = [
        "agent",
        "dns",
        "--provider",
        "azure",
        "--domain",
        "agent.example.com.",
    ];
    assert!(run(&directory, "", &with_dot).contains(zone));

    let refused = |args: &[&str], reason: &str| refused(&directory, args, reason);
    refused(
        &["--domain", "https://agent.example.com"],
        "bare DNS hostname",
    );
    refused(&["--domain", "$(id)"], "bare DNS hostname");
    refused(&["--domain", ""], "a domain is required");
    refused(
        &["--agent-id", "a; uri=https://b.example"],
        "Invalid agent ID",
    );
}

#[test]
fn without_a_domain_the_message_says_where_to_give_one() {
    let directory = TempDir::new().unwrap();
    let created = create(&directory, "");
    assert!(!created.contains("_v1.agent.jacs"), "{created}");
    refused(&directory, &[], "use --domain or set jacs_agent_domain");
    let shown = run(&directory, "", &["agent", "dns", "--domain", "example.com"]);
    assert_eq!(after(&shown, "Name:"), "_v1.agent.jacs.example.com");
}

#[test]
fn without_an_agent_the_command_says_so() {
    let directory = TempDir::new().unwrap();
    write_config(&directory, "agent.example.com");
    refused(&directory, &[], "Agent ID is not set");
    refused(&directory, &["--agent-id", "an-id"], "public key");
}

/// `agent dns` ends with an error message: no panic, and no record that no verifier accepts.
fn refused(directory: &TempDir, args: &[&str], reason: &str) {
    let output = output(directory, "", &[&["agent", "dns"], args].concat());
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{args:?}");
    assert!(output.stdout.is_empty(), "{args:?}");
    assert!(message.contains(reason), "{args:?}: {message}");
    assert!(!message.contains("panicked"), "{args:?}: {message}");
}
