//! The DNS record that the CLI tells the owner of a domain to publish.

use assert_cmd::Command;
use jacs::dns::bootstrap::{parse_agent_txt, record_matches_public_key};
use serde_json::json;
use std::fs;
use tempfile::TempDir;

fn run(directory: &TempDir, answers: &str, args: &[&str]) -> String {
    let output = Command::cargo_bin("jacs-compat")
        .unwrap()
        .current_dir(directory.path())
        .env("JACS_PRIVATE_KEY_PASSWORD", "TestP@ss123!#")
        .args(args)
        .write_stdin(answers)
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .unwrap();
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

#[test]
fn the_printed_record_names_the_new_agent_and_its_key() {
    let directory = TempDir::new().unwrap();
    let config = json!({
        "jacs_agent_domain": "agent.example.com",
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
    // Four defaults, then "yes": this agent becomes the one in the configuration.
    let created = run(
        &directory,
        "\n\n\n\nyes\n",
        &["agent", "create", "--create-keys", "true"],
    );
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
