use jacs_cli::build_cli;
use serde_json::Value;

#[test]
fn focused_command_contract_matches_clap() {
    let contract: Value =
        serde_json::from_str(include_str!("../contract/cli_commands.json")).unwrap();
    // All CLI paths remain recognizable so disabled profiles have stable
    // errors. Only the enabled dedicated session advertises MCP tools.
    let commands = contract["commands"].as_array().unwrap().iter();
    let mut declared: Vec<&str> = commands
        .clone()
        .map(|command| command["path"].as_str().unwrap())
        .collect();
    let cli = build_cli();
    let mut actual = Vec::new();
    for command in cli.get_subcommands() {
        if command.get_name() == "a2a" {
            assert!(command.get_subcommands().next().is_some());
            for subcommand in command.get_subcommands() {
                assert!(subcommand.get_subcommands().next().is_none());
                actual.push(format!("a2a {}", subcommand.get_name()));
            }
        } else {
            assert!(command.get_subcommands().next().is_none());
            actual.push(command.get_name().to_owned());
        }
    }
    declared.sort();
    actual.sort();
    assert_eq!(declared, actual);
    let mut mapped_tools: Vec<&str> = commands
        .filter(|command| match command["mcp_feature"].as_str() {
            None => true,
            Some("a2a") => cfg!(feature = "a2a"),
            Some(feature) => panic!("Unexpected MCP feature {feature}"),
        })
        .filter_map(|command| command["mcp_tool"].as_str())
        .collect();
    let mut mcp_tools = jacs_mcp::contract::TOOL_NAMES.to_vec();
    #[cfg(feature = "a2a")]
    mcp_tools.extend_from_slice(jacs_mcp::contract::A2A_TOOL_NAMES);
    mapped_tools.sort();
    mcp_tools.sort();
    assert_eq!(
        mapped_tools, mcp_tools,
        "The focused CLI and MCP must share the same primitive contract"
    );
}

#[test]
fn a2a_exposes_no_secret_arguments_and_requires_explicit_administration() {
    let cli = build_cli();
    let group = cli.find_subcommand("a2a").unwrap();
    for command in group.get_subcommands() {
        for arg in command.get_arguments() {
            assert!(!matches!(
                arg.get_long(),
                Some(
                    "password"
                        | "new-password"
                        | "private-key"
                        | "protocol-key-password"
                        | "key-password"
                )
            ));
        }
    }
    for action in ["retire", "provision"] {
        let mut args = vec![
            "jacs",
            "a2a",
            action,
            "--agent",
            "agent.json",
            "--card-uri",
            "https://agent.example/card",
        ];
        args.extend(if action == "provision" {
            ["--expires-at", "123"]
        } else {
            ["--kid", "public-id"]
        });
        assert!(
            build_cli()
                .try_get_matches_from(args.iter().copied())
                .is_err()
        );
        args.extend(["--algorithm", "pq2025"]);
        assert!(build_cli().try_get_matches_from(args).is_ok());
    }
}

#[test]
fn secrets_are_never_cli_arguments_and_removed_surfaces_are_rejected() {
    for command in [
        "email",
        "dns",
        "trust",
        "storage",
        "search",
        "attestation",
        "media",
        "network",
        "serve",
        "agent",
    ] {
        assert!(
            build_cli().try_get_matches_from(["jacs", command]).is_err(),
            "{command}"
        );
    }
    for secret in ["--password", "--private-key", "--new-password"] {
        assert!(
            build_cli()
                .try_get_matches_from([
                    "jacs",
                    "create",
                    "--output",
                    "agent.json",
                    secret,
                    "sentinel"
                ])
                .is_err()
        );
    }
    assert!(
        build_cli()
            .try_get_matches_from(["jacs", "verify", "--input", "signed.json"])
            .is_err()
    );
    assert!(
        build_cli()
            .try_get_matches_from([
                "jacs",
                "verify",
                "--input",
                "signed.json",
                "--agent",
                "a",
                "--public-identity",
                "b"
            ])
            .is_err()
    );
}
