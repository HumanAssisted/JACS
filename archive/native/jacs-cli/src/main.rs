// The clap `Command` tree lives in `src/cli_builder.rs` (re-exported by
// `src/lib.rs` as `jacs_cli::build_cli`). main.rs is a thin entry point
// that consumes the parsed `ArgMatches` — see Issue 017 / Issue 023.
use jacs_cli::build_cli;

mod agent_loader;

use agent_loader::{load_agent, load_agent_with_cli_dns_policy};
use jacs::agent::Agent;
use jacs::agent::boilerplate::BoilerPlate;
use jacs::agent::document::DocumentTraits;
use jacs::cli_utils::create::{
    handle_agent_create_auto_opts, handle_agent_create_opts, handle_config_create,
};
use jacs::cli_utils::default_set_file_list;
use jacs::cli_utils::document::{
    check_agreement, create_agreement, create_documents, extract_documents, sign_documents,
    unsigned_sections_note, update_documents, verify_documents,
};
use jacs::dns::bootstrap as dns_bootstrap;
use jacs::shutdown::{ShutdownGuard, install_signal_handler};
use jacs::validation::text_prefix;
use jacs_cli::password_bootstrap::{
    ensure_cli_private_key_password, quickstart_password_bootstrap_help,
    wrap_quickstart_error_with_password_help,
};
use jacs_cli::{
    a2a_bind_address, generate_a2a_serve_documents_for_algorithm, resolve_a2a_serve_origin,
};

use rpassword::read_password;
use std::env;
use std::error::Error;
use std::io::Read;
use std::process;

// install/download functions removed — MCP is now built into the CLI
// build_cli moved to src/cli_builder.rs (re-exported by lib.rs)

/// Load the `SimpleAgent` for subcommands that take an optional `--config`
/// path — the ONE place the CLI's load-failure wrapping lives.
fn load_simple_agent(
    config_path: Option<&str>,
) -> Result<jacs::simple::SimpleAgent, Box<dyn Error>> {
    jacs::simple::SimpleAgent::load(config_path, None).map_err(|e| -> Box<dyn Error> {
        Box::new(std::io::Error::other(format!(
            "Failed to load agent: {}",
            e
        )))
    })
}

fn read_json_arg(raw: &str) -> Result<String, Box<dyn Error>> {
    if raw == "-" {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        return Ok(buf);
    }

    let trimmed = raw.trim_start_matches(|c: char| c.is_ascii_whitespace());
    if matches!(trimmed.as_bytes().first().copied(), Some(b'{') | Some(b'[')) {
        return Ok(raw.to_string());
    }

    if std::path::Path::new(raw).exists() {
        return Ok(std::fs::read_to_string(raw)?);
    }

    Err(format!("file not found: '{raw}' (argument did not start with '{{' or '[' so it was treated as a file path; pass inline JSON, a readable file, or '-' for stdin)").into())
}

fn print_json_pretty<T: serde::Serialize>(value: &T) -> Result<(), Box<dyn Error>> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

#[cfg(feature = "agreements")]
fn parse_agreement_v2_role(
    role: &str,
) -> Result<jacs::agreements::v2::AgreementV2Role, Box<dyn Error>> {
    match role {
        "signer" => Ok(jacs::agreements::v2::AgreementV2Role::Signer),
        "witness" => Ok(jacs::agreements::v2::AgreementV2Role::Witness),
        "notary" => Ok(jacs::agreements::v2::AgreementV2Role::Notary),
        _ => Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "role must be signer, witness, or notary",
        ))),
    }
}

/// Install the process-wide stderr tracing subscriber (Issue 016).
///
/// Delegates to `jacs::observability::init_logging()`: STDERR writer,
/// `RUST_LOG`-honoring `EnvFilter`, `try_init` semantics (repeated calls —
/// e.g. the `jacs mcp` arm's own call — are no-ops). STDOUT is never
/// touched; it stays reserved for machine-readable output (JSON envelopes,
/// JWKS/PEM exports) and, under `jacs mcp`, the JSON-RPC transport.
///
/// Level policy: when `RUST_LOG` is unset, one-shot commands default to
/// `jacs=warn` so operators see the §9.8 WARN diagnostics
/// (`compatibility_key_missing`, `content_export_scope_denied`, ...) without
/// success-path INFO noise; the `jacs mcp` serve path keeps the library's
/// `jacs=info` default so the `mcp_server_starting` line is emitted even
/// without `RUST_LOG` (CLAUDE.md norm 1: silent stdio is not acceptable).
fn init_cli_tracing(is_mcp: bool) {
    if !is_mcp && std::env::var_os("RUST_LOG").is_none() {
        // SAFETY: called from main() before any threads are spawned (the
        // signal handler installed earlier only sets a panic hook; the
        // tokio runtime is built later, inside the `mcp` arm).
        unsafe { std::env::set_var("RUST_LOG", "jacs=warn") };
    }
    jacs::observability::init_logging();
}

pub fn main() -> Result<(), Box<dyn Error>> {
    // Install signal handler for graceful shutdown (Ctrl+C, SIGTERM)
    install_signal_handler();

    // Create shutdown guard to ensure cleanup on exit (including early returns)
    let _shutdown_guard = ShutdownGuard::new();
    let matches = build_cli().arg_required_else_help(true).get_matches();

    // Observability (CLAUDE.md norm 1 / P2 §9.8, Issue 016): install the
    // stderr tracing subscriber BEFORE subcommand dispatch so structured
    // events from the library are never dropped to a no-op dispatcher —
    // including for one-shot commands like `agent export-jwks` and
    // `ap2 export-mandate`, the primary P2 delivery surface.
    init_cli_tracing(matches.subcommand_name() == Some("mcp"));

    match matches.subcommand() {
        Some(("version", _sub_matches)) => {
            println!("{}", env!("CARGO_PKG_DESCRIPTION"));
            println!(
                "{} version: {}",
                env!("CARGO_PKG_NAME"),
                env!("CARGO_PKG_VERSION")
            );
            return Ok(());
        }
        Some(("config", config_matches)) => match config_matches.subcommand() {
            Some(("create", _create_matches)) => {
                // Call the refactored handler function
                handle_config_create()?;
            }
            Some(("read", _read_matches)) => {
                let config_path = "./jacs.config.json";
                match jacs::config::Config::from_file(config_path) {
                    Ok(mut config) => {
                        config.apply_env_overrides();
                        println!("{}", config);
                    }
                    Err(e) => {
                        eprintln!("Could not load config from '{}': {}", config_path, e);
                        process::exit(1);
                    }
                }
            }
            _ => println!("please enter subcommand see jacs config --help"),
        },
        Some(("agent", agent_matches)) => match agent_matches.subcommand() {
            Some(("dns", sub_m)) => {
                let domain = sub_m.get_one::<String>("domain").cloned();
                let agent_id_arg = sub_m.get_one::<String>("agent-id").cloned();
                let ttl = *sub_m.get_one::<u32>("ttl").unwrap();
                let enc = sub_m
                    .get_one::<String>("encoding")
                    .map(|s| s.as_str())
                    .unwrap_or("base64");
                let provider = sub_m
                    .get_one::<String>("provider")
                    .map(|s| s.as_str())
                    .unwrap_or("plain");

                // Load agent from optional path, supporting non-strict DNS for propagation
                let _agent_file = sub_m.get_one::<String>("agent-file").cloned();
                let non_strict = *sub_m.get_one::<bool>("no-dns").unwrap_or(&false);
                let ignore_dns = *sub_m.get_one::<bool>("ignore-dns").unwrap_or(&false);
                let require_strict = *sub_m
                    .get_one::<bool>("require-strict-dns")
                    .unwrap_or(&false);
                let require_dns = *sub_m.get_one::<bool>("require-dns").unwrap_or(&false);
                let agent: Agent = load_agent_with_cli_dns_policy(
                    ignore_dns,
                    require_strict,
                    require_dns,
                    non_strict,
                )
                .map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                let agent_id = agent_id_arg.unwrap_or_else(|| agent.get_id().unwrap_or_default());
                let pk = agent.get_public_key().expect("public key");
                let digest = match enc {
                    "hex" => dns_bootstrap::pubkey_digest_hex(&pk),
                    _ => dns_bootstrap::pubkey_digest_b64(&pk),
                };
                let domain_final = domain
                    .or_else(|| {
                        agent
                            .config
                            .as_ref()
                            .and_then(|c| c.jacs_agent_domain().clone())
                    })
                    .expect("domain required via --domain or jacs_agent_domain in config");

                let rr = dns_bootstrap::build_dns_record(
                    &domain_final,
                    ttl,
                    &agent_id,
                    &digest,
                    if enc == "hex" {
                        dns_bootstrap::DigestEncoding::Hex
                    } else {
                        dns_bootstrap::DigestEncoding::Base64
                    },
                );

                println!("Plain/BIND:\n{}", dns_bootstrap::emit_plain_bind(&rr));
                match provider {
                    "aws" => println!(
                        "\nRoute53 change-batch JSON:\n{}",
                        dns_bootstrap::emit_route53_change_batch(&rr)
                    ),
                    "azure" => println!(
                        "\nAzure CLI:\n{}",
                        dns_bootstrap::emit_azure_cli(
                            &rr,
                            "$RESOURCE_GROUP",
                            &domain_final,
                            "_v1.agent.jacs"
                        )
                    ),
                    "cloudflare" => println!(
                        "\nCloudflare curl:\n{}",
                        dns_bootstrap::emit_cloudflare_curl(&rr, "$ZONE_ID")
                    ),
                    _ => {}
                }
                println!(
                    "\nChecklist: Ensure DNSSEC is enabled for {domain} and DS is published at registrar.",
                    domain = domain_final
                );
            }
            Some(("create", create_matches)) => {
                // Parse args for the specific agent create command
                let filename = create_matches.get_one::<String>("filename");
                let create_keys = *create_matches.get_one::<bool>("create-keys").unwrap();
                let no_compat_key = create_matches.get_flag("no-compat-key");

                // Call the refactored handler function
                handle_agent_create_opts(filename, create_keys, no_compat_key)?;
            }
            Some(("add-compat-key", sub_m)) => {
                let config_path = sub_m.get_one::<String>("config").map(|s| s.as_str());
                let agent = load_simple_agent(config_path)?;
                let compat = agent.add_compat_key().map_err(|e| -> Box<dyn Error> {
                    Box::new(std::io::Error::other(format!(
                        "Failed to add compatibility key: {}",
                        e
                    )))
                })?;
                println!("Ecosystem compatibility key added.");
                println!("  Role:      {}", compat.role);
                println!("  Algorithm: {}", compat.algorithm);
                println!("  Kid:       {}", compat.kid);
                println!("  Public:    {}", compat.public_key_path);
                println!("  Private:   {}", compat.private_key_path);
            }
            Some(("export-jwks", sub_m)) => {
                let config_path = sub_m.get_one::<String>("config").map(|s| s.as_str());
                let agent = load_simple_agent(config_path)?;
                let jwks = agent
                    .export_compatibility_jwks()
                    .map_err(|e| -> Box<dyn Error> {
                        Box::new(std::io::Error::other(format!(
                            "Failed to export JWKS: {}",
                            e
                        )))
                    })?;
                println!("{}", serde_json::to_string_pretty(&jwks)?);
            }
            Some(("export-compat-binding", sub_m)) => {
                let config_path = sub_m.get_one::<String>("config").map(|s| s.as_str());
                let agent = load_simple_agent(config_path)?;
                let binding =
                    agent
                        .export_compatibility_key_binding()
                        .map_err(|e| -> Box<dyn Error> {
                            Box::new(std::io::Error::other(format!(
                                "Failed to export compatibility binding: {}",
                                e
                            )))
                        })?;
                println!("{}", serde_json::to_string_pretty(&binding)?);
            }
            Some(("issue-compat-binding", sub_m)) => {
                let config_path = sub_m.get_one::<String>("config").map(|s| s.as_str());
                let agent = load_simple_agent(config_path)?;
                let scope_values: Option<Vec<&str>> = sub_m
                    .get_many::<String>("scopes")
                    .map(|vals| vals.map(|s| s.as_str()).collect());
                let expires_at = sub_m.get_one::<String>("expires-at").map(|s| s.as_str());
                let binding = agent
                    .issue_compat_binding(scope_values.as_deref(), expires_at)
                    .map_err(|e| -> Box<dyn Error> {
                        Box::new(std::io::Error::other(format!(
                            "Failed to issue compatibility binding: {}",
                            e
                        )))
                    })?;
                println!("{}", serde_json::to_string_pretty(&binding)?);
            }
            Some(("verify", verify_matches)) => {
                let _agentfile = verify_matches.get_one::<String>("agent-file");
                let non_strict = *verify_matches.get_one::<bool>("no-dns").unwrap_or(&false);
                let require_dns = *verify_matches
                    .get_one::<bool>("require-dns")
                    .unwrap_or(&false);
                let require_strict = *verify_matches
                    .get_one::<bool>("require-strict-dns")
                    .unwrap_or(&false);
                let ignore_dns = *verify_matches
                    .get_one::<bool>("ignore-dns")
                    .unwrap_or(&false);
                let mut agent: Agent = load_agent_with_cli_dns_policy(
                    ignore_dns,
                    require_strict,
                    require_dns,
                    non_strict,
                )
                .map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                agent
                    .verify_self_signature()
                    .map_err(|e| -> Box<dyn Error> {
                        format!("agent self-signature verification failed: {e}").into()
                    })?;
                println!(
                    "Agent {} signature verified OK.",
                    agent.get_lookup_id().expect("jacsId")
                );
            }
            Some(("lookup", lookup_matches)) => {
                let domain = lookup_matches
                    .get_one::<String>("domain")
                    .expect("domain required");
                let skip_dns = *lookup_matches.get_one::<bool>("no-dns").unwrap_or(&false);
                let strict_dns = *lookup_matches.get_one::<bool>("strict").unwrap_or(&false);

                println!("Agent Lookup: {}\n", domain);

                // Fetch public key from well-known endpoint
                println!("Public Key (/.well-known/jacs-pubkey.json):");
                let url = format!("https://{}/.well-known/jacs-pubkey.json", domain);
                let client = reqwest::blocking::Client::builder()
                    .timeout(std::time::Duration::from_secs(10))
                    .build()
                    .expect("HTTP client");
                match client.get(&url).send() {
                    Ok(response) => {
                        if response.status().is_success() {
                            match response.json::<serde_json::Value>() {
                                Ok(json) => {
                                    println!(
                                        "  Agent ID: {}",
                                        json.get("agentId")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("Not specified")
                                    );
                                    println!(
                                        "  Algorithm: {}",
                                        json.get("algorithm")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("Not specified")
                                    );
                                    println!(
                                        "  Public Key Hash: {}",
                                        json.get("publicKeyHash")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("Not specified")
                                    );
                                    if let Some(pk) = json.get("publicKey").and_then(|v| v.as_str())
                                    {
                                        let preview = if pk.len() > 60 {
                                            format!("{}...", text_prefix(pk, 60))
                                        } else {
                                            pk.to_string()
                                        };
                                        println!("  Public Key: {}", preview);
                                    }
                                }
                                Err(e) => println!("  Error parsing response: {}", e),
                            }
                        } else {
                            println!("  HTTP error: {}", response.status());
                        }
                    }
                    Err(e) => println!("  Error fetching: {}", e),
                }

                println!();

                // DNS TXT record lookup
                if !skip_dns {
                    println!("DNS TXT Record (_v1.agent.jacs.{}):", domain);
                    let owner = format!("_v1.agent.jacs.{}", domain.trim_end_matches('.'));
                    let lookup_result = if strict_dns {
                        dns_bootstrap::resolve_txt_dnssec(&owner)
                    } else {
                        dns_bootstrap::resolve_txt_insecure(&owner)
                    };
                    match lookup_result {
                        Ok(txt) => {
                            // Parse the TXT record
                            match dns_bootstrap::parse_agent_txt(&txt) {
                                Ok(parsed) => {
                                    println!("  Version: {}", parsed.v);
                                    println!("  Agent ID: {}", parsed.jacs_agent_id);
                                    println!("  Algorithm: {:?}", parsed.alg);
                                    println!("  Encoding: {:?}", parsed.enc);
                                    println!("  Public Key Hash: {}", parsed.digest);
                                }
                                Err(e) => println!("  Error parsing TXT: {}", e),
                            }
                            println!("  Raw TXT: {}", txt);
                        }
                        Err(e) => {
                            println!("  No DNS TXT record found: {}", e);
                            if strict_dns {
                                println!("  (Strict DNSSEC validation was required)");
                            }
                        }
                    }
                } else {
                    println!("DNS TXT Record: Skipped (--no-dns)");
                }
            }
            Some(("rotate-keys", sub_m)) => {
                let config_path = sub_m.get_one::<String>("config").map(|s| s.as_str());
                let algorithm = sub_m.get_one::<String>("algorithm").map(|s| s.as_str());

                let agent = load_simple_agent(config_path)?;

                let result = jacs::simple::advanced::rotate(&agent, algorithm).map_err(
                    |e| -> Box<dyn Error> {
                        Box::new(std::io::Error::other(format!("Key rotation failed: {}", e)))
                    },
                )?;

                println!("Key rotation successful.");
                println!("  Agent ID:          {}", result.jacs_id);
                println!("  Old version:       {}", result.old_version);
                println!("  New version:       {}", result.new_version);
                println!("  New key hash:      {}", result.new_public_key_hash);
                if result.transition_proof.is_some() {
                    println!("  Transition proof:  present");
                }
            }
            Some(("keys-list", sub_m)) => {
                let config_path = sub_m.get_one::<String>("config");
                let config_p = config_path
                    .map(|s| s.as_str())
                    .unwrap_or("./jacs.config.json");

                let config =
                    jacs::config::Config::from_file(config_p).map_err(|e| -> Box<dyn Error> {
                        Box::new(std::io::Error::other(format!(
                            "Failed to load config: {}",
                            e
                        )))
                    })?;
                jacs::agent::Agent::verify_existing_config_before_use(&config).map_err(
                    |error| -> Box<dyn Error> {
                        Box::new(std::io::Error::other(format!(
                            "Refusing key listing from unverified config: {}",
                            error
                        )))
                    },
                )?;

                let key_dir = config
                    .resolve_config_relative_path(
                        config
                            .jacs_key_directory()
                            .as_deref()
                            .unwrap_or("./jacs_keys"),
                    )
                    .map_err(|error| -> Box<dyn Error> {
                        Box::new(std::io::Error::other(format!(
                            "Failed to resolve configured key directory: {}",
                            error
                        )))
                    })?;
                let algo = config
                    .jacs_agent_key_algorithm()
                    .as_deref()
                    .unwrap_or("unknown");
                let pub_name = config
                    .jacs_agent_public_key_filename()
                    .as_deref()
                    .unwrap_or("jacs.public.pem");

                // Show active key
                let active_path = key_dir.join(pub_name);
                if active_path.exists() {
                    let meta = std::fs::metadata(&active_path).ok();
                    let modified = meta
                        .and_then(|m| m.modified().ok())
                        .map(|t| {
                            let duration =
                                t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                            format!("{}s since epoch", duration.as_secs())
                        })
                        .unwrap_or_else(|| "unknown".to_string());
                    println!(
                        "Active:   {} (algorithm: {}, modified: {})",
                        active_path.display(),
                        algo,
                        modified
                    );
                } else {
                    println!(
                        "Active:   (no public key found at {})",
                        active_path.display()
                    );
                }

                // Scan for archived keys
                let mut archived: Vec<(String, String)> = Vec::new();
                if let Ok(entries) = std::fs::read_dir(&key_dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().to_string();
                        // Archived keys look like: jacs.public.{uuid}.pem
                        if name.ends_with(".pem")
                            && name.starts_with("jacs.public.")
                            && name != pub_name
                        {
                            let modified = entry
                                .metadata()
                                .ok()
                                .and_then(|m| m.modified().ok())
                                .map(|t| {
                                    let duration =
                                        t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                                    format!("{}s since epoch", duration.as_secs())
                                })
                                .unwrap_or_else(|| "unknown".to_string());
                            archived.push((name, modified));
                        }
                    }
                }

                if archived.is_empty() {
                    println!("Archived: (none)");
                } else {
                    archived.sort_by(|a, b| b.1.cmp(&a.1));
                    for (name, modified) in &archived {
                        println!(
                            "Archived: {}/{} (modified: {})",
                            key_dir.display(),
                            name,
                            modified
                        );
                    }
                }
            }
            Some(("repair", sub_m)) => {
                use jacs::keystore::RotationJournal;
                use jacs::simple::SimpleAgent;

                let config_path = sub_m.get_one::<String>("config");
                let config_p = config_path
                    .map(|s| s.as_str())
                    .unwrap_or("./jacs.config.json");

                let config =
                    jacs::config::Config::from_file(config_p).map_err(|e| -> Box<dyn Error> {
                        Box::new(std::io::Error::other(format!(
                            "Failed to load config: {}",
                            e
                        )))
                    })?;
                jacs::agent::Agent::verify_existing_config_before_use(&config).map_err(
                    |error| -> Box<dyn Error> {
                        Box::new(std::io::Error::other(format!(
                            "Refusing repair path selection from unverified config: {}",
                            error
                        )))
                    },
                )?;

                let key_dir = config
                    .resolve_config_relative_path(
                        config
                            .jacs_key_directory()
                            .as_deref()
                            .unwrap_or("./jacs_keys"),
                    )
                    .map_err(|error| -> Box<dyn Error> {
                        Box::new(std::io::Error::other(format!(
                            "Failed to resolve configured key directory: {}",
                            error
                        )))
                    })?;
                let key_dir = key_dir.to_str().ok_or_else(|| -> Box<dyn Error> {
                    Box::new(std::io::Error::other(
                        "Configured key directory is not valid UTF-8",
                    ))
                })?;

                let journal_path = RotationJournal::journal_path(key_dir);
                if RotationJournal::load(&journal_path).is_some() {
                    println!(
                        "Incomplete rotation detected (journal at {}). Loading agent to trigger auto-repair...",
                        journal_path
                    );
                    // Loading the agent validates the journal, historical config,
                    // direct-child transition proof, and then performs auto-repair.
                    let _agent =
                        SimpleAgent::load(Some(config_p), None).map_err(|e| -> Box<dyn Error> {
                            Box::new(std::io::Error::other(format!("Repair failed: {}", e)))
                        })?;
                    // Check if journal was cleaned up
                    if RotationJournal::load(&journal_path).is_none() {
                        println!("Config repaired successfully. Journal cleaned up.");
                    } else {
                        println!(
                            "Warning: Journal still present after load. Manual intervention may be needed."
                        );
                    }
                } else {
                    println!("No incomplete rotation detected. Nothing to repair.");
                }
            }
            _ => println!("please enter subcommand see jacs agent --help"),
        },

        Some(("document", document_matches)) => match document_matches.subcommand() {
            Some(("create", create_matches)) => {
                let filename = create_matches.get_one::<String>("filename");
                let outputfilename = create_matches.get_one::<String>("output");
                let directory = create_matches.get_one::<String>("directory");
                let _verbose = *create_matches.get_one::<bool>("verbose").unwrap_or(&false);
                let no_save = *create_matches.get_one::<bool>("no-save").unwrap_or(&false);
                let json_output = *create_matches.get_one::<bool>("json").unwrap_or(&false);
                let _agentfile = create_matches.get_one::<String>("agent-file");
                let schema = create_matches.get_one::<String>("schema");
                let attachments = create_matches
                    .get_one::<String>("attach")
                    .map(|s| s.as_str());
                let embed: Option<bool> = create_matches.get_one::<bool>("embed").copied();

                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;

                let outputs = create_documents(
                    &mut agent,
                    filename,
                    directory,
                    outputfilename,
                    attachments,
                    embed,
                    no_save,
                    schema,
                )?;

                if json_output {
                    print_json_pretty(&serde_json::json!({
                        "status": "created",
                        "documents": outputs,
                    }))?;
                } else if no_save {
                    for output in outputs {
                        if let Some(document) = output.document {
                            println!("{}", serde_json::to_string(&document)?);
                        }
                    }
                } else {
                    for output in outputs {
                        if let Some(path) = output.saved_path {
                            println!("Saved signed document: {}", path);
                        }
                    }
                }
            }
            // TODO copy for sharing
            // Some(("copy", create_matches)) => {
            Some(("update", create_matches)) => {
                let new_filename = create_matches.get_one::<String>("new").unwrap();
                let original_filename = create_matches.get_one::<String>("filename").unwrap();
                let outputfilename = create_matches.get_one::<String>("output");
                let _verbose = *create_matches.get_one::<bool>("verbose").unwrap_or(&false);
                let no_save = *create_matches.get_one::<bool>("no-save").unwrap_or(&false);
                let _agentfile = create_matches.get_one::<String>("agent-file");
                let schema = create_matches.get_one::<String>("schema");
                let attachments = create_matches
                    .get_one::<String>("attach")
                    .map(|s| s.as_str());
                let embed: Option<bool> = create_matches.get_one::<bool>("embed").copied();

                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;

                let attachment_links = agent.parse_attachement_arg(attachments);
                update_documents(
                    &mut agent,
                    new_filename,
                    original_filename,
                    outputfilename,
                    attachment_links,
                    embed,
                    no_save,
                    schema,
                )?;
            }
            Some(("sign-agreement", create_matches)) => {
                let filename = create_matches.get_one::<String>("filename");
                let directory = create_matches.get_one::<String>("directory");
                let _verbose = *create_matches.get_one::<bool>("verbose").unwrap_or(&false);
                let _agentfile = create_matches.get_one::<String>("agent-file");
                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                let schema = create_matches.get_one::<String>("schema");
                let _no_save = *create_matches.get_one::<bool>("no-save").unwrap_or(&false);

                // Use updated set_file_list with storage
                sign_documents(&mut agent, schema, filename, directory)?;
            }
            Some(("check-agreement", create_matches)) => {
                let filename = create_matches.get_one::<String>("filename");
                let directory = create_matches.get_one::<String>("directory");
                let _agentfile = create_matches.get_one::<String>("agent-file");
                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                let schema = create_matches.get_one::<String>("schema");

                // Use updated set_file_list with storage
                let _files: Vec<String> = default_set_file_list(filename, directory, None)
                    .map_err(|e| -> Box<dyn Error> {
                        format!("failed to determine file list from --filename/--directory: {e}")
                            .into()
                    })?;
                check_agreement(&mut agent, schema, filename, directory)?;
            }
            Some(("create-agreement", create_matches)) => {
                let filename = create_matches.get_one::<String>("filename");
                let directory = create_matches.get_one::<String>("directory");
                let _verbose = *create_matches.get_one::<bool>("verbose").unwrap_or(&false);
                let _agentfile = create_matches.get_one::<String>("agent-file");

                let schema = create_matches.get_one::<String>("schema");
                let no_save = *create_matches.get_one::<bool>("no-save").unwrap_or(&false);
                let agentids: Vec<String> = create_matches // Corrected reference to create_matches
                    .get_many::<String>("agentids")
                    .unwrap_or_default()
                    .map(|s| s.to_string())
                    .collect();

                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                // Use updated set_file_list with storage
                let _ =
                    create_agreement(&mut agent, agentids, filename, schema, no_save, directory);
            }

            Some(("verify", verify_matches)) => {
                let filename = verify_matches.get_one::<String>("filename");
                let directory = verify_matches.get_one::<String>("directory");
                let _verbose = *verify_matches.get_one::<bool>("verbose").unwrap_or(&false);
                let _agentfile = verify_matches.get_one::<String>("agent-file");
                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                let schema = verify_matches.get_one::<String>("schema");
                // Use updated set_file_list with storage
                verify_documents(&mut agent, schema, filename, directory)?;
            }

            Some(("extract", extract_matches)) => {
                let filename = extract_matches.get_one::<String>("filename");
                let directory = extract_matches.get_one::<String>("directory");
                let _verbose = *extract_matches.get_one::<bool>("verbose").unwrap_or(&false);
                let _agentfile = extract_matches.get_one::<String>("agent-file");
                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                let schema = extract_matches.get_one::<String>("schema");
                // Use updated set_file_list with storage
                let _files: Vec<String> = default_set_file_list(filename, directory, None)
                    .map_err(|e| -> Box<dyn Error> {
                        format!("failed to determine file list from --filename/--directory: {e}")
                            .into()
                    })?;
                // extract the contents but do not save
                extract_documents(&mut agent, schema, filename, directory)?;
            }

            _ => println!("please enter subcommand see jacs document --help"),
        },
        #[cfg(feature = "agreements")]
        Some(("agreement-v2", agreement_matches)) => match agreement_matches.subcommand() {
            Some(("create", sub_m)) => {
                let input_raw = read_json_arg(sub_m.get_one::<String>("input").unwrap())?;
                let input: jacs::agreements::v2::CreateAgreementV2 =
                    serde_json::from_value(jacs::strict_json::parse_strict_json(&input_raw)?)?;
                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                let doc = jacs::agreements::v2::create_with_agent(&mut agent, input)?;
                print_json_pretty(&doc.value)?;
            }
            Some(("apply", sub_m)) => {
                let agreement = read_json_arg(sub_m.get_one::<String>("agreement").unwrap())?;
                let mutation_raw = read_json_arg(sub_m.get_one::<String>("mutation").unwrap())?;
                let mutation: jacs::agreements::v2::AgreementV2Mutation =
                    serde_json::from_value(jacs::strict_json::parse_strict_json(&mutation_raw)?)?;
                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                let doc = jacs::agreements::v2::apply_with_agent(&mut agent, &agreement, mutation)?;
                print_json_pretty(&doc.value)?;
            }
            Some(("sign", sub_m)) => {
                let agreement = read_json_arg(sub_m.get_one::<String>("agreement").unwrap())?;
                let role = sub_m
                    .get_one::<String>("role")
                    .map(|s| s.as_str())
                    .unwrap_or("signer");
                let role = parse_agreement_v2_role(role)?;
                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                let doc = jacs::agreements::v2::sign_with_agent(&mut agent, &agreement, role)?;
                print_json_pretty(&doc.value)?;
            }
            Some(("verify", sub_m)) => {
                let agreement = read_json_arg(sub_m.get_one::<String>("agreement").unwrap())?;
                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                let report = jacs::agreements::v2::verify_with_agent(&mut agent, &agreement)?;
                print_json_pretty(&report)?;
                if !report.valid {
                    let agreement_id = jacs::strict_json::parse_strict_json(&agreement)
                        .ok()
                        .and_then(|v| v.get("jacsId").and_then(|id| id.as_str()).map(String::from))
                        .unwrap_or_else(|| "unknown".to_string());
                    tracing::warn!(
                        event = "agreement_v2_verify_invalid",
                        agreement_id = %agreement_id,
                        errors = ?report.errors,
                        "agreement v2 verification failed"
                    );
                    process::exit(1);
                }
            }
            Some(("detect-conflict", sub_m)) => {
                let base = read_json_arg(sub_m.get_one::<String>("base").unwrap())?;
                let left = read_json_arg(sub_m.get_one::<String>("left").unwrap())?;
                let right = read_json_arg(sub_m.get_one::<String>("right").unwrap())?;
                let analysis = jacs::agreements::v2::detect_branch_conflict(&base, &left, &right)?;
                print_json_pretty(&analysis)?;
            }
            Some(("merge-transcript", sub_m)) => {
                let base = read_json_arg(sub_m.get_one::<String>("base").unwrap())?;
                let left = read_json_arg(sub_m.get_one::<String>("left").unwrap())?;
                let right = read_json_arg(sub_m.get_one::<String>("right").unwrap())?;
                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                let doc = jacs::agreements::v2::merge_transcript_branches_with_agent(
                    &mut agent, &base, &left, &right,
                )?;
                print_json_pretty(&doc.value)?;
            }
            Some(("resolve-conflict", sub_m)) => {
                let base = read_json_arg(sub_m.get_one::<String>("base").unwrap())?;
                let previous = read_json_arg(sub_m.get_one::<String>("previous").unwrap())?;
                let side = read_json_arg(sub_m.get_one::<String>("side").unwrap())?;
                let mutation_raw = read_json_arg(sub_m.get_one::<String>("mutation").unwrap())?;
                let mutation: jacs::agreements::v2::AgreementV2Mutation =
                    serde_json::from_value(jacs::strict_json::parse_strict_json(&mutation_raw)?)?;
                let mut agent: Agent = load_agent().map_err(|e| -> Box<dyn Error> {
                    format!("failed to load agent from config (expected ./jacs.config.json or $JACS_CONFIG). Run 'jacs config create' and 'jacs agent create' first. cause: {e}").into()
                })?;
                let doc = jacs::agreements::v2::resolve_branch_conflict_with_agent(
                    &mut agent, &base, &previous, &side, mutation,
                )?;
                print_json_pretty(&doc.value)?;
            }
            Some(("export-vc", sub_m)) => {
                let agreement = read_json_arg(sub_m.get_one::<String>("agreement").unwrap())?;
                let config_path = sub_m.get_one::<String>("config").map(|s| s.as_str());
                let agent = load_simple_agent(config_path)?;
                let vc =
                    agent
                        .export_agreement_v2_as_vc(&agreement)
                        .map_err(|e| -> Box<dyn Error> {
                            Box::new(std::io::Error::other(format!(
                                "Failed to export Agreement-v2 VC: {}",
                                e
                            )))
                        })?;
                println!("{}", serde_json::to_string_pretty(&vc)?);
            }
            _ => {
                eprintln!("No agreement-v2 subcommand given. Run `jacs agreement-v2 --help`.");
                process::exit(2);
            }
        },
        #[cfg(not(feature = "agreements"))]
        Some(("agreement-v2", _)) => {
            eprintln!("agreement-v2 support not compiled.");
            process::exit(1);
        }
        Some(("key", key_matches)) => match key_matches.subcommand() {
            Some(("reencrypt", _reencrypt_matches)) => {
                use jacs::crypt::aes_encrypt::password_requirements;

                // Load the agent first to find the key file
                let agent = load_simple_agent(None)?;

                println!("Re-encrypting private key.\n");

                // Get old password
                println!("Enter current password:");
                let old_password = read_password().map_err(|e| -> Box<dyn Error> {
                    Box::new(std::io::Error::other(format!(
                        "Error reading password: {}",
                        e
                    )))
                })?;

                if old_password.is_empty() {
                    eprintln!("Error: current password cannot be empty.");
                    process::exit(1);
                }

                // Get new password
                println!("\n{}", password_requirements());
                println!("\nEnter new password:");
                let new_password = read_password().map_err(|e| -> Box<dyn Error> {
                    Box::new(std::io::Error::other(format!(
                        "Error reading password: {}",
                        e
                    )))
                })?;

                println!("Confirm new password:");
                let new_password_confirm = read_password().map_err(|e| -> Box<dyn Error> {
                    Box::new(std::io::Error::other(format!(
                        "Error reading password: {}",
                        e
                    )))
                })?;

                if new_password != new_password_confirm {
                    eprintln!("Error: new passwords do not match.");
                    process::exit(1);
                }

                jacs::simple::advanced::reencrypt_key(&agent, &old_password, &new_password)
                    .map_err(|e| -> Box<dyn Error> {
                        Box::new(std::io::Error::other(format!(
                            "Re-encryption failed: {}",
                            e
                        )))
                    })?;

                println!("Private key re-encrypted successfully.");
            }
            _ => println!("please enter subcommand see jacs key --help"),
        },
        #[cfg(feature = "mcp")]
        Some(("mcp", mcp_matches)) => match mcp_matches.subcommand() {
            Some(("install", _)) => {
                eprintln!("`jacs mcp install` is no longer needed.");
                eprintln!("MCP is built into the jacs binary. Use `jacs mcp` to serve.");
                process::exit(0);
            }
            Some(("run", _)) => {
                eprintln!("`jacs mcp run` is no longer needed.");
                eprintln!("Use `jacs mcp` directly to start the MCP server.");
                process::exit(0);
            }
            _ => {
                // Observability (CLAUDE.md norm): the subscriber is installed
                // at the top of main() via init_cli_tracing() for EVERY
                // command (Issue 016). init_logging() writes to STDERR (never
                // STDOUT — that is the JSON-RPC transport) and honors
                // RUST_LOG. This call is a try_init no-op kept as a safety
                // net so the serve path can never start silent even if the
                // early init is refactored away.
                jacs::observability::init_logging();
                let profile_str = mcp_matches.get_one::<String>("profile").map(|s| s.as_str());
                let profile = match jacs_mcp::Profile::resolve(profile_str) {
                    Ok(profile) => profile,
                    Err(error) => {
                        tracing::error!(
                            event = "mcp_profile_invalid",
                            profile = error.value(),
                            allowed_profiles = "verify-only,local-sign,trust-admin,legacy-core",
                            "MCP profile selection failed"
                        );
                        eprintln!("{error}");
                        process::exit(2);
                    }
                };
                // Emitted to STDERR by the subscriber above; the operator gets a
                // startup line and stdout stays clean for the JSON-RPC transport.
                tracing::info!(
                    event = "mcp_server_starting",
                    profile = %profile,
                    "Starting JACS MCP server (stdio transport)"
                );
                let config_path = match mcp_matches.get_one::<String>("config") {
                    Some(path) => Some(path.clone()),
                    None => match std::env::var("JACS_CONFIG") {
                        Ok(path) => Some(path),
                        Err(std::env::VarError::NotPresent) => None,
                        Err(std::env::VarError::NotUnicode(_)) => {
                            return Err(Box::new(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "JACS_CONFIG is not valid Unicode",
                            )));
                        }
                    },
                };
                let server = if profile == jacs_mcp::Profile::LocalSign {
                    let path = config_path.as_deref().ok_or_else(|| {
                        tracing::warn!(event = "mcp_local_signing_denied", reason = "config_required",
                            "Local signing requires an explicit existing config");
                        std::io::Error::new(std::io::ErrorKind::InvalidInput,
                            "local-sign requires --config <existing signed jacs.config.json> or JACS_CONFIG; run jacs init first")
                    })?;
                    jacs_mcp::JacsMcpServer::local_signing_from_config(path).map_err(|error| {
                        tracing::warn!(event = "mcp_local_signing_denied", reason = %error,
                            "Local signing startup refused");
                        error
                    })?
                } else {
                    match config_path {
                        Some(path) => {
                            let (agent, _info) =
                                jacs_mcp::load_public_agent_from_config_path_with_info(path)?;
                            jacs_mcp::JacsMcpServer::with_profile(agent, profile)
                        }
                        None => jacs_mcp::JacsMcpServer::verification_only(),
                    }
                };
                let rt = tokio::runtime::Runtime::new()?;
                rt.block_on(jacs_mcp::serve_stdio(server))?;
            }
        },
        #[cfg(not(feature = "mcp"))]
        Some(("mcp", _)) => {
            eprintln!(
                "MCP support not compiled. Install with default features: cargo install jacs-cli"
            );
            process::exit(1);
        }
        Some(("ap2", ap2_matches)) => match ap2_matches.subcommand() {
            Some(("export-mandate", sub_m)) => {
                let checkout_json = read_json_arg(sub_m.get_one::<String>("input").unwrap())?;
                let config_path = sub_m.get_one::<String>("config").map(|s| s.as_str());
                let agent = load_simple_agent(config_path)?;
                let mandate =
                    agent
                        .export_ap2_mandate(&checkout_json)
                        .map_err(|e| -> Box<dyn Error> {
                            Box::new(std::io::Error::other(format!(
                                "Failed to export AP2 mandate: {}",
                                e
                            )))
                        })?;
                println!("{}", serde_json::to_string_pretty(&mandate)?);
            }
            _ => {
                eprintln!(
                    "Unknown ap2 command. Try: jacs ap2 export-mandate --input <JSON, path, or - for stdin>"
                );
                process::exit(1);
            }
        },
        Some(("a2a", a2a_matches)) => match a2a_matches.subcommand() {
            Some(("assess", assess_matches)) => {
                use jacs::a2a::AgentCard;
                use jacs::a2a::trust::{A2ATrustPolicy, assess_a2a_agent};

                let source = assess_matches.get_one::<String>("source").unwrap();
                let policy_str = assess_matches
                    .get_one::<String>("policy")
                    .map(|s| s.as_str())
                    .unwrap_or("verified");
                let json_output = *assess_matches.get_one::<bool>("json").unwrap_or(&false);

                let policy = A2ATrustPolicy::from_str_loose(policy_str)
                    .map_err(|e| Box::<dyn Error>::from(format!("Invalid policy: {}", e)))?;

                // Load the Agent Card from file or URL
                let card_json = if source.starts_with("http://") || source.starts_with("https://") {
                    let client = reqwest::blocking::Client::builder()
                        .timeout(std::time::Duration::from_secs(10))
                        .build()
                        .map_err(|e| format!("HTTP client error: {}", e))?;
                    client
                        .get(source.as_str())
                        .send()
                        .map_err(|e| format!("Fetch failed: {}", e))?
                        .text()
                        .map_err(|e| format!("Read body failed: {}", e))?
                } else {
                    std::fs::read_to_string(source)
                        .map_err(|e| format!("Read file failed: {}", e))?
                };

                let card_value = jacs::strict_json::parse_strict_json(&card_json)
                    .map_err(|e| format!("Invalid Agent Card JSON: {}", e))?;
                let card: AgentCard = serde_json::from_value(card_value)
                    .map_err(|e| format!("Invalid Agent Card JSON: {}", e))?;

                // Create an empty agent for assessment context
                let agent = jacs::get_empty_agent();
                let assessment = assess_a2a_agent(&agent, &card, policy);

                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&assessment)
                            .expect("assessment serialization")
                    );
                } else {
                    println!("Agent:       {}", card.name);
                    println!(
                        "Agent ID:    {}",
                        assessment.agent_id.as_deref().unwrap_or("(not specified)")
                    );
                    println!("Policy:      {}", assessment.policy);
                    println!("Trust Level: {}", assessment.trust_level);
                    println!(
                        "Allowed:     {}",
                        if assessment.allowed { "YES" } else { "NO" }
                    );
                    println!("JACS Ext:    {}", assessment.jacs_registered);
                    println!("Reason:      {}", assessment.reason);
                    if !assessment.allowed {
                        process::exit(1);
                    }
                }
            }
            Some(("trust", trust_matches)) => {
                use jacs::a2a::AgentCard;
                use jacs::trust;

                let source = trust_matches.get_one::<String>("source").unwrap();

                // Load the Agent Card from file or URL
                let card_json = if source.starts_with("http://") || source.starts_with("https://") {
                    let client = reqwest::blocking::Client::builder()
                        .timeout(std::time::Duration::from_secs(10))
                        .build()
                        .map_err(|e| format!("HTTP client error: {}", e))?;
                    client
                        .get(source.as_str())
                        .send()
                        .map_err(|e| format!("Fetch failed: {}", e))?
                        .text()
                        .map_err(|e| format!("Read body failed: {}", e))?
                } else {
                    std::fs::read_to_string(source)
                        .map_err(|e| format!("Read file failed: {}", e))?
                };

                let card_value = jacs::strict_json::parse_strict_json(&card_json)
                    .map_err(|e| format!("Invalid Agent Card JSON: {}", e))?;
                let card: AgentCard = serde_json::from_value(card_value)
                    .map_err(|e| format!("Invalid Agent Card JSON: {}", e))?;

                // Extract agent ID and version from metadata
                let agent_id = card
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get("jacsId"))
                    .and_then(|v| v.as_str())
                    .ok_or("Agent Card has no jacsId in metadata")?;
                let agent_version = card
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get("jacsVersion"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");

                let key = format!("{}:{}", agent_id, agent_version);

                // Add to trust store with the card JSON as the public key PEM
                // (the trust store stores agent metadata; public key comes from
                //  well-known endpoints or DNS in practice)
                trust::trust_a2a_card(&key, &card_json)?;

                println!(
                    "Saved unverified A2A Agent Card bookmark '{}' ({})",
                    card.name, agent_id
                );
                println!("  Version: {}", agent_version);
                println!("  Bookmark key: {}", key);
                println!(
                    "  This entry is not cryptographically trusted until verified JACS identity material is added."
                );
            }
            Some(("discover", discover_matches)) => {
                use jacs::a2a::AgentCard;
                use jacs::a2a::trust::{A2ATrustPolicy, assess_a2a_agent};

                let base_url = discover_matches.get_one::<String>("url").unwrap();
                let json_output = *discover_matches.get_one::<bool>("json").unwrap_or(&false);
                let policy_str = discover_matches
                    .get_one::<String>("policy")
                    .map(|s| s.as_str())
                    .unwrap_or("verified");

                let policy = A2ATrustPolicy::from_str_loose(policy_str)
                    .map_err(|e| Box::<dyn Error>::from(format!("Invalid policy: {}", e)))?;

                // Construct the well-known URL
                let trimmed = base_url.trim_end_matches('/');
                let card_url = format!("{}/.well-known/agent-card.json", trimmed);

                let client = reqwest::blocking::Client::builder()
                    .timeout(std::time::Duration::from_secs(10))
                    .build()
                    .map_err(|e| format!("HTTP client error: {}", e))?;

                let response = client
                    .get(&card_url)
                    .send()
                    .map_err(|e| format!("Failed to fetch {}: {}", card_url, e))?;

                if !response.status().is_success() {
                    eprintln!(
                        "Failed to discover agent at {}: HTTP {}",
                        card_url,
                        response.status()
                    );
                    process::exit(1);
                }

                let card_json = response
                    .text()
                    .map_err(|e| format!("Read body failed: {}", e))?;

                let card_value = jacs::strict_json::parse_strict_json(&card_json)
                    .map_err(|e| format!("Invalid Agent Card JSON at {}: {}", card_url, e))?;
                let card: AgentCard = serde_json::from_value(card_value)
                    .map_err(|e| format!("Invalid Agent Card JSON at {}: {}", card_url, e))?;

                if json_output {
                    // Print the full Agent Card
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&card).expect("card serialization")
                    );
                } else {
                    // Human-readable summary
                    println!("Discovered A2A Agent: {}", card.name);
                    println!("  Description: {}", card.description);
                    println!("  Version:     {}", card.version);
                    println!("  Protocol:    {}", card.protocol_versions.join(", "));

                    // Show interfaces
                    for iface in &card.supported_interfaces {
                        println!("  Endpoint:    {} ({})", iface.url, iface.protocol_binding);
                    }

                    // Show skills
                    if !card.skills.is_empty() {
                        println!("  Skills:");
                        for skill in &card.skills {
                            println!("    - {} ({})", skill.name, skill.id);
                        }
                    }

                    // JACS extension check
                    let has_jacs = card
                        .capabilities
                        .extensions
                        .as_ref()
                        .map(|exts| exts.iter().any(|e| e.uri == jacs::a2a::JACS_EXTENSION_URI))
                        .unwrap_or(false);
                    println!("  JACS:        {}", if has_jacs { "YES" } else { "NO" });

                    // Trust assessment
                    let agent = jacs::get_empty_agent();
                    let assessment = assess_a2a_agent(&agent, &card, policy);
                    println!(
                        "  Trust:       {} ({})",
                        assessment.trust_level, assessment.reason
                    );
                    if !assessment.allowed {
                        println!(
                            "  WARNING:     Agent not allowed under '{}' policy",
                            policy_str
                        );
                    }
                }
            }
            Some(("serve", serve_matches)) => {
                let port = *serve_matches.get_one::<u16>("port").unwrap();
                let host = serve_matches
                    .get_one::<String>("host")
                    .map(|s| s.as_str())
                    .unwrap_or("127.0.0.1");
                let canonical_origin = resolve_a2a_serve_origin(
                    host,
                    port,
                    serve_matches
                        .get_one::<String>("origin")
                        .map(String::as_str),
                )
                .map_err(std::io::Error::other)?;

                // Load or quickstart the agent
                ensure_cli_private_key_password().map_err(|e| -> Box<dyn Error> {
                    Box::new(std::io::Error::other(format!(
                        "Password bootstrap failed: {}\n\n{}",
                        e,
                        quickstart_password_bootstrap_help()
                    )))
                })?;
                let (simple_agent, info) = jacs::simple::advanced::quickstart(
                    "jacs-agent",
                    &canonical_origin,
                    Some("JACS A2A agent"),
                    None,
                    None,
                )
                .map_err(|e| wrap_quickstart_error_with_password_help("Failed to load agent", e))?;

                // Generate a card whose signed interface URL names the exact
                // loopback listener, or the explicit public TLS origin. Load
                // the core Agent so the CLI can pass that card through the
                // identity-bound generator without mutating persistent agent
                // metadata just to select a serving origin.
                drop(simple_agent);
                let mut agent = load_agent()?;
                let (agent_card, documents) =
                    generate_a2a_serve_documents_for_algorithm(
                        &mut agent,
                        &canonical_origin,
                        serve_matches.get_one::<String>("a2a-algorithm").map(String::as_str),
                    ).map_err(
                        |e| -> Box<dyn Error> {
                            Box::new(std::io::Error::other(format!(
                                "Failed to generate well-known documents: {} (default: --a2a-algorithm ML-DSA-87; explicit compatibility: --a2a-algorithm ES256)",
                                e
                            )))
                        },
                    )?;

                // Build a lookup map: path -> JSON body
                let mut routes: std::collections::HashMap<String, String> =
                    std::collections::HashMap::new();
                for (path, value) in &documents {
                    routes.insert(
                        path.clone(),
                        serde_json::to_string_pretty(value).unwrap_or_default(),
                    );
                }

                let addr = a2a_bind_address(host, port);
                let server = tiny_http::Server::http(&addr)
                    .map_err(|e| format!("Failed to start server on {}: {}", addr, e))?;

                println!("A2A listener: http://{}", addr);
                println!("Canonical discovery origin: {}", canonical_origin);
                println!("  Agent: {} ({})", agent_card.name, info.agent_id);
                println!("  Endpoints:");
                for path in routes.keys() {
                    println!("    {}{}", canonical_origin, path);
                }
                println!("\nPress Ctrl+C to stop.");

                for request in server.incoming_requests() {
                    let url = request.url().to_string();
                    if let Some(body) = routes.get(&url) {
                        let response = tiny_http::Response::from_string(body.clone()).with_header(
                            tiny_http::Header::from_bytes(
                                &b"Content-Type"[..],
                                &b"application/json"[..],
                            )
                            .unwrap(),
                        );
                        let _ = request.respond(response);
                    } else {
                        let response =
                            tiny_http::Response::from_string("{\"error\": \"not found\"}")
                                .with_status_code(404)
                                .with_header(
                                    tiny_http::Header::from_bytes(
                                        &b"Content-Type"[..],
                                        &b"application/json"[..],
                                    )
                                    .unwrap(),
                                );
                        let _ = request.respond(response);
                    }
                }
            }
            Some(("quickstart", qs_matches)) => {
                let port = *qs_matches.get_one::<u16>("port").unwrap();
                let host = qs_matches
                    .get_one::<String>("host")
                    .map(|s| s.as_str())
                    .unwrap_or("127.0.0.1");
                let canonical_origin = resolve_a2a_serve_origin(
                    host,
                    port,
                    qs_matches.get_one::<String>("origin").map(String::as_str),
                )
                .map_err(std::io::Error::other)?;
                let algorithm = qs_matches
                    .get_one::<String>("algorithm")
                    .map(|s| s.as_str());
                let name = qs_matches
                    .get_one::<String>("name")
                    .map(|s| s.as_str())
                    .unwrap_or("jacs-agent");
                let domain = qs_matches
                    .get_one::<String>("domain")
                    .map(|s| s.as_str())
                    .unwrap_or("localhost");
                let description = qs_matches
                    .get_one::<String>("description")
                    .map(|s| s.as_str());

                // Create or load the agent via quickstart
                ensure_cli_private_key_password().map_err(|e| -> Box<dyn Error> {
                    Box::new(std::io::Error::other(format!(
                        "Password bootstrap failed: {}\n\n{}",
                        e,
                        quickstart_password_bootstrap_help()
                    )))
                })?;
                let (simple_agent, info) =
                    jacs::simple::advanced::quickstart(name, domain, description, algorithm, None)
                        .map_err(|e| {
                            wrap_quickstart_error_with_password_help(
                                "Failed to quickstart agent",
                                e,
                            )
                        })?;

                drop(simple_agent);
                let mut agent = load_agent()?;
                let (agent_card, documents) =
                    generate_a2a_serve_documents_for_algorithm(
                        &mut agent,
                        &canonical_origin,
                        qs_matches.get_one::<String>("a2a-algorithm").map(String::as_str),
                    ).map_err(
                        |e| -> Box<dyn Error> {
                            Box::new(std::io::Error::other(format!(
                                "Failed to generate well-known documents: {} (default: --a2a-algorithm ML-DSA-87; explicit compatibility: --a2a-algorithm ES256)",
                                e
                            )))
                        },
                    )?;

                // Build route map
                let mut routes: std::collections::HashMap<String, String> =
                    std::collections::HashMap::new();
                for (path, value) in &documents {
                    routes.insert(
                        path.clone(),
                        serde_json::to_string_pretty(value).unwrap_or_default(),
                    );
                }

                let addr = a2a_bind_address(host, port);
                let server = tiny_http::Server::http(&addr)
                    .map_err(|e| format!("Failed to start server on {}: {}", addr, e))?;

                println!("A2A Quickstart");
                println!("==============");
                println!("Agent: {} ({})", agent_card.name, info.agent_id);
                println!("Algorithm: {}", algorithm.unwrap_or("pq2025"));
                println!("Listener: http://{}", addr);
                println!("Canonical origin: {}", canonical_origin);
                println!();
                println!(
                    "Discovery URL: {}/.well-known/agent-card.json",
                    canonical_origin
                );
                println!();
                println!("Endpoints:");
                for path in routes.keys() {
                    println!("  {}{}", canonical_origin, path);
                }
                println!();
                println!("Press Ctrl+C to stop.");

                for request in server.incoming_requests() {
                    let url = request.url().to_string();
                    if let Some(body) = routes.get(&url) {
                        let response = tiny_http::Response::from_string(body.clone()).with_header(
                            tiny_http::Header::from_bytes(
                                &b"Content-Type"[..],
                                &b"application/json"[..],
                            )
                            .unwrap(),
                        );
                        let _ = request.respond(response);
                    } else {
                        let response =
                            tiny_http::Response::from_string("{\"error\": \"not found\"}")
                                .with_status_code(404)
                                .with_header(
                                    tiny_http::Header::from_bytes(
                                        &b"Content-Type"[..],
                                        &b"application/json"[..],
                                    )
                                    .unwrap(),
                                );
                        let _ = request.respond(response);
                    }
                }
            }
            _ => println!("please enter subcommand see jacs a2a --help"),
        },
        Some(("w3c", w3c_matches)) => match w3c_matches.subcommand() {
            Some(("did", did_matches)) => {
                let agent = load_agent()?;
                let did = jacs::w3c::export_did_identifier_with_options(
                    &agent,
                    w3c_did_options(did_matches),
                )?;
                println!("{}", did);
            }
            Some(("did-document", did_matches)) => {
                let agent = load_agent()?;
                let document =
                    jacs::w3c::export_did_document(&agent, w3c_did_options(did_matches))?;
                print_pretty_json(&document)?;
            }
            Some(("agent-description", desc_matches)) => {
                let agent = load_agent()?;
                let description =
                    jacs::w3c::export_agent_description(&agent, w3c_did_options(desc_matches))?;
                print_pretty_json(&description)?;
            }
            Some(("well-known", well_known_matches)) => {
                let agent = load_agent()?;
                let documents = jacs::w3c::generate_w3c_well_known_documents(
                    &agent,
                    w3c_did_options(well_known_matches),
                )?;
                if let Some(out_dir) = well_known_matches.get_one::<String>("out") {
                    write_w3c_documents(out_dir, &documents)?;
                    println!(
                        "Wrote {} W3C discovery documents to {}",
                        documents.len(),
                        out_dir
                    );
                    for (path, _) in &documents {
                        println!("  {}", path);
                    }
                } else {
                    let value = serde_json::Value::Object(documents.into_iter().collect());
                    print_pretty_json(&value)?;
                }
            }
            Some(("serve", serve_matches)) => {
                let port = *serve_matches.get_one::<u16>("port").unwrap();
                let host = serve_matches
                    .get_one::<String>("host")
                    .map(|s| s.as_str())
                    .unwrap_or("127.0.0.1");
                let agent = load_agent()?;
                let documents = jacs::w3c::generate_w3c_well_known_documents(
                    &agent,
                    w3c_did_options(serve_matches),
                )?;
                serve_w3c_documents(host, port, documents)?;
            }
            Some(("sign-request", sign_matches)) => {
                let mut agent = load_agent()?;
                let method = sign_matches
                    .get_one::<String>("method")
                    .expect("method required")
                    .to_string();
                let url = sign_matches
                    .get_one::<String>("url")
                    .expect("url required")
                    .to_string();
                let proof = jacs::w3c::build_request_proof(
                    &mut agent,
                    jacs::w3c::W3cRequestProofParams {
                        method,
                        url,
                        body: read_optional_body(sign_matches)?,
                        nonce: sign_matches.get_one::<String>("nonce").cloned(),
                        created: sign_matches.get_one::<String>("created").cloned(),
                        origin: sign_matches.get_one::<String>("origin").cloned(),
                    },
                )?;
                print_pretty_json(&proof)?;
            }
            Some(("verify-request", verify_matches)) => {
                let proof_path = verify_matches
                    .get_one::<String>("proof")
                    .expect("proof required");
                let did_document_path = verify_matches
                    .get_one::<String>("did-document")
                    .expect("did-document required");
                let proof_json = std::fs::read_to_string(proof_path)?;
                let did_document_json = std::fs::read_to_string(did_document_path)?;
                let body = read_optional_body(verify_matches)?;
                let max_age_seconds = *verify_matches.get_one::<u64>("max-age-seconds").unwrap();
                let verifier = jacs::get_empty_agent();
                let result = jacs::w3c::verify_request_proof_for_request(
                    &verifier,
                    &proof_json,
                    &did_document_json,
                    body.as_deref(),
                    max_age_seconds,
                    verify_matches
                        .get_one::<String>("method")
                        .map(String::as_str),
                    verify_matches.get_one::<String>("url").map(String::as_str),
                )?;
                print_pretty_json(&result)?;
            }
            _ => println!("please enter subcommand see jacs w3c --help"),
        },
        Some(("quickstart", qs_matches)) => {
            let algorithm = qs_matches
                .get_one::<String>("algorithm")
                .map(|s| s.as_str());
            let name = qs_matches
                .get_one::<String>("name")
                .map(|s| s.as_str())
                .unwrap_or("jacs-agent");
            let domain = qs_matches
                .get_one::<String>("domain")
                .map(|s| s.as_str())
                .unwrap_or("localhost");
            let description = qs_matches
                .get_one::<String>("description")
                .map(|s| s.as_str());
            let do_sign = *qs_matches.get_one::<bool>("sign").unwrap_or(&false);
            let sign_file = qs_matches.get_one::<String>("file");

            // Try to resolve password from existing sources (env var, password file, legacy file).
            // If none found, prompt interactively and store in OS keychain.
            if let Err(e) = ensure_cli_private_key_password() {
                eprintln!("Note: {}", e);
            }

            // If still no password available, prompt interactively
            if env::var("JACS_PRIVATE_KEY_PASSWORD")
                .unwrap_or_default()
                .trim()
                .is_empty()
            {
                eprintln!("{}", jacs::crypt::aes_encrypt::password_requirements());
                let password = loop {
                    eprintln!("Enter a password for your JACS private key:");
                    let pw =
                        read_password().map_err(|e| format!("Failed to read password: {}", e))?;
                    if pw.trim().is_empty() {
                        eprintln!("Password cannot be empty. Please try again.");
                        continue;
                    }
                    eprintln!("Confirm password:");
                    let pw2 =
                        read_password().map_err(|e| format!("Failed to read password: {}", e))?;
                    if pw != pw2 {
                        eprintln!("Passwords do not match. Please try again.");
                        continue;
                    }
                    break pw;
                };

                // SAFETY: CLI is single-threaded at this point
                unsafe {
                    env::set_var("JACS_PRIVATE_KEY_PASSWORD", &password);
                }

                // Note: keychain storage is handled by quickstart() after agent
                // creation, when the agent_id is known.
            }

            let (agent, info) =
                jacs::simple::advanced::quickstart(name, domain, description, algorithm, None)
                    .map_err(|e| {
                        wrap_quickstart_error_with_password_help("Quickstart failed", e)
                    })?;

            if do_sign {
                // Sign mode: read JSON, sign it, print signed document
                let input = if let Some(file_path) = sign_file {
                    std::fs::read_to_string(file_path)?
                } else {
                    use std::io::Read;
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf)?;
                    buf
                };

                let value: serde_json::Value = jacs::strict_json::parse_strict_json(&input)
                    .map_err(|e| format!("Invalid JSON input: {}", e))?;

                let signed = agent.sign_message(&value).map_err(|e| -> Box<dyn Error> {
                    Box::new(std::io::Error::other(format!("Signing failed: {}", e)))
                })?;

                println!("{}", signed.raw);
            } else {
                // Info mode: print agent details
                println!("JACS agent ready ({})", info.algorithm);
                println!("  Agent ID: {}", info.agent_id);
                println!("  Version:  {}", info.version);
                println!("  Config:   {}", info.config_path);
                println!("  Keys:     {}", info.key_directory);
                println!();
                println!("Sign something:");
                println!("  echo '{{\"hello\":\"world\"}}' | jacs quickstart --sign");
            }
        }
        #[cfg(feature = "attestation")]
        Some(("attest", attest_matches)) => {
            use jacs::attestation::types::*;
            use jacs::simple::SimpleAgent;

            match attest_matches.subcommand() {
                Some(("create", create_matches)) => {
                    // Ensure password is available for signing
                    ensure_cli_private_key_password()?;

                    // Load agent
                    let agent = match SimpleAgent::load(None, None) {
                        Ok(a) => a,
                        Err(e) => {
                            eprintln!("Failed to load agent: {}", e);
                            eprintln!("Run `jacs quickstart` first to create an agent.");
                            process::exit(1);
                        }
                    };

                    // Parse claims (required)
                    let claims_str = create_matches
                        .get_one::<String>("claims")
                        .expect("claims is required");
                    let claims_value = jacs::strict_json::parse_strict_json(claims_str).map_err(|e| {
                        format!(
                            "Invalid claims JSON: {}. \
                             Provide a JSON array like '[{{\"name\":\"reviewed\",\"value\":true}}]'",
                            e
                        )
                    })?;
                    let claims: Vec<Claim> = serde_json::from_value(claims_value).map_err(|e| {
                        format!(
                            "Invalid claims JSON: {}. \
                             Provide a JSON array like '[{{\"name\":\"reviewed\",\"value\":true}}]'",
                            e
                        )
                    })?;

                    // Parse optional evidence
                    let evidence: Vec<EvidenceRef> =
                        if let Some(ev_str) = create_matches.get_one::<String>("evidence") {
                            let value = jacs::strict_json::parse_strict_json(ev_str)
                                .map_err(|e| format!("Invalid evidence JSON: {}", e))?;
                            serde_json::from_value(value)
                                .map_err(|e| format!("Invalid evidence JSON: {}", e))?
                        } else {
                            vec![]
                        };

                    let att_json = if let Some(doc_path) =
                        create_matches.get_one::<String>("from-document")
                    {
                        // Lift from existing signed document
                        let doc_content = std::fs::read_to_string(doc_path).map_err(|e| {
                            format!("Failed to read document '{}': {}", doc_path, e)
                        })?;
                        let result = jacs::attestation::simple::lift(&agent, &doc_content, &claims)
                            .map_err(|e| {
                                format!("Failed to lift document to attestation: {}", e)
                            })?;
                        result.raw
                    } else {
                        // Build from scratch: need subject-type, subject-id, subject-digest
                        let subject_type_str = create_matches
                            .get_one::<String>("subject-type")
                            .ok_or("--subject-type is required when not using --from-document")?;
                        let subject_id = create_matches
                            .get_one::<String>("subject-id")
                            .ok_or("--subject-id is required when not using --from-document")?;
                        let subject_digest = create_matches
                            .get_one::<String>("subject-digest")
                            .ok_or("--subject-digest is required when not using --from-document")?;

                        let subject_type = match subject_type_str.as_str() {
                            "agent" => SubjectType::Agent,
                            "artifact" => SubjectType::Artifact,
                            "workflow" => SubjectType::Workflow,
                            "identity" => SubjectType::Identity,
                            other => {
                                return Err(format!("Unknown subject type: '{}'", other).into());
                            }
                        };

                        let subject = AttestationSubject {
                            subject_type,
                            id: subject_id.clone(),
                            digests: DigestSet {
                                sha256: subject_digest.clone(),
                                sha512: None,
                                additional: std::collections::HashMap::new(),
                            },
                        };

                        let result = jacs::attestation::simple::create(
                            &agent, &subject, &claims, &evidence, None, None,
                        )
                        .map_err(|e| format!("Failed to create attestation: {}", e))?;
                        result.raw
                    };

                    // Output to file or stdout
                    if let Some(output_path) = create_matches.get_one::<String>("output") {
                        std::fs::write(output_path, &att_json).map_err(|e| {
                            format!("Failed to write output file '{}': {}", output_path, e)
                        })?;
                        eprintln!("Attestation written to {}", output_path);
                    } else {
                        println!("{}", att_json);
                    }
                }
                Some(("verify", verify_matches)) => {
                    let file_path = verify_matches
                        .get_one::<String>("file")
                        .expect("file is required");
                    let full = *verify_matches.get_one::<bool>("full").unwrap_or(&false);
                    let json_output = *verify_matches.get_one::<bool>("json").unwrap_or(&false);
                    let key_dir = verify_matches.get_one::<String>("key-dir");
                    let max_depth = verify_matches.get_one::<u32>("max-depth");

                    // Set key directory if specified
                    if let Some(kd) = key_dir {
                        // SAFETY: CLI is single-threaded at this point
                        unsafe { std::env::set_var("JACS_KEY_DIRECTORY", kd) };
                    }

                    // Set max derivation depth if specified
                    if let Some(depth) = max_depth {
                        // SAFETY: CLI is single-threaded at this point
                        unsafe {
                            std::env::set_var("JACS_MAX_DERIVATION_DEPTH", depth.to_string())
                        };
                    }

                    // Read the attestation file
                    let att_content = std::fs::read_to_string(file_path).map_err(|e| {
                        format!("Failed to read attestation file '{}': {}", file_path, e)
                    })?;

                    // Load or create ephemeral agent for verification
                    ensure_cli_private_key_password().ok();
                    let agent = match SimpleAgent::load(None, None) {
                        Ok(a) => a,
                        Err(_) => {
                            let (a, _) = SimpleAgent::ephemeral(Some("pq2025"))
                                .map_err(|e| format!("Failed to create verifier: {}", e))?;
                            a
                        }
                    };

                    jacs::strict_json::parse_strict_json(&att_content)
                        .map_err(|e| format!("Invalid attestation JSON: {}", e))?;

                    let verify_result = agent.verify(&att_content);
                    if let Err(e) = &verify_result {
                        if json_output {
                            let out = serde_json::json!({
                                "valid": false,
                                "error": e.to_string(),
                            });
                            println!("{}", serde_json::to_string_pretty(&out).unwrap());
                        } else {
                            eprintln!("Verification error: {}", e);
                        }
                        process::exit(1);
                    }

                    // Now do attestation-specific verification of the same content
                    let att_result = if full {
                        jacs::attestation::simple::verify_full(&agent, &att_content)
                    } else {
                        jacs::attestation::simple::verify(&agent, &att_content)
                    };

                    match att_result {
                        Ok(r) => {
                            if json_output {
                                println!("{}", serde_json::to_string_pretty(&r).unwrap());
                            } else {
                                println!(
                                    "Status:    {}",
                                    if r.valid { "VALID" } else { "INVALID" }
                                );
                                println!(
                                    "Signature: {}",
                                    if r.crypto.signature_valid {
                                        "valid"
                                    } else {
                                        "INVALID"
                                    }
                                );
                                println!(
                                    "Hash:      {}",
                                    if r.crypto.hash_valid {
                                        "valid"
                                    } else {
                                        "INVALID"
                                    }
                                );
                                if !r.crypto.signer_id.is_empty() {
                                    println!("Signer:    {}", r.crypto.signer_id);
                                }
                                if !r.evidence.is_empty() {
                                    println!("Evidence:  {} items checked", r.evidence.len());
                                }
                                if !r.errors.is_empty() {
                                    for err in &r.errors {
                                        eprintln!("  Error: {}", err);
                                    }
                                }
                            }
                            if !r.valid {
                                process::exit(1);
                            }
                        }
                        Err(e) => {
                            if json_output {
                                let out = serde_json::json!({
                                    "valid": false,
                                    "error": e.to_string(),
                                });
                                println!("{}", serde_json::to_string_pretty(&out).unwrap());
                            } else {
                                eprintln!("Attestation verification error: {}", e);
                            }
                            process::exit(1);
                        }
                    }
                }
                Some(("export-dsse", export_matches)) => {
                    let file_path = export_matches
                        .get_one::<String>("file")
                        .expect("file argument required");
                    let output_path = export_matches.get_one::<String>("output");

                    let attestation_json = std::fs::read_to_string(file_path).unwrap_or_else(|e| {
                        eprintln!("Cannot read {}: {}", file_path, e);
                        process::exit(1);
                    });

                    let (_agent, _info) =
                        SimpleAgent::ephemeral(Some("pq2025")).unwrap_or_else(|e| {
                            eprintln!("Failed to create agent: {}", e);
                            process::exit(1);
                        });

                    match jacs::attestation::simple::export_dsse(&attestation_json) {
                        Ok(envelope_json) => {
                            if let Some(out_path) = output_path {
                                std::fs::write(out_path, &envelope_json).unwrap_or_else(|e| {
                                    eprintln!("Cannot write to {}: {}", out_path, e);
                                    process::exit(1);
                                });
                                println!("DSSE envelope written to {}", out_path);
                            } else {
                                println!("{}", envelope_json);
                            }
                        }
                        Err(e) => {
                            eprintln!("Failed to export DSSE envelope: {}", e);
                            process::exit(1);
                        }
                    }
                }
                _ => {
                    eprintln!(
                        "Use 'jacs attest create', 'jacs attest verify', or 'jacs attest export-dsse'. See --help."
                    );
                    process::exit(1);
                }
            }
        }
        Some(("verify", verify_matches)) => {
            use jacs::simple::SimpleAgent;
            use serde_json::json;

            let file_path = verify_matches.get_one::<String>("file");
            let remote_url = verify_matches.get_one::<String>("remote");
            let json_output = *verify_matches.get_one::<bool>("json").unwrap_or(&false);
            let key_dir = verify_matches.get_one::<String>("key-dir");

            // Optionally set key directory env var so the agent resolves keys from there
            if let Some(kd) = key_dir {
                // SAFETY: CLI is single-threaded at this point
                unsafe { std::env::set_var("JACS_KEY_DIRECTORY", kd) };
            }

            // Get the document content
            let document = if let Some(url) = remote_url {
                let client = reqwest::blocking::Client::builder()
                    .timeout(std::time::Duration::from_secs(30))
                    .build()
                    .map_err(|e| format!("HTTP client error: {}", e))?;
                let resp = client
                    .get(url)
                    .send()
                    .map_err(|e| format!("Fetch failed: {}", e))?;
                if !resp.status().is_success() {
                    eprintln!("HTTP error: {}", resp.status());
                    process::exit(1);
                }
                resp.text()
                    .map_err(|e| format!("Read body failed: {}", e))?
            } else if let Some(path) = file_path {
                std::fs::read_to_string(path).map_err(|e| format!("Read file failed: {}", e))?
            } else {
                eprintln!("Provide a file path or --remote <url>");
                process::exit(1);
            };

            // Try to load an existing agent (from config in cwd or env vars).
            // This gives access to the agent's own keys for verifying self-signed docs.
            // Fall back to an ephemeral agent if no config is available.
            let agent = if std::path::Path::new("./jacs.config.json").exists() {
                if let Err(e) = ensure_cli_private_key_password() {
                    eprintln!("Warning: Password bootstrap failed: {}", e);
                    eprintln!("{}", quickstart_password_bootstrap_help());
                }
                match SimpleAgent::load(None, None) {
                    Ok(a) => a,
                    Err(e) => {
                        let lower = e.to_string().to_lowercase();
                        if lower.contains("password")
                            || lower.contains("decrypt")
                            || lower.contains("private key")
                        {
                            eprintln!(
                                "Warning: Could not load local agent from ./jacs.config.json: {}",
                                e
                            );
                            eprintln!("{}", quickstart_password_bootstrap_help());
                        }
                        let (a, _) = SimpleAgent::ephemeral(Some("pq2025"))
                            .map_err(|e| format!("Failed to create verifier: {}", e))?;
                        a
                    }
                }
            } else {
                let (a, _) = SimpleAgent::ephemeral(Some("pq2025"))
                    .map_err(|e| format!("Failed to create verifier: {}", e))?;
                a
            };

            match agent.verify(&document) {
                Ok(r) => {
                    let parsed = if r.valid {
                        jacs::strict_json::parse_strict_json(&document).unwrap_or_default()
                    } else {
                        Default::default()
                    };
                    let unsigned = jacs::verification::unsigned_sections(&parsed);
                    if let Some(note) = unsigned_sections_note(&parsed) {
                        eprintln!("{note}");
                    }
                    if json_output {
                        let mut out = json!({
                            "valid": r.valid,
                            "signerId": r.signer_id,
                            "timestamp": r.timestamp,
                        });
                        if !unsigned.is_empty() {
                            out["unsignedSections"] = json!(unsigned);
                        }
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    } else {
                        println!("Status:    {}", if r.valid { "VALID" } else { "INVALID" });
                        println!(
                            "Signer:    {}",
                            if r.signer_id.is_empty() {
                                "(unknown)"
                            } else {
                                &r.signer_id
                            }
                        );
                        if !r.timestamp.is_empty() {
                            println!("Signed at: {}", r.timestamp);
                        }
                    }
                    if !r.valid {
                        process::exit(1);
                    }
                }
                Err(e) => {
                    if json_output {
                        let out = json!({
                            "valid": false,
                            "error": e.to_string(),
                        });
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    } else {
                        eprintln!("Verification error: {}", e);
                    }
                    process::exit(1);
                }
            }
        }
        Some(("sign-text", sub)) => {
            handle_sign_text(sub);
        }
        Some(("verify-text", sub)) => {
            handle_verify_text(sub);
        }
        Some(("sign-image", sub)) => {
            handle_sign_image(sub);
        }
        Some(("verify-image", sub)) => {
            handle_verify_image(sub);
        }
        Some(("extract-media-signature", sub)) => {
            handle_extract_media_signature(sub);
        }
        Some(("convert", convert_matches)) => {
            use jacs::convert::{html_to_jacs, jacs_to_html, jacs_to_yaml, yaml_to_jacs};

            let target_format = convert_matches.get_one::<String>("to").unwrap();
            let source_format = convert_matches.get_one::<String>("from");
            let file_path = convert_matches.get_one::<String>("file").unwrap();
            let output_path = convert_matches.get_one::<String>("output");

            // Auto-detect source format from extension if not explicitly provided
            let is_stdin = file_path == "-";
            let detected_format = if let Some(fmt) = source_format {
                fmt.clone()
            } else if is_stdin {
                eprintln!(
                    "When reading from stdin (-f -), --from is required to specify the source format."
                );
                process::exit(1);
            } else {
                let ext = std::path::Path::new(file_path)
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("");
                match ext {
                    "json" => "json".to_string(),
                    "yaml" | "yml" => "yaml".to_string(),
                    "html" | "htm" => "html".to_string(),
                    _ => {
                        eprintln!(
                            "Cannot auto-detect format for extension '{}'. Use --from to specify.",
                            ext
                        );
                        process::exit(1);
                    }
                }
            };

            // Read input (from file or stdin)
            let input = if is_stdin {
                let mut buf = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
                    .map_err(|e| format!("Failed to read from stdin: {}", e))?;
                buf
            } else {
                std::fs::read_to_string(file_path)
                    .map_err(|e| format!("Failed to read '{}': {}", file_path, e))?
            };

            // Convert
            let output = match (detected_format.as_str(), target_format.as_str()) {
                ("json", "yaml") => jacs_to_yaml(&input).map_err(|e| format!("{}", e))?,
                ("yaml", "json") => yaml_to_jacs(&input).map_err(|e| format!("{}", e))?,
                ("json", "html") => jacs_to_html(&input).map_err(|e| format!("{}", e))?,
                ("html", "json") => html_to_jacs(&input).map_err(|e| format!("{}", e))?,
                ("yaml", "html") => {
                    let json = yaml_to_jacs(&input).map_err(|e| format!("{}", e))?;
                    jacs_to_html(&json).map_err(|e| format!("{}", e))?
                }
                ("html", "yaml") => {
                    let json = html_to_jacs(&input).map_err(|e| format!("{}", e))?;
                    jacs_to_yaml(&json).map_err(|e| format!("{}", e))?
                }
                (src, dst) if src == dst => {
                    // Same format -- just pass through
                    input
                }
                (src, dst) => {
                    eprintln!("Unsupported conversion: {} -> {}", src, dst);
                    process::exit(1);
                }
            };

            // Write output
            if let Some(out_path) = output_path {
                std::fs::write(out_path, &output)
                    .map_err(|e| format!("Failed to write '{}': {}", out_path, e))?;
                eprintln!("Written to {}", out_path);
            } else {
                print!("{}", output);
            }
        }
        Some(("init", init_matches)) => {
            let auto_yes = *init_matches.get_one::<bool>("yes").unwrap_or(&false);
            let no_compat_key = init_matches.get_flag("no-compat-key");
            println!("--- Running Config Creation ---");
            handle_config_create()?;
            println!("\n--- Running Agent Creation (with keys) ---");
            handle_agent_create_auto_opts(None, true, auto_yes, no_compat_key)?;
            print_init_key_summary(no_compat_key);
            println!("\n--- JACS Initialization Complete ---");
        }
        #[cfg(feature = "keychain")]
        Some(("keychain", keychain_matches)) => {
            use jacs::keystore::keychain;

            match keychain_matches.subcommand() {
                Some(("set", sub)) => {
                    let agent_id = sub.get_one::<String>("agent-id").unwrap();
                    let password = if let Some(pw) = sub.get_one::<String>("password") {
                        pw.clone()
                    } else {
                        eprintln!("Enter password to store in keychain:");
                        read_password().map_err(|e| format!("Failed to read password: {}", e))?
                    };
                    if password.trim().is_empty() {
                        eprintln!("Error: password cannot be empty.");
                        process::exit(1);
                    }
                    // Validate password strength before storing
                    if let Err(e) = jacs::crypt::aes_encrypt::check_password_strength(&password) {
                        eprintln!("Error: {}", e);
                        process::exit(1);
                    }
                    keychain::store_password(agent_id, &password)?;
                    eprintln!("Password stored in OS keychain for agent {}.", agent_id);
                }
                Some(("get", sub)) => {
                    let agent_id = sub.get_one::<String>("agent-id").unwrap();
                    match keychain::get_password(agent_id)? {
                        Some(pw) => println!("{}", pw),
                        None => {
                            eprintln!("No password found in OS keychain for agent {}.", agent_id);
                            process::exit(1);
                        }
                    }
                }
                Some(("delete", sub)) => {
                    let agent_id = sub.get_one::<String>("agent-id").unwrap();
                    keychain::delete_password(agent_id)?;
                    eprintln!("Password removed from OS keychain for agent {}.", agent_id);
                }
                Some(("status", sub)) => {
                    let agent_id = sub.get_one::<String>("agent-id").unwrap();
                    if keychain::is_available() {
                        match keychain::get_password(agent_id) {
                            Ok(Some(_)) => {
                                eprintln!("Keychain backend: available");
                                eprintln!("Agent: {}", agent_id);
                                eprintln!("Password: stored");
                            }
                            Ok(None) => {
                                eprintln!("Keychain backend: available");
                                eprintln!("Agent: {}", agent_id);
                                eprintln!("Password: not stored");
                            }
                            Err(e) => {
                                eprintln!("Keychain backend: error ({})", e);
                            }
                        }
                    } else {
                        eprintln!("Keychain backend: not available (feature disabled)");
                    }
                }
                _ => {
                    eprintln!("Unknown keychain subcommand. Use: set, get, delete, status");
                    process::exit(1);
                }
            }
        }
        _ => {
            // This branch should ideally be unreachable after adding arg_required_else_help(true)
            eprintln!("Invalid command or no subcommand provided. Use --help for usage.");
            process::exit(1); // Exit with error if this branch is reached
        }
    }

    Ok(())
}

/// Print the post-`jacs init` key summary (P2 Task 002, Issue 019): one
/// line per key role so the operator sees the pq2025 native root and the
/// ES256 ecosystem compatibility key (or the explicit `--no-compat-key`
/// opt-out) without opening the keyring file. Best-effort and read-only:
/// it must never fail an init that already succeeded.
fn print_init_key_summary(no_compat_key: bool) {
    let config: Option<serde_json::Value> = std::fs::read_to_string("jacs.config.json")
        .ok()
        .and_then(|raw| jacs::strict_json::parse_strict_json(&raw).ok());
    let key_directory = config
        .as_ref()
        .and_then(|cfg| cfg.get("jacs_key_directory"))
        .and_then(|v| v.as_str())
        .unwrap_or("./jacs_keys")
        .to_string();
    let keyring = jacs::keystore::compat::read_keyring(&key_directory).unwrap_or_default();

    println!("\nKey summary ({}):", key_directory);
    match keyring.keys.iter().find(|k| k.role == "native_root") {
        Some(root) => println!("  native_root:       {} (kid {})", root.algorithm, root.kid),
        None => {
            // `--no-compat-key` inits never write keyring metadata; fall
            // back to the configured native algorithm (default pq2025).
            let algorithm = config
                .as_ref()
                .and_then(|cfg| cfg.get("jacs_agent_key_algorithm"))
                .and_then(|v| v.as_str())
                .unwrap_or("pq2025")
                .to_string();
            println!("  native_root:       {}", algorithm);
        }
    }
    match keyring.keys.iter().find(|k| k.role == "ecosystem_signing") {
        Some(eco) => println!("  ecosystem_signing: {} (kid {})", eco.algorithm, eco.kid),
        None if no_compat_key => println!(
            "  ecosystem_signing: skipped (--no-compat-key); add later with `jacs agent add-compat-key`"
        ),
        None => {
            println!("  ecosystem_signing: missing; add with `jacs agent add-compat-key`")
        }
    }
}

fn w3c_did_options(matches: &clap::ArgMatches) -> jacs::w3c::W3cDidOptions {
    jacs::w3c::W3cDidOptions {
        origin: matches.get_one::<String>("origin").cloned(),
    }
}

fn read_optional_body(matches: &clap::ArgMatches) -> Result<Option<String>, Box<dyn Error>> {
    if let Some(body) = matches.get_one::<String>("body") {
        return Ok(Some(body.clone()));
    }
    if let Some(path) = matches.get_one::<String>("body-file") {
        return Ok(Some(std::fs::read_to_string(path)?));
    }
    Ok(None)
}

fn print_pretty_json(value: &serde_json::Value) -> Result<(), Box<dyn Error>> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn write_w3c_documents(
    out_dir: &str,
    documents: &[(String, serde_json::Value)],
) -> Result<(), Box<dyn Error>> {
    let root = std::path::Path::new(out_dir);
    std::fs::create_dir_all(root)?;
    for (route_path, value) in documents {
        let relative_path = route_path.trim_start_matches('/');
        let target_path = root.join(relative_path);
        if let Some(parent) = target_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target_path, serde_json::to_vec_pretty(value)?)?;
    }
    Ok(())
}

fn serve_w3c_documents(
    host: &str,
    port: u16,
    documents: Vec<(String, serde_json::Value)>,
) -> Result<(), Box<dyn Error>> {
    let mut routes: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for (path, value) in &documents {
        routes.insert(path.clone(), serde_json::to_string_pretty(value)?);
    }

    let addr = format!("{}:{}", host, port);
    let server = tiny_http::Server::http(&addr)
        .map_err(|e| format!("Failed to start W3C discovery server on {}: {}", addr, e))?;

    println!("Serving W3C discovery endpoints at http://{}", addr);
    println!("Endpoints:");
    for path in routes.keys() {
        println!("  http://{}{}", addr, path);
    }
    println!();
    println!("Press Ctrl+C to stop.");

    for request in server.incoming_requests() {
        let url = request.url().split('?').next().unwrap_or(request.url());
        if let Some(body) = routes.get(url) {
            let response = tiny_http::Response::from_string(body.clone()).with_header(
                tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
                    .unwrap(),
            );
            let _ = request.respond(response);
        } else {
            let response = tiny_http::Response::from_string("{\"error\": \"not found\"}")
                .with_status_code(404)
                .with_header(
                    tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
                        .unwrap(),
                );
            let _ = request.respond(response);
        }
    }

    Ok(())
}

// =============================================================================
// Inline-text + media verb handlers (Task 08).
// =============================================================================

const LOCAL_CONFIG: &str = "./jacs.config.json";

/// Create the agent that lives only as long as this process.
///
/// Requests the documented `pq2025` default explicitly so its algorithm cannot
/// vary with unrelated configuration.
fn temporary_agent() -> jacs::simple::SimpleAgent {
    let (agent, _) = jacs::simple::SimpleAgent::ephemeral(Some("pq2025")).unwrap_or_else(|err| {
        eprintln!("Failed to create ephemeral agent: {}", err);
        process::exit(1);
    });
    agent
}

/// Load an agent for verify operations: prefer the local config; fall back to a
/// temporary agent, because checking a signature needs no key of its own.
/// Mirrors the resolution logic of the top-level `verify` handler so behaviour
/// is consistent.
fn load_or_temporary_verifier() -> jacs::simple::SimpleAgent {
    if !std::path::Path::new(LOCAL_CONFIG).exists() {
        return temporary_agent();
    }
    load_configured_agent(LOCAL_CONFIG).unwrap_or_else(|e| {
        if is_password_error(&e) {
            eprintln!(
                "Warning: Could not load local agent from {}: {}",
                LOCAL_CONFIG,
                wrap_quickstart_error_with_password_help("loading agent", &e)
            );
        }
        temporary_agent()
    })
}

/// Load an agent for sign operations: from the local config, or else from the
/// config that `JACS_CONFIG` names. Exits with the error when that agent cannot
/// be loaded, so that no other key signs in its place.
///
/// Only without any configuration, a temporary key signs, with a warning.
fn load_signer() -> jacs::simple::SimpleAgent {
    // Not `exists()`: a config that is there but cannot be read must not count as absent.
    let has_local_config = !std::fs::symlink_metadata(LOCAL_CONFIG)
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    let named_config = std::env::var_os("JACS_CONFIG")
        .map(|path| path.to_string_lossy().into_owned())
        .filter(|path| !path.trim().is_empty());

    let config = match (has_local_config, named_config) {
        (true, Some(named)) if !is_same_file(LOCAL_CONFIG, &named) => {
            eprintln!(
                "Warning: signing with the agent in {}, not with JACS_CONFIG={}",
                LOCAL_CONFIG, named
            );
            LOCAL_CONFIG.to_string()
        }
        (true, _) => LOCAL_CONFIG.to_string(),
        (false, Some(named)) => named,
        (false, None) => {
            eprintln!(
                "Warning: there is no {} and JACS_CONFIG is not set. Signing with a temporary key \
                 that is not kept: nobody can verify this signature later. See 'jacs-compat quickstart --help' \
                 to create an agent.",
                LOCAL_CONFIG
            );
            return temporary_agent();
        }
    };
    load_configured_agent(&config).unwrap_or_else(|e| {
        eprintln!("Could not load the agent from {}: {}", config, e);
        if is_password_error(&e) {
            eprintln!("{}", quickstart_password_bootstrap_help());
        }
        process::exit(1);
    })
}

fn load_configured_agent(
    config: &str,
) -> Result<jacs::simple::SimpleAgent, jacs::error::JacsError> {
    if let Err(e) = ensure_cli_private_key_password() {
        eprintln!("Warning: Password bootstrap failed: {}", e);
        eprintln!("{}", quickstart_password_bootstrap_help());
    }
    jacs::simple::SimpleAgent::load(Some(config), None)
}

fn is_password_error(error: &jacs::error::JacsError) -> bool {
    let lower = error.to_string().to_lowercase();
    ["password", "decrypt", "private key"]
        .iter()
        .any(|word| lower.contains(word))
}

fn is_same_file(one: &str, other: &str) -> bool {
    matches!(
        (std::fs::canonicalize(one), std::fs::canonicalize(other)),
        (Ok(one), Ok(other)) if one == other
    )
}

fn handle_sign_text(sub: &clap::ArgMatches) {
    use jacs::simple::advanced::sign_text_file;
    use jacs::simple::types::SignTextOptions;
    use serde_json::json;

    let file_path = sub.get_one::<String>("file").expect("file required");
    let no_backup = *sub.get_one::<bool>("no-backup").unwrap_or(&false);
    let json_output = *sub.get_one::<bool>("json").unwrap_or(&false);

    // PRD §4.1.1: refuse to sign content that already contains a column-zero
    // signature marker pair whose YAML body does not resemble either a full
    // JACS inline footer or a legacy mini-block. This catches pre-poisoned
    // inputs (bogus YAML, partial blocks). Documented workaround: indent the
    // marker so the column-zero scan misses it.
    if let Ok(content) = std::fs::read_to_string(file_path)
        && let Some(offset) = column_zero_marker_collision(&content)
    {
        eprintln!(
            "refusing to sign {}: input contains a column-zero JACS signature marker with a bogus body at byte offset {} (PRD §4.1.1). \
             If you are writing about JACS, indent the marker by at least one space so it stops matching column-zero.",
            file_path, offset
        );
        process::exit(1);
    }

    let agent = load_signer();
    let opts = SignTextOptions {
        backup: !no_backup,
        ..Default::default()
    };

    match sign_text_file(&agent, file_path, opts) {
        Ok(outcome) => {
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "path": outcome.path,
                        "signers_added": outcome.signers_added,
                        "backup_path": outcome.backup_path,
                    }))
                    .unwrap()
                );
            } else if outcome.signers_added > 0 {
                println!("Signed: {}", outcome.path);
                if let Some(bak) = &outcome.backup_path {
                    println!("Backup: {}", bak);
                }
            } else {
                println!(
                    "No new signature: {} already signed by this agent",
                    outcome.path
                );
            }
        }
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("refusing to sign") || msg.contains("marker") {
                eprintln!("refusing to sign {}: {}", file_path, msg);
            } else {
                eprintln!("sign-text error: {}", msg);
            }
            process::exit(1);
        }
    }
}

/// PRD §4.1.1: scan a text body for column-zero `-----BEGIN JACS SIGNATURE-----`
/// markers paired with `-----END JACS SIGNATURE-----` markers whose body does
/// not look like either a full JACS YAML document footer or a legacy
/// `jacs::inline::SignatureBlockYaml`. Returns the byte offset of the first
/// such offending block, or None if none found.
///
/// We check for required field presence without doing a full YAML deserialize.
/// The library still performs the authoritative parse and verification.
fn column_zero_marker_collision(content: &str) -> Option<usize> {
    const BEGIN: &str = "-----BEGIN JACS SIGNATURE-----";
    const END: &str = "-----END JACS SIGNATURE-----";

    let mut search_from = 0usize;
    while search_from < content.len() {
        // Find the next BEGIN occurrence at column zero (i.e. either at
        // index 0 or immediately after an LF).
        let begin_idx = {
            let rel = content[search_from..].find(BEGIN)?;
            search_from + rel
        };
        let at_column_zero =
            begin_idx == 0 || content.as_bytes().get(begin_idx.wrapping_sub(1)) == Some(&b'\n');
        if !at_column_zero {
            search_from = begin_idx + BEGIN.len();
            continue;
        }
        let after_begin = begin_idx + BEGIN.len();
        // Expect a trailing newline.
        let body_start = {
            let n = content[after_begin..].find('\n')?;
            after_begin + n + 1
        };
        // Find the matching END marker.
        let end_offset = {
            let n = content[body_start..].find(END)?;
            body_start + n
        };
        let body = content[body_start..end_offset].trim();
        // Required-field heuristic. New inline footers are full JACS documents;
        // legacy footers are mini SignatureBlockYaml values.
        let has_signer = body.lines().any(|line| {
            let t = line.trim_start();
            t.starts_with("signer:") || t.starts_with("\"signer\":")
        });
        let has_version = body.lines().any(|line| {
            let t = line.trim_start();
            t.starts_with("signature_block_version:")
                || t.starts_with("signatureBlockVersion:")
                || t.starts_with("\"signature_block_version\":")
                || t.starts_with("\"signatureBlockVersion\":")
        });
        let has_jacs_id = body.lines().any(|line| {
            let t = line.trim_start();
            t.starts_with("jacsId:") || t.starts_with("\"jacsId\":")
        });
        let has_jacs_version = body.lines().any(|line| {
            let t = line.trim_start();
            t.starts_with("jacsVersion:") || t.starts_with("\"jacsVersion\":")
        });
        let has_jacs_signature = body.lines().any(|line| {
            let t = line.trim_start();
            t.starts_with("jacsSignature:") || t.starts_with("\"jacsSignature\":")
        });
        let has_inline_type = body.lines().any(|line| {
            let t = line.trim_start();
            t.starts_with("jacsType: inline-md")
                || t.starts_with("jacsType: \"inline-md\"")
                || t.starts_with("\"jacsType\": \"inline-md\"")
        });
        let looks_legacy = has_signer && has_version;
        let looks_full_jacs =
            has_jacs_id && has_jacs_version && has_jacs_signature && has_inline_type;
        if !looks_legacy && !looks_full_jacs {
            return Some(begin_idx);
        }
        // Block looks structurally plausible; the lib will catch deeper
        // crypt/signer issues. Continue scanning past END.
        search_from = end_offset + END.len();
    }
    None
}

fn handle_verify_text(sub: &clap::ArgMatches) {
    use jacs::inline::{SignatureStatus, VerifyOptions, VerifyTextResult};
    use jacs::simple::advanced::verify_text_file;
    use serde_json::json;
    use std::path::PathBuf;

    let file_path = sub.get_one::<String>("file").expect("file required");
    let key_dir = sub.get_one::<String>("key-dir").map(PathBuf::from);
    let json_output = *sub.get_one::<bool>("json").unwrap_or(&false);
    let strict = *sub.get_one::<bool>("strict").unwrap_or(&false);

    let agent = load_or_temporary_verifier();
    let opts = VerifyOptions { strict, key_dir };

    match verify_text_file(&agent, file_path, opts) {
        Ok(ref result @ VerifyTextResult::Signed { ref signatures }) => {
            let any_failed = signatures
                .iter()
                .any(|s| s.status != SignatureStatus::Valid);
            if json_output {
                emit_verify_text_signed_json(result, signatures);
            } else {
                for entry in signatures {
                    let status = match &entry.status {
                        SignatureStatus::Valid => "VALID".to_string(),
                        SignatureStatus::InvalidSignature => "INVALID".to_string(),
                        SignatureStatus::HashMismatch => "HASH MISMATCH".to_string(),
                        SignatureStatus::KeyNotFound => "KEY NOT FOUND".to_string(),
                        SignatureStatus::UnsupportedAlgorithm => {
                            "UNSUPPORTED ALGORITHM".to_string()
                        }
                        SignatureStatus::Malformed(s) => format!("MALFORMED ({})", s),
                    };
                    println!("Signer:    {}", entry.signer_id);
                    println!("Algorithm: {}", entry.algorithm);
                    println!("Status:    {}", status);
                    if !entry.timestamp.is_empty() {
                        println!("Signed at: {}", entry.timestamp);
                    }
                }
            }
            if any_failed {
                process::exit(1);
            }
        }
        Ok(VerifyTextResult::MissingSignature) => {
            // Permissive only: strict path returns Err.
            eprintln!("no JACS signature found in {}", file_path);
            if json_output {
                println!("{}", json!({"status": "missing_signature", "valid": false}));
            }
            process::exit(2);
        }
        Ok(VerifyTextResult::Malformed(detail)) => {
            if json_output {
                println!(
                    "{}",
                    json!({"status": "malformed", "valid": false, "error": detail})
                );
            } else {
                eprintln!("malformed signature block in {}: {}", file_path, detail);
            }
            process::exit(1);
        }
        Err(jacs::error::JacsError::MissingSignature(p)) => {
            // Strict mode: missing-signature is a hard failure (exit 1).
            let msg = format!("no JACS signature found in {}", p);
            if json_output {
                eprintln!(
                    "{}",
                    json!({"error": msg, "error_kind": "MissingSignature"})
                );
            } else {
                eprintln!("{}", msg);
            }
            process::exit(1);
        }
        Err(e) => {
            if json_output {
                eprintln!(
                    "{}",
                    json!({"error": e.to_string(), "error_kind": "Generic"})
                );
            } else {
                eprintln!("verify-text error: {}", e);
            }
            process::exit(1);
        }
    }
}

fn emit_verify_text_signed_json(
    result: &jacs::inline::VerifyTextResult,
    signatures: &[jacs::inline::SignatureEntry],
) {
    use jacs::inline::SignatureStatus;
    use serde_json::json;
    let entries: Vec<serde_json::Value> = signatures
        .iter()
        .map(|e| {
            let (status_str, error) = match &e.status {
                SignatureStatus::Valid => ("valid", None),
                SignatureStatus::InvalidSignature => ("invalid_signature", None),
                SignatureStatus::HashMismatch => ("hash_mismatch", None),
                SignatureStatus::KeyNotFound => ("key_not_found", None),
                SignatureStatus::UnsupportedAlgorithm => ("unsupported_algorithm", None),
                SignatureStatus::Malformed(s) => ("malformed", Some(s.clone())),
            };
            let mut o = json!({
                "signer_id": e.signer_id,
                "algorithm": e.algorithm,
                "timestamp": e.timestamp,
                "status": status_str,
            });
            if let Some(err) = error {
                o["error"] = serde_json::Value::String(err);
            }
            o
        })
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": result.status(),
            "valid": result.is_valid(),
            "signatures": entries,
        }))
        .unwrap()
    );
}

fn handle_sign_image(sub: &clap::ArgMatches) {
    use jacs::simple::advanced::sign_image;
    use jacs::simple::types::SignImageOptions;
    use serde_json::json;

    let in_path = sub.get_one::<String>("input").expect("input required");
    let out_path = sub.get_one::<String>("out").expect("out required");
    let robust = *sub.get_one::<bool>("robust").unwrap_or(&false);
    let format_hint = sub.get_one::<String>("format").cloned();
    let refuse_overwrite = *sub.get_one::<bool>("refuse-overwrite").unwrap_or(&false);
    let json_output = *sub.get_one::<bool>("json").unwrap_or(&false);

    let agent = load_signer();
    let opts = SignImageOptions {
        robust,
        format_hint,
        refuse_overwrite,
        ..Default::default()
    };

    match sign_image(&agent, in_path, out_path, opts) {
        Ok(signed) => {
            if robust && !signed.robust {
                eprintln!(
                    "Note: JPEG compression destroys a signature in the pixels, so this file has \
                     a standard signature in its metadata. It covers the whole file, but does not \
                     survive a service that strips metadata. Sign a PNG for that."
                );
            }
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "out_path": signed.out_path,
                        "signer_id": signed.signer_id,
                        "format": signed.format,
                        "robust": signed.robust,
                        "backup_path": signed.backup_path,
                    }))
                    .unwrap()
                );
            } else {
                println!("Signed: {}", signed.out_path);
                println!("Signer: {}", signed.signer_id);
                println!("Format: {}", signed.format);
                if let Some(bak) = &signed.backup_path {
                    println!("Backup: {}", bak);
                }
            }
        }
        Err(e) => {
            eprintln!("sign-image error: {}", e);
            process::exit(1);
        }
    }
}

/// Lines for stderr when the file shows something else than what was signed.
/// The error for a strict check names the data itself.
fn display_data_notes(result: &jacs::simple::types::MediaVerificationResult) -> Vec<String> {
    use jacs::simple::types::MediaVerifyStatus::{HashMismatch, Valid};
    let unsigned = &result.unsigned_display_data;
    let missing = &result.missing_display_data;
    let mut notes = Vec::new();
    if matches!(result.status, Valid | HashMismatch) && !unsigned.is_empty() {
        let refuse = if result.status == Valid {
            " Use --strict to refuse such a file."
        } else {
            ""
        };
        notes.push(format!(
            "Note: the signature does not cover this data of the file, which others can add or \
             change: {unsigned:?}.{refuse}"
        ));
    }
    if result.status == Valid && !missing.is_empty() {
        notes.push(format!(
            "Note: this signed data is not in the file any more, so viewers can show the picture \
             in another way: {missing:?}."
        ));
    }
    notes
}

fn handle_verify_image(sub: &clap::ArgMatches) {
    use jacs::inline::VerifyOptions;
    use jacs::simple::advanced::verify_image;
    use jacs::simple::types::{MediaVerifyStatus, VerifyImageOptions};
    use serde_json::json;
    use std::path::PathBuf;

    let file_path = sub.get_one::<String>("file").expect("file required");
    let key_dir = sub.get_one::<String>("key-dir").map(PathBuf::from);
    let json_output = *sub.get_one::<bool>("json").unwrap_or(&false);
    let strict = *sub.get_one::<bool>("strict").unwrap_or(&false);
    let scan_robust = *sub.get_one::<bool>("robust").unwrap_or(&false);

    let agent = load_or_temporary_verifier();
    let opts = VerifyImageOptions {
        base: VerifyOptions { strict, key_dir },
        scan_robust,
    };

    let result = verify_image(&agent, file_path, opts);
    let mut display_data = serde_json::Map::new();
    if let Ok(result) = &result {
        for note in display_data_notes(result) {
            eprintln!("{note}");
        }
        for (name, values) in [
            ("unsigned_display_data", &result.unsigned_display_data),
            ("missing_display_data", &result.missing_display_data),
        ] {
            if !values.is_empty() {
                display_data.insert(name.to_string(), json!(values));
            }
        }
    }
    let with_display_data = |mut answer: serde_json::Value| {
        if let Some(fields) = answer.as_object_mut() {
            fields.extend(display_data.clone());
        }
        answer
    };
    match result {
        Ok(result) => match result.status {
            MediaVerifyStatus::Valid => {
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&with_display_data(json!({
                            "status": "valid",
                            "signer_id": result.signer_id,
                            "algorithm": result.algorithm,
                            "format": result.format,
                            "embedding_channels": result.embedding_channels,
                        })))
                        .unwrap()
                    );
                } else {
                    println!("Status:    VALID");
                    if let Some(s) = result.signer_id {
                        println!("Signer:    {}", s);
                    }
                    if let Some(a) = result.algorithm {
                        println!("Algorithm: {}", a);
                    }
                }
            }
            MediaVerifyStatus::MissingSignature => {
                eprintln!("no JACS signature found in {}", file_path);
                if json_output {
                    println!("{}", json!({"status": "missing_signature"}));
                }
                process::exit(2);
            }
            MediaVerifyStatus::Malformed(detail) => {
                if json_output {
                    println!(
                        "{}",
                        with_display_data(json!({"status": "malformed", "error": detail}))
                    );
                } else {
                    eprintln!("malformed image signature in {}: {}", file_path, detail);
                }
                process::exit(1);
            }
            other => {
                let status_str = match &other {
                    MediaVerifyStatus::InvalidSignature => "invalid_signature",
                    MediaVerifyStatus::HashMismatch => "hash_mismatch",
                    MediaVerifyStatus::KeyNotFound => "key_not_found",
                    MediaVerifyStatus::UnsupportedFormat => "unsupported_format",
                    _ => "invalid_signature",
                };
                if json_output {
                    println!(
                        "{}",
                        with_display_data(json!({
                            "status": status_str,
                            "signer_id": result.signer_id,
                            "format": result.format,
                        }))
                    );
                } else {
                    eprintln!("Status: {}", status_str.replace('_', " ").to_uppercase());
                }
                process::exit(1);
            }
        },
        Err(jacs::error::JacsError::MissingSignature(p)) => {
            let msg = format!("no JACS signature found in {}", p);
            if json_output {
                eprintln!(
                    "{}",
                    json!({"error": msg, "error_kind": "MissingSignature"})
                );
            } else {
                eprintln!("{}", msg);
            }
            process::exit(1);
        }
        Err(e) => {
            if json_output {
                eprintln!(
                    "{}",
                    json!({"error": e.to_string(), "error_kind": "Generic"})
                );
            } else {
                eprintln!("verify-image error: {}", e);
            }
            process::exit(1);
        }
    }
}

fn handle_extract_media_signature(sub: &clap::ArgMatches) {
    use jacs::simple::advanced::{
        extract_media_signature_raw_with_options, extract_media_signature_with_options,
    };
    use jacs::simple::types::ExtractMediaOptions;
    use std::io::Write;

    let file_path = sub.get_one::<String>("file").expect("file required");
    let raw_payload = *sub.get_one::<bool>("raw-payload").unwrap_or(&false);
    // R-011: opt-in LSB scan fallback (mirrors verify-image --robust).
    let scan_robust = *sub.get_one::<bool>("robust").unwrap_or(&false);
    let opts = ExtractMediaOptions { scan_robust };

    let result = if raw_payload {
        extract_media_signature_raw_with_options(file_path, opts)
    } else {
        extract_media_signature_with_options(file_path, opts)
    };
    match result {
        Ok(Some(payload)) => {
            // Write directly to stdout without a trailing newline so that
            // base64url output round-trips byte-for-byte; tests for decoded
            // JSON tolerate either with or without trailing newline.
            let stdout = std::io::stdout();
            let mut handle = stdout.lock();
            let _ = handle.write_all(payload.as_bytes());
        }
        Ok(None) => {
            // No signature present — exit 2, empty stdout, message on stderr.
            eprintln!("no JACS signature found in {}", file_path);
            process::exit(2);
        }
        Err(e) => {
            eprintln!("extract-media-signature error: {}", e);
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::read_json_arg;

    #[test]
    fn read_json_arg_accepts_inline_object() {
        assert_eq!(read_json_arg("{\"a\":1}").unwrap(), "{\"a\":1}");
    }

    #[test]
    fn read_json_arg_accepts_inline_array_with_leading_ws() {
        assert_eq!(read_json_arg("  [1,2]").unwrap(), "  [1,2]");
    }

    #[test]
    fn read_json_arg_reads_existing_file() {
        let dir = std::env::temp_dir().join(format!("jacs_rja_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("agreement.json");
        std::fs::write(&p, "{\"k\":true}").unwrap();
        let got = read_json_arg(p.to_str().unwrap()).unwrap();
        assert_eq!(got, "{\"k\":true}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_json_arg_missing_path_is_clear_error() {
        let err = read_json_arg("/no/such/agreement.json").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("file not found"), "got: {msg}");
        assert!(msg.contains("/no/such/agreement.json"), "got: {msg}");
    }
}
