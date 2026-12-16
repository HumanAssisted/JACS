//! Explicit A2A selection. No input or card header chooses the key or algorithm.

use super::{CliError, PASSWORD_ENV, failure, password, write_json};
#[cfg(feature = "a2a")]
use super::{read_json, serve_mcp};
use clap::{Args, Subcommand};
use jacs_core::algorithm_policy::{self, AlgorithmUse};
#[cfg(feature = "a2a")]
use jacs_core::protocol::CardRoute;
use jacs_core::{CoreError, SigningAlgorithm};
use jacs_mcp::protocol::{self, ProtocolError};
use std::path::PathBuf;

#[cfg(feature = "a2a")]
const PROTOCOL_PASSWORD_ENV: &str = "JACS_PROTOCOL_KEY_PASSWORD";

#[derive(Subcommand)]
pub(super) enum Command {
    /// List the algorithms and operations compiled into this build.
    Capabilities,
    /// Create an encrypted, scoped key and return its public grant.
    Provision {
        #[command(flatten)]
        target: Target,
        /// Explicit scoped algorithm (pq2025 or, when enabled, es256).
        #[arg(long)]
        algorithm: String,
        /// Expiration time in Unix seconds.
        #[arg(long, value_name = "SECONDS")]
        expires_at: u64,
        /// Write the public grant to a new file instead of stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Retire a scoped key locally, even if the adapter is disabled.
    Retire {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        algorithm: String,
        /// Public key ID from the grant.
        #[arg(long, allow_hyphen_values = true)]
        kid: String,
    },
    /// Unlock once and sign an unsigned Agent Card.
    Sign {
        #[command(flatten)]
        selection: Selection,
        /// JSON filename, or - to read stdin.
        #[arg(long)]
        input: String,
        /// Write the signed card to a new file instead of stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Verify with the selected agent and local key status, without unlocking.
    Verify {
        #[command(flatten)]
        selection: Selection,
        /// Signed card filename, or - to read stdin.
        #[arg(long)]
        input: String,
    },
    /// Start a dedicated A2A MCP stdio server pinned to this card and key.
    Mcp(Selection),
}

#[derive(Args)]
pub(super) struct Target {
    /// Independently trusted local agent file.
    #[arg(long, value_name = "FILE")]
    agent: PathBuf,
    /// Exact HTTPS URL of the Agent Card. No network request is made.
    #[arg(long, value_name = "URI")]
    card_uri: String,
}

#[derive(Args)]
pub(super) struct Selection {
    #[command(flatten)]
    target: Target,
    /// Expected algorithm. ES256 requires a scoped key ID.
    #[arg(long, default_value = "pq2025")]
    algorithm: String,
    /// Public key ID from a grant. Omit only for direct ML-DSA-87 signing.
    #[arg(long, allow_hyphen_values = true)]
    kid: Option<String>,
}

impl Selection {
    #[cfg(feature = "a2a")]
    fn signing_password(&self) -> Result<zeroize::Zeroizing<String>, CliError> {
        if self.kid.is_some() {
            password(PROTOCOL_PASSWORD_ENV, "Scoped key password: ", false)
        } else {
            password(PASSWORD_ENV, "Agent password: ", false)
        }
    }

    fn algorithm(&self) -> Result<SigningAlgorithm, CliError> {
        let usage = if self.kid.is_some() {
            AlgorithmUse::A2aScoped
        } else {
            AlgorithmUse::A2aDirect
        };
        let algorithm = authorize(&self.algorithm, usage)?;
        #[cfg(feature = "a2a")]
        CardRoute::new(&self.target.card_uri, algorithm, self.kid.as_deref()).map_err(rejected)?;
        Ok(algorithm)
    }
}

fn rejected(error: CoreError) -> CliError {
    // Keep raw user input out of error messages, including unknown algorithms.
    failure(error.code(), "Invalid or unavailable A2A selection")
}

fn authorize(input: &str, usage: AlgorithmUse) -> Result<SigningAlgorithm, CliError> {
    let algorithm = algorithm_policy::classify(input).map_err(rejected)?;
    // Check scope first. Enabling an adapter can never permit direct ES256.
    algorithm_policy::authorize(algorithm, usage).map_err(rejected)?;
    // A sibling may have enabled dependency features the CLI did not select.
    if usage != AlgorithmUse::RetireScoped
        && (!cfg!(feature = "a2a")
            || (algorithm == SigningAlgorithm::Es256 && !cfg!(feature = "a2a-es256")))
    {
        return Err(rejected(CoreError::ProfileUnavailable));
    }
    Ok(algorithm)
}

fn protocol_error(error: ProtocolError) -> CliError {
    failure(error.code(), error.to_string())
}

pub(super) fn execute(command: Command) -> Result<bool, CliError> {
    match command {
        Command::Capabilities => {
            let mut capabilities = protocol::capabilities();
            if !cfg!(feature = "a2a") {
                capabilities["a2a"]["directMlDsa87"] = false.into();
                capabilities["a2a"]["scopedMlDsa87"] = false.into();
            }
            if !cfg!(feature = "a2a-es256") {
                capabilities["a2a"]["scopedEs256"] = false.into();
            }
            write_json(&capabilities, None)?;
        }
        #[cfg(not(feature = "a2a"))]
        Command::Provision { algorithm, .. } => {
            authorize(&algorithm, AlgorithmUse::A2aScoped)?;
            return Err(rejected(CoreError::ProfileUnavailable));
        }
        #[cfg(not(feature = "a2a"))]
        Command::Sign { selection, .. }
        | Command::Verify { selection, .. }
        | Command::Mcp(selection) => {
            selection.algorithm()?;
            return Err(rejected(CoreError::ProfileUnavailable));
        }
        #[cfg(feature = "a2a")]
        Command::Provision {
            target,
            algorithm,
            expires_at,
            output,
        } => {
            let algorithm = authorize(&algorithm, AlgorithmUse::A2aScoped)?;
            // Avoid provisioning a key if its grant already has a conflicting
            // destination. write_json also enforces create_new at write time.
            if let Some(path) = &output
                && (path
                    .parent()
                    .is_some_and(|parent| !parent.as_os_str().is_empty() && !parent.is_dir())
                    || !matches!(path.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound))
            {
                return Err(failure("output", "Output must be a new writable file"));
            }
            let root_password = password(PASSWORD_ENV, "Agent password: ", false)?;
            let key_password = password(PROTOCOL_PASSWORD_ENV, "New scoped key password: ", true)?;
            let grant = protocol::provision(
                &target.agent,
                &root_password,
                &key_password,
                &target.card_uri,
                algorithm,
                expires_at,
            )
            .map_err(protocol_error)?;
            drop((root_password, key_password));
            // A later I/O failure cannot undo an already committed key.
            write_json(&grant, output.as_deref()).map_err(|_| {
                let kid = grant["kid"].as_str().unwrap_or("unknown");
                failure(
                    "output",
                    format!("Scoped key was provisioned but the public grant could not be written. Use --kid {kid} to select or retire it."),
                )
            })?;
        }
        Command::Retire {
            target,
            algorithm,
            kid,
        } => {
            let algorithm = authorize(&algorithm, AlgorithmUse::RetireScoped)?;
            // A retirement target is a SHA-256 JWK thumbprint, even when
            // its signing adapter is absent. The host checks the live grant.
            if kid.len() != 43
                || !jacs_core::identity::decode_binary(&kid).is_ok_and(|key| key.len() == 32)
            {
                return Err(rejected(CoreError::ScopeMismatch));
            }
            let secret = password(PASSWORD_ENV, "Agent password: ", false)?;
            let result =
                protocol::retire(&target.agent, &secret, &target.card_uri, algorithm, &kid)
                    .map_err(protocol_error)?;
            write_json(&result, None)?;
        }
        #[cfg(feature = "a2a")]
        Command::Sign {
            selection,
            input,
            output,
        } => {
            let algorithm = selection.algorithm()?;
            let template = read_json(&input)?;
            let secret = selection.signing_password()?;
            let signed = protocol::sign(
                &selection.target.agent,
                &secret,
                &selection.target.card_uri,
                algorithm,
                selection.kid.as_deref(),
                &template,
            )
            .map_err(protocol_error)?;
            write_json(&signed, output.as_deref())?;
        }
        #[cfg(feature = "a2a")]
        Command::Verify { selection, input } => {
            let algorithm = selection.algorithm()?;
            let card = read_json(&input)?;
            let result = protocol::verify(
                &selection.target.agent,
                &selection.target.card_uri,
                algorithm,
                selection.kid.as_deref(),
                &card,
            )
            .map_err(protocol_error)?;
            write_json(&result, None)?;
            return Ok(result["valid"] == true);
        }
        #[cfg(feature = "a2a")]
        Command::Mcp(selection) => {
            let algorithm = selection.algorithm()?;
            let secret = selection.signing_password()?;
            let server = jacs_mcp::JacsMcpServer::a2a(
                selection.target.agent,
                secret,
                selection.target.card_uri,
                algorithm,
                selection.kid,
            )
            .map_err(protocol_error)?;
            serve_mcp(server)?;
        }
    }
    Ok(true)
}
