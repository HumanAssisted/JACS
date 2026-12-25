use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use jacs_core::{agent::CoreAgent, sign::SigningAlgorithm};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
    Implementation, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
    Tool,
};
use rmcp::service::RequestContext;
use rmcp::{ServerHandler, ServiceExt};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use zeroize::Zeroizing;

use crate::{contract, vault};

pub const MAX_FRAME_BYTES: usize = 3 * 1024 * 1024;
pub(crate) const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum Profile {
    #[default]
    VerifyOnly,
    LocalSign,
    #[cfg(feature = "a2a")]
    A2a,
}

impl Profile {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        match value {
            "verify-only" => Ok(Self::VerifyOnly),
            "local-sign" => Ok(Self::LocalSign),
            _ => Err("expected exactly verify-only or local-sign"),
        }
    }
    pub fn resolve(value: Option<&str>) -> Result<Self, &'static str> {
        match value {
            Some(value) => Self::parse(value),
            None => Ok(Self::VerifyOnly),
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifyOnly => "verify-only",
            Self::LocalSign => "local-sign",
            #[cfg(feature = "a2a")]
            Self::A2a => "a2a",
        }
    }
}

struct LocalScope {
    path: PathBuf,
    password: Zeroizing<String>,
    new_password: Option<Zeroizing<String>>,
    material: Option<jacs_core::material::AgentMaterial>,
}

/// Closed local capability. No path or password is accepted from tool calls.
#[derive(Clone)]
pub struct JacsMcpServer {
    #[cfg(feature = "a2a")]
    a2a: Option<Arc<crate::protocol::Session>>,
    local: Option<Arc<Mutex<LocalScope>>>,
    // One in-flight expensive operation, with no unbounded waiting queue.
    operation: Arc<tokio::sync::Semaphore>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignArgs {
    document: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyArgs {
    document: String,
    public_key: String,
    algorithm: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportArgs {
    material_json: String,
}

fn arguments<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, ErrorData> {
    serde_json::from_value(value)
        .map_err(|_| ErrorData::invalid_params("invalid or unexpected tool parameters", None))
}
fn failure(error: vault::VaultError) -> ErrorData {
    tracing::warn!(
        event = "jacs_local_operation_failed",
        "JACS local operation failed"
    );
    ErrorData::invalid_params(error.to_string(), None)
}
fn verification_rejected(error: ErrorData, reason: &'static str) -> ErrorData {
    // ErrorData can be logged by RMCP as well. Keep its message and our fields
    // independent of caller-supplied documents, keys, names and parameters.
    tracing::warn!(
        event = "mcp_verification_failed",
        tool = contract::TOOL_VERIFY_DOCUMENT,
        reason,
        "MCP document verification rejected"
    );
    error
}
fn document(input: &str) -> Result<Value, ErrorData> {
    if input.len() > MAX_DOCUMENT_BYTES {
        return Err(ErrorData::invalid_params("document exceeds 1 MiB", None));
    }
    jacs_core::strict_json::parse_strict_json(input)
        .map_err(|_| ErrorData::invalid_params("invalid strict JSON document", None))
}
fn public_result(material: &jacs_core::material::AgentMaterial) -> Value {
    json!({"agent":material.agent, "public_key":STANDARD.encode(&material.public_key), "algorithm":material.algorithm})
}

fn read_authorized(local: &LocalScope) -> vault::Result<jacs_core::material::AgentMaterial> {
    let current = vault::read_material(&local.path)?;
    if local.material.as_ref() != Some(&current) {
        return Err(vault::VaultError::Conflict);
    }
    Ok(current)
}

fn committed(result: &vault::Result<()>) -> bool {
    result.is_ok() || matches!(result, Err(vault::VaultError::CommittedNotDurable))
}

impl Default for JacsMcpServer {
    fn default() -> Self {
        Self::verify_only()
    }
}

impl JacsMcpServer {
    pub fn verify_only() -> Self {
        Self {
            #[cfg(feature = "a2a")]
            a2a: None,
            local: None,
            operation: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }

    /// Explicit startup authorization. Existing vaults must unlock immediately;
    /// missing vaults permit a subsequent create/import in the resolved private
    /// directory. The host must keep that directory and its ancestors stable.
    pub fn local_sign(
        path: PathBuf,
        password: Zeroizing<String>,
        new_password: Option<Zeroizing<String>>,
    ) -> vault::Result<Self> {
        vault::password_policy(&password)?;
        if let Some(next) = new_password.as_deref() {
            vault::password_policy(next)?;
        }
        let path = vault::checked_path(&path)?;
        let material = match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                let material = vault::read_material(&path)?;
                vault::unlock(&material, &password)?;
                Some(material)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(vault::VaultError::Io),
        };
        Ok(Self {
            #[cfg(feature = "a2a")]
            a2a: None,
            local: Some(Arc::new(Mutex::new(LocalScope {
                path,
                password,
                new_password,
                material,
            }))),
            operation: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }

    /// Open a dedicated A2A session for one card URI and one explicitly
    /// selected key. Identity administration tools stay unavailable.
    #[cfg(feature = "a2a")]
    pub fn a2a(
        path: PathBuf,
        password: Zeroizing<String>,
        uri: String,
        algorithm: SigningAlgorithm,
        kid: Option<String>,
    ) -> Result<Self, crate::protocol::ProtocolError> {
        let session = crate::protocol::Session::start(path, password, uri, algorithm, kid)?;
        Ok(Self {
            a2a: Some(Arc::new(session)),
            ..Self::verify_only()
        })
    }

    pub fn profile(&self) -> Profile {
        #[cfg(feature = "a2a")]
        if self.a2a.is_some() {
            return Profile::A2a;
        }
        if self.local.is_some() {
            Profile::LocalSign
        } else {
            Profile::VerifyOnly
        }
    }

    pub fn active_tools(&self) -> Vec<Tool> {
        #[cfg(feature = "a2a")]
        if self.a2a.is_some() {
            return contract::a2a_tools();
        }
        contract::tools()
            .into_iter()
            .filter(|tool| self.local.is_some() || tool.name == contract::TOOL_VERIFY_DOCUMENT)
            .collect()
    }

    /// The same guarded dispatch used by stdio; useful for embedding and tests.
    pub async fn execute(&self, name: &str, args: Value) -> Result<Value, ErrorData> {
        if !self.active_tools().iter().any(|tool| tool.name == name) {
            let known_tool = contract::TOOL_NAMES
                .iter()
                .copied()
                .find(|tool| *tool == name)
                .unwrap_or("unknown");
            tracing::warn!(
                event = "mcp_tool_scope_denied",
                tool = known_tool,
                profile = self.profile().as_str(),
                reason = "tool_not_in_active_scope",
                "MCP tool call rejected before dispatch"
            );
            return Err(ErrorData::invalid_params(
                "tool is unavailable in this profile",
                None,
            ));
        }
        if serde_json::to_vec(&args)
            .map_err(|_| ErrorData::invalid_params("invalid tool arguments", None))?
            .len()
            > MAX_FRAME_BYTES
        {
            return Err(ErrorData::invalid_params(
                "tool arguments exceed the frame limit",
                None,
            ));
        }
        let permit = self.operation.clone().try_acquire_owned().map_err(|_| {
            ErrorData::invalid_params("server is busy; retry after the current operation", None)
        })?;
        let server = self.clone();
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            server.execute_blocking(&name, args)
        })
        .await
        .map_err(|_| ErrorData::internal_error("local operation failed", None))?
    }

    fn execute_blocking(&self, name: &str, args: Value) -> Result<Value, ErrorData> {
        #[cfg(feature = "a2a")]
        if let Some(session) = &self.a2a {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct CardArgs {
                card: String,
            }
            if name == "jacs_a2a_capabilities" {
                arguments::<Empty>(args)?;
                return Ok(crate::protocol::capabilities());
            }
            let input = document(&arguments::<CardArgs>(args)?.card)?;
            return match name {
                "jacs_a2a_sign" => session.sign(&input),
                "jacs_a2a_verify" => session.verify(&input),
                _ => return Err(ErrorData::invalid_params("unavailable A2A operation", None)),
            }
            .map_err(|error| {
                ErrorData::invalid_params(error.to_string(), Some(json!({"code":error.code()})))
            });
        }
        if name == contract::TOOL_VERIFY_DOCUMENT {
            return verify_document(args);
        }
        let local = self
            .local
            .as_ref()
            .ok_or_else(|| ErrorData::invalid_params("local signing is not authorized", None))?;
        let mut local = local
            .lock()
            .map_err(|_| ErrorData::internal_error("local signer unavailable", None))?;
        execute_local_tool(&mut local, name, args)
    }
}

fn verify_document(args: Value) -> Result<Value, ErrorData> {
    let args: VerifyArgs =
        arguments(args).map_err(|error| verification_rejected(error, "invalid_parameters"))?;
    let signed = document(&args.document)
        .map_err(|error| verification_rejected(error, "invalid_document"))?;
    if args.public_key.len() > contract::MAX_PUBLIC_KEY_B64_BYTES {
        return Err(verification_rejected(
            ErrorData::invalid_params("public key exceeds the limit", None),
            "invalid_public_key",
        ));
    }
    let key = STANDARD.decode(&args.public_key).map_err(|_| {
        verification_rejected(
            ErrorData::invalid_params("invalid base64 public key", None),
            "invalid_public_key",
        )
    })?;
    let algorithm = SigningAlgorithm::from_wire_str(&args.algorithm).ok_or_else(|| {
        verification_rejected(
            ErrorData::invalid_params("unsupported algorithm", None),
            "invalid_algorithm",
        )
    })?;
    jacs_core::identity::canonical_key_id(algorithm.as_str(), &key).map_err(|_| {
        verification_rejected(
            ErrorData::invalid_params("malformed public key for declared algorithm", None),
            "invalid_public_key",
        )
    })?;
    let mut outcome = CoreAgent::verify_with_key(&signed, &key, algorithm).map_err(|_| {
        verification_rejected(
            ErrorData::invalid_params("document verification failed", None),
            "verification_rejected",
        )
    })?;
    if outcome.valid {
        let declared_hash = signed
            .get("jacsSignature")
            .and_then(|s| s.get("publicKeyHash"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|h| !h.is_empty());
        match declared_hash {
            Some(declared_hash) => {
                let matches_raw = jacs_core::verify::sha256_hex(&key) == declared_hash;
                let matches_legacy =
                    jacs_core::verify::legacy_public_key_hash(&key) == declared_hash;
                if !matches_raw && !matches_legacy {
                    outcome.valid = false;
                }
            }
            None => {
                outcome.valid = false;
            }
        }
    }
    if !outcome.valid {
        tracing::warn!(
            event = "mcp_verification_failed",
            tool = contract::TOOL_VERIFY_DOCUMENT,
            reason = "integrity_check_failed",
            "MCP document verification failed"
        );
    }
    let mut answer =
        json!({"valid":outcome.valid, "signer_id":outcome.signer_id, "algorithm":algorithm});
    let unsigned_sections = jacs_core::verify::unsigned_sections(&signed);
    if outcome.valid && !unsigned_sections.is_empty() {
        answer["unsigned_sections"] = json!(unsigned_sections);
    }
    Ok(answer)
}

fn persist_new_material(
    local: &mut LocalScope,
    material: jacs_core::material::AgentMaterial,
) -> Result<Value, ErrorData> {
    let persisted = vault::write_material(&local.path, &material);
    if committed(&persisted) {
        local.material = Some(material.clone());
    }
    persisted.map_err(failure)?;
    Ok(public_result(&material))
}

fn execute_local_tool(local: &mut LocalScope, name: &str, args: Value) -> Result<Value, ErrorData> {
    match name {
        contract::TOOL_CREATE_AGENT => {
            let _: Empty = arguments(args)?;
            if local.material.is_some() {
                return Err(failure(vault::VaultError::AlreadyExists));
            }
            let material = vault::create_material(SigningAlgorithm::Pq2025, &local.password)
                .map_err(failure)?;
            persist_new_material(local, material)
        }
        contract::TOOL_IMPORT_ENCRYPTED_AGENT => {
            let args: ImportArgs = arguments(args)?;
            if local.material.is_some() {
                return Err(failure(vault::VaultError::AlreadyExists));
            }
            let material = vault::parse_material(args.material_json.as_bytes()).map_err(failure)?;
            let agent = vault::unlock(&material, &local.password).map_err(failure)?;
            let material = agent
                .export_encrypted_material(&local.password)
                .map_err(|_| failure(vault::VaultError::Crypto))?;
            persist_new_material(local, material)
        }
        contract::TOOL_SIGN_DOCUMENT => {
            let args: SignArgs = arguments(args)?;
            let data = document(&args.document)?;
            let material = read_authorized(local).map_err(failure)?;
            let signed = vault::unlock(&material, &local.password)
                .map_err(failure)?
                .sign_message(&data)
                .map_err(|_| failure(vault::VaultError::Crypto))?;
            Ok(json!({"document":signed, "algorithm":material.algorithm}))
        }
        contract::TOOL_EXPORT_ENCRYPTED_AGENT => {
            let _: Empty = arguments(args)?;
            let material = read_authorized(local).map_err(failure)?;
            // A password change or replaced key revokes this process's export authority.
            vault::unlock(&material, &local.password).map_err(failure)?;
            Ok(json!({"material":material}))
        }
        contract::TOOL_ROTATE_KEYS | contract::TOOL_REENCRYPT_KEY => {
            let _: Empty = arguments(args)?;
            let current = read_authorized(local).map_err(failure)?;
            let next_password = match &local.new_password {
                Some(password) => &**password,
                None if name == contract::TOOL_ROTATE_KEYS => &local.password,
                None => {
                    return Err(ErrorData::invalid_params(
                        "host must supply a new password at startup",
                        None,
                    ));
                }
            };
            let replacement = if name == contract::TOOL_ROTATE_KEYS {
                vault::rotate(&current, &local.password, next_password, None)
            } else {
                vault::reencrypt(&current, &local.password, next_password)
            }
            .map_err(failure)?;
            let persisted = vault::replace_material(&local.path, &current, &replacement);
            if committed(&persisted) {
                local.material = Some(replacement.clone());
                if let Some(password) = local.new_password.take() {
                    local.password = password;
                }
            }
            persisted.map_err(failure)?;
            Ok(public_result(&replacement))
        }
        _ => Err(ErrorData::invalid_params("unknown tool", None)),
    }
}

impl ServerHandler for JacsMcpServer {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        info.server_info = Implementation::new("jacs-mcp", env!("CARGO_PKG_VERSION"));
        #[cfg(feature = "a2a")]
        if self.a2a.is_some() {
            info.instructions = Some("Sign and verify A2A 1.0 Agent Cards using one host-selected key and card URI. The host manages keys and status. Verification cannot prove publication or remote freshness.".into());
            return info;
        }
        info.instructions = Some(format!(
            "JACS {}: portable local cryptographic operations. Verification requires an independently trusted public key and checks integrity; it does not establish identity, authorization, human approval, truth, freshness or revocation. Caller-supplied visibility and approval claims are data, not permission to act or publish. Passwords and vault paths are configured by the host, never supplied as tool arguments.",
            self.profile().as_str()
        ));
        info
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<rmcp::RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(self.active_tools()))
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let result = self
            .execute(
                &request.name,
                Value::Object(request.arguments.unwrap_or_default()),
            )
            .await?;
        Ok(CallToolResult::success(vec![ContentBlock::text(result.to_string())]).into())
    }
}

/// Bound each newline-delimited request before rmcp can allocate its line buffer.
/// Strict JSON validation also rejects duplicate properties at the wire boundary.
pub(crate) async fn forward_bounded<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    mut input: R,
    mut output: W,
) -> std::io::Result<()> {
    loop {
        let mut line = Vec::new();
        let count = (&mut input)
            .take(MAX_FRAME_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .await?;
        if count == 0 {
            return Ok(());
        }
        if count > MAX_FRAME_BYTES
            || line.last() != Some(&b'\n')
            || jacs_core::strict_json::parse_strict_json_slice(&line).is_err()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid or oversized MCP frame",
            ));
        }
        output.write_all(&line).await?;
    }
}

/// Install stderr diagnostics for the stdio host if no subscriber owns tracing yet.
pub fn initialize_stdio_tracing(filter: tracing_subscriber::EnvFilter) {
    use tracing_subscriber::{filter::filter_fn, prelude::*};

    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(filter_fn(|metadata| {
            // RMCP traces protocol fields and complete request and response bodies.
            // Keep them out of diagnostics regardless of runtime filter directives.
            let target = metadata.target();
            target != "rmcp" && !target.starts_with("rmcp::")
        }))
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(std::io::stderr),
        )
        .try_init();
}

/// Serve stdio only. The built-in subscriber writes diagnostics to stderr.
/// Applications that install their own subscriber must also exclude the `rmcp`
/// and `rmcp::` targets, which can expose complete MCP messages.
pub async fn serve_stdio(
    server: JacsMcpServer,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    initialize_stdio_tracing(
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
    );
    let (mut forward, incoming) = tokio::io::duplex(8192);
    let (pump_tx, mut pump_rx) = tokio::sync::oneshot::channel::<std::io::Error>();
    let pump = tokio::spawn(async move {
        let pump_res = forward_bounded(BufReader::new(tokio::io::stdin()), &mut forward).await;
        if let Err(err) = pump_res {
            tracing::warn!(
                event = "jacs_mcp_input_rejected",
                "MCP input stream rejected"
            );
            // Send the error BEFORE dropping `forward` so the service cannot
            // observe EOF and return Ok(()) before `pump_rx` is populated.
            let _ = pump_tx.send(err);
        }
        drop(forward);
    });
    let result: Result<(), Box<dyn std::error::Error + Send + Sync>> = async {
        let running = server.serve((incoming, tokio::io::stdout())).await?;
        running.waiting().await?;
        Ok(())
    }
    .await;
    pump.abort();
    if let Ok(pump_err) = pump_rx.try_recv() {
        return Err(Box::new(pump_err));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bounded_wire_rejects_oversized_duplicate_and_incomplete_frames() {
        for input in [
            vec![b'x'; MAX_FRAME_BYTES + 1],
            b"{\"a\":1,\"a\":2}\n".to_vec(),
            b"{}".to_vec(),
        ] {
            let mut output = Vec::new();
            assert!(
                forward_bounded(BufReader::new(input.as_slice()), &mut output)
                    .await
                    .is_err()
            );
            assert!(output.is_empty());
        }
        let input = b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n";
        let mut output = Vec::new();
        forward_bounded(BufReader::new(input.as_slice()), &mut output)
            .await
            .unwrap();
        assert_eq!(output, input);
    }

    #[tokio::test]
    async fn busy_call_is_rejected_instead_of_queued() {
        let server = JacsMcpServer::verify_only();
        let _permit = server.operation.try_acquire().unwrap();
        let error = server
            .execute("jacs_verify_document", json!({}))
            .await
            .unwrap_err();
        assert!(error.message.contains("busy"));
    }

    #[tokio::test]
    async fn plat_m1_verify_document_rejects_mismatched_public_key_hash() {
        let mut agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
        let other = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
        let mut doc = agent.sign_message(&json!({"msg": "hello"})).unwrap();
        // Replace publicKeyHash inside jacsSignature with another key's hash and re-sign
        // isn't needed to test mismatch, or construct a doc whose declared hash doesn't match key:
        // Sign with `agent` using an inconsistent publicKeyHash by swapping the verified key's hash check.
        // First confirm honest signature passes:
        let server = JacsMcpServer::verify_only();
        let ok = server
            .execute(
                "jacs_verify_document",
                json!({
                    "document": doc.to_string(),
                    "public_key": STANDARD.encode(agent.public_key()),
                    "algorithm": "pq2025"
                }),
            )
            .await
            .unwrap();
        assert_eq!(ok["valid"], json!(true));

        // Now verify using `other`'s key fails valid=false:
        let wrong_key = server
            .execute(
                "jacs_verify_document",
                json!({
                    "document": doc.to_string(),
                    "public_key": STANDARD.encode(other.public_key()),
                    "algorithm": "pq2025"
                }),
            )
            .await
            .unwrap();
        assert_eq!(wrong_key["valid"], json!(false));

        // Sign a document where the key holder deliberately sets a foreign publicKeyHash:
        let mut crafted = json!({
            "jacsId": "00000000-0000-4000-8000-000000000099",
            "jacsVersion": "00000000-0000-4000-8000-00000000009a",
            "msg": "spoofed hash"
        });
        let fields = vec![
            "jacsId".to_string(),
            "jacsVersion".to_string(),
            "msg".to_string(),
        ];
        let foreign_hash = jacs_core::verify::sha256_hex(other.public_key());
        let mut sig_meta = jacs_core::verify::build_signature_metadata(
            "00000000-0000-4000-8000-000000000099",
            "00000000-0000-4000-8000-00000000009a",
            "2026-11-30T00:00:00Z",
            1_796_000_000,
            "00000000-0000-7000-8000-00000000009b",
            agent.algorithm(),
            &foreign_hash, // foreign publicKeyHash signed by `agent`'s key!
            &fields,
        );
        let canonical = jacs_core::verify::build_signature_content_v2(
            &crafted,
            &fields,
            "jacsSignature",
            &sig_meta,
        )
        .unwrap();
        let sig_bytes = agent.sign_raw_bytes(canonical.as_bytes()).unwrap();
        sig_meta["signature"] = json!(STANDARD.encode(sig_bytes));
        crafted["jacsSignature"] = sig_meta;
        doc = crafted;

        let res = server
            .execute(
                "jacs_verify_document",
                json!({
                    "document": doc.to_string(),
                    "public_key": STANDARD.encode(agent.public_key()),
                    "algorithm": "pq2025"
                }),
            )
            .await
            .unwrap();
        assert_eq!(
            res["valid"],
            json!(false),
            "jacs_verify_document must fail closed when signed publicKeyHash disagrees with supplied public_key"
        );
    }
}
