//! Closed tool contract, shared by discovery and its checked-in snapshot.

use rmcp::model::{Tool, ToolAnnotations};
use serde_json::{Value, json};
use std::sync::Arc;

pub(crate) const TOOL_CREATE_AGENT: &str = "jacs_create_agent";
pub(crate) const TOOL_SIGN_DOCUMENT: &str = "jacs_sign_document";
pub(crate) const TOOL_VERIFY_DOCUMENT: &str = "jacs_verify_document";
pub(crate) const TOOL_ROTATE_KEYS: &str = "jacs_rotate_keys";
pub(crate) const TOOL_REENCRYPT_KEY: &str = "jacs_reencrypt_key";
pub(crate) const TOOL_IMPORT_ENCRYPTED_AGENT: &str = "jacs_import_encrypted_agent";
pub(crate) const TOOL_EXPORT_ENCRYPTED_AGENT: &str = "jacs_export_encrypted_agent";
pub(crate) const MAX_PUBLIC_KEY_B64_BYTES: usize = 16384;

#[cfg(feature = "a2a")]
pub const A2A_TOOL_NAMES: &[&str] = &["jacs_a2a_capabilities", "jacs_a2a_sign", "jacs_a2a_verify"];

/// A separate, explicitly configured session. Tool callers can never change
/// the URI, key, algorithm, vault or session permissions.
#[cfg(feature = "a2a")]
pub fn a2a_tools() -> Vec<Tool> {
    let card = json!({"type":"object","properties":{"card":{"type":"string","maxLength":crate::server::MAX_DOCUMENT_BYTES}},"required":["card"],"additionalProperties":false});
    let empty = json!({"type":"object","properties":{},"additionalProperties":false});
    A2A_TOOL_NAMES.iter().zip([
        ("Describe compiled A2A support. Availability alone confers no signing permission.",empty,true),
        ("Sign an unsigned A2A 1.0 Agent Card JSON string using the single host-selected route. No publication or network access.",card.clone(),false),
        ("Verify a signed Agent Card JSON string against the host-selected key and URI. Local grant status does not prove remote freshness.",card,true)
    ]).map(|(name,(description,schema,read_only))|{
        let mut tool = Tool::default();
        tool.name = (*name).into();
        tool.description = Some(description.into());
        tool.input_schema = Arc::new(schema.as_object().expect("object schema").clone());
        tool.annotations = Some(ToolAnnotations::new().read_only(read_only).destructive(false).open_world(false));
        tool
    }).collect()
}

pub const TOOL_NAMES: &[&str] = &[
    TOOL_CREATE_AGENT,
    TOOL_SIGN_DOCUMENT,
    TOOL_VERIFY_DOCUMENT,
    TOOL_ROTATE_KEYS,
    TOOL_REENCRYPT_KEY,
    TOOL_IMPORT_ENCRYPTED_AGENT,
    TOOL_EXPORT_ENCRYPTED_AGENT,
];

pub fn tools() -> Vec<Tool> {
    let document = json!({"type":"string", "maxLength": crate::server::MAX_DOCUMENT_BYTES});
    let material = json!({"type":"string", "maxLength": crate::vault::MAX_MATERIAL_BYTES});
    let empty = json!({"type":"object", "properties":{}, "additionalProperties":false});
    let specs = [
        (
            TOOL_CREATE_AGENT,
            "Create a new ML-DSA-87 identity in the configured empty encrypted vault.",
            empty.clone(),
            false,
            false,
        ),
        (
            TOOL_SIGN_DOCUMENT,
            "Sign a JSON object with the configured identity, preserving its algorithm. The signature records agent-key provenance, not human approval or proof that the content is true.",
            json!({"type":"object", "properties":{"document":document}, "required":["document"], "additionalProperties":false}),
            true,
            false,
        ),
        (
            TOOL_VERIFY_DOCUMENT,
            "Verify signed JSON integrity against an explicitly supplied public key and algorithm. Identity, trust, authorization, human approval, truth, freshness and revocation are not established. `unsigned_sections`, when present, names top-level sections that the signature does not cover, such as an agreement added later: others can add or change them.",
            json!({"type":"object", "properties":{"document":document,"public_key":{"type":"string","maxLength":MAX_PUBLIC_KEY_B64_BYTES,"description":"Canonical standard-base64 raw public key, independently pinned by the caller"},"algorithm":{"type":"string","enum":["pq2025","ed25519","es256","mldsa87-ecdsa-p384-sha512"]}}, "required":["document","public_key","algorithm"], "additionalProperties":false}),
            true,
            false,
        ),
        (
            TOOL_ROTATE_KEYS,
            "Rotate keys with an old-key-authorized transition proof (preserving mldsa87-ecdsa-p384-sha512 on composite vaults and selecting ML-DSA-87 otherwise), atomically replacing the configured vault.",
            empty.clone(),
            false,
            true,
        ),
        (
            TOOL_REENCRYPT_KEY,
            "Re-encrypt the configured vault using the new password supplied by the host at startup. Passwords are never tool arguments.",
            empty.clone(),
            false,
            true,
        ),
        (
            TOOL_IMPORT_ENCRYPTED_AGENT,
            "Authenticate and import encrypted AgentMaterial into the configured empty vault; plaintext keys and overwrites are rejected.",
            json!({"type":"object", "properties":{"material_json":material}, "required":["material_json"], "additionalProperties":false}),
            false,
            false,
        ),
        (
            TOOL_EXPORT_ENCRYPTED_AGENT,
            "Export authenticated encrypted AgentMaterial from the configured vault. Never exports plaintext key bytes.",
            empty,
            true,
            false,
        ),
    ];
    specs
        .into_iter()
        .map(|(name, description, schema, read_only, destructive)| {
            let mut tool = Tool::default();
            tool.name = name.into();
            tool.description = Some(description.into());
            tool.input_schema = Arc::new(schema.as_object().expect("object schema").clone());
            tool.annotations = Some(
                ToolAnnotations::new()
                    .read_only(read_only)
                    .destructive(destructive)
                    .open_world(false),
            );
            tool
        })
        .collect()
}

pub fn canonical_contract_snapshot() -> Value {
    json!({
        "server": {"name":"jacs-mcp", "version":env!("CARGO_PKG_VERSION"), "transport":"stdio"},
        "default_profile":"verify-only",
        "profiles": {"verify-only":[TOOL_VERIFY_DOCUMENT], "local-sign":TOOL_NAMES},
        "tools": tools(),
    })
}
