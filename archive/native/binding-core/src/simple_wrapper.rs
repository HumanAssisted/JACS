//! `SimpleAgentWrapper` — thin FFI adapter over the narrow `SimpleAgent` contract.
//!
//! This module contains zero business logic. Methods delegate to
//! `jacs::simple::SimpleAgent` or a stateless native verifier and marshal FFI-safe types
//! (String in/out, base64 for bytes, JSON for structured data).

use crate::{BindingCoreError, BindingResult, ErrorKind};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use jacs::simple::SimpleAgent;
use serde::Serialize;
use std::sync::Arc;

/// Thread-safe, Clone-able FFI wrapper around the narrow [`SimpleAgent`] contract.
///
/// All methods return `BindingResult<String>` (or simple scalars) so that
/// language bindings (Python/PyO3, Node/NAPI, Go/CGo) never touch Rust-only types.
#[derive(Clone)]
pub struct SimpleAgentWrapper {
    inner: Arc<SimpleAgent>,
}

// Compile-time proof of thread safety.
const _: () = {
    fn _assert<T: Send + Sync>() {}
    let _ = _assert::<SimpleAgentWrapper>;
};

fn serialize_json<T: Serialize>(value: &T, context: &str) -> BindingResult<String> {
    serde_json::to_string(value).map_err(|e| {
        BindingCoreError::serialization_failed(format!("Failed to serialize {}: {}", context, e))
    })
}

/// JSON of a `VerificationResult`. A valid result also names the sections of the
/// submitted document that the signature does not cover, when there are any.
fn verification_json(
    result: &jacs::simple::VerificationResult,
    signed_document: &str,
) -> BindingResult<String> {
    let sections = if result.valid {
        crate::unsigned_sections(signed_document)
    } else {
        Vec::new()
    };
    if sections.is_empty() {
        return serialize_json(result, "VerificationResult");
    }
    let mut value = serde_json::to_value(result).map_err(|e| {
        BindingCoreError::serialization_failed(format!(
            "Failed to serialize VerificationResult: {e}"
        ))
    })?;
    value["unsigned_sections"] = serde_json::json!(sections);
    serialize_json(&value, "VerificationResult")
}

fn encode_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn decode_base64(input: &str, label: &str) -> BindingResult<Vec<u8>> {
    STANDARD
        .decode(input)
        .map_err(|e| BindingCoreError::invalid_argument(format!("Invalid base64 {}: {}", label, e)))
}

fn conversion_error(operation: &str, err: impl std::fmt::Display) -> BindingCoreError {
    BindingCoreError::new(
        ErrorKind::SerializationFailed,
        format!("{} failed: {}", operation, err),
    )
}

impl SimpleAgentWrapper {
    // WARNING: If you add or remove a public method here, update BOTH:
    //   1. binding-core/tests/fixtures/method_parity.json  (canonical method list)
    //   2. binding-core/tests/method_parity.rs::known_methods()  (compile-time anchor)
    // All language bindings (Python, Node, Go) have parity tests against that fixture.

    // =========================================================================
    // Constructors
    // =========================================================================

    /// Create a new agent with persistent identity.
    ///
    /// Returns `(wrapper, info_json)` where `info_json` is a serialized
    /// [`jacs::simple::AgentInfo`].
    pub fn create(
        name: &str,
        purpose: Option<&str>,
        key_algorithm: Option<&str>,
    ) -> BindingResult<(Self, String)> {
        let (agent, info) = SimpleAgent::create(name, purpose, key_algorithm)
            .map_err(|e| BindingCoreError::agent_load(format!("Failed to create agent: {}", e)))?;
        let info_json = crate::serialize_agent_info(&info)?;

        Ok((Self::from_agent(agent), info_json))
    }

    /// Load an existing agent from a config file.
    pub fn load(config_path: Option<&str>, strict: Option<bool>) -> BindingResult<Self> {
        let (wrapper, _info_json) = Self::load_with_info(config_path, strict)?;
        Ok(wrapper)
    }

    /// Load an existing agent from a config file and return canonical metadata.
    pub fn load_with_info(
        config_path: Option<&str>,
        strict: Option<bool>,
    ) -> BindingResult<(Self, String)> {
        let requested_path = config_path.unwrap_or("./jacs.config.json");
        let resolved_config_path = crate::resolve_existing_config_path(requested_path)?;
        let agent = SimpleAgent::load(Some(&resolved_config_path), strict)
            .map_err(|e| BindingCoreError::agent_load(format!("Failed to load agent: {}", e)))?;
        let info = agent
            .loaded_info()
            .map_err(|e| BindingCoreError::agent_load(format!("Failed to load agent: {}", e)))?;
        let info_json = crate::serialize_agent_info(&info)?;

        Ok((Self::from_agent(agent), info_json))
    }

    /// Create an ephemeral (in-memory, throwaway) agent.
    ///
    /// Returns `(wrapper, info_json)`.
    pub fn ephemeral(algorithm: Option<&str>) -> BindingResult<(Self, String)> {
        let (agent, info) = SimpleAgent::ephemeral(algorithm).map_err(|e| {
            BindingCoreError::agent_load(format!("Failed to create ephemeral agent: {}", e))
        })?;
        let info_json = crate::serialize_agent_info(&info)?;

        Ok((Self::from_agent(agent), info_json))
    }

    /// Create an agent with full programmatic control via JSON parameters.
    ///
    /// `params_json` is a JSON string of [`CreateAgentParams`] fields.
    /// The `storage` field is skipped during deserialization (use builder for that).
    /// Returns `(wrapper, info_json)` where `info_json` is a serialized
    /// [`jacs::simple::AgentInfo`].
    pub fn create_with_params(params_json: &str) -> BindingResult<(Self, String)> {
        crate::check_binding_json_size(params_json, "CreateAgentParams JSON")?;
        let params: jacs::simple::CreateAgentParams =
            jacs_core::strict_json::deserialize_strict_json(params_json).map_err(|e| {
                BindingCoreError::invalid_argument(format!("Invalid CreateAgentParams JSON: {}", e))
            })?;

        let (agent, info) = SimpleAgent::create_with_params(params).map_err(|e| {
            BindingCoreError::agent_load(format!("Failed to create agent with params: {}", e))
        })?;
        let info_json = crate::serialize_agent_info(&info)?;

        Ok((Self::from_agent(agent), info_json))
    }

    /// Wrap an existing `SimpleAgent` in a `SimpleAgentWrapper`.
    pub fn from_agent(agent: SimpleAgent) -> Self {
        Self {
            inner: Arc::new(agent),
        }
    }

    /// Get a reference to the inner `SimpleAgent`.
    ///
    /// This is intended for advanced operations (attestation, reencrypt, etc.)
    /// that need direct access to the underlying agent. Language bindings
    /// should prefer the wrapper methods for the narrow contract.
    pub fn inner_ref(&self) -> &SimpleAgent {
        &self.inner
    }

    // =========================================================================
    // Identity / Introspection
    // =========================================================================

    /// Get the agent's unique ID.
    pub fn get_agent_id(&self) -> BindingResult<String> {
        self.inner
            .get_agent_id()
            .map_err(|e| BindingCoreError::generic(format!("Failed to get agent ID: {}", e)))
    }

    /// Get the JACS key ID (signing key identifier).
    pub fn key_id(&self) -> BindingResult<String> {
        self.inner
            .key_id()
            .map_err(|e| BindingCoreError::generic(format!("Failed to get key ID: {}", e)))
    }

    /// Whether the agent is in strict mode.
    pub fn is_strict(&self) -> bool {
        self.inner.is_strict()
    }

    /// Config file path, if loaded from disk.
    pub fn config_path(&self) -> Option<String> {
        self.inner.config_path().map(|s| s.to_string())
    }

    /// Export the agent's identity JSON for P2P exchange.
    pub fn export_agent(&self) -> BindingResult<String> {
        self.inner
            .export_agent()
            .map_err(|e| BindingCoreError::generic(format!("Failed to export agent: {}", e)))
    }

    /// Get the public key as a PEM string.
    pub fn get_public_key_pem(&self) -> BindingResult<String> {
        self.inner.get_public_key_pem().map_err(|e| {
            BindingCoreError::key_not_found(format!("Failed to get public key PEM: {}", e))
        })
    }

    /// Get the public key as base64-encoded raw bytes (FFI-safe).
    pub fn get_public_key_base64(&self) -> BindingResult<String> {
        let bytes = self.inner.get_public_key().map_err(|e| {
            BindingCoreError::key_not_found(format!("Failed to get public key: {}", e))
        })?;
        Ok(encode_base64(&bytes))
    }

    /// Runtime diagnostic info as a JSON string.
    pub fn diagnostics(&self) -> String {
        self.inner.diagnostics().to_string()
    }

    /// Forget the unlocked private key at once.
    ///
    /// There is one only if the agent was told to keep it, see
    /// [`Self::set_keep_key_unlocked`]. The next signature unlocks the key from
    /// the password again.
    pub fn forget_unlocked_key(&self) {
        jacs::simple::advanced::forget_unlocked_key(&self.inner);
    }

    /// Switch keeping the unlocked private key between signatures on or off. It
    /// is off by default. See [`jacs::simple::advanced::set_keep_key_unlocked`].
    pub fn set_keep_key_unlocked(&self, keep: bool) {
        jacs::simple::advanced::set_keep_key_unlocked(&self.inner, keep);
    }

    // =========================================================================
    // W3C AI Agent Protocol interop
    // =========================================================================

    /// Export this agent's did:wba identifier.
    pub fn export_w3c_did(&self, origin: Option<&str>) -> BindingResult<String> {
        jacs::simple::w3c::export_w3c_did_identifier_with_origin(&self.inner, origin)
            .map_err(|e| BindingCoreError::generic(format!("Failed to export W3C DID: {}", e)))
    }

    /// Export this agent's did:wba DID document as JSON.
    pub fn export_w3c_did_document_json(&self, origin: Option<&str>) -> BindingResult<String> {
        let document =
            jacs::simple::w3c::export_w3c_did_document(&self.inner, origin).map_err(|e| {
                BindingCoreError::generic(format!("Failed to export W3C DID document: {}", e))
            })?;
        serialize_json(&document, "W3C DID document")
    }

    /// Export this agent's W3C agent description as JSON.
    pub fn export_w3c_agent_description_json(&self, origin: Option<&str>) -> BindingResult<String> {
        let description = jacs::simple::w3c::export_w3c_agent_description(&self.inner, origin)
            .map_err(|e| {
                BindingCoreError::generic(format!("Failed to export W3C agent description: {}", e))
            })?;
        serialize_json(&description, "W3C agent description")
    }

    /// Generate W3C well-known discovery documents as a JSON object keyed by path.
    pub fn generate_w3c_well_known_json(&self, origin: Option<&str>) -> BindingResult<String> {
        let documents =
            jacs::simple::w3c::generate_w3c_well_known(&self.inner, origin).map_err(|e| {
                BindingCoreError::generic(format!(
                    "Failed to generate W3C well-known documents: {}",
                    e
                ))
            })?;
        let mut by_path = serde_json::Map::new();
        for (path, value) in documents {
            by_path.insert(path, value);
        }
        serialize_json(
            &serde_json::Value::Object(by_path),
            "W3C well-known documents",
        )
    }

    /// Sign a request-bound DID authentication proof.
    ///
    /// `params_json` is a JSON string of `W3cRequestProofParams`.
    pub fn sign_w3c_request_json(&self, params_json: &str) -> BindingResult<String> {
        crate::check_binding_json_size(params_json, "W3C request proof params JSON")?;
        let params: jacs::w3c::W3cRequestProofParams =
            jacs_core::strict_json::deserialize_strict_json(params_json).map_err(|e| {
                BindingCoreError::invalid_argument(format!(
                    "Invalid W3C request proof params JSON: {}",
                    e
                ))
            })?;
        let proof = jacs::simple::w3c::sign_w3c_request(&self.inner, params).map_err(|e| {
            BindingCoreError::signing_failed(format!("Failed to sign W3C request proof: {}", e))
        })?;
        serialize_json(&proof, "W3C request proof")
    }

    /// Verify a request-bound DID authentication proof.
    pub fn verify_w3c_request_json(
        &self,
        proof_json: &str,
        did_document_json: &str,
        body: Option<&str>,
        max_age_seconds: u64,
        expected_method: Option<&str>,
        expected_url: Option<&str>,
    ) -> BindingResult<String> {
        let result = jacs::simple::w3c::verify_w3c_request(
            &self.inner,
            proof_json,
            did_document_json,
            body,
            max_age_seconds,
            expected_method,
            expected_url,
        )
        .map_err(|e| {
            BindingCoreError::verification_failed(format!(
                "Failed to verify W3C request proof: {}",
                e
            ))
        })?;
        serialize_json(&result, "W3C request proof verification")
    }

    // =========================================================================
    // Verification
    // =========================================================================

    /// Verify the agent's own document signature. Returns JSON `VerificationResult`.
    pub fn verify_self(&self) -> BindingResult<String> {
        let result = self.inner.verify_self().map_err(|e| {
            BindingCoreError::verification_failed(format!("Verify self failed: {}", e))
        })?;
        serialize_json(&result, "VerificationResult")
    }

    /// Verify a signed document JSON string. Returns JSON `VerificationResult`.
    pub fn verify_json(&self, signed_document: &str) -> BindingResult<String> {
        let result = self.inner.verify(signed_document).map_err(|e| {
            BindingCoreError::verification_failed(format!("Verification failed: {}", e))
        })?;
        verification_json(&result, signed_document)
    }

    /// Verify a signed document with an explicit public key (base64-encoded).
    /// Returns JSON `VerificationResult`.
    pub fn verify_with_key_json(
        &self,
        signed_document: &str,
        public_key_base64: &str,
    ) -> BindingResult<String> {
        let key_bytes = decode_base64(public_key_base64, "public key")?;

        let result = self
            .inner
            .verify_with_key(signed_document, key_bytes)
            .map_err(|e| {
                BindingCoreError::verification_failed(format!(
                    "Verification with key failed: {}",
                    e
                ))
            })?;
        verification_json(&result, signed_document)
    }

    /// Verify a complete authority-mapped human approval without an agent,
    /// private key, storage lookup, network access or enrollment side effect.
    ///
    /// The caller supplies the exact expected intent/enrolled credential and
    /// separately selected public pins for enrollment authority and provenance.
    /// Never derive these trust inputs from the submitted bundle. The complete
    /// native report is retained; success leaves both current-status fields
    /// `not_evaluated` and does not authorize live execution or claim trusted
    /// approval time, schema/media policy, current revocation or global non-reuse.
    #[cfg(feature = "human-approval")]
    pub fn verify_human_approved_document_json(
        bundle_json: &str,
        expected_json: &str,
        authority_json: &str,
        provenance_json: &str,
    ) -> BindingResult<String> {
        use jacs::human_approval::{
            HumanApprovalExpectationV1, PinnedHumanApprovalAuthorityV1, PinnedJacsProvenanceV1,
        };

        fn policy<T: serde::de::DeserializeOwned>(json: &str, label: &str) -> BindingResult<T> {
            crate::check_binding_json_size(json, label)?;
            jacs_core::strict_json::deserialize_strict_json(json).map_err(|error| {
                BindingCoreError::invalid_argument(format!("Invalid {label}: {error}"))
            })
        }

        crate::check_binding_json_size(bundle_json, "human-approved document JSON")?;
        let expected: HumanApprovalExpectationV1 =
            policy(expected_json, "human approval expectation")?;
        let authority: PinnedHumanApprovalAuthorityV1 =
            policy(authority_json, "human approval authority pin")?;
        let provenance: PinnedJacsProvenanceV1 = policy(provenance_json, "JACS provenance pin")?;
        let report = jacs::human_approval::verify_human_approved_document_v1(
            bundle_json,
            &expected,
            &authority,
            &provenance,
        )
        .map_err(|error| {
            BindingCoreError::verification_failed(format!(
                "Human-approved document verification failed: {error}"
            ))
        })?;
        serialize_json(&report, "HumanApprovedDocumentVerificationV1")
    }

    /// Verify a stored document by its ID (e.g., "uuid:version").
    /// Returns JSON `VerificationResult`.
    pub fn verify_by_id_json(&self, document_id: &str) -> BindingResult<String> {
        let result = self.inner.verify_by_id(document_id).map_err(|e| {
            BindingCoreError::verification_failed(format!("Verify by ID failed: {}", e))
        })?;
        serialize_json(&result, "VerificationResult")
    }

    // =========================================================================
    // Signing
    // =========================================================================

    /// Sign a JSON message string. Returns the signed JACS document JSON.
    pub fn sign_message_json(&self, data_json: &str) -> BindingResult<String> {
        crate::check_binding_json_size(data_json, "sign_message JSON")?;
        let value: serde_json::Value = jacs_core::strict_json::parse_strict_json(data_json)
            .map_err(|e| {
                BindingCoreError::invalid_argument(format!("Invalid JSON input: {}", e))
            })?;

        let signed = self
            .inner
            .sign_message(&value)
            .map_err(|e| BindingCoreError::signing_failed(format!("Sign message failed: {}", e)))?;

        Ok(signed.raw)
    }

    /// Sign raw bytes and return the signature as base64 (FFI-safe).
    pub fn sign_raw_bytes_base64(&self, data: &[u8]) -> BindingResult<String> {
        let sig_bytes = self.inner.sign_raw_bytes(data).map_err(|e| {
            BindingCoreError::signing_failed(format!("Sign raw bytes failed: {}", e))
        })?;
        Ok(encode_base64(&sig_bytes))
    }

    /// Sign a file with optional content embedding.
    /// Returns the signed JACS document JSON.
    pub fn sign_file_json(&self, file_path: &str, embed: bool) -> BindingResult<String> {
        let signed = self
            .inner
            .sign_file(file_path, embed)
            .map_err(|e| BindingCoreError::signing_failed(format!("Sign file failed: {}", e)))?;
        Ok(signed.raw)
    }

    // =========================================================================
    // Protocol helpers
    // =========================================================================

    /// Build the legacy unbound JACS Authorization header.
    pub fn build_auth_header(&self) -> BindingResult<String> {
        self.inner.build_auth_header().map_err(|e| {
            BindingCoreError::signing_failed(format!("Failed to build auth header: {e}"))
        })
    }

    /// Build a request-bound JACS v2 Authorization header.
    pub fn build_request_auth_header(
        &self,
        method: &str,
        url: &str,
        body: &[u8],
        audience: &str,
    ) -> BindingResult<String> {
        self.inner
            .build_request_auth_header(method, url, body, audience)
            .map_err(|e| {
                BindingCoreError::signing_failed(format!(
                    "Failed to build request auth header: {e}"
                ))
            })
    }

    /// Deterministically serialize strict JSON per RFC 8785.
    pub fn canonicalize_json(&self, json_string: &str) -> BindingResult<String> {
        crate::check_binding_json_size(json_string, "canonicalization JSON")?;
        let value = jacs_core::strict_json::parse_strict_json(json_string).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to parse JSON for canonicalization: {e}"
            ))
        })?;
        Ok(jacs::protocol::canonicalize_json(&value))
    }

    /// Sign a fully bound v2 response envelope and return JSON.
    pub fn sign_response(&self, payload_json: &str) -> BindingResult<String> {
        crate::check_binding_json_size(payload_json, "response payload JSON")?;
        let payload = jacs_core::strict_json::parse_strict_json(payload_json).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to parse payload JSON for sign_response: {e}"
            ))
        })?;
        let envelope = self.inner.sign_response(&payload).map_err(|e| {
            BindingCoreError::signing_failed(format!("Failed to sign response: {e}"))
        })?;
        serialize_json(&envelope, "signed response")
    }

    /// Encode document text as URL-safe base64 without padding.
    pub fn encode_verify_payload(&self, document: &str) -> String {
        jacs::protocol::encode_verify_payload(document)
    }

    /// Decode a URL-safe verification payload.
    pub fn decode_verify_payload(&self, encoded: &str) -> BindingResult<String> {
        jacs::protocol::decode_verify_payload(encoded).map_err(|e| {
            BindingCoreError::serialization_failed(format!("Failed to decode verify payload: {e}"))
        })
    }

    /// Inspect an unverified document identifier.
    ///
    /// The result remains attacker-controlled until the document is verified;
    /// it must not drive authorization, key lookup, replay, or trust decisions.
    pub fn extract_document_id(&self, document: &str) -> BindingResult<String> {
        jacs::protocol::extract_document_id(document).map_err(|e| {
            BindingCoreError::invalid_argument(format!("Failed to extract document ID: {e}"))
        })
    }

    /// Strictly verify and unwrap a v2 signed event with pinned server keys.
    pub fn unwrap_signed_event(
        &self,
        event_json: &str,
        server_keys_json: &str,
    ) -> BindingResult<String> {
        crate::check_binding_json_size(event_json, "signed event JSON")?;
        let event = jacs_core::strict_json::parse_strict_json(event_json).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "Failed to parse signed event JSON: {e}"
            ))
        })?;
        let keys = crate::parse_server_public_keys_json(server_keys_json, "unwrap_signed_event")?;
        let verified = jacs::protocol::verify_signed_event_with_trusted_keys(&event, &keys)
            .map_err(|e| {
                BindingCoreError::verification_failed(format!("Failed to unwrap signed event: {e}"))
            })?;
        serialize_json(
            &serde_json::json!({
                "data": verified.data,
                "verified": true,
                "status": "verified",
                "signerId": verified.signer_id,
                "timestamp": verified.timestamp,
                "algorithm": verified.algorithm,
                "documentId": verified.document_id,
            }),
            "verified signed event",
        )
    }

    /// Verify signed-event cryptography and freshness without consuming replay
    /// state or returning payload data.
    pub fn prepare_signed_event_replay_json(
        &self,
        event_json: &str,
        server_keys_json: &str,
        max_age_seconds: u64,
    ) -> BindingResult<String> {
        crate::prepare_signed_event_replay_binding_json(
            event_json,
            server_keys_json,
            max_age_seconds,
        )
    }

    // =========================================================================
    // Agreement v2 (feature-gated protocol surface)
    // =========================================================================

    /// Create a standalone agreement v2 document from JSON input.
    #[cfg(feature = "agreements")]
    pub fn create_agreement_v2_json(&self, input_json: &str) -> BindingResult<String> {
        crate::check_binding_json_size(input_json, "agreement create JSON")?;
        let input: jacs::agreements::v2::CreateAgreementV2 =
            jacs_core::strict_json::deserialize_strict_json(input_json).map_err(|e| {
                BindingCoreError::validation(format!(
                    "{}: {}",
                    crate::agreement_v2::CTX_INVALID_CREATE_INPUT,
                    e
                ))
            })?;
        let signed = jacs::agreements::v2::create(&self.inner, input).map_err(|e| {
            BindingCoreError::agreement_failed(format!(
                "{}: {}",
                crate::agreement_v2::CTX_CREATE,
                e
            ))
        })?;
        Ok(signed.raw)
    }

    /// Apply a JSON mutation to an agreement v2 document.
    #[cfg(feature = "agreements")]
    pub fn apply_agreement_v2_json(
        &self,
        document_json: &str,
        mutation_json: &str,
    ) -> BindingResult<String> {
        crate::check_binding_json_size(document_json, "agreement document JSON")?;
        crate::check_binding_json_size(mutation_json, "agreement mutation JSON")?;
        let mutation: jacs::agreements::v2::AgreementV2Mutation =
            jacs_core::strict_json::deserialize_strict_json(mutation_json).map_err(|e| {
                BindingCoreError::validation(format!(
                    "{}: {}",
                    crate::agreement_v2::CTX_INVALID_MUTATION,
                    e
                ))
            })?;
        let signed =
            jacs::agreements::v2::apply(&self.inner, document_json, mutation).map_err(|e| {
                BindingCoreError::agreement_failed(format!(
                    "{}: {}",
                    crate::agreement_v2::CTX_APPLY,
                    e
                ))
            })?;
        Ok(signed.raw)
    }

    /// Sign an agreement v2 document as signer, witness, or notary.
    #[cfg(feature = "agreements")]
    pub fn sign_agreement_v2_json(&self, document_json: &str, role: &str) -> BindingResult<String> {
        let role = crate::agreement_v2::parse_agreement_v2_role(role)?;
        let signed = jacs::agreements::v2::sign(&self.inner, document_json, role).map_err(|e| {
            BindingCoreError::agreement_failed(format!("{}: {}", crate::agreement_v2::CTX_SIGN, e))
        })?;
        Ok(signed.raw)
    }

    /// Verify agreement v2 hashes, signature policy, role membership, and signatures.
    #[cfg(feature = "agreements")]
    pub fn verify_agreement_v2_json(&self, document_json: &str) -> BindingResult<String> {
        let report = jacs::agreements::v2::verify(&self.inner, document_json).map_err(|e| {
            BindingCoreError::verification_failed(format!(
                "{}: {}",
                crate::agreement_v2::CTX_VERIFY,
                e
            ))
        })?;
        serde_json::to_string(&report).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "{}: {}",
                crate::agreement_v2::CTX_SERIALIZE_VERIFY,
                e
            ))
        })
    }

    /// Analyze whether two agreement v2 branches are auto-mergeable.
    #[cfg(feature = "agreements")]
    pub fn detect_agreement_v2_branch_conflict_json(
        &self,
        base_document_json: &str,
        left_document_json: &str,
        right_document_json: &str,
    ) -> BindingResult<String> {
        let analysis = jacs::agreements::v2::detect_branch_conflict(
            base_document_json,
            left_document_json,
            right_document_json,
        )
        .map_err(|e| {
            BindingCoreError::agreement_failed(format!(
                "{}: {}",
                crate::agreement_v2::CTX_DETECT,
                e
            ))
        })?;
        serde_json::to_string(&analysis).map_err(|e| {
            BindingCoreError::serialization_failed(format!(
                "{}: {}",
                crate::agreement_v2::CTX_SERIALIZE_BRANCH,
                e
            ))
        })
    }

    /// Auto-merge transcript-only agreement v2 branches.
    #[cfg(feature = "agreements")]
    pub fn merge_agreement_v2_transcript_branches_json(
        &self,
        base_document_json: &str,
        left_document_json: &str,
        right_document_json: &str,
    ) -> BindingResult<String> {
        let signed = jacs::agreements::v2::merge_transcript_branches(
            &self.inner,
            base_document_json,
            left_document_json,
            right_document_json,
        )
        .map_err(|e| {
            BindingCoreError::agreement_failed(format!("{}: {}", crate::agreement_v2::CTX_MERGE, e))
        })?;
        Ok(signed.raw)
    }

    /// Resolve an agreement v2 branch conflict with an explicit mutation.
    #[cfg(feature = "agreements")]
    pub fn resolve_agreement_v2_branch_conflict_json(
        &self,
        base_document_json: &str,
        previous_document_json: &str,
        side_branch_document_json: &str,
        mutation_json: &str,
    ) -> BindingResult<String> {
        crate::check_binding_json_size(mutation_json, "agreement resolution mutation JSON")?;
        let mutation: jacs::agreements::v2::AgreementV2Mutation =
            jacs_core::strict_json::deserialize_strict_json(mutation_json).map_err(|e| {
                BindingCoreError::validation(format!(
                    "{}: {}",
                    crate::agreement_v2::CTX_INVALID_RESOLUTION_MUTATION,
                    e
                ))
            })?;
        let signed = jacs::agreements::v2::resolve_branch_conflict(
            &self.inner,
            base_document_json,
            previous_document_json,
            side_branch_document_json,
            mutation,
        )
        .map_err(|e| {
            BindingCoreError::agreement_failed(format!(
                "{}: {}",
                crate::agreement_v2::CTX_RESOLVE,
                e
            ))
        })?;
        Ok(signed.raw)
    }

    // =========================================================================
    // Format Conversion (stateless -- no agent lock needed)
    // =========================================================================

    /// Convert a JSON string to YAML.
    pub fn to_yaml(&self, json_str: &str) -> BindingResult<String> {
        jacs::convert::jacs_to_yaml(json_str).map_err(|e| conversion_error("to_yaml", e))
    }

    /// Convert a YAML string to pretty-printed JSON.
    pub fn from_yaml(&self, yaml_str: &str) -> BindingResult<String> {
        jacs::convert::yaml_to_jacs(yaml_str).map_err(|e| conversion_error("from_yaml", e))
    }

    /// Convert a JSON string to a self-contained HTML document.
    pub fn to_html(&self, json_str: &str) -> BindingResult<String> {
        jacs::convert::jacs_to_html(json_str).map_err(|e| conversion_error("to_html", e))
    }

    /// Extract JSON from an HTML document produced by `to_html`.
    pub fn from_html(&self, html_str: &str) -> BindingResult<String> {
        jacs::convert::html_to_jacs(html_str).map_err(|e| conversion_error("from_html", e))
    }

    // =========================================================================
    // Key rotation
    // =========================================================================

    /// Rotate the agent's cryptographic keys.
    ///
    /// Rotation always creates a `pq2025` native root. Omit `algorithm` or pass
    /// `pq2025`; Ed25519 and unknown targets are rejected. Returns a JSON string
    /// of the `RotationResult` (jacs_id, old_version, new_version, key hash,
    /// proof).
    pub fn rotate_keys(&self, algorithm: Option<&str>) -> BindingResult<String> {
        let result = jacs::simple::advanced::rotate(&self.inner, algorithm).map_err(|e| {
            BindingCoreError::new(ErrorKind::Generic, format!("Key rotation failed: {}", e))
        })?;
        serialize_json(&result, "rotation result")
    }

    /// Explicit migration (P2 Task 002): add the ES256 `ecosystem_signing`
    /// compatibility key to an EXISTING agent. Loading never mints key
    /// material; new agents get the key eagerly at creation unless they
    /// opt out. Returns a JSON `CompatKeyInfo` (role, algorithm, kid, key
    /// paths). Errors if the key already exists (no silent re-mint;
    /// ES256 key rotation is out of P2 scope) or the agent is ephemeral.
    pub fn add_compat_key_json(&self) -> BindingResult<String> {
        // PRD §9.7 mapping via map_compat_err: duplicate/ephemeral guard
        // failures are Validation; a missing key is KeyNotFound.
        let info = self
            .inner
            .add_compat_key()
            .map_err(|e| map_compat_err(e, "Failed to add compatibility key"))?;
        serialize_json(&info, "compatibility key info")
    }

    /// Issue (or re-issue) the native-root-signed compatibility key binding
    /// (P2 Task 003, FR11/FR24). Content scopes (`ap2-mandate`,
    /// `agreement-vc`) are never auto-issued: they require this explicit
    /// grant, and every grant is signed by the current native root. This is also the
    /// re-issue path after `rotate_keys` — a binding signed by a previous
    /// root no longer authorizes exports.
    ///
    /// `scopes_json` accepts:
    /// - `""` | `"null"` — grant the default identity scopes
    ///   (`jwks`, `did`, `a2a-agent-card`, `w3c-agent-identity`).
    /// - a JSON array of scope strings, e.g.
    ///   `["jwks","did","ap2-mandate"]` — an unknown scope is a
    ///   `Validation` error.
    ///
    /// `expires_at` is an optional RFC 3339 timestamp (invalid values are
    /// rejected at issuance). Returns the binding document JSON.
    pub fn issue_compat_binding_json(
        &self,
        scopes_json: &str,
        expires_at: Option<&str>,
    ) -> BindingResult<String> {
        let trimmed = scopes_json.trim();
        crate::check_binding_json_size(trimmed, "compatibility binding scopes JSON")?;
        let scopes: Option<Vec<String>> =
            if trimmed.is_empty() || trimmed == "null" {
                None
            } else {
                Some(jacs_core::strict_json::deserialize_strict_json(trimmed).map_err(|e| {
                BindingCoreError::invalid_argument(format!(
                    "issue_compat_binding scopes: expected a JSON array of scope strings: {}",
                    e
                ))
            })?)
            };
        let scope_refs: Option<Vec<&str>> = scopes
            .as_ref()
            .map(|v| v.iter().map(|s| s.as_str()).collect());
        let binding = self
            .inner
            .issue_compat_binding(scope_refs.as_deref(), expires_at)
            .map_err(|e| map_compat_err(e, "Failed to issue compatibility key binding"))?;
        serialize_json(&binding, "compatibility key binding")
    }

    /// Export the agent's compatibility JWKS (ES256 public key only —
    /// native-root material is never published here). Gated by the `jwks`
    /// scope of the native-root-signed binding; auto-issues the default identity
    /// binding on first use (P2 Task 004).
    pub fn export_compatibility_jwks_json(&self) -> BindingResult<String> {
        let jwks = self
            .inner
            .export_compatibility_jwks()
            .map_err(|e| map_compat_err(e, "Failed to export compatibility JWKS"))?;
        serialize_json(&jwks, "compatibility JWKS")
    }

    /// Export the A2A agent card signed with the ES256 compatibility key
    /// (P2 Task 004-B; typ "JOSE", binding referenced by content hash).
    #[cfg(feature = "a2a")]
    pub fn export_a2a_agent_card_json(&self) -> BindingResult<String> {
        let card = self
            .inner
            .export_a2a_agent_card()
            .map_err(|e| map_compat_err(e, "Failed to export A2A agent card"))?;
        serialize_json(&card, "A2A agent card")
    }

    /// Export the current verified native-root-signed compatibility key
    /// binding document, so relying parties can trace the ES256 key back to
    /// the agent's native root (P2 Task 004).
    pub fn export_compatibility_key_binding_json(&self) -> BindingResult<String> {
        let binding = self
            .inner
            .export_compatibility_key_binding()
            .map_err(|e| map_compat_err(e, "Failed to export compatibility key binding"))?;
        serialize_json(&binding, "compatibility key binding")
    }

    /// Export an Agreement-v2 JSON document as a Verifiable Credential
    /// with an `ecdsa-jcs-2019` Data Integrity proof (P2 Task 004c,
    /// FR16). Takes agreement JSON, never a document id; gated by the
    /// explicit `agreement-vc` binding scope (content exports never
    /// auto-issue a binding).
    #[cfg(feature = "agreements")]
    pub fn export_agreement_v2_as_vc_json(&self, agreement_json: &str) -> BindingResult<String> {
        let vc = self
            .inner
            .export_agreement_v2_as_vc(agreement_json)
            .map_err(|e| map_compat_err(e, "Failed to export Agreement-v2 VC"))?;
        serialize_json(&vc, "Agreement-v2 VC export")
    }

    /// Export the AP2 merchant-authorization mandate for a UCP checkout
    /// as a detached ES256 JWS (P2 Task 004b, FR15). Typed input only —
    /// the checkout is validated against the named ap2-mandate schema —
    /// and gated by the explicit `ap2-mandate` binding scope (content
    /// exports never auto-issue a binding).
    pub fn export_ap2_mandate_json(&self, checkout_json: &str) -> BindingResult<String> {
        let mandate = self
            .inner
            .export_ap2_mandate(checkout_json)
            .map_err(|e| map_compat_err(e, "Failed to export AP2 mandate"))?;
        serialize_json(&mandate, "AP2 mandate export")
    }

    // =========================================================================
    // Inline text + media signature methods (Task 05 + Task 06, PRD §4.1, §4.2)
    // =========================================================================

    /// Sign a text / markdown file in-place. PRD §4.1.
    ///
    /// `opts_json` accepts:
    /// - `""` | `"null"` | `"{}"` — defaults (`backup: true`, `allow_duplicate: false`).
    /// - `{"backup": false}` — disable .bak.
    /// - `{"allow_duplicate": true}` — allow duplicate-signer no-op to still write.
    ///
    /// Returns a JSON string of [`jacs::simple::types::SignTextOutcome`].
    pub fn sign_text_file_json(&self, path: &str, opts_json: &str) -> BindingResult<String> {
        let opts = parse_sign_text_options(opts_json)?;
        let outcome = jacs::simple::advanced::sign_text_file(&self.inner, path, opts)
            .map_err(|e| map_jacs_err(e, "sign_text_file"))?;
        serialize_json(&outcome, "sign_text_file outcome")
    }

    /// Verify a signed text file. PRD §4.1, §4.1.5.
    ///
    /// `opts_json` accepts:
    /// - `""` | `"null"` | `"{}"` — strict=false, key_dir=None (permissive).
    /// - `{"strict": true}` — strict mode (missing-signature returns Err).
    /// - `{"keyDir": "/abs/path"}` — `--key-dir` override.
    /// - `{"strict": true, "keyDir": "..."}` — both.
    ///
    /// Permissive returns JSON with a `status` discriminator and `valid`, which is
    /// true when every signature is valid for the text as it is now.
    /// Callers must check `valid` and the signer, not `status`. Strict mode on
    /// an unsigned file returns `Err(BindingCoreError::missing_signature(path))`.
    pub fn verify_text_file_json(&self, path: &str, opts_json: &str) -> BindingResult<String> {
        let opts = parse_verify_options(opts_json).inspect_err(|_error| {
            record_binding_security_outcome(
                jacs::observability::convenience::SecuritySource::InlineText,
                jacs::observability::convenience::SecurityOutcome::ParserRejected,
                false,
                None,
            );
        })?;
        let strict = opts.strict;
        match jacs::simple::advanced::verify_text_file(&self.inner, path, opts) {
            Ok(result) => {
                record_verify_text_security_outcomes(&result, strict);
                serialize_verify_text_result(&result)
            }
            Err(jacs::error::JacsError::MissingSignature(p)) if strict => {
                record_binding_security_outcome(
                    jacs::observability::convenience::SecuritySource::InlineText,
                    jacs::observability::convenience::SecurityOutcome::Unverified,
                    true,
                    None,
                );
                Err(BindingCoreError::missing_signature(format!(
                    "no JACS signature found in {}",
                    p
                )))
            }
            // R-008: route to map_jacs_err so callers get precise error kinds
            // (FileNotFound -> InvalidArgument, validation -> InvalidArgument,
            // etc.) instead of every error collapsing to VerificationFailed.
            Err(e) => {
                record_binding_security_outcome(
                    jacs::observability::convenience::SecuritySource::InlineText,
                    jacs::observability::convenience::security_outcome_for_error(&e),
                    strict,
                    None,
                );
                Err(map_jacs_err(e, "verify_text_file"))
            }
        }
    }

    /// Sign an image (PNG/JPEG/WebP). PRD §4.2.
    ///
    /// `opts_json` accepts (all keys optional):
    /// - `{"robust": bool}` — hide the signature in the pixels of a PNG. A JPEG
    ///   gets a standard signature, and the outcome says `"robust": false`. For a
    ///   very small PNG the outcome has the key `unsigned_display_data`.
    /// - `{"refuseOverwrite": bool}` — refuse if input already signed.
    /// - `{"backup": bool}` — auto-backup before in-place writes (default true).
    /// - `{"unsafeBakMode": 0o644}` — override the default 0o600 backup mode.
    pub fn sign_image_json(
        &self,
        in_path: &str,
        out_path: &str,
        opts_json: &str,
    ) -> BindingResult<String> {
        let opts = parse_sign_image_options(opts_json)?;
        let outcome = jacs::simple::advanced::sign_image(&self.inner, in_path, out_path, opts)
            .map_err(|e| map_jacs_err(e, "sign_image"))?;
        serialize_json(&outcome, "sign_image outcome")
    }

    /// Verify an image signature. PRD §4.2.
    ///
    /// `opts_json` accepts:
    /// - `{"strict": bool}` — strict-mode missing-signature is an error, and
    ///   data that a robust signature does not cover makes the file malformed.
    /// - `{"keyDir": "/abs/path"}` — `--key-dir` override.
    /// - `{"robust": bool}` — scan LSB channel as a fallback (default false).
    ///
    /// The result has the keys `unsigned_display_data` and
    /// `missing_display_data` when they are not empty.
    /// See [`jacs::simple::types::MediaVerificationResult`].
    pub fn verify_image_json(&self, path: &str, opts_json: &str) -> BindingResult<String> {
        let opts = parse_verify_image_options(opts_json).inspect_err(|_error| {
            record_binding_security_outcome(
                jacs::observability::convenience::SecuritySource::InlineImage,
                jacs::observability::convenience::SecurityOutcome::ParserRejected,
                false,
                None,
            );
        })?;
        let strict = opts.base.strict;
        match jacs::simple::advanced::verify_image(&self.inner, path, opts) {
            Ok(result) => {
                record_verify_image_security_outcome(&result, strict);
                serialize_json(&result, "verify_image result")
            }
            Err(jacs::error::JacsError::MissingSignature(p)) if strict => {
                record_binding_security_outcome(
                    jacs::observability::convenience::SecuritySource::InlineImage,
                    jacs::observability::convenience::SecurityOutcome::Unverified,
                    true,
                    None,
                );
                Err(BindingCoreError::missing_signature(format!(
                    "no JACS signature found in {}",
                    p
                )))
            }
            // R-008: precise error kinds (see verify_text_file_json comment).
            Err(e) => {
                record_binding_security_outcome(
                    jacs::observability::convenience::SecuritySource::InlineImage,
                    jacs::observability::convenience::security_outcome_for_error(&e),
                    strict,
                    None,
                );
                Err(map_jacs_err(e, "verify_image"))
            }
        }
    }

    /// Extract the JACS signature payload from an image. PRD §3.2.
    ///
    /// `opts_json` accepts:
    /// - `{"rawPayload": bool}` (default false = decoded JSON)
    /// - `{"scanRobust": bool}` / `{"scan_robust": bool}` (R-011, default
    ///   false). When true, fall back to LSB scan if the metadata channel
    ///   has no payload — mirrors `verify_image --robust` (PRD §4.2.4).
    ///
    /// Returns a JSON envelope `{ "present": bool, "payload": string | null }`.
    pub fn extract_media_signature_json(
        &self,
        path: &str,
        opts_json: &str,
    ) -> BindingResult<String> {
        let parsed = parse_extract_options(opts_json)?;
        let opts = jacs::simple::types::ExtractMediaOptions {
            scan_robust: parsed.scan_robust,
        };
        let result = if parsed.raw_payload {
            jacs::simple::advanced::extract_media_signature_raw_with_options(path, opts)
        } else {
            jacs::simple::advanced::extract_media_signature_with_options(path, opts)
        };
        let payload = result.map_err(|e| map_jacs_err(e, "extract_media_signature"))?;
        let envelope = serde_json::json!({
            "present": payload.is_some(),
            "payload": payload,
        });
        Ok(envelope.to_string())
    }
}

// =============================================================================
// Option parsing helpers
// =============================================================================

/// Error mapping for the compatibility-key surface (PRD §9.7): a missing
/// ES256 ecosystem key is `ErrorKind::KeyNotFound` so callers across
/// Python/Node/Go can distinguish "run add-compat-key" from bad input.
/// Every other failure (scope denial, duplicate/ephemeral guards, typed
/// input rejection) stays `ErrorKind::Validation` on existing kinds —
/// no new ErrorKind variants (P2 NG10).
fn map_compat_err(e: jacs::error::JacsError, context: &str) -> BindingCoreError {
    let kind = match e {
        jacs::error::JacsError::KeyNotFound { .. } => ErrorKind::KeyNotFound,
        _ => ErrorKind::Validation,
    };
    BindingCoreError::new(kind, format!("{}: {}", context, e))
}

fn map_jacs_err(e: jacs::error::JacsError, op: &str) -> BindingCoreError {
    use jacs::error::JacsError;
    match e {
        JacsError::MissingSignature(p) => BindingCoreError::missing_signature(p),
        JacsError::ValidationError(msg) => BindingCoreError::invalid_argument(msg),
        JacsError::FileNotFound { path } => {
            BindingCoreError::invalid_argument(format!("file not found: {}", path))
        }
        JacsError::FileReadFailed { path, reason } => {
            BindingCoreError::invalid_argument(format!("read {} failed: {}", path, reason))
        }
        JacsError::FileWriteFailed { path, reason } => BindingCoreError::new(
            ErrorKind::Generic,
            format!("write {} failed: {}", path, reason),
        ),
        other => BindingCoreError::new(ErrorKind::Generic, format!("{}: {}", op, other)),
    }
}

fn opts_is_default(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t == "null" || t == "{}"
}

fn parse_sign_text_options(opts_json: &str) -> BindingResult<jacs::simple::types::SignTextOptions> {
    if opts_is_default(opts_json) {
        return Ok(jacs::simple::types::SignTextOptions::default());
    }
    crate::check_binding_json_size(opts_json, "sign_text_file options JSON")?;
    let v: serde_json::Value = jacs_core::strict_json::parse_strict_json(opts_json)
        .map_err(|e| BindingCoreError::invalid_argument(format!("sign_text_file opts: {}", e)))?;
    let mut o = jacs::simple::types::SignTextOptions::default();
    if let Some(b) = v.get("backup").and_then(|x| x.as_bool()) {
        o.backup = b;
    }
    if let Some(b) = v.get("allow_duplicate").and_then(|x| x.as_bool()) {
        o.allow_duplicate = b;
    }
    if let Some(b) = v.get("allowDuplicate").and_then(|x| x.as_bool()) {
        o.allow_duplicate = b;
    }
    // R-007: PRD §4.2.4b applies the unsafe_bak_mode override to text and
    // image .bak files alike. Mirror parse_sign_image_options so language
    // bindings can override the 0o600 default consistently.
    if let Some(n) = v
        .get("unsafeBakMode")
        .or_else(|| v.get("unsafe_bak_mode"))
        .and_then(|x| x.as_u64())
    {
        o.unsafe_bak_mode = Some(n as u32);
    }
    Ok(o)
}

fn parse_verify_options(opts_json: &str) -> BindingResult<jacs::inline::VerifyOptions> {
    if opts_is_default(opts_json) {
        return Ok(jacs::inline::VerifyOptions::default());
    }
    crate::check_binding_json_size(opts_json, "verify options JSON")?;
    let v: serde_json::Value = jacs_core::strict_json::parse_strict_json(opts_json)
        .map_err(|e| BindingCoreError::invalid_argument(format!("verify opts: {}", e)))?;
    let strict = v.get("strict").and_then(|x| x.as_bool()).unwrap_or(false);
    let key_dir = v
        .get("keyDir")
        .or_else(|| v.get("key_dir"))
        .and_then(|x| x.as_str())
        .map(std::path::PathBuf::from);
    Ok(jacs::inline::VerifyOptions { strict, key_dir })
}

fn parse_sign_image_options(
    opts_json: &str,
) -> BindingResult<jacs::simple::types::SignImageOptions> {
    if opts_is_default(opts_json) {
        return Ok(jacs::simple::types::SignImageOptions::default());
    }
    crate::check_binding_json_size(opts_json, "sign_image options JSON")?;
    let v: serde_json::Value = jacs_core::strict_json::parse_strict_json(opts_json)
        .map_err(|e| BindingCoreError::invalid_argument(format!("sign_image opts: {}", e)))?;
    let mut o = jacs::simple::types::SignImageOptions::default();
    if let Some(b) = v.get("robust").and_then(|x| x.as_bool()) {
        o.robust = b;
    }
    if let Some(b) = v
        .get("refuseOverwrite")
        .or_else(|| v.get("refuse_overwrite"))
        .and_then(|x| x.as_bool())
    {
        o.refuse_overwrite = b;
    }
    if let Some(b) = v.get("backup").and_then(|x| x.as_bool()) {
        o.backup = b;
    }
    if let Some(n) = v
        .get("unsafeBakMode")
        .or_else(|| v.get("unsafe_bak_mode"))
        .and_then(|x| x.as_u64())
    {
        o.unsafe_bak_mode = Some(n as u32);
    }
    if let Some(s) = v
        .get("formatHint")
        .or_else(|| v.get("format_hint"))
        .and_then(|x| x.as_str())
    {
        o.format_hint = Some(s.to_string());
    }
    Ok(o)
}

fn parse_verify_image_options(
    opts_json: &str,
) -> BindingResult<jacs::simple::types::VerifyImageOptions> {
    if opts_is_default(opts_json) {
        return Ok(jacs::simple::types::VerifyImageOptions::default());
    }
    crate::check_binding_json_size(opts_json, "verify_image options JSON")?;
    let v: serde_json::Value = jacs_core::strict_json::parse_strict_json(opts_json)
        .map_err(|e| BindingCoreError::invalid_argument(format!("verify_image opts: {}", e)))?;
    let strict = v.get("strict").and_then(|x| x.as_bool()).unwrap_or(false);
    let key_dir = v
        .get("keyDir")
        .or_else(|| v.get("key_dir"))
        .and_then(|x| x.as_str())
        .map(std::path::PathBuf::from);
    let scan_robust = v
        .get("robust")
        .or_else(|| v.get("scan_robust"))
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    Ok(jacs::simple::types::VerifyImageOptions {
        base: jacs::inline::VerifyOptions { strict, key_dir },
        scan_robust,
    })
}

/// Parsed `extract_media_signature` options. Fields default to false so
/// `parse_extract_options("{}")` matches `Default::default()`.
#[derive(Debug, Clone, Copy, Default)]
struct ParsedExtractOptions {
    raw_payload: bool,
    /// R-011: opt-in LSB scan fallback (mirrors verify_image --robust).
    scan_robust: bool,
}

fn parse_extract_options(opts_json: &str) -> BindingResult<ParsedExtractOptions> {
    if opts_is_default(opts_json) {
        return Ok(ParsedExtractOptions::default());
    }
    crate::check_binding_json_size(opts_json, "extract_media_signature options JSON")?;
    let v: serde_json::Value =
        jacs_core::strict_json::parse_strict_json(opts_json).map_err(|e| {
            BindingCoreError::invalid_argument(format!("extract_media_signature opts: {}", e))
        })?;
    let raw_payload = v
        .get("rawPayload")
        .or_else(|| v.get("raw_payload"))
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let scan_robust = v
        .get("scanRobust")
        .or_else(|| v.get("scan_robust"))
        .or_else(|| v.get("robust"))
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    Ok(ParsedExtractOptions {
        raw_payload,
        scan_robust,
    })
}

fn record_binding_security_outcome(
    source: jacs::observability::convenience::SecuritySource,
    outcome: jacs::observability::convenience::SecurityOutcome,
    strict: bool,
    subject_id: Option<&str>,
) {
    let policy = if strict {
        jacs::observability::convenience::SecurityPolicy::Strict
    } else {
        jacs::observability::convenience::SecurityPolicy::Permissive
    };
    jacs::observability::convenience::record_security_outcome(
        source, outcome, policy, subject_id, None,
    );
}

fn record_verify_text_security_outcomes(result: &jacs::inline::VerifyTextResult, strict: bool) {
    use jacs::inline::{SignatureStatus, VerifyTextResult};
    use jacs::observability::convenience::{SecurityOutcome, SecuritySource};

    match result {
        VerifyTextResult::MissingSignature => record_binding_security_outcome(
            SecuritySource::InlineText,
            SecurityOutcome::Unverified,
            strict,
            None,
        ),
        VerifyTextResult::Malformed(_) => record_binding_security_outcome(
            SecuritySource::InlineText,
            SecurityOutcome::ParserRejected,
            strict,
            None,
        ),
        VerifyTextResult::Signed { signatures } => {
            for signature in signatures {
                let outcome = match &signature.status {
                    SignatureStatus::Valid => SecurityOutcome::Valid,
                    SignatureStatus::InvalidSignature | SignatureStatus::HashMismatch => {
                        SecurityOutcome::BadSignature
                    }
                    SignatureStatus::KeyNotFound => SecurityOutcome::UnknownKey,
                    SignatureStatus::UnsupportedAlgorithm => SecurityOutcome::PolicyRejected,
                    SignatureStatus::Malformed(_) => SecurityOutcome::ParserRejected,
                };
                record_binding_security_outcome(
                    SecuritySource::InlineText,
                    outcome,
                    strict,
                    Some(&signature.signer_id),
                );
            }
        }
    }
}

fn record_verify_image_security_outcome(
    result: &jacs::simple::types::MediaVerificationResult,
    strict: bool,
) {
    use jacs::observability::convenience::{SecurityOutcome, SecuritySource};
    use jacs::simple::types::MediaVerifyStatus;

    let outcome = match &result.status {
        MediaVerifyStatus::Valid => SecurityOutcome::Valid,
        MediaVerifyStatus::InvalidSignature | MediaVerifyStatus::HashMismatch => {
            SecurityOutcome::BadSignature
        }
        MediaVerifyStatus::KeyNotFound => SecurityOutcome::UnknownKey,
        MediaVerifyStatus::MissingSignature => SecurityOutcome::Unverified,
        MediaVerifyStatus::Malformed(_) => SecurityOutcome::ParserRejected,
        MediaVerifyStatus::UnsupportedFormat => SecurityOutcome::PolicyRejected,
    };
    record_binding_security_outcome(
        SecuritySource::InlineImage,
        outcome,
        strict,
        result.signer_id.as_deref(),
    );
}

fn serialize_verify_text_result(result: &jacs::inline::VerifyTextResult) -> BindingResult<String> {
    use jacs::inline::{SignatureStatus, VerifyTextResult};
    let (status, valid) = (result.status(), result.is_valid());
    let v = match result {
        VerifyTextResult::MissingSignature => {
            serde_json::json!({"status": status, "valid": valid})
        }
        VerifyTextResult::Malformed(detail) => {
            serde_json::json!({"status": status, "valid": valid, "error": detail})
        }
        VerifyTextResult::Signed { signatures } => {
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
                    let mut o = serde_json::json!({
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
            serde_json::json!({"status": status, "valid": valid, "signatures": entries})
        }
    };
    Ok(v.to_string())
}

// =============================================================================
// Free functions for Go FFI (C-style calling convention friendly)
// =============================================================================

/// Sign a JSON message — free function for Go FFI.
pub fn sign_message_json(wrapper: &SimpleAgentWrapper, data_json: &str) -> BindingResult<String> {
    wrapper.sign_message_json(data_json)
}

/// Verify a signed document — free function for Go FFI.
pub fn verify_json(wrapper: &SimpleAgentWrapper, signed_document: &str) -> BindingResult<String> {
    wrapper.verify_json(signed_document)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Create a wrapper for conversion tests. Conversion methods are stateless
    /// so we only need a default wrapper (no agent loaded).
    fn test_wrapper() -> SimpleAgentWrapper {
        let (wrapper, _info) =
            SimpleAgentWrapper::ephemeral(Some("pq2025")).expect("ephemeral agent");
        wrapper
    }

    #[test]
    fn protocol_helpers_live_on_public_simple_wrapper() {
        let wrapper = test_wrapper();
        let body = br#"{"include_test":false}"#;
        let legacy = wrapper.build_auth_header().expect("legacy auth");
        assert!(legacy.starts_with("JACS "));
        let auth = wrapper
            .build_request_auth_header("POST", "https://hai.ai/api/v1/agents/hello", body, "hai.ai")
            .expect("request-bound auth");
        assert!(auth.starts_with("JACS v2."));

        let envelope_json = wrapper
            .sign_response(r#"{"type":"connected"}"#)
            .expect("response envelope");
        let envelope: serde_json::Value =
            serde_json::from_str(&envelope_json).expect("envelope JSON");
        let signer_id = envelope["jacsSignature"]["agentID"]
            .as_str()
            .expect("signer id");
        let keys = serde_json::json!({
            signer_id: wrapper.get_public_key_pem().expect("public key PEM")
        });
        let verified_json = wrapper
            .unwrap_signed_event(&envelope_json, &keys.to_string())
            .expect("strict event verification");
        let verified: serde_json::Value =
            serde_json::from_str(&verified_json).expect("verified result");
        assert_eq!(verified["verified"], true);
        assert_eq!(verified["data"]["type"], "connected");

        let preparation_json = wrapper
            .prepare_signed_event_replay_json(&envelope_json, &keys.to_string(), 300)
            .expect("external replay preparation");
        let preparation: serde_json::Value =
            serde_json::from_str(&preparation_json).expect("preparation JSON");
        let contract: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/external_replay_contract.json"
        ))
        .expect("external replay contract fixture");
        for field in contract["preparation"]["requiredFields"]
            .as_array()
            .expect("required fields")
        {
            let field = field.as_str().expect("field name");
            assert!(
                preparation.get(field).is_some(),
                "missing claim field {field}"
            );
        }
        for field in contract["preparation"]["forbiddenFields"]
            .as_array()
            .expect("forbidden fields")
        {
            let field = field.as_str().expect("field name");
            assert!(
                preparation.get(field).is_none(),
                "preparation must not expose {field}"
            );
        }
        assert_eq!(preparation["replayConsumed"], false);
        assert_eq!(preparation["status"], "crypto_verified_replay_pending");
    }

    #[test]
    fn protocol_json_inputs_reject_oversize_before_parsing() {
        let wrapper = test_wrapper();
        let oversized = " ".repeat(jacs::schema::utils::max_document_size() + 1);

        for result in [
            wrapper.canonicalize_json(&oversized),
            wrapper.sign_response(&oversized),
            wrapper.unwrap_signed_event(&oversized, "{}"),
            wrapper.unwrap_signed_event("{}", &oversized),
            wrapper.prepare_signed_event_replay_json(&oversized, "{}", 300),
            wrapper.prepare_signed_event_replay_json("{}", &oversized, 300),
        ] {
            let error = result.expect_err("oversized JSON must fail before parsing");
            assert_eq!(error.kind, ErrorKind::Validation);
            assert!(error.to_string().contains("JSON input limit"));
        }
    }

    #[test]
    fn to_yaml_valid_json_succeeds() {
        let wrapper = test_wrapper();
        let result = wrapper.to_yaml(r#"{"key": "value"}"#);
        assert!(result.is_ok(), "to_yaml should succeed for valid JSON");
        let yaml = result.unwrap();
        assert!(yaml.contains("key"), "YAML should contain 'key'");
        assert!(yaml.contains("value"), "YAML should contain 'value'");
    }

    #[test]
    fn from_yaml_valid_yaml_succeeds() {
        let wrapper = test_wrapper();
        let result = wrapper.from_yaml("key: value\n");
        assert!(result.is_ok(), "from_yaml should succeed for valid YAML");
        let json = result.unwrap();
        assert!(json.contains("\"key\""), "JSON should contain key");
        assert!(json.contains("\"value\""), "JSON should contain value");
    }

    #[test]
    fn to_html_valid_json_succeeds() {
        let wrapper = test_wrapper();
        let result = wrapper.to_html(r#"{"key": "value"}"#);
        assert!(result.is_ok(), "to_html should succeed for valid JSON");
        let html = result.unwrap();
        assert!(html.contains("<!DOCTYPE html>"), "HTML should have DOCTYPE");
        assert!(
            html.contains(r#"id="jacs-data">"#),
            "HTML should have jacs-data script tag"
        );
    }

    #[test]
    fn from_html_valid_html_succeeds() {
        let wrapper = test_wrapper();
        let json = r#"{"key": "value"}"#;
        let html = wrapper.to_html(json).unwrap();
        let result = wrapper.from_html(&html);
        assert!(result.is_ok(), "from_html should succeed for valid HTML");
        assert_eq!(result.unwrap(), json, "Extracted JSON should match input");
    }

    #[test]
    fn yaml_round_trip_preserves_content() {
        let wrapper = test_wrapper();
        let json = r#"{"hello": "world", "count": 42}"#;
        let yaml = wrapper.to_yaml(json).unwrap();
        let back = wrapper.from_yaml(&yaml).unwrap();
        let original: serde_json::Value = serde_json::from_str(json).unwrap();
        let reconstituted: serde_json::Value = serde_json::from_str(&back).unwrap();
        assert_eq!(
            original, reconstituted,
            "YAML round-trip should preserve content"
        );
    }

    #[test]
    fn html_round_trip_preserves_content() {
        let wrapper = test_wrapper();
        let json = r#"{"hello": "world", "count": 42}"#;
        let html = wrapper.to_html(json).unwrap();
        let back = wrapper.from_html(&html).unwrap();
        assert_eq!(back, json, "HTML round-trip should preserve exact JSON");
    }

    #[test]
    fn to_yaml_invalid_json_returns_serialization_failed() {
        let wrapper = test_wrapper();
        let result = wrapper.to_yaml("{not valid json}");
        assert!(result.is_err(), "to_yaml should fail for invalid JSON");
        let err = result.unwrap_err();
        assert_eq!(
            err.kind,
            crate::ErrorKind::SerializationFailed,
            "Error should be SerializationFailed, got: {:?}",
            err.kind
        );
    }

    #[test]
    fn from_yaml_invalid_yaml_returns_serialization_failed() {
        let wrapper = test_wrapper();
        let result = wrapper.from_yaml("{{{{ not yaml ::::");
        assert!(result.is_err(), "from_yaml should fail for invalid YAML");
        let err = result.unwrap_err();
        assert_eq!(
            err.kind,
            crate::ErrorKind::SerializationFailed,
            "Error should be SerializationFailed, got: {:?}",
            err.kind
        );
    }

    #[test]
    fn from_html_no_script_tag_returns_serialization_failed() {
        let wrapper = test_wrapper();
        let result = wrapper.from_html("<html><body>No jacs data here</body></html>");
        assert!(
            result.is_err(),
            "from_html should fail without jacs-data tag"
        );
        let err = result.unwrap_err();
        assert_eq!(
            err.kind,
            crate::ErrorKind::SerializationFailed,
            "Error should be SerializationFailed, got: {:?}",
            err.kind
        );
    }

    // ========================================================================
    // R-007: parse_sign_text_options must honour `unsafe_bak_mode` /
    // `unsafeBakMode` parity with parse_sign_image_options. Before the fix
    // the parser silently dropped the field — language bindings could not
    // override the default 0o600 backup mode for text files.
    // ========================================================================

    #[test]
    fn parse_sign_text_options_honours_unsafe_bak_mode_snake_case() {
        let opts =
            parse_sign_text_options(r#"{"unsafe_bak_mode": 420}"#).expect("parse should succeed");
        assert_eq!(
            opts.unsafe_bak_mode,
            Some(420),
            "snake_case unsafe_bak_mode must round-trip"
        );
    }

    #[test]
    fn parse_sign_text_options_honours_unsafe_bak_mode_camel_case() {
        let opts =
            parse_sign_text_options(r#"{"unsafeBakMode": 420}"#).expect("parse should succeed");
        assert_eq!(
            opts.unsafe_bak_mode,
            Some(420),
            "camelCase unsafeBakMode must round-trip"
        );
    }

    #[test]
    fn parse_sign_text_options_default_unsafe_bak_mode_is_none() {
        let opts = parse_sign_text_options(r#"{"backup": true}"#).expect("parse should succeed");
        assert_eq!(
            opts.unsafe_bak_mode, None,
            "absent unsafe_bak_mode must remain None (uses 0o600 default at write time)"
        );
    }

    #[test]
    fn parse_sign_text_options_combines_with_other_fields() {
        let opts = parse_sign_text_options(
            r#"{"backup": false, "allowDuplicate": true, "unsafeBakMode": 384}"#,
        )
        .expect("parse should succeed");
        assert!(!opts.backup);
        assert!(opts.allow_duplicate);
        assert_eq!(opts.unsafe_bak_mode, Some(384));
    }

    // ========================================================================
    // R-008: verify_text_file_json and verify_image_json must use map_jacs_err
    // for non-MissingSignature errors instead of collapsing every JacsError to
    // ErrorKind::VerificationFailed. Test by feeding a non-existent path.
    // ========================================================================

    #[test]
    fn verify_text_file_json_non_existent_path_returns_invalid_argument() {
        let wrapper = test_wrapper();
        let result =
            wrapper.verify_text_file_json("/tmp/jacs-binding-core-r008-does-not-exist.md", "{}");
        assert!(result.is_err(), "verify on non-existent path should fail");
        let err = result.unwrap_err();
        // map_jacs_err routes file-not-found to InvalidArgument (PRD §4.1.2
        // "validation taxonomy"). Before R-008 fix the wrapper collapsed
        // every error to VerificationFailed.
        assert_eq!(
            err.kind,
            crate::ErrorKind::InvalidArgument,
            "expected InvalidArgument for non-existent path, got: {:?}",
            err.kind
        );
    }

    #[test]
    fn verify_image_json_non_existent_path_returns_invalid_argument() {
        let wrapper = test_wrapper();
        let result =
            wrapper.verify_image_json("/tmp/jacs-binding-core-r008-does-not-exist.png", "{}");
        assert!(result.is_err(), "verify on non-existent path should fail");
        let err = result.unwrap_err();
        assert_eq!(
            err.kind,
            crate::ErrorKind::InvalidArgument,
            "expected InvalidArgument for non-existent path, got: {:?}",
            err.kind
        );
    }

    // ========================================================================
    // R-011: parse_extract_options must surface scan_robust under either
    // camelCase or snake_case (and the shorter alias `robust` for parity with
    // the verify-image options shape).
    // ========================================================================

    #[test]
    fn parse_extract_options_default_has_no_robust_scan_or_raw() {
        let parsed = parse_extract_options("{}").expect("ok");
        assert!(!parsed.raw_payload);
        assert!(!parsed.scan_robust);
    }

    #[test]
    fn parse_extract_options_honours_scan_robust_camel() {
        let parsed = parse_extract_options(r#"{"scanRobust": true}"#).expect("ok");
        assert!(parsed.scan_robust);
        assert!(!parsed.raw_payload);
    }

    #[test]
    fn parse_extract_options_honours_scan_robust_snake() {
        let parsed = parse_extract_options(r#"{"scan_robust": true}"#).expect("ok");
        assert!(parsed.scan_robust);
    }

    #[test]
    fn parse_extract_options_honours_short_robust_alias() {
        let parsed = parse_extract_options(r#"{"robust": true}"#).expect("ok");
        assert!(parsed.scan_robust);
    }

    #[test]
    fn parse_extract_options_combines_raw_payload_and_scan_robust() {
        let parsed =
            parse_extract_options(r#"{"rawPayload": true, "scanRobust": true}"#).expect("ok");
        assert!(parsed.raw_payload);
        assert!(parsed.scan_robust);
    }

    // ========================================================================
    // R-007 follow-up (verify thinness): the parser tests above prove that
    // `unsafe_bak_mode` populates `SignTextOptions`; the jacs-side test
    // `text_backup_unsafe_mode_override` proves the field, when populated by
    // a Rust caller, results in the right on-disk mode. What was NOT covered
    // is the END-TO-END contract through the binding-core JSON envelope:
    // `sign_text_file_json` with `{"unsafeBakMode": 0o644}` must produce a
    // `.bak` whose Unix mode is 0o644. This proves parser → wrapper → core →
    // disk in one shot, the way every PyO3 / NAPI / CGo binding actually
    // exercises it.
    // ========================================================================

    #[test]
    #[cfg(unix)]
    fn sign_text_file_json_routes_unsafe_bak_mode_camel_to_disk() {
        use std::os::unix::fs::PermissionsExt;
        let wrapper = test_wrapper();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("doc.md");
        std::fs::write(&path, b"# Hello\n\nbody\n").expect("write fixture");

        let outcome_json = wrapper
            .sign_text_file_json(
                path.to_str().unwrap(),
                r#"{"backup": true, "unsafeBakMode": 420}"#,
            )
            .expect("sign_text_file_json should succeed");

        // 420 == 0o644
        let outcome: serde_json::Value =
            serde_json::from_str(&outcome_json).expect("outcome is JSON");
        let bak_path = outcome
            .get("backup_path")
            .and_then(|v| v.as_str())
            .expect("backup_path present");
        let mode = std::fs::metadata(bak_path)
            .expect("bak exists")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o644,
            "JSON envelope unsafeBakMode=420 must reach the on-disk .bak; got {:o}",
            mode
        );
    }

    #[test]
    #[cfg(unix)]
    fn sign_text_file_json_default_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let wrapper = test_wrapper();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("doc.md");
        std::fs::write(&path, b"# Hello\n\nbody\n").expect("write fixture");

        let outcome_json = wrapper
            .sign_text_file_json(path.to_str().unwrap(), "{}")
            .expect("sign_text_file_json default opts should succeed");
        let outcome: serde_json::Value =
            serde_json::from_str(&outcome_json).expect("outcome is JSON");
        let bak_path = outcome
            .get("backup_path")
            .and_then(|v| v.as_str())
            .expect("backup_path present");
        let mode = std::fs::metadata(bak_path)
            .expect("bak exists")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "default .bak mode through JSON envelope must be 0o600; got {:o}",
            mode
        );
    }

    // ========================================================================
    // R-008 follow-up: the existing tests prove file-not-found maps to
    // InvalidArgument. Add the symmetric case — a file-level malformed
    // signature block (BEGIN with no matching END) returns
    // ValidationError from `verify_text_file`, which `map_jacs_err` must
    // also route to InvalidArgument (NOT VerificationFailed and NOT
    // Generic). This locks in the per-block-vs-file-level error
    // taxonomy from PRD §4.1.2.
    // ========================================================================

    #[test]
    fn verify_text_file_json_malformed_block_strict_returns_invalid_argument() {
        let wrapper = test_wrapper();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("malformed.md");
        // BEGIN sentinel with no END sentinel: file-level malformed per PRD §4.1.2.
        // In strict mode this escalates to Err(JacsError::ValidationError(...))
        // which map_jacs_err must route to InvalidArgument.
        std::fs::write(
            &path,
            b"# Doc\n\n-----BEGIN JACS SIGNATURE-----\nsigner: x\n",
        )
        .expect("write fixture");

        let result = wrapper.verify_text_file_json(path.to_str().unwrap(), r#"{"strict": true}"#);
        assert!(
            result.is_err(),
            "strict verify on malformed block should fail with Err"
        );
        let err = result.unwrap_err();
        // map_jacs_err routes ValidationError -> InvalidArgument. Before R-008
        // fix this collapsed to VerificationFailed.
        assert_eq!(
            err.kind,
            crate::ErrorKind::InvalidArgument,
            "expected InvalidArgument for malformed-block, got: {:?} (msg: {})",
            err.kind,
            err.message
        );
    }

    #[test]
    fn verify_text_file_json_malformed_block_permissive_returns_status() {
        let wrapper = test_wrapper();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("malformed_permissive.md");
        // Same fixture as above. Permissive returns Ok with status discriminator,
        // never escalating to Err — this proves the binding's permissive contract
        // is honoured for malformed files (per PRD §4.1.5).
        std::fs::write(
            &path,
            b"# Doc\n\n-----BEGIN JACS SIGNATURE-----\nsigner: x\n",
        )
        .expect("write fixture");

        let result = wrapper
            .verify_text_file_json(path.to_str().unwrap(), "{}")
            .expect("permissive verify of malformed file must NOT error");
        let v: serde_json::Value = serde_json::from_str(&result).expect("result is JSON");
        let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
        assert_eq!(
            status, "malformed",
            "permissive verify must report status=malformed; got JSON: {}",
            v
        );
    }

    #[test]
    fn verify_text_file_json_unsigned_permissive_returns_ok_status() {
        let wrapper = test_wrapper();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("unsigned.md");
        std::fs::write(&path, b"# Plain\n\nno signatures here\n").expect("write fixture");

        // Permissive mode: missing signature is NOT an error. Returns Ok with
        // a status discriminator that downstream callers can branch on. This
        // negative test pins the documented contract from §4.1.5.
        let result = wrapper
            .verify_text_file_json(path.to_str().unwrap(), "{}")
            .expect("permissive verify of unsigned file must NOT error");
        let v: serde_json::Value = serde_json::from_str(&result).expect("result is JSON");
        let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
        assert_eq!(
            status, "missing_signature",
            "permissive verify of unsigned file must report status=missing_signature; got JSON: {}",
            v
        );
    }

    #[test]
    fn verify_text_file_json_status_and_valid_follow_the_current_text() {
        let wrapper = test_wrapper();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("policy.md");
        let path = path.to_str().unwrap();
        let original = "Pay up to 100.\n";
        std::fs::write(path, original).expect("write fixture");
        wrapper
            .sign_text_file_json(path, r#"{"backup": false}"#)
            .expect("sign text");
        let signed = std::fs::read_to_string(path).expect("read signed text");

        for (text, status, valid) in [
            (signed.clone(), "signed", true),
            (signed.replace("100", "5000"), "hash_mismatch", false),
            (format!("{signed}Pay up to 5000.\n"), "malformed", false),
            (original.to_string(), "missing_signature", false),
        ] {
            std::fs::write(path, text).expect("write fixture");
            let result = wrapper
                .verify_text_file_json(path, "{}")
                .expect("permissive verify");
            let v: serde_json::Value = serde_json::from_str(&result).expect("result is JSON");
            assert_eq!(v["status"], status, "{v}");
            assert_eq!(v["valid"], valid, "{v}");
        }
    }

    #[test]
    fn verify_json_accepts_inline_signed_markdown_string() {
        let wrapper = test_wrapper();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("signed.md");
        std::fs::write(&path, b"# Plain\n\nsigned through the inline footer\n")
            .expect("write fixture");

        wrapper
            .sign_text_file_json(path.to_str().unwrap(), r#"{"backup": false}"#)
            .expect("sign text");
        let signed_markdown = std::fs::read_to_string(&path).expect("read signed markdown");
        let result = wrapper
            .verify_json(&signed_markdown)
            .expect("verify_json must dispatch inline signed markdown");
        let v: serde_json::Value = serde_json::from_str(&result).expect("result is JSON");

        assert_eq!(v["valid"], true);
        assert_eq!(v["data"]["verificationType"], "inline-text");
        assert_eq!(v["data"]["signatures"][0]["status"], "valid");
    }
}
