//! Thin mobile FFI facade over `jacs-core`. No HTTP, filesystem or raw private
//! key API. Material JSON is byte-for-byte compatible with `jacs-wasm`.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use jacs_core::{
    AgentMaterial, CoreAgent, CoreError, DetachedSigner, SigningAlgorithm, UnlockSecret,
};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MobileAlgorithm {
    Ed25519,
    #[default]
    Pq2025,
    Es256,
    CompositeMldsa87P384,
}

impl From<MobileAlgorithm> for SigningAlgorithm {
    fn from(value: MobileAlgorithm) -> Self {
        match value {
            MobileAlgorithm::Ed25519 => Self::Ed25519,
            MobileAlgorithm::Pq2025 => Self::Pq2025,
            MobileAlgorithm::Es256 => Self::Es256,
            MobileAlgorithm::CompositeMldsa87P384 => Self::CompositeMldsa87P384,
        }
    }
}

impl From<SigningAlgorithm> for MobileAlgorithm {
    fn from(value: SigningAlgorithm) -> Self {
        match value {
            SigningAlgorithm::Ed25519 => Self::Ed25519,
            SigningAlgorithm::Pq2025 => Self::Pq2025,
            SigningAlgorithm::Es256 => Self::Es256,
            SigningAlgorithm::CompositeMldsa87P384 => Self::CompositeMldsa87P384,
        }
    }
}

/// Errors preserve the portable core's stable `code` rather than requiring
/// Swift/Kotlin clients to parse human-readable messages.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MobileError {
    #[error("{code}: {detail}")]
    Core { code: String, detail: String },
    #[error("invalid JSON: {detail}")]
    InvalidJson { detail: String },
    #[error("agent operation is already in progress")]
    Busy,
    #[error("agent state is unavailable")]
    Unavailable,
}

impl From<CoreError> for MobileError {
    fn from(error: CoreError) -> Self {
        Self::Core {
            code: error.code().into(),
            detail: error.to_string(),
        }
    }
}

impl From<serde_json::Error> for MobileError {
    fn from(error: serde_json::Error) -> Self {
        Self::InvalidJson {
            detail: error.to_string(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct EncryptedAgentMaterial {
    pub config_json: String,
    pub agent_json: String,
    pub public_key: Vec<u8>,
    pub encrypted_private_key: Vec<u8>,
    pub algorithm: MobileAlgorithm,
}

/// Public, validated identity metadata. Contains no custody or unlock material.
#[derive(Debug, Clone, uniffi::Record)]
pub struct MobilePublicIdentity {
    pub agent_json: String,
    pub public_key_base64: String,
    pub public_key_hash: String,
    pub public_key_pem: String,
    pub algorithm: MobileAlgorithm,
}

fn describe_validated_identity(
    identity: &Value,
    public_key: &[u8],
    algorithm: MobileAlgorithm,
) -> Result<MobilePublicIdentity, MobileError> {
    CoreAgent::validate_identity(identity, public_key, algorithm.into())?;
    Ok(MobilePublicIdentity {
        agent_json: identity.to_string(),
        public_key_base64: STANDARD.encode(public_key),
        public_key_hash: jacs_core::verify::sha256_hex(public_key),
        public_key_pem: jacs_core::sign::public_key_pem(public_key, algorithm.into())?,
        algorithm,
    })
}

#[uniffi::export]
pub fn describe_public_identity(
    agent_json: String,
    public_key: Vec<u8>,
    algorithm: MobileAlgorithm,
) -> Result<MobilePublicIdentity, MobileError> {
    let identity = parse_json(&agent_json)?;
    describe_validated_identity(&identity, &public_key, algorithm)
}

impl TryFrom<EncryptedAgentMaterial> for AgentMaterial {
    type Error = MobileError;
    fn try_from(value: EncryptedAgentMaterial) -> Result<Self, Self::Error> {
        Ok(Self {
            config: parse_json(&value.config_json)?,
            agent: parse_json(&value.agent_json)?,
            public_key: value.public_key,
            encrypted_private_key: value.encrypted_private_key,
            algorithm: value.algorithm.into(),
        })
    }
}

impl From<AgentMaterial> for EncryptedAgentMaterial {
    fn from(value: AgentMaterial) -> Self {
        Self {
            config_json: value.config.to_string(),
            agent_json: value.agent.to_string(),
            public_key: value.public_key,
            encrypted_private_key: value.encrypted_private_key,
            algorithm: value.algorithm.into(),
        }
    }
}

/// Explicit display/input only. Do not log, persist or send the code to storage.
#[derive(uniffi::Record)]
pub struct MobileRecoveryExport {
    pub code: String,
    pub material: EncryptedAgentMaterial,
}

impl From<jacs_core::recovery::RecoveryExport> for MobileRecoveryExport {
    fn from(value: jacs_core::recovery::RecoveryExport) -> Self {
        Self {
            code: value.code.to_string(),
            material: value.material.into(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileVerification {
    pub valid: bool,
    pub signer_id: String,
    pub timestamp: String,
    pub document_json: String,
    pub errors: Vec<String>,
}

impl From<jacs_core::VerificationOutcome> for MobileVerification {
    fn from(value: jacs_core::VerificationOutcome) -> Self {
        Self {
            valid: value.valid,
            signer_id: value.signer_id,
            timestamp: value.timestamp,
            document_json: value.data.to_string(),
            errors: value.errors,
        }
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PlatformSignerError {
    #[error("platform authentication required")]
    AuthenticationRequired,
    #[error("platform authentication cancelled")]
    Cancelled,
    #[error("platform signer unavailable: {detail}")]
    Unavailable { detail: String },
    #[error("platform signing failed: {detail}")]
    Failed { detail: String },
}

/// Implement in the native app. Only public keys and message/signature bytes
/// cross FFI. ES256 takes the ORIGINAL message, hashes once with SHA-256, and
/// returns 64-byte P1363 r||s (not DER). Its public key is SEC1 uncompressed.
/// Callbacks must not re-enter this MobileAgent. Run operations off the UI
/// thread; Android must complete BiometricPrompt authorization beforehand.
#[uniffi::export(callback_interface)]
pub trait PlatformSigner: Send + Sync {
    fn algorithm(&self) -> MobileAlgorithm;
    fn public_key(&self) -> Result<Vec<u8>, PlatformSignerError>;
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, PlatformSignerError>;
    /// Release session authentication and in-memory references, not the OS key.
    fn clear_secrets(&self);
}

struct CallbackSigner {
    callback: Box<dyn PlatformSigner>,
    algorithm: SigningAlgorithm,
    public_key: Vec<u8>,
    cleared: bool,
}

fn callback_error(error: PlatformSignerError) -> CoreError {
    match error {
        PlatformSignerError::AuthenticationRequired | PlatformSignerError::Cancelled => {
            CoreError::Locked
        }
        other => CoreError::SignerUnavailable(other.to_string()),
    }
}

impl DetachedSigner for CallbackSigner {
    fn algorithm(&self) -> SigningAlgorithm {
        self.algorithm
    }
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        if self.cleared {
            return Err(CoreError::Locked);
        }
        let mut signature = self
            .callback
            .sign(message.to_vec())
            .map_err(callback_error)?;
        if self.algorithm == SigningAlgorithm::Es256 {
            let parsed = p256::ecdsa::Signature::from_slice(&signature).map_err(|_| {
                CoreError::SignatureInvalid("platform ES256 signature must be 64-byte P1363".into())
            })?;
            signature = parsed.normalize_s().to_bytes().to_vec();
        }
        // A faulty/malicious callback cannot return a purported signed document.
        jacs_core::verify::verify_detached(self.algorithm, &self.public_key, message, &signature)?;
        Ok(signature)
    }
    fn clear_secrets(&mut self) {
        if !self.cleared {
            self.cleared = true;
            self.callback.clear_secrets();
        }
    }
    fn export_private_key_bytes(&self) -> Result<Vec<u8>, CoreError> {
        if self.cleared {
            Err(CoreError::Locked)
        } else {
            Err(CoreError::NotExportable)
        }
    }
}

impl Drop for CallbackSigner {
    fn drop(&mut self) {
        self.clear_secrets();
    }
}

/// Stateful Rust handle. A nonblocking lock prevents callback re-entry deadlocks.
/// `clear_pending` ensures `clear_secrets()` invalidates future secret operations
/// immediately even under mutex contention and wipes the underlying signer as soon
/// as any in-flight guard drops.
#[derive(uniffi::Object)]
pub struct MobileAgent {
    inner: Mutex<CoreAgent>,
    clear_pending: AtomicBool,
}

struct MobileAgentGuard<'a> {
    guard: Option<MutexGuard<'a, CoreAgent>>,
    agent: &'a MobileAgent,
}

impl std::ops::Deref for MobileAgentGuard<'_> {
    type Target = CoreAgent;
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("guard alive until drop")
    }
}

impl std::ops::DerefMut for MobileAgentGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("guard alive until drop")
    }
}

impl Drop for MobileAgentGuard<'_> {
    fn drop(&mut self) {
        if let Some(mut guard) = self.guard.take() {
            self.agent.apply_pending_clear(&mut guard);
            drop(guard);
        }
        // Dekker SeqCst handoff: re-check after releasing `inner` so a concurrent
        // `clear_secrets()` that raced with unlock can never leave secrets resident.
        self.agent.drain_pending_clear();
    }
}

impl MobileAgent {
    fn wrap(agent: CoreAgent) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(agent),
            clear_pending: AtomicBool::new(false),
        })
    }

    fn apply_pending_clear(&self, agent: &mut CoreAgent) {
        if self.clear_pending.swap(false, Ordering::SeqCst) {
            agent.clear_secrets();
        }
    }

    fn drain_pending_clear(&self) {
        while self.clear_pending.load(Ordering::SeqCst) {
            match self.inner.try_lock() {
                Ok(mut agent) => {
                    self.clear_pending.store(false, Ordering::SeqCst);
                    agent.clear_secrets();
                    drop(agent);
                }
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    self.clear_pending.store(false, Ordering::SeqCst);
                    poisoned.into_inner().clear_secrets();
                    return;
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    // Another active holder (guard or drainer) owns `inner` and will
                    // execute `drain_pending_clear()` after releasing the mutex.
                    return;
                }
            }
        }
    }

    fn lock(&self) -> Result<MobileAgentGuard<'_>, MobileError> {
        let mut guard = self.inner.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => MobileError::Busy,
            std::sync::TryLockError::Poisoned(_) => MobileError::Unavailable,
        })?;
        self.apply_pending_clear(&mut guard);
        Ok(MobileAgentGuard {
            guard: Some(guard),
            agent: self,
        })
    }

    fn check_pending_clear(&self) -> Result<(), CoreError> {
        if self.clear_pending.load(Ordering::SeqCst) {
            return Err(CoreError::Locked);
        }
        Ok(())
    }

    fn with_secret_result<T>(
        &self,
        operation: impl FnOnce(&mut CoreAgent) -> Result<T, MobileError>,
    ) -> Result<T, MobileError> {
        let mut agent = self.lock()?;
        let result = operation(&mut agent)?;
        // Keep the mutex through the check so a concurrent clear cannot be
        // drained before the in-flight result has been accepted or discarded.
        self.check_pending_clear()?;
        Ok(result)
    }

    fn with_resumed_rotation<T>(
        &self,
        material: EncryptedAgentMaterial,
        password: String,
        operation: impl FnOnce(jacs_core::PreparedKeyRotation) -> Result<T, MobileError>,
    ) -> Result<T, MobileError> {
        let password = Zeroizing::new(password);
        self.with_secret_result(|agent| {
            let prepared = agent.resume_key_rotation(material.try_into()?, &password)?;
            operation(prepared)
        })
    }
}

#[uniffi::export]
impl MobileAgent {
    /// Recommended creation path: exportable ML-DSA-87 (pq2025). A failure is
    /// returned to the caller; this never falls back to a classical algorithm.
    #[uniffi::constructor]
    pub fn create_default() -> Result<Arc<Self>, MobileError> {
        Self::create(MobileAlgorithm::Pq2025)
    }

    /// Human identity, self-signed as human in its first version; PQ only.
    #[uniffi::constructor]
    pub fn create_human() -> Result<Arc<Self>, MobileError> {
        Ok(Self::wrap(CoreAgent::create_human()?))
    }

    /// Explicit algorithm selection for compatibility. Prefer create_default
    /// for new portable identities.
    #[uniffi::constructor]
    pub fn create(algorithm: MobileAlgorithm) -> Result<Arc<Self>, MobileError> {
        Ok(Self::wrap(CoreAgent::ephemeral(algorithm.into())?))
    }

    #[uniffi::constructor]
    pub fn import_encrypted_agent(
        material: EncryptedAgentMaterial,
        password: String,
    ) -> Result<Arc<Self>, MobileError> {
        let password = Zeroizing::new(password);
        Ok(Self::wrap(CoreAgent::from_encrypted_material(
            material.try_into()?,
            UnlockSecret::Password(&password),
        )?))
    }

    #[uniffi::constructor]
    pub fn from_platform_signer(
        callback: Box<dyn PlatformSigner>,
        agent_json: String,
    ) -> Result<Arc<Self>, MobileError> {
        let algorithm: SigningAlgorithm = callback.algorithm().into();
        if algorithm == SigningAlgorithm::CompositeMldsa87P384 {
            return Err(CoreError::UnsupportedAlgorithm(
                "native hardware atomic RFC 10073 composite signing is not supported; use import_encrypted_agent for Secure Enclave/Keystore custody of a software composite key".into(),
            )
            .into());
        }
        let public_key = callback.public_key().map_err(callback_error)?;
        let signer = CallbackSigner {
            callback,
            algorithm,
            public_key,
            cleared: false,
        };
        Ok(Self::wrap(CoreAgent::from_signer(
            Box::new(signer),
            parse_json(&agent_json)?,
        )?))
    }

    /// Expectations must come from authenticated registration, not the QR or blob.
    #[uniffi::constructor]
    pub fn import_pinned(
        material: EncryptedAgentMaterial,
        code: String,
        expected_agent_id: String,
        expected_public_key: Vec<u8>,
        expected_algorithm: MobileAlgorithm,
    ) -> Result<Arc<Self>, MobileError> {
        let code = Zeroizing::new(code);
        Ok(Self::wrap(jacs_core::transfer::import_transferred_agent(
            material.try_into()?,
            &code,
            &expected_agent_id,
            &expected_public_key,
            expected_algorithm.into(),
        )?))
    }

    /// Durable recovery import. Pins come from trusted registration, not material.
    #[uniffi::constructor]
    pub fn import_recovery(
        material: EncryptedAgentMaterial,
        code: String,
        expected_agent_id: String,
        expected_public_key: Vec<u8>,
        expected_algorithm: MobileAlgorithm,
    ) -> Result<Arc<Self>, MobileError> {
        let code = Zeroizing::new(code);
        Ok(Self::wrap(jacs_core::recovery::import_recovery(
            material.try_into()?,
            &code,
            &expected_agent_id,
            &expected_public_key,
            expected_algorithm.into(),
        )?))
    }

    /// The owned native vault calls this; never expose MobileAgent through an app bridge.
    pub fn export_recovery(&self) -> Result<MobileRecoveryExport, MobileError> {
        Ok(self
            .with_secret_result(|agent| Ok(jacs_core::recovery::export_recovery(agent)?))?
            .into())
    }

    /// Ciphertext stage only. Persist it before submitting any registration.
    pub fn prepare_key_rotation(
        &self,
        password: String,
    ) -> Result<EncryptedAgentMaterial, MobileError> {
        let password = Zeroizing::new(password);
        self.with_secret_result(|agent| {
            Ok(agent
                .prepare_key_rotation(None)?
                .export_encrypted_material(&password)?
                .into())
        })
    }

    pub fn validate_key_rotation(
        &self,
        material: EncryptedAgentMaterial,
        password: String,
    ) -> Result<String, MobileError> {
        self.with_resumed_rotation(material, password, |prepared| {
            Ok(prepared.agent().to_string())
        })
    }

    /// Full document with content equal to the candidate enrollment challenge.
    pub fn sign_rotation_document_json(
        &self,
        material: EncryptedAgentMaterial,
        password: String,
        json: String,
    ) -> Result<String, MobileError> {
        self.with_resumed_rotation(material, password, |prepared| {
            Ok(prepared.sign_document(&parse_json(&json)?)?.to_string())
        })
    }

    pub fn export_rotation_recovery(
        &self,
        material: EncryptedAgentMaterial,
        password: String,
    ) -> Result<MobileRecoveryExport, MobileError> {
        self.with_resumed_rotation(material, password, |prepared| {
            Ok(prepared.export_recovery()?.into())
        })
    }

    /// The host must authenticate registry acceptance before supplying these pins.
    pub fn commit_key_rotation(
        &self,
        material: EncryptedAgentMaterial,
        password: String,
        accepted_identity_json: String,
        accepted_public_key: Vec<u8>,
    ) -> Result<String, MobileError> {
        let password = Zeroizing::new(password);
        let material = material.try_into()?;
        let accepted_identity = parse_json(&accepted_identity_json)?;
        let mut agent = self.lock()?;
        let identity = agent.commit_encrypted_key_rotation_with_check(
            material,
            &password,
            &accepted_identity,
            &accepted_public_key,
            || self.check_pending_clear(),
        )?;
        Ok(identity.to_string())
    }

    pub fn algorithm(&self) -> Result<MobileAlgorithm, MobileError> {
        Ok(self.lock()?.algorithm().into())
    }
    pub fn describe(&self) -> Result<MobilePublicIdentity, MobileError> {
        let agent = self.lock()?;
        describe_validated_identity(
            &agent.export_agent(),
            agent.public_key(),
            agent.algorithm().into(),
        )
    }
    pub fn public_key(&self) -> Result<Vec<u8>, MobileError> {
        Ok(self.lock()?.public_key().to_vec())
    }
    pub fn get_public_key_base64(&self) -> Result<String, MobileError> {
        Ok(STANDARD.encode(self.lock()?.public_key()))
    }
    pub fn get_public_key_hash(&self) -> Result<String, MobileError> {
        Ok(jacs_core::verify::sha256_hex(self.lock()?.public_key()))
    }
    pub fn get_public_key_pem_base64(&self) -> Result<String, MobileError> {
        Ok(STANDARD.encode(self.lock()?.public_key_pem()?.as_bytes()))
    }

    pub fn is_unlocked(&self) -> Result<bool, MobileError> {
        Ok(self.lock()?.is_unlocked())
    }
    pub fn export_agent_json(&self) -> Result<String, MobileError> {
        Ok(self.lock()?.export_agent().to_string())
    }

    pub fn export_encrypted_agent(
        &self,
        password: String,
    ) -> Result<EncryptedAgentMaterial, MobileError> {
        let password = Zeroizing::new(password);
        self.with_secret_result(|agent| Ok(agent.export_encrypted_material(&password)?.into()))
    }

    /// Complete JACS document, with exact input JSON as content and fresh root headers.
    pub fn sign_document_json(&self, json: String) -> Result<String, MobileError> {
        self.with_secret_result(|agent| Ok(agent.sign_document(&parse_json(&json)?)?.to_string()))
    }

    /// Sign serialized PreparedDocumentV2 after validating its frozen envelope and
    /// context against this owned key. Only the signature and checksum are filled.
    pub fn sign_prepared_document_json(
        &self,
        prepared_json: String,
    ) -> Result<String, MobileError> {
        let prepared =
            serde_json::from_value(parse_json_bounded(&prepared_json, MAX_PREPARED_JSON_BYTES)?)?;
        self.with_secret_result(|agent| Ok(agent.sign_prepared_document(&prepared)?.to_string()))
    }

    pub fn sign_message_json(&self, json: String) -> Result<String, MobileError> {
        self.with_secret_result(|agent| Ok(agent.sign_message(&parse_json(&json)?)?.to_string()))
    }

    /// Detached signature for authenticated API requests; UTF-8 input, base64 output.
    pub fn sign_string(&self, message: String) -> Result<String, MobileError> {
        self.with_secret_result(|agent| {
            Ok(STANDARD.encode(agent.sign_raw_bytes(message.as_bytes())?))
        })
    }

    /// HAI request-auth-v2, bound to the exact method/URL/body/audience.
    pub fn build_request_auth_header(
        &self,
        method: String,
        url: String,
        body: Vec<u8>,
        audience: String,
    ) -> Result<String, MobileError> {
        self.with_secret_result(|agent| {
            Ok(agent.build_request_auth_header(&method, &url, &body, &audience)?)
        })
    }

    pub fn verify_json(&self, json: String) -> Result<MobileVerification, MobileError> {
        Ok(self.lock()?.verify(&parse_json(&json)?)?.into())
    }

    pub fn update_agent(&self, updates_json: String) -> Result<String, MobileError> {
        let updates = parse_json(&updates_json)?;
        let mut agent = self.lock()?;
        let candidate = agent.prepare_agent_update(&updates)?;
        let identity =
            agent.commit_agent_update_with_check(&candidate, || self.check_pending_clear())?;
        Ok(identity.to_string())
    }

    /// Sign a candidate update while keeping the current registered version active.
    pub fn prepare_agent_update_json(&self, updates_json: String) -> Result<String, MobileError> {
        self.with_secret_result(|agent| {
            Ok(agent
                .prepare_agent_update(&parse_json(&updates_json)?)?
                .to_string())
        })
    }

    /// Commit only after the registry explicitly accepts this exact candidate.
    pub fn commit_agent_update_json(&self, candidate_json: String) -> Result<String, MobileError> {
        let candidate = parse_json(&candidate_json)?;
        let mut agent = self.lock()?;
        let identity =
            agent.commit_agent_update_with_check(&candidate, || self.check_pending_clear())?;
        Ok(identity.to_string())
    }

    /// Relock the handle on background, logout and after transferring material.
    /// Verification and public metadata access remain available afterwards.
    /// Rejects pending signing and export results, and clears the signer on
    /// release of any in-flight guard.
    pub fn clear_secrets(&self) -> Result<(), MobileError> {
        self.clear_pending.store(true, Ordering::SeqCst);
        self.drain_pending_clear();
        Ok(())
    }
}

impl Drop for MobileAgent {
    fn drop(&mut self) {
        // Also clear a poisoned mutex on drop; no secret survives handle disposal.
        match self.inner.get_mut() {
            Ok(agent) => agent.clear_secrets(),
            Err(poisoned) => poisoned.into_inner().clear_secrets(),
        }
    }
}

#[uniffi::export]
pub fn verify_with_key(
    json: String,
    public_key: Vec<u8>,
    algorithm: MobileAlgorithm,
) -> Result<MobileVerification, MobileError> {
    Ok(CoreAgent::verify_with_key(&parse_json(&json)?, &public_key, algorithm.into())?.into())
}

/// String-only browser/RN parity facade, without JS Buffer/btoa dependencies.
#[uniffi::export]
pub fn verify_with_key_json(
    json: String,
    public_key_base64: String,
    algorithm: MobileAlgorithm,
) -> Result<String, MobileError> {
    let public_key = STANDARD
        .decode(public_key_base64)
        .map_err(|_| CoreError::MalformedKey("invalid public key base64".into()))?;
    let outcome = CoreAgent::verify_with_key(&parse_json(&json)?, &public_key, algorithm.into())?;
    Ok(serde_json::to_string(&outcome)?)
}

/// Serialization uses core's base64 binary fields and exact WASM wire shape.
#[uniffi::export]
pub fn material_to_json(material: EncryptedAgentMaterial) -> Result<String, MobileError> {
    Ok(serde_json::to_string(&AgentMaterial::try_from(material)?)?)
}

/// Parsing alone does not establish identity. Import and compare the public
/// key/agent ID against a trusted registration before persisting a linked agent.
#[uniffi::export]
pub fn material_from_json(json: String) -> Result<EncryptedAgentMaterial, MobileError> {
    if json.len() > MAX_JSON_BYTES {
        return Err(CoreError::MalformedDocument("material JSON exceeds 1 MiB".into()).into());
    }
    Ok(jacs_core::strict_json::deserialize_strict_json::<AgentMaterial>(&json)?.into())
}

/// Cheap paste validation; no KDF, handle, storage or biometrics.
#[uniffi::export]
pub fn normalize_recovery_code(code: String) -> Result<String, MobileError> {
    let code = Zeroizing::new(code);
    Ok(jacs_core::recovery::normalize_recovery_code(&code)?.to_string())
}

/// Verify downloaded ciphertext against trusted registration. Only public identity
/// JSON is returned; the temporary unlocked key is cleared inside core.
#[uniffi::export]
pub fn verify_recovery(
    material: EncryptedAgentMaterial,
    code: String,
    expected_agent_id: String,
    expected_public_key: Vec<u8>,
    expected_algorithm: MobileAlgorithm,
) -> Result<String, MobileError> {
    let code = Zeroizing::new(code);
    Ok(jacs_core::recovery::verify_recovery(
        material.try_into()?,
        &code,
        &expected_agent_id,
        &expected_public_key,
        expected_algorithm.into(),
    )?
    .to_string())
}

/// Durable recovery code: 128 CSPRNG bits, distinct from device transfer.
#[uniffi::export]
pub fn generate_recovery_code() -> Result<String, MobileError> {
    Ok(jacs_core::recovery::generate_recovery_code()?.to_string())
}

/// Six independently sampled words (66 bits); display only on the sending device.
#[uniffi::export]
pub fn generate_transfer_code() -> Result<String, MobileError> {
    Ok(jacs_core::transfer::generate_transfer_code()?.to_string())
}

/// Validate/pin/decrypt/rewrap without leaving an unlocked handle behind.
#[uniffi::export]
pub fn reencrypt_transferred_material(
    material: EncryptedAgentMaterial,
    code: String,
    expected_agent_id: String,
    expected_public_key: Vec<u8>,
    expected_algorithm: MobileAlgorithm,
    storage_password: String,
) -> Result<EncryptedAgentMaterial, MobileError> {
    let code = Zeroizing::new(code);
    let storage_password = Zeroizing::new(storage_password);
    Ok(jacs_core::transfer::reencrypt_transferred_material(
        material.try_into()?,
        &code,
        &expected_agent_id,
        &expected_public_key,
        expected_algorithm.into(),
        &storage_password,
    )?
    .into())
}

const MAX_JSON_BYTES: usize = 1024 * 1024;
// Prepared transport carries the full envelope plus its base64 signature input
// (about 7/3 of the document size) and context. Preserve the existing 1 MiB
// document capacity without raising unrelated JSON or signed-document limits.
const MAX_PREPARED_JSON_BYTES: usize = 3 * MAX_JSON_BYTES;
fn parse_json(json: &str) -> Result<Value, MobileError> {
    parse_json_bounded(json, MAX_JSON_BYTES)
}
fn parse_json_bounded(json: &str, limit: usize) -> Result<Value, MobileError> {
    if json.len() > limit {
        return Err(CoreError::MalformedDocument(format!(
            "JSON exceeds {} MiB",
            limit / (1024 * 1024)
        ))
        .into());
    }
    Ok(jacs_core::strict_json::parse_strict_json(json)?)
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn plat_m2_clear_secrets_wipes_even_when_lock_is_contended() {
        let agent = MobileAgent::create_default().expect("create agent");
        assert!(agent.is_unlocked().unwrap());

        // Hold the inner guard to simulate an in-flight operation on another thread.
        {
            let _held = agent.lock().expect("acquire guard");
            // Concurrent clear_secrets must succeed (setting clear_pending) rather than
            // returning Busy and leaving secrets usable after the holder drops.
            agent
                .clear_secrets()
                .expect("clear_secrets under contention");
        }

        // Once the in-flight guard drops, the signer must be wiped and signing must fail.
        assert!(!agent.is_unlocked().unwrap());
        let err = agent
            .sign_message_json(r#"{"msg":"after clear"}"#.to_string())
            .expect_err("signing after contended clear_secrets must fail");
        assert!(matches!(err, MobileError::Core { ref code, .. } if code == "Locked"));
    }

    #[test]
    fn pending_relock_cancels_update_at_commit() {
        let agent = MobileAgent::create(MobileAlgorithm::Es256).unwrap();
        let original = agent.export_agent_json().unwrap();
        let candidate = agent
            .prepare_agent_update_json(r#"{"jacsName":"Changed"}"#.into())
            .unwrap();
        let candidate = parse_json(&candidate).unwrap();

        let mut guard = agent.lock().unwrap();
        let outcome = guard.commit_agent_update_with_check(&candidate, || {
            agent.clear_secrets().unwrap();
            agent.check_pending_clear()
        });
        assert!(matches!(outcome, Err(CoreError::Locked)));
        drop(guard);

        assert_eq!(agent.export_agent_json().unwrap(), original);
        assert!(!agent.is_unlocked().unwrap());
    }

    #[test]
    fn relock_after_update_commit_check_preserves_committed_result() {
        let agent = MobileAgent::create(MobileAlgorithm::Es256).unwrap();
        let candidate = agent
            .prepare_agent_update_json(r#"{"jacsName":"Changed"}"#.into())
            .unwrap();
        let candidate = parse_json(&candidate).unwrap();

        let mut guard = agent.lock().unwrap();
        let committed = guard
            .commit_agent_update_with_check(&candidate, || {
                agent.check_pending_clear()?;
                agent.clear_secrets().unwrap();
                Ok(())
            })
            .unwrap();
        assert_eq!(committed, candidate);
        drop(guard);

        assert_eq!(agent.export_agent_json().unwrap(), candidate.to_string());
        assert!(!agent.is_unlocked().unwrap());
    }

    #[test]
    fn pending_relock_cancels_rotation_at_commit() {
        let agent = MobileAgent::create(MobileAlgorithm::Es256).unwrap();
        let original = agent.export_agent_json().unwrap();
        let old_public_key = agent.public_key().unwrap();
        let password = "rotation stage password";
        let stage = agent.prepare_key_rotation(password.into()).unwrap();
        let accepted = parse_json(&stage.agent_json).unwrap();
        let accepted_public_key = stage.public_key.clone();

        let mut guard = agent.lock().unwrap();
        let outcome = guard.commit_encrypted_key_rotation_with_check(
            stage.try_into().unwrap(),
            password,
            &accepted,
            &accepted_public_key,
            || {
                agent.clear_secrets().unwrap();
                agent.check_pending_clear()
            },
        );
        assert!(matches!(outcome, Err(CoreError::Locked)));
        drop(guard);

        assert_eq!(agent.export_agent_json().unwrap(), original);
        assert_eq!(agent.public_key().unwrap(), old_public_key);
        assert!(!agent.is_unlocked().unwrap());
    }

    #[test]
    fn relock_after_rotation_commit_check_preserves_committed_result() {
        let agent = MobileAgent::create(MobileAlgorithm::Es256).unwrap();
        let password = "rotation stage password";
        let stage = agent.prepare_key_rotation(password.into()).unwrap();
        let accepted = parse_json(&stage.agent_json).unwrap();
        let accepted_public_key = stage.public_key.clone();

        let mut guard = agent.lock().unwrap();
        let committed = guard
            .commit_encrypted_key_rotation_with_check(
                stage.try_into().unwrap(),
                password,
                &accepted,
                &accepted_public_key,
                || {
                    agent.check_pending_clear()?;
                    agent.clear_secrets().unwrap();
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(committed, accepted);
        drop(guard);

        assert_eq!(agent.export_agent_json().unwrap(), accepted.to_string());
        assert_eq!(agent.public_key().unwrap(), accepted_public_key);
        assert!(!agent.is_unlocked().unwrap());
    }

    #[test]
    fn composite_mldsa87_p384_create_sign_verify_restore_and_rotate() {
        let agent = MobileAgent::create(MobileAlgorithm::CompositeMldsa87P384).unwrap();
        let identity = agent.describe().unwrap();
        assert_eq!(identity.algorithm, MobileAlgorithm::CompositeMldsa87P384);
        assert!(
            identity
                .public_key_pem
                .starts_with("-----BEGIN PUBLIC KEY-----\n")
        );
        assert_eq!(
            agent.public_key().unwrap().len(),
            jacs_core::composite::COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE
        );

        let signed = agent
            .sign_message_json(r#"{"kind":"mobile-hybrid-test"}"#.into())
            .unwrap();
        let parsed = parse_json(&signed).unwrap();
        assert_eq!(
            parsed["jacsSignature"]["signingAlgorithm"],
            "mldsa87-ecdsa-p384-sha512"
        );
        let outcome = CoreAgent::verify_with_key(
            &parsed,
            &agent.public_key().unwrap(),
            SigningAlgorithm::CompositeMldsa87P384,
        )
        .unwrap();
        assert!(outcome.valid);

        let password = "mobile-hybrid-recovery-password";
        let encrypted = agent.export_encrypted_agent(password.into()).unwrap();
        assert_eq!(encrypted.algorithm, MobileAlgorithm::CompositeMldsa87P384);

        let restored = MobileAgent::import_encrypted_agent(encrypted, password.into()).unwrap();
        assert_eq!(restored.public_key().unwrap(), agent.public_key().unwrap());

        // Rotation without override preserves CompositeMldsa87P384.
        let stage = restored.prepare_key_rotation(password.into()).unwrap();
        assert_eq!(stage.algorithm, MobileAlgorithm::CompositeMldsa87P384);

        // PlatformSigner rejects composite until native OS atomic composite signing exists.
        struct DummyCompositePlatform(Vec<u8>);
        impl PlatformSigner for DummyCompositePlatform {
            fn algorithm(&self) -> MobileAlgorithm {
                MobileAlgorithm::CompositeMldsa87P384
            }
            fn public_key(&self) -> Result<Vec<u8>, PlatformSignerError> {
                Ok(self.0.clone())
            }
            fn sign(&self, _message: Vec<u8>) -> Result<Vec<u8>, PlatformSignerError> {
                Ok(vec![])
            }
            fn clear_secrets(&self) {}
        }
        assert!(matches!(
            MobileAgent::from_platform_signer(
                Box::new(DummyCompositePlatform(agent.public_key().unwrap())),
                agent.export_agent_json().unwrap(),
            ),
            Err(MobileError::Core { ref code, .. }) if code == "UnsupportedAlgorithm"
        ));
    }
}
