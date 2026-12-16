//! Local A2A custody. The application-private directory is the authoritative
//! owner store. Hold the existing vault lock across each operation, including
//! the completion check. A key ID can only be issued once in this store.

use crate::vault::{self, VaultError};
#[cfg(feature = "a2a")]
use jacs_core::protocol::{self, CardIssuer, CardRoute};
use jacs_core::{
    AgentMaterial, CoreError, SigningAlgorithm,
    algorithm_policy::{self, AlgorithmUse},
    protocol::LocalCardKey,
};
use serde_json::Value;
use std::{
    fs::File,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// Safe host diagnostics. Never display attacker-controlled crypto errors.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("A2A key, scope or proof rejected")]
    Core(#[from] CoreError),
    #[error("use a separate password for the protocol key")]
    SharedPassword,
    #[error(
        "key {kid} was written but could not be confirmed, check the private store before retrying"
    )]
    PendingConfirmation {
        kid: String,
        #[source]
        cause: Box<ProtocolError>,
    },
    #[error("the selected protocol key has been retired")]
    Retired,
    #[error("the owner clock is unavailable or moved backwards")]
    Clock,
}

impl ProtocolError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Core(error) => error.code(),
            Self::Vault(VaultError::CommittedNotDurable) => "CommittedNotDurable",
            Self::Vault(VaultError::Conflict) => "Conflict",
            Self::Vault(VaultError::Busy) => "Busy",
            Self::Vault(_) => "VaultError",
            Self::SharedPassword => "SharedPassword",
            Self::PendingConfirmation { cause, .. } => cause.code(),
            Self::Retired => "KeyRetired",
            Self::Clock => "ClockError",
        }
    }
}

type Result<T> = std::result::Result<T, ProtocolError>;

fn clock() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ProtocolError::Clock)?
        .as_secs())
}

pub fn capabilities() -> Value {
    let mut value = algorithm_policy::capabilities();
    if !cfg!(feature = "a2a") {
        value["a2a"]["directMlDsa87"] = Value::Bool(false);
        value["a2a"]["scopedMlDsa87"] = Value::Bool(false);
    }
    if !cfg!(feature = "a2a-es256") {
        value["a2a"]["scopedEs256"] = Value::Bool(false);
    }
    value
}

#[cfg(feature = "a2a")]
fn available(algorithm: SigningAlgorithm, usage: AlgorithmUse) -> Result<()> {
    // A sibling may have enabled additional core features. Reject ineligible
    // roles first, then check the host before validating any route input.
    algorithm_policy::authorize(algorithm, usage)?;
    if algorithm == SigningAlgorithm::Es256 && !cfg!(feature = "a2a-es256") {
        return Err(CoreError::ProfileUnavailable.into());
    }
    Ok(())
}

struct Owner {
    path: PathBuf,
    material: AgentMaterial,
    started: u64,
    _lock: File,
}

impl Owner {
    fn open(path: &Path, expected: Option<&AgentMaterial>) -> Result<Self> {
        let path = vault::checked_path(path)?;
        let lock = vault::lock(&path)?;
        let material = vault::read_material(&path)?;
        if expected.is_some_and(|old| *old != material) {
            return Err(VaultError::Conflict.into());
        }
        algorithm_policy::authorize(material.algorithm, AlgorithmUse::ProtocolGrantIssuer)?;
        Ok(Self {
            path,
            material,
            started: clock()?,
            _lock: lock,
        })
    }

    fn check(&self) -> Result<u64> {
        if vault::read_material(&self.path)? != self.material {
            return Err(VaultError::Conflict.into());
        }
        let now = clock()?;
        if now < self.started {
            return Err(ProtocolError::Clock);
        }
        Ok(now)
    }

    // Only a validated SHA-256 JWK thumbprint is interpolated. No URI or
    // caller-selected filename is ever resolved as a key path.
    fn paths(&self, kid: &str) -> Result<(PathBuf, PathBuf)> {
        if kid.len() != 43
            || !kid
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        {
            return Err(CoreError::ScopeMismatch.into());
        }
        let key = self.path.with_file_name(format!("jacs-a2a-{kid}.key"));
        let retired = key.with_extension("retired");
        match retired.symlink_metadata() {
            Ok(_) => Err(ProtocolError::Retired),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((key, retired)),
            Err(_) => Err(VaultError::Io.into()),
        }
    }

    fn active(&self, kid: &str) -> Result<LocalCardKey> {
        let (path, _) = self.paths(kid)?;
        let bytes = vault::read_private_bytes(&path)?;
        Ok(jacs_core::strict_json::deserialize_strict_json_slice(
            &bytes,
        )?)
    }

    // Copies of an identity under different names share the same slot and
    // retirement record. Lock in identity-then-key order across aliases.
    fn lock_slot(&self, kid: &str) -> Result<File> {
        let (path, _) = self.paths(kid)?;
        Ok(vault::lock(&path)?)
    }

    fn finish(&self, kid: &str, key: &LocalCardKey) -> Result<u64> {
        let (path, _) = self.paths(kid)?;
        if vault::read_private_bytes(&path)? != encode(key)? {
            return Err(VaultError::Conflict.into());
        }
        self.check()
    }
}

fn encode(record: &impl serde::Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(record).map_err(|_| VaultError::InvalidMaterial.into())
}

#[cfg(feature = "a2a")]
/// Provision a new, explicit scoped key. Existing keys are never overwritten.
pub fn provision(
    agent: &Path,
    root_password: &str,
    key_password: &str,
    uri: &str,
    algorithm: SigningAlgorithm,
    expires_at: u64,
) -> Result<Value> {
    available(algorithm, AlgorithmUse::A2aScoped)?;
    vault::password_policy(key_password)?;
    if root_password == key_password {
        return Err(ProtocolError::SharedPassword);
    }
    let owner = Owner::open(agent, None)?;
    let root = vault::unlock(&owner.material, root_password)?;
    let key = LocalCardKey::provision(
        &root,
        key_password,
        uri,
        algorithm,
        owner.started,
        expires_at,
    )?;
    drop(root);
    let issuer = CardIssuer::from_material(&owner.material)?;
    let route = CardRoute::new(uri, algorithm, Some(key.kid()))?;
    let _slot = owner.lock_slot(key.kid())?;
    let (path, _) = owner.paths(key.kid())?;
    key.describe(issuer, route, owner.check()?)?;
    let pending = |cause| ProtocolError::PendingConfirmation {
        kid: key.kid().to_owned(),
        cause: Box::new(cause),
    };
    match vault::persist_private(&path, &encode(&key)?, false) {
        Err(e @ VaultError::CommittedNotDurable) => return Err(pending(e.into())),
        other => other?,
    }
    // A committed slot must remain discoverable even if confirmation fails.
    let now = owner.finish(key.kid(), &key).map_err(pending)?;
    key.describe(issuer, route, now)
        .map_err(|e| pending(e.into()))
}

/// Terminal local retirement. Keep both the encrypted key and the permanent
/// tombstone. A missing, invalid or unreadable record never permits use.
pub fn retire(
    agent: &Path,
    password: &str,
    uri: &str,
    algorithm: SigningAlgorithm,
    kid: &str,
) -> Result<Value> {
    algorithm_policy::authorize(algorithm, AlgorithmUse::RetireScoped)?;
    let owner = Owner::open(agent, None)?;
    let _slot = owner.lock_slot(kid)?;
    let key = owner.active(kid)?;
    let root = vault::unlock(&owner.material, password)?;
    let record = key.retirement(&root, uri, algorithm, kid, owner.finish(kid, &key)?)?;
    let (_, tombstone) = owner.paths(kid)?;
    vault::persist_private(&tombstone, &encode(&record)?, false)?;
    Ok(record)
}

#[cfg(feature = "a2a")]
struct Selection<'a> {
    owner: Owner,
    route: CardRoute<'a>,
    key: Option<LocalCardKey>,
    _slot: Option<File>,
}

#[cfg(feature = "a2a")]
impl<'a> Selection<'a> {
    fn open(
        agent: &Path,
        uri: &'a str,
        algorithm: SigningAlgorithm,
        kid: Option<&'a str>,
        expected: Option<&AgentMaterial>,
        opening_password: Option<&str>,
    ) -> Result<Self> {
        let usage = if kid.is_some() {
            AlgorithmUse::A2aScoped
        } else {
            AlgorithmUse::A2aDirect
        };
        available(algorithm, usage)?;
        let route = CardRoute::new(uri, algorithm, kid)?;
        if let Some(password) = opening_password {
            vault::password_policy(password)?;
        }
        let owner = Owner::open(agent, expected)?;
        if kid.is_none() && owner.material.algorithm != algorithm {
            return Err(CoreError::ScopeMismatch.into());
        }
        let slot = kid.map(|id| owner.lock_slot(id)).transpose()?;
        let key = kid.map(|id| owner.active(id)).transpose()?;
        Ok(Self {
            owner,
            route,
            key,
            _slot: slot,
        })
    }

    fn sign(&self, password: &str, template: &Value) -> Result<Value> {
        let issuer = CardIssuer::from_material(&self.owner.material)?;
        issuer.validate_template(self.route, template)?;
        let card = match &self.key {
            Some(key) => key.sign(issuer, self.route, self.owner.started, password, template)?,
            None => protocol::sign_direct(
                &vault::unlock(&self.owner.material, password)?,
                self.route,
                template,
            )?,
        };
        self.verify(&card)?;
        Ok(card)
    }

    fn verify(&self, card: &Value) -> Result<Value> {
        let issuer = CardIssuer::from_material(&self.owner.material)?;
        match &self.key {
            Some(key) => {
                let result = key.verify(issuer, self.route, self.owner.started, card)?;
                key.describe(issuer, self.route, self.owner.finish(key.kid(), key)?)?;
                Ok(result)
            }
            None => {
                let result = issuer.verify_direct(self.route, card)?;
                self.owner.check()?;
                Ok(result)
            }
        }
    }
}

#[cfg(feature = "a2a")]
pub fn sign(
    agent: &Path,
    password: &str,
    uri: &str,
    algorithm: SigningAlgorithm,
    kid: Option<&str>,
    template: &Value,
) -> Result<Value> {
    Selection::open(agent, uri, algorithm, kid, None, Some(password))?.sign(password, template)
}

#[cfg(feature = "a2a")]
pub fn verify(
    agent: &Path,
    uri: &str,
    algorithm: SigningAlgorithm,
    kid: Option<&str>,
    card: &Value,
) -> Result<Value> {
    Selection::open(agent, uri, algorithm, kid, None, None)?.verify(card)
}

/// Closed startup scope. The MCP client never supplies a credential, path,
/// resource, key ID or algorithm. Every call reloads live owner-store status.
#[cfg(all(feature = "mcp", feature = "a2a"))]
pub(crate) struct Session {
    path: PathBuf,
    material: AgentMaterial,
    password: zeroize::Zeroizing<String>,
    uri: String,
    algorithm: SigningAlgorithm,
    kid: Option<String>,
    slot: Option<Vec<u8>>,
    last_seen: std::sync::atomic::AtomicU64,
}

#[cfg(all(feature = "mcp", feature = "a2a"))]
impl Session {
    pub(crate) fn start(
        path: PathBuf,
        password: zeroize::Zeroizing<String>,
        uri: String,
        algorithm: SigningAlgorithm,
        kid: Option<String>,
    ) -> Result<Self> {
        let selected = Selection::open(
            &path,
            &uri,
            algorithm,
            kid.as_deref(),
            None,
            Some(&password),
        )?;
        let owner = selected.owner;
        let slot = selected.key.as_ref().map(encode).transpose()?;
        let checked_at = if let Some(key) = selected.key {
            key.check_password(
                CardIssuer::from_material(&owner.material)?,
                selected.route,
                owner.started,
                &password,
            )?;
            let now = owner.finish(key.kid(), &key)?;
            key.describe(
                CardIssuer::from_material(&owner.material)?,
                selected.route,
                now,
            )?;
            now
        } else {
            vault::unlock(&owner.material, &password)?;
            owner.check()?
        };
        Ok(Self {
            path: owner.path,
            material: owner.material,
            password,
            uri,
            algorithm,
            kid,
            slot,
            last_seen: std::sync::atomic::AtomicU64::new(checked_at),
        })
    }

    fn advance(&self, now: u64) -> Result<()> {
        if now
            < self
                .last_seen
                .fetch_max(now, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(ProtocolError::Clock);
        }
        Ok(())
    }

    fn current(&self) -> Result<Selection<'_>> {
        let selected = Selection::open(
            &self.path,
            &self.uri,
            self.algorithm,
            self.kid.as_deref(),
            Some(&self.material),
            None,
        )?;
        self.advance(selected.owner.started)?;
        if selected.key.as_ref().map(encode).transpose()? != self.slot {
            return Err(VaultError::Conflict.into());
        }
        Ok(selected)
    }

    pub(crate) fn sign(&self, template: &Value) -> Result<Value> {
        let selected = self.current()?;
        let result = selected.sign(&self.password, template);
        self.advance(clock()?)?;
        result
    }
    pub(crate) fn verify(&self, card: &Value) -> Result<Value> {
        let selected = self.current()?;
        let result = selected.verify(card);
        self.advance(clock()?)?;
        result
    }
}
