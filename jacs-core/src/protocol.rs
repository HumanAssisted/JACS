//! Local A2A grants. The host supplies the trusted identity, clock and live
//! owner-store record. A cryptographically valid record alone cannot establish
//! that a newer revocation does not exist. No file or network access here.

use crate::{
    AgentMaterial, CoreAgent, CoreError, SigningAlgorithm,
    algorithm_policy::{AlgorithmUse, authorize},
    identity::{
        canonical_key_id, decode_binary, digest_bytes, encode_binary, new_profile_signature_input,
    },
    signing::{SigningOperation, SigningPurpose},
    verify::verify_detached,
};
#[cfg(feature = "a2a")]
use crate::{
    DetachedSigner,
    a2a::{self, CardBinding},
    envelope::{decrypt_v2_envelope, encrypt_v2_envelope, validate_encrypted_private_key},
    signing::{PurposeIsolationAssurance, SigningKeyScope, SigningProfileBindingV1},
};
#[cfg(feature = "a2a")]
use rand::TryRng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(feature = "a2a")]
use zeroize::Zeroizing;

const GRANT: &str = "jacs-local-a2a-key-v1";
#[cfg(feature = "a2a")]
const MAX_SECONDS: u64 = 90 * 24 * 60 * 60;
const MAX_TIME: u64 = 9_007_199_254_740_991;

#[cfg(feature = "a2a")]
/// A caller-selected resource and key. An absent key ID always means direct
/// ML-DSA. It never triggers key generation or a search for a compatible key.
#[derive(Clone, Copy)]
pub struct CardRoute<'a> {
    uri: &'a str,
    algorithm: SigningAlgorithm,
    kid: Option<&'a str>,
}

#[cfg(feature = "a2a")]
impl<'a> CardRoute<'a> {
    pub fn new(
        uri: &'a str,
        algorithm: SigningAlgorithm,
        kid: Option<&'a str>,
    ) -> Result<Self, CoreError> {
        authorize(
            algorithm,
            if kid.is_some() {
                AlgorithmUse::A2aScoped
            } else {
                AlgorithmUse::A2aDirect
            },
        )?;
        a2a::validate_card_uri(uri)?;
        if let Some(id) = kid {
            if id.len() != 43
                || decode_binary(id)
                    .map_err(|_| CoreError::ScopeMismatch)?
                    .len()
                    != 32
            {
                return Err(CoreError::ScopeMismatch);
            }
        }
        Ok(Self {
            uri,
            algorithm,
            kid,
        })
    }
}

/// Public information pinned independently of the card and its key record.
#[derive(Clone, Copy)]
pub struct CardIssuer<'a> {
    pub agent_id: &'a str,
    pub version: &'a str,
    pub algorithm: SigningAlgorithm,
    pub public_key: &'a [u8],
}

impl<'a> CardIssuer<'a> {
    fn from_parts(
        identity: &'a Value,
        algorithm: SigningAlgorithm,
        public_key: &'a [u8],
    ) -> Result<Self, CoreError> {
        authorize(algorithm, AlgorithmUse::ProtocolGrantIssuer)?;
        Ok(Self {
            agent_id: identity["jacsId"]
                .as_str()
                .ok_or(CoreError::ScopeMismatch)?,
            version: identity["jacsVersion"]
                .as_str()
                .ok_or(CoreError::ScopeMismatch)?,
            algorithm,
            public_key,
        })
    }

    /// The caller must trust the source of this identity. No secret is unlocked.
    pub fn from_material(material: &'a AgentMaterial) -> Result<Self, CoreError> {
        CoreAgent::validate_identity(&material.agent, &material.public_key, material.algorithm)?;
        Self::from_parts(&material.agent, material.algorithm, &material.public_key)
    }

    pub fn from_agent(agent: &'a CoreAgent) -> Result<Self, CoreError> {
        Self::from_parts(&agent.agent_json, agent.algorithm(), agent.public_key())
    }
}

#[cfg(feature = "a2a")]
impl CardIssuer<'_> {
    fn binding<'b>(&'b self, route: CardRoute<'b>) -> CardBinding<'b> {
        CardBinding {
            agent_id: self.agent_id,
            version: self.version,
            card_uri: route.uri,
            scoped: route.kid.is_some(),
        }
    }

    /// Check the complete unsigned input before a host unlocks any private key.
    pub fn validate_template(
        &self,
        route: CardRoute<'_>,
        template: &Value,
    ) -> Result<(), CoreError> {
        a2a::validate_shape(template, &self.binding(route), None)
    }

    fn direct(&self, route: CardRoute<'_>) -> Result<(), CoreError> {
        if route.kid.is_some() || route.algorithm != self.algorithm {
            return Err(CoreError::ScopeMismatch);
        }
        authorize(self.algorithm, AlgorithmUse::A2aDirect)
    }

    /// Verify a direct card using the pinned identity, never a key carried by the card.
    pub fn verify_direct(&self, route: CardRoute<'_>, card: &Value) -> Result<Value, CoreError> {
        self.direct(route)?;
        a2a::verify(card, &self.binding(route), self.algorithm, self.public_key)?;
        let jwk = a2a::public_jwk(self.algorithm, self.public_key)?;
        Ok(
            json!({"valid":true,"kid":jwk["kid"],"jwk":jwk,"algorithm":self.algorithm,
            "cardUri":route.uri,"scope":"direct_root","freshness":"unchecked"}),
        )
    }
}

#[cfg(feature = "a2a")]
/// A locally authorized ML-DSA identity can sign a direct card. A composite
/// agent must provision a separate key and cannot split its composite signer.
pub fn sign_direct(
    agent: &CoreAgent,
    route: CardRoute<'_>,
    template: &Value,
) -> Result<Value, CoreError> {
    let issuer = CardIssuer::from_agent(agent)?;
    issuer.direct(route)?;
    let signer = agent.signer.as_deref().ok_or(CoreError::Locked)?;
    let card = a2a::sign(template, &issuer.binding(route), signer)?;
    issuer.verify_direct(route, &card)?;
    Ok(card)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Grant {
    profile: String,
    issuer: String,
    version: String,
    root_key_id: String,
    operation: SigningOperation,
    purpose: SigningPurpose,
    card_uri: String,
    algorithm: SigningAlgorithm,
    kid: String,
    public_key: String,
    issued_at: u64,
    expires_at: u64,
    challenge: String,
}

impl Grant {
    fn check_owner(&self, issuer: CardIssuer<'_>) -> Result<(), CoreError> {
        authorize(issuer.algorithm, AlgorithmUse::ProtocolGrantIssuer)?;
        if self.profile != GRANT
            || self.issuer != issuer.agent_id
            || self.version != issuer.version
            || self.root_key_id != canonical_key_id(issuer.algorithm.as_str(), issuer.public_key)?
            || self.operation != SigningOperation::SignA2aArtifact
            || self.purpose != SigningPurpose::A2aArtifact
        {
            return Err(CoreError::ScopeMismatch);
        }
        Ok(())
    }
}

#[cfg(feature = "a2a")]
impl Grant {
    fn input(&self) -> Result<Vec<u8>, CoreError> {
        let value = serde_json::to_value(self).map_err(|_| CoreError::ScopeMismatch)?;
        new_profile_signature_input("JACS-LOCAL-PROOF-OF-POSSESSION-V1", GRANT, &value)
    }

    fn authorize(
        &self,
        issuer: CardIssuer<'_>,
        route: CardRoute<'_>,
        now: u64,
    ) -> Result<Vec<u8>, CoreError> {
        self.check_owner(issuer)?;
        authorize(route.algorithm, AlgorithmUse::A2aScoped)?;
        if self.algorithm != route.algorithm
            || self.card_uri != route.uri
            || Some(self.kid.as_str()) != route.kid
            || decode_binary(&self.challenge)?.len() != 32
            || self.expires_at > MAX_TIME
            || self.issued_at > now
            || now >= self.expires_at
            || self.expires_at - self.issued_at > MAX_SECONDS
        {
            return Err(CoreError::ScopeMismatch);
        }
        let public = decode_binary(&self.public_key)?;
        let reuses_component = issuer.algorithm == SigningAlgorithm::CompositeMldsa87P384
            && self.algorithm == SigningAlgorithm::Pq2025
            && issuer
                .public_key
                .get(..crate::sign::ML_DSA_87_PUBLIC_KEY_SIZE)
                == Some(public.as_slice());
        if public == issuer.public_key
            || reuses_component
            || a2a::public_jwk(self.algorithm, &public)?["kid"] != self.kid
        {
            return Err(CoreError::ScopeMismatch);
        }
        let scope = SigningKeyScope::from_public_key_with_bindings(
            &self.issuer,
            &self.version,
            self.algorithm,
            &public,
            [self.purpose.clone()],
            [SigningProfileBindingV1::new(
                self.operation.clone(),
                self.purpose.clone(),
                GRANT,
            )?],
            PurposeIsolationAssurance::SeparatePurposeKey,
        )?;
        scope
            .authorize_profile(
                &SigningOperation::SignA2aArtifact,
                &SigningPurpose::A2aArtifact,
                GRANT,
            )
            .map_err(|_| CoreError::ScopeMismatch)?;
        Ok(public)
    }
}

/// Private owner-store record. Export only the public result of `describe`.
/// Neither an identity key nor a general signing operation is exposed here.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalCardKey {
    grant: Grant,
    possession: String,
    encrypted_key: String,
    authorization: String,
}

#[cfg(feature = "a2a")]
impl LocalCardKey {
    /// Generate one independent key. The caller must persist the complete
    /// encrypted record without overwriting an existing key or its tombstone.
    pub fn provision(
        agent: &CoreAgent,
        password: &str,
        uri: &str,
        algorithm: SigningAlgorithm,
        now: u64,
        expires_at: u64,
    ) -> Result<Self, CoreError> {
        let issuer = CardIssuer::from_agent(agent)?;
        authorize(algorithm, AlgorithmUse::A2aScoped)?;
        a2a::validate_card_uri(uri)?;
        if password.is_empty() || password.len() > 1024 {
            return Err(CoreError::InvalidPassword);
        }
        if !agent.is_unlocked() {
            return Err(CoreError::Locked);
        }
        if expires_at > MAX_TIME || expires_at <= now || expires_at - now > MAX_SECONDS {
            return Err(CoreError::ScopeMismatch);
        }
        let signer = crate::sign::generate_software_signer(algorithm)?;
        let jwk = a2a::public_jwk(algorithm, signer.public_key())?;
        let kid = jwk["kid"].as_str().ok_or(CoreError::ScopeMismatch)?;
        let mut challenge = [0; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut challenge)
            .map_err(|_| CoreError::SignerUnavailable("secure randomness unavailable".into()))?;
        let grant = Grant {
            profile: GRANT.into(),
            issuer: issuer.agent_id.into(),
            version: issuer.version.into(),
            root_key_id: canonical_key_id(issuer.algorithm.as_str(), issuer.public_key)?,
            operation: SigningOperation::SignA2aArtifact,
            purpose: SigningPurpose::A2aArtifact,
            card_uri: uri.into(),
            algorithm,
            kid: kid.into(),
            public_key: encode_binary(signer.public_key()),
            issued_at: now,
            expires_at,
            challenge: encode_binary(&challenge),
        };
        let route = CardRoute::new(uri, algorithm, Some(kid))?;
        grant.authorize(issuer, route, now)?;
        let input = grant.input()?;
        let proof = signer.sign(&input)?;
        verify_detached(algorithm, signer.public_key(), &input, &proof)?;
        // Domain-tag the plaintext so this envelope cannot be imported as
        // standalone identity material, even under the same password.
        let private = Zeroizing::new(signer.export_private_key_bytes()?);
        let tag = digest_bytes("JACS-LOCAL-PROTOCOL-KEY-V1", &input);
        let mut plaintext = Zeroizing::new(Vec::with_capacity(tag.len() + private.len()));
        plaintext.extend_from_slice(tag.as_bytes());
        plaintext.extend_from_slice(&private);
        let encrypted = encrypt_v2_envelope(&plaintext, password)?;
        let mut record = Self {
            grant,
            possession: encode_binary(&proof),
            encrypted_key: encode_binary(&encrypted),
            authorization: String::new(),
        };
        record.authorization =
            encode_binary(&agent.sign_raw_bytes(&record.authorization_input()?)?);
        record.validate(issuer, route, now)?;
        Ok(record)
    }

    fn validate(
        &self,
        issuer: CardIssuer<'_>,
        route: CardRoute<'_>,
        now: u64,
    ) -> Result<Vec<u8>, CoreError> {
        let public = self.grant.authorize(issuer, route, now)?;
        self.verify_authorization(issuer)?;
        verify_detached(
            route.algorithm,
            &public,
            &self.grant.input()?,
            &decode_binary(&self.possession)?,
        )?;
        validate_encrypted_private_key(&decode_binary(&self.encrypted_key)?)?;
        Ok(public)
    }

    /// Require the owner store to check this exact key is still active. These
    /// checks are local and do not assert externally witnessed currency.
    pub fn describe(
        &self,
        issuer: CardIssuer<'_>,
        route: CardRoute<'_>,
        now: u64,
    ) -> Result<Value, CoreError> {
        let public = self.validate(issuer, route, now)?;
        Ok(
            json!({"scope":"local_only","algorithm":route.algorithm,"kid":self.kid(),
            "cardUri":route.uri,"jwk":a2a::public_jwk(route.algorithm,&public)?,
            "issuedAt":self.grant.issued_at,"expiresAt":self.grant.expires_at,
            "issuerAlgorithm":issuer.algorithm}),
        )
    }

    fn unlock(
        &self,
        issuer: CardIssuer<'_>,
        route: CardRoute<'_>,
        now: u64,
        password: &str,
    ) -> Result<Box<dyn DetachedSigner>, CoreError> {
        let public = self.validate(issuer, route, now)?;
        let plaintext = Zeroizing::new(
            decrypt_v2_envelope(&decode_binary(&self.encrypted_key)?, password)?
                .ok_or(CoreError::InvalidPassword)?,
        );
        let tag = digest_bytes("JACS-LOCAL-PROTOCOL-KEY-V1", &self.grant.input()?);
        let key = plaintext
            .strip_prefix(tag.as_bytes())
            .ok_or(CoreError::ScopeMismatch)?;
        let signer: Box<dyn DetachedSigner> = match route.algorithm {
            SigningAlgorithm::Pq2025 => Box::new(crate::Pq2025Signer::from_private_bytes(key)?),
            #[cfg(feature = "a2a-es256")]
            SigningAlgorithm::Es256 => Box::new(crate::P256Signer::from_private_bytes(key)?),
            _ => return Err(CoreError::ProfileUnavailable),
        };
        if signer.public_key() != public {
            return Err(CoreError::ScopeMismatch);
        }
        Ok(signer)
    }

    /// Check a host-provided credential without exposing a signer.
    pub fn check_password(
        &self,
        issuer: CardIssuer<'_>,
        route: CardRoute<'_>,
        now: u64,
        password: &str,
    ) -> Result<(), CoreError> {
        self.unlock(issuer, route, now, password).map(drop)
    }

    /// Call only while the owner store holds the active slot. Recheck the
    /// returned card and expiry at completion before releasing it.
    pub fn sign(
        &self,
        issuer: CardIssuer<'_>,
        route: CardRoute<'_>,
        now: u64,
        password: &str,
        template: &Value,
    ) -> Result<Value, CoreError> {
        issuer.validate_template(route, template)?;
        let signer = self.unlock(issuer, route, now, password)?;
        let card = a2a::sign(template, &issuer.binding(route), signer.as_ref())?;
        self.verify(issuer, route, now, &card)?;
        Ok(card)
    }

    pub fn verify(
        &self,
        issuer: CardIssuer<'_>,
        route: CardRoute<'_>,
        now: u64,
        card: &Value,
    ) -> Result<Value, CoreError> {
        let mut evidence = self.describe(issuer, route, now)?;
        a2a::verify(
            card,
            &issuer.binding(route),
            route.algorithm,
            &decode_binary(&self.grant.public_key)?,
        )?;
        evidence["valid"] = json!(true);
        evidence["freshness"] = json!("unchecked");
        Ok(evidence)
    }
}

impl LocalCardKey {
    pub fn kid(&self) -> &str {
        &self.grant.kid
    }

    fn authorization_input(&self) -> Result<Vec<u8>, CoreError> {
        new_profile_signature_input(
            "JACS-LOCAL-KEY-GRANT-V1",
            GRANT,
            &json!({"grant":self.grant,"possession":self.possession,"ciphertextDigest":digest_bytes("JACS-LOCAL-CIPHERTEXT-V1", self.encrypted_key.as_bytes())}),
        )
    }

    fn verify_authorization(&self, issuer: CardIssuer<'_>) -> Result<(), CoreError> {
        verify_detached(
            issuer.algorithm,
            issuer.public_key,
            &self.authorization_input()?,
            &decode_binary(&self.authorization)?,
        )
    }

    /// Produce an owner-signed terminal record even if the old key expired
    /// or was issued while the owner clock was ahead.
    /// The owner store must keep the tombstone independently of this slot.
    pub fn retirement(
        &self,
        agent: &CoreAgent,
        uri: &str,
        algorithm: SigningAlgorithm,
        kid: &str,
        now: u64,
    ) -> Result<Value, CoreError> {
        // Retirement authenticates the entire original grant with the issuer.
        // No private protocol key or discontinued adapter is required.
        authorize(algorithm, AlgorithmUse::RetireScoped)?;
        let issuer = CardIssuer::from_agent(agent)?;
        self.grant.check_owner(issuer)?;
        if self.grant.card_uri != uri
            || self.grant.algorithm != algorithm
            || self.kid() != kid
            || now > MAX_TIME
        {
            return Err(CoreError::ScopeMismatch);
        }
        self.verify_authorization(issuer)?;
        let mut record = json!({"profile":GRANT,"kid":self.kid(),"cardUri":uri,
            "issuer":self.grant.root_key_id,"retiredAt":now,"algorithm":algorithm,
            "scope":"local_only","grantDigest":digest_bytes("JACS-LOCAL-GRANT-ID-V1", self.authorization.as_bytes())});
        let input = new_profile_signature_input("JACS-LOCAL-KEY-RETIREMENT-V1", GRANT, &record)?;
        record["signature"] = json!(encode_binary(&agent.sign_raw_bytes(&input)?));
        Ok(record)
    }
}
