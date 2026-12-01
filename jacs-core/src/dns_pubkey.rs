//! Pure-Rust, zero-I/O single-TXT DNSSEC inline public-key record format.
//!
//! Compact public keys — specifically FIPS 205 SLH-DSA cold identity roots
//! (`slh-dsa-sha2-128s`: 32 bytes; `slh-dsa-sha2-256s`: 64 bytes) and classical
//! `ed25519` (32 bytes) / `es256` (65 bytes) — fit directly inside a single
//! 255-octet RFC 1035 DNS TXT character-string:
//!
//! ```text
//! v=jacs2; id=<lowercase-uuid>; alg=<canonical-alg>; pk=<base64url-no-pad>[; gd=<64-hex-sha256>]
//! ```
//!
//! Large lattice public keys (`pq2025` / ML-DSA-87: 2,592 bytes) exceed the
//! 255-octet single character-string limit and must continue using the hash-pin
//! + HTTPS discovery record format instead.

use crate::CoreError;
use crate::identity;
use std::collections::BTreeSet;

/// RFC 1035 maximum length of a single DNS TXT character-string in octets.
pub const DNS_TXT_MAX_SINGLE_STRING_BYTES: usize = 255;

/// Wire version marker for single-TXT inline public-key records.
pub const DNS_PUBKEY_RECORD_VERSION: &str = "jacs2";

/// A validated inline public-key record suitable for a single DNSSEC TXT string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsInlinePublicKeyRecord {
    pub agent_id: String,
    pub algorithm: String,
    pub public_key: Vec<u8>,
    /// Optional SHA-256 hex digest pinning the immutable genesis `IdentityManifest`
    /// (prevents equivocation between distinct genesis manifests signed by the
    /// same cold root key). Even with a 64-byte `slh-dsa-sha2-256s` key + 64-hex
    /// `gd`, the full TXT record is 231 octets (<= 255).
    pub genesis_digest: Option<String>,
}

impl DnsInlinePublicKeyRecord {
    /// Encode this record into a canonical single-string DNS TXT value.
    ///
    /// Fails closed if the agent ID is not a canonical lowercase UUID, the
    /// algorithm/key pair is invalid (including weak Ed25519 points), the
    /// optional genesis digest is malformed, or the encoded record exceeds
    /// RFC 1035's 255-octet single character-string limit.
    pub fn encode_txt(&self) -> Result<String, CoreError> {
        validate_canonical_uuid(&self.agent_id)?;
        let canonical_alg = identity::canonical_algorithm(&self.algorithm)?;
        if canonical_alg != self.algorithm {
            return Err(CoreError::MalformedDocument(format!(
                "DNS inline public-key record requires canonical algorithm token '{canonical_alg}'"
            )));
        }
        // Validates exact key length and cryptographic key structure (e.g. non-weak Ed25519 point).
        identity::canonical_key_id(canonical_alg, &self.public_key)?;

        let pk_b64 = identity::encode_binary(&self.public_key);
        let encoded = match &self.genesis_digest {
            Some(gd) => {
                validate_canonical_sha256_hex(gd)?;
                format!(
                    "v={DNS_PUBKEY_RECORD_VERSION}; id={}; alg={canonical_alg}; pk={pk_b64}; gd={gd}",
                    self.agent_id
                )
            }
            None => format!(
                "v={DNS_PUBKEY_RECORD_VERSION}; id={}; alg={canonical_alg}; pk={pk_b64}",
                self.agent_id
            ),
        };
        if encoded.len() > DNS_TXT_MAX_SINGLE_STRING_BYTES {
            return Err(CoreError::MalformedDocument(format!(
                "Inline DNS TXT record for '{canonical_alg}' is {} bytes, exceeding RFC 1035 255-octet single-string limit (use a hash pointer + HTTPS discovery instead)",
                encoded.len()
            )));
        }
        Ok(encoded)
    }

    /// Strictly parse a single-string DNS TXT inline public-key record.
    ///
    /// Rejects records >255 octets, control characters, embedded quotes,
    /// duplicate or unknown fields, missing required fields, non-canonical
    /// algorithm aliases or base64url encodings, malformed `gd`, and
    /// invalid/weak key material.
    pub fn parse_txt(txt: &str) -> Result<Self, CoreError> {
        if txt.is_empty() || txt.len() > DNS_TXT_MAX_SINGLE_STRING_BYTES {
            return Err(CoreError::MalformedDocument(format!(
                "DNS inline public-key TXT must be 1..={DNS_TXT_MAX_SINGLE_STRING_BYTES} bytes"
            )));
        }
        if txt
            .bytes()
            .any(|b| b < 0x20 || b >= 0x7f || b == b'"' || b == b'\\')
        {
            return Err(CoreError::MalformedDocument(
                "DNS inline public-key TXT contains forbidden control or quote characters".into(),
            ));
        }

        let mut seen = BTreeSet::new();
        let mut version: Option<&str> = None;
        let mut agent_id: Option<&str> = None;
        let mut algorithm: Option<&str> = None;
        let mut pk_b64: Option<&str> = None;
        let mut genesis_digest: Option<&str> = None;

        for raw_part in txt.split(';') {
            let part = raw_part.trim();
            if part.is_empty() {
                return Err(CoreError::MalformedDocument(
                    "DNS inline public-key TXT contains empty segment".into(),
                ));
            }
            let (key, val) = part.split_once('=').ok_or_else(|| {
                CoreError::MalformedDocument(
                    "DNS inline public-key TXT field missing '=' separator".into(),
                )
            })?;
            let key = key.trim();
            let val = val.trim();
            if !seen.insert(key) {
                return Err(CoreError::MalformedDocument(format!(
                    "DNS inline public-key TXT contains duplicate field '{key}'"
                )));
            }
            match key {
                "v" => version = Some(val),
                "id" => agent_id = Some(val),
                "alg" => algorithm = Some(val),
                "pk" => pk_b64 = Some(val),
                "gd" => genesis_digest = Some(val),
                other => {
                    return Err(CoreError::MalformedDocument(format!(
                        "DNS inline public-key TXT contains unknown field '{other}'"
                    )));
                }
            }
        }

        if version != Some(DNS_PUBKEY_RECORD_VERSION) {
            return Err(CoreError::MalformedDocument(format!(
                "DNS inline public-key TXT requires v={DNS_PUBKEY_RECORD_VERSION}"
            )));
        }
        let agent_id = agent_id.ok_or_else(|| {
            CoreError::MalformedDocument("DNS inline public-key TXT missing 'id'".into())
        })?;
        validate_canonical_uuid(agent_id)?;

        let algorithm = algorithm.ok_or_else(|| {
            CoreError::MalformedDocument("DNS inline public-key TXT missing 'alg'".into())
        })?;
        let canonical_alg = identity::canonical_algorithm(algorithm)?;
        if canonical_alg != algorithm {
            return Err(CoreError::MalformedDocument(format!(
                "DNS inline public-key TXT must use canonical algorithm '{canonical_alg}'"
            )));
        }

        let pk_b64 = pk_b64.ok_or_else(|| {
            CoreError::MalformedDocument("DNS inline public-key TXT missing 'pk'".into())
        })?;
        let public_key = identity::decode_binary(pk_b64)?;
        // Validate exact key length & cryptographic validity (including weak-key rejection).
        identity::canonical_key_id(canonical_alg, &public_key)?;

        let genesis_digest = match genesis_digest {
            Some(gd) => {
                validate_canonical_sha256_hex(gd)?;
                Some(gd.to_string())
            }
            None => None,
        };

        Ok(Self {
            agent_id: agent_id.to_string(),
            algorithm: canonical_alg.to_string(),
            public_key,
            genesis_digest,
        })
    }

    /// Verify that this authenticated DNS record matches `expected_agent_id`
    /// and carries an independent `gd` genesis digest pin, returning an
    /// immutable [`crate::identity::IdentityAnchor`] that does not trust the
    /// candidate genesis manifest to supply its own digest.
    pub fn bootstrap_identity_anchor(
        &self,
        expected_agent_id: &str,
    ) -> Result<crate::identity::IdentityAnchor, CoreError> {
        if self.agent_id != expected_agent_id {
            return Err(CoreError::MalformedDocument(format!(
                "DNS inline public-key TXT id '{}' does not match requested identity '{}'",
                self.agent_id, expected_agent_id
            )));
        }
        let genesis_digest = self.genesis_digest.as_ref().ok_or_else(|| {
            CoreError::MalformedDocument(
                "DNS inline public-key TXT missing required 'gd' genesis digest pin for cold-root bootstrap"
                    .into(),
            )
        })?;
        Ok(crate::identity::IdentityAnchor::Portable {
            jacs_id: self.agent_id.clone(),
            genesis_manifest_digest: genesis_digest.clone(),
            genesis_root_canonical_key_id: self.canonical_key_id()?,
        })
    }

    /// Compute the TP-07 canonical key identifier for this DNS-published key.
    pub fn canonical_key_id(&self) -> Result<String, CoreError> {
        identity::canonical_key_id(&self.algorithm, &self.public_key)
    }

    /// Directly verify a detached signature (such as a root `IdentityManifest`
    /// signature) against the public key embedded in this DNS TXT record.
    pub fn verify_signature(&self, message: &[u8], signature: &[u8]) -> Result<(), CoreError> {
        identity::verify_signature(&self.algorithm, &self.public_key, message, signature)
    }
}

fn validate_canonical_uuid(value: &str) -> Result<(), CoreError> {
    let parsed = uuid::Uuid::parse_str(value).map_err(|_| {
        CoreError::MalformedDocument("DNS inline public-key TXT 'id' must be a valid UUID".into())
    })?;
    if parsed.hyphenated().to_string() != value {
        return Err(CoreError::MalformedDocument(
            "DNS inline public-key TXT 'id' must be canonical lowercase hyphenated UUID".into(),
        ));
    }
    Ok(())
}

fn validate_canonical_sha256_hex(value: &str) -> Result<(), CoreError> {
    let Some(hex_part) = value.strip_prefix("sha256:") else {
        return Err(CoreError::MalformedDocument(
            "DNS inline public-key TXT 'gd' must be 'sha256:' followed by 64 lowercase hex characters"
                .into(),
        ));
    };
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CoreError::MalformedDocument(
            "DNS inline public-key TXT 'gd' must be 'sha256:' followed by 64 lowercase hex characters"
                .into(),
        ));
    }
    Ok(())
}
