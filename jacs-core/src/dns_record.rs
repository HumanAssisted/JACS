//! The DNS TXT record that connects a domain to the public key of an agent.
//!
//! ```text
//! name:  _v1.agent.jacs.<domain>
//! value: v=jacs; jacs_agent_id=<uuid>; alg=SHA-256; enc=base64; jac_public_key_hash=<digest>
//! ```
//!
//! The digest is the SHA-256 of the raw public key bytes. It is neither a hash of PEM
//! text nor the `publicKeyHash` of signatures and key documents. This module only
//! builds the text; the owner of the domain publishes it.
//! [`crate::dns_pubkey`] is another record, which holds a compact public key itself.

use crate::{CoreError, SigningAlgorithm, identity};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

/// Name and bare value of a TXT record, as the form of a DNS provider asks for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentDnsRecord {
    /// `_v1.agent.jacs.<domain>`, without a final dot.
    pub name: String,
    /// The TXT value, without quotation marks.
    pub value: String,
}

/// Build the record for the current public key of an agent.
///
/// `public_key` is the raw key of `algorithm`. PEM text and other encodings are
/// refused, because verifiers compare the digest of the raw key.
pub fn agent_dns_record(
    domain: &str,
    agent_id: &str,
    algorithm: SigningAlgorithm,
    public_key: &[u8],
) -> Result<AgentDnsRecord, CoreError> {
    let name = record_name(domain)?;
    identity::validate_canonical_uuid(
        agent_id,
        "agent ID must be a UUID",
        "agent ID is not lowercase hyphenated text",
    )?;
    identity::canonical_key_id(algorithm.as_str(), public_key)?;
    let digest = STANDARD.encode(Sha256::digest(public_key));
    Ok(AgentDnsRecord {
        name,
        value: format!(
            "v=jacs; jacs_agent_id={agent_id}; alg=SHA-256; enc=base64; jac_public_key_hash={digest}"
        ),
    })
}

/// The record name for a bare DNS hostname, with the domain checks of
/// `validate_agent_domain` in the native crate.
fn record_name(domain: &str) -> Result<String, CoreError> {
    const MAX_NAME_BYTES: usize = 253;
    const MAX_LABEL_BYTES: usize = 63;

    let domain = domain.strip_suffix('.').unwrap_or(domain);
    let name = format!("_v1.agent.jacs.{domain}");
    let hostname = domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_BYTES
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    });
    if !hostname || domain.parse::<std::net::IpAddr>().is_ok() || name.len() > MAX_NAME_BYTES {
        return Err(CoreError::MalformedDocument(
            "domain must be a bare DNS name such as agent.example.com".into(),
        ));
    }
    Ok(name)
}
