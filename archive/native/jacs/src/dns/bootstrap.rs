use crate::config::{NetworkCapability, ensure_network_access};
use crate::crypt::hash::{hash_bytes_raw, hash_public_key};
use crate::error::JacsError;
use crate::key_resolution::{decode_key_representation, raw_key_from_bytes};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use p256::pkcs8::{der::Decode as _, spki::SubjectPublicKeyInfoRef};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRecord {
    pub owner: String,
    pub ttl: u32,
    pub txt: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Provider {
    Plain,
    Aws,
    Azure,
    Cloudflare,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DigestEncoding {
    Base64,
    Hex,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentTxtFields {
    pub v: String,
    pub jacs_agent_id: String,
    pub alg: String,
    pub enc: DigestEncoding,
    pub digest: String,
    /// Optional HTTPS discovery location. Fetch policy still restricts origins and addresses.
    pub uri: Option<String>,
}

/// The raw key in `public_key`, which holds that key, its SPKI DER or its PEM text.
/// PEM text and SPKI without a key that JACS supports are an error, because the digest
/// of the text or the DER is never the digest of the key. Any other bytes stay as they are.
/// Skip a DER tag+length header at `pos` when it matches `expected_tag`, returning
/// the offset of the element's content bytes.
fn der_content_offset(bytes: &[u8], pos: usize, expected_tag: u8) -> Option<usize> {
    if *bytes.get(pos)? != expected_tag {
        return None;
    }
    let len_byte = *bytes.get(pos + 1)?;
    if len_byte < 0x80 {
        Some(pos + 2)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if !(1..=4).contains(&count) || bytes.len() < pos + 2 + count {
            return None;
        }
        Some(pos + 2 + count)
    }
}

/// True when `bytes` begins with the X.509 `SubjectPublicKeyInfo` ASN.1 prefix
/// (`SEQUENCE { SEQUENCE { OID ... }, ... }`), including truncated SPKI DER that
/// fails full DER parsing.
fn looks_like_spki_der(bytes: &[u8]) -> bool {
    let Some(alg_seq) = der_content_offset(bytes, 0, 0x30) else {
        return false;
    };
    let Some(oid_tag) = der_content_offset(bytes, alg_seq, 0x30) else {
        return false;
    };
    bytes.get(oid_tag) == Some(&0x06)
}

fn raw_public_key(public_key: &[u8]) -> Result<Cow<'_, [u8]>, JacsError> {
    // Every algorithm has its own key length, so at most one of them fits.
    const ALGORITHMS: [&str; 4] = [
        "pq2025",
        "mldsa87-ecdsa-p384-sha512",
        "ring-Ed25519",
        "es256",
    ];
    let unusable = |form: &str| {
        JacsError::CryptoError(format!(
            "The {form} holds no public key that JACS supports (pq2025, \
             mldsa87-ecdsa-p384-sha512, Ed25519 or ES256)"
        ))
    };
    // This also reads files that start with a byte order mark, as some editors write them.
    let (text, _, _) = encoding_rs::UTF_8.decode(public_key);
    if let Some(start) = text.find("-----BEGIN") {
        return ALGORITHMS
            .into_iter()
            .find_map(|algorithm| decode_key_representation(&text[start..], algorithm).ok())
            .map(Cow::Owned)
            .ok_or_else(|| unusable("PEM text"));
    }
    // Reject truncated or malformed SPKI DER BEFORE raw-length decoding so a PQ SPKI
    // truncated to 2,592 bytes (the raw ML-DSA-87 key length) cannot be misread as raw.
    if looks_like_spki_der(public_key) && SubjectPublicKeyInfoRef::from_der(public_key).is_err() {
        return Err(unusable("SPKI"));
    }
    let raw = ALGORITHMS
        .into_iter()
        .find_map(|algorithm| raw_key_from_bytes(public_key, algorithm).ok());
    match raw {
        Some(raw) => Ok(Cow::Owned(raw)),
        None if SubjectPublicKeyInfoRef::from_der(public_key).is_ok()
            || looks_like_spki_der(public_key) =>
        {
            Err(unusable("SPKI"))
        }
        None => Ok(Cow::Borrowed(public_key)),
    }
}

/// Fallible SHA-256 digest of a public key for a DNS record (raw key bytes).
///
/// `pubkey` is the raw key, its PEM text, or its SPKI DER; all produce the same
/// digest. PEM text or SPKI (including truncated SPKI DER) without a key that
/// JACS supports returns an error.
pub fn try_pubkey_digest_sha256_bytes(pubkey: &[u8]) -> Result<[u8; 32], JacsError> {
    Ok(hash_bytes_raw(&raw_public_key(pubkey)?))
}

/// [`try_pubkey_digest_sha256_bytes`] as base64, for a record with `enc=base64`.
pub fn try_pubkey_digest_b64(pubkey: &[u8]) -> Result<String, JacsError> {
    try_pubkey_digest_sha256_bytes(pubkey).map(|digest| B64.encode(digest))
}

/// [`try_pubkey_digest_sha256_bytes`] as hex, for a record with `enc=hex`.
pub fn try_pubkey_digest_hex(pubkey: &[u8]) -> Result<String, JacsError> {
    try_pubkey_digest_sha256_bytes(pubkey).map(hex::encode)
}

/// The SHA-256 that a DNS record holds, preserving the `0.17.0` infallible
/// signature for downstream crates. Valid PEM and SPKI inputs are unwrapped to
/// their raw key bytes; prefer [`try_pubkey_digest_sha256_bytes`] or
/// [`build_agent_dns_record`] for new callers.
pub fn pubkey_digest_sha256_bytes(pubkey: &[u8]) -> [u8; 32] {
    match raw_public_key(pubkey) {
        Ok(raw) => hash_bytes_raw(&raw),
        Err(_) => hash_bytes_raw(pubkey),
    }
}

/// [`pubkey_digest_sha256_bytes`] as base64, preserving `0.17.0` compatibility.
pub fn pubkey_digest_b64(pubkey: &[u8]) -> String {
    B64.encode(pubkey_digest_sha256_bytes(pubkey))
}

/// [`pubkey_digest_sha256_bytes`] as hex, preserving `0.17.0` compatibility.
pub fn pubkey_digest_hex(pubkey: &[u8]) -> String {
    hex::encode(pubkey_digest_sha256_bytes(pubkey))
}

pub fn build_agent_dns_txt(agent_id: &str, digest: &str, enc: DigestEncoding) -> String {
    let enc_str = match enc {
        DigestEncoding::Base64 => "base64",
        DigestEncoding::Hex => "hex",
    };
    format!(
        "v=jacs; jacs_agent_id={}; alg=SHA-256; enc={}; jac_public_key_hash={}",
        agent_id, enc_str, digest
    )
}

pub fn build_agent_dns_txt_with_uri(
    agent_id: &str,
    digest: &str,
    enc: DigestEncoding,
    uri: Option<&str>,
) -> Result<String, JacsError> {
    let mut record = build_agent_dns_txt(agent_id, digest, enc);
    if let Some(uri) = uri {
        record.push_str("; uri=");
        record.push_str(uri);
    }
    parse_agent_txt(&record)?;
    Ok(record)
}

pub fn parse_agent_txt(txt: &str) -> Result<AgentTxtFields, JacsError> {
    let invalid = |reason: &str| JacsError::DnsRecordInvalid {
        domain: String::new(),
        reason: reason.to_string(),
    };
    if txt.len() > 4096 || txt.chars().any(char::is_control) {
        return Err(invalid("Invalid TXT record length or control character"));
    }
    let parts: Vec<&str> = txt.split(';').map(|s| s.trim()).collect();
    let mut map = std::collections::HashMap::new();
    for p in parts {
        if p.is_empty() {
            continue;
        }
        let (k, value) = p
            .split_once('=')
            .ok_or_else(|| invalid("Malformed TXT field"))?;
        if k.trim().is_empty() || value.trim().is_empty() {
            return Err(invalid("Empty TXT field name or value"));
        }
        if map
            .insert(k.trim().to_string(), value.trim().to_string())
            .is_some()
        {
            return Err(JacsError::DnsRecordInvalid {
                domain: String::new(),
                reason: format!("Duplicate {} field in TXT record", k.trim()),
            });
        }
    }
    let missing = |field: &str| JacsError::DnsRecordInvalid {
        domain: String::new(),
        reason: format!("Missing {} field in TXT record", field),
    };
    let v = map.get("v").cloned().ok_or_else(|| missing("v"))?;
    let jacs_agent_id = map
        .get("jacs_agent_id")
        .cloned()
        .ok_or_else(|| missing("jacs_agent_id"))?;
    let alg = map.get("alg").cloned().ok_or_else(|| missing("alg"))?;
    if v != "jacs" || alg != "SHA-256" {
        return Err(invalid("TXT record requires v=jacs and alg=SHA-256"));
    }
    if jacs_agent_id.len() > 256 || jacs_agent_id.chars().any(char::is_whitespace) {
        return Err(invalid("Invalid jacs_agent_id"));
    }
    let enc_val = map.get("enc").cloned().ok_or_else(|| missing("enc"))?;
    let enc = match enc_val.as_str() {
        "base64" => DigestEncoding::Base64,
        "hex" => DigestEncoding::Hex,
        _ => {
            return Err(JacsError::DnsRecordInvalid {
                domain: String::new(),
                reason: format!("Unsupported encoding: {}", enc_val),
            });
        }
    };
    let digest = map
        .get("jac_public_key_hash")
        .cloned()
        .ok_or_else(|| missing("jac_public_key_hash"))?;
    decode_dns_digest(&digest, &enc)?;
    let uri = map.get("uri").cloned();
    if let Some(uri) = uri.as_deref() {
        let parsed = url::Url::parse(uri).map_err(|_| invalid("Invalid DNS key URI"))?;
        if uri.len() > 2048
            || uri.chars().any(char::is_whitespace)
            || parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(invalid(
                "DNS key URI must be HTTPS without credentials or fragment",
            ));
        }
    }
    Ok(AgentTxtFields {
        v,
        jacs_agent_id,
        alg,
        enc,
        digest,
        uri,
    })
}

fn decode_dns_digest(digest: &str, encoding: &DigestEncoding) -> Result<[u8; 32], JacsError> {
    let invalid = || JacsError::DnsRecordInvalid {
        domain: String::new(),
        reason: "DNS fingerprint must encode exactly 32 SHA-256 bytes".to_string(),
    };
    let bytes = match encoding {
        DigestEncoding::Base64 => {
            let bytes = B64.decode(digest).map_err(|_| invalid())?;
            if B64.encode(&bytes) != digest {
                return Err(invalid());
            }
            bytes
        }
        DigestEncoding::Hex => hex::decode(digest).map_err(|_| invalid())?,
    };
    bytes.try_into().map_err(|_| invalid())
}

/// Whether a record holds the digest of `key`: the raw public key, its PEM text or its
/// SPKI DER. No record matches PEM text or SPKI without a key that JACS supports.
pub fn record_matches_public_key(fields: &AgentTxtFields, key: &[u8]) -> bool {
    fields.v == "jacs"
        && fields.alg == "SHA-256"
        && match (
            decode_dns_digest(&fields.digest, &fields.enc),
            try_pubkey_digest_sha256_bytes(key),
        ) {
            (Ok(published), Ok(expected)) => published == expected,
            _ => false,
        }
}

fn is_jacs_record(record: &str) -> bool {
    record
        .split(';')
        .next()
        .is_some_and(|tag| tag.trim() == "v=jacs")
}

fn is_jacs_v2_record(record: &str) -> bool {
    record
        .split(';')
        .next()
        .is_some_and(|tag| tag.trim() == "v=jacs2")
}

fn is_any_jacs_txt_record(record: &str) -> bool {
    is_jacs_record(record) || is_jacs_v2_record(record)
}

/// Select `v=jacs2` inline cold-root public-key records matching `agent_id`
/// from an authenticated DNSSEC TXT RRset. Distinct from `v=jacs` operational
/// key fingerprint/URI records.
pub fn select_inline_root_txt_records(
    records: &[String],
    domain: &str,
    agent_id: &str,
) -> Result<Vec<jacs_core::dns_pubkey::DnsInlinePublicKeyRecord>, JacsError> {
    let mut selected = Vec::new();
    for record in records.iter().filter(|r| is_jacs_v2_record(r)) {
        let claims_agent = record.split(';').any(|part| {
            part.split_once('=')
                .is_some_and(|(name, value)| name.trim() == "id" && value.trim() == agent_id)
        });
        if claims_agent {
            let parsed = jacs_core::dns_pubkey::DnsInlinePublicKeyRecord::parse_txt(record)
                .map_err(|err| JacsError::DnsRecordInvalid {
                    domain: domain.to_string(),
                    reason: format!("Invalid v=jacs2 inline public-key TXT record: {err}"),
                })?;
            selected.push(parsed);
        }
    }
    if selected.is_empty() {
        return Err(JacsError::DnsRecordMissing {
            domain: domain.to_string(),
        });
    }
    Ok(selected)
}

/// Select one agent's complete rotation set; unrelated agents do not create ambiguity.
pub fn select_agent_txt_records(
    records: &[String],
    domain: &str,
    agent_id: &str,
) -> Result<Vec<AgentTxtFields>, JacsError> {
    let mut selected = Vec::new();
    for record in records.iter().filter(|r| is_jacs_record(r)) {
        // Unrelated publishers sharing an owner must not block this identity.
        // Parse every record claiming the requested ID in full, including duplicate
        // ID tags, so malformed or contradictory evidence cannot be skipped.
        let claims_agent = record.split(';').any(|part| {
            part.split_once('=').is_some_and(|(name, value)| {
                name.trim() == "jacs_agent_id" && value.trim() == agent_id
            })
        });
        if claims_agent {
            selected.push(parse_agent_txt(record)?);
        }
    }
    if selected.is_empty() {
        return Err(JacsError::DnsRecordMissing {
            domain: domain.to_string(),
        });
    }
    // A single content address must not send different clients to different locations.
    for (index, record) in selected.iter().enumerate() {
        let digest = decode_dns_digest(&record.digest, &record.enc)?;
        if selected[..index].iter().any(|other| {
            decode_dns_digest(&other.digest, &other.enc).ok() == Some(digest)
                && other.uri != record.uri
        }) {
            return Err(JacsError::DnsRecordInvalid {
                domain: domain.to_string(),
                reason: "Conflicting DNS key URIs for the same agent and fingerprint".into(),
            });
        }
    }
    Ok(selected)
}

/// The record of `agent_id` for `key`: the raw public key, its PEM text or its SPKI DER.
/// One broken record of that agent refuses the whole set.
pub fn match_agent_txt_record(
    records: &[String],
    domain: &str,
    agent_id: &str,
    key: &[u8],
) -> Result<AgentTxtFields, JacsError> {
    select_agent_txt_records(records, domain, agent_id)?
        .into_iter()
        .find(|record| record_matches_public_key(record, key))
        .ok_or_else(|| JacsError::DnsRecordInvalid {
            domain: domain.into(),
            reason: "DNS fingerprint does not match candidate public key".into(),
        })
}

pub fn record_owner(domain: &str) -> String {
    format!("_v1.agent.jacs.{}.", domain.trim_end_matches('.'))
}

/// Existing configuration accepts service origins and local development hosts.
/// Emit only a DNS hostname usable for HTTPS discovery. Keep local/HTTP origins
/// working without a discovery hint, and never rewrite the configured origin.
pub(crate) fn signing_agent_domain(configured: &str) -> Result<Option<String>, JacsError> {
    let invalid = || {
        JacsError::ValidationError(
            "Agent discovery domain requires a bare hostname or HTTP(S) origin".into(),
        )
    };
    if configured
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
        || configured.contains('\\')
    {
        return Err(invalid());
    }
    let has_http_scheme = configured
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || configured
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
    let domain = if has_http_scheme {
        let origin = url::Url::parse(configured).map_err(|_| invalid())?;
        if !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || origin.path() != "/"
        {
            return Err(invalid());
        }
        let host = origin.host_str().ok_or_else(invalid)?;
        if matches!(origin.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))) {
            return Ok(None);
        }
        validate_agent_domain(host)?;
        if origin.scheme() == "http" {
            return Ok(None);
        }
        host.to_string()
    } else {
        // Preserve valid bare IP dev configuration without advertising it as DNS.
        let address = configured
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(configured);
        if address.parse::<std::net::IpAddr>().is_ok() {
            return Ok(None);
        }
        configured.to_string()
    };
    validate_agent_domain(&domain)?;
    let bare = domain.trim_end_matches('.').to_ascii_lowercase();
    if !bare.contains('.') || bare.ends_with(".localhost") || bare.ends_with(".local") {
        return Ok(None);
    }
    Ok(Some(domain))
}

/// Validate a bare DNS domain hint, without performing I/O or granting trust.
pub fn validate_agent_domain(domain: &str) -> Result<(), JacsError> {
    let bare = domain.strip_suffix('.').unwrap_or(domain);
    if bare.is_empty()
        || bare.parse::<std::net::IpAddr>().is_ok()
        || bare.split('.').any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err(JacsError::DnsRecordInvalid {
            domain: domain.into(),
            reason: "the agent domain must be a bare DNS hostname such as agent.example.com, \
                     without scheme, port or path, and in its xn-- form if it is international"
                .into(),
        });
    }
    validate_dns_owner(&record_owner(domain))
}

/// Reject DNS owner names that exceed RFC 1035 limits before they reach the
/// resolver. Defense-in-depth for RUSTSEC-2026-0119 (hickory-proto O(n²) name
/// compression in BinEncoder): bounding the encoder input also bounds the
/// worst-case CPU cost. The real fix is hickory-resolver 0.26 (separate PR).
fn validate_dns_owner(owner: &str) -> Result<(), JacsError> {
    // RFC 1035: full domain name <= 255 octets on the wire (253 in
    // dotted-string form before the implicit trailing dot).
    const MAX_DOMAIN_BYTES: usize = 253;
    const MAX_LABEL_BYTES: usize = 63;

    let trimmed = owner.trim_end_matches('.');
    if trimmed.len() > MAX_DOMAIN_BYTES {
        return Err(JacsError::DnsRecordInvalid {
            domain: owner.to_string(),
            reason: format!(
                "Domain exceeds {} bytes (RFC 1035 limit; rejected to bound encoder cost)",
                MAX_DOMAIN_BYTES
            ),
        });
    }
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(JacsError::DnsRecordInvalid {
                domain: owner.to_string(),
                reason: "Empty DNS label".to_string(),
            });
        }
        if label.len() > MAX_LABEL_BYTES {
            return Err(JacsError::DnsRecordInvalid {
                domain: owner.to_string(),
                reason: format!(
                    "DNS label exceeds {} bytes (RFC 1035 limit)",
                    MAX_LABEL_BYTES
                ),
            });
        }
    }
    Ok(())
}

/// The DNS name in the configured domain of an agent, which may also be an HTTP(S) origin.
/// `None` if it holds none, as with an IP address or a URL carrying userinfo, query,
/// fragment, or a non-root path.
pub fn configured_dns_domain(configured: &str) -> Option<String> {
    let trimmed = configured.trim();
    let has_http_scheme = trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
    let host = if has_http_scheme {
        let parsed = url::Url::parse(trimmed).ok()?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !matches!(parsed.path(), "" | "/")
        {
            return None;
        }
        parsed.host_str()?.to_string()
    } else {
        trimmed.to_string()
    };
    validate_agent_domain(&host).is_ok().then_some(host)
}

/// The record that the owner of `domain` publishes for an agent. An error if verifiers
/// would not accept it: `domain` must be a bare DNS hostname, with or without a final
/// dot, and `public_key` a key as [`try_pubkey_digest_sha256_bytes`] takes it.
pub fn build_agent_dns_record(
    domain: &str,
    ttl: u32,
    agent_id: &str,
    public_key: &[u8],
    enc: DigestEncoding,
) -> Result<DnsRecord, JacsError> {
    validate_agent_domain(domain)?;
    let digest = match enc {
        DigestEncoding::Base64 => try_pubkey_digest_b64(public_key)?,
        DigestEncoding::Hex => try_pubkey_digest_hex(public_key)?,
    };
    let record = build_dns_record(domain, ttl, agent_id, &digest, enc);
    let fields = parse_agent_txt(&record.txt)?;
    if fields.jacs_agent_id != agent_id || fields.uri.is_some() {
        return Err(JacsError::DnsRecordInvalid {
            domain: domain.into(),
            reason: "Invalid agent ID".into(),
        });
    }
    Ok(record)
}

/// Name and value of a record without checks. [`build_agent_dns_record`] checks them.
pub fn build_dns_record(
    domain: &str,
    ttl: u32,
    agent_id: &str,
    digest: &str,
    enc: DigestEncoding,
) -> DnsRecord {
    let owner = record_owner(domain);
    let txt = build_agent_dns_txt(agent_id, digest, enc);
    DnsRecord { owner, ttl, txt }
}

/// Split a TXT value into RFC 1035 character-strings of at most 255 octets each,
/// escaping embedded backslashes and double quotes so every chunk stays within
/// the 255-octet wire limit.
fn split_txt_chunks(txt: &str) -> Vec<String> {
    if txt.is_empty() {
        return vec![String::new()];
    }
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < txt.len() {
        let mut end = (start + 255).min(txt.len());
        while end > start && !txt.is_char_boundary(end) {
            end -= 1;
        }
        chunks.push(txt[start..end].replace('\\', "\\\\").replace('"', "\\\""));
        start = end;
    }
    chunks
}

pub fn emit_plain_bind(rr: &DnsRecord) -> String {
    format!(
        "{} {} IN TXT {}",
        rr.owner,
        rr.ttl,
        quoted_txt_chunks(&rr.txt)
    )
}

/// The name and the bare value on their own lines, for the form of a DNS provider.
pub fn emit_provider_form(rr: &DnsRecord) -> String {
    format!(
        "In the form of a DNS provider, enter:\n\
         Name:  {name}\n\
         Type:  TXT\n\
         Value: {value}\n\
         If the form adds the domain of the zone to the name itself, leave that part out.",
        name = rr.owner.trim_end_matches('.'),
        value = rr.txt
    )
}

/// Name, without the final dot, and bare value of a line from [`emit_plain_bind`].
/// Both are empty for other text.
pub(crate) fn split_plain_bind(line: &str) -> (String, String) {
    let Some((head, chunks)) = line.split_once(" IN TXT ") else {
        return Default::default();
    };
    let name = head.split(' ').next().unwrap_or_default();
    let mut value = String::new();
    let mut in_chunk = false;
    let mut chars = chunks.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => in_chunk = !in_chunk,
            // Only a chunk has escaped characters.
            '\\' if in_chunk => value.extend(chars.next()),
            c if in_chunk => value.push(c),
            _ => {}
        }
    }
    (name.trim_end_matches('.').to_string(), value)
}

/// The chunks of a TXT value as quoted strings on one line, which is how zone files,
/// Route 53, Cloud DNS and Cloudflare write them.
fn quoted_txt_chunks(txt: &str) -> String {
    split_txt_chunks(txt)
        .into_iter()
        .map(|chunk| format!("\"{chunk}\""))
        .collect::<Vec<_>>()
        .join(" ")
}

fn json_string(text: &str) -> String {
    serde_json::Value::from(text).to_string()
}

/// `text` as one argument of a POSIX shell, which reads nothing in it.
fn shell_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// `text` as it is if a shell has nothing to read in it, otherwise quoted.
fn shell_word(text: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "._-/:".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        text.to_string()
    } else {
        shell_quoted(text)
    }
}

/// Whether `text` is one shell variable, `$ZONE_ID` or `${ZONE_ID}`, which the reader of
/// a command sets.
fn is_shell_variable(text: &str) -> bool {
    text.strip_prefix('$').is_some_and(|name| {
        let braced = name
            .strip_prefix('{')
            .and_then(|name| name.strip_suffix('}'));
        let name = braced.unwrap_or(name);
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// [`shell_word`] for an argument that may also be a shell variable, quoted
/// against POSIX word splitting and globbing.
fn shell_arg_or_variable(text: &str) -> String {
    if is_shell_variable(text) {
        format!("\"{text}\"")
    } else {
        shell_word(text)
    }
}

/// [`shell_word`] for a fragment placed inside an already double-quoted string.
fn shell_word_or_variable(text: &str) -> String {
    if is_shell_variable(text) {
        text.to_string()
    } else {
        shell_word(text)
    }
}

pub fn emit_route53_change_batch(rr: &DnsRecord) -> String {
    // Route53 TXT values represent multiple RFC 1035 character-strings as
    // space-separated quoted strings inside a single JSON string value.
    format!(
        r#"{{
  "Comment": "UPSERT JACS agent TXT",
  "Changes": [{{
    "Action": "UPSERT",
    "ResourceRecordSet": {{
      "Name": {},
      "Type": "TXT",
      "TTL": {},
      "ResourceRecords": [{{ "Value": {} }}]
    }}
  }}]
}}"#,
        json_string(&rr.owner),
        rr.ttl,
        json_string(&quoted_txt_chunks(&rr.txt))
    )
}

/// Commands for a POSIX shell. `zone` is a name or a shell variable such as `$ZONE`.
pub fn emit_gcloud_dns(rr: &DnsRecord, zone: &str) -> String {
    format!(
        "gcloud dns record-sets transaction start --zone {zone}\n\
gcloud dns record-sets transaction add --zone {zone} \\\n  --name {owner} --ttl {ttl} --type TXT \\\n  {txt}\n\
gcloud dns record-sets transaction execute --zone {zone}",
        zone = shell_arg_or_variable(zone),
        owner = shell_word(&rr.owner),
        ttl = rr.ttl,
        txt = shell_quoted(&quoted_txt_chunks(&rr.txt))
    )
}

/// Commands for a POSIX shell. `resource_group`, `dns_zone` and `short_name` are names or
/// shell variables such as `$RESOURCE_GROUP`. A final dot of the zone is left out,
/// because Azure has none in the name of a zone.
pub fn emit_azure_cli(
    rr: &DnsRecord,
    resource_group: &str,
    dns_zone: &str,
    short_name: &str,
) -> String {
    // Double quotes also work in the Windows shells, so keep them while they are enough.
    let txt = if rr.txt.contains(['"', '$', '`', '\\', '!']) {
        shell_quoted(&rr.txt)
    } else {
        format!("\"{}\"", rr.txt)
    };
    format!(
        "az network dns record-set txt create -g {rg} -z {zone} -n {short} --ttl {ttl}\n\
az network dns record-set txt add-record -g {rg} -z {zone} -n {short} \\\n  --value {txt}",
        rg = shell_arg_or_variable(resource_group),
        zone = shell_arg_or_variable(dns_zone.trim_end_matches('.')),
        short = shell_arg_or_variable(short_name),
        ttl = rr.ttl,
    )
}

/// A command for a POSIX shell. `zone_id_hint` is an ID or a shell variable such as
/// `$ZONE_ID`.
pub fn emit_cloudflare_curl(rr: &DnsRecord, zone_id_hint: &str) -> String {
    let zone_id = shell_word_or_variable(zone_id_hint);
    // The URL is in double quotes. A quoted ID ends them and starts them again.
    let zone_id = if zone_id.starts_with('\'') {
        format!("\"{zone_id}\"")
    } else {
        zone_id
    };
    let data = format!(
        "{{\n    \"type\":\"TXT\",\n    \"name\":{name},\n    \"content\":{content},\n    \"ttl\":{ttl},\n    \"proxied\":false\n  }}",
        name = json_string(rr.owner.trim_end_matches('.')),
        content = json_string(&quoted_txt_chunks(&rr.txt)),
        ttl = rr.ttl
    );
    format!(
        "curl -X POST \"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records\" \\\n  -H \"Authorization: Bearer ${{API_TOKEN}}\" -H \"Content-Type: application/json\" \\\n  --data {data}",
        data = shell_quoted(&data)
    )
}

/// Find the unique JACS-formatted TXT record from individual TXT record strings.
///
/// DNS lookups may return multiple TXT records (SPF, DKIM, DMARC, etc.) at the same
/// domain name. This function filters for the record starting with `v=jacs` and ignores
/// all others, preventing non-JACS records from corrupting the parsed result.
///
/// Returns `Err(JacsError::DnsRecordInvalid)` if no JACS record is found.
pub fn find_jacs_txt_record(records: Vec<String>, domain: &str) -> Result<String, JacsError> {
    let mut selected = None;
    for record in records {
        if is_jacs_record(&record) {
            if selected.is_some() {
                return Err(JacsError::DnsRecordInvalid {
                    domain: domain.to_string(),
                    reason: "Multiple JACS TXT records are ambiguous".to_string(),
                });
            }
            selected = Some(record);
        }
    }
    selected.ok_or_else(|| JacsError::DnsRecordInvalid {
        domain: domain.to_string(),
        reason: "No v=jacs TXT record found at this domain".to_string(),
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn run_dns_future<F, T>(future: F) -> Result<T, String>
where
    F: std::future::Future<Output = T> + Send,
    T: Send,
{
    let run = move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("Tokio runtime init failed: {e}"))?;
        Ok(runtime.block_on(future))
    };

    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|scope| {
            scope
                .spawn(run)
                .join()
                .map_err(|_| "DNS runtime thread panicked".to_string())?
        })
    } else {
        run()
    }
}

pub fn resolve_txt_dnssec(owner: &str) -> Result<String, JacsError> {
    resolve_txt(owner, true)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_txt_insecure(owner: &str) -> Result<String, JacsError> {
    resolve_txt(owner, false)
}

fn resolver_from_config(
    config: hickory_resolver::config::ResolverConfig,
    mut options: hickory_resolver::config::ResolverOpts,
    require_secure: bool,
    owner: &str,
) -> Result<hickory_resolver::TokioResolver, JacsError> {
    use hickory_resolver::Resolver;
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    if config.name_servers().is_empty() {
        return Err(JacsError::DnsLookupFailed {
            domain: owner.to_string(),
            reason: "DNS resolver configuration contains no name servers".to_string(),
        });
    }
    options.validate = require_secure;
    Resolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(options)
        .build()
        .map_err(|error| JacsError::DnsLookupFailed {
            domain: owner.to_string(),
            reason: format!("Resolver init failed: {error}"),
        })
}

fn resolve_txt(owner: &str, require_secure: bool) -> Result<String, JacsError> {
    find_jacs_txt_record(resolve_txt_records(owner, require_secure)?, owner)
}

pub fn resolve_agent_txt_records(
    domain: &str,
    agent_id: &str,
    require_secure: bool,
) -> Result<Vec<AgentTxtFields>, JacsError> {
    validate_agent_domain(domain)?;
    let owner = record_owner(domain);
    select_agent_txt_records(
        &resolve_txt_records(&owner, require_secure)?,
        domain,
        agent_id,
    )
}

pub fn resolve_txt_records(owner: &str, require_secure: bool) -> Result<Vec<String>, JacsError> {
    validate_dns_owner(owner)?;
    ensure_network_access(NetworkCapability::DnsLookup)?;
    let (config, options) = hickory_resolver::system_conf::read_system_conf().map_err(|error| {
        JacsError::DnsLookupFailed {
            domain: owner.to_string(),
            reason: format!("System resolver configuration failed: {error}"),
        }
    })?;
    let resolver = resolver_from_config(config, options, require_secure, owner)?;
    let resp = run_dns_future(resolver.txt_lookup(owner))
        .map_err(|e| JacsError::DnsLookupFailed {
            domain: owner.to_string(),
            reason: e,
        })?
        .map_err(|e| JacsError::DnsLookupFailed {
            domain: owner.to_string(),
            reason: format!("DNS lookup failed: {e}"),
        })?;
    txt_records_from_answers(resp.answers(), owner, require_secure)
}

#[cfg(test)]
fn txt_from_answers(
    answers: &[hickory_resolver::proto::rr::Record],
    owner: &str,
    require_secure: bool,
) -> Result<String, JacsError> {
    find_jacs_txt_record(
        txt_records_from_answers(answers, owner, require_secure)?,
        owner,
    )
}

fn txt_records_from_answers(
    answers: &[hickory_resolver::proto::rr::Record],
    owner: &str,
    require_secure: bool,
) -> Result<Vec<String>, JacsError> {
    let mut records = Vec::new();
    for rr in answers {
        let hickory_resolver::proto::rr::RData::TXT(txt) = &rr.data else {
            continue;
        };
        if require_secure && !rr.proof.is_secure() {
            tracing::warn!(event = "dnssec_proof_rejected", domain = owner, proof = ?rr.proof,
                "DNS TXT answer lacks a Secure DNSSEC proof");
            return Err(JacsError::DnsRecordInvalid {
                domain: owner.to_string(),
                reason: "DNS TXT answer requires a Secure DNSSEC proof".to_string(),
            });
        }
        let mut record = String::new();
        for part in txt.txt_data.iter() {
            record.push_str(&String::from_utf8(part.to_vec()).map_err(|e| {
                JacsError::DnsRecordInvalid {
                    domain: owner.to_string(),
                    reason: format!("UTF-8 decode failed: {e}"),
                }
            })?);
        }
        records.push(record);
    }
    Ok(records)
}

/// Check a public key against the DNS record of the agent, or against a fingerprint
/// that came with its document.
///
/// `agent_public_key` is the raw key, its PEM text or its SPKI DER. The last two are
/// decoded first, because the record holds the digest of the raw key; without a key that
/// JACS supports they are an error. `embedded_fingerprint` is that digest in base64 or
/// hex, or the older `publicKeyHash`. It counts without a domain, and without
/// `strict_dns` also when the lookup finds no record.
pub fn verify_pubkey_via_dns_or_embedded(
    agent_public_key: &[u8],
    agent_id: &str,
    jacs_agent_domain: Option<&str>,
    embedded_fingerprint: Option<&str>,
    strict_dns: bool,
) -> Result<(), JacsError> {
    verify_pubkey_via_records_or_embedded(
        agent_public_key,
        agent_id,
        jacs_agent_domain,
        embedded_fingerprint,
        strict_dns,
        |owner| resolve_txt_records(owner, strict_dns),
    )
}

fn verify_pubkey_via_records_or_embedded(
    given_key: &[u8],
    agent_id: &str,
    jacs_agent_domain: Option<&str>,
    embedded_fingerprint: Option<&str>,
    strict_dns: bool,
    records: impl FnOnce(&str) -> Result<Vec<String>, JacsError>,
) -> Result<(), JacsError> {
    let raw_key = raw_public_key(given_key)?;
    let agent_public_key = raw_key.as_ref();
    // A fingerprint of the PEM text or the DER itself was accepted before, so it still is.
    let embedded_matches = |embed: &str| {
        [agent_public_key, given_key].into_iter().any(|key| {
            let digest = hash_bytes_raw(key);
            // Accept either the new byte-based digest or the legacy normalized-string hex
            embed == B64.encode(digest)
                || embed.eq_ignore_ascii_case(&hex::encode(digest))
                || embed.eq_ignore_ascii_case(&hash_public_key(key))
        })
    };

    if let Some(domain) = jacs_agent_domain {
        let lookup = match configured_dns_domain(domain) {
            Some(lookup_domain) => {
                let owner = record_owner(&lookup_domain);
                records(&owner).and_then(|records| {
                    if records.iter().any(|record| is_any_jacs_txt_record(record)) {
                        Ok((lookup_domain.clone(), records))
                    } else {
                        Err(JacsError::DnsRecordMissing {
                            domain: lookup_domain,
                        })
                    }
                })
            }
            None => Err(JacsError::DnsRecordInvalid {
                domain: domain.to_string(),
                reason: "Agent domain is not a valid bare DNS hostname or HTTP(S) origin"
                    .to_string(),
            }),
        };
        match lookup {
            Ok((lookup_domain, records)) => {
                // Version-aware verification preserving the distinction between
                // `v=jacs` operational-key fingerprint records and `v=jacs2`
                // inline cold-root public-key records.
                match match_agent_txt_record(&records, &lookup_domain, agent_id, agent_public_key) {
                    Ok(_) => return Ok(()),
                    Err(JacsError::DnsRecordMissing { .. }) => {
                        let inline_roots =
                            select_inline_root_txt_records(&records, &lookup_domain, agent_id)?;
                        if inline_roots
                            .iter()
                            .any(|rec| rec.public_key.as_slice() == agent_public_key)
                        {
                            return Ok(());
                        }
                        return Err(JacsError::DnsRecordInvalid {
                            domain: domain.to_string(),
                            reason: "DNS v=jacs2 inline root public key does not match candidate public key"
                                .to_string(),
                        });
                    }
                    Err(err) => return Err(err),
                }
            }
            Err(error) => {
                if strict_dns {
                    return Err(error);
                }
                // Fallback to embedded if provided
                if let Some(embed) = embedded_fingerprint {
                    if embedded_matches(embed) {
                        return Ok(());
                    }
                    return Err(JacsError::DnsRecordInvalid {
                        domain: domain.to_string(),
                        reason: "Embedded fingerprint mismatch: does not match local public key"
                            .to_string(),
                    });
                }
                return Err(JacsError::DnsRecordMissing {
                    domain: domain.to_string(),
                });
            }
        }
    }

    if let Some(embed) = embedded_fingerprint {
        if embedded_matches(embed) {
            return Ok(());
        }
        return Err(JacsError::SignatureVerificationFailed {
            reason:
                "embedded fingerprint mismatch (embedded present but does not match local public key)"
                    .to_string(),
        });
    }

    Err(JacsError::DnsRecordMissing {
        domain: "unknown".to_string(),
    })
}

// =============================================================================
// Registry Registration Verification
// =============================================================================

/// Information about an agent's registry registration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryRegistration {
    /// Whether the agent is verified by the registry
    pub verified: bool,
    /// ISO 8601 timestamp of when the agent was verified
    pub verified_at: Option<String>,
    /// Type of registration (e.g., "agent", "organization")
    pub registration_type: String,
    /// The agent ID as registered with the registry
    pub agent_id: String,
    /// The public key hash registered with the registry
    pub public_key_hash: String,
}

/// Response from registry API for agent lookup
#[derive(Clone, Debug, Deserialize)]
struct RegistryApiResponse {
    #[serde(default)]
    verified: bool,
    #[serde(default)]
    verified_at: Option<String>,
    #[serde(default)]
    registration_type: Option<String>,
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    public_key_hash: Option<String>,
}

#[cfg(not(target_arch = "wasm32"))]
const MAX_REGISTRY_RESPONSE_BYTES: usize = 64 * 1024;

/// Check if an agent is registered with a registry.
///
/// This function queries the registry API to verify that an agent claiming
/// "verified-registry" status is actually registered.
///
/// # Arguments
///
/// * `agent_id` - The JACS agent ID (UUID format)
/// * `public_key_hash` - The SHA-256 hash of the agent's public key (hex encoded)
///
/// # Returns
///
/// * `Ok(RegistryRegistration)` - Agent is registered and public key matches
/// * `Err(JacsError)` - Verification failed with reason
///
/// # Environment Variables
///
/// * `JACS_REGISTRY_URL` - Registry API URL. No default -- returns an error if not configured.
///
/// # Errors
///
/// This function returns an error if:
/// - No registry URL is configured
/// - Registry API is unreachable (network error)
/// - Agent is not registered with the registry
/// - Public key hash doesn't match the registered key
///
/// # Example
///
/// ```rust,ignore
/// use jacs::dns::bootstrap::verify_registry_registration_sync;
///
/// let result = verify_registry_registration_sync(
///     "550e8400-e29b-41d4-a716-446655440000",
///     "sha256-hash-of-public-key"
/// );
///
/// match result {
///     Ok(reg) => println!("Agent verified at: {:?}", reg.verified_at),
///     Err(e) => println!("Verification failed: {}", e),
/// }
/// ```
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_registry_registration_sync(
    agent_id: &str,
    public_key_hash: &str,
) -> Result<RegistryRegistration, JacsError> {
    // Validate agent_id is a valid UUID to prevent URL path traversal
    uuid::Uuid::parse_str(agent_id).map_err(|e| {
        JacsError::ValidationError(format!(
            "Invalid agent_id '{}' for registry registration: must be a valid UUID. {}",
            agent_id, e
        ))
    })?;

    // Registry API endpoint for agent verification
    let api_url = std::env::var("JACS_REGISTRY_URL").map_err(|_| {
        JacsError::ConfigError(
            "No registry URL configured. Set JACS_REGISTRY_URL to enable registry verification."
                .to_string(),
        )
    })?;
    let parsed = url::Url::parse(&api_url)
        .map_err(|e| JacsError::ConfigError(format!("Invalid JACS_REGISTRY_URL: {}", e)))?;
    let allow_loopback = crate::secure_fetch::is_exact_textual_loopback_endpoint(&api_url);
    crate::secure_fetch::validate_transport_url(&parsed, allow_loopback, "registry API")
        .map_err(|_| {
            JacsError::ConfigError(
                "JACS_REGISTRY_URL must use HTTPS. Only an exact textual loopback endpoint is allowed over HTTP for testing, and credentials/fragments are forbidden."
                    .to_string(),
            )
        })?;
    ensure_network_access(NetworkCapability::RegistryLookup)?;
    let url = format!("{}/v1/agents/{}", api_url.trim_end_matches('/'), agent_id);

    let policy = crate::secure_fetch::SecureFetchPolicy::new(
        "registry API",
        MAX_REGISTRY_RESPONSE_BYTES,
        &["application/json"],
    )
    .allow_exact_loopback(allow_loopback);
    let response =
        crate::secure_fetch::secure_get(&url, "application/json", &policy).map_err(|e| {
            JacsError::NetworkError(format!(
                "Registry verification failed: unable to reach configured API: {}",
                e
            ))
        })?;

    // Check response status
    if response.status == reqwest::StatusCode::NOT_FOUND {
        return Err(JacsError::RegistrationFailed {
            reason: format!(
                "Agent '{}' is not registered with the registry. \
                Agents claiming 'verified-registry' must be registered with a JACS registry.",
                agent_id
            ),
        });
    }

    if !response.status.is_success() {
        return Err(JacsError::NetworkError(format!(
            "Registry API returned error status {}: agent verification failed",
            response.status
        )));
    }

    // Parse response
    let api_response: RegistryApiResponse =
        jacs_core::strict_json::deserialize_strict_json_slice(&response.body).map_err(|e| {
            JacsError::NetworkError(format!("Failed to parse registry API response: {}", e))
        })?;

    // Verify the agent is actually verified
    if !api_response.verified {
        return Err(JacsError::RegistrationFailed {
            reason: format!(
                "Agent '{}' is registered with the registry but not yet verified. \
                Complete the verification process with your registry provider.",
                agent_id
            ),
        });
    }

    // Verify public key hash matches
    let registered_hash = api_response.public_key_hash.as_deref().unwrap_or("");
    if !registered_hash.eq_ignore_ascii_case(public_key_hash) {
        return Err(JacsError::RegistrationFailed {
            reason: format!(
                "Public key mismatch: agent '{}' is registered with the registry \
                but with a different public key. Expected hash '{}', got '{}'",
                agent_id,
                crate::validation::text_prefix(public_key_hash, 16),
                crate::validation::text_prefix(registered_hash, 16)
            ),
        });
    }

    Ok(RegistryRegistration {
        verified: true,
        verified_at: api_response.verified_at,
        registration_type: api_response
            .registration_type
            .unwrap_or_else(|| "agent".to_string()),
        agent_id: api_response
            .agent_id
            .unwrap_or_else(|| agent_id.to_string()),
        public_key_hash: registered_hash.to_string(),
    })
}

pub fn dnssec_guidance(provider: &str) -> &'static str {
    match provider {
        "aws" | "route53" => {
            "Enable DNSSEC signing in Route53 hosted zone settings, then publish the DS record at your registrar."
        }
        "cloudflare" => {
            "DNSSEC is one-click in the Cloudflare dashboard under DNS > Settings. Copy the DS record to your registrar."
        }
        "azure" => {
            "Enable DNSSEC signing on the Azure DNS zone, then publish the DS record at your registrar."
        }
        "gcloud" | "google" => {
            "Enable DNSSEC on the Cloud DNS zone (gcloud dns managed-zones update --dnssec-state on), then publish DS at registrar."
        }
        _ => {
            "Enable DNSSEC zone signing with your DNS provider, then publish the DS record at your domain registrar."
        }
    }
}

/// Document integrity and DNS fingerprint agreement, not independent identity authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsVerificationResult {
    /// True only when the document signature and a matching raw-key DNS fingerprint verify.
    pub verified: bool,
    pub agent_id: String,
    pub domain: String,
    /// The signed document reference, which may use the frozen native legacy hash profile.
    pub document_hash: String,
    /// The separate raw-key SHA-256 fingerprint in its DNS-declared encoding.
    pub dns_hash: String,
    pub message: String,
}

fn dns_verification_input(
    agent_json: &str,
    domain: &str,
) -> Result<(serde_json::Value, DnsVerificationResult), JacsError> {
    let parsed = jacs_core::strict_json::parse_strict_json(agent_json).map_err(|e| {
        JacsError::DocumentMalformed {
            field: "agent_json".into(),
            reason: format!("Invalid agent JSON: {e}"),
        }
    })?;
    let sig = parsed
        .get("jacsSignature")
        .ok_or_else(|| JacsError::DocumentMalformed {
            field: "jacsSignature".into(),
            reason: "Missing jacsSignature in agent document".into(),
        })?;
    let result = DnsVerificationResult {
        verified: false,
        agent_id: sig["agentID"].as_str().unwrap_or_default().into(),
        domain: domain.into(),
        document_hash: sig["publicKeyHash"].as_str().unwrap_or_default().into(),
        dns_hash: String::new(),
        message: String::new(),
    };
    Ok((parsed, result))
}

/// Resolve an exact-version public key from this DNS publisher, then verify the
/// document and raw-key DNS fingerprint separately. Network access remains opt-in;
/// configured DNSSEC strictness applies. Lookup failures produce `verified: false`.
/// This does not authorize the signer identity. Legacy v1 signatures are not
/// accepted by this integrity API and never authenticate an `agentDomain` hint.
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_agent_dns(
    agent_json: &str,
    domain: &str,
) -> Result<DnsVerificationResult, JacsError> {
    let (parsed, mut result) = dns_verification_input(agent_json, domain)?;
    if result.document_hash.is_empty() {
        result.message = "Agent document has no publicKeyHash".into();
        return Ok(result);
    }
    let attempt = (|| {
        let agent = crate::agent::Agent::new("v1", "v1", "v1")?;
        let require_secure = agent.key_discovery_dns_strict();
        let key = crate::key_resolution::resolve_document_key_for_domain(
            &agent,
            &parsed,
            domain,
            require_secure,
        )?;
        verify_agent_dns_with_key(
            agent_json,
            domain,
            &key.public_key,
            &key.algorithm,
            require_secure,
        )
    })();
    match attempt {
        Ok(verified) => Ok(verified),
        Err(error) => {
            result.message = format!("DNS key discovery or verification failed: {error}");
            Ok(result)
        }
    }
}

/// Check a caller-selected public key, raw, as PEM text or as SPKI DER, against a signed
/// v2 document and this DNS publisher. `require_secure` requires locally validated DNSSEC proofs.
/// The document's legacy key reference is never used as the DNS fingerprint.
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_agent_dns_with_key(
    agent_json: &str,
    domain: &str,
    public_key: &[u8],
    algorithm: &str,
    require_secure: bool,
) -> Result<DnsVerificationResult, JacsError> {
    verify_agent_dns_with_records(agent_json, domain, public_key, algorithm, |agent_id| {
        resolve_agent_txt_records(domain, agent_id, require_secure)
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_agent_dns_with_records(
    agent_json: &str,
    domain: &str,
    public_key: &[u8],
    algorithm: &str,
    records: impl FnOnce(&str) -> Result<Vec<AgentTxtFields>, JacsError>,
) -> Result<DnsVerificationResult, JacsError> {
    let (_, mut result) = dns_verification_input(agent_json, domain)?;
    let attempt = (|| {
        validate_agent_domain(domain)?;
        let public_key = &*raw_public_key(public_key)?;
        let report = crate::verification::NonSigningVerifier::new()?
            .verify_with_key(agent_json, public_key, algorithm, None)?;
        if !report.integrity_valid {
            return Err(JacsError::SignatureVerificationFailed {
                reason: format!("Document integrity failed: {}", report.errors.join("; ")),
            });
        }
        records(&result.agent_id)?
            .into_iter()
            .find(|record| {
                record.jacs_agent_id == result.agent_id
                    && record_matches_public_key(record, public_key)
            })
            .ok_or_else(|| JacsError::DnsRecordInvalid {
                domain: domain.into(),
                reason: "DNS fingerprint does not match the verified public key".into(),
            })
    })();
    match attempt {
        Ok(record) => {
            result.verified = true;
            result.dns_hash = record.digest;
            result.message = "Document signature and raw public-key DNS fingerprint verified; identity authorization is separate".into();
        }
        Err(error) => result.message = format!("DNS key verification failed: {error}"),
    }
    Ok(result)
}

pub fn tld_requirement_text() -> &'static str {
    "You must own a registered domain (TLD or subdomain of a TLD you control). Example: example.com or agents.example.com. The JACS TXT record is placed at _v1.agent.jacs.{your-domain}."
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    #[derive(Clone, Copy)]
    enum StubReply {
        Unsigned { forged_ad: bool },
        WrongQuestion,
        Malformed,
    }

    /// Only the local UDP socket is configured; never query public DNS.
    fn lookup_against_udp_stub(reply: StubReply, require_secure: bool) -> Result<String, String> {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
        use hickory_resolver::proto::op::{Message, OpCode, Query};
        use hickory_resolver::proto::rr::{Name, RData, Record, RecordType, rdata::TXT};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;

        let owner = "_v1.agent.jacs.example.test.";
        let text = build_agent_dns_txt("stub-agent", "stub-digest", DigestEncoding::Hex);
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let stopped = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let stop = stopped.clone();
        let observed = requests.clone();
        let expected = text.clone();
        let server = std::thread::spawn(move || {
            let mut packet = [0u8; 2048];
            while !stop.load(Ordering::Relaxed) {
                let Ok((length, peer)) = socket.recv_from(&mut packet) else {
                    continue;
                };
                observed.fetch_add(1, Ordering::Relaxed);
                let query = Message::from_vec(&packet[..length]).unwrap();
                if matches!(reply, StubReply::Malformed) {
                    socket.send_to(&[0, 1, 2], peer).unwrap();
                    continue;
                }
                let mut response = Message::response(query.metadata.id, OpCode::Query);
                response.metadata.recursion_available = true;
                response.metadata.recursion_desired = query.metadata.recursion_desired;
                response.metadata.authentic_data =
                    matches!(reply, StubReply::Unsigned { forged_ad: true });
                if matches!(reply, StubReply::WrongQuestion) {
                    response.add_query(Query::query(
                        Name::from_ascii("different.test.").unwrap(),
                        RecordType::TXT,
                    ));
                } else {
                    response.add_queries(query.queries.clone());
                }
                // One logical TXT record with two wire chunks must concatenate.
                response.add_answer(Record::from_rdata(
                    Name::from_ascii(owner).unwrap(),
                    60,
                    RData::TXT(
                        TXT::try_new(
                            [expected[..7].as_bytes(), expected[7..].as_bytes()].into_iter(),
                        )
                        .expect("test TXT chunks fit DNS wire limits"),
                    ),
                ));
                socket.send_to(&response.to_vec().unwrap(), peer).unwrap();
            }
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(async {
            let mut nameserver = NameServerConfig::udp(address.ip());
            nameserver.connections[0].port = address.port();
            let config = ResolverConfig::from_parts(None, vec![], vec![nameserver]);
            let mut options = ResolverOpts::default();
            options.timeout = Duration::from_millis(150);
            options.attempts = 1;
            options.try_tcp_on_error = false;
            options.case_randomization = false;
            let resolver = resolver_from_config(config, options, require_secure, owner).unwrap();
            match tokio::time::timeout(Duration::from_secs(2), resolver.txt_lookup(owner)).await {
                Ok(Ok(answer)) => txt_from_answers(answer.answers(), owner, require_secure)
                    .map_err(|e| e.to_string()),
                Ok(Err(error)) => Err(error.to_string()),
                Err(_) => Err("bounded loopback lookup timed out".to_string()),
            }
        });
        stopped.store(true, Ordering::Relaxed);
        server.join().unwrap();
        assert!(
            requests.load(Ordering::Relaxed) > 0,
            "must exercise actual UDP resolution"
        );
        result
    }

    #[test]
    fn actual_udp_lookup_rejects_unsigned_txt_even_with_forged_ad_bit() {
        let expected = build_agent_dns_txt("stub-agent", "stub-digest", DigestEncoding::Hex);
        for forged_ad in [false, true] {
            let reply = StubReply::Unsigned { forged_ad };
            assert_eq!(lookup_against_udp_stub(reply, false).unwrap(), expected);
            assert!(
                lookup_against_udp_stub(reply, true).is_err(),
                "AD is not a DNSSEC proof"
            );
        }
    }

    #[test]
    fn actual_udp_lookup_rejects_wrong_question_and_malformed_response() {
        for reply in [StubReply::WrongQuestion, StubReply::Malformed] {
            assert!(lookup_against_udp_stub(reply, false).is_err());
        }
    }

    #[test]
    fn resolver_requires_configured_name_servers_without_network_io() {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
        assert!(
            resolver_from_config(
                ResolverConfig::default(),
                ResolverOpts::default(),
                true,
                "example.test."
            )
            .is_err()
        );
        let configured = || {
            ResolverConfig::from_parts(
                None,
                vec![],
                vec![NameServerConfig::udp(
                    "127.0.0.1".parse().expect("loopback"),
                )],
            )
        };
        for require_secure in [false, true] {
            resolver_from_config(
                configured(),
                ResolverOpts::default(),
                require_secure,
                "example.test.",
            )
            .expect("configured resolver can be constructed without making a query");
        }
    }

    #[test]
    fn txt_answers_require_secure_proof_and_unambiguous_records() {
        use hickory_resolver::proto::dnssec::Proof;
        use hickory_resolver::proto::rr::{Name, RData, Record, rdata::TXT};
        let owner = "_v1.agent.jacs.example.test.";
        let text = build_agent_dns_txt("sample-agent", "sample-digest", DigestEncoding::Hex);
        let mut answer = Record::from_rdata(
            Name::from_ascii(owner).expect("owner"),
            60,
            RData::TXT(TXT::try_from(text.clone()).expect("test TXT fits DNS wire limits")),
        );
        answer.proof = Proof::Secure;
        assert_eq!(
            txt_from_answers(&[answer.clone()], owner, true).expect("secure TXT candidate"),
            text
        );
        assert!(txt_from_answers(&[answer.clone(), answer.clone()], owner, true).is_err());
        for proof in [Proof::Insecure, Proof::Bogus, Proof::Indeterminate] {
            answer.proof = proof;
            assert!(txt_from_answers(&[answer.clone()], owner, true).is_err());
        }
        assert_eq!(
            txt_from_answers(&[answer], owner, false).expect("explicit insecure discovery"),
            text
        );
    }

    #[test]
    fn rrset_preserves_chunk_boundaries_and_dnssec_for_every_record() {
        use hickory_resolver::proto::dnssec::Proof;
        use hickory_resolver::proto::rr::{Name, RData, Record, rdata::TXT};
        let owner = "_v1.agent.jacs.example.test.";
        let text = build_agent_dns_txt("agent", &pubkey_digest_b64(b"old"), DigestEncoding::Base64);
        let other = build_agent_dns_txt("agent", &pubkey_digest_hex(b"new"), DigestEncoding::Hex);
        let mut first = Record::from_rdata(
            Name::from_ascii(owner).unwrap(),
            60,
            RData::TXT(
                TXT::try_new([text[..20].as_bytes(), text[20..].as_bytes()].into_iter())
                    .expect("test TXT chunks fit DNS wire limits"),
            ),
        );
        let mut second = Record::from_rdata(
            Name::from_ascii(owner).unwrap(),
            60,
            RData::TXT(TXT::try_from(other.clone()).expect("test TXT fits DNS wire limits")),
        );
        first.proof = Proof::Secure;
        second.proof = Proof::Secure;
        assert_eq!(
            txt_records_from_answers(&[first.clone(), second.clone()], owner, true).unwrap(),
            vec![text, other]
        );
        second.proof = Proof::Bogus;
        assert!(txt_records_from_answers(&[first, second], owner, true).is_err());
    }

    #[test]
    fn signed_domain_and_dns_fingerprint_are_independent_verified_inputs() {
        use crate::simple::SimpleAgent;
        use serde_json::{Value, json};
        let (signer, info) = SimpleAgent::ephemeral(Some("ed25519")).unwrap();
        let no_domain = signer
            .sign_message(&json!({"message": "no discovery hint"}))
            .unwrap();
        let old: Value = serde_json::from_str(&no_domain.raw).unwrap();
        assert!(old["jacsSignature"].get("agentDomain").is_none());
        {
            let mut agent = signer.agent.lock().unwrap();
            agent.config = Some(
                crate::config::Config::builder()
                    .key_algorithm("ring-Ed25519")
                    .default_storage("memory")
                    .agent_domain("https://keys.example.test/")
                    .build(),
            );
        }
        let signed = signer
            .sign_message(&json!({"message": "signed discovery hint"}))
            .unwrap();
        let mut document: Value = serde_json::from_str(&signed.raw).unwrap();
        assert_eq!(
            document["jacsSignature"]["agentDomain"],
            "keys.example.test"
        );
        let key = signer.get_public_key().unwrap();
        let pem = signer.get_public_key_pem().unwrap();
        for source in [
            include_str!("../../schemas/components/signature/v1/signature.schema.json"),
            jacs_core::schema::EmbeddedSchemaResolver::lookup(
                "schemas/components/signature/v1/signature.schema.json",
            )
            .unwrap(),
        ] {
            let schema: Value = serde_json::from_str(source).unwrap();
            let validator = jsonschema::validator_for(&schema).unwrap();
            assert!(validator.is_valid(&old["jacsSignature"]));
            assert!(validator.is_valid(&document["jacsSignature"]));
        }
        assert!(
            jacs_core::verify::verify_document(
                &document,
                &key,
                jacs_core::sign::SigningAlgorithm::Ed25519,
                "jacsSignature"
            )
            .unwrap()
            .valid
        );
        let verifier = crate::verification::NonSigningVerifier::new().unwrap();
        assert!(
            verifier
                .verify_with_key(&no_domain.raw, &key, "ed25519", None)
                .unwrap()
                .integrity_valid
        );
        assert!(
            verifier
                .verify_with_key(&signed.raw, &key, "ed25519", None)
                .unwrap()
                .integrity_valid
        );
        for encoding in [DigestEncoding::Base64, DigestEncoding::Hex] {
            let digest = match encoding {
                DigestEncoding::Base64 => pubkey_digest_b64(&key),
                DigestEncoding::Hex => pubkey_digest_hex(&key),
            };
            let fields =
                parse_agent_txt(&build_agent_dns_txt(&info.agent_id, &digest, encoding)).unwrap();
            for key_text in [key.as_slice(), pem.as_bytes()] {
                let result = verify_agent_dns_with_records(
                    &signed.raw,
                    "keys.example.test",
                    key_text,
                    "ed25519",
                    |_| Ok(vec![fields.clone()]),
                )
                .unwrap();
                assert!(result.verified, "{}", result.message);
                assert_eq!(result.dns_hash, digest);
                assert_eq!(result.document_hash, hash_public_key(&key));
            }
        }
        let wrong_record = parse_agent_txt(&build_agent_dns_txt(
            &info.agent_id,
            &pubkey_digest_b64(b"wrong key"),
            DigestEncoding::Base64,
        ))
        .unwrap();
        assert!(
            !verify_agent_dns_with_records(
                &signed.raw,
                "keys.example.test",
                &key,
                "ed25519",
                |_| Ok(vec![wrong_record])
            )
            .unwrap()
            .verified
        );
        document["jacsSignature"]["agentDomain"] = json!("attacker.example.test");
        let tampered = serde_json::to_string(&document).unwrap();
        assert!(
            !verifier
                .verify_with_key(&tampered, &key, "ed25519", None)
                .unwrap()
                .signature_valid
        );
        let failed =
            verify_agent_dns_with_records(&tampered, "keys.example.test", &key, "ed25519", |_| {
                panic!("tampered signature must fail before DNS")
            });
        assert!(!failed.unwrap().verified);
        // A legacy profile never upgrades this metadata into an authenticated hint.
        document["jacsSignature"]["signatureContentVersion"] = json!("jacs-signature-v1");
        assert!(
            !verifier
                .verify_with_key(&document.to_string(), &key, "ed25519", None)
                .unwrap()
                .integrity_valid
        );
        for local in ["localhost", "http://127.0.0.1:8080/", "https://[::1]:8443/"] {
            signer.agent.lock().unwrap().config = Some(
                crate::config::Config::builder()
                    .key_algorithm("ring-Ed25519")
                    .default_storage("memory")
                    .agent_domain(local)
                    .build(),
            );
            let signed = signer
                .sign_message(&json!({"message": "local signing"}))
                .unwrap();
            let document: Value = serde_json::from_str(&signed.raw).unwrap();
            assert!(document["jacsSignature"].get("agentDomain").is_none());
            assert!(
                verifier
                    .verify_with_key(&signed.raw, &key, "ed25519", None)
                    .unwrap()
                    .integrity_valid
            );
        }
    }

    #[test]
    fn a_pem_key_is_checked_against_the_records_of_its_raw_key() {
        let (agent, info) = crate::simple::SimpleAgent::ephemeral(Some("ed25519")).unwrap();
        let id = info.agent_id.as_str();
        let raw = agent.get_public_key().unwrap();
        let pem = agent.get_public_key_pem().unwrap();
        let check = |key: &[u8], record: &str| {
            let records = |owner: &str| {
                assert_eq!(owner, "_v1.agent.jacs.example.test.");
                Ok(vec![record.to_string()])
            };
            verify_pubkey_via_records_or_embedded(
                key,
                id,
                Some("example.test"),
                None,
                true,
                records,
            )
        };
        let digest = pubkey_digest_b64(&raw);
        let fingerprint = build_agent_dns_txt(id, &digest, DigestEncoding::Base64);
        let inline_key = jacs_core::dns_pubkey::DnsInlinePublicKeyRecord {
            agent_id: id.into(),
            algorithm: "ed25519".into(),
            public_key: raw.clone(),
            genesis_digest: None,
        }
        .encode_txt()
        .unwrap();
        for record in [&fingerprint, &inline_key] {
            check(&raw, record).unwrap();
            check(pem.as_bytes(), record).unwrap();
            check(b"another key", record).unwrap_err();
        }
        // The digest of the PEM text is wrong, however the caller holds the key.
        let digest = B64.encode(hash_bytes_raw(pem.as_bytes()));
        let of_text = build_agent_dns_txt(id, &digest, DigestEncoding::Base64);
        check(&raw, &of_text).unwrap_err();
        check(pem.as_bytes(), &of_text).unwrap_err();
    }

    #[test]
    fn domain_hints_are_bare_bounded_hostnames() {
        assert_eq!(
            signing_agent_domain("https://keys.example.test/").unwrap(),
            Some("keys.example.test".into())
        );
        assert_eq!(
            signing_agent_domain("keys.example.test").unwrap(),
            Some("keys.example.test".into())
        );
        for origin in [
            "https://user@keys.example.test/",
            "https://keys.example.test/path",
            "https://keys.example.test/?x=1",
            "https://keys.example.test/#fragment",
            "https://keys.example.test/\0",
            "https://keys.example.test\\",
        ] {
            assert!(signing_agent_domain(origin).is_err(), "{origin}");
        }
        for local in [
            "localhost",
            "dev.localhost",
            "service.local",
            "127.0.0.1",
            "[::1]",
            "http://localhost:8080/",
            "https://127.0.0.1:8443/",
            "https://[::1]/",
            "http://keys.example.test/",
        ] {
            assert_eq!(signing_agent_domain(local).unwrap(), None, "{local}");
        }
        for domain in [
            "example.test",
            "keys.example.test.",
            "xn--bcher-kva.example",
        ] {
            assert!(validate_agent_domain(domain).is_ok(), "{domain}");
        }
        for domain in [
            "",
            "https://example.test",
            "example.test/path",
            "127.0.0.1",
            "[::1]",
            "-bad.example",
            "bad-.example",
            "a..example",
            "example.test..",
            "_bad.example",
        ] {
            assert!(validate_agent_domain(domain).is_err(), "{domain}");
        }
    }

    #[test]
    fn dns_txt_rejects_duplicate_fields() {
        let text = build_agent_dns_txt("sample-agent", "sample-digest", DigestEncoding::Hex);
        assert!(parse_agent_txt(&format!("{text}; alg=SHA-256")).is_err());
    }

    #[test]
    fn validate_dns_owner_accepts_normal_domain() {
        assert!(validate_dns_owner("_v1.agent.jacs.example.com.").is_ok());
        assert!(validate_dns_owner("example.com").is_ok());
    }

    #[test]
    fn validate_dns_owner_rejects_oversized_domain() {
        let label = "a".repeat(63);
        // Build a name with enough labels to exceed 253 bytes
        let oversized = format!("{0}.{0}.{0}.{0}.{0}", label);
        assert!(oversized.len() > 253);
        let err = validate_dns_owner(&oversized).unwrap_err().to_string();
        assert!(
            err.contains("exceeds 253 bytes"),
            "expected length-bound error, got: {err}"
        );
    }

    #[test]
    fn validate_dns_owner_rejects_oversized_label() {
        let label = "a".repeat(64);
        let bad = format!("{label}.example.com");
        let err = validate_dns_owner(&bad).unwrap_err().to_string();
        assert!(
            err.contains("label exceeds 63 bytes"),
            "expected label-bound error, got: {err}"
        );
    }

    #[test]
    fn validate_dns_owner_rejects_empty_label() {
        let err = validate_dns_owner("foo..bar").unwrap_err().to_string();
        assert!(
            err.contains("Empty DNS label"),
            "expected empty-label error, got: {err}"
        );
    }

    #[test]
    fn test_verify_agent_dns_invalid_json() {
        let result = verify_agent_dns("not json", "example.com");
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Invalid agent JSON"),
            "Expected 'Invalid agent JSON', got: {}",
            err_msg
        );
    }

    #[test]
    fn test_verify_agent_dns_missing_signature() {
        let result = verify_agent_dns(r#"{"hello":"world"}"#, "example.com");
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("jacsSignature"),
            "Expected 'jacsSignature' mention, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_verify_agent_dns_empty_hash() {
        let agent = r#"{"jacsSignature":{"agentID":"test-id","publicKeyHash":""}}"#;
        let result = verify_agent_dns(agent, "example.com").unwrap();
        assert!(!result.verified);
        assert_eq!(result.agent_id, "test-id");
        assert!(result.message.contains("no publicKeyHash"));
    }

    #[test]
    fn test_verify_agent_dns_invalid_identity_fails_without_lookup() {
        // An incomplete identity cannot trigger discovery or claim a hash match.
        let agent = r#"{"jacsSignature":{"agentID":"test-id","publicKeyHash":"abc123"}}"#;
        let result = verify_agent_dns(agent, "example.com").unwrap();
        assert!(!result.verified);
        assert_eq!(result.domain, "example.com");
        assert!(
            result
                .message
                .contains("DNS key discovery or verification failed"),
            "Expected DNS lookup failure, got: {}",
            result.message
        );
    }

    #[test]
    fn test_dnssec_guidance_known_providers() {
        for provider in &["aws", "route53", "cloudflare", "azure", "gcloud", "google"] {
            let text = dnssec_guidance(provider);
            assert!(
                !text.is_empty(),
                "guidance for {} should be non-empty",
                provider
            );
            assert!(
                text.contains("DNSSEC"),
                "guidance for {} should contain 'DNSSEC', got: {}",
                provider,
                text
            );
        }
    }

    #[test]
    fn test_dnssec_guidance_unknown_provider() {
        let text = dnssec_guidance("unknown-provider");
        assert!(text.contains("DNSSEC"));
        assert!(text.contains("DNS provider"));
    }

    #[test]
    fn test_tld_requirement_text() {
        let text = tld_requirement_text();
        assert!(!text.is_empty());
        assert!(text.contains("_v1.agent.jacs"));
    }

    // --- Task 010: DNS format is registry-agnostic ---

    #[test]
    fn test_build_agent_dns_txt_uses_jacs_version_tag() {
        let txt = build_agent_dns_txt("agent-123", "digest-abc", DigestEncoding::Base64);
        assert!(
            txt.starts_with("v=jacs;"),
            "TXT record must use v=jacs, got: {}",
            txt
        );
    }

    #[test]
    fn test_parse_agent_txt_accepts_jacs_version() {
        let digest = pubkey_digest_b64(b"key");
        let txt = build_agent_dns_txt("a1", &digest, DigestEncoding::Base64);
        let result = parse_agent_txt(&txt).unwrap();
        assert_eq!(result.v, "jacs");
    }

    #[test]
    fn test_parse_agent_txt_rejects_hai_ai_version() {
        // "hai.ai" is no longer accepted as a version tag in DNS TXT records
        let pubkey = b"test-public-key-bytes-for-digest";
        let digest = pubkey_digest_b64(pubkey);
        let agent_id = "test-agent-id";

        let txt = format!(
            "v=hai.ai; jacs_agent_id={}; alg=SHA-256; enc=base64; jac_public_key_hash={}",
            agent_id, digest
        );

        assert!(parse_agent_txt(&txt).is_err());
    }

    #[test]
    fn a_zone_line_splits_into_the_name_and_the_bare_value() {
        for txt in [
            build_agent_dns_txt("agent-123", "abc123==", DigestEncoding::Base64),
            // Longer than one 255-octet chunk, with characters that a zone file escapes.
            format!("v=jacs; note=\"a\\b\"; {}", "long text ".repeat(60)),
        ] {
            let record = DnsRecord {
                owner: record_owner("example.com"),
                ttl: 3600,
                txt: txt.clone(),
            };
            assert_eq!(
                split_plain_bind(&emit_plain_bind(&record)),
                ("_v1.agent.jacs.example.com".to_string(), txt)
            );
        }
        assert_eq!(split_plain_bind(""), Default::default());
        // Only a quoted chunk has escaped characters.
        assert_eq!(
            split_plain_bind(r#"name. 60 IN TXT "a" \"b\"c""#),
            ("name".to_string(), "ab\"c".to_string())
        );
    }

    #[test]
    fn test_record_owner_uses_jacs_namespace() {
        let owner = record_owner("example.com");
        assert_eq!(owner, "_v1.agent.jacs.example.com.");
        assert!(
            !owner.contains("hai"),
            "DNS record owner must not contain hai references"
        );
    }

    #[test]
    fn test_dns_code_no_hai_references_in_txt_format() {
        // Verify the TXT record format is completely generic
        let txt = build_agent_dns_txt("my-agent", "my-digest", DigestEncoding::Hex);
        assert!(
            !txt.to_lowercase().contains("hai"),
            "TXT format must not contain hai references, got: {}",
            txt
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn test_registry_verification_requires_jacs_registry_url() {
        // Ensure HAI_API_URL is NOT used as a fallback
        // SAFETY: test-only env var manipulation; tests run serially for env var tests
        unsafe {
            std::env::remove_var("JACS_REGISTRY_URL");
            std::env::remove_var("HAI_API_URL");

            // Set only HAI_API_URL -- should NOT be picked up
            std::env::set_var("HAI_API_URL", "https://api.hai.ai");
        }

        let result =
            verify_registry_registration_sync("550e8400-e29b-41d4-a716-446655440000", "some-hash");
        assert!(result.is_err(), "Should fail without JACS_REGISTRY_URL");
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("JACS_REGISTRY_URL"),
            "Error should mention JACS_REGISTRY_URL, got: {}",
            err_msg
        );

        // Cleanup
        unsafe {
            std::env::remove_var("HAI_API_URL");
        }
    }

    // --- H1 fix: find_jacs_txt_record filters non-JACS TXT records ---

    #[test]
    fn test_find_jacs_txt_record_mixed_spf_and_jacs() {
        let records = vec![
            "v=spf1 include:_spf.google.com ~all".to_string(),
            "v=jacs; jacs_agent_id=a1; alg=SHA-256; enc=base64; jac_public_key_hash=abc"
                .to_string(),
        ];
        let result = find_jacs_txt_record(records, "example.com").unwrap();
        assert!(
            result.starts_with("v=jacs"),
            "Should return JACS record, got: {}",
            result
        );
        assert!(
            result.contains("jacs_agent_id=a1"),
            "Should contain agent ID, got: {}",
            result
        );
    }

    #[test]
    fn test_find_jacs_txt_record_no_jacs_record() {
        let records = vec![
            "v=spf1 include:_spf.google.com ~all".to_string(),
            "google-site-verification=abc123".to_string(),
        ];
        let result = find_jacs_txt_record(records, "example.com");
        assert!(result.is_err(), "Should return error when no JACS record");
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("No v=jacs TXT record"),
            "Error should mention 'No v=jacs TXT record', got: {}",
            err_msg
        );
    }

    #[test]
    fn test_find_jacs_txt_record_empty_records() {
        let records: Vec<String> = vec![];
        let result = find_jacs_txt_record(records, "example.com");
        assert!(result.is_err(), "Should return error for empty records");
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("No v=jacs TXT record"),
            "Error should mention 'No v=jacs TXT record', got: {}",
            err_msg
        );
    }

    #[test]
    fn test_find_jacs_txt_record_jacs_among_garbage() {
        // JACS record between other unrelated TXT records
        let records = vec![
            "v=spf1 include:_spf.google.com ~all".to_string(),
            "google-site-verification=abc123".to_string(),
            "v=jacs; jacs_agent_id=agent-42; alg=SHA-256; enc=hex; jac_public_key_hash=deadbeef"
                .to_string(),
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.com".to_string(),
        ];
        let result = find_jacs_txt_record(records, "example.com").unwrap();
        assert!(
            result.contains("jacs_agent_id=agent-42"),
            "Should extract the JACS record, got: {}",
            result
        );
    }

    #[test]
    fn test_verify_pubkey_embedded_fallback_no_hai_references() {
        // Test that embedded fingerprint verification works without any hai.ai involvement
        let pubkey = b"test-key-for-embedded-verification";
        let digest = pubkey_digest_b64(pubkey);

        let result = verify_pubkey_via_dns_or_embedded(
            pubkey,
            "agent-123",
            None,          // no domain
            Some(&digest), // embedded fingerprint
            false,         // not strict
        );
        assert!(
            result.is_ok(),
            "Embedded verification should succeed: {:?}",
            result
        );
    }
}
