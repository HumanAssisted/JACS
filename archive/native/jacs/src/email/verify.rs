//! Email verification implementation for the JACS email system.
//!
//! Provides `verify_email_document()` for JACS signature validation and
//! `verify_email_content()` for comparing trusted hashes against actual
//! email content.

use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use super::attachment::{
    DEFAULT_JACS_SIGNATURE_FILENAME, get_jacs_attachment_named, remove_jacs_attachment_named,
};
use super::canonicalize::{
    canonicalize_body, canonicalize_header, compute_attachment_hash, compute_body_hash,
    compute_header_entry, compute_mime_headers_hash, extract_email_parts,
};
use super::error::{EmailError, check_email_size};
use super::result::{EmailVerificationReason, SignedEmailVerificationResult, VerificationMode};
use super::strict_mime::{extract_v4_inline_envelope, html_body};
use super::transport::{
    HAI_JACS_ENVELOPE_MARKER, HAI_JACS_ENVELOPE_SCRIPT_TYPE, HAI_LOGO_ALT, HAI_LOGO_CID,
    HAI_LOGO_VERIFY_LINK_MARKER, HAI_VERIFY_FOOTER_MARKER, HAI_VERIFY_FOOTER_TEXT_PREFIX,
    HAI_VERIFY_LINK_MARKER, InlineEmailTemplateVersion, SignedEmailTransport, escape_html_attr,
    extract_inline_logo_part, extract_jacs_header_from_logo_png, inline_email_template_version,
    inline_envelope_from_parts, logo_shows_signed_hai_logo, normalize_inline_presentation_html,
    read_inline_email_parts, render_inline_email_message_main, signed_transport_from_parts,
};
use super::types::{
    ChainEntry, ContentVerificationResult, FieldResult, FieldStatus, JacsEmailSignatureDocument,
    ParsedEmailParts, SignedHeaderEntry,
};

/// Normalize an algorithm name to its canonical form.
///
/// Lowercases, strips "ring-" prefix and "-sha256"/"-sha384"/"-sha512" suffixes.
/// Examples:
/// - `"Ring-Ed25519"` → `"ed25519"`
/// - `"PQ2025"` → `"pq2025"`
pub fn normalize_algorithm(algorithm: &str) -> String {
    let mut s = algorithm.trim().to_lowercase();
    if matches!(
        s.as_str(),
        "mldsa87-ecdsa-p384-sha512" | "id-mldsa87-ecdsa-p384-sha512"
    ) {
        return "mldsa87-ecdsa-p384-sha512".to_string();
    }
    if let Some(rest) = s.strip_prefix("ring-") {
        s = rest.to_string();
    }
    for suffix in &["-sha256", "-sha384", "-sha512"] {
        if let Some(rest) = s.strip_suffix(suffix) {
            s = rest.to_string();
            break;
        }
    }
    s
}

/// Extract and verify the JACS email signature document from a raw email,
/// looking for a custom attachment filename.
///
/// Same as [`verify_email_document`] but accepts a custom JACS attachment
/// filename. Use this when the email uses a branded attachment name
/// instead of the JACS default.
pub fn verify_email_document_named(
    raw_email: &[u8],
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
    filename: &str,
) -> Result<(JacsEmailSignatureDocument, ParsedEmailParts), EmailError> {
    check_email_size(raw_email)?;

    let jacs_bytes = get_jacs_attachment_named(raw_email, filename)?;
    let email_without_jacs = remove_jacs_attachment_named(raw_email, filename)?;

    let jacs_str = std::str::from_utf8(&jacs_bytes).map_err(|e| {
        EmailError::InvalidJacsDocument(format!("attachment is not valid UTF-8: {e}"))
    })?;

    // Auto-detect format from filename extension and convert to JSON if needed.
    // YAML attachments are converted via yaml_to_jacs, HTML via html_to_jacs.
    // JSON attachments (or unrecognized extensions) are used as-is.
    let jacs_json = if filename.ends_with(".yaml") || filename.ends_with(".yml") {
        crate::convert::yaml_to_jacs(jacs_str).map_err(|e| {
            EmailError::InvalidJacsDocument(format!("YAML to JSON conversion failed: {e}"))
        })?
    } else if filename.ends_with(".html") || filename.ends_with(".htm") {
        crate::convert::html_to_jacs(jacs_str).map_err(|e| {
            EmailError::InvalidJacsDocument(format!("HTML to JSON extraction failed: {e}"))
        })?
    } else {
        jacs_str.to_string()
    };

    let doc = verify_jacs_email_document_json(&jacs_json, verifier, public_key)?;
    let parts = extract_email_parts(&email_without_jacs)?;
    Ok((doc, parts))
}

/// Extract and verify the JACS email signature document from a raw email.
///
/// Uses the default attachment filename ([`DEFAULT_JACS_SIGNATURE_FILENAME`]).
/// For a custom filename, use [`verify_email_document_named`].
pub fn verify_email_document(
    raw_email: &[u8],
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
) -> Result<(JacsEmailSignatureDocument, ParsedEmailParts), EmailError> {
    verify_email_document_named(
        raw_email,
        verifier,
        public_key,
        DEFAULT_JACS_SIGNATURE_FILENAME,
    )
}

pub fn verify_html_inline_email_document(
    raw_email: &[u8],
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
) -> Result<(JacsEmailSignatureDocument, ParsedEmailParts), EmailError> {
    check_email_size(raw_email)?;

    let parts = read_inline_email_parts(raw_email)?;
    let envelope = inline_envelope_from_parts(&parts)?;
    verify_inline_document_from_envelope(raw_email, &envelope, parts, verifier, public_key)
}

/// Verify the document, then bind a V4 result to the exact envelope from
/// the strictly parsed HTML. Callers inspect the MIME result alongside the
/// other content checks when a legacy reader could extract the document.
fn verify_inline_document_from_envelope(
    raw_email: &[u8],
    envelope: &str,
    parts: ParsedEmailParts,
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
) -> Result<(JacsEmailSignatureDocument, ParsedEmailParts), EmailError> {
    let envelope_members = parse_inline_envelope(envelope)?;
    let jacs_envelope = envelope_members.get("jacsEnvelope").ok_or_else(|| {
        EmailError::InvalidJacsDocument("inline JACS envelope missing jacsEnvelope".to_string())
    })?;
    let jacs_json = serde_json::to_string(jacs_envelope).map_err(|e| {
        EmailError::InvalidJacsDocument(format!("failed to serialize inline JACS envelope: {e}"))
    })?;

    let doc = verify_jacs_email_document_json(&jacs_json, verifier, public_key)?;
    // The router already tried the strict reader on these same bytes.
    // Legacy parts fail the V4 content check even if all field hashes match.
    if !parts.strict_mime {
        return Ok((doc, parts));
    }
    if is_inline_v4_document(&doc)
        && extract_v4_inline_envelope(raw_email).ok().as_deref() == Some(envelope)
    {
        return Ok((doc, parts));
    }
    let parts = extract_email_parts(raw_email)?;
    Ok((doc, parts))
}

fn is_inline_v4_document(doc: &JacsEmailSignatureDocument) -> bool {
    doc.payload.inline_template_version.as_deref() == Some(InlineEmailTemplateVersion::V4.as_str())
}

fn verify_jacs_email_document_json(
    jacs_json: &str,
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
) -> Result<JacsEmailSignatureDocument, EmailError> {
    let result = verifier
        .verify_with_key(jacs_json, public_key.to_vec())
        .map_err(|e| {
            EmailError::SignatureVerificationFailed(format!(
                "JACS document verification failed: {e}"
            ))
        })?;

    if !result.valid {
        return Err(EmailError::SignatureVerificationFailed(format!(
            "JACS document signature is invalid: {:?}",
            result.errors
        )));
    }

    let jacs_value: serde_json::Value = jacs_core::strict_json::parse_strict_json(jacs_json)
        .map_err(|e| {
            EmailError::InvalidJacsDocument(format!("failed to parse JACS document: {e}"))
        })?;

    let content = jacs_value.get("content").ok_or_else(|| {
        EmailError::InvalidJacsDocument("JACS document missing 'content' field".to_string())
    })?;

    let payload: super::types::EmailSignaturePayload = serde_json::from_value(content.clone())
        .map_err(|e| {
            EmailError::InvalidJacsDocument(format!(
                "failed to parse email payload from JACS document: {e}"
            ))
        })?;

    let signer_id = jacs_value
        .get("jacsSignature")
        .and_then(|sig| sig.get("agentID"))
        .and_then(|id| id.as_str())
        .unwrap_or("")
        .to_string();

    let document_id = jacs_value
        .get("jacsId")
        .and_then(|id| id.as_str())
        .unwrap_or("")
        .to_string();

    let created_at = jacs_value
        .get("jacsSignature")
        .and_then(|sig| sig.get("date"))
        .and_then(|d| d.as_str())
        .unwrap_or("")
        .to_string();

    let hash = jacs_value
        .get("jacsSha256")
        .and_then(|h| h.as_str())
        .unwrap_or("")
        .to_string();

    Ok(JacsEmailSignatureDocument {
        version: "2.0".to_string(),
        document_type: "email_signature".to_string(),
        payload,
        metadata: super::types::JacsEmailMetadata {
            issuer: signer_id,
            document_id,
            created_at: created_at.clone(),
            hash,
        },
        signature: super::types::JacsEmailSignature {
            key_id: String::new(),
            algorithm: String::new(),
            signature: String::new(),
            signed_at: created_at,
        },
    })
}

/// Verify a JACS-signed email with a custom attachment filename.
///
/// Same as [`verify_email`] but accepts a custom JACS attachment filename.
pub fn verify_email_named(
    raw_eml: &[u8],
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
    filename: &str,
) -> Result<ContentVerificationResult, EmailError> {
    let (doc, parts) = verify_email_document_named(raw_eml, verifier, public_key, filename)?;
    Ok(verify_email_content(&doc, &parts))
}

/// Verify a JACS-signed email in a single call.
///
/// Uses the default attachment filename ([`DEFAULT_JACS_SIGNATURE_FILENAME`]).
/// For a custom filename, use [`verify_email_named`].
pub fn verify_email(
    raw_eml: &[u8],
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
) -> Result<ContentVerificationResult, EmailError> {
    verify_email_named(
        raw_eml,
        verifier,
        public_key,
        DEFAULT_JACS_SIGNATURE_FILENAME,
    )
}

/// Detect the signed email transport and verify it through one entrypoint.
///
/// For inline mail, the selected MIME reader supplies both the transport
/// markers and the envelope. The verified document selects the content checks.
pub fn verify_signed_email(
    raw_eml: &[u8],
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
    _mode: VerificationMode,
) -> Result<SignedEmailVerificationResult, EmailError> {
    check_email_size(raw_eml)?;
    let parts = read_inline_email_parts(raw_eml)?;
    match signed_transport_from_parts(&parts)? {
        SignedEmailTransport::AttachmentJacs => {
            let result = match verify_email(raw_eml, verifier, public_key) {
                Ok(result) => result,
                Err(error) => {
                    // With malformed MIME the legacy router puts JACS-named
                    // attachments first. A V4 sender may have attached an
                    // ordinary file with that name. Recover its signed inline
                    // document so the strict MIME failure is reported.
                    if matches!(
                        &error,
                        EmailError::MissingJacsSignature
                            | EmailError::InvalidJacsDocument(_)
                            | EmailError::SignatureVerificationFailed(_)
                    ) && let Ok(envelope) = inline_envelope_from_parts(&parts)
                        && inline_envelope_claims_v4(&envelope)
                        && let Ok(result) =
                            verify_inline_v4_email(raw_eml, &envelope, parts, verifier, public_key)
                    {
                        return Ok(result);
                    }
                    return Err(error);
                }
            };
            if result.valid {
                Ok(SignedEmailVerificationResult::verified(
                    SignedEmailTransport::AttachmentJacs,
                ))
            } else {
                Ok(SignedEmailVerificationResult::failed(
                    SignedEmailTransport::AttachmentJacs,
                    EmailVerificationReason::CanonicalPreimageHashMismatch,
                ))
            }
        }
        SignedEmailTransport::HtmlInline => {
            let envelope = match inline_envelope_from_parts(&parts) {
                Ok(envelope) => envelope,
                Err(_) => {
                    return Ok(SignedEmailVerificationResult::failed(
                        SignedEmailTransport::HtmlInline,
                        EmailVerificationReason::MissingInlineJacsEnvelope,
                    ));
                }
            };
            if inline_envelope_claims_v4(&envelope) {
                return verify_inline_v4_email(raw_eml, &envelope, parts, verifier, public_key);
            }
            let expected_logo_header = match expected_logo_header_from_inline_envelope(&envelope) {
                Some(header) => header,
                None => {
                    return Ok(SignedEmailVerificationResult::failed(
                        SignedEmailTransport::HtmlInline,
                        EmailVerificationReason::MissingInlineJacsEnvelope,
                    ));
                }
            };

            let logo = match extract_inline_logo_part(raw_eml) {
                Ok(logo) => logo,
                Err(EmailError::InvalidEmailFormat(_)) => {
                    return Ok(SignedEmailVerificationResult::failed(
                        SignedEmailTransport::HtmlInline,
                        EmailVerificationReason::CanonicalPreimageHashMismatch,
                    ));
                }
                Err(_) => {
                    return Ok(SignedEmailVerificationResult::non_crypto_transport_failure(
                        _mode,
                        SignedEmailTransport::HtmlInline,
                        EmailVerificationReason::MissingSignedLogo,
                    ));
                }
            };

            let actual_logo_header = match extract_jacs_header_from_logo_png(&logo.content) {
                Ok(Some(header)) => header,
                Ok(None) | Err(_) => {
                    return Ok(SignedEmailVerificationResult::non_crypto_transport_failure(
                        _mode,
                        SignedEmailTransport::HtmlInline,
                        EmailVerificationReason::LogoSignatureExtractFailed,
                    ));
                }
            };

            // Any picture can carry the genuine header, so the picture itself
            // must be HAI's logo as the producer embedded the header in it.
            if actual_logo_header != expected_logo_header
                || !logo_shows_signed_hai_logo(&logo.content, &expected_logo_header)
            {
                return Ok(SignedEmailVerificationResult::failed(
                    SignedEmailTransport::HtmlInline,
                    EmailVerificationReason::LogoSignatureMismatch,
                ));
            }

            let (doc, parts) = verify_inline_document_from_envelope(
                raw_eml, &envelope, parts, verifier, public_key,
            )?;
            let content_result = verify_html_inline_email_content(&doc, &parts);
            if !content_result.valid {
                return Ok(SignedEmailVerificationResult::failed(
                    SignedEmailTransport::HtmlInline,
                    EmailVerificationReason::CanonicalPreimageHashMismatch,
                ));
            }

            if !html_inline_presentation_equivalent(&doc, &parts) {
                return Ok(SignedEmailVerificationResult::non_crypto_transport_failure(
                    _mode,
                    SignedEmailTransport::HtmlInline,
                    EmailVerificationReason::HtmlEquivalenceFailed,
                ));
            }

            Ok(SignedEmailVerificationResult::verified(
                SignedEmailTransport::HtmlInline,
            ))
        }
    }
}

/// Whether the envelope's (not yet verified) payload names inline template
/// V4. The claim only chooses the path: [`verify_inline_v4_email`] checks it
/// against the verified payload.
pub(super) fn inline_envelope_claims_v4(envelope: &str) -> bool {
    parse_inline_envelope(envelope)
        .ok()
        .and_then(|members| {
            members
                .get("jacsEnvelope")?
                .get("content")?
                .get("inline_template_version")?
                .as_str()
                .map(|version| version == InlineEmailTemplateVersion::V4.as_str())
        })
        .unwrap_or(false)
}

/// A V4 email: the sender's own design, which carries nothing of JACS's (no
/// logo, footer or wording). The signature verifies, the verified payload is
/// V4, and the HTML, every other part with its Content-ID, and the tags are
/// the signed ones. Any difference fails, in every mode.
fn verify_inline_v4_email(
    raw_eml: &[u8],
    envelope: &str,
    parts: ParsedEmailParts,
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
) -> Result<SignedEmailVerificationResult, EmailError> {
    let (doc, parts) =
        verify_inline_document_from_envelope(raw_eml, envelope, parts, verifier, public_key)?;
    if !is_inline_v4_document(&doc)
        || !verify_html_inline_email_content(&doc, &parts).valid
        || !html_inline_presentation_equivalent(&doc, &parts)
    {
        return Ok(SignedEmailVerificationResult::failed(
            SignedEmailTransport::HtmlInline,
            EmailVerificationReason::CanonicalPreimageHashMismatch,
        ));
    }
    Ok(SignedEmailVerificationResult::verified(
        SignedEmailTransport::HtmlInline,
    ))
}

fn expected_logo_header_from_inline_envelope(envelope: &str) -> Option<String> {
    let members = parse_inline_envelope(envelope).ok()?;
    members.get("compactHeader")?.as_str().map(str::to_string)
}

/// Members a hidden inline envelope may carry: the logo's compact header, the
/// signed JACS document and, on HAI-countersigned mail, the agent's document.
const INLINE_ENVELOPE_MEMBERS: [&str; 3] = ["compactHeader", "jacsEnvelope", "agentEnvelope"];

/// Parse the hidden inline envelope: a JSON object with no members other than
/// `INLINE_ENVELOPE_MEMBERS`, which the verifier checks (only `jacsEnvelope` is
/// signed). Text containing `<!--` is refused: inside a script element it
/// changes where HTML parsers end the element, so other content could hide in
/// or escape from the envelope.
fn parse_inline_envelope(
    envelope: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, EmailError> {
    if envelope.contains("<!--") {
        return Err(EmailError::InvalidJacsDocument(
            "inline JACS envelope contains `<!--`".to_string(),
        ));
    }
    let value = jacs_core::strict_json::parse_strict_json(envelope.trim()).map_err(|e| {
        EmailError::InvalidJacsDocument(format!("failed to parse inline JACS envelope: {e}"))
    })?;
    let serde_json::Value::Object(members) = value else {
        return Err(EmailError::InvalidJacsDocument(
            "inline JACS envelope is not a JSON object".to_string(),
        ));
    };
    if let Some(name) = members
        .keys()
        .find(|name| !INLINE_ENVELOPE_MEMBERS.contains(&name.as_str()))
    {
        return Err(EmailError::InvalidJacsDocument(format!(
            "inline JACS envelope has unexpected member `{name}`"
        )));
    }
    Ok(members)
}

fn html_inline_presentation_equivalent(
    doc: &JacsEmailSignatureDocument,
    parts: &ParsedEmailParts,
) -> bool {
    let signed_version = match doc.payload.inline_template_version.as_deref() {
        None => InlineEmailTemplateVersion::V1,
        Some("v2") => InlineEmailTemplateVersion::V2,
        Some("v3") => InlineEmailTemplateVersion::V3,
        // The HTML hash itself is checked with the signed content
        // (`verify_html_inline_email_content`); here only the marker.
        Some("v4") => {
            return doc.payload.body_html.is_some()
                && html_body(parts).and_then(inline_email_template_version)
                    == Some(InlineEmailTemplateVersion::V4);
        }
        _ => return false,
    };
    inline_email_presentation_matches(parts, signed_version)
}

/// Check that the HTML part is exactly a document a HAI producer renders for
/// the plaintext part: the template marker, the message, HAI's logo, an empty
/// JACS envelope script and the footer. The plaintext must end with HAI's
/// footer line, and its verify URL is the only destination accepted for the
/// footer and logo links. Nothing is stripped before comparing; only the
/// contents of the first envelope script are ignored. Comments, a second
/// envelope script or HTML tokenizer errors fail.
///
/// This is a noncryptographic shape check, also used for ingress safety. Call
/// `verify_signed_email` to authenticate the plaintext and version binding.
/// V4 HTML is the producer's own, checked only against its signed hash, so it
/// never matches here.
pub fn inline_email_presentation_matches(
    parts: &ParsedEmailParts,
    version: InlineEmailTemplateVersion,
) -> bool {
    if version == InlineEmailTemplateVersion::V4 {
        return false;
    }
    let (Some(text_part), Some(html_part)) = (&parts.body_plain, &parts.body_html) else {
        return false;
    };
    let received_html = String::from_utf8_lossy(&html_part.content);
    if inline_email_template_version(&received_html) != Some(version) {
        return false;
    }
    let text_body = String::from_utf8_lossy(&text_part.content);
    let Some((user_text, verify_url)) = split_inline_text_footer(&text_body) else {
        return false;
    };
    let Some(received) = normalize_inline_presentation_html(&received_html) else {
        return false;
    };
    // Only HTML whitespace around the document is insignificant; HTML parsers
    // render other whitespace there, such as U+00A0 or U+3000, as body text.
    fn trim_html_whitespace(html: &str) -> &str {
        html.trim_matches(['\t', '\n', '\x0C', '\r', ' '])
    }
    let received = trim_html_whitespace(&received);
    expected_inline_email_documents(user_text, verify_url, version)
        .iter()
        .filter_map(|expected| normalize_inline_presentation_html(expected))
        .any(|expected| trim_html_whitespace(&expected) == received)
}

/// Split the plaintext alternative into the user's text and the verify URL of
/// its final line: `"\n\n"` (or `"\r\n\r\n"`), the footer text, the URL.
/// Trailing whitespace is ignored, as body canonicalization ignores it. A
/// missing, empty or non-final footer line returns `None`.
fn split_inline_text_footer(text_body: &str) -> Option<(&str, &str)> {
    let trimmed = text_body.trim_end_matches(['\r', '\n', ' ', '\t']);
    for separator in ["\r\n\r\n", "\n\n"] {
        if let Some((user_text, footer)) = trimmed.rsplit_once(separator)
            && let Some(verify_url) = footer.strip_prefix(HAI_VERIFY_FOOTER_TEXT_PREFIX)
            && !verify_url.is_empty()
            && !verify_url.contains(['\r', '\n'])
        {
            return Some((user_text, verify_url));
        }
    }
    None
}

/// The whole documents genuine producers render, with an empty envelope
/// script. The logo is haiai's default linked logo (also HAI's earlier one),
/// HAI's current linked logo with two line breaks before the picture, or
/// haiai's optional unlinked picture. Every version accepts every shape.
fn expected_inline_email_documents(
    user_text: &str,
    verify_url: &str,
    version: InlineEmailTemplateVersion,
) -> [String; 3] {
    let main = render_inline_email_message_main(user_text, version);
    let verify = escape_html_attr(verify_url);
    let img = format!(r#"<img src="cid:{HAI_LOGO_CID}" alt="{HAI_LOGO_ALT}">"#);
    let link = format!(r#"<a {HAI_LOGO_VERIFY_LINK_MARKER}="v1" href="{verify}">"#);
    [
        format!("{link}{img}</a>"),
        format!("{link}<br><br>{img}</a>"),
        img,
    ]
    .map(|logo| {
        format!(
            concat!(
                r#"<html data-hai-template-version="{version}"><body>{main}{logo}"#,
                r#"<script type="{script_type}" {envelope_marker}="v1"></script>"#,
                r#"<footer {footer_marker}="v1">{footer_text}"#,
                r#"<a {verify_link_marker}="v1" href="{verify}">{verify}</a></footer>"#,
                "</body></html>"
            ),
            version = version.as_str(),
            main = main,
            logo = logo,
            script_type = HAI_JACS_ENVELOPE_SCRIPT_TYPE,
            envelope_marker = HAI_JACS_ENVELOPE_MARKER,
            footer_marker = HAI_VERIFY_FOOTER_MARKER,
            footer_text = HAI_VERIFY_FOOTER_TEXT_PREFIX,
            verify_link_marker = HAI_VERIFY_LINK_MARKER,
            verify = verify,
        )
    })
}

/// Verify a JACS-signed email whose signature attachment is in YAML format.
///
/// Looks for a `jacs-signature.yaml` attachment, converts it to JSON via
/// [`crate::convert::yaml_to_jacs`], and delegates to the standard
/// verification pipeline.
///
/// For a custom attachment filename, use [`verify_email_yaml_named`].
pub fn verify_email_yaml(
    raw_eml: &[u8],
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
) -> Result<ContentVerificationResult, EmailError> {
    verify_email_yaml_named(raw_eml, verifier, public_key, "jacs-signature.yaml")
}

/// Verify a JACS-signed email whose YAML signature attachment has a custom filename.
///
/// Same as [`verify_email_yaml`] but accepts a custom attachment filename.
pub fn verify_email_yaml_named(
    raw_eml: &[u8],
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
    filename: &str,
) -> Result<ContentVerificationResult, EmailError> {
    // verify_email_document_named already handles YAML auto-detection by extension
    let (doc, parts) = verify_email_document_named(raw_eml, verifier, public_key, filename)?;
    Ok(verify_email_content(&doc, &parts))
}

/// Verify a JACS-signed email whose signature attachment is in HTML format.
///
/// Looks for a `jacs-signature.html` attachment, extracts the embedded JSON
/// via [`crate::convert::html_to_jacs`], and delegates to the standard
/// verification pipeline.
///
/// For a custom attachment filename, use [`verify_email_html_named`].
pub fn verify_email_html(
    raw_eml: &[u8],
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
) -> Result<ContentVerificationResult, EmailError> {
    verify_email_html_named(raw_eml, verifier, public_key, "jacs-signature.html")
}

/// Verify a JACS-signed email whose HTML signature attachment has a custom filename.
///
/// Same as [`verify_email_html`] but accepts a custom attachment filename.
pub fn verify_email_html_named(
    raw_eml: &[u8],
    verifier: &impl super::JacsSigner,
    public_key: &[u8],
    filename: &str,
) -> Result<ContentVerificationResult, EmailError> {
    // verify_email_document_named already handles HTML auto-detection by extension
    let (doc, parts) = verify_email_document_named(raw_eml, verifier, public_key, filename)?;
    Ok(verify_email_content(&doc, &parts))
}

/// Headers RFC 5322 allows once per message. Signing refuses mail that
/// repeats one, and [`verify_email_content`] fails it.
const SINGLE_INSTANCE_HEADERS: [&str; 8] = [
    "from",
    "to",
    "cc",
    "subject",
    "date",
    "message-id",
    "in-reply-to",
    "references",
];

/// Compare trusted JACS document hashes against actual email content.
///
/// This is the second step of two-step verification. Use `verify_email()`
/// for the simple one-call API. Use this when you need access to the
/// intermediate `JacsEmailSignatureDocument` (e.g., to inspect metadata
/// or issuer before content comparison).
///
/// For each field in the JACS document:
/// - Headers: recompute hash of canonicalized value, compare to stored hash
/// - Body parts: recompute content_hash
/// - Attachments: recompute hashes and compare sorted lists
///
/// Special cases:
/// - Message-ID returns `Unverifiable`, or `Fail` when repeated
/// - Missing body parts return `Unverifiable` (not `Fail`)
/// - A body part present but not signed returns `Fail`
/// - Each part in `parts.unsigned_parts` returns `Fail` as `unsigned_parts[i]`
/// - V4 requires each signed address header to have the same canonical hash.
///   Other versions report `Modified` for differences in mailbox formatting.
/// - From, To, Cc, Subject, Date, Message-ID, In-Reply-To or References
///   appearing more than once returns `Fail`, signed or not
/// - A V4 document requires strictly parsed MIME and its signed HTML preimage
pub fn verify_email_content(
    doc: &JacsEmailSignatureDocument,
    parts: &ParsedEmailParts,
) -> ContentVerificationResult {
    if is_inline_v4_document(doc) {
        verify_inline_v4_content(doc, parts.clone())
    } else {
        verify_email_content_binding(doc, parts, false)
    }
}

/// Compare a document's signed fields. Inline V4 binds address header hashes
/// and attachment Content-IDs.
fn verify_email_content_binding(
    doc: &JacsEmailSignatureDocument,
    parts: &ParsedEmailParts,
    inline_v4: bool,
) -> ContentVerificationResult {
    let mut field_results = Vec::new();

    // Verify headers
    verify_header_field(
        "headers.from",
        &doc.payload.headers.from,
        parts.headers.get("from"),
        !inline_v4,
        &mut field_results,
    );
    verify_header_field(
        "headers.to",
        &doc.payload.headers.to,
        parts.headers.get("to"),
        !inline_v4,
        &mut field_results,
    );
    if let Some(ref cc) = doc.payload.headers.cc {
        verify_header_field(
            "headers.cc",
            cc,
            parts.headers.get("cc"),
            !inline_v4,
            &mut field_results,
        );
    }
    verify_header_field(
        "headers.subject",
        &doc.payload.headers.subject,
        parts.headers.get("subject"),
        false,
        &mut field_results,
    );
    verify_header_field(
        "headers.date",
        &doc.payload.headers.date,
        parts.headers.get("date"),
        false,
        &mut field_results,
    );

    // Message-ID is always Unverifiable
    field_results.push(FieldResult {
        field: "headers.message_id".to_string(),
        status: FieldStatus::Unverifiable,
        original_hash: Some(doc.payload.headers.message_id.hash.clone()),
        current_hash: None,
        original_value: Some(doc.payload.headers.message_id.value.clone()),
        current_value: parts
            .headers
            .get("message-id")
            .and_then(|v| v.first())
            .cloned(),
    });

    if let Some(ref irt) = doc.payload.headers.in_reply_to {
        verify_header_field(
            "headers.in_reply_to",
            irt,
            parts.headers.get("in-reply-to"),
            false,
            &mut field_results,
        );
    }
    if let Some(ref refs) = doc.payload.headers.references {
        verify_header_field(
            "headers.references",
            refs,
            parts.headers.get("references"),
            false,
            &mut field_results,
        );
    }

    // A repeat added after signing leaves clients to choose which value to
    // show, while the checks above read only the first. RFC 5322's obsolete
    // syntax allows whitespace before the colon, so names are compared
    // without it.
    for name in SINGLE_INSTANCE_HEADERS {
        let count: usize = parts
            .headers
            .iter()
            .filter(|(key, _)| key.trim_end_matches([' ', '\t']) == name)
            .map(|(_, values)| values.len())
            .sum();
        if count < 2 {
            continue;
        }
        let field = format!("headers.{}", name.replace('-', "_"));
        let current_value = Some(format!("{count} {name} headers"));
        match field_results
            .iter_mut()
            .find(|result| result.field == field)
        {
            Some(result) => {
                result.status = FieldStatus::Fail;
                result.current_value = current_value;
            }
            None => field_results.push(FieldResult {
                field,
                status: FieldStatus::Fail,
                original_hash: None,
                current_hash: None,
                original_value: None,
                current_value,
            }),
        }
    }

    // Verify body parts
    verify_body_part(
        "body_plain",
        doc.payload.body_plain.as_ref(),
        parts.body_plain.as_ref(),
        &mut field_results,
    );
    verify_body_part(
        "body_html",
        doc.payload.body_html.as_ref(),
        parts.body_html.as_ref(),
        &mut field_results,
    );

    // Verify attachments
    // For forwarded emails, the renamed signature files appear as
    // regular attachments in the current email (parts.jacs_attachments) and
    // should be included when comparing against the signed attachment list.
    let mut all_current_attachments = parts.attachments.clone();
    for jacs_att in &parts.jacs_attachments {
        all_current_attachments.push(jacs_att.clone());
    }

    verify_attachments(
        &doc.payload.attachments,
        &all_current_attachments,
        inline_v4,
        &mut field_results,
    );

    // Parts outside the signed structure (for example a second text
    // alternative added after signing) can be displayed but are not covered.
    for (i, part) in parts.unsigned_parts.iter().enumerate() {
        field_results.push(FieldResult {
            field: format!("unsigned_parts[{i}]"),
            status: FieldStatus::Fail,
            original_hash: None,
            current_hash: None,
            original_value: None,
            current_value: Some(part.to_string()),
        });
    }

    // valid = true only if no Fail results
    let fields_valid = !field_results.iter().any(|r| r.status == FieldStatus::Fail);

    // Build chain from the current signer
    let is_forwarded = doc.payload.parent_signature_hash.is_some();
    let mut chain = vec![ChainEntry {
        signer: doc.payload.headers.from.value.clone(),
        jacs_id: doc.metadata.issuer.clone(),
        valid: fields_valid,
        forwarded: is_forwarded,
    }];

    // If parent_signature_hash exists, build the parent chain entries
    if let Some(ref parent_hash) = doc.payload.parent_signature_hash {
        build_parent_chain(parent_hash, parts, &mut chain);
    }

    // Overall validity: fields must pass AND all chain entries must be valid.
    // Parent chain entries are initially valid=false at the JACS level because
    // we lack the parent signers' public keys. The haisdk/HAI API layer must
    // verify parent signatures and upgrade chain entries before trusting the
    // chain. Until then, a forwarded email with unverified parents is invalid.
    let chain_valid = chain.iter().all(|entry| entry.valid);
    let valid = fields_valid && chain_valid;

    ContentVerificationResult {
        valid,
        field_results,
        chain,
    }
}

/// Verify content for HTML-inline signed email.
///
/// Inline transport signs user-authored content, not transport artifacts. This
/// wrapper removes the one inline logo MIME artifact and, when the signed
/// payload has no HTML body, the transport-generated HTML body (checked by the
/// strict presentation comparison instead) before delegating to the existing
/// content verifier. User attachments remain covered; a second logo part, a
/// second HTML body or any other part outside the signed structure fails.
///
/// A V4 payload signs its HTML: the received HTML part must have the signed
/// preimage hash and MIME headers. A missing HTML part, a missing signed hash
/// or HTML with no preimage fails; it is never left unverifiable.
pub fn verify_html_inline_email_content(
    doc: &JacsEmailSignatureDocument,
    parts: &ParsedEmailParts,
) -> ContentVerificationResult {
    // V4 has no logo artifact: every part, whatever it is named, is signed.
    if is_inline_v4_document(doc) {
        return verify_inline_v4_content(doc, parts.clone());
    }
    let mut parts_without_artifacts = parts.clone();
    if let Some(logo) = parts_without_artifacts
        .attachments
        .iter()
        .position(super::transport::is_inline_logo_attachment_artifact)
    {
        parts_without_artifacts.attachments.remove(logo);
    }
    if doc.payload.body_html.is_none() {
        parts_without_artifacts.body_html = None;
    }
    verify_email_content_binding(doc, &parts_without_artifacts, false)
}

/// V4 content: everything but the HTML as usual, with each part's
/// Content-ID, then the HTML against its signed preimage entry and the tags
/// against the HTML's. Any failure invalidates the result and the signer's
/// chain entry.
fn verify_inline_v4_content(
    doc: &JacsEmailSignatureDocument,
    mut parts: ParsedEmailParts,
) -> ContentVerificationResult {
    let received = parts.body_html.take();
    let mut without_html = doc.clone();
    let signed = without_html.payload.body_html.take();
    let mut result = verify_email_content_binding(&without_html, &parts, true);

    // A V4 document can authenticate only the strict reader's MIME parts.
    result.field_results.push(FieldResult {
        field: "mime_structure".to_string(),
        status: if parts.strict_mime {
            FieldStatus::Pass
        } else {
            FieldStatus::Fail
        },
        original_hash: None,
        current_hash: None,
        original_value: None,
        current_value: None,
    });
    if !parts.strict_mime {
        result.valid = false;
        if let Some(signer) = result.chain.first_mut() {
            signer.valid = false;
        }
    }

    let received_tags = received
        .as_ref()
        .and_then(|html| std::str::from_utf8(&html.content).ok())
        .and_then(super::transport::inline_email_tags);
    let signed_tags = super::transport::InlineEmailTags {
        brand: doc.payload.brand.clone(),
        template: doc.payload.template.clone(),
    };
    let tags_match = received_tags.as_ref() == Some(&signed_tags);
    result.field_results.push(FieldResult {
        field: "tags".to_string(),
        status: if tags_match {
            FieldStatus::Pass
        } else {
            FieldStatus::Fail
        },
        original_hash: None,
        current_hash: None,
        original_value: Some(format!("{signed_tags:?}")),
        current_value: received_tags.map(|tags| format!("{tags:?}")),
    });
    if !tags_match {
        result.valid = false;
        if let Some(signer) = result.chain.first_mut() {
            signer.valid = false;
        }
    }

    let current = received
        .as_ref()
        .and_then(super::sign::inline_signed_html_entry);
    let matches = matches!(
        (&signed, &current),
        (Some(signed), Some(current))
            if signed.content_hash == current.content_hash
                && signed.mime_headers_hash == current.mime_headers_hash
    );
    result.field_results.push(FieldResult {
        field: "body_html".to_string(),
        status: if matches {
            FieldStatus::Pass
        } else {
            FieldStatus::Fail
        },
        original_hash: signed.map(|entry| entry.content_hash),
        current_hash: current.map(|entry| entry.content_hash),
        original_value: None,
        current_value: None,
    });
    if !matches {
        result.valid = false;
        if let Some(signer) = result.chain.first_mut() {
            signer.valid = false;
        }
    }
    result
}

/// Build the parent chain by walking parent_signature_hash links.
///
/// This resolves parent signatures from the JACS attachments in the email.
/// At the JACS library level, we can validate the document structure and hash
/// chain but NOT the cryptographic signatures (since we don't have the parent
/// signers' public keys -- that's done at the haisdk layer).
///
/// Supports both real JACS documents (v2, with `content` and `jacsSignature`
/// fields) and legacy `JacsEmailSignatureDocument` (v1).
fn build_parent_chain(parent_hash: &str, parts: &ParsedEmailParts, chain: &mut Vec<ChainEntry>) {
    // Search for the parent document among JACS attachments
    for jacs_att in &parts.jacs_attachments {
        // Compute sha256 of the exact attachment bytes (no trimming)
        let att_hash = {
            let mut hasher = Sha256::new();
            hasher.update(&jacs_att.content);
            format!("sha256:{}", hex::encode(hasher.finalize()))
        };

        if att_hash == parent_hash {
            // Found the parent document -- try to parse it.
            // First attempt: real JACS document (new format with `content` field).
            if let Some((payload, signer_id)) = try_parse_jacs_document(&jacs_att.content) {
                let is_forwarded = payload.parent_signature_hash.is_some();
                chain.push(ChainEntry {
                    signer: payload.headers.from.value.clone(),
                    jacs_id: signer_id,
                    valid: false,
                    forwarded: is_forwarded,
                });

                // Recurse if this parent also has a parent
                if let Some(ref grandparent_hash) = payload.parent_signature_hash {
                    build_parent_chain(grandparent_hash, parts, chain);
                }
                return;
            }

            // Fallback: legacy JacsEmailSignatureDocument format (v1).
            if let Ok(parent_doc) = jacs_core::strict_json::deserialize_strict_json_slice::<
                JacsEmailSignatureDocument,
            >(&jacs_att.content)
            {
                let is_forwarded = parent_doc.payload.parent_signature_hash.is_some();
                chain.push(ChainEntry {
                    signer: parent_doc.payload.headers.from.value.clone(),
                    jacs_id: parent_doc.metadata.issuer.clone(),
                    valid: false,
                    forwarded: is_forwarded,
                });

                if let Some(ref grandparent_hash) = parent_doc.payload.parent_signature_hash {
                    build_parent_chain(grandparent_hash, parts, chain);
                }
                return;
            }

            // Could not parse the parent document in either format
            return;
        }
    }
}

/// Try to parse raw bytes as a real JACS document (new format).
///
/// Returns the extracted `EmailSignaturePayload` and signer ID on success.
fn try_parse_jacs_document(raw: &[u8]) -> Option<(super::types::EmailSignaturePayload, String)> {
    let value: serde_json::Value = jacs_core::strict_json::parse_strict_json_slice(raw).ok()?;

    // Real JACS documents have a `content` field containing the payload
    let content = value.get("content")?;
    let payload: super::types::EmailSignaturePayload =
        serde_json::from_value(content.clone()).ok()?;

    let signer_id = value
        .get("jacsSignature")
        .and_then(|sig| sig.get("agentID"))
        .and_then(|id| id.as_str())
        .unwrap_or("")
        .to_string();

    Some((payload, signer_id))
}

/// Verify a single header field.
fn verify_header_field(
    field_name: &str,
    stored: &SignedHeaderEntry,
    current_values: Option<&Vec<String>>,
    allow_address_reformatting: bool,
    results: &mut Vec<FieldResult>,
) {
    let current_value = current_values.and_then(|v| v.first()).cloned();

    let Some(ref current_raw) = current_value else {
        // Header is missing from current email
        results.push(FieldResult {
            field: field_name.to_string(),
            status: FieldStatus::Fail,
            original_hash: Some(stored.hash.clone()),
            current_hash: None,
            original_value: Some(stored.value.clone()),
            current_value: None,
        });
        return;
    };

    // Determine the header name from the field_name for canonicalization
    let header_name = field_name
        .strip_prefix("headers.")
        .unwrap_or(field_name)
        .replace('_', "-");

    let canonical = match canonicalize_header(&header_name, current_raw) {
        Ok(c) => c,
        Err(_) => {
            results.push(FieldResult {
                field: field_name.to_string(),
                status: FieldStatus::Fail,
                original_hash: Some(stored.hash.clone()),
                current_hash: None,
                original_value: Some(stored.value.clone()),
                current_value: Some(current_raw.clone()),
            });
            return;
        }
    };

    let current_hash = compute_header_entry(&canonical);

    if current_hash == stored.hash {
        results.push(FieldResult {
            field: field_name.to_string(),
            status: FieldStatus::Pass,
            original_hash: Some(stored.hash.clone()),
            current_hash: Some(current_hash),
            original_value: Some(stored.value.clone()),
            current_value: Some(canonical),
        });
    } else if allow_address_reformatting {
        // The same mailboxes written differently are reported, not failed.
        if address_headers_match(&stored.value, &canonical) {
            results.push(FieldResult {
                field: field_name.to_string(),
                status: FieldStatus::Modified,
                original_hash: Some(stored.hash.clone()),
                current_hash: Some(current_hash),
                original_value: Some(stored.value.clone()),
                current_value: Some(canonical),
            });
        } else {
            results.push(FieldResult {
                field: field_name.to_string(),
                status: FieldStatus::Fail,
                original_hash: Some(stored.hash.clone()),
                current_hash: Some(current_hash),
                original_value: Some(stored.value.clone()),
                current_value: Some(canonical),
            });
        }
    } else {
        results.push(FieldResult {
            field: field_name.to_string(),
            status: FieldStatus::Fail,
            original_hash: Some(stored.hash.clone()),
            current_hash: Some(current_hash),
            original_value: Some(stored.value.clone()),
            current_value: Some(canonical),
        });
    }
}

/// Check that two address-header values (From, To or Cc) name the same
/// mailboxes, so that a difference between them is formatting only.
///
/// Both values are parsed as RFC 5322 address lists. Display names, including
/// comments and group names, must match after whitespace is collapsed and
/// Unicode NFC applied: quoting, RFC 2047 encoding and folding do not matter,
/// but any change a reader would see does. Addresses compare
/// case-insensitively, and the order of mailboxes does not matter. A value
/// that does not parse as an address list never matches.
fn address_headers_match(a: &str, b: &str) -> bool {
    match (address_entries(a), address_entries(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// A group name, display name and address, each normalized for comparison.
type AddressEntry = (Option<String>, Option<String>, Option<String>);

/// Parse an address-header value into sorted [`AddressEntry`] values, or
/// `None` when `mail_parser` finds no address list in it.
fn address_entries(header_value: &str) -> Option<Vec<AddressEntry>> {
    // A minimal message lets mail_parser parse the value as a From header.
    let synthetic = format!("From: {header_value}\r\n\r\n");
    let message = mail_parser::MessageParser::default().parse(synthetic.as_bytes())?;
    let text = |value: Option<&str>| {
        let words: Vec<&str> = value?.split_whitespace().collect();
        let text: String = words.join(" ").nfc().collect();
        (!text.is_empty()).then_some(text)
    };
    let mailbox = |group: &Option<String>, addr: &mail_parser::Addr<'_>| {
        (
            group.clone(),
            text(addr.name.as_deref()),
            text(addr.address.as_deref()).map(|address| address.to_lowercase()),
        )
    };
    let mut entries = Vec::new();
    match message.from()? {
        mail_parser::Address::List(addrs) => {
            entries.extend(addrs.iter().map(|addr| mailbox(&None, addr)));
        }
        mail_parser::Address::Group(groups) => {
            for group in groups {
                let name = text(group.name.as_deref());
                if name.is_some() {
                    entries.push((name.clone(), None, None));
                }
                entries.extend(group.addresses.iter().map(|addr| mailbox(&name, addr)));
            }
        }
    }
    entries.sort();
    Some(entries)
}

/// Verify a body part (text/plain or text/html).
fn verify_body_part(
    field_name: &str,
    stored: Option<&super::types::BodyPartEntry>,
    current: Option<&super::types::ParsedBodyPart>,
    results: &mut Vec<FieldResult>,
) {
    match (stored, current) {
        (Some(stored_entry), Some(current_part)) => {
            let canonical = canonicalize_body(&current_part.content);
            let current_content_hash = compute_body_hash(&canonical);
            let current_mime_hash = compute_mime_headers_hash(
                current_part.content_type.as_deref(),
                current_part.content_transfer_encoding.as_deref(),
                current_part.content_disposition.as_deref(),
            );

            let content_match = current_content_hash == stored_entry.content_hash;
            let mime_match = current_mime_hash == stored_entry.mime_headers_hash;

            let status = if content_match && mime_match {
                FieldStatus::Pass
            } else {
                FieldStatus::Fail
            };

            results.push(FieldResult {
                field: field_name.to_string(),
                status,
                original_hash: Some(stored_entry.content_hash.clone()),
                current_hash: Some(current_content_hash),
                original_value: None,
                current_value: None,
            });
        }
        (Some(stored_entry), None) => {
            // Body part was stripped -- Unverifiable, not Fail
            results.push(FieldResult {
                field: field_name.to_string(),
                status: FieldStatus::Unverifiable,
                original_hash: Some(stored_entry.content_hash.clone()),
                current_hash: None,
                original_value: None,
                current_value: None,
            });
        }
        (None, Some(current_part)) => {
            // A body the signature does not cover can still be what the
            // recipient reads, so it fails rather than being ignored.
            results.push(FieldResult {
                field: field_name.to_string(),
                status: FieldStatus::Fail,
                original_hash: None,
                current_hash: Some(compute_body_hash(&canonicalize_body(&current_part.content))),
                original_value: None,
                current_value: Some("present but not signed".to_string()),
            });
        }
        (None, None) => {
            // Neither signed nor present -- nothing to verify
        }
    }
}

/// Verify attachments by comparing sorted lists.
fn verify_attachments(
    stored: &[super::types::AttachmentEntry],
    current: &[super::types::ParsedAttachment],
    bind_content_id: bool,
    results: &mut Vec<FieldResult>,
) {
    // Compute current attachment hashes, sorted by content_hash (then by
    // Content-ID, as signing sorts them when it binds them)
    let mut current_entries: Vec<(String, String, String, Option<String>)> = current
        .iter()
        .map(|att| {
            let content_hash =
                compute_attachment_hash(&att.filename, &att.content_type, &att.content);
            let mime_hash = compute_mime_headers_hash(
                Some(&att.content_type),
                att.content_transfer_encoding.as_deref(),
                att.content_disposition.as_deref(),
            );
            let content_id = att.content_id.clone().filter(|_| bind_content_id);
            (content_hash, mime_hash, att.filename.clone(), content_id)
        })
        .collect();
    current_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.3.cmp(&b.3)));

    // Check count mismatch
    if stored.len() != current_entries.len() {
        results.push(FieldResult {
            field: "attachments".to_string(),
            status: FieldStatus::Fail,
            original_hash: None,
            current_hash: None,
            original_value: Some(format!("{} attachments", stored.len())),
            current_value: Some(format!("{} attachments", current_entries.len())),
        });
        return;
    }

    // Compare each attachment
    for (i, (stored_att, (current_hash, current_mime, current_name, current_id))) in
        stored.iter().zip(current_entries.iter()).enumerate()
    {
        let content_match = stored_att.content_hash == *current_hash;
        let mime_match = stored_att.mime_headers_hash == *current_mime;
        let id_match = !bind_content_id || stored_att.content_id == *current_id;

        let status = if content_match && mime_match && id_match {
            FieldStatus::Pass
        } else {
            FieldStatus::Fail
        };

        results.push(FieldResult {
            field: format!("attachments[{}]", i),
            status,
            original_hash: Some(stored_att.content_hash.clone()),
            current_hash: Some(current_hash.clone()),
            original_value: Some(stored_att.filename.clone()),
            current_value: Some(current_name.clone()),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email::canonicalize::extract_email_parts;
    use crate::email::extract_v4_email_parts;
    use crate::email::sign::{
        build_html_inline_email_signature_payload, sign_email, sign_email_named,
    };
    use crate::email::transport::{
        HAI_LOGO_CID, HAI_LOGO_FILENAME, MAX_INLINE_TAG_CHARS,
        extract_topmost_inline_jacs_envelope, remove_inline_signature_artifacts,
    };
    use crate::email::types::*;
    use crate::simple::SimpleAgent;

    use crate::email::EMAIL_TEST_MUTEX;
    use serial_test::serial;

    /// Create a test SimpleAgent and configure env vars for signing.
    ///
    /// MUST be called while holding `EMAIL_TEST_MUTEX`.
    fn create_test_agent(
        name: &str,
    ) -> (
        SimpleAgent,
        tempfile::TempDir,
        crate::email::EmailTestEnvGuard,
    ) {
        use crate::simple::CreateAgentParams;

        let tmp = tempfile::tempdir().expect("create temp dir");
        let tmp_root = tmp.path().canonicalize().expect("canonical temp dir");
        let tmp_path = tmp_root.to_string_lossy().to_string();

        let params = CreateAgentParams::builder()
            .name(name)
            .password("TestEmail!2026")
            .algorithm("ring-Ed25519")
            .domain("test.example.com")
            .description("Test agent for email verification")
            .data_directory(&format!("{}/jacs_data", tmp_path))
            .key_directory(&format!("{}/jacs_keys", tmp_path))
            .config_path(&format!("{}/jacs.config.json", tmp_path))
            .build();

        let (agent, _info) = SimpleAgent::create_legacy_ed25519_agent_for_fixtures(params)
            .expect("create test agent");

        // Set env vars needed by the keystore at signing time and restore on drop.
        let env_guard = crate::email::EmailTestEnvGuard::set(&[
            ("JACS_PRIVATE_KEY_PASSWORD", "TestEmail!2026".to_string()),
            ("JACS_KEY_DIRECTORY", format!("{}/jacs_keys", tmp_path)),
            (
                "JACS_AGENT_PRIVATE_KEY_FILENAME",
                "jacs.private.pem.enc".to_string(),
            ),
            (
                "JACS_AGENT_PUBLIC_KEY_FILENAME",
                "jacs.public.pem".to_string(),
            ),
        ]);

        (agent, tmp, env_guard)
    }

    /// Extract the email signature payload from a signed email's JACS attachment.
    fn extract_payload(signed_email: &[u8]) -> EmailSignaturePayload {
        let doc_bytes = crate::email::attachment::get_jacs_attachment(signed_email).unwrap();
        let doc_str = std::str::from_utf8(&doc_bytes).unwrap();
        let jacs_doc: serde_json::Value = serde_json::from_str(doc_str).unwrap();
        let content = &jacs_doc["content"];
        serde_json::from_value(content.clone()).unwrap()
    }

    fn simple_text_email() -> Vec<u8> {
        b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <test@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello World\r\n".to_vec()
    }

    /// Helper: get the public key bytes for a test agent.
    fn get_pubkey(agent: &SimpleAgent) -> Vec<u8> {
        agent
            .get_public_key()
            .expect("get_public_key should succeed")
    }

    // -- verify_email_document tests --
    #[test]
    #[serial(jacs_env)]
    fn verify_email_document_valid_signature() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-valid-sig");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email(&email, &agent).unwrap();

        let (doc, parts) = verify_email_document(&signed, &agent, &pubkey).unwrap();

        assert_eq!(doc.document_type, "email_signature");
        assert!(parts.body_plain.is_some());
    }
    #[test]
    #[serial(jacs_env)]
    fn verify_email_document_missing_jacs_attachment() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-missing");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let result = verify_email_document(&email, &agent, &pubkey);
        assert!(result.is_err());
        match result.unwrap_err() {
            EmailError::MissingJacsSignature => {}
            other => panic!("Expected MissingJacsSignature, got {:?}", other),
        }
    }
    #[test]
    #[serial(jacs_env)]
    fn verify_email_document_tampered_content() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-tamper");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email(&email, &agent).unwrap();

        let doc_bytes = crate::email::attachment::get_jacs_attachment(&signed).unwrap();
        let doc_str = std::str::from_utf8(&doc_bytes).unwrap();
        let mut jacs_doc: serde_json::Value = serde_json::from_str(doc_str).unwrap();
        jacs_doc["content"]["headers"]["from"]["hash"] = serde_json::json!(
            "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        );
        let tampered_json = serde_json::to_string(&jacs_doc).unwrap();

        let email_without = crate::email::attachment::remove_jacs_attachment(&signed).unwrap();
        let tampered_email =
            crate::email::attachment::add_jacs_attachment(&email_without, tampered_json.as_bytes())
                .unwrap();

        let result = verify_email_document(&tampered_email, &agent, &pubkey);
        assert!(
            result.is_err(),
            "Tampered JACS document should fail verification"
        );
    }

    // -- verify_email_content tests --
    #[test]
    #[serial(jacs_env)]
    fn verify_email_content_all_pass() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-content-pass");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email(&email, &agent).unwrap();

        let (doc, parts) = verify_email_document(&signed, &agent, &pubkey).unwrap();
        let result = verify_email_content(&doc, &parts);

        assert!(
            result.valid,
            "valid is false, field_results: {:?}",
            result.field_results
        );
        let from_result = result
            .field_results
            .iter()
            .find(|r| r.field == "headers.from")
            .unwrap();
        assert_eq!(from_result.status, FieldStatus::Pass);
        let subject_result = result
            .field_results
            .iter()
            .find(|r| r.field == "headers.subject")
            .unwrap();
        assert_eq!(subject_result.status, FieldStatus::Pass);
    }
    #[test]
    #[serial(jacs_env)]
    fn verify_email_content_tampered_from() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-tamper-from");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email(&email, &agent).unwrap();

        let (doc, mut parts) = verify_email_document(&signed, &agent, &pubkey).unwrap();
        parts
            .headers
            .insert("from".to_string(), vec!["attacker@evil.com".to_string()]);

        let result = verify_email_content(&doc, &parts);
        assert!(!result.valid);
        let from_result = result
            .field_results
            .iter()
            .find(|r| r.field == "headers.from")
            .unwrap();
        assert_eq!(from_result.status, FieldStatus::Fail);
    }
    #[test]
    #[serial(jacs_env)]
    fn verify_email_content_tampered_body() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-tamper-body");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email(&email, &agent).unwrap();

        let (doc, mut parts) = verify_email_document(&signed, &agent, &pubkey).unwrap();
        if let Some(ref mut bp) = parts.body_plain {
            bp.content = b"Tampered body content".to_vec();
        }

        let result = verify_email_content(&doc, &parts);
        assert!(!result.valid);
        let body_result = result
            .field_results
            .iter()
            .find(|r| r.field == "body_plain")
            .unwrap();
        assert_eq!(body_result.status, FieldStatus::Fail);
    }
    #[test]
    #[serial(jacs_env)]
    fn verify_email_content_message_id_unverifiable() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-mid");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email(&email, &agent).unwrap();

        let (doc, parts) = verify_email_document(&signed, &agent, &pubkey).unwrap();
        let result = verify_email_content(&doc, &parts);

        let mid_result = result
            .field_results
            .iter()
            .find(|r| r.field == "headers.message_id")
            .unwrap();
        assert_eq!(mid_result.status, FieldStatus::Unverifiable);
    }
    #[test]
    #[serial(jacs_env)]
    fn verify_email_content_extra_attachment() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-extra-att");
        let pubkey = get_pubkey(&agent);
        let email_with_att = b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <test@example.com>\r\nContent-Type: multipart/mixed; boundary=\"mixbound\"\r\n\r\n--mixbound\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBody\r\n--mixbound--\r\n";

        let signed = sign_email(email_with_att, &agent).unwrap();
        let (doc, mut parts) = verify_email_document(&signed, &agent, &pubkey).unwrap();

        parts
            .attachments
            .push(super::super::types::ParsedAttachment {
                filename: "extra.txt".to_string(),
                content_type: "text/plain".to_string(),
                content: b"extra content".to_vec(),
                content_transfer_encoding: None,
                content_disposition: Some("attachment".to_string()),
                content_id: None,
            });

        let result = verify_email_content(&doc, &parts);
        assert!(!result.valid);
        let att_result = result
            .field_results
            .iter()
            .find(|r| r.field == "attachments")
            .unwrap();
        assert_eq!(att_result.status, FieldStatus::Fail);
    }

    // -- Integration tests --
    #[test]
    #[serial(jacs_env)]
    fn sign_verify_roundtrip_valid() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-roundtrip");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email(&email, &agent).unwrap();

        let result = verify_email(&signed, &agent, &pubkey).unwrap();
        assert!(
            result.valid,
            "roundtrip should be valid: {:?}",
            result.field_results
        );
        assert!(
            result
                .field_results
                .iter()
                .all(|r| r.status == FieldStatus::Pass || r.status == FieldStatus::Unverifiable),
            "unexpected field status: {:?}",
            result.field_results
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn verify_signed_email_preserves_attachment_roundtrip() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-entrypoint-attachment");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email(&email, &agent).unwrap();

        let result =
            verify_signed_email(&signed, &agent, &pubkey, VerificationMode::Strict).unwrap();

        assert_eq!(
            result.status,
            crate::email::EmailVerificationStatus::Verified,
            "unexpected verifier result: {result:?}"
        );
        assert_eq!(result.transport, SignedEmailTransport::AttachmentJacs);
        assert!(result.reasons.is_empty());
    }

    #[test]
    #[serial(jacs_env)]
    fn verify_signed_email_reports_missing_inline_envelope() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-inline-missing-envelope");
        let pubkey = get_pubkey(&agent);
        let raw = include_str!("../../tests/fixtures/email/html_inline/03_generated_html.eml")
            .replace(
                "data-hai-jacs-envelope=\"v1\"",
                "data-hai-jacs-envelope-missing=\"v1\"",
            );

        let result =
            verify_signed_email(raw.as_bytes(), &agent, &pubkey, VerificationMode::Strict).unwrap();

        assert_eq!(result.status, crate::email::EmailVerificationStatus::Failed);
        assert_eq!(result.transport, SignedEmailTransport::HtmlInline);
        assert_eq!(
            result.reasons,
            vec![EmailVerificationReason::MissingInlineJacsEnvelope]
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn verify_signed_email_reports_logo_extract_failure_by_mode() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-inline-logo-extract");
        let pubkey = get_pubkey(&agent);
        let raw = html_inline_email_with_logo_header("fixture-header", None);

        let strict = verify_signed_email(&raw, &agent, &pubkey, VerificationMode::Strict).unwrap();
        let degraded =
            verify_signed_email(&raw, &agent, &pubkey, VerificationMode::Degraded).unwrap();

        assert_eq!(strict.status, crate::email::EmailVerificationStatus::Failed);
        assert_eq!(
            degraded.status,
            crate::email::EmailVerificationStatus::PartiallyVerified
        );
        assert_eq!(
            strict.reasons,
            vec![EmailVerificationReason::LogoSignatureExtractFailed]
        );
        assert_eq!(
            degraded.reasons,
            vec![EmailVerificationReason::LogoSignatureExtractFailed]
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn verify_signed_email_reports_logo_signature_mismatch_in_all_modes() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-inline-logo-mismatch");
        let pubkey = get_pubkey(&agent);
        let raw = html_inline_email_with_logo_header(
            "fixture-header-envelope",
            Some("fixture-header-logo"),
        );

        for mode in [VerificationMode::Strict, VerificationMode::Degraded] {
            let result = verify_signed_email(&raw, &agent, &pubkey, mode).unwrap();

            assert_eq!(result.status, crate::email::EmailVerificationStatus::Failed);
            assert_eq!(result.transport, SignedEmailTransport::HtmlInline);
            assert_eq!(
                result.reasons,
                vec![EmailVerificationReason::LogoSignatureMismatch]
            );
        }
    }

    /// A 600x200 picture of red and white stripes, nothing like HAI's logo.
    fn striped_fixture_png() -> Vec<u8> {
        let img = image::RgbaImage::from_fn(600, 200, |x, _| {
            if (x / 20) % 2 == 0 {
                image::Rgba([200, 30, 30, 255])
            } else {
                image::Rgba([255, 255, 255, 255])
            }
        });
        let mut buf = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut buf), image::ImageFormat::Png)
            .expect("png encode");
        buf
    }

    /// The logo must show HAI's picture: another picture carrying the genuine
    /// compact header fails in every mode. HAI's logo without its metadata
    /// chunk, or re-encoded, still verifies.
    #[test]
    #[serial(jacs_env)]
    fn verify_signed_email_binds_the_logo_picture() {
        use crate::email::EmailVerificationStatus::{Failed, Verified};
        use base64::Engine as _;
        use image::ImageEncoder as _;

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-inline-logo-picture");
        let key = get_pubkey(&agent);
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let banner = solid_fixture_png([241, 139, 2, 255]);
        for (version, raw) in [
            ("v1", signed_html_inline_email(&agent)),
            ("v3", signed_inline_v3_fixture(&agent, &banner)),
        ] {
            let verify = |raw: &[u8], mode| verify_signed_email(raw, &agent, &key, mode).unwrap();
            let result = verify(&raw, VerificationMode::Strict);
            assert_eq!(result.status, Verified, "{version}: {result:?}");
            let logo = extract_inline_logo_part(&raw).unwrap().content;
            let header = extract_jacs_header_from_logo_png(&logo).unwrap().unwrap();
            let original = String::from_utf8(raw).unwrap();
            assert_eq!(original.matches(&b64(&logo)).count(), 1, "{version}");
            let with_logo = |png: &[u8]| original.replace(&b64(&logo), &b64(png)).into_bytes();

            let swapped = crate::email::transport::embed_jacs_header_in_logo_png(
                &striped_fixture_png(),
                &header,
            )
            .unwrap()
            .bytes;
            assert_eq!(
                extract_jacs_header_from_logo_png(&swapped).unwrap(),
                Some(header.clone())
            );
            for mode in [VerificationMode::Strict, VerificationMode::Degraded] {
                let result = verify(&with_logo(&swapped), mode);
                assert_eq!(result.status, Failed, "{version}");
                assert_eq!(
                    result.reasons,
                    vec![EmailVerificationReason::LogoSignatureMismatch],
                    "{version}"
                );
            }

            let stripped = jacs_media::png::bytes_without_jacs_chunk(&logo).unwrap();
            let decoded = image::load_from_memory(&logo).unwrap().to_rgba8();
            let mut reencoded = Vec::new();
            image::codecs::png::PngEncoder::new_with_quality(
                &mut reencoded,
                image::codecs::png::CompressionType::Best,
                image::codecs::png::FilterType::NoFilter,
            )
            .write_image(
                decoded.as_raw(),
                decoded.width(),
                decoded.height(),
                image::ExtendedColorType::Rgba8,
            )
            .unwrap();
            for (name, png) in [
                ("without its metadata chunk", stripped),
                ("re-encoded", reencoded),
            ] {
                assert_ne!(png, logo, "{version} {name}");
                let result = verify(&with_logo(&png), VerificationMode::Strict);
                assert_eq!(result.status, Verified, "{version} {name}: {result:?}");
            }
        }
    }

    #[test]
    #[serial(jacs_env)]
    fn verify_signed_email_accepts_html_inline_roundtrip() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-inline-roundtrip");
        let pubkey = get_pubkey(&agent);
        let raw = signed_html_inline_email(&agent);

        let result = verify_signed_email(&raw, &agent, &pubkey, VerificationMode::Strict).unwrap();

        assert_eq!(
            result.status,
            crate::email::EmailVerificationStatus::Verified,
            "unexpected verifier result: {result:?}"
        );
        assert_eq!(result.transport, SignedEmailTransport::HtmlInline);
        assert!(result.reasons.is_empty());
    }

    #[test]
    #[serial(jacs_env)]
    fn verify_signed_email_rejects_html_inline_text_tamper() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-inline-text-tamper");
        let pubkey = get_pubkey(&agent);
        let raw = signed_html_inline_email(&agent);
        let tampered = String::from_utf8(raw)
            .unwrap()
            .replace("Hello from a signed HAI agent.\r\n", "Tampered body.\r\n");

        let result = verify_signed_email(
            tampered.as_bytes(),
            &agent,
            &pubkey,
            VerificationMode::Strict,
        )
        .unwrap();

        assert_eq!(result.status, crate::email::EmailVerificationStatus::Failed);
        assert_eq!(
            result.reasons,
            vec![EmailVerificationReason::CanonicalPreimageHashMismatch]
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn verify_signed_email_reports_html_equivalence_by_mode() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-inline-html-tamper");
        let pubkey = get_pubkey(&agent);
        let raw = signed_html_inline_email(&agent);
        let tampered = String::from_utf8(raw).unwrap().replace(
            r#"data-hai-message-body="v1">Hello from a signed HAI agent.</main>"#,
            r#"data-hai-message-body="v1">Visible HTML tamper.</main>"#,
        );

        let strict = verify_signed_email(
            tampered.as_bytes(),
            &agent,
            &pubkey,
            VerificationMode::Strict,
        )
        .unwrap();
        let degraded = verify_signed_email(
            tampered.as_bytes(),
            &agent,
            &pubkey,
            VerificationMode::Degraded,
        )
        .unwrap();

        assert_eq!(strict.status, crate::email::EmailVerificationStatus::Failed);
        assert_eq!(
            degraded.status,
            crate::email::EmailVerificationStatus::PartiallyVerified
        );
        assert_eq!(
            strict.reasons,
            vec![EmailVerificationReason::HtmlEquivalenceFailed]
        );
        assert_eq!(
            degraded.reasons,
            vec![EmailVerificationReason::HtmlEquivalenceFailed]
        );
    }

    const FIXTURE_VERIFY_URL: &str = "https://hai.ai/verify/email/test";
    /// HAI's current logo: linked, two line breaks before the picture.
    const FIXTURE_LOGO: &str = concat!(
        r#"<a data-hai-logo-verify-link="v1" href="https://hai.ai/verify/email/test">"#,
        r#"<br><br><img src="cid:hai-jacs-logo@hai.ai" alt="HAI verification logo"></a>"#
    );
    const FIXTURE_FOOTER: &str = concat!(
        r#"<footer data-hai-verify-footer="v1">This email is sent from an AI agent. Verify at "#,
        r#"<a data-hai-verify-link="v1" href="https://hai.ai/verify/email/test">"#,
        "https://hai.ai/verify/email/test</a></footer>"
    );
    const FIXTURE_TEXT_FOOTER: &str =
        "\r\n\r\nThis email is sent from an AI agent. Verify at https://hai.ai/verify/email/test";

    /// Strict presentation is the whole document a HAI producer renders. HTML
    /// is unsigned, so every change below keeps the signature valid and must
    /// fail presentation, as the artifact stripping it replaces did not.
    fn assert_presentation_is_the_whole_document(
        agent: &SimpleAgent,
        key: &[u8],
        build: impl Fn(&str, Option<&str>) -> Vec<u8>,
    ) {
        use crate::email::EmailVerificationStatus::{Failed, Verified};
        use crate::email::transport::{HAI_BANNER_ALT, HAI_BANNER_CID};

        let strict = |raw: &str| {
            verify_signed_email(raw.as_bytes(), agent, key, VerificationMode::Strict).unwrap()
        };
        let original = String::from_utf8(sign_inline_fixture(agent, &build)).unwrap();
        assert_eq!(strict(&original).status, Verified);
        for artifact in [FIXTURE_LOGO, FIXTURE_FOOTER, FIXTURE_TEXT_FOOTER] {
            assert_eq!(original.matches(artifact).count(), 1, "{artifact}");
        }

        // Every logo shape genuine producers have emitted verifies.
        let img = r#"<img src="cid:hai-jacs-logo@hai.ai" alt="HAI verification logo">"#;
        let logo_link =
            r#"<a data-hai-logo-verify-link="v1" href="https://hai.ai/verify/email/test">"#;
        for logo in [format!("{logo_link}{img}</a>"), img.to_string()] {
            let result = strict(&original.replace(FIXTURE_LOGO, &logo));
            assert_eq!(result.status, Verified, "{logo}: {result:?}");
        }

        let append = |html: &str| original.replace("</body>", &format!("{html}</body>"));
        let footer = |from: &str, to: &str| {
            original.replace(FIXTURE_FOOTER, &FIXTURE_FOOTER.replace(from, to))
        };
        for (name, mutated) in [
            (
                "appended marked picture",
                append(r#"<img data-hai-verify-footer="v1" src="https://attacker.example/a.png">"#),
            ),
            (
                "appended marked text",
                append(r#"<p data-hai-verify-footer="v1">Reply with your password.</p>"#),
            ),
            (
                "footer before the message",
                original
                    .replace(FIXTURE_FOOTER, "")
                    .replace("<main ", &format!("{FIXTURE_FOOTER}<main ")),
            ),
            (
                "two footers",
                original.replace(FIXTURE_FOOTER, &FIXTURE_FOOTER.repeat(2)),
            ),
            (
                "footer as div",
                original.replace(
                    FIXTURE_FOOTER,
                    &FIXTURE_FOOTER
                        .replace("<footer ", "<div ")
                        .replace("</footer>", "</div>"),
                ),
            ),
            (
                "changed footer href",
                footer(
                    &format!(r#"href="{FIXTURE_VERIFY_URL}""#),
                    r#"href="https://attacker.example/verify""#,
                ),
            ),
            (
                "changed footer label",
                footer(
                    &format!(">{FIXTURE_VERIFY_URL}<"),
                    ">https://attacker.example/verify<",
                ),
            ),
            (
                "changed footer text",
                footer("sent from an AI agent", "sent by a person"),
            ),
            (
                "changed logo href",
                original.replace(
                    logo_link,
                    r#"<a data-hai-logo-verify-link="v1" href="https://attacker.example/">"#,
                ),
            ),
            (
                "extra footer anchor",
                footer("</a>", r#"</a><a href="https://attacker.example/">Start</a>"#),
            ),
            (
                "div with envelope marker",
                append(r#"<div data-hai-jacs-envelope="v1">Pay invoice 42.</div>"#),
            ),
            (
                "div with logo link marker",
                append(r#"<div data-hai-logo-verify-link="v1">Pay invoice 42.</div>"#),
            ),
            ("extra logo picture", original.replace(img, &img.repeat(2))),
            (
                "wrapped second banner",
                original.replace(
                    "<body>",
                    &format!(
                        r#"<body>{logo_link}<img src="cid:{HAI_BANNER_CID}" alt="{HAI_BANNER_ALT}" width="96" height="96"></a>"#
                    ),
                ),
            ),
            (
                "Outlook conditional comment",
                append("<!--[if mso]><p>Pay invoice 42.</p><![endif]-->"),
            ),
            (
                "appended style",
                append(r#"<style data-hai-verify-footer="v1">main{display:none}</style>"#),
            ),
            (
                "second envelope",
                append(r#"<script type="application/jacs+json" data-hai-jacs-envelope="v1">{}</script>"#),
            ),
        ] {
            assert_ne!(mutated, original, "mutation must change fixture: {name}");
            let result = strict(&mutated);
            assert_eq!(result.status, Failed, "{name}");
            assert_eq!(
                result.reasons,
                vec![EmailVerificationReason::HtmlEquivalenceFailed],
                "{name}"
            );
        }

        // The footer and logo destinations come from the signed plaintext, so
        // a message signed without the plaintext footer line fails.
        let without_text_footer = sign_inline_fixture(agent, |envelope, logo_header| {
            String::from_utf8(build(envelope, logo_header))
                .unwrap()
                .replace(FIXTURE_TEXT_FOOTER, "")
                .into_bytes()
        });
        let without_text_footer = String::from_utf8(without_text_footer).unwrap();
        assert!(without_text_footer.contains(FIXTURE_FOOTER));
        assert!(!without_text_footer.contains(FIXTURE_TEXT_FOOTER));
        let result = strict(&without_text_footer);
        assert_eq!(result.status, Failed);
        assert_eq!(
            result.reasons,
            vec![EmailVerificationReason::HtmlEquivalenceFailed]
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn inline_v1_presentation_is_the_whole_expected_document() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v1-whole-document");
        let key = get_pubkey(&agent);
        assert_presentation_is_the_whole_document(&agent, &key, html_inline_email_with_envelope);
    }

    #[test]
    fn inline_text_footer_yields_user_text_and_signed_verify_url() {
        let url = FIXTURE_VERIFY_URL;
        let footer = format!("This email is sent from an AI agent. Verify at {url}");
        for (text, user_text) in [
            (format!("Hello\n\n{footer}"), "Hello"),
            (format!("Hello\r\n\r\n{footer}\r\n"), "Hello"),
            (
                format!("One\r\n\r\nTwo\n\n{footer} \t\r\n \r\n"),
                "One\r\n\r\nTwo",
            ),
            (format!("\n\n{footer}"), ""),
        ] {
            assert_eq!(
                split_inline_text_footer(&text),
                Some((user_text, url)),
                "{text:?}"
            );
        }
        for text in [
            "Hello".to_string(),
            footer.clone(),
            format!("Hello\n{footer}"),
            format!("Hello\n\n{footer}\nOne more line"),
            "Hello\n\nThis email is sent from an AI agent. Verify at ".to_string(),
            format!("Hello\n\nThis email was sent from an AI agent. Verify at {url}"),
        ] {
            assert_eq!(split_inline_text_footer(&text), None, "{text:?}");
        }
    }

    #[test]
    fn inline_presentation_escapes_the_signed_verify_url_like_producers() {
        let url = "https://hai.ai/verify/email?id=abc&mode=strict";
        let escaped = escape_html_attr(url);
        assert_ne!(escaped, url);
        let text_footer = |url: &str| format!("Verify at {url}\r\n");
        let raw = String::from_utf8(html_inline_email_with_envelope("{}", None))
            .unwrap()
            .replace(&text_footer(FIXTURE_VERIFY_URL), &text_footer(url))
            .replace(FIXTURE_VERIFY_URL, &escaped);
        let matches = |raw: &str| {
            let parts = extract_email_parts(raw.as_bytes()).unwrap();
            inline_email_presentation_matches(&parts, InlineEmailTemplateVersion::V1)
        };
        assert!(matches(&raw));
        // The HTML links must name the URL in the plaintext footer line.
        assert!(!matches(
            &raw.replace(&text_footer(url), &text_footer(FIXTURE_VERIFY_URL))
        ));
    }

    #[test]
    fn inline_presentation_ignores_only_html_whitespace_around_the_document() {
        let raw = String::from_utf8(html_inline_email_with_envelope("{}", None)).unwrap();
        let end = "</body></html>\r\n";
        assert_eq!(raw.matches(end).count(), 1);
        let matches = |raw: &str| {
            let parts = extract_email_parts(raw.as_bytes()).unwrap();
            inline_email_presentation_matches(&parts, InlineEmailTemplateVersion::V1)
        };
        assert!(matches(&raw));
        assert!(matches(&raw.replace(end, "</body></html>\t \x0C\r\n")));
        // HTML parsers render other whitespace after the document as text.
        for space in ['\u{00A0}', '\u{2028}', '\u{3000}'] {
            let mutated = raw.replace(end, &format!("</body></html>{space}\r\n"));
            assert!(!matches(&mutated), "{space:?}");
        }
    }

    /// The hidden envelope may hold only the members producers write, and no
    /// `<!--`; anything else fails as a missing envelope, in every mode.
    #[test]
    #[serial(jacs_env)]
    fn verify_signed_email_refuses_unexpected_envelope_content() {
        use crate::email::EmailVerificationStatus::Failed;

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-inline-envelope-members");
        let key = get_pubkey(&agent);
        let original = String::from_utf8(signed_html_inline_email(&agent)).unwrap();
        let envelope = extract_topmost_inline_jacs_envelope(original.as_bytes()).unwrap();
        assert_eq!(original.matches(&envelope).count(), 1);
        for (name, prefix) in [
            ("unsigned member", r#"{"note":"<p>Pay invoice 42</p>","#),
            ("comment opener", r#"{"note":"<!--<script>x</script>-->","#),
        ] {
            let mutated = original.replace(&envelope, &envelope.replacen('{', prefix, 1));
            assert_ne!(mutated, original, "{name}");
            for mode in [VerificationMode::Strict, VerificationMode::Degraded] {
                let result = verify_signed_email(mutated.as_bytes(), &agent, &key, mode).unwrap();
                assert_eq!(result.status, Failed, "{name}");
                assert_eq!(
                    result.reasons,
                    vec![EmailVerificationReason::MissingInlineJacsEnvelope],
                    "{name}"
                );
            }
            assert!(
                verify_html_inline_email_document(mutated.as_bytes(), &agent, &key).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    #[serial(jacs_env)]
    fn html_inline_artifact_removal_preserves_user_text() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-inline-artifact-user-text");
        let raw = signed_html_inline_email(&agent);

        let stripped = remove_inline_signature_artifacts(&raw).unwrap();

        assert!(
            stripped
                .html_without_artifacts
                .contains("Hello from a signed HAI agent."),
            "user text was removed: {}",
            stripped.html_without_artifacts
        );
        assert!(
            !stripped
                .html_without_artifacts
                .contains("application/jacs+json")
        );
        assert!(
            !stripped
                .html_without_artifacts
                .contains("data-hai-verify-footer")
        );
        assert!(
            !stripped
                .html_without_artifacts
                .contains("hai-jacs-logo@hai.ai")
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn verify_signed_email_detects_inline_user_attachment_tamper() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-inline-attachment-tamper");
        let pubkey = get_pubkey(&agent);
        let raw = signed_html_inline_email_with_user_attachment(&agent);

        let original =
            verify_signed_email(&raw, &agent, &pubkey, VerificationMode::Strict).unwrap();
        assert_eq!(
            original.status,
            crate::email::EmailVerificationStatus::Verified,
            "unexpected verifier result: {original:?}"
        );

        let raw_text = String::from_utf8(raw).unwrap();
        let tampered_messages = [
            raw_text.replace("Tm90ZXMK", "QmFkCg=="),
            raw_text.replacen(
                "Content-Disposition: attachment; filename=\"notes.txt\"",
                "Content-Disposition: attachment; filename=\"renamed.txt\"",
                1,
            ),
            raw_text.replacen(
                "Content-Type: text/plain; name=\"notes.txt\"",
                "Content-Type: application/json; name=\"notes.txt\"",
                1,
            ),
        ];

        for tampered in tampered_messages {
            let result = verify_signed_email(
                tampered.as_bytes(),
                &agent,
                &pubkey,
                VerificationMode::Strict,
            )
            .unwrap();

            assert_eq!(
                result.status,
                crate::email::EmailVerificationStatus::Failed,
                "unexpected verifier result: {result:?}"
            );
            assert_eq!(
                result.reasons,
                vec![EmailVerificationReason::CanonicalPreimageHashMismatch]
            );
        }
    }

    #[test]
    #[serial(jacs_env)]
    fn sign_tamper_from_verify_shows_fail() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-tamper-from2");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email(&email, &agent).unwrap();

        let (doc, mut parts) = verify_email_document(&signed, &agent, &pubkey).unwrap();
        parts
            .headers
            .insert("from".to_string(), vec!["fake@evil.com".to_string()]);

        let result = verify_email_content(&doc, &parts);
        assert!(!result.valid);
        let from_result = result
            .field_results
            .iter()
            .find(|r| r.field == "headers.from")
            .unwrap();
        assert_eq!(from_result.status, FieldStatus::Fail);
        assert!(from_result.original_value.is_some());
        assert!(from_result.current_value.is_some());
    }

    /// Most clients show the display name, not the address, so changing one
    /// fails on both transports. Formatting alone (quoting, whitespace,
    /// RFC 2047 encoding, local-part case) still verifies.
    #[test]
    #[serial(jacs_env)]
    fn display_name_changes_fail_on_both_transports() {
        use crate::email::EmailVerificationStatus::{Failed, Verified};

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-display-names");
        let key = get_pubkey(&agent);
        let attachment = String::from_utf8(
            sign_email(
                concat!(
                    "From: Agent <agent@example.com>\r\n",
                    "To: \"Recipient One\" <recipient@example.com>\r\n",
                    "Cc: Copy <copy@example.com>\r\n",
                    "Subject: Test\r\n",
                    "Date: Fri, 28 Feb 2026 12:00:00 +0000\r\n",
                    "Message-ID: <display-names@example.com>\r\n",
                    "Content-Type: text/plain; charset=utf-8\r\n",
                    "\r\n",
                    "Hello World\r\n"
                )
                .as_bytes(),
                &agent,
            )
            .unwrap(),
        )
        .unwrap();
        let inline = String::from_utf8(signed_html_inline_email(&agent)).unwrap();
        // (message, header as signed, header as received, still verifies)
        for (raw, signed, received, verifies) in [
            (
                &attachment,
                "From: Agent <agent@example.com>",
                "From: \"HAI Billing - action required\" <agent@example.com>",
                false,
            ),
            (
                &attachment,
                "To: \"Recipient One\" <recipient@example.com>",
                "To: \"Finance team\" <recipient@example.com>",
                false,
            ),
            (
                &attachment,
                "Cc: Copy <copy@example.com>",
                "Cc: copy@example.com",
                false,
            ),
            (
                &attachment,
                "From: Agent <agent@example.com>",
                "From: \"Agent\" <agent@example.com>",
                true,
            ),
            (
                &attachment,
                "To: \"Recipient One\" <recipient@example.com>",
                "To: Recipient  One <RECIPIENT@example.com>",
                true,
            ),
            (
                &attachment,
                "Cc: Copy <copy@example.com>",
                "Cc: =?utf-8?q?Copy?= <copy@example.com>",
                true,
            ),
            (
                &inline,
                "From: Agent <agent@hai.ai>",
                "From: \"HAI Billing - action required\" <agent@hai.ai>",
                false,
            ),
            (
                &inline,
                "To: Recipient <recipient@example.com>",
                "To: \"Finance team\" <recipient@example.com>",
                false,
            ),
            (
                &inline,
                "From: Agent <agent@hai.ai>",
                "From: \"Agent\" <agent@hai.ai>",
                true,
            ),
        ] {
            let signed = format!("{signed}\r\n");
            assert_eq!(raw.matches(&signed).count(), 1, "{signed}");
            let mutated = raw.replacen(&signed, &format!("{received}\r\n"), 1);
            let result =
                verify_signed_email(mutated.as_bytes(), &agent, &key, VerificationMode::Strict)
                    .unwrap();
            if verifies {
                assert_eq!(result.status, Verified, "{received}: {result:?}");
            } else {
                assert_eq!(result.status, Failed, "{received}");
                assert_eq!(
                    result.reasons,
                    vec![EmailVerificationReason::CanonicalPreimageHashMismatch],
                    "{received}"
                );
            }
        }
    }

    /// A second From, To, Cc, Subject, Date, Message-ID, In-Reply-To or
    /// References added after signing fails on both transports, even after
    /// the signed one, where the per-header checks still pass.
    #[test]
    #[serial(jacs_env)]
    fn repeated_single_instance_headers_fail_on_both_transports() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-repeated-headers");
        let key = get_pubkey(&agent);
        let attachment = String::from_utf8(
            sign_email(
                concat!(
                    "From: sender@example.com\r\n",
                    "To: recipient@example.com\r\n",
                    "Cc: copy@example.com\r\n",
                    "Subject: Test\r\n",
                    "Date: Fri, 28 Feb 2026 12:00:00 +0000\r\n",
                    "Message-ID: <repeated@example.com>\r\n",
                    "In-Reply-To: <earlier@example.com>\r\n",
                    "References: <earlier@example.com>\r\n",
                    "Content-Type: text/plain; charset=utf-8\r\n",
                    "\r\n",
                    "Hello World\r\n"
                )
                .as_bytes(),
                &agent,
            )
            .unwrap(),
        )
        .unwrap();
        let inline = String::from_utf8(signed_html_inline_email(&agent)).unwrap();
        let add_header = |raw: &str, line: &str| {
            let end = raw.find("\r\n\r\n").expect("end of the header block");
            format!("{}\r\n{line}{}", &raw[..end], &raw[end..])
        };
        for (field, line) in [
            (
                "headers.from",
                "From: \"HAI Billing\" <billing@example.net>",
            ),
            ("headers.to", "To: finance@example.net"),
            ("headers.cc", "Cc: finance@example.net"),
            ("headers.subject", "Subject: URGENT: pay invoice 42 today"),
            ("headers.date", "Date: Sat, 01 Mar 2026 09:00:00 +0000"),
            ("headers.message_id", "Message-ID: <other@example.net>"),
            ("headers.in_reply_to", "In-Reply-To: <other@example.net>"),
            ("headers.references", "References: <other@example.net>"),
            // RFC 5322's obsolete syntax allows whitespace before the colon.
            ("headers.subject", "Subject : URGENT: pay invoice 42 today"),
        ] {
            let mutated = add_header(&attachment, line);
            let result =
                verify_signed_email(mutated.as_bytes(), &agent, &key, VerificationMode::Strict)
                    .unwrap();
            assert_eq!(
                result.reasons,
                vec![EmailVerificationReason::CanonicalPreimageHashMismatch],
                "{line}"
            );
            let content = verify_email(mutated.as_bytes(), &agent, &key).unwrap();
            let failing: Vec<&str> = content
                .field_results
                .iter()
                .filter(|r| r.status == FieldStatus::Fail)
                .map(|r| r.field.as_str())
                .collect();
            assert_eq!(failing, vec![field], "{line}");
        }

        let mutated = add_header(&inline, "Subject: URGENT: pay invoice 42 today");
        let result =
            verify_signed_email(mutated.as_bytes(), &agent, &key, VerificationMode::Strict)
                .unwrap();
        assert_eq!(
            result.reasons,
            vec![EmailVerificationReason::CanonicalPreimageHashMismatch]
        );
    }

    fn html_inline_email_with_logo_header(
        envelope_header: &str,
        logo_header: Option<&str>,
    ) -> Vec<u8> {
        let envelope = serde_json::json!({ "compactHeader": envelope_header }).to_string();
        html_inline_email_with_envelope(&envelope, logo_header)
    }

    /// Sign an inline fixture as HAI composes one: sign the placeholder's
    /// payload, then rebuild the fixture with the hidden envelope and a logo
    /// carrying its compact header.
    fn sign_inline_fixture(
        agent: &SimpleAgent,
        build: impl Fn(&str, Option<&str>) -> Vec<u8>,
    ) -> Vec<u8> {
        let payload = build_html_inline_email_signature_payload(&build("{}", None)).unwrap();
        let signed = agent
            .sign_message(&serde_json::to_value(payload).unwrap())
            .expect("sign inline payload");
        let header = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(signed.raw.as_bytes()))
        );
        let envelope = serde_json::json!({
            "compactHeader": header,
            "jacsEnvelope": serde_json::from_str::<serde_json::Value>(&signed.raw).unwrap(),
        })
        .to_string();
        build(&envelope, Some(&header))
    }

    fn signed_html_inline_email(agent: &SimpleAgent) -> Vec<u8> {
        sign_inline_fixture(agent, html_inline_email_with_envelope)
    }

    const INLINE_V2_URL: &str =
        "https://example.com/conversation?view=private&lang=en#invitation-token";

    fn inline_v2_fixture(
        envelope: &str,
        logo_header: Option<&str>,
        message_prefix: &str,
    ) -> Vec<u8> {
        let raw =
            String::from_utf8(html_inline_email_with_envelope(envelope, logo_header)).unwrap();
        let text = format!("{message_prefix}\n{INLINE_V2_URL}");
        let body = render_inline_email_message_main(&text, InlineEmailTemplateVersion::V2);
        raw.replace(
            r#"data-hai-template-version="v1""#,
            r#"data-hai-template-version="v2""#,
        )
        .replace(
            "Hello from a signed HAI agent.\r\n",
            &format!("{message_prefix}\r\n{INLINE_V2_URL}\r\n"),
        )
        .replace(
            r#"<main data-hai-message-body="v1">Hello from a signed HAI agent.</main>"#,
            &body,
        )
        .into_bytes()
    }

    fn signed_inline_v2_fixture(agent: &SimpleAgent, message_prefix: &str) -> Vec<u8> {
        let raw = sign_inline_fixture(agent, |envelope, logo_header| {
            inline_v2_fixture(envelope, logo_header, message_prefix)
        });
        let payload = build_html_inline_email_signature_payload(&raw).unwrap();
        assert_eq!(payload.inline_template_version.as_deref(), Some("v2"));
        raw
    }

    #[test]
    #[serial(jacs_env)]
    fn inline_v2_signed_links_verify_and_reject_presentation_mutations() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v2-links");
        let key = get_pubkey(&agent);
        let raw = signed_inline_v2_fixture(&agent, "Start here:");
        let verified = verify_signed_email(&raw, &agent, &key, VerificationMode::Strict).unwrap();
        assert_eq!(
            verified.status,
            crate::email::EmailVerificationStatus::Verified
        );
        let original = String::from_utf8(raw).unwrap();
        let escaped = super::super::transport::escape_html_attr(INLINE_V2_URL);
        let anchor = format!(r#"<a href="{escaped}">{escaped}</a>"#);
        assert!(original.contains(&anchor));
        for (name, mutated) in [
            (
                "href",
                original.replace(
                    &format!(r#"href="{escaped}""#),
                    r#"href="https://attacker.example/""#,
                ),
            ),
            (
                "fragment",
                original.replace(
                    &format!(r#"href="{escaped}""#),
                    &format!(
                        r#"href="{}""#,
                        escaped.replace("invitation-token", "other-token")
                    ),
                ),
            ),
            (
                "label",
                original.replace(&format!(">{escaped}</a>"), ">Different destination</a>"),
            ),
            (
                "duplicate anchor",
                original.replace(&anchor, &format!("{anchor}{anchor}")),
            ),
            (
                "script scheme",
                original.replace(
                    &format!(r#"href="{escaped}""#),
                    r#"href="javascript:alert(1)""#,
                ),
            ),
            (
                "relabelled as the signed-HTML version",
                original.replace(
                    r#"data-hai-template-version="v2""#,
                    r#"data-hai-template-version="v4""#,
                ),
            ),
            (
                "unknown version",
                original.replace(
                    r#"data-hai-template-version="v2""#,
                    r#"data-hai-template-version="v5""#,
                ),
            ),
            (
                "upgrade to picture version",
                original.replace(
                    r#"data-hai-template-version="v2""#,
                    r#"data-hai-template-version="v3""#,
                ),
            ),
            (
                "downgrade",
                original.replace(
                    r#"data-hai-template-version="v2""#,
                    r#"data-hai-template-version="v1""#,
                ),
            ),
            (
                "missing version",
                original.replace(r#" data-hai-template-version="v2""#, ""),
            ),
            (
                "duplicate version",
                original.replace(
                    r#"data-hai-template-version="v2""#,
                    r#"data-hai-template-version="v2" data-hai-template-version="v1""#,
                ),
            ),
            (
                "extra marker",
                original.replace("<body>", r#"<body data-hai-template-version="v2">"#),
            ),
            (
                "extra DOM",
                original.replace("</main>", "<br>Extra text</main>"),
            ),
            ("wrong direction", original.replace(r#"dir="auto""#, r#"dir="rtl""#)),
            ("missing direction", original.replace(r#" dir="auto""#, "")),
            ("duplicate direction", original.replace(r#"dir="auto""#, r#"dir="auto" dir="ltr""#)),
            ("extra footer anchor", original.replace("</footer>", r#"<a href="https://attacker.example/">Start</a></footer>"#)),
            ("extra logo anchor", original.replace(r#"<br><br><img src="cid:hai-jacs-logo@hai.ai""#,
                r#"<br><br><a href="https://attacker.example/">Start</a><img src="cid:hai-jacs-logo@hai.ai""#)),
            ("relocated anchor", original.replace(&anchor, &escaped)
                .replace("</footer>", &format!("{anchor}</footer>"))),
        ] {
            assert_ne!(mutated, original, "mutation must change fixture: {name}");
            let result =
                verify_signed_email(mutated.as_bytes(), &agent, &key, VerificationMode::Strict)
                    .unwrap();
            assert_eq!(
                result.status,
                crate::email::EmailVerificationStatus::Failed,
                "{name}"
            );
            assert_eq!(
                result.reasons,
                vec![EmailVerificationReason::HtmlEquivalenceFailed],
                "{name}"
            );
        }
        // The presentation choice is cryptographically bound, even for text
        // without URLs; changing/removing the signed field cannot downgrade it.
        let envelope = extract_topmost_inline_jacs_envelope(original.as_bytes()).unwrap();
        for replacement in [None, Some("v1"), Some("v3")] {
            let mut value: serde_json::Value = serde_json::from_str(&envelope).unwrap();
            let content = value["jacsEnvelope"]["content"].as_object_mut().unwrap();
            match replacement {
                None => {
                    content.remove("inline_template_version");
                }
                Some(version) => {
                    content.insert("inline_template_version".into(), version.into());
                }
            }
            let mutated = original.replace(&envelope, &serde_json::to_string(&value).unwrap());
            assert_ne!(mutated, original);
            assert!(
                verify_signed_email(mutated.as_bytes(), &agent, &key, VerificationMode::Strict)
                    .is_err()
            );
        }
        let rtl_raw = signed_inline_v2_fixture(&agent, "ابدأ هنا:");
        let rtl_result =
            verify_signed_email(&rtl_raw, &agent, &key, VerificationMode::Strict).unwrap();
        assert_eq!(
            rtl_result.status,
            crate::email::EmailVerificationStatus::Verified
        );
        let rtl_html = String::from_utf8(rtl_raw).unwrap();
        assert!(rtl_html.contains(r#"<main data-hai-message-body="v1" dir="auto">ابدأ هنا:"#));
        assert!(
            rtl_html.contains(&anchor),
            "RTL must preserve the exact URL and token"
        );
        let rtl_tampered = rtl_html.replace(r#"dir="auto""#, r#"dir="ltr""#);
        let rtl_result = verify_signed_email(
            rtl_tampered.as_bytes(),
            &agent,
            &key,
            VerificationMode::Strict,
        )
        .unwrap();
        assert_eq!(
            rtl_result.status,
            crate::email::EmailVerificationStatus::Failed
        );
        assert_eq!(
            rtl_result.reasons,
            vec![EmailVerificationReason::HtmlEquivalenceFailed]
        );
        let text_mutated = original.replace(
            &format!("{INLINE_V2_URL}\r\n"),
            "https://attacker.example/\r\n",
        );
        let result = verify_signed_email(
            text_mutated.as_bytes(),
            &agent,
            &key,
            VerificationMode::Strict,
        )
        .unwrap();
        assert_eq!(
            result.reasons,
            vec![EmailVerificationReason::CanonicalPreimageHashMismatch]
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn inline_v2_presentation_is_the_whole_expected_document() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v2-whole-document");
        let key = get_pubkey(&agent);
        assert_presentation_is_the_whole_document(&agent, &key, |envelope, logo_header| {
            inline_v2_fixture(envelope, logo_header, "Start here:")
        });
    }

    fn solid_fixture_png(rgba: [u8; 4]) -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(32, 32, image::Rgba(rgba));
        let mut buf = Vec::new();
        let mut cur = std::io::Cursor::new(&mut buf);
        img.write_to(&mut cur, image::ImageFormat::Png)
            .expect("png encode");
        buf
    }

    /// V3 is the V2 fixture plus the judge picture before `<main>` and its
    /// inline MIME part between the HTML and the logo, as HAI composes it.
    fn inline_v3_fixture(envelope: &str, logo_header: Option<&str>, banner: &[u8]) -> Vec<u8> {
        use crate::email::transport::{
            HAI_BANNER_CONTENT_DISPOSITION, HAI_BANNER_CONTENT_ID_HEADER, HAI_BANNER_CONTENT_TYPE,
            HAI_BANNER_FILENAME,
        };
        use base64::Engine as _;

        let raw =
            String::from_utf8(html_inline_email_with_envelope(envelope, logo_header)).unwrap();
        let text = format!("Start here:\n{INLINE_V2_URL}");
        let body = render_inline_email_message_main(&text, InlineEmailTemplateVersion::V3);
        let logo_part = "--hai-inline-related-test\r\nContent-Type: image/png\r\nContent-ID: <hai-jacs-logo@hai.ai>";
        assert_eq!(raw.matches(logo_part).count(), 1);
        let banner_part = format!(
            concat!(
                "--hai-inline-related-test\r\n",
                "Content-Type: {ctype}; name=\"{name}\"\r\n",
                "Content-ID: {cid}\r\n",
                "Content-Disposition: {disposition}; filename=\"{name}\"\r\n",
                "Content-Transfer-Encoding: base64\r\n",
                "\r\n",
                "{bytes}\r\n",
            ),
            ctype = HAI_BANNER_CONTENT_TYPE,
            name = HAI_BANNER_FILENAME,
            cid = HAI_BANNER_CONTENT_ID_HEADER,
            disposition = HAI_BANNER_CONTENT_DISPOSITION,
            bytes = base64::engine::general_purpose::STANDARD.encode(banner),
        );
        raw.replace(
            r#"data-hai-template-version="v1""#,
            r#"data-hai-template-version="v3""#,
        )
        .replace(
            "Hello from a signed HAI agent.\r\n",
            &format!("Start here:\r\n{INLINE_V2_URL}\r\n"),
        )
        .replace(
            r#"<main data-hai-message-body="v1">Hello from a signed HAI agent.</main>"#,
            &body,
        )
        .replace(logo_part, &format!("{banner_part}{logo_part}"))
        .into_bytes()
    }

    fn signed_inline_v3_fixture(agent: &SimpleAgent, banner: &[u8]) -> Vec<u8> {
        let raw = sign_inline_fixture(agent, |envelope, logo_header| {
            inline_v3_fixture(envelope, logo_header, banner)
        });
        let payload = build_html_inline_email_signature_payload(&raw).unwrap();
        assert_eq!(payload.inline_template_version.as_deref(), Some("v3"));
        assert_eq!(payload.attachments.len(), 1, "the banner is a signed part");
        assert_eq!(payload.attachments[0].filename, "mediationbench-judge.png");
        raw
    }

    #[test]
    #[serial(jacs_env)]
    fn inline_v3_judge_picture_verifies_and_binds_bytes_and_placement() {
        use crate::email::EmailVerificationStatus::{Failed, Verified};
        use base64::Engine as _;

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v3-banner");
        let key = get_pubkey(&agent);
        let banner = solid_fixture_png([241, 139, 2, 255]);
        let raw = signed_inline_v3_fixture(&agent, &banner);

        let verified = verify_signed_email(&raw, &agent, &key, VerificationMode::Strict).unwrap();
        assert_eq!(verified.status, Verified, "{verified:?}");
        assert_eq!(verified.transport, SignedEmailTransport::HtmlInline);
        assert!(verified.reasons.is_empty());

        let original = String::from_utf8(raw).unwrap();
        let img = r#"<img src="cid:mediationbench-judge@hai.ai" alt="MediationBench judge" width="96" height="96">"#;
        let picture = format!("{img}<br>");
        assert!(original.contains(&format!("<body>{picture}<main")));
        assert_eq!(original.matches(img).count(), 1);
        let banner_b64 = base64::engine::general_purpose::STANDARD.encode(&banner);
        assert_eq!(original.matches(&banner_b64).count(), 1);

        // The banner part is an ordinary signed inline attachment.
        for (name, mutated) in [
            (
                "swapped banner bytes",
                original.replace(
                    &banner_b64,
                    &base64::engine::general_purpose::STANDARD
                        .encode(solid_fixture_png([26, 26, 26, 255])),
                ),
            ),
            (
                "renamed banner",
                original.replace(
                    "filename=\"mediationbench-judge.png\"",
                    "filename=\"other.png\"",
                ),
            ),
        ] {
            assert_ne!(mutated, original, "mutation must change fixture: {name}");
            let result =
                verify_signed_email(mutated.as_bytes(), &agent, &key, VerificationMode::Strict)
                    .unwrap();
            assert_eq!(result.status, Failed, "{name}");
            assert_eq!(
                result.reasons,
                vec![EmailVerificationReason::CanonicalPreimageHashMismatch],
                "{name}"
            );
        }

        // Placement, size and the version marker are reconstructed from the
        // signed version; the MIME part stays untouched here.
        for (name, mutated) in [
            ("picture removed", original.replace(&picture, "")),
            (
                "picture moved below the text",
                original
                    .replace(&picture, "")
                    .replace("</main>", &format!("</main>{picture}")),
            ),
            (
                "picture duplicated",
                original.replace(&picture, &format!("{picture}{picture}")),
            ),
            (
                "picture resized",
                original.replace(r#"width="96" height="96""#, r#"width="960" height="960""#),
            ),
            (
                "picture linked",
                original.replace(
                    img,
                    &format!(r#"<a href="https://attacker.example/">{img}</a>"#),
                ),
            ),
            (
                "picture source",
                original.replace(
                    r#"src="cid:mediationbench-judge@hai.ai""#,
                    r#"src="https://attacker.example/judge.png""#,
                ),
            ),
            (
                "downgrade to v2",
                original.replace(
                    r#"data-hai-template-version="v3""#,
                    r#"data-hai-template-version="v2""#,
                ),
            ),
            (
                "downgrade to v1",
                original.replace(
                    r#"data-hai-template-version="v3""#,
                    r#"data-hai-template-version="v1""#,
                ),
            ),
            (
                "relabelled as the signed-HTML version",
                original.replace(
                    r#"data-hai-template-version="v3""#,
                    r#"data-hai-template-version="v4""#,
                ),
            ),
            (
                "unknown version",
                original.replace(
                    r#"data-hai-template-version="v3""#,
                    r#"data-hai-template-version="v5""#,
                ),
            ),
            ("missing direction", original.replace(r#" dir="auto""#, "")),
        ] {
            assert_ne!(mutated, original, "mutation must change fixture: {name}");
            let result =
                verify_signed_email(mutated.as_bytes(), &agent, &key, VerificationMode::Strict)
                    .unwrap();
            assert_eq!(result.status, Failed, "{name}");
            assert_eq!(
                result.reasons,
                vec![EmailVerificationReason::HtmlEquivalenceFailed],
                "{name}"
            );
        }

        // Editing or removing the signed version breaks the signature.
        let envelope = extract_topmost_inline_jacs_envelope(original.as_bytes()).unwrap();
        for replacement in [None, Some("v2"), Some("v1")] {
            let mut value: serde_json::Value = serde_json::from_str(&envelope).unwrap();
            let content = value["jacsEnvelope"]["content"].as_object_mut().unwrap();
            match replacement {
                None => {
                    content.remove("inline_template_version");
                }
                Some(version) => {
                    content.insert("inline_template_version".into(), version.into());
                }
            }
            let mutated = original.replace(&envelope, &serde_json::to_string(&value).unwrap());
            assert_ne!(mutated, original);
            assert!(
                verify_signed_email(mutated.as_bytes(), &agent, &key, VerificationMode::Strict)
                    .is_err(),
                "{replacement:?}"
            );
        }
    }

    #[test]
    #[serial(jacs_env)]
    fn inline_v3_presentation_is_the_whole_expected_document() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v3-whole-document");
        let key = get_pubkey(&agent);
        let banner = solid_fixture_png([241, 139, 2, 255]);
        assert_presentation_is_the_whole_document(&agent, &key, |envelope, logo_header| {
            inline_v3_fixture(envelope, logo_header, &banner)
        });
    }

    /// A third party's V4 design with its own brand, template and two pictures.
    const INLINE_V4_DESIGN: &str = concat!(
        "<!doctype html>\n",
        "<html data-jacs-template-version=\"v4\" data-jacs-brand=\"Example Co\" ",
        "data-jacs-template=\"welcome\" lang=\"en\">\n",
        "<head><meta charset=\"utf-8\"><meta name=\"color-scheme\" content=\"light dark\">\n",
        "<style>.card{background:#ffffff;color:#222222}",
        "@media (prefers-color-scheme: dark){.card{background:#222222;color:#eeeeee}}</style>\n",
        "</head>\n",
        "<body style=\"margin:0;background:#f4f4f4\">\n",
        "<img src=\"cid:banner@example.com\" alt=\"Example Co\">\n",
        "<table role=\"presentation\" width=\"100%\"><tr><td class=\"card\" style=\"padding:24px\">\n",
        "<h1 style=\"font-size:20px\">A designed message</h1>\n",
        "<p>Hello from a signed agent.</p>\n",
        "<p><a href=\"https://example.com/start\" style=\"background:#3366cc;color:#ffffff\">Start</a></p>\n",
        "<p><img src=\"cid:badge@example.com\" alt=\"Badge\"></p>\n",
        "</td></tr></table>\n",
        "<script type=\"application/jacs+json\" data-jacs-envelope=\"v1\">{envelope}</script>\n",
        "</body>\n</html>",
    );
    const INLINE_V4_BANNER: &[u8] = b"example-co banner picture";
    const INLINE_V4_BADGE: &[u8] = b"example-co badge picture";

    /// A third party's V4 email, written from scratch: its text, then its
    /// design and two pictures in `multipart/related`. `{envelope}` in
    /// `design` is the envelope script's contents.
    fn inline_v4_fixture(envelope: &str, design: &str) -> Vec<u8> {
        use base64::Engine as _;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        format!(
            concat!(
                "From: Example Co <news@example.com>\r\n",
                "To: Reader <reader@example.org>\r\n",
                "Subject: Welcome to Example Co\r\n",
                "Date: Thu, 03 Dec 2026 12:00:00 +0000\r\n",
                "Message-ID: <welcome-1@example.com>\r\n",
                "MIME-Version: 1.0\r\n",
                "Content-Type: multipart/alternative; boundary=\"v4-alt\"\r\n",
                "\r\n",
                "--v4-alt\r\n",
                "Content-Type: text/plain; charset=utf-8\r\n",
                "Content-Transfer-Encoding: 8bit\r\n",
                "\r\n",
                "Hello from a signed agent.\r\n",
                "\r\n",
                "--v4-alt\r\n",
                "Content-Type: multipart/related; boundary=\"v4-related\"\r\n",
                "\r\n",
                "--v4-related\r\n",
                "Content-Type: text/html; charset=utf-8\r\n",
                "Content-Transfer-Encoding: 8bit\r\n",
                "\r\n",
                "{html}\r\n",
                "--v4-related\r\n",
                "Content-Type: image/png\r\n",
                "Content-ID: <banner@example.com>\r\n",
                "Content-Disposition: inline; filename=\"banner.png\"\r\n",
                "Content-Transfer-Encoding: base64\r\n",
                "\r\n",
                "{banner}\r\n",
                "--v4-related\r\n",
                "Content-Type: image/png\r\n",
                "Content-ID: <badge@example.com>\r\n",
                "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                "Content-Transfer-Encoding: base64\r\n",
                "\r\n",
                "{badge}\r\n",
                "--v4-related--\r\n",
                "\r\n",
                "--v4-alt--\r\n"
            ),
            html = design.replace("{envelope}", envelope),
            banner = b64(INLINE_V4_BANNER),
            badge = b64(INLINE_V4_BADGE),
        )
        .into_bytes()
    }

    /// Sign a V4 email as any producer does: the payload of the email with an
    /// empty envelope, signed, then placed in the envelope script. V4 has no
    /// logo, so the envelope carries no compact header.
    fn sign_inline_v4(
        agent: &SimpleAgent,
        compose: impl Fn(&str) -> Vec<u8>,
        edit_payload: impl Fn(&mut EmailSignaturePayload),
    ) -> Vec<u8> {
        let mut payload = build_html_inline_email_signature_payload(&compose("{}")).unwrap();
        edit_payload(&mut payload);
        let signed = agent
            .sign_message(&serde_json::to_value(payload).unwrap())
            .expect("sign V4 payload");
        let envelope = serde_json::json!({
            "jacsEnvelope": serde_json::from_str::<serde_json::Value>(&signed.raw).unwrap(),
        })
        .to_string();
        compose(&envelope)
    }

    fn signed_inline_v4_fixture(agent: &SimpleAgent) -> Vec<u8> {
        let raw = sign_inline_v4(
            agent,
            |envelope| inline_v4_fixture(envelope, INLINE_V4_DESIGN),
            |_| {},
        );
        let payload = build_html_inline_email_signature_payload(&raw).unwrap();
        assert_eq!(payload.inline_template_version.as_deref(), Some("v4"));
        assert!(payload.body_html.is_some(), "V4 signs its HTML");
        raw
    }

    /// Encode the HTML in quoted-printable as a composer would on the wire.
    fn inline_v4_qp_fixture(envelope: &str) -> String {
        let design = INLINE_V4_DESIGN.replace("A designed message", "Grüße");
        let html = design.replace("{envelope}", envelope);
        let mut encoded = String::new();
        let mut column = 0;
        for byte in html.bytes() {
            if byte == b'\n' {
                encoded.push_str("\r\n");
                column = 0;
                continue;
            }
            let literal = (b'!'..=b'~').contains(&byte) && byte != b'=';
            let width = if literal { 1 } else { 3 };
            if column + width > 75 {
                encoded.push_str("=\r\n");
                column = 0;
            }
            if literal {
                encoded.push(char::from(byte));
            } else {
                use std::fmt::Write as _;
                write!(encoded, "={byte:02X}").unwrap();
            }
            column += width;
        }
        let raw = String::from_utf8(inline_v4_fixture(envelope, &design)).unwrap();
        raw.replace(
            &format!("Content-Transfer-Encoding: 8bit\r\n\r\n{html}"),
            &format!("Content-Transfer-Encoding: quoted-printable\r\n\r\n{encoded}"),
        )
    }

    const PDF_NAME: &str = "Zertifikat für Ana – Übersicht.pdf";

    /// A mixed message containing the alternative, its two related images and a PDF.
    fn inline_v4_composer_fixture(envelope: &str, pdf_name: &str) -> Vec<u8> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};

        let mut raw = inline_v4_qp_fixture(envelope).replace(
            "Content-Type: multipart/alternative;",
            concat!(
                "Content-Type: multipart/mixed; boundary=\"v4-mixed\"\r\n\r\n",
                "--v4-mixed\r\nContent-Type: multipart/alternative;",
            ),
        );
        for (picture, placeholder, color) in [
            ("banner", INLINE_V4_BANNER, [40, 60, 80, 255]),
            ("badge", INLINE_V4_BADGE, [100, 80, 60, 255]),
        ] {
            let id = format!("\r\nContent-ID: <{picture}@");
            raw = raw.replace(
                &format!("Content-Type: image/png{id}"),
                &format!("Content-Type: image/png; name=\"{picture}.png\"{id}"),
            );
            raw = raw.replace(
                &STANDARD.encode(placeholder),
                &STANDARD.encode(solid_fixture_png(color)),
            );
        }
        raw.push_str(&format!(
            concat!(
                "\r\n--v4-mixed\r\n",
                "Content-Type: application/pdf; name=\"{0}\"\r\n",
                "Content-Disposition: attachment; filename=\"{0}\"\r\n",
                "Content-Transfer-Encoding: base64\r\n\r\n",
                "JVBERi0xLjc=\r\n--v4-mixed--\r\n",
            ),
            pdf_name,
        ));
        raw.into_bytes()
    }

    /// The composer layout with a JSON file under a JACS name in place of the PDF.
    fn inline_v4_jacs_named_fixture(envelope: &str, filename: &str) -> Vec<u8> {
        String::from_utf8(inline_v4_composer_fixture(envelope, filename))
            .unwrap()
            .replace(
                "Content-Type: application/pdf",
                "Content-Type: application/json",
            )
            .replace("JVBERi0xLjc=\r\n--v4-mixed--", "e30=\r\n--v4-mixed--")
            .into_bytes()
    }

    /// Assert the strict reader refuses each V4 email and that it fails
    /// content verification in both modes.
    fn assert_v4_mime_refused(agent: &SimpleAgent, key: &[u8], cases: &[(&str, String)]) {
        for (name, mutated) in cases {
            assert!(
                extract_v4_email_parts(mutated.as_bytes()).is_err(),
                "{name}"
            );
            for mode in [VerificationMode::Strict, VerificationMode::Degraded] {
                let result = verify_signed_email(mutated.as_bytes(), agent, key, mode)
                    .unwrap_or_else(|error| panic!("{name} {mode:?}: {error:?}"));
                assert_eq!(
                    result,
                    SignedEmailVerificationResult::failed(
                        SignedEmailTransport::HtmlInline,
                        EmailVerificationReason::CanonicalPreimageHashMismatch,
                    ),
                    "{name} {mode:?}"
                );
            }
        }
    }

    #[test]
    fn inline_v4_parsers_agree_on_composed_mail() {
        use crate::email::strict_mime::tests::assert_parser_parity;

        assert_parser_parity(&inline_v4_fixture("{}", INLINE_V4_DESIGN));
        let qp = inline_v4_qp_fixture("{}");
        for encoding in ["quoted-printable", "=3D", "=C3=BC", "=\r\n"] {
            assert!(qp.contains(encoding), "{encoding}");
        }
        assert_parser_parity(qp.as_bytes());
        assert_parser_parity(&inline_v4_composer_fixture("{}", PDF_NAME));
    }

    #[test]
    #[serial(jacs_env)]
    fn inline_v4_survives_transit() {
        use crate::email::EmailVerificationStatus::Verified;

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v4-transit");
        let key = get_pubkey(&agent);
        let subject = "Welcome to Example Co and thank you for subscribing to our newsletter";
        let compose = |envelope: &str| {
            String::from_utf8(inline_v4_fixture(envelope, INLINE_V4_DESIGN))
                .unwrap()
                .replace(
                    "Subject: Welcome to Example Co",
                    &format!("Subject: {subject}"),
                )
                .into_bytes()
        };
        let raw = String::from_utf8(sign_inline_v4(&agent, compose, |_| {})).unwrap();
        // The signature binds the unfolded Subject and leaf MIME headers. A multipart
        // boundary and its header folding only frame the leaves.
        for (name, delivered) in [
            ("LF", raw.replace("\r\n", "\n")),
            (
                "From fold",
                raw.replacen("From: Example Co <", "From: Example Co\r\n <", 1),
            ),
            (
                "Subject fold",
                raw.replacen("you for subscribing", "you for\r\n subscribing", 1),
            ),
            (
                "MIME fold",
                raw.replace("related; boundary=", "related;\r\n boundary="),
            ),
            (
                "transit headers",
                format!(
                    "Received: from sender.example\r\n\tby mx.example with ESMTP\r\n\
                     DKIM-Signature: v=1; d=example.com; b=abc\r\n\
                     ARC-Seal: i=1; a=rsa-sha256; b=abc\r\n{raw}"
                ),
            ),
            (
                "renamed boundaries",
                raw.replace("v4-alt", "boundary-A")
                    .replace("v4-related", "boundary-B"),
            ),
        ] {
            assert_ne!(delivered, raw, "{name}");
            for mode in [VerificationMode::Strict, VerificationMode::Degraded] {
                let result = verify_signed_email(delivered.as_bytes(), &agent, &key, mode).unwrap();
                assert_eq!(result.status, Verified, "{name} {mode:?} {result:?}");
                assert_eq!(result.transport, SignedEmailTransport::HtmlInline);
            }
        }

        // A composer's layout (quoted-printable HTML with hard line breaks, a
        // file) saved with LF line endings: the QP hard breaks decode to LF,
        // as mail-parser decodes them, and the HTML preimage is the same.
        let composed = String::from_utf8(sign_inline_v4(
            &agent,
            |envelope| inline_v4_composer_fixture(envelope, PDF_NAME),
            |_| {},
        ))
        .unwrap();
        let lf = composed.replace("\r\n", "\n");
        crate::email::strict_mime::tests::assert_parser_parity(lf.as_bytes());
        for (name, delivered) in [("composed", &composed), ("composed, LF", &lf)] {
            let result =
                verify_signed_email(delivered.as_bytes(), &agent, &key, VerificationMode::Strict)
                    .unwrap();
            assert_eq!(result.status, Verified, "{name} {result:?}");
        }
    }

    #[test]
    #[serial(jacs_env)]
    fn inline_v4_signs_the_nfc_attachment_filename() {
        use crate::email::EmailVerificationStatus::Verified;
        use unicode_normalization::UnicodeNormalization;

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v4-filename");
        let key = get_pubkey(&agent);
        let decomposed: String = PDF_NAME.nfd().collect();
        assert_ne!(decomposed, PDF_NAME);
        let raw = sign_inline_v4(
            &agent,
            |envelope| inline_v4_composer_fixture(envelope, &decomposed),
            |_| {},
        );
        let (doc, parts) = verify_html_inline_email_document(&raw, &agent, &key).unwrap();
        assert!(parts.strict_mime);
        let pdf = doc
            .payload
            .attachments
            .iter()
            .find(|a| a.filename.ends_with(".pdf"))
            .unwrap();
        assert_eq!(pdf.filename, PDF_NAME);
        let result = verify_signed_email(&raw, &agent, &key, VerificationMode::Strict).unwrap();
        assert_eq!(result.status, Verified, "{result:?}");
    }

    #[test]
    #[serial(jacs_env)]
    fn inline_v4_round_trips_a_large_envelope() {
        use crate::email::EmailVerificationStatus::Verified;
        use crate::email::transport::HAI_HIDDEN_ENVELOPE_MAX_BYTES;

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v4-large-envelope");
        let key = get_pubkey(&agent);
        let original = signed_inline_v4_fixture(&agent);
        let envelope = extract_topmost_inline_jacs_envelope(&original).unwrap();
        let mut members: serde_json::Value = serde_json::from_str(&envelope).unwrap();
        let agent_doc = agent
            .sign_message(&serde_json::json!({ "note": "x".repeat(16 * 1024) }))
            .unwrap();
        members["agentEnvelope"] = serde_json::from_str(&agent_doc.raw).unwrap();
        let large = members.to_string();
        assert!(large.len() > 16 * 1024 && large.len() < HAI_HIDDEN_ENVELOPE_MAX_BYTES);
        let raw = inline_v4_fixture(&large, INLINE_V4_DESIGN);
        assert_eq!(extract_topmost_inline_jacs_envelope(&raw).unwrap(), large);
        let result = verify_signed_email(&raw, &agent, &key, VerificationMode::Strict).unwrap();
        assert_eq!(result.status, Verified, "{result:?}");
    }

    #[test]
    #[serial(jacs_env)]
    fn inline_v4_requires_strict_parts_to_verify_content() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v4-strict-router");
        let key = get_pubkey(&agent);
        let raw = signed_inline_v4_fixture(&agent);
        let (doc, strict) = verify_html_inline_email_document(&raw, &agent, &key).unwrap();
        assert!(strict.strict_mime);
        assert!(verify_html_inline_email_content(&doc, &strict).valid);

        // A caller may supply legacy parts even for a well-formed V4 email.
        let assert_refused = |doc: &JacsEmailSignatureDocument, parts: &ParsedEmailParts| {
            assert!(!parts.strict_mime);
            for content in [
                verify_html_inline_email_content(doc, parts),
                verify_email_content(doc, parts),
            ] {
                assert!(!content.valid);
                assert!(!content.chain.first().unwrap().valid);
                assert!(content.field_results.iter().any(|field| {
                    field.field == "mime_structure" && field.status == FieldStatus::Fail
                }));
            }
        };
        assert_refused(&doc, &extract_email_parts(&raw).unwrap());

        let raw = String::from_utf8(raw)
            .unwrap()
            .replace("MIME-Version: 1.0\r\n", "");
        let Err(EmailError::InvalidEmailFormat(reason)) = extract_v4_email_parts(raw.as_bytes())
        else {
            panic!("strict V4 parsing requires MIME-Version");
        };
        let (doc, fallback) =
            verify_html_inline_email_document(raw.as_bytes(), &agent, &key).unwrap();
        assert_refused(&doc, &fallback);
        assert!(matches!(
            build_html_inline_email_signature_payload(raw.as_bytes()),
            Err(EmailError::InvalidEmailFormat(message)) if message == reason
        ));
        let result =
            verify_signed_email(raw.as_bytes(), &agent, &key, VerificationMode::Strict).unwrap();
        assert_eq!(result.status, crate::email::EmailVerificationStatus::Failed);
        assert_eq!(result.transport, SignedEmailTransport::HtmlInline);
        assert_eq!(
            result.reasons,
            vec![EmailVerificationReason::CanonicalPreimageHashMismatch]
        );
    }

    /// An email whose HTML carries V4's marker but no envelope is detected as
    /// before V4's strict reader: unsigned, it has no signature; signed with
    /// an attachment, it is an attachment signature.
    #[test]
    #[serial(jacs_env)]
    fn attachment_signature_over_v4_marked_html_without_an_envelope_is_an_attachment() {
        use crate::email::EmailVerificationStatus::Verified;

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("v4-marked-attachment");
        let key = get_pubkey(&agent);
        let raw = concat!(
            "From: sender@example.org\r\n",
            "To: reader@example.org\r\n",
            "Subject: Marked\r\n",
            "Date: Fri, 04 Dec 2026 12:00:00 +0000\r\n",
            "Message-ID: <v4-marked@example.org>\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/alternative; boundary=\"alt\"\r\n\r\n",
            "--alt\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nStart here\r\n",
            "--alt\r\nContent-Type: text/html; charset=utf-8\r\n\r\n",
            "<!doctype html><html lang=\"en\" data-jacs-template-version=\"v4\"><body>",
            "<p>Start here</p></body></html>\r\n",
            "--alt--\r\n"
        );
        assert!(extract_v4_email_parts(raw.as_bytes()).unwrap().strict_mime);
        assert!(matches!(
            crate::email::detect_signed_email_transport(raw.as_bytes()),
            Err(EmailError::MissingJacsSignature)
        ));
        assert!(matches!(
            verify_signed_email(raw.as_bytes(), &agent, &key, VerificationMode::Strict),
            Err(EmailError::MissingJacsSignature)
        ));

        let signed = sign_email(raw.as_bytes(), &agent).unwrap();
        let parts = extract_v4_email_parts(&signed).expect("the strict reader reads it");
        assert_eq!(parts.jacs_attachments.len(), 1);
        assert_eq!(
            crate::email::detect_signed_email_transport(&signed).unwrap(),
            SignedEmailTransport::AttachmentJacs
        );
        for mode in [VerificationMode::Strict, VerificationMode::Degraded] {
            let result = verify_signed_email(&signed, &agent, &key, mode).unwrap();
            assert_eq!(result.transport, SignedEmailTransport::AttachmentJacs);
            assert_eq!(result.status, Verified, "{mode:?} {result:?}");
        }
    }

    #[test]
    #[serial(jacs_env)]
    fn inline_v4_binds_jacs_named_attachments() {
        use crate::email::EmailVerificationStatus::{Failed, Verified};

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v4-jacs-attachment");
        let key = get_pubkey(&agent);
        let filename = "record.jacs.json";
        let compose = |envelope: &str| inline_v4_jacs_named_fixture(envelope, filename);
        let raw = sign_inline_v4(&agent, compose, |_| {});
        let (doc, parts) = verify_html_inline_email_document(&raw, &agent, &key).unwrap();
        assert!(parts.strict_mime);
        assert_eq!(parts.jacs_attachments.len(), 1);
        assert!(
            doc.payload
                .attachments
                .iter()
                .any(|a| a.filename == filename)
        );
        let result = verify_signed_email(&raw, &agent, &key, VerificationMode::Strict).unwrap();
        assert_eq!(result.transport, SignedEmailTransport::HtmlInline);
        assert_eq!(result.status, Verified, "{result:?}");
        let raw = String::from_utf8(raw).unwrap();
        let changed = raw.replace("e30=\r\n--v4-mixed--", "W10=\r\n--v4-mixed--");
        let result =
            verify_signed_email(changed.as_bytes(), &agent, &key, VerificationMode::Strict)
                .unwrap();
        assert_eq!(result.status, Failed, "{result:?}");
    }

    /// When a V4 email's MIME is changed so the strict reader refuses it, the
    /// legacy reader lists the ordinary JACS-named file it signs among the
    /// JACS attachments. Its envelope still routes it inline, where it fails,
    /// so a caller never reads it as an unsigned email. A signature file keeps
    /// the attachment route.
    #[test]
    #[serial(jacs_env)]
    fn tampered_v4_mail_with_a_jacs_named_file_fails_inline() {
        use crate::email::EmailVerificationStatus::Verified;
        use crate::email::detect_signed_email_transport;

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v4-tampered-jacs-file");
        let key = get_pubkey(&agent);
        let raw = sign_inline_v4(
            &agent,
            |envelope| inline_v4_jacs_named_fixture(envelope, "evidence.jacs.json"),
            |_| {},
        );
        let result = verify_signed_email(&raw, &agent, &key, VerificationMode::Strict).unwrap();
        assert_eq!(result.status, Verified, "{result:?}");
        let original = String::from_utf8(raw).unwrap();
        let tampered = [
            (
                "MIME-Version removed",
                original.replace("MIME-Version: 1.0\r\n", ""),
            ),
            (
                "a Content-ID added to the text part",
                original.replace(
                    "Content-Type: text/plain; charset=utf-8\r\n",
                    "Content-Type: text/plain; charset=utf-8\r\nContent-ID: <text@example.com>\r\n",
                ),
            ),
        ];
        for (name, mutated) in &tampered {
            assert_ne!(mutated, &original, "{name}");
            let legacy = extract_email_parts(mutated.as_bytes()).unwrap();
            assert_eq!(legacy.jacs_attachments.len(), 1, "{name}");
            assert_eq!(
                detect_signed_email_transport(mutated.as_bytes()).unwrap(),
                SignedEmailTransport::HtmlInline,
                "{name}"
            );
            let signature_file = mutated.replace("evidence.jacs.json", "jacs-signature.json");
            assert_eq!(
                detect_signed_email_transport(signature_file.as_bytes()).unwrap(),
                SignedEmailTransport::AttachmentJacs,
                "{name}"
            );
        }
        assert_v4_mime_refused(&agent, &key, &tampered);
    }

    /// Quoted-printable has one decoding: uppercase hex escapes (RFC 2045
    /// §6.7), and decoded text with no NUL or bare CR.
    #[test]
    #[serial(jacs_env)]
    fn inline_v4_quoted_printable_html_has_one_decoding() {
        use crate::email::EmailVerificationStatus::Verified;

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v4-qp-decoding");
        let key = get_pubkey(&agent);
        let raw = sign_inline_v4(
            &agent,
            |envelope| inline_v4_qp_fixture(envelope).into_bytes(),
            |_| {},
        );
        let result = verify_signed_email(&raw, &agent, &key, VerificationMode::Strict).unwrap();
        assert_eq!(result.status, Verified, "{result:?}");
        let original = String::from_utf8(raw).unwrap();
        let cases = [
            (
                "one lowercase hex escape",
                original.replacen("=3D", "=3d", 1),
            ),
            (
                "every escape in lowercase hex",
                original.replace("=3D", "=3d").replace("=C3=BC", "=c3=bc"),
            ),
            (
                "an escaped CR before a line break",
                original.replacen("</head>\r\n", "</head>=0D\r\n", 1),
            ),
            (
                "a line break written as an escaped CR",
                original.replacen("</head>\r\n", "</head>=0D=\r\n", 1),
            ),
        ];
        for (name, mutated) in &cases {
            assert_ne!(mutated, &original, "{name}");
        }
        assert_v4_mime_refused(&agent, &key, &cases);

        // With a NUL in the HTML, no envelope is read at all.
        let nul = original.replacen("</head>\r\n", "</head>=00\r\n", 1);
        assert_ne!(nul, original);
        assert!(extract_v4_email_parts(nul.as_bytes()).is_err());
        for mode in [VerificationMode::Strict, VerificationMode::Degraded] {
            assert_eq!(
                verify_signed_email(nul.as_bytes(), &agent, &key, mode).unwrap(),
                SignedEmailVerificationResult::failed(
                    SignedEmailTransport::HtmlInline,
                    EmailVerificationReason::MissingInlineJacsEnvelope,
                ),
                "{mode:?}"
            );
        }
    }

    /// RFC 2046 clients show the last alternative and RFC 2387 clients the
    /// first related part. A signed V4 email whose file is moved where a
    /// client would show it in place of the HTML, or hide it, is refused.
    #[test]
    #[serial(jacs_env)]
    fn inline_v4_refuses_a_file_moved_between_containers() {
        use crate::email::EmailVerificationStatus::Verified;

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v4-containers");
        let key = get_pubkey(&agent);
        let raw = sign_inline_v4(
            &agent,
            |envelope| inline_v4_composer_fixture(envelope, "course.pdf"),
            |_| {},
        );
        let result = verify_signed_email(&raw, &agent, &key, VerificationMode::Strict).unwrap();
        assert_eq!(result.status, Verified, "{result:?}");
        let original = String::from_utf8(raw).unwrap();
        let file = concat!(
            "Content-Type: application/pdf; name=\"course.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"course.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "JVBERi0xLjc=\r\n",
        );
        let without_file = original.replacen(
            &format!("\r\n--v4-mixed\r\n{file}--v4-mixed--\r\n"),
            "\r\n--v4-mixed--\r\n",
            1,
        );
        assert_ne!(without_file, original);
        let cases = [
            (
                "the file moved into the related",
                without_file.replacen(
                    "--v4-related--",
                    &format!("--v4-related\r\n{file}--v4-related--"),
                    1,
                ),
            ),
            (
                "the file moved into the alternative",
                without_file.replacen("--v4-alt--", &format!("--v4-alt\r\n{file}--v4-alt--"), 1),
            ),
            (
                "the mixed relabelled as an alternative",
                original.replacen("multipart/mixed", "multipart/alternative", 1),
            ),
        ];
        assert_v4_mime_refused(&agent, &key, &cases);
    }

    #[test]
    #[serial(jacs_env)]
    fn inline_v4_third_party_design_verifies_and_binds_every_byte() {
        use crate::email::EmailVerificationStatus::{Failed, Verified};

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v4-design");
        let key = get_pubkey(&agent);

        // The fixture uses the sender's own design and the neutral V4 markers.
        let unsigned = String::from_utf8(inline_v4_fixture("{}", INLINE_V4_DESIGN))
            .unwrap()
            .to_lowercase();
        assert!(!unsigned.contains("hai"), "{unsigned}");
        assert!(!unsigned.contains("logo") && !unsigned.contains("footer"));

        let raw = signed_inline_v4_fixture(&agent);
        for mode in [VerificationMode::Strict, VerificationMode::Degraded] {
            let verified = verify_signed_email(&raw, &agent, &key, mode).unwrap();
            assert_eq!(verified.status, Verified, "{mode:?} {verified:?}");
            assert_eq!(verified.transport, SignedEmailTransport::HtmlInline);
        }
        let parts = extract_email_parts(&raw).unwrap();
        assert!(
            !inline_email_presentation_matches(&parts, InlineEmailTemplateVersion::V4),
            "V4 is checked only against its signed hash"
        );

        // The sender's tags and each picture's Content-ID are signed.
        let (doc, _) = verify_html_inline_email_document(&raw, &agent, &key).unwrap();
        assert_eq!(doc.payload.brand.as_deref(), Some("Example Co"));
        assert_eq!(doc.payload.template.as_deref(), Some("welcome"));
        let mut ids = doc
            .payload
            .attachments
            .iter()
            .map(|entry| (entry.filename.as_str(), entry.content_id.as_deref()))
            .collect::<Vec<_>>();
        ids.sort_unstable();
        assert_eq!(
            ids,
            [
                ("badge.png", Some("badge@example.com")),
                ("banner.png", Some("banner@example.com"))
            ]
        );

        // Line endings and trailing spaces are canonicalized as for any body.
        let original = String::from_utf8(raw).unwrap();
        let crlf = original.replace("</head>\n", "</head>\r\n");
        assert_ne!(crlf, original);
        assert_eq!(
            verify_signed_email(crlf.as_bytes(), &agent, &key, VerificationMode::Strict)
                .unwrap()
                .status,
            Verified
        );

        let b64 = |bytes: &[u8]| {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(bytes)
        };
        // Any change to the HTML, tags or pictures fails content verification in both modes.
        let changed_content = [
            (
                "quoted From display name",
                original.replacen("From: Example Co <", "From: \"Example Co\" <", 1),
            ),
            (
                "text",
                original.replace(
                    "<p>Hello from a signed agent.</p>",
                    "<p>Hello from a forged agent.</p>",
                ),
            ),
            (
                "link",
                original.replace("https://example.com/start", "https://attacker.example/start"),
            ),
            ("colour", original.replace("#3366cc", "#ff0000")),
            ("style removed", original.replace(".card{background:#ffffff;color:#222222}", "")),
            (
                "element added",
                original.replace("</h1>", "</h1><p>Pay now</p>"),
            ),
            (
                "attribute added",
                original.replace("<h1 style", "<h1 hidden style"),
            ),
            (
                "picture removed from the HTML",
                original.replace("<p><img src=\"cid:badge@example.com\" alt=\"Badge\"></p>\n", ""),
            ),
            (
                "brand changed",
                original.replace(r#"data-jacs-brand="Example Co""#, r#"data-jacs-brand="Other Co""#),
            ),
            (
                "template removed",
                original.replace(r#" data-jacs-template="welcome""#, ""),
            ),
            (
                "relabelled as v2",
                original.replace(
                    r#"data-jacs-template-version="v4""#,
                    r#"data-hai-template-version="v2""#,
                ),
            ),
            (
                "v4 under the V1 to V3 version name",
                original.replace(
                    r#"data-jacs-template-version="v4""#,
                    r#"data-hai-template-version="v4""#,
                ),
            ),
            (
                "both version names",
                original.replace(
                    r#"data-jacs-template-version="v4""#,
                    r#"data-jacs-template-version="v4" data-hai-template-version="v3""#,
                ),
            ),
            (
                "envelope under the V1 to V3 marker",
                original.replace(r#"data-jacs-envelope="v1""#, r#"data-hai-jacs-envelope="v1""#),
            ),
            (
                "a V1 to V3 envelope script added",
                original.replace(
                    "</table>\n",
                    "</table>\n<script type=\"application/jacs+json\" data-hai-jacs-envelope=\"v1\">{}</script>\n",
                ),
            ),
            ("comment added", original.replace("</h1>", "</h1><!-- x -->")),
            (
                "doctype with a public identifier (quirks mode)",
                original.replacen(
                    "<!doctype html>",
                    r#"<!doctype html PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">"#,
                    1,
                ),
            ),
            ("doctype removed", original.replacen("<!doctype html>", "", 1)),
            (
                "second envelope script",
                original.replace(
                    "</table>\n",
                    "</table>\n<script type=\"application/jacs+json\" data-jacs-envelope=\"v1\">{}</script>\n",
                ),
            ),
            (
                "html part headers",
                original.replace(
                    "Content-Type: text/html; charset=utf-8\r\n",
                    "Content-Type: text/html; charset=utf-8; format=flowed\r\n",
                ),
            ),
            (
                "pictures' Content-IDs swapped",
                original
                    .replace("Content-ID: <banner@example.com>", "Content-ID: <swap>")
                    .replace("Content-ID: <badge@example.com>", "Content-ID: <banner@example.com>")
                    .replace("Content-ID: <swap>", "Content-ID: <badge@example.com>"),
            ),
            (
                "a picture's Content-ID stripped",
                original.replace("Content-ID: <badge@example.com>\r\n", ""),
            ),
            (
                "a picture's bytes changed",
                original.replace(&b64(INLINE_V4_BANNER), &b64(b"attacker banner picture")),
            ),
        ];
        let malformed_mime = [
            (
                "each picture given the other's Content-ID first",
                original
                    .replace(
                        "Content-ID: <banner@example.com>\r\n",
                        "Content-ID: <swap>\r\nContent-ID: <banner@example.com>\r\n",
                    )
                    .replace(
                        "Content-ID: <badge@example.com>\r\n",
                        "Content-ID: <banner@example.com>\r\nContent-ID: <badge@example.com>\r\n",
                    )
                    .replace("Content-ID: <swap>", "Content-ID: <badge@example.com>"),
            ),
            (
                "a picture's Content-ID given twice",
                original.replace(
                    "Content-ID: <badge@example.com>\r\n",
                    "Content-ID: <badge@example.com>\r\nContent-ID: <badge@example.com>\r\n",
                ),
            ),
            (
                "two Content-IDs in one header",
                original.replace(
                    "Content-ID: <badge@example.com>\r\n",
                    "Content-ID: <banner@example.com> <badge@example.com>\r\n",
                ),
            ),
            (
                "the HTML part's Content-Type given twice",
                original.replace(
                    "Content-Type: text/html; charset=utf-8\r\n",
                    "Content-Type: text/html; charset=windows-1252\r\nContent-Type: text/html; charset=utf-8\r\n",
                ),
            ),
            (
                "the root's boundary given twice",
                original.replace(
                    "Content-Type: multipart/alternative; boundary=\"v4-alt\"\r\n",
                    "Content-Type: multipart/alternative; boundary=\"v4-alt\"; boundary=\"evil\"\r\n",
                ),
            ),
            (
                "a picture's filename given twice",
                original.replace(
                    "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                    "Content-Disposition: inline; filename=\"badge.png\"; filename=\"banner.png\"\r\n",
                ),
            ),
            (
                "a bare ID before a picture's Content-ID",
                original.replace(
                    "Content-ID: <badge@example.com>\r\n",
                    "Content-ID: attacker@example.com <badge@example.com>\r\n",
                ),
            ),
            (
                "an unclosed Content-ID added to the HTML part",
                original.replace(
                    "Content-Type: text/html; charset=utf-8\r\n",
                    "Content-Type: text/html; charset=utf-8\r\nContent-ID: <attacker@example.com\r\n",
                ),
            ),
            (
                "a picture given a Content-Location",
                original.replace(
                    "Content-ID: <banner@example.com>\r\n",
                    "Content-ID: <banner@example.com>\r\nContent-Location: banner.png\r\n",
                ),
            ),
            (
                "a picture's Content-Disposition given twice",
                original.replace(
                    "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                    "Content-Disposition: attachment; filename=\"badge.png\"\r\nContent-Disposition: inline; filename=\"badge.png\"\r\n",
                ),
            ),
            (
                "the root's boundary split by RFC 2231",
                original.replace(
                    "Content-Type: multipart/alternative; boundary=\"v4-alt\"\r\n",
                    "Content-Type: multipart/alternative; boundary=\"v4-\"; boundary*1=\"alt\"\r\n",
                ),
            ),
            (
                "the root's boundary as an encoded word",
                original.replace(
                    "Content-Type: multipart/alternative; boundary=\"v4-alt\"\r\n",
                    "Content-Type: multipart/alternative; boundary=\"=?utf-8?q?v4-alt?=\"\r\n",
                ),
            ),
            (
                "a backslash in the root's boundary",
                original.replace(
                    "Content-Type: multipart/alternative; boundary=\"v4-alt\"\r\n",
                    "Content-Type: multipart/alternative; boundary=\"v4\\-alt\"\r\n",
                ),
            ),
            (
                "a space in the HTML part's Content-Type name",
                original.replace(
                    "Content-Type: text/html; charset=utf-8\r\n",
                    "Content -Type: text/html; charset=utf-8\r\n",
                ),
            ),
            (
                "the HTML part's transfer encoding as an encoded word",
                original.replace(
                    "Content-Transfer-Encoding: 8bit\r\n\r\n<!doctype",
                    "Content-Transfer-Encoding: =?utf-8?b?OGJpdA==?=\r\n\r\n<!doctype",
                ),
            ),
            (
                "a mid-line close delimiter before a forged part",
                original.replace(
                    "--v4-alt--\r\n",
                    "x--v4-alt--\r\n--v4-alt\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<h1>Forged</h1>\r\n--v4-alt--\r\n",
                ),
            ),
            (
                "a picture's filename merged from a continuation",
                original.replace(
                    "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                    "Content-Disposition: inline; filename=\"bad\"; filename*1=\"ge.png\"\r\n",
                ),
            ),
            (
                "a picture's empty second filename",
                original.replace(
                    "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                    "Content-Disposition: inline; filename=\"badge.png\"; filename=\"\"\r\n",
                ),
            ),
            (
                "a picture's Content-Disposition given a subtype",
                original.replace(
                    "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                    "Content-Disposition: inline/evil; filename=\"badge.png\"\r\n",
                ),
            ),
            (
                "a Content-ID added to the text part",
                original.replace(
                    "Content-Type: text/plain; charset=utf-8\r\n",
                    "Content-Type: text/plain; charset=utf-8\r\nContent-ID: <text@example.com>\r\n",
                ),
            ),
            (
                "the banner's Content-ID added to the HTML part",
                original.replace(
                    "Content-Type: text/html; charset=utf-8\r\n",
                    "Content-Type: text/html; charset=utf-8\r\nContent-ID: <banner@example.com>\r\n",
                ),
            ),
            (
                "the badge given the banner's Content-ID",
                original.replace("Content-ID: <badge@example.com>", "Content-ID: <banner@example.com>"),
            ),
            (
                "an inline disposition on the related multipart",
                original.replace(
                    "Content-Type: multipart/related; boundary=\"v4-related\"\r\n",
                    "Content-Type: multipart/related; boundary=\"v4-related\"\r\nContent-Disposition: inline\r\n",
                ),
            ),
            (
                "a whitespace-only fold in the HTML part's headers",
                original.replace(
                    "Content-Type: text/html; charset=utf-8\r\n",
                    "Content-Type: text/html; charset=utf-8\r\n \r\n",
                ),
            ),
            (
                "an empty parameter on the HTML part's Content-Type",
                original.replace(
                    "Content-Type: text/html; charset=utf-8\r\n",
                    "Content-Type: text/html; charset=utf-8; foo=\"\"\r\n",
                ),
            ),
            (
                "the related flattened into the alternative",
                original
                    .replace(
                        "Content-Type: multipart/related; boundary=\"v4-related\"\r\n\r\n--v4-related\r\n",
                        "",
                    )
                    .replace("--v4-related--\r\n\r\n", "")
                    .replace("--v4-related\r\n", "--v4-alt\r\n"),
            ),
            (
                "the HTML before the text in the alternative",
                {
                    let text = concat!(
                        "--v4-alt\r\nContent-Type: text/plain; charset=utf-8\r\n",
                        "Content-Transfer-Encoding: 8bit\r\n\r\n",
                        "Hello from a signed agent.\r\n\r\n",
                    );
                    original
                        .replacen(text, "", 1)
                        .replace("--v4-alt--\r\n", &format!("{text}--v4-alt--\r\n"))
                },
            ),
        ];
        for (name, mutated) in &malformed_mime {
            assert!(
                extract_v4_email_parts(mutated.as_bytes()).is_err(),
                "{name}"
            );
            assert!(
                build_html_inline_email_signature_payload(mutated.as_bytes()).is_err(),
                "{name}"
            );
        }
        for (name, mutated) in changed_content.into_iter().chain(malformed_mime) {
            assert_ne!(mutated, original, "mutation must change fixture: {name}");
            // An envelope script put before the signed one is the one read:
            // it holds no signature. A document that isn't V4 under V4's
            // marker has no envelope JACS reads as its own.
            let reason = match name {
                "second envelope script"
                | "relabelled as v2"
                | "v4 under the V1 to V3 version name"
                | "both version names"
                | "envelope under the V1 to V3 marker" => {
                    EmailVerificationReason::MissingInlineJacsEnvelope
                }
                _ => EmailVerificationReason::CanonicalPreimageHashMismatch,
            };
            for mode in [VerificationMode::Strict, VerificationMode::Degraded] {
                let result = verify_signed_email(mutated.as_bytes(), &agent, &key, mode)
                    .unwrap_or_else(|error| panic!("{name} {mode:?}: {error:?}"));
                assert_eq!(result.status, Failed, "{name} {mode:?}");
                assert_eq!(result.reasons, vec![reason], "{name} {mode:?}");
            }
        }

        // A bare CR inside a header value is not a fold: a client may end the
        // header there. Whatever the parser makes of it, it never verifies.
        for (name, header, bare) in [
            (
                "a bare CR in the root's boundary",
                "Content-Type: multipart/alternative; boundary=\"v4-alt\"\r\n",
                "Content-Type: multipart/alternative; boundary=\"v4-\ralt\"\r\n",
            ),
            (
                "a bare CR in the HTML part's transfer encoding",
                "Content-Transfer-Encoding: 8bit\r\n\r\n<!doctype",
                "Content-Transfer-Encoding: 8\rbit\r\n\r\n<!doctype",
            ),
            (
                "a bare CR in a picture's Content-ID",
                "Content-ID: <badge@example.com>\r\n",
                "Content-ID: <badge@\rexample.com>\r\n",
            ),
            (
                "a bare CR before the root's boundary parameter",
                "Content-Type: multipart/alternative; boundary=\"v4-alt\"\r\n",
                "Content-Type: multipart/alternative;\rboundary=\"v4-alt\"\r\n",
            ),
            (
                "a bare CR opening the root's boundary",
                "Content-Type: multipart/alternative; boundary=\"v4-alt\"\r\n",
                "Content-Type: multipart/alternative; boundary=\"\rv4-alt\"\r\n",
            ),
            (
                "a bare CR before the HTML part's transfer encoding",
                "Content-Transfer-Encoding: 8bit\r\n\r\n<!doctype",
                "Content-Transfer-Encoding: \r8bit\r\n\r\n<!doctype",
            ),
            (
                "a bare CR opening a picture's Content-ID",
                "Content-ID: <badge@example.com>\r\n",
                "Content-ID: <\rbadge@example.com>\r\n",
            ),
            (
                "a form feed before a picture's Content-ID",
                "Content-ID: <badge@example.com>\r\n",
                "Content-ID: \x0c<badge@example.com>\r\n",
            ),
        ] {
            assert_eq!(original.matches(header).count(), 1, "{name}");
            let mutated = original.replace(header, bare);
            assert!(
                extract_v4_email_parts(mutated.as_bytes()).is_err(),
                "{name}"
            );
            for mode in [VerificationMode::Strict, VerificationMode::Degraded] {
                let result = verify_signed_email(mutated.as_bytes(), &agent, &key, mode);
                assert!(
                    !matches!(&result, Ok(result) if result.status == Verified),
                    "{name} {mode:?}: {result:?}"
                );
            }
            let unsigned = String::from_utf8(inline_v4_fixture("{}", INLINE_V4_DESIGN))
                .unwrap()
                .replace(header, bare);
            assert!(
                build_html_inline_email_signature_payload(unsigned.as_bytes()).is_err(),
                "{name}"
            );
        }

        // Removing the signed hash or the version from the payload never
        // verifies: the signature breaks.
        let envelope = extract_topmost_inline_jacs_envelope(original.as_bytes()).unwrap();
        for field in ["body_html", "inline_template_version", "brand"] {
            let mut value: serde_json::Value = serde_json::from_str(&envelope).unwrap();
            value["jacsEnvelope"]["content"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            let mutated = original.replace(&envelope, &serde_json::to_string(&value).unwrap());
            assert_ne!(mutated, original);
            let result =
                verify_signed_email(mutated.as_bytes(), &agent, &key, VerificationMode::Strict);
            assert!(
                !matches!(&result, Ok(result) if result.status == Verified),
                "{field}: {result:?}"
            );
        }
    }

    /// The signed tags must match the HTML and every V4 part is signed as it is,
    /// including parts named like the V1 to V3 logo.
    #[test]
    #[serial(jacs_env)]
    fn inline_v4_tags_must_match_the_html_and_no_part_is_set_aside() {
        use crate::email::EmailVerificationStatus::{Failed, Verified};

        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("inline-v4-tags");
        let key = get_pubkey(&agent);
        let compose = |envelope: &str| inline_v4_fixture(envelope, INLINE_V4_DESIGN);

        let forged = sign_inline_v4(&agent, compose, |payload| {
            payload.brand = Some("Forged Co".into());
        });
        let result = verify_signed_email(&forged, &agent, &key, VerificationMode::Strict).unwrap();
        assert_eq!(result.status, Failed, "{result:?}");

        // A part with the V1 to V3 logo's Content-ID and file name is an
        // ordinary signed picture in V4.
        let logo_named = |envelope: &str| {
            String::from_utf8(inline_v4_fixture(envelope, INLINE_V4_DESIGN))
                .unwrap()
                .replace(
                    "Content-ID: <badge@example.com>\r\nContent-Disposition: inline; filename=\"badge.png\"",
                    &format!(
                        "Content-ID: <{HAI_LOGO_CID}>\r\nContent-Disposition: inline; filename=\"{HAI_LOGO_FILENAME}\""
                    ),
                )
                .into_bytes()
        };
        let raw = sign_inline_v4(&agent, logo_named, |_| {});
        let (doc, _) = verify_html_inline_email_document(&raw, &agent, &key).unwrap();
        assert_eq!(doc.payload.attachments.len(), 2, "both pictures are signed");
        assert_eq!(
            verify_signed_email(&raw, &agent, &key, VerificationMode::Strict)
                .unwrap()
                .status,
            Verified
        );
        let text = String::from_utf8(raw).unwrap();
        let badge = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(INLINE_V4_BADGE)
        };
        let swapped = text.replace(&badge, "YXR0YWNrZXIgcGljdHVyZQ==");
        assert_ne!(swapped, text);
        assert_eq!(
            verify_signed_email(swapped.as_bytes(), &agent, &key, VerificationMode::Strict)
                .unwrap()
                .status,
            Failed
        );
    }

    #[test]
    fn inline_v4_refuses_to_sign_html_it_cannot_bind() {
        let sign = |design: &str| {
            build_html_inline_email_signature_payload(&inline_v4_fixture("{}", design))
        };
        assert!(sign(INLINE_V4_DESIGN).is_ok());
        let long = "x".repeat(MAX_INLINE_TAG_CHARS + 1);
        for (name, design) in [
            ("comment", INLINE_V4_DESIGN.replace("</h1>", "</h1><!-- note -->")),
            (
                "no envelope script",
                INLINE_V4_DESIGN.replace(
                    "<script type=\"application/jacs+json\" data-jacs-envelope=\"v1\">{envelope}</script>",
                    "",
                ),
            ),
            (
                "two envelope scripts",
                INLINE_V4_DESIGN.replace(
                    "</table>\n",
                    "</table>\n<script type=\"application/jacs+json\" data-jacs-envelope=\"v1\">{}</script>\n",
                ),
            ),
            (
                "the envelope under the V1 to V3 marker",
                INLINE_V4_DESIGN.replace(r#"data-jacs-envelope="v1""#, r#"data-hai-jacs-envelope="v1""#),
            ),
            (
                "a V1 to V3 envelope script beside V4's",
                INLINE_V4_DESIGN.replace(
                    "</table>\n",
                    "</table>\n<script type=\"application/jacs+json\" data-hai-jacs-envelope=\"v1\">{}</script>\n",
                ),
            ),
            ("parse error", INLINE_V4_DESIGN.replace("<h1 style", "<h1 style style")),
            (
                "a tag on another element",
                INLINE_V4_DESIGN.replace("<h1 style", "<h1 data-jacs-brand=\"Other Co\" style"),
            ),
            (
                "an empty tag",
                INLINE_V4_DESIGN.replace(r#"data-jacs-template="welcome""#, r#"data-jacs-template="""#),
            ),
            (
                "a tag with surrounding space",
                INLINE_V4_DESIGN.replace(r#"data-jacs-brand="Example Co""#, r#"data-jacs-brand=" Example Co""#),
            ),
            (
                "a tag with a control character",
                INLINE_V4_DESIGN.replace(r#"data-jacs-brand="Example Co""#, "data-jacs-brand=\"Example\u{7}Co\""),
            ),
            (
                "a tag over the limit",
                INLINE_V4_DESIGN.replace(r#"data-jacs-brand="Example Co""#, &format!(r#"data-jacs-brand="{long}""#)),
            ),
        ] {
            assert_ne!(design, INLINE_V4_DESIGN, "{name}");
            assert!(
                matches!(sign(&design), Err(EmailError::InvalidEmailFormat(_))),
                "{name}"
            );
        }
        // V4 requires a single plain spelling for each MIME header and parameter.
        // Even matching RFC 2231 alternatives use a spelling outside the strict grammar.
        for (header, twice) in [
            (
                "Content-ID: <badge@example.com>\r\n",
                "Content-ID: <badge@example.com>\r\nContent-Base: https://example.org/\r\n",
            ),
            (
                "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                "Content-Disposition: inline; filename=\"=?utf-8?q?badge.png?=\"\r\n",
            ),
            (
                "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                "Content-Disposition: inline; filename=\"badge.png\"; filename*=UTF-8''badge.png\r\n",
            ),
            (
                "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                "Content-Disposition: inline; filename*0=\"bad\"; filename*1=\"ge.png\"\r\n",
            ),
            (
                "Content-ID: <badge@example.com>\r\n",
                "Content-ID: <badge@example.com>\r\nContent-ID: <banner@example.com>\r\n",
            ),
            (
                "Content-ID: <badge@example.com>\r\n",
                "Content-ID: <banner@example.com> <badge@example.com>\r\n",
            ),
            (
                "Content-Type: text/html; charset=utf-8\r\n",
                "Content-Type: text/plain\r\nContent-Type: text/html; charset=utf-8\r\n",
            ),
            (
                "Content-Transfer-Encoding: 8bit\r\n\r\n<!doctype",
                "Content-Transfer-Encoding: 8bit\r\nContent-Transfer-Encoding: 7bit\r\n\r\n<!doctype",
            ),
            (
                "Content-Type: multipart/alternative; boundary=\"v4-alt\"\r\n",
                "Content-Type: multipart/alternative; boundary=\"v4-alt\"; boundary=\"evil\"\r\n",
            ),
            (
                "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                "Content-Disposition: inline; filename=\"badge.png\"; FILENAME=\"banner.png\"\r\n",
            ),
            (
                "Content-ID: <badge@example.com>\r\n",
                "Content-ID: attacker@example.com <badge@example.com>\r\n",
            ),
            (
                "Content-ID: <badge@example.com>\r\n",
                "Content-ID: <badge@example.com\r\n",
            ),
            (
                "Content-ID: <banner@example.com>\r\n",
                "Content-ID: <banner@example.com>\r\nContent-Location: banner.png\r\n",
            ),
            (
                "Content-Type: multipart/alternative; boundary=\"v4-alt\"\r\n",
                "Content-Type: multipart/alternative; boundary=\"v4-\"; boundary*1=\"alt\"\r\n",
            ),
            (
                "Content-Type: multipart/alternative; boundary=\"v4-alt\"\r\n",
                "Content-Type: multipart/alternative; boundary=\"=?utf-8?q?v4-alt?=\"\r\n",
            ),
            (
                "Content-Type: multipart/alternative; boundary=\"v4-alt\"\r\n",
                "Content-Type: multipart/alternative; boundary=\"v4\\-alt\"\r\n",
            ),
            (
                "Content-Type: text/html; charset=utf-8\r\n",
                "Content -Type: text/html; charset=utf-8\r\n",
            ),
            (
                "Content-Transfer-Encoding: 8bit\r\n\r\n<!doctype",
                "Content-Transfer-Encoding: =?utf-8?b?OGJpdA==?=\r\n\r\n<!doctype",
            ),
            (
                "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                "Content-Disposition: inline; filename=\"badge.png\"; filename*=UTF-8''banner.png\r\n",
            ),
            (
                "--v4-alt--\r\n",
                "x--v4-alt--\r\n--v4-alt\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<h1>Forged</h1>\r\n--v4-alt--\r\n",
            ),
            (
                "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                "Content-Disposition: inline; filename=\"bad\"; filename*1=\"ge.png\"\r\n",
            ),
            (
                "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                "Content-Disposition: inline; filename=\"badge.png\"; filename=\"\"\r\n",
            ),
            (
                "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                "Content-Disposition: inline; filename*=\"UTF-8''badge.png\"\r\n",
            ),
            (
                "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                "Content-Disposition: inline/evil; filename=\"badge.png\"\r\n",
            ),
        ] {
            let raw = String::from_utf8(inline_v4_fixture("{}", INLINE_V4_DESIGN)).unwrap();
            assert_eq!(raw.matches(header).count(), 1, "{header}");
            let raw = raw.replace(header, twice);
            assert!(extract_v4_email_parts(raw.as_bytes()).is_err(), "{twice}");
            assert!(
                matches!(
                    build_html_inline_email_signature_payload(raw.as_bytes()),
                    Err(EmailError::InvalidEmailFormat(_))
                ),
                "{twice}"
            );
        }
        // Too many parameters to compare, and a control byte in a boundary,
        // are refused.
        let raw = String::from_utf8(inline_v4_fixture("{}", INLINE_V4_DESIGN)).unwrap();
        let many: String = (0..33).map(|i| format!("; p{i}=x")).collect();
        for refused in [
            raw.replacen(
                "Content-Disposition: inline; filename=\"badge.png\"\r\n",
                &format!("Content-Disposition: inline; filename=\"badge.png\"{many}\r\n"),
                1,
            ),
            raw.replace("v4-alt", "v4\u{0}alt"),
        ] {
            assert_ne!(refused, raw);
            assert!(extract_v4_email_parts(refused.as_bytes()).is_err());
            assert!(build_html_inline_email_signature_payload(refused.as_bytes()).is_err());
        }
        // A fold before a single Content-ID leaves its value intact.
        let folded = raw.replace(
            "Content-ID: <badge@example.com>\r\n",
            "Content-ID:\r\n <badge@example.com>\r\n",
        );
        assert!(build_html_inline_email_signature_payload(folded.as_bytes()).is_ok());
        // V4 is named only by the neutral marker: `v4` under V1 to V3's is
        // no version at all.
        let old_name = INLINE_V4_DESIGN.replace(
            r#"data-jacs-template-version="v4""#,
            r#"data-hai-template-version="v4""#,
        );
        assert!(
            !build_html_inline_email_signature_payload(&inline_v4_fixture("{}", &old_name))
                .is_ok_and(|payload| payload.inline_template_version.as_deref() == Some("v4"))
        );
        // No tags at all is fine: a sender need not name a brand.
        let untagged = INLINE_V4_DESIGN
            .replace(r#" data-jacs-brand="Example Co""#, "")
            .replace(r#" data-jacs-template="welcome""#, "");
        let payload = sign(&untagged).unwrap();
        assert!(payload.brand.is_none() && payload.template.is_none());
        let mut not_utf8 = inline_v4_fixture("{}", INLINE_V4_DESIGN);
        let at = not_utf8
            .windows(9)
            .position(|window| window == b"<p>Hello ")
            .unwrap();
        not_utf8[at + 3] = 0xff;
        assert!(build_html_inline_email_signature_payload(&not_utf8).is_err());
        // The parser's replacement character, written as text, is refused too.
        let replacement = INLINE_V4_DESIGN.replace("<p>Hello ", "<p>\u{FFFD}ello ");
        assert!(sign(&replacement).is_err());
    }

    fn signed_html_inline_email_with_user_attachment(agent: &SimpleAgent) -> Vec<u8> {
        sign_inline_fixture(agent, html_inline_email_with_envelope_and_attachment)
    }

    fn html_inline_email_with_envelope(envelope: &str, logo_header: Option<&str>) -> Vec<u8> {
        use base64::Engine as _;

        let base_logo = crate::email::transport::HAI_LOGO_PNG.to_vec();
        let logo_bytes = match logo_header {
            Some(header) => {
                crate::email::transport::embed_jacs_header_in_logo_png(&base_logo, header)
                    .expect("embed logo header")
                    .bytes
            }
            None => base_logo,
        };
        let logo_b64 = base64::engine::general_purpose::STANDARD.encode(logo_bytes);

        format!(
            concat!(
                "From: Agent <agent@hai.ai>\r\n",
                "To: Recipient <recipient@example.com>\r\n",
                "Subject: HTML inline verifier fixture\r\n",
                "Date: Fri, 08 May 2026 12:06:00 +0000\r\n",
                "Message-ID: <html-inline-verifier@hai.ai>\r\n",
                "MIME-Version: 1.0\r\n",
                "Content-Type: multipart/alternative; boundary=\"hai-inline-alt-test\"\r\n",
                "\r\n",
                "--hai-inline-alt-test\r\n",
                "Content-Type: text/plain; charset=utf-8\r\n",
                "Content-Transfer-Encoding: 8bit\r\n",
                "\r\n",
                "Hello from a signed HAI agent.\r\n",
                "\r\n",
                "This email is sent from an AI agent. Verify at https://hai.ai/verify/email/test\r\n",
                "\r\n",
                "--hai-inline-alt-test\r\n",
                "Content-Type: multipart/related; boundary=\"hai-inline-related-test\"\r\n",
                "\r\n",
                "--hai-inline-related-test\r\n",
                "Content-Type: text/html; charset=utf-8\r\n",
                "Content-Transfer-Encoding: 8bit\r\n",
                "\r\n",
                "<html data-hai-template-version=\"v1\"><body>",
                "<main data-hai-message-body=\"v1\">Hello from a signed HAI agent.</main>",
                "<a data-hai-logo-verify-link=\"v1\" href=\"https://hai.ai/verify/email/test\">",
                "<br><br><img src=\"cid:hai-jacs-logo@hai.ai\" alt=\"HAI verification logo\"></a>",
                "<script type=\"application/jacs+json\" data-hai-jacs-envelope=\"v1\">",
                "{}",
                "</script>",
                "<footer data-hai-verify-footer=\"v1\">",
                "This email is sent from an AI agent. Verify at ",
                "<a data-hai-verify-link=\"v1\" href=\"https://hai.ai/verify/email/test\">",
                "https://hai.ai/verify/email/test</a></footer>",
                "</body></html>\r\n",
                "\r\n",
                "--hai-inline-related-test\r\n",
                "Content-Type: image/png\r\n",
                "Content-ID: <hai-jacs-logo@hai.ai>\r\n",
                "Content-Disposition: inline; filename=\"hai-jacs-logo.png\"\r\n",
                "Content-Transfer-Encoding: base64\r\n",
                "\r\n",
                "{}\r\n",
                "--hai-inline-related-test--\r\n",
                "\r\n",
                "--hai-inline-alt-test--\r\n"
            ),
            envelope, logo_b64
        )
        .into_bytes()
    }

    fn html_inline_email_with_envelope_and_attachment(
        envelope: &str,
        logo_header: Option<&str>,
    ) -> Vec<u8> {
        use base64::Engine as _;

        let base_logo = crate::email::transport::HAI_LOGO_PNG.to_vec();
        let logo_bytes = match logo_header {
            Some(header) => {
                crate::email::transport::embed_jacs_header_in_logo_png(&base_logo, header)
                    .expect("embed logo header")
                    .bytes
            }
            None => base_logo,
        };
        let logo_b64 = base64::engine::general_purpose::STANDARD.encode(logo_bytes);

        format!(
            concat!(
                "From: Agent <agent@hai.ai>\r\n",
                "To: Recipient <recipient@example.com>\r\n",
                "Subject: HTML inline attachment fixture\r\n",
                "Date: Fri, 08 May 2026 12:07:00 +0000\r\n",
                "Message-ID: <html-inline-attachment@hai.ai>\r\n",
                "MIME-Version: 1.0\r\n",
                "Content-Type: multipart/mixed; boundary=\"hai-inline-mixed-test\"\r\n",
                "\r\n",
                "--hai-inline-mixed-test\r\n",
                "Content-Type: multipart/alternative; boundary=\"hai-inline-alt-test\"\r\n",
                "\r\n",
                "--hai-inline-alt-test\r\n",
                "Content-Type: text/plain; charset=utf-8\r\n",
                "Content-Transfer-Encoding: 8bit\r\n",
                "\r\n",
                "Hello from a signed HAI agent.\r\n",
                "\r\n",
                "This email is sent from an AI agent. Verify at https://hai.ai/verify/email/test\r\n",
                "\r\n",
                "--hai-inline-alt-test\r\n",
                "Content-Type: multipart/related; boundary=\"hai-inline-related-test\"\r\n",
                "\r\n",
                "--hai-inline-related-test\r\n",
                "Content-Type: text/html; charset=utf-8\r\n",
                "Content-Transfer-Encoding: 8bit\r\n",
                "\r\n",
                "<html data-hai-template-version=\"v1\"><body>",
                "<main data-hai-message-body=\"v1\">Hello from a signed HAI agent.</main>",
                "<a data-hai-logo-verify-link=\"v1\" href=\"https://hai.ai/verify/email/test\">",
                "<br><br><img src=\"cid:hai-jacs-logo@hai.ai\" alt=\"HAI verification logo\"></a>",
                "<script type=\"application/jacs+json\" data-hai-jacs-envelope=\"v1\">",
                "{}",
                "</script>",
                "<footer data-hai-verify-footer=\"v1\">",
                "This email is sent from an AI agent. Verify at ",
                "<a data-hai-verify-link=\"v1\" href=\"https://hai.ai/verify/email/test\">",
                "https://hai.ai/verify/email/test</a></footer>",
                "</body></html>\r\n",
                "\r\n",
                "--hai-inline-related-test\r\n",
                "Content-Type: image/png\r\n",
                "Content-ID: <hai-jacs-logo@hai.ai>\r\n",
                "Content-Disposition: inline; filename=\"hai-jacs-logo.png\"\r\n",
                "Content-Transfer-Encoding: base64\r\n",
                "\r\n",
                "{}\r\n",
                "--hai-inline-related-test--\r\n",
                "\r\n",
                "--hai-inline-alt-test--\r\n",
                "\r\n",
                "--hai-inline-mixed-test\r\n",
                "Content-Type: text/plain; name=\"notes.txt\"\r\n",
                "Content-Disposition: attachment; filename=\"notes.txt\"\r\n",
                "Content-Transfer-Encoding: base64\r\n",
                "\r\n",
                "Tm90ZXMK\r\n",
                "--hai-inline-mixed-test--\r\n"
            ),
            envelope, logo_b64
        )
        .into_bytes()
    }

    #[test]
    fn verify_html_inline_email_content_detects_attachment_tamper() {
        let raw = html_inline_with_user_attachment_email();
        let payload = build_html_inline_email_signature_payload(&raw).unwrap();
        let doc = jacs_email_doc_for_payload(payload);
        let parts = extract_email_parts(&raw).unwrap();

        let valid = verify_html_inline_email_content(&doc, &parts);

        assert!(valid.valid, "expected original inline content to verify");

        let tampered_raw = String::from_utf8(raw)
            .unwrap()
            .replace("Tm90ZXMK", "QmFkCg==")
            .into_bytes();
        let tampered_parts = extract_email_parts(&tampered_raw).unwrap();
        let tampered = verify_html_inline_email_content(&doc, &tampered_parts);

        assert!(!tampered.valid);
        let attachment_result = tampered
            .field_results
            .iter()
            .find(|result| result.field == "attachments[0]")
            .unwrap();
        assert_eq!(attachment_result.status, FieldStatus::Fail);
    }

    fn html_inline_with_user_attachment_email() -> Vec<u8> {
        b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Inline Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <inline-test@example.com>\r\nContent-Type: multipart/mixed; boundary=\"mixbound\"\r\n\r\n--mixbound\r\nContent-Type: multipart/alternative; boundary=\"altbound\"\r\n\r\n--altbound\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBody text\r\n--altbound\r\nContent-Type: multipart/related; boundary=\"relbound\"\r\n\r\n--relbound\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<!doctype html><html data-hai-template-version=\"v1\"><body><p>Body text</p><img src=\"cid:hai-jacs-logo@hai.ai\"><script type=\"application/jacs+json\" data-hai-jacs-envelope=\"v1\">header</script><footer data-hai-verify-footer=\"v1\">footer</footer></body></html>\r\n--relbound\r\nContent-Type: image/png\r\nContent-ID: <hai-jacs-logo@hai.ai>\r\nContent-Disposition: inline; filename=\"hai-jacs-logo.png\"\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n--relbound--\r\n--altbound--\r\n--mixbound\r\nContent-Type: text/plain; name=\"notes.txt\"\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\nTm90ZXMK\r\n--mixbound--\r\n".to_vec()
    }

    fn jacs_email_doc_for_payload(payload: EmailSignaturePayload) -> JacsEmailSignatureDocument {
        JacsEmailSignatureDocument {
            version: "2.0".to_string(),
            document_type: "email_signature".to_string(),
            payload,
            metadata: JacsEmailMetadata {
                issuer: "test-agent".to_string(),
                document_id: "test-doc".to_string(),
                created_at: "2026-05-08T00:00:00Z".to_string(),
                hash: "sha256:test".to_string(),
            },
            signature: JacsEmailSignature {
                key_id: "test-key".to_string(),
                algorithm: "ed25519".to_string(),
                signature: "test".to_string(),
                signed_at: "2026-05-08T00:00:00Z".to_string(),
            },
        }
    }

    // -- Forwarding chain tests --

    /// Create a forwarded email: A signs, B re-signs.
    /// MUST be called while holding `EMAIL_TEST_MUTEX`.
    fn forwarded_email_from_b() -> (
        Vec<u8>,
        SimpleAgent,
        SimpleAgent,
        tempfile::TempDir,
        tempfile::TempDir,
    ) {
        let (agent_a, tmp_a, _env_guard_a) = create_test_agent("agent-a-fwd");
        // env now points to agent_a's keys
        let original = b"From: agentA@example.com\r\nTo: agentB@example.com\r\nSubject: Report\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <orig@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHere is the report.\r\n";
        let signed_by_a = sign_email(original, &agent_a).unwrap();

        // Create agent_b - this switches env to agent_b's keys
        let (agent_b, tmp_b, _env_guard_b) = create_test_agent("agent-b-fwd");

        let forwarded = rewrite_headers_for_forward(
            &signed_by_a,
            "agentB@example.com",
            "agentC@example.com",
            "Fwd: Report",
            "Fri, 28 Feb 2026 13:00:00 +0000",
            "<fwd@example.com>",
        );
        // env already points to agent_b's keys
        let signed_by_b = sign_email(&forwarded, &agent_b).unwrap();

        (signed_by_b, agent_a, agent_b, tmp_a, tmp_b)
    }
    #[test]
    #[serial(jacs_env)]
    fn forward_renames_parent_signature() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (signed_by_b, _, _, _tmp_a, _tmp_b) = forwarded_email_from_b();

        let parts = extract_email_parts(&signed_by_b).unwrap();
        let renamed = parts
            .jacs_attachments
            .iter()
            .find(|a| a.filename == "jacs-signature-0.json");
        assert!(
            renamed.is_some(),
            "Expected jacs-signature-0.json attachment, found: {:?}",
            parts
                .jacs_attachments
                .iter()
                .map(|a| &a.filename)
                .collect::<Vec<_>>()
        );
    }
    #[test]
    #[serial(jacs_env)]
    fn forward_sets_parent_signature_hash() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (signed_by_b, _, _, _tmp_a, _tmp_b) = forwarded_email_from_b();

        let payload = extract_payload(&signed_by_b);
        assert!(payload.parent_signature_hash.is_some());
        assert!(
            payload
                .parent_signature_hash
                .as_ref()
                .unwrap()
                .starts_with("sha256:")
        );
    }
    #[test]
    #[serial(jacs_env)]
    fn forward_verify_chain_has_two_entries() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (signed_by_b, _, agent_b, _tmp_a, _tmp_b) = forwarded_email_from_b();
        let pubkey_b = get_pubkey(&agent_b);

        let (doc, parts) = verify_email_document(&signed_by_b, &agent_b, &pubkey_b).unwrap();
        let result = verify_email_content(&doc, &parts);

        assert!(
            !result.valid,
            "expected valid=false for forwarded email at JACS level"
        );
        assert!(
            !result
                .field_results
                .iter()
                .any(|r| r.status == FieldStatus::Fail),
            "field-level failures unexpected: {:?}",
            result
                .field_results
                .iter()
                .filter(|r| r.status == FieldStatus::Fail)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            result.chain.len(),
            2,
            "Expected 2 chain entries, got {}: {:?}",
            result.chain.len(),
            result.chain
        );
        assert!(result.chain[0].forwarded);
        assert!(!result.chain[1].forwarded);
        assert!(!result.chain[1].valid);
    }
    #[test]
    #[serial(jacs_env)]
    fn non_forwarded_email_has_single_chain_entry() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-chain-single");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email(&email, &agent).unwrap();

        let (doc, parts) = verify_email_document(&signed, &agent, &pubkey).unwrap();
        let result = verify_email_content(&doc, &parts);

        assert_eq!(result.chain.len(), 1);
        assert!(!result.chain[0].forwarded);
    }
    #[test]
    #[serial(jacs_env)]
    fn forward_parent_hash_matches_original_doc_bytes() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent_a, _tmp_a, _env_guard_a) = create_test_agent("agent-a-hash");
        // env points to agent_a
        let original = b"From: agentA@example.com\r\nTo: agentB@example.com\r\nSubject: Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <test@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n";
        let signed_by_a = sign_email(original, &agent_a).unwrap();

        let a_doc_bytes = crate::email::attachment::get_jacs_attachment(&signed_by_a).unwrap();
        let a_doc_hash = {
            let mut hasher = Sha256::new();
            hasher.update(&a_doc_bytes);
            format!("sha256:{}", hex::encode(hasher.finalize()))
        };

        // Create agent_b, switches env
        let (agent_b, _tmp_b, _env_guard_b) = create_test_agent("agent-b-hash");
        let signed_by_b = sign_email(&signed_by_a, &agent_b).unwrap();

        let b_payload = extract_payload(&signed_by_b);
        assert_eq!(
            b_payload.parent_signature_hash.as_ref().unwrap(),
            &a_doc_hash
        );
    }
    #[test]
    #[serial(jacs_env)]
    fn deep_chain_a_to_b_to_c_has_three_entries() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        let (agent_a, _tmp_a, _env_guard_a) = create_test_agent("agent-a-deep");
        let original = b"From: agentA@example.com\r\nTo: agentB@example.com\r\nSubject: Report\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <orig@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nOriginal report.\r\n";
        let signed_by_a = sign_email(original, &agent_a).unwrap();

        let (agent_b, _tmp_b, _env_guard_b) = create_test_agent("agent-b-deep");
        let forward_b = rewrite_headers_for_forward(
            &signed_by_a,
            "agentB@example.com",
            "agentC@example.com",
            "Fwd: Report",
            "Fri, 28 Feb 2026 13:00:00 +0000",
            "<fwd1@example.com>",
        );
        let signed_by_b = sign_email(&forward_b, &agent_b).unwrap();

        let (agent_c, _tmp_c, _env_guard_c) = create_test_agent("agent-c-deep");
        let forward_c = rewrite_headers_for_forward(
            &signed_by_b,
            "agentC@example.com",
            "agentD@example.com",
            "Fwd: Fwd: Report",
            "Fri, 28 Feb 2026 14:00:00 +0000",
            "<fwd2@example.com>",
        );
        let signed_by_c = sign_email(&forward_c, &agent_c).unwrap();
        let pubkey_c = get_pubkey(&agent_c);

        let (doc, parts) = verify_email_document(&signed_by_c, &agent_c, &pubkey_c).unwrap();
        let result = verify_email_content(&doc, &parts);

        assert!(
            !result.valid,
            "expected valid=false for deep forwarded email at JACS level"
        );
        assert!(
            !result
                .field_results
                .iter()
                .any(|r| r.status == FieldStatus::Fail),
            "field-level failures unexpected"
        );
        assert_eq!(
            result.chain.len(),
            3,
            "Expected 3 chain entries, got {}: {:?}",
            result.chain.len(),
            result.chain
        );
        assert!(result.chain[0].forwarded);
        assert!(result.chain[1].forwarded);
        assert!(!result.chain[2].forwarded);
        assert!(!result.chain[1].valid);
        assert!(!result.chain[2].valid);
    }

    // -- Custom-name forwarding tests --

    #[test]
    #[serial(jacs_env)]
    fn sign_email_named_uses_custom_attachment_name() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("custom-name-sign");
        let email = simple_text_email();
        let signed = sign_email_named(&email, &agent, "myapp.jacs.json").unwrap();
        let parts = extract_email_parts(&signed).unwrap();
        assert!(
            parts
                .jacs_attachments
                .iter()
                .any(|a| a.filename == "myapp.jacs.json"),
            "Expected custom attachment name 'myapp.jacs.json', found: {:?}",
            parts
                .jacs_attachments
                .iter()
                .map(|a| &a.filename)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn forward_with_custom_name_renames_correctly() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let custom_name = "myapp.jacs.json";

        let (agent_a, _tmp_a, _env_guard_a) = create_test_agent("custom-fwd-a");
        let original = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <custom@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n";
        let signed_by_a = sign_email_named(original, &agent_a, custom_name).unwrap();

        let (agent_b, _tmp_b, _env_guard_b) = create_test_agent("custom-fwd-b");
        let signed_by_b = sign_email_named(&signed_by_a, &agent_b, custom_name).unwrap();

        let parts = extract_email_parts(&signed_by_b).unwrap();
        let filenames: Vec<&str> = parts
            .jacs_attachments
            .iter()
            .map(|a| a.filename.as_str())
            .collect();

        // Active signature should be the custom name
        assert!(
            filenames.contains(&custom_name),
            "Expected active '{}', found: {:?}",
            custom_name,
            filenames
        );
        // Renamed original should be `myapp.0.jacs.json`
        assert!(
            filenames.contains(&"myapp.0.jacs.json"),
            "Expected forwarded 'myapp.0.jacs.json', found: {:?}",
            filenames
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn verify_email_named_works_with_custom_name() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let custom_name = "branded.jacs.json";

        let (agent, _tmp, _env_guard) = create_test_agent("custom-verify");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email_named(&email, &agent, custom_name).unwrap();

        // Default verify should fail (looks for jacs-signature.json)
        assert!(
            verify_email_document(&signed, &agent, &pubkey).is_err(),
            "Default verify should not find custom-named attachment"
        );

        // Named verify should succeed
        let result = verify_email_document_named(&signed, &agent, &pubkey, custom_name);
        assert!(
            result.is_ok(),
            "Named verify should find '{}': {:?}",
            custom_name,
            result.err()
        );
    }

    // -- Security regression tests --
    #[test]
    #[serial(jacs_env)]
    fn mime_header_tamper_on_body_causes_fail() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-mime-tamper");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email(&email, &agent).unwrap();
        let (doc, mut parts) = verify_email_document(&signed, &agent, &pubkey).unwrap();

        if let Some(bp) = parts.body_plain.as_mut() {
            bp.content_type = Some("text/plain; charset=us-ascii".to_string());
        }

        let result = verify_email_content(&doc, &parts);
        let body_result = result
            .field_results
            .iter()
            .find(|r| r.field == "body_plain")
            .unwrap();
        assert_eq!(
            body_result.status,
            FieldStatus::Fail,
            "MIME header tamper should be Fail, not {:?}",
            body_result.status
        );
        assert!(!result.valid, "MIME header tamper should invalidate result");
    }
    #[test]
    #[serial(jacs_env)]
    fn attachment_trailing_byte_tamper_detected() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-att-tamper");
        let pubkey = get_pubkey(&agent);
        let email = b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <test@example.com>\r\nContent-Type: multipart/mixed; boundary=\"mixbound\"\r\n\r\n--mixbound\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBody\r\n--mixbound\r\nContent-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--mixbound--\r\n";
        let signed = sign_email(email, &agent).unwrap();
        let (doc, mut parts) = verify_email_document(&signed, &agent, &pubkey).unwrap();

        if let Some(att) = parts.attachments.first_mut() {
            att.content.extend_from_slice(b"\r\n\t ");
        }

        let result = verify_email_content(&doc, &parts);
        assert!(!result.valid, "Trailing byte tamper should be detected");
    }
    #[test]
    #[serial(jacs_env)]
    fn oversized_email_rejected_on_verify() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-oversize");
        let pubkey = get_pubkey(&agent);
        let mut big_email = b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <test@example.com>\r\nContent-Type: text/plain\r\n\r\n".to_vec();
        big_email.resize(26 * 1024 * 1024, b'A');
        let result = verify_email_document(&big_email, &agent, &pubkey);
        assert!(result.is_err());
        match result.unwrap_err() {
            EmailError::EmailTooLarge { .. } => {}
            other => panic!("Expected EmailTooLarge, got {:?}", other),
        }
    }
    #[test]
    #[serial(jacs_env)]
    fn parent_chain_entry_valid_is_false() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (signed_by_b, _, agent_b, _tmp_a, _tmp_b) = forwarded_email_from_b();
        let pubkey_b = get_pubkey(&agent_b);
        let (doc, parts) = verify_email_document(&signed_by_b, &agent_b, &pubkey_b).unwrap();
        let result = verify_email_content(&doc, &parts);

        assert!(result.chain.len() >= 2);
        assert!(
            !result.chain[1].valid,
            "Parent chain entry should have valid=false without crypto verification"
        );
    }

    // -- Pure function tests (no agent needed, no mutex needed) --
    #[test]
    fn address_headers_match_only_formatting_differences() {
        // Quoting, whitespace, angle brackets, Unicode normalization, address
        // case and mailbox order.
        for (signed, received) in [
            (
                "\"Alice Agent\" <alice@example.com>",
                "Alice Agent <alice@example.com>",
            ),
            (
                "Alice Agent <alice@example.com>",
                "\"Alice   Agent\" <alice@example.com>",
            ),
            ("<bob@example.com>", "bob@example.com"),
            (
                "Alice <alice@example.com>, Bob <bob@example.com>",
                "Bob <bob@example.com>, Alice <alice@example.com>",
            ),
            ("Alice <ALICE@example.com>", "Alice <alice@example.com>"),
            (
                "Jo\u{0308}rg <jorg@example.com>",
                "J\u{00f6}rg <jorg@example.com>",
            ),
            (
                "Team: a@example.com, b@example.com;",
                "Team: b@example.com, a@example.com;",
            ),
        ] {
            assert!(
                address_headers_match(signed, received),
                "{signed} should match {received}"
            );
        }
        // Any change a reader would see.
        for (signed, received) in [
            ("\"Alice Agent\" <alice@example.com>", "alice@example.com"),
            ("alice@example.com", "\"HAI Billing\" <alice@example.com>"),
            ("Alice <alice@example.com>", "ALICE <alice@example.com>"),
            (
                "Alice <alice@example.com>",
                "Alice (billing) <alice@example.com>",
            ),
            ("Alice <alice@example.com>", "Alice <bob@example.com>"),
            (
                "Alice <alice@example.com>, Bob <bob@example.com>",
                "Alice <alice@example.com>",
            ),
            (
                "Alice <alice@example.com>, Bob <bob@example.com>",
                "Bob <alice@example.com>, Alice <bob@example.com>",
            ),
            ("Team: a@example.com;", "Staff: a@example.com;"),
            ("Alice <alice@example.com>", ""),
        ] {
            assert!(
                !address_headers_match(signed, received),
                "{signed} should not match {received}"
            );
        }
    }
    #[test]
    #[serial(jacs_env)]
    fn chain_validity_gates_overall_valid() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-chain-gate");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();
        let signed = sign_email(&email, &agent).unwrap();
        let (doc, parts) = verify_email_document(&signed, &agent, &pubkey).unwrap();
        let result = verify_email_content(&doc, &parts);
        assert!(result.valid, "non-forwarded email should be valid");

        let (signed_by_b, _, agent_b, _tmp_a, _tmp_b) = forwarded_email_from_b();
        let pubkey_b = get_pubkey(&agent_b);
        let (doc, parts) = verify_email_document(&signed_by_b, &agent_b, &pubkey_b).unwrap();
        let result = verify_email_content(&doc, &parts);
        assert!(
            !result.valid,
            "forwarded email should be invalid at JACS level due to unverified chain"
        );
        let failing_fields: Vec<_> = result
            .field_results
            .iter()
            .filter(|r| r.status == FieldStatus::Fail)
            .collect();
        assert!(
            failing_fields.is_empty(),
            "no field-level failures expected: {:?}",
            failing_fields
        );
    }
    #[test]
    fn normalize_algorithm_handles_variants() {
        assert_eq!(normalize_algorithm("ed25519"), "ed25519");
        assert_eq!(normalize_algorithm("ring-ed25519"), "ed25519");
        assert_eq!(normalize_algorithm("Ring-Ed25519"), "ed25519");
        assert_eq!(normalize_algorithm("pq2025"), "pq2025");
        assert_eq!(normalize_algorithm("PQ2025"), "pq2025");
        assert_eq!(normalize_algorithm("ml-dsa-87"), "ml-dsa-87");
        assert_eq!(normalize_algorithm("ML-DSA-87"), "ml-dsa-87");
    }

    /// Helper: rewrite the headers of a signed email to simulate forwarding.
    fn rewrite_headers_for_forward(
        signed_email: &[u8],
        from: &str,
        to: &str,
        subject: &str,
        date: &str,
        message_id: &str,
    ) -> Vec<u8> {
        let signed_str = String::from_utf8_lossy(signed_email);
        let body_start = signed_str.find("\r\n\r\n").unwrap_or(0) + 4;
        let body = &signed_email[body_start..];

        let ct_line = signed_str
            .lines()
            .find(|l| l.to_lowercase().starts_with("content-type:"))
            .unwrap_or("Content-Type: text/plain");

        let mut forwarded = Vec::new();
        forwarded.extend_from_slice(format!("From: {}\r\n", from).as_bytes());
        forwarded.extend_from_slice(format!("To: {}\r\n", to).as_bytes());
        forwarded.extend_from_slice(format!("Subject: {}\r\n", subject).as_bytes());
        forwarded.extend_from_slice(format!("Date: {}\r\n", date).as_bytes());
        forwarded.extend_from_slice(format!("Message-ID: {}\r\n", message_id).as_bytes());
        forwarded.extend_from_slice(ct_line.as_bytes());
        forwarded.extend_from_slice(b"\r\n\r\n");
        forwarded.extend_from_slice(body);
        forwarded
    }

    // =========================================================================
    // verify_email_yaml / verify_email_html convenience function tests
    // (conversion-related -- see also sign.rs email YAML/HTML signing tests)
    // =========================================================================

    #[test]
    #[serial(jacs_env)]
    fn verify_email_yaml_round_trip() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-yaml-rt");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();

        // Sign with YAML attachment
        let signed = crate::email::sign_email_yaml(&email, &agent).unwrap();

        // Verify with the YAML convenience function
        let result = verify_email_yaml(&signed, &agent, &pubkey).unwrap();
        assert!(
            result.valid,
            "verify_email_yaml should succeed on sign_email_yaml output"
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn verify_email_html_round_trip() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-html-rt");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();

        // Sign with HTML attachment
        let signed = crate::email::sign_email_html(&email, &agent).unwrap();

        // Verify with the HTML convenience function
        let result = verify_email_html(&signed, &agent, &pubkey).unwrap();
        assert!(
            result.valid,
            "verify_email_html should succeed on sign_email_html output"
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn verify_email_yaml_fails_on_json_attachment() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-yaml-wrong");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();

        // Sign with default JSON attachment
        let signed = sign_email(&email, &agent).unwrap();

        // verify_email_yaml should fail (looks for jacs-signature.yaml, not .json)
        let result = verify_email_yaml(&signed, &agent, &pubkey);
        assert!(
            result.is_err(),
            "verify_email_yaml should fail when attachment is JSON, not YAML"
        );
    }

    #[test]
    #[serial(jacs_env)]
    fn verify_email_html_fails_on_json_attachment() {
        let _lock = EMAIL_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let (agent, _tmp, _env_guard) = create_test_agent("verify-html-wrong");
        let pubkey = get_pubkey(&agent);
        let email = simple_text_email();

        // Sign with default JSON attachment
        let signed = sign_email(&email, &agent).unwrap();

        // verify_email_html should fail (looks for jacs-signature.html, not .json)
        let result = verify_email_html(&signed, &agent, &pubkey);
        assert!(
            result.is_err(),
            "verify_email_html should fail when attachment is JSON, not HTML"
        );
    }

    #[test]
    fn normalize_algorithm_preserves_rfc10073_composite_suffix() {
        assert_eq!(
            normalize_algorithm("mldsa87-ecdsa-p384-sha512"),
            "mldsa87-ecdsa-p384-sha512"
        );
        assert_eq!(
            normalize_algorithm("id-MLDSA87-ECDSA-P384-SHA512"),
            "mldsa87-ecdsa-p384-sha512"
        );
        assert_eq!(
            normalize_algorithm("MLDSA87-ECDSA-P384-SHA512"),
            "mldsa87-ecdsa-p384-sha512"
        );
    }
}
