use super::canonicalize::extract_email_parts;
use super::error::EmailError;
use super::strict_mime::extract_inline_v4_parts;
use super::verify::inline_envelope_claims_v4;
use html5ever::interface::{Attribute, QualName};
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, Doctype, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer,
    states::RawKind,
};
use mail_parser::{MessageParser, MimeHeaders as _};
use std::cell::{Cell, RefCell};

use super::types::{ParsedAttachment, ParsedEmailParts};

pub const HAI_JACS_ENVELOPE_MARKER: &str = "data-hai-jacs-envelope";
/// The `<html>` attribute that names inline template V1 to V3 (published).
pub const HAI_TEMPLATE_VERSION_ATTR: &str = "data-hai-template-version";
/// The `<html>` attribute that names inline template V4: `v4` is its only
/// value. V4's protocol markers carry no sender's name.
pub const JACS_TEMPLATE_VERSION_ATTR: &str = "data-jacs-template-version";
/// The attribute (value `v1`) that marks a V4 document's envelope script.
/// V1 to V3 documents use [`HAI_JACS_ENVELOPE_MARKER`].
pub const JACS_ENVELOPE_MARKER: &str = "data-jacs-envelope";
pub const HAI_VERIFY_FOOTER_MARKER: &str = "data-hai-verify-footer";
pub const HAI_VERIFY_LINK_MARKER: &str = "data-hai-verify-link";
pub const HAI_LOGO_VERIFY_LINK_MARKER: &str = "data-hai-logo-verify-link";
pub const HAI_JACS_ENVELOPE_SCRIPT_TYPE: &str = "application/jacs+json";
pub const HAI_JACS_ENVELOPE_SCRIPT_PREFIX: &str = "<script type=\"application/jacs+json\"";
pub const HAI_LOGO_CID: &str = "hai-jacs-logo@hai.ai";
pub const HAI_LOGO_CONTENT_ID_HEADER: &str = "<hai-jacs-logo@hai.ai>";
pub const HAI_LOGO_CONTENT_DISPOSITION: &str = "inline";
pub const HAI_LOGO_CONTENT_TYPE: &str = "image/png";
pub const HAI_LOGO_FILENAME: &str = "hai-jacs-logo.png";
pub const HAI_BANNER_CID: &str = "mediationbench-judge@hai.ai";
pub const HAI_BANNER_CONTENT_ID_HEADER: &str = "<mediationbench-judge@hai.ai>";
pub const HAI_BANNER_CONTENT_DISPOSITION: &str = "inline";
pub const HAI_BANNER_CONTENT_TYPE: &str = "image/png";
pub const HAI_BANNER_FILENAME: &str = "mediationbench-judge.png";
pub const HAI_BANNER_ALT: &str = "MediationBench judge";
/// Producer budget for the hidden envelope before countersigning. With hybrid
/// ML-DSA-87 and ECDSA P-384 keys a V4 envelope measured 8,965 bytes, and
/// 18,028 bytes countersigned by a second hybrid key. The 32 KiB budget leaves
/// room for a countersignature within the verifier's 64 KiB capture.
pub const HAI_HIDDEN_ENVELOPE_MAX_BYTES: usize = 32 * 1024;
/// Alt text of the verification logo in every HAI and haiai producer.
pub const HAI_LOGO_ALT: &str = "HAI verification logo";
/// Footer text before the verify URL, in the HTML footer and as the final
/// line of the plaintext alternative.
pub const HAI_VERIFY_FOOTER_TEXT_PREFIX: &str = "This email is sent from an AI agent. Verify at ";
/// HAI's verification logo: the `hai-jacs-logo.png` hai and haiai bundle,
/// byte for byte (SHA-256 `4bbe834a…0dff`, 150x144). Strict inline
/// verification requires the received logo to show this picture carrying the
/// signed header, as `embed_jacs_header_in_logo_png(HAI_LOGO_PNG, header)`
/// renders it.
pub const HAI_LOGO_PNG: &[u8] = include_bytes!("hai-jacs-logo.png");

/// Canonical HTML-inline presentation versions. V1 remains the historical
/// escaped-text rendering; V2 adds links derived only from signed plaintext.
/// V3 is V2 with one picture above the text: the `HAI_BANNER_CID` inline part,
/// which the signed payload covers as an ordinary inline attachment.
///
/// V4 is the signer's own presentation, and JACS holds none of it: no logo,
/// footer, wording or brand. The signed payload carries a hash of the HTML
/// part as [`inline_signed_html_preimage`] serializes it (the whole document
/// with the JACS envelope script emptied), so a V4 email verifies only if its
/// HTML is exactly the HTML that was signed. Every other part, the sender's
/// pictures included, is an ordinary signed attachment, bound with its
/// `Content-ID`. A sender may tag the email with its own brand and template
/// ([`INLINE_BRAND_ATTR`], [`INLINE_TEMPLATE_ATTR`]), which the payload signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InlineEmailTemplateVersion {
    V1,
    V2,
    V3,
    V4,
}

impl InlineEmailTemplateVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
            Self::V3 => "v3",
            Self::V4 => "v4",
        }
    }
}

/// Render user content for the canonical inline template. V2, V3 and V4 link only
/// an entire, unpadded HTTPS URL line. The original URL is both the visible
/// label and destination, including its query and fragment. Credentials,
/// whitespace, controls and markup delimiters are never interpreted as links.
pub fn render_inline_email_message_body(
    plain_text: &str,
    version: InlineEmailTemplateVersion,
) -> String {
    let normalized = plain_text.replace("\r\n", "\n").replace('\r', "\n");
    normalized
        .split('\n')
        .map(|line| {
            let safe_url = version != InlineEmailTemplateVersion::V1
                && line.starts_with("https://")
                && !line.chars().any(|ch| {
                    ch.is_whitespace()
                        || ch.is_control()
                        || matches!(ch, '<' | '>' | '"' | '\'' | '\\')
                })
                && url::Url::parse(line).is_ok_and(|url| {
                    url.scheme() == "https"
                        && url.host_str().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                });
            let text = escape_html_text(line);
            if safe_url {
                format!(r#"<a href="{}">{text}</a>"#, escape_html_attr(line))
            } else {
                text
            }
        })
        .collect::<Vec<_>>()
        .join("<br>")
}

/// Render the canonical message container. V2, V3 and V4 let the email client
/// choose direction from the first strong character of the exact signed text;
/// V1 retains its historical container bytes. URLs remain unchanged. V3 puts
/// the `HAI_BANNER_CID` picture, shown at 96x96, before the container. A V4
/// producer may use this container inside its own design; nothing requires it.
pub fn render_inline_email_message_main(
    plain_text: &str,
    version: InlineEmailTemplateVersion,
) -> String {
    let body = render_inline_email_message_body(plain_text, version);
    let (picture, direction) = match version {
        InlineEmailTemplateVersion::V1 => (String::new(), ""),
        InlineEmailTemplateVersion::V2 | InlineEmailTemplateVersion::V4 => {
            (String::new(), r#" dir="auto""#)
        }
        InlineEmailTemplateVersion::V3 => (
            format!(
                r#"<img src="cid:{HAI_BANNER_CID}" alt="{HAI_BANNER_ALT}" width="96" height="96"><br>"#
            ),
            r#" dir="auto""#,
        ),
    };
    format!(r#"{picture}<main data-hai-message-body="v1"{direction}>{body}</main>"#)
}

/// Read exactly one supported template marker on the HTML element. Duplicate
/// attributes/markers and malformed tokenizer input fail closed.
pub fn inline_email_template_version(html: &str) -> Option<InlineEmailTemplateVersion> {
    let input = BufferQueue::default();
    input.push_back(StrTendril::from(html));
    let tokenizer = Tokenizer::new(TemplateVersionSink::default(), Default::default());
    let _ = tokenizer.feed(&input);
    tokenizer.end();
    let sink = tokenizer.sink;
    if sink.invalid.get() || sink.count.get() != 1 {
        None
    } else {
        let version = *sink.version.borrow();
        version
    }
}

/// The `<html>` attribute with which a V4 sender tags its email with its own
/// brand. The payload signs it as `brand`; JACS names no brand itself.
pub const INLINE_BRAND_ATTR: &str = "data-jacs-brand";
/// The `<html>` attribute with which a V4 sender names its own template,
/// signed as the payload's `template`.
pub const INLINE_TEMPLATE_ATTR: &str = "data-jacs-template";
/// The longest brand or template tag, in characters.
pub const MAX_INLINE_TAG_CHARS: usize = 128;

/// The brand and template a V4 sender tags its email with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InlineEmailTags {
    pub brand: Option<String>,
    pub template: Option<String>,
}

/// Read a V4 document's tags from its `<html>` start tag. `None` when a tag
/// is on another element or given twice, is empty, longer than
/// [`MAX_INLINE_TAG_CHARS`], has surrounding whitespace or a control
/// character, or the HTML has a tokenizer parse error. A document with no
/// tags has empty [`InlineEmailTags`].
pub fn inline_email_tags(html: &str) -> Option<InlineEmailTags> {
    let input = BufferQueue::default();
    input.push_back(StrTendril::from(html));
    let tokenizer = Tokenizer::new(TagsSink::default(), Default::default());
    let _ = tokenizer.feed(&input);
    tokenizer.end();
    let sink = tokenizer.sink;
    if sink.invalid.get() {
        None
    } else {
        Some(sink.tags.into_inner())
    }
}

fn valid_inline_tag(value: &str) -> bool {
    (1..=MAX_INLINE_TAG_CHARS).contains(&value.chars().count())
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

#[derive(Default)]
struct TagsSink {
    invalid: Cell<bool>,
    tags: RefCell<InlineEmailTags>,
}

impl TokenSink for TagsSink {
    type Handle = ();
    fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
        match token {
            Token::ParseError(_) => self.invalid.set(true),
            Token::TagToken(tag) if tag.kind == TagKind::StartTag => {
                for attr in &tag.attrs {
                    let name = attr.name.local.as_str();
                    if name != INLINE_BRAND_ATTR && name != INLINE_TEMPLATE_ATTR {
                        continue;
                    }
                    let value = attr.value.to_string();
                    if tag.name.as_str() != "html" || !valid_inline_tag(&value) {
                        self.invalid.set(true);
                        continue;
                    }
                    let mut tags = self.tags.borrow_mut();
                    let slot = if name == INLINE_BRAND_ATTR {
                        &mut tags.brand
                    } else {
                        &mut tags.template
                    };
                    if slot.replace(value).is_some() {
                        self.invalid.set(true);
                    }
                }
                return tokenizer_result_for_start_tag(tag.name.as_str());
            }
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

/// Maximum bytes buffered while extracting an inline hidden JACS envelope.
/// Accommodates dual ML-DSA-87 countersigned envelopes (~16 KiB) while bounding
/// memory against oversized hostile HTML inputs.
const MAX_CAPTURED_INLINE_ENVELOPE_BYTES: usize = 64 * 1024;
const _: () = assert!(2 * HAI_HIDDEN_ENVELOPE_MAX_BYTES <= MAX_CAPTURED_INLINE_ENVELOPE_BYTES);

/// Map HTML5 start-tag names that switch the tokenizer out of Data state into
/// their spec-defined raw/RCDATA/script/plaintext states so embedded markup
/// inside `<style>`, `<textarea>`, `<title>`, `<script>`, `<plaintext>`, etc.
/// is never misinterpreted as real HTML tags.
fn tokenizer_result_for_start_tag(tag_name: &str) -> TokenSinkResult<()> {
    match tag_name {
        "script" => TokenSinkResult::RawData(RawKind::ScriptData),
        "textarea" | "title" => TokenSinkResult::RawData(RawKind::Rcdata),
        "style" | "xmp" | "iframe" | "noembed" | "noframes" | "noscript" => {
            TokenSinkResult::RawData(RawKind::Rawtext)
        }
        "plaintext" => TokenSinkResult::Plaintext,
        _ => TokenSinkResult::Continue,
    }
}

#[derive(Default)]
struct TemplateVersionSink {
    count: Cell<usize>,
    invalid: Cell<bool>,
    version: RefCell<Option<InlineEmailTemplateVersion>>,
}

impl TokenSink for TemplateVersionSink {
    type Handle = ();
    fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
        match token {
            Token::ParseError(_) => self.invalid.set(true),
            Token::TagToken(tag) if tag.kind == TagKind::StartTag => {
                for attr in &tag.attrs {
                    let name = attr.name.local.as_str();
                    if name == HAI_TEMPLATE_VERSION_ATTR || name == JACS_TEMPLATE_VERSION_ATTR {
                        self.count.set(self.count.get() + 1);
                        if tag.name.as_str() != "html" {
                            self.invalid.set(true);
                        }
                        // V1 to V3 keep their published marker; V4 has only
                        // the neutral one. Both on one document count twice.
                        *self.version.borrow_mut() =
                            match (name == JACS_TEMPLATE_VERSION_ATTR, attr.value.as_ref()) {
                                (false, "v1") => Some(InlineEmailTemplateVersion::V1),
                                (false, "v2") => Some(InlineEmailTemplateVersion::V2),
                                (false, "v3") => Some(InlineEmailTemplateVersion::V3),
                                (true, "v4") => Some(InlineEmailTemplateVersion::V4),
                                _ => {
                                    self.invalid.set(true);
                                    None
                                }
                            };
                    }
                }
                return tokenizer_result_for_start_tag(tag.name.as_str());
            }
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

/// Serialize HTML for strict comparison of a whole inline email with the
/// documents HAI producers render, the way `normalize_html_for_equivalence`
/// serializes tags, attributes and text. Nothing is removed: only the contents
/// of the first JACS envelope script are blanked, because the verifier checks
/// that envelope separately (the JACS signature authenticates `jacsEnvelope`;
/// other members are refused). Any comment, a second envelope script or a
/// tokenizer parse error returns `None`.
pub(crate) fn normalize_inline_presentation_html(html: &str) -> Option<String> {
    normalize_presentation(html, HAI_JACS_ENVELOPE_MARKER, None).map(|(normalized, _)| normalized)
}

/// The text a V4 signature covers for an HTML part's decoded bytes: the
/// document serialized as [`normalize_inline_presentation_html`] does, with
/// the envelope script emptied and HTML whitespace around the document
/// trimmed. Signing fills only the envelope, so the text is the same before
/// and after signing. `None` (refuse to sign, fail to verify) unless the bytes
/// are UTF-8 with no U+FFFD and the document holds exactly one JACS envelope
/// script (marked [`JACS_ENVELOPE_MARKER`]; a V1 to V3 envelope script is
/// refused), no comment and no tokenizer parse error.
pub fn inline_signed_html_preimage(html: &[u8]) -> Option<String> {
    let html = std::str::from_utf8(html).ok()?;
    if html.contains('\u{FFFD}') {
        return None;
    }
    let (normalized, has_envelope) =
        normalize_presentation(html, JACS_ENVELOPE_MARKER, Some(HAI_JACS_ENVELOPE_MARKER))?;
    has_envelope.then(|| {
        normalized
            .trim_matches(['\t', '\n', '\x0C', '\r', ' '])
            .to_string()
    })
}

/// Serialize for comparison; also report whether an envelope script was seen.
/// `marker` names the envelope script; a script marked `refused` is invalid.
fn normalize_presentation(
    html: &str,
    marker: &'static str,
    refused: Option<&'static str>,
) -> Option<(String, bool)> {
    let input = BufferQueue::default();
    input.push_back(StrTendril::from(html));

    let sink = PresentationNormalizeSink {
        marker,
        refused,
        ..Default::default()
    };
    let tokenizer = Tokenizer::new(sink, Default::default());
    let _ = tokenizer.feed(&input);
    tokenizer.end();

    let sink = tokenizer.sink;
    let has_envelope = sink.seen_envelope.get();
    (!sink.invalid.get()).then(|| (sink.output.into_inner(), has_envelope))
}

#[derive(Default)]
struct PresentationNormalizeSink {
    marker: &'static str,
    refused: Option<&'static str>,
    output: RefCell<String>,
    seen_envelope: Cell<bool>,
    in_envelope: Cell<bool>,
    invalid: Cell<bool>,
}

impl TokenSink for PresentationNormalizeSink {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<Self::Handle> {
        let mut output = self.output.borrow_mut();
        match token {
            // Script data ends only at `</script>`, so every character before
            // that end tag belongs to the envelope.
            Token::CharacterTokens(_) | Token::NullCharacterToken if self.in_envelope.get() => {}
            Token::TagToken(tag) => {
                write_tag(&mut output, &tag);
                self.in_envelope.set(false);
                if tag.kind == TagKind::StartTag {
                    if tag.name.as_str() == "script"
                        && self
                            .refused
                            .is_some_and(|refused| is_jacs_envelope_script(&tag.attrs, refused))
                    {
                        self.invalid.set(true);
                    }
                    if tag.name.as_str() == "script"
                        && is_jacs_envelope_script(&tag.attrs, self.marker)
                    {
                        if self.seen_envelope.replace(true) {
                            self.invalid.set(true);
                        }
                        self.in_envelope.set(true);
                    }
                    return tokenizer_result_for_start_tag(tag.name.as_str());
                }
            }
            Token::DoctypeToken(doctype) => write_doctype(&mut output, &doctype),
            Token::CharacterTokens(text) => write_escaped_text(&mut output, &text),
            Token::NullCharacterToken => output.push('\u{fffd}'),
            Token::CommentToken(_) | Token::ParseError(_) => self.invalid.set(true),
            Token::EOFToken => {}
        }
        TokenSinkResult::Continue
    }
}

/// Escape plain text for insertion into HAI-owned HTML email text nodes.
pub fn escape_html_text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Escape plain text for insertion into HAI-owned HTML email attribute values.
pub fn escape_html_attr(value: &str) -> String {
    escape_html_text(value)
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignedEmailTransport {
    AttachmentJacs,
    HtmlInline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineLogoPart {
    pub content_id: String,
    pub content_type: String,
    pub content_disposition: Option<String>,
    pub size_bytes: usize,
    pub content: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedLogoPng {
    pub bytes: Vec<u8>,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrippedInlineEmailArtifacts {
    pub html_without_artifacts: String,
    pub logo_size_bytes: Option<usize>,
}

pub fn detect_signed_email_transport(raw_email: &[u8]) -> Result<SignedEmailTransport, EmailError> {
    signed_transport_from_parts(&read_inline_email_parts(raw_email)?)
}

/// Select the strict reader when its HTML names V4. A document recovered by
/// the legacy reader can still report a failed V4 MIME check to the caller.
pub(super) fn read_inline_email_parts(raw_email: &[u8]) -> Result<ParsedEmailParts, EmailError> {
    extract_inline_v4_parts(raw_email).or_else(|_| extract_email_parts(raw_email))
}

/// The filenames JACS and HAI write an attachment signature under.
const SIGNATURE_FILENAMES: [&str; 4] = [
    super::attachment::DEFAULT_JACS_SIGNATURE_FILENAME,
    "jacs-signature.yaml",
    "jacs-signature.html",
    "hai.ai.signature.jacs.yaml",
];

pub(super) fn signed_transport_from_parts(
    parts: &ParsedEmailParts,
) -> Result<SignedEmailTransport, EmailError> {
    // V4 signs a JACS-named file as one of its parts, so an email the strict
    // reader read is inline when it holds an envelope. Without one, the
    // transport is detected as it was before V4's strict reader: a JACS
    // signature file makes it an attachment signature, and no signature at
    // all is `MissingJacsSignature`.
    if parts.strict_mime && inline_envelope_from_parts(parts).is_ok() {
        return Ok(SignedEmailTransport::HtmlInline);
    }

    if !parts.jacs_attachments.is_empty() {
        // When the strict reader refused a V4 email, the legacy reader lists
        // a JACS-named file the email signs as one of its parts among the
        // JACS attachments. Without a signature file, the V4 envelope routes
        // the email inline, where its MIME check fails it.
        let signature_file = parts
            .jacs_attachments
            .iter()
            .any(|file| SIGNATURE_FILENAMES.contains(&file.filename.as_str()));
        if !signature_file
            && inline_envelope_from_parts(parts)
                .is_ok_and(|envelope| inline_envelope_claims_v4(&envelope))
        {
            return Ok(SignedEmailTransport::HtmlInline);
        }
        return Ok(SignedEmailTransport::AttachmentJacs);
    }

    if let Some(html) = &parts.body_html {
        let html = String::from_utf8_lossy(&html.content);
        if html.contains(HAI_JACS_ENVELOPE_MARKER)
            || html.contains(JACS_ENVELOPE_MARKER)
            || html.contains(HAI_VERIFY_FOOTER_MARKER)
            || html.contains(HAI_VERIFY_LINK_MARKER)
            || html.contains(HAI_LOGO_CID)
        {
            return Ok(SignedEmailTransport::HtmlInline);
        }
    }

    Err(EmailError::MissingJacsSignature)
}

pub fn extract_topmost_inline_jacs_envelope(raw_email: &[u8]) -> Result<String, EmailError> {
    inline_envelope_from_parts(&read_inline_email_parts(raw_email)?)
}

pub(super) fn inline_envelope_from_parts(parts: &ParsedEmailParts) -> Result<String, EmailError> {
    let Some(html) = &parts.body_html else {
        return Err(EmailError::MissingJacsSignature);
    };
    let html = String::from_utf8_lossy(&html.content);

    extract_topmost_inline_jacs_envelope_from_html(&html).ok_or(EmailError::MissingJacsSignature)
}

pub fn extract_inline_logo_part(raw_email: &[u8]) -> Result<InlineLogoPart, EmailError> {
    let message = MessageParser::default().parse(raw_email).ok_or_else(|| {
        EmailError::InvalidEmailFormat("Cannot parse email for inline logo extraction".into())
    })?;

    let matching_parts: Vec<_> = message
        .parts
        .iter()
        .filter(|part| part.content_id().map(normalize_content_id).as_deref() == Some(HAI_LOGO_CID))
        .collect();

    if matching_parts.is_empty() {
        return Err(EmailError::MissingJacsSignature);
    }
    if matching_parts.len() > 1 {
        return Err(EmailError::InvalidEmailFormat(format!(
            "Ambiguous duplicate inline logo Content-ID '<{HAI_LOGO_CID}>'"
        )));
    }

    let part = matching_parts[0];
    let content_type = part
        .content_type()
        .map(|ct| format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or("")))
        .unwrap_or_default();
    let content_disposition = part.content_disposition().map(|d| d.ctype().to_string());
    if content_disposition.as_deref() != Some("inline") {
        return Err(EmailError::MissingJacsSignature);
    }

    let content = part.contents().to_vec();
    Ok(InlineLogoPart {
        content_id: HAI_LOGO_CID.to_string(),
        content_type,
        content_disposition,
        size_bytes: content.len(),
        content,
    })
}

pub fn embed_jacs_header_in_logo_png(
    base_logo_png: &[u8],
    compact_jacs_header: &str,
) -> Result<SignedLogoPng, EmailError> {
    require_png_logo(base_logo_png)?;
    let robust_logo = jacs_media::embed_signature_with_format(
        jacs_media::MediaFormat::Png,
        base_logo_png,
        compact_jacs_header,
        true,
        false,
    )
    .map_err(|err| EmailError::InvalidJacsDocument(format!("logo embed failed: {err}")))?;

    let bytes = jacs_media::png::embed(&robust_logo, compact_jacs_header, false, false)
        .map_err(|err| EmailError::InvalidJacsDocument(format!("logo embed failed: {err}")))?;
    Ok(SignedLogoPng {
        size_bytes: bytes.len(),
        bytes,
    })
}

pub fn extract_jacs_header_from_logo_png(
    signed_logo_png: &[u8],
) -> Result<Option<String>, EmailError> {
    require_png_logo(signed_logo_png)?;
    jacs_media::extract_signature_with_format(jacs_media::MediaFormat::Png, signed_logo_png, true)
        .map_err(|err| EmailError::InvalidJacsDocument(format!("logo extraction failed: {err}")))
}

/// Whether `logo_png` shows HAI's logo carrying `compact_jacs_header`: the
/// width, height and decoded pixels of
/// `embed_jacs_header_in_logo_png(HAI_LOGO_PNG, compact_jacs_header)`, and no
/// animation. Pixels are compared, not bytes: PNG encoder output depends on
/// the image library version each producer and verifier is built with, and
/// transit may drop the metadata chunk; neither changes the picture. The size
/// is read from the PNG header before any decoding, and animation chunks are
/// refused because an animated PNG can show other frames than the one decoded.
pub(crate) fn logo_shows_signed_hai_logo(logo_png: &[u8], compact_jacs_header: &str) -> bool {
    let Some(received) = png_chunks(logo_png) else {
        return false;
    };
    if received
        .iter()
        .any(|&(kind, _)| matches!(kind, b"acTL" | b"fcTL" | b"fdAT"))
    {
        return false;
    }
    let Ok(expected) = embed_jacs_header_in_logo_png(HAI_LOGO_PNG, compact_jacs_header) else {
        return false;
    };
    // IHDR is first; its data starts with the width and height.
    let size = |chunks: &[(&[u8; 4], &[u8])]| match chunks.first() {
        Some(&(kind, data)) if kind == b"IHDR" && data.len() == 13 => Some(data[..8].to_vec()),
        _ => None,
    };
    let expected_size = png_chunks(&expected.bytes).and_then(|chunks| size(&chunks));
    if expected_size.is_none() || size(&received) != expected_size {
        return false;
    }
    let pixels =
        |png: &[u8]| jacs_media::pixel_hash_pre_lsb(jacs_media::MediaFormat::Png, png).ok();
    pixels(logo_png).is_some_and(|hash| pixels(&expected.bytes) == Some(hash))
}

/// The chunks of a PNG, each as (type, data), up to and including IEND, or
/// `None` if the bytes are not a complete PNG chunk sequence. CRCs are not
/// checked; the image decoder checks them.
fn png_chunks(png: &[u8]) -> Option<Vec<(&[u8; 4], &[u8])>> {
    let mut rest = png.strip_prefix(b"\x89PNG\r\n\x1a\n")?;
    let mut chunks = Vec::new();
    loop {
        let (header, after_header) = rest.split_first_chunk::<8>()?;
        let (length, kind) = header.split_first_chunk::<4>()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        let kind: &[u8; 4] = kind.try_into().ok()?;
        let data = after_header.get(..length)?;
        rest = after_header.get(length.checked_add(4)?..)?;
        chunks.push((kind, data));
        if kind == b"IEND" {
            return Some(chunks);
        }
    }
}

/// Remove the V1 to V3 presentation artifacts. V4 verification hashes the
/// sender's complete presentation and does not use this helper.
pub fn remove_inline_signature_artifacts(
    raw_email: &[u8],
) -> Result<StrippedInlineEmailArtifacts, EmailError> {
    let parts = extract_email_parts(raw_email)?;
    let Some(html) = parts.body_html else {
        return Err(EmailError::MissingJacsSignature);
    };
    let html = String::from_utf8_lossy(&html.content);
    let logo_size_bytes = extract_inline_logo_part(raw_email)
        .ok()
        .map(|logo| logo.size_bytes);

    Ok(StrippedInlineEmailArtifacts {
        html_without_artifacts: strip_inline_signature_artifacts_from_html(&html),
        logo_size_bytes,
    })
}

pub(crate) fn is_inline_logo_attachment_artifact(att: &ParsedAttachment) -> bool {
    att.content_type == "image/png"
        && att.filename == "hai-jacs-logo.png"
        && att.content_disposition.as_deref() == Some("inline")
}

fn require_png_logo(bytes: &[u8]) -> Result<(), EmailError> {
    match jacs_media::detect_format(bytes) {
        Ok(jacs_media::MediaFormat::Png) => Ok(()),
        Ok(other) => Err(EmailError::UnsupportedFeature(format!(
            "signed email logo transport requires PNG, got {other:?}"
        ))),
        Err(err) => Err(EmailError::InvalidEmailFormat(format!(
            "invalid signed email logo image: {err}"
        ))),
    }
}

/// The envelope script's marker for a document: [`JACS_ENVELOPE_MARKER`] for
/// V4, [`HAI_JACS_ENVELOPE_MARKER`] for V1 to V3 and anything unmarked.
pub fn inline_envelope_marker(html: &str) -> &'static str {
    if inline_email_template_version(html) == Some(InlineEmailTemplateVersion::V4) {
        JACS_ENVELOPE_MARKER
    } else {
        HAI_JACS_ENVELOPE_MARKER
    }
}

pub fn extract_topmost_inline_jacs_envelope_from_html(html: &str) -> Option<String> {
    let input = BufferQueue::default();
    input.push_back(StrTendril::from(html));

    let sink = EnvelopeSink {
        marker: inline_envelope_marker(html),
        ..Default::default()
    };
    let tokenizer = Tokenizer::new(sink, Default::default());
    let _ = tokenizer.feed(&input);
    tokenizer.end();

    tokenizer.sink.captured.into_inner()
}

pub fn strip_inline_signature_artifacts_from_html(html: &str) -> String {
    normalize_html(html, true)
}

pub fn normalize_html_for_equivalence(html: &str) -> String {
    normalize_html(html, false)
}

pub fn html_bodies_equivalent(expected_html: &str, received_html: &str) -> bool {
    normalize_html_for_equivalence(expected_html) == normalize_html_for_equivalence(received_html)
}

fn normalize_html(html: &str, strip_artifacts: bool) -> String {
    let input = BufferQueue::default();
    input.push_back(StrTendril::from(html));

    let tokenizer = Tokenizer::new(HtmlNormalizeSink::new(strip_artifacts), Default::default());
    let _ = tokenizer.feed(&input);
    tokenizer.end();

    tokenizer.sink.output.into_inner()
}

#[derive(Default)]
struct EnvelopeSink {
    marker: &'static str,
    in_target_script: Cell<bool>,
    oversize: Cell<bool>,
    current_script: RefCell<String>,
    captured: RefCell<Option<String>>,
}

impl TokenSink for EnvelopeSink {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<Self::Handle> {
        match token {
            Token::TagToken(tag) if tag.kind == TagKind::StartTag => {
                if tag.name.as_str() == "script"
                    && self.captured.borrow().is_none()
                    && !self.oversize.get()
                    && is_jacs_envelope_script(&tag.attrs, self.marker)
                {
                    self.in_target_script.set(true);
                    self.current_script.borrow_mut().clear();
                    return TokenSinkResult::RawData(RawKind::ScriptData);
                }
                tokenizer_result_for_start_tag(tag.name.as_str())
            }
            Token::CharacterTokens(text) if self.in_target_script.get() => {
                let mut buf = self.current_script.borrow_mut();
                if buf.len().saturating_add(text.len()) > MAX_CAPTURED_INLINE_ENVELOPE_BYTES {
                    buf.clear();
                    self.in_target_script.set(false);
                    self.oversize.set(true);
                } else {
                    buf.push_str(&text);
                }
                TokenSinkResult::Continue
            }
            Token::TagToken(tag)
                if tag.kind == TagKind::EndTag
                    && tag.name.as_str() == "script"
                    && self.in_target_script.get() =>
            {
                self.in_target_script.set(false);
                if !self.oversize.get() {
                    let body = self.current_script.borrow().trim().to_string();
                    *self.captured.borrow_mut() = Some(body);
                }
                TokenSinkResult::Continue
            }
            _ => TokenSinkResult::Continue,
        }
    }
}

fn is_jacs_envelope_script(attrs: &[Attribute], marker: &str) -> bool {
    has_attr_value(attrs, "type", "application/jacs+json") && has_attr_value(attrs, marker, "v1")
}

fn has_attr_value(attrs: &[Attribute], name: &str, value: &str) -> bool {
    attrs.iter().any(|attr| {
        attr_name(&attr.name) == name && attr.value.as_ref().eq_ignore_ascii_case(value)
    })
}

fn attr_name(name: &QualName) -> &str {
    name.local.as_str()
}

#[derive(Default)]
struct HtmlNormalizeSink {
    output: RefCell<String>,
    skip_depth: Cell<usize>,
    strip_artifacts: bool,
}

impl HtmlNormalizeSink {
    fn new(strip_artifacts: bool) -> Self {
        Self {
            output: RefCell::new(String::new()),
            skip_depth: Cell::new(0),
            strip_artifacts,
        }
    }
}

impl TokenSink for HtmlNormalizeSink {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<Self::Handle> {
        if self.skip_depth.get() > 0 {
            return self.process_skipped_token(token);
        }

        match token {
            Token::DoctypeToken(doctype) => {
                write_doctype(&mut self.output.borrow_mut(), &doctype);
                TokenSinkResult::Continue
            }
            Token::TagToken(tag)
                if self.strip_artifacts
                    && tag.kind == TagKind::StartTag
                    && should_remove_artifact_element(&tag) =>
            {
                if should_skip_subtree(&tag) {
                    self.skip_depth.set(1);
                    return tokenizer_result_for_start_tag(tag.name.as_str());
                }
                TokenSinkResult::Continue
            }
            Token::TagToken(tag) => {
                write_tag(&mut self.output.borrow_mut(), &tag);
                if tag.kind == TagKind::StartTag {
                    return tokenizer_result_for_start_tag(tag.name.as_str());
                }
                TokenSinkResult::Continue
            }
            Token::CharacterTokens(text) => {
                write_escaped_text(&mut self.output.borrow_mut(), &text);
                TokenSinkResult::Continue
            }
            Token::NullCharacterToken => {
                self.output.borrow_mut().push('\u{fffd}');
                TokenSinkResult::Continue
            }
            Token::CommentToken(_) | Token::EOFToken | Token::ParseError(_) => {
                TokenSinkResult::Continue
            }
        }
    }
}

impl HtmlNormalizeSink {
    fn process_skipped_token(&self, token: Token) -> TokenSinkResult<()> {
        match token {
            Token::TagToken(tag)
                if tag.kind == TagKind::StartTag
                    && !tag.self_closing
                    && !is_void_element(tag.name.as_str()) =>
            {
                self.skip_depth.set(self.skip_depth.get() + 1);
                tokenizer_result_for_start_tag(tag.name.as_str())
            }
            Token::TagToken(tag) if tag.kind == TagKind::EndTag => {
                self.skip_depth.set(self.skip_depth.get().saturating_sub(1));
                TokenSinkResult::Continue
            }
            _ => TokenSinkResult::Continue,
        }
    }
}

fn should_remove_artifact_element(tag: &Tag) -> bool {
    has_attr_value(&tag.attrs, HAI_JACS_ENVELOPE_MARKER, "v1")
        || has_attr_value(&tag.attrs, HAI_VERIFY_FOOTER_MARKER, "v1")
        || has_attr_value(&tag.attrs, "data-hai-logo-verify-link", "v1")
        || (tag.name.as_str() == "img"
            && has_attr_value(&tag.attrs, "src", &format!("cid:{HAI_LOGO_CID}")))
}

fn should_skip_subtree(tag: &Tag) -> bool {
    !tag.self_closing && !is_void_element(tag.name.as_str()) && tag.name.as_str() != "img"
}

fn is_void_element(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "source"
            | "track"
            | "wbr"
    )
}

/// Every part of the doctype is kept, so a public or system identifier, or a
/// malformed doctype that forces quirks mode (and so changes the layout),
/// never normalizes to the same text as `<!doctype html>`. Quirks is written
/// `<!doctype!`, joined to the keyword: a name always follows a space and
/// holds no space, so no name can spell it.
fn write_doctype(output: &mut String, doctype: &Doctype) {
    output.push_str("<!doctype");
    if doctype.force_quirks {
        output.push('!');
    }
    if let Some(name) = &doctype.name {
        output.push(' ');
        output.push_str(name);
    }
    if let Some(public_id) = &doctype.public_id {
        output.push_str(" PUBLIC \"");
        output.push_str(&escape_html_attr(public_id));
        output.push('"');
    }
    if let Some(system_id) = &doctype.system_id {
        output.push_str(" SYSTEM \"");
        output.push_str(&escape_html_attr(system_id));
        output.push('"');
    }
    output.push('>');
}

fn write_tag(output: &mut String, tag: &Tag) {
    match tag.kind {
        TagKind::StartTag => {
            output.push('<');
            output.push_str(tag.name.as_str());
            let mut attrs = tag.attrs.iter().collect::<Vec<_>>();
            attrs.sort_by(|left, right| {
                attr_name(&left.name)
                    .cmp(attr_name(&right.name))
                    .then_with(|| left.value.as_ref().cmp(right.value.as_ref()))
            });
            for attr in attrs {
                output.push(' ');
                output.push_str(attr_name(&attr.name));
                output.push_str("=\"");
                write_escaped_attr(output, &attr.value);
                output.push('"');
            }
            if tag.self_closing {
                output.push('/');
            }
            output.push('>');
        }
        TagKind::EndTag => {
            output.push_str("</");
            output.push_str(tag.name.as_str());
            output.push('>');
        }
    }
}

fn write_escaped_text(output: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            _ => output.push(ch),
        }
    }
}

fn write_escaped_attr(output: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '"' => output.push_str("&quot;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            _ => output.push(ch),
        }
    }
}

pub(crate) fn normalize_content_id(content_id: &str) -> String {
    content_id
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_email_tags_are_the_senders_own_on_html_only() {
        let tags = |html: &str| inline_email_tags(html);
        assert_eq!(
            tags(
                r#"<html data-jacs-brand="Example Co" data-jacs-template="welcome"><body>x</body></html>"#
            ),
            Some(InlineEmailTags {
                brand: Some("Example Co".into()),
                template: Some("welcome".into()),
            })
        );
        assert_eq!(
            tags(r#"<html data-jacs-brand="A &amp; B"></html>"#)
                .unwrap()
                .brand
                .as_deref(),
            Some("A & B")
        );
        assert_eq!(
            tags("<html><body>x</body></html>"),
            Some(InlineEmailTags::default())
        );
        let long = "x".repeat(MAX_INLINE_TAG_CHARS + 1);
        for (name, html) in [
            (
                "on body",
                r#"<html><body data-jacs-brand="X">x</body></html>"#.to_string(),
            ),
            (
                "twice",
                r#"<html data-jacs-brand="A"><html data-jacs-brand="B"></html>"#.to_string(),
            ),
            (
                "empty",
                r#"<html data-jacs-template=""></html>"#.to_string(),
            ),
            (
                "padded",
                r#"<html data-jacs-brand="X "></html>"#.to_string(),
            ),
            (
                "control",
                "<html data-jacs-brand=\"X\u{1}Y\"></html>".to_string(),
            ),
            (
                "too long",
                format!(r#"<html data-jacs-brand="{long}"></html>"#),
            ),
            (
                "parse error",
                r#"<html data-jacs-brand="X" data-jacs-brand="Y"></html>"#.to_string(),
            ),
        ] {
            assert_eq!(tags(&html), None, "{name}");
        }
    }
    #[test]
    fn a_doctype_identifier_or_quirks_mode_is_not_the_same_document() {
        let plain = normalize_inline_presentation_html("<!doctype html><p>a</p>").unwrap();
        for other in [
            r#"<!doctype html PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN"><p>a</p>"#,
            r#"<!doctype html SYSTEM "about:legacy-compat"><p>a</p>"#,
            "<p>a</p>",
        ] {
            assert_ne!(
                normalize_inline_presentation_html(other).as_ref(),
                Some(&plain),
                "{other}"
            );
        }
        // The equivalence normalizer keeps malformed doctypes; quirks mode and
        // a doctype named after the marker stay apart.
        assert_ne!(
            normalize_html_for_equivalence("<!DOCTYPE>"),
            normalize_html_for_equivalence("<!DOCTYPE force-quirks>")
        );
        assert_ne!(
            normalize_html_for_equivalence("<!DOCTYPE>"),
            normalize_html_for_equivalence("<!DOCTYPE !>")
        );
    }

    #[test]
    fn canonical_inline_v2_links_only_complete_safe_https_lines() {
        let url = "https://example.com/path?a=1&b=2#exact-token";
        assert_eq!(
            render_inline_email_message_body(url, InlineEmailTemplateVersion::V2),
            r#"<a href="https://example.com/path?a=1&amp;b=2#exact-token">https://example.com/path?a=1&amp;b=2#exact-token</a>"#
        );
        assert_eq!(
            render_inline_email_message_body(url, InlineEmailTemplateVersion::V1),
            escape_html_text(url)
        );
        for text in [
            "javascript:alert(1)",
            "http://example.com",
            "https://",
            "https://user:pass@example.com",
            "https://user@example.com",
            " https://example.com",
            "https://example.com ",
            "Open https://example.com",
            "https://example.com/\" onclick=\"alert(1)",
            "https://example.com/<script>",
            "https://example.com/\\evil",
            "https://example.com/\tpath",
        ] {
            assert_eq!(
                render_inline_email_message_body(text, InlineEmailTemplateVersion::V2),
                escape_html_text(text),
                "{text}"
            );
        }
        assert_eq!(
            render_inline_email_message_body(
                "first\r\nsecond\rthird",
                InlineEmailTemplateVersion::V2
            ),
            "first<br>second<br>third"
        );
    }

    #[test]
    fn canonical_inline_v3_is_v2_after_one_judge_picture() {
        let text = "Start here:\nhttps://example.com/practice/";
        let link = r#"<a href="https://example.com/practice/">https://example.com/practice/</a>"#;
        assert_eq!(
            render_inline_email_message_main(text, InlineEmailTemplateVersion::V3),
            format!(
                concat!(
                    r#"<img src="cid:mediationbench-judge@hai.ai" alt="MediationBench judge" width="96" height="96"><br>"#,
                    r#"<main data-hai-message-body="v1" dir="auto">Start here:<br>{}</main>"#
                ),
                link
            )
        );
        // V1 and V2 keep their exact historical bytes.
        assert_eq!(
            render_inline_email_message_main(text, InlineEmailTemplateVersion::V2),
            format!(r#"<main data-hai-message-body="v1" dir="auto">Start here:<br>{link}</main>"#)
        );
        assert_eq!(
            render_inline_email_message_main(text, InlineEmailTemplateVersion::V1),
            r#"<main data-hai-message-body="v1">Start here:<br>https://example.com/practice/</main>"#
        );
        assert_eq!(
            render_inline_email_message_body(text, InlineEmailTemplateVersion::V3),
            render_inline_email_message_body(text, InlineEmailTemplateVersion::V2)
        );
        assert_eq!(InlineEmailTemplateVersion::V3.as_str(), "v3");
        assert_eq!(InlineEmailTemplateVersion::V4.as_str(), "v4");
        assert_eq!(
            render_inline_email_message_main("Hi", InlineEmailTemplateVersion::V4),
            render_inline_email_message_main("Hi", InlineEmailTemplateVersion::V2)
        );
        assert_eq!(HAI_BANNER_CID, "mediationbench-judge@hai.ai");
        assert_eq!(HAI_BANNER_CONTENT_ID_HEADER, format!("<{HAI_BANNER_CID}>"));
        assert_eq!(HAI_BANNER_FILENAME, "mediationbench-judge.png");
        assert_eq!(HAI_BANNER_CONTENT_TYPE, "image/png");
        assert_eq!(HAI_BANNER_CONTENT_DISPOSITION, "inline");
        assert_eq!(HAI_BANNER_ALT, "MediationBench judge");
        // V1 to V3 under their published name, V4 under its neutral one only.
        for (attrs, expected) in [
            (
                r#"data-hai-template-version="v1""#,
                Some(InlineEmailTemplateVersion::V1),
            ),
            (
                r#"data-hai-template-version="v2""#,
                Some(InlineEmailTemplateVersion::V2),
            ),
            (
                r#"data-hai-template-version="v3""#,
                Some(InlineEmailTemplateVersion::V3),
            ),
            (r#"data-hai-template-version="v4""#, None),
            (r#"data-hai-template-version="v5""#, None),
            (
                r#"data-jacs-template-version="v4""#,
                Some(InlineEmailTemplateVersion::V4),
            ),
            (r#"data-jacs-template-version="v1""#, None),
            (
                r#"data-jacs-template-version="v4" data-hai-template-version="v3""#,
                None,
            ),
        ] {
            let html = format!("<html {attrs}><body></body></html>");
            assert_eq!(inline_email_template_version(&html), expected, "{attrs}");
        }
        // The envelope marker follows the version.
        assert_eq!(
            inline_envelope_marker(r#"<html data-jacs-template-version="v4"></html>"#),
            JACS_ENVELOPE_MARKER
        );
        assert_eq!(
            inline_envelope_marker(r#"<html data-hai-template-version="v3"></html>"#),
            HAI_JACS_ENVELOPE_MARKER
        );
    }

    #[test]
    fn escapes_html_text_nodes_without_treating_text_as_html() {
        assert_eq!(
            escape_html_text("<script>alert('x' & \"y\")</script>"),
            "&lt;script&gt;alert('x' &amp; \"y\")&lt;/script&gt;"
        );
    }

    #[test]
    fn escapes_html_attribute_values() {
        assert_eq!(
            escape_html_attr("https://hai.ai/?q=<x>&quote=\"yes\"&single='yes'"),
            "https://hai.ai/?q=&lt;x&gt;&amp;quote=&quot;yes&quot;&amp;single=&#39;yes&#39;"
        );
    }

    #[test]
    fn detects_attachment_transport() {
        let raw = include_bytes!("../../tests/fixtures/email/fixtures/01_canonical_baseline.eml");

        assert_eq!(
            detect_signed_email_transport(raw).unwrap(),
            SignedEmailTransport::AttachmentJacs
        );
    }

    #[test]
    fn detects_html_inline_transport() {
        let raw = include_bytes!("../../tests/fixtures/email/html_inline/03_generated_html.eml");

        assert_eq!(
            detect_signed_email_transport(raw).unwrap(),
            SignedEmailTransport::HtmlInline
        );
    }

    #[test]
    fn extracts_topmost_inline_jacs_envelope_with_html_parser() {
        let raw = include_bytes!(
            "../../tests/fixtures/email/html_inline/04_reply_with_quoted_markers.eml"
        );

        let envelope = extract_topmost_inline_jacs_envelope(raw).unwrap();

        assert!(envelope.contains("\"fixture\":\"04-topmost\""));
        assert!(!envelope.contains("quoted-original"));
    }

    #[test]
    fn strips_only_inline_signature_artifacts_from_html() {
        let html = concat!(
            "<!doctype html><html data-hai-template-version=\"v1\"><body>",
            "<p>Keep text mentioning data-hai-jacs-envelope and cid:hai-jacs-logo@hai.ai.</p>",
            "<a data-hai-logo-verify-link=\"v1\" href=\"https://hai.ai/verify/email/test\">",
            "<img src=\"cid:hai-jacs-logo@hai.ai\" alt=\"HAI verification logo\"></a>",
            "<script type=\"application/jacs+json\" data-hai-jacs-envelope=\"v1\">secret</script>",
            "<footer data-hai-verify-footer=\"v1\">footer <a data-hai-verify-link=\"v1\">verify</a></footer>",
            "<p>Keep final text.</p>",
            "</body></html>"
        );

        let stripped = strip_inline_signature_artifacts_from_html(html);

        assert!(stripped.contains("Keep text mentioning data-hai-jacs-envelope"));
        assert!(stripped.contains("cid:hai-jacs-logo@hai.ai."));
        assert!(stripped.contains("Keep final text."));
        assert!(!stripped.contains("application/jacs+json"));
        assert!(!stripped.contains("<footer"));
        assert!(!stripped.contains("<img"));
        assert!(!stripped.contains("data-hai-logo-verify-link"));
        assert!(!stripped.contains(">secret<"));
        assert!(!stripped.contains(">footer"));
    }

    #[test]
    fn removes_inline_signature_artifacts_from_raw_email() {
        let raw = include_bytes!("../../tests/fixtures/email/html_inline/03_generated_html.eml");

        let stripped = remove_inline_signature_artifacts(raw).unwrap();

        assert!(stripped.logo_size_bytes.is_some());
        assert!(
            stripped
                .html_without_artifacts
                .contains("Hello from a signed HAI agent.")
        );
        assert!(
            !stripped
                .html_without_artifacts
                .contains("data-hai-jacs-envelope")
        );
        assert!(
            !stripped
                .html_without_artifacts
                .contains("data-hai-verify-footer")
        );
        assert!(
            !stripped
                .html_without_artifacts
                .contains("data-hai-logo-verify-link")
        );
        assert!(!stripped.html_without_artifacts.contains("<img"));
    }

    #[test]
    fn normalizes_equivalent_html_for_equivalence() {
        let left = r#"<DIV data-b="2" data-a="1">Tom &amp; Jerry</DIV>"#;
        let right = r#"<div data-a="1" data-b="2">Tom & Jerry</div>"#;

        assert_eq!(
            normalize_html_for_equivalence(left),
            normalize_html_for_equivalence(right)
        );
        assert!(html_bodies_equivalent(left, right));
    }

    #[test]
    fn html_equivalence_detects_user_visible_changes() {
        assert!(html_bodies_equivalent("<p>Hello</p>", "<p>Hello</p>"));
        assert!(!html_bodies_equivalent("<p>Hello</p>", "<p>Hell0</p>"));
    }

    #[test]
    fn presentation_normalizer_blanks_only_the_first_envelope_and_fails_closed() {
        let envelope = r#"<script type="application/jacs+json" data-hai-jacs-envelope="v1">{"a":"<b>x</b>"}</script>"#;
        let html = format!(
            r#"<HTML><body><P data-hai-verify-footer='v1'>Tom &amp; Jerry</P>{envelope}</body></html>"#
        );

        // Marked elements stay; tag case and attribute quoting are normalized.
        assert_eq!(
            normalize_inline_presentation_html(&html).as_deref(),
            Some(concat!(
                r#"<html><body><p data-hai-verify-footer="v1">Tom &amp; Jerry</p>"#,
                r#"<script data-hai-jacs-envelope="v1" type="application/jacs+json"></script>"#,
                "</body></html>"
            ))
        );
        // Other scripts keep their contents, read as script data.
        assert_eq!(
            normalize_inline_presentation_html("<script>a < b</script>").as_deref(),
            Some("<script>a &lt; b</script>")
        );
        for (name, invalid) in [
            ("comment", html.replace("</body>", "<!-- note --></body>")),
            (
                "conditional comment",
                html.replace("</body>", "<!--[if mso]><p>Pay</p><![endif]--></body>"),
            ),
            (
                "second envelope",
                html.replace("</body>", &format!("{envelope}</body>")),
            ),
            (
                "duplicate attribute",
                html.replace("<body>", r#"<body dir="ltr" dir="rtl">"#),
            ),
            ("malformed tag", html.replace("</body>", "< p></body>")),
            (
                "end tag attribute",
                html.replace("</body>", r#"</body class="x">"#),
            ),
        ] {
            assert_ne!(invalid, html, "{name}");
            assert_eq!(normalize_inline_presentation_html(&invalid), None, "{name}");
        }
    }

    #[test]
    fn extracts_inline_logo_by_exact_content_id() {
        let raw = include_bytes!("../../tests/fixtures/email/html_inline/03_generated_html.eml");

        let logo = extract_inline_logo_part(raw).unwrap();

        assert_eq!(logo.content_id, HAI_LOGO_CID);
        assert_eq!(logo.content_type, "image/png");
        assert_eq!(logo.content_disposition.as_deref(), Some("inline"));
        assert_eq!(logo.size_bytes, logo.content.len());
        assert!(logo.size_bytes > 0);
    }

    #[test]
    fn ignores_unrelated_inline_images() {
        let raw = include_bytes!("../../tests/fixtures/email/fixtures/25_with_inline_images.eml");

        assert!(extract_inline_logo_part(raw).is_err());
    }

    #[test]
    fn wrong_logo_content_id_is_not_accepted() {
        let raw = include_str!("../../tests/fixtures/email/html_inline/03_generated_html.eml")
            .replace(
                "Content-ID: <hai-jacs-logo@hai.ai>",
                "Content-ID: <other-logo@hai.ai>",
            );

        assert!(extract_inline_logo_part(raw.as_bytes()).is_err());
    }

    #[test]
    fn logo_content_id_requires_inline_disposition() {
        let raw = include_str!("../../tests/fixtures/email/html_inline/03_generated_html.eml")
            .replace(
                "Content-Disposition: inline; filename=\"hai-jacs-logo.png\"",
                "Content-Disposition: attachment; filename=\"hai-jacs-logo.png\"",
            );

        assert!(extract_inline_logo_part(raw.as_bytes()).is_err());
    }

    #[test]
    fn embeds_and_extracts_logo_header_from_png_bytes() {
        let base = make_fixture_png();
        let signed = embed_jacs_header_in_logo_png(&base, "fixture-header").unwrap();
        let extracted = extract_jacs_header_from_logo_png(&signed.bytes).unwrap();
        let metadata_extracted = jacs_media::extract_signature_with_format(
            jacs_media::MediaFormat::Png,
            &signed.bytes,
            false,
        )
        .unwrap();
        let channels =
            jacs_media::observed_channels(jacs_media::MediaFormat::Png, &signed.bytes, true)
                .unwrap();

        assert_eq!(signed.size_bytes, signed.bytes.len());
        assert!(signed.size_bytes > base.len());
        assert_eq!(extracted.as_deref(), Some("fixture-header"));
        assert_eq!(metadata_extracted.as_deref(), Some("fixture-header"));
        assert_eq!(channels, (true, true));
    }

    #[test]
    fn extracts_logo_header_after_metadata_strip() {
        let base = make_fixture_png();
        let signed = embed_jacs_header_in_logo_png(&base, "fixture-header").unwrap();
        let stripped = jacs_media::png::bytes_without_jacs_chunk(&signed.bytes).unwrap();
        let extracted = extract_jacs_header_from_logo_png(&stripped).unwrap();
        let channels =
            jacs_media::observed_channels(jacs_media::MediaFormat::Png, &stripped, true).unwrap();

        assert_eq!(extracted.as_deref(), Some("fixture-header"));
        assert_eq!(channels, (false, true));
    }

    #[test]
    fn logo_header_adapter_rejects_jpeg_and_webp() {
        let jpeg = make_fixture_jpeg();
        let webp = b"RIFF\x00\x00\x00\x00WEBPrest".to_vec();

        assert!(embed_jacs_header_in_logo_png(&jpeg, "fixture-header").is_err());
        assert!(embed_jacs_header_in_logo_png(&webp, "fixture-header").is_err());
    }

    const LOGO_HEADER: &str =
        "sha256:5e0f4a1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6";

    #[test]
    fn bundled_hai_logo_is_the_asset_hai_and_haiai_ship() {
        use sha2::{Digest as _, Sha256};
        // haiai pins this digest (`HAI_JACS_LOGO_SHA256_HEX`); hai tests against it.
        assert_eq!(
            hex::encode(Sha256::digest(HAI_LOGO_PNG)),
            "4bbe834af55a42fcc600cefcf5cd50b1e56afec5b97785391ccabe30985e0dff"
        );
        let chunks = png_chunks(HAI_LOGO_PNG).expect("well-formed PNG");
        let (kind, ihdr) = chunks[0];
        assert_eq!(kind, b"IHDR");
        assert_eq!(&ihdr[..8], &[0, 0, 0, 150, 0, 0, 0, 144]);
    }

    #[test]
    fn hai_logo_embedding_is_deterministic_and_checked_by_pixels() {
        use image::ImageEncoder as _;

        let signed = embed_jacs_header_in_logo_png(HAI_LOGO_PNG, LOGO_HEADER).unwrap();
        assert_eq!(
            embed_jacs_header_in_logo_png(HAI_LOGO_PNG, LOGO_HEADER)
                .unwrap()
                .bytes,
            signed.bytes
        );
        assert!(logo_shows_signed_hai_logo(&signed.bytes, LOGO_HEADER));
        let other_header = LOGO_HEADER.replace("5e0f", "0000");
        assert!(!logo_shows_signed_hai_logo(&signed.bytes, &other_header));

        // Changes that keep the picture: the metadata chunk dropped in transit,
        // or another encoder writing the same pixels.
        let stripped = jacs_media::png::bytes_without_jacs_chunk(&signed.bytes).unwrap();
        assert!(logo_shows_signed_hai_logo(&stripped, LOGO_HEADER));
        let decoded = image::load_from_memory(&signed.bytes).unwrap().to_rgba8();
        let mut reencoded = Vec::new();
        image::codecs::png::PngEncoder::new_with_quality(
            &mut reencoded,
            image::codecs::png::CompressionType::Best,
            image::codecs::png::FilterType::NoFilter,
        )
        .write_image(decoded.as_raw(), 150, 144, image::ExtendedColorType::Rgba8)
        .unwrap();
        assert_ne!(reencoded, signed.bytes);
        assert!(logo_shows_signed_hai_logo(&reencoded, LOGO_HEADER));

        // Pictures that differ, each carrying the expected header.
        let mut tweaked = image::load_from_memory(HAI_LOGO_PNG).unwrap().to_rgba8();
        tweaked.get_pixel_mut(75, 72).0[0] ^= 0x40;
        let mut tweaked_png = Vec::new();
        tweaked
            .write_to(
                &mut std::io::Cursor::new(&mut tweaked_png),
                image::ImageFormat::Png,
            )
            .unwrap();
        let animated = {
            // An APNG control chunk after IHDR: clients that animate can show
            // frames other than the decoded default image.
            let ihdr_end = 8 + 12 + 13;
            let mut data = 2u32.to_be_bytes().to_vec();
            data.extend_from_slice(&0u32.to_be_bytes());
            let mut png = signed.bytes[..ihdr_end].to_vec();
            png.extend_from_slice(&png_chunk(b"acTL", &data));
            png.extend_from_slice(&signed.bytes[ihdr_end..]);
            png
        };
        for (name, logo) in [
            (
                "another picture",
                embed_jacs_header_in_logo_png(&make_fixture_png(), LOGO_HEADER)
                    .unwrap()
                    .bytes,
            ),
            (
                "one pixel changed",
                embed_jacs_header_in_logo_png(&tweaked_png, LOGO_HEADER)
                    .unwrap()
                    .bytes,
            ),
            ("animated", animated),
            (
                "truncated",
                signed.bytes[..signed.bytes.len() - 20].to_vec(),
            ),
            ("not a PNG", b"GIF89a".to_vec()),
        ] {
            assert!(!logo_shows_signed_hai_logo(&logo, LOGO_HEADER), "{name}");
        }
    }

    /// A PNG chunk with its CRC-32 (ISO 3309, as PNG specifies).
    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut crc = 0xffff_ffff_u32;
        for &byte in kind.iter().chain(data) {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    0xedb8_8320 ^ (crc >> 1)
                } else {
                    crc >> 1
                };
            }
        }
        let mut chunk = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
        chunk.extend_from_slice(kind);
        chunk.extend_from_slice(data);
        chunk.extend_from_slice(&(!crc).to_be_bytes());
        chunk
    }

    fn make_fixture_png() -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(64, 64, image::Rgba([32, 64, 128, 255]));
        let mut buf = Vec::new();
        let mut cur = std::io::Cursor::new(&mut buf);
        img.write_to(&mut cur, image::ImageFormat::Png)
            .expect("png encode");
        buf
    }

    fn make_fixture_jpeg() -> Vec<u8> {
        let img = image::RgbImage::from_pixel(64, 64, image::Rgb([32, 64, 128]));
        let mut buf = Vec::new();
        let mut cur = std::io::Cursor::new(&mut buf);
        img.write_to(&mut cur, image::ImageFormat::Jpeg)
            .expect("jpeg encode");
        buf
    }
}
