//! Email canonicalization functions for deterministic hashing.
//!
//! Implements the JACS email signing canonicalization profile:
//! DKIM-style relaxed header normalization, body canonicalization
//! (CTE decode, charset convert, CRLF, trailing WSP), and
//! MIME header hashing.

use mail_parser::{MessageParser, MimeHeaders as _};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use super::error::EmailError;

/// The MIME headers inline template V4 reads a part by, lowercased.
const BOUND_MIME_HEADERS: [&str; 6] = [
    "content-type",
    "content-transfer-encoding",
    "content-disposition",
    "content-id",
    "content-location",
    "content-base",
];

/// The most parameters one `Content-Type` or `Content-Disposition`, and the
/// most multipart parts one email, may have for V4. The checks compare each
/// with the others, so these bound their work.
const MAX_V4_MIME_PARAMETERS: usize = 32;
const MAX_V4_MULTIPARTS: usize = 32;

/// Whether an email's MIME structure says something a signature can't pin
/// to one meaning. mail-parser merges, decodes or skips some forms a mail
/// client reads literally, so inline template V4 binds none of them. Each is
/// read from the raw bytes (see `mime_headers_are_unbindable` and
/// `multipart_delimiters_are_plain`).
fn mime_is_unbindable(message: &mail_parser::Message<'_>, raw: &[u8]) -> bool {
    message
        .parts
        .iter()
        .any(|part| mime_headers_are_unbindable(&part.headers, raw))
        || !multipart_delimiters_are_plain(message, raw)
}

/// Whether a part's MIME headers say something a client may read
/// differently from mail-parser:
///
/// - `Content-Type`, `Content-Transfer-Encoding`, `Content-Disposition` or
///   `Content-ID` given twice (the parser keeps the last header);
/// - one of those headers, `Content-Location` or `Content-Base` with a
///   name not written plainly (`Content -Type`: the parser drops the space,
///   a client ignores the header);
/// - a value holding a line break that is not a fold, or another control
///   byte (the parser drops a bare CR; a client may end the header there);
/// - a `Content-Transfer-Encoding` that is not one plain token (the parser
///   decodes an encoded word);
/// - a `Content-Type` that is not a plain `type/subtype`, or a
///   `Content-Disposition` that is not a plain type, with `name=value`
///   parameters; more than `MAX_V4_MIME_PARAMETERS` of them; or structural
///   parameters (`boundary`, `charset`, every one but `name` and
///   `filename`) given twice, split or encoded by RFC 2231, escaped, holding
///   an encoded word or a byte that isn't ASCII, or not byte for byte what
///   the parser read. `name` and `filename` follow `name_forms_agree`;
/// - a `Content-ID` that is not exactly one `<id>` of printable ASCII (the
///   parser folds several IDs, or a malformed one, into one), or not the ID
///   the parser read;
/// - a `Content-Location` or `Content-Base`: V4 binds pictures by Content-ID
///   only, so a part can't be found by an unsigned location.
fn mime_headers_are_unbindable(headers: &[mail_parser::Header<'_>], raw: &[u8]) -> bool {
    use mail_parser::HeaderName;
    let names = [
        HeaderName::ContentType,
        HeaderName::ContentTransferEncoding,
        HeaderName::ContentDisposition,
        HeaderName::ContentId,
    ];
    let repeated = names
        .iter()
        .any(|name| headers.iter().filter(|header| &header.name == name).count() > 1);
    repeated
        || headers
            .iter()
            .any(|header| header_is_unbindable(header, raw))
}

/// One header's part of `mime_headers_are_unbindable`. Headers V4 doesn't
/// read are never unbindable.
fn header_is_unbindable(header: &mail_parser::Header<'_>, raw: &[u8]) -> bool {
    use mail_parser::HeaderValue;
    let (Some(field), Some(value)) = (
        raw.get(header.offset_field as usize..header.offset_start as usize),
        raw.get(header.offset_start as usize..header.offset_end as usize),
    ) else {
        return true;
    };
    let field = field.strip_suffix(b":").unwrap_or(field);
    let squeezed: Vec<u8> = field
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let Some(name) = BOUND_MIME_HEADERS
        .iter()
        .find(|name| squeezed.eq_ignore_ascii_case(name.as_bytes()))
    else {
        return false;
    };
    if squeezed.len() != field.len() {
        return true;
    }
    let Some(value) = unfold(value) else {
        return true;
    };
    let value = trim_spaces(&value);
    if value
        .iter()
        .any(|byte| (byte.is_ascii_control() && *byte != b'\t') || *byte == 0x7f)
    {
        return true;
    }
    match *name {
        "content-location" | "content-base" => true,
        "content-id" => {
            !is_one_angle_id(value)
                || !matches!(&header.value, HeaderValue::Text(parsed)
                    if parsed.as_bytes() == &value[1..value.len() - 1])
        }
        "content-transfer-encoding" => {
            value.is_empty()
                || !value
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
                || !matches!(&header.value, HeaderValue::Text(parsed)
                    if parsed.as_bytes().eq_ignore_ascii_case(value))
        }
        name => match &header.value {
            HeaderValue::ContentType(parsed) => {
                !parameters_are_plain(value, parsed, name == "content-type")
            }
            _ => true,
        },
    }
}

/// A header value with its folds removed, or `None` if it holds a line
/// break that is not a fold. A fold is CRLF or LF before a space or tab;
/// the line break that ends the header is dropped.
fn unfold(value: &[u8]) -> Option<Vec<u8>> {
    let value = match value.strip_suffix(b"\n") {
        Some(rest) => rest.strip_suffix(b"\r").unwrap_or(rest),
        None => value,
    };
    let mut unfolded = Vec::with_capacity(value.len());
    let mut at = 0;
    while let Some(&byte) = value.get(at) {
        let line_break = match byte {
            b'\r' if value.get(at + 1) == Some(&b'\n') => 2,
            b'\n' => 1,
            b'\r' => return None,
            _ => {
                unfolded.push(byte);
                at += 1;
                continue;
            }
        };
        if !matches!(value.get(at + line_break), Some(b' ' | b'\t')) {
            return None;
        }
        at += line_break;
    }
    Some(unfolded)
}

/// `value` without leading or trailing spaces and tabs.
fn trim_spaces(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(start, |last| last + 1);
    &value[start..end]
}

/// Whether an unfolded `Content-Type` (`content_type`) or
/// `Content-Disposition` value is plain, as `mime_headers_are_unbindable`
/// describes, and says what the parser read from it.
fn parameters_are_plain(
    value: &[u8],
    parsed: &mail_parser::ContentType<'_>,
    content_type: bool,
) -> bool {
    let Some((kind, parameters)) = plain_mime_parameters(value) else {
        return false;
    };
    let attributes = parsed.attributes().unwrap_or_default();
    if parameters.len() > MAX_V4_MIME_PARAMETERS || attributes.len() > MAX_V4_MIME_PARAMETERS {
        return false;
    }
    // A Content-Type names a type and subtype; a Content-Disposition a type.
    if kind.contains(&b'/') != content_type {
        return false;
    }
    let parsed_kind = match parsed.subtype() {
        Some(subtype) => format!("{}/{subtype}", parsed.ctype()),
        None => parsed.ctype().to_string(),
    };
    if !kind.eq_ignore_ascii_case(parsed_kind.as_bytes()) {
        return false;
    }
    parameters
        .iter()
        .enumerate()
        .all(|(i, &(name, value, _, escaped))| {
            let base = parameter_base(name);
            if base.eq_ignore_ascii_case(b"name") || base.eq_ignore_ascii_case(b"filename") {
                return name_forms_agree(base, &parameters, attributes);
            }
            base.len() == name.len()
                && !escaped
                && value.is_ascii()
                && !value.windows(2).any(|pair| pair == b"=?")
                && parameters[..i]
                    .iter()
                    .all(|(earlier, ..)| !earlier.eq_ignore_ascii_case(name))
                && read_parameter(attributes, name) == [value]
        })
}

/// The values the parser read for one parameter name.
fn read_parameter<'a>(attributes: &'a [mail_parser::Attribute<'_>], name: &[u8]) -> Vec<&'a [u8]> {
    attributes
        .iter()
        .filter(|attribute| attribute.name.as_bytes().eq_ignore_ascii_case(name))
        .map(|attribute| attribute.value.as_bytes())
        .collect()
}

/// A parameter name before any RFC 2231 `*` (`filename*0*` is `filename`).
fn parameter_base(name: &[u8]) -> &[u8] {
    name.split(|byte| *byte == b'*').next().unwrap_or(name)
}

/// Whether a `name` or `filename` (`base`) comes as one plain form, one
/// unquoted RFC 2231 form (`filename*=`), both, or one set of RFC 2231
/// continuations alone (`filename*0=`, `filename*1*=`, numbered from 0),
/// the parser read each form, and every form gives the same name with no
/// byte the parser had to replace. The parser merges a continuation into a
/// plain form and drops an empty one, where a client may show either. A
/// name in an RFC 2047 encoded word is read decoded, as most clients do.
fn name_forms_agree(
    base: &[u8],
    parameters: &[PlainParameter<'_>],
    attributes: &[mail_parser::Attribute<'_>],
) -> bool {
    let (mut plain, mut extended, mut pieces) = (0, 0, Vec::new());
    for &(name, _, quoted, _) in parameters {
        if !parameter_base(name).eq_ignore_ascii_case(base) {
            continue;
        }
        match &name[base.len()..] {
            b"" => plain += 1,
            b"*" if !quoted => extended += 1,
            b"*" => return false,
            rest => {
                let digits = rest[1..].strip_suffix(b"*").unwrap_or(&rest[1..]);
                let Some(piece) = std::str::from_utf8(digits)
                    .ok()
                    .and_then(|digits| digits.parse::<usize>().ok())
                    .filter(|piece| piece.to_string().as_bytes() == digits)
                else {
                    return false;
                };
                pieces.push(piece);
            }
        }
    }
    pieces.sort_unstable();
    let continued = !pieces.is_empty();
    if plain > 1
        || extended > 1
        || (continued && plain + extended > 0)
        || pieces.iter().enumerate().any(|(i, piece)| *piece != i)
    {
        return false;
    }
    let forms: Vec<&str> = attributes
        .iter()
        .filter(|attribute| attribute.name.as_bytes().eq_ignore_ascii_case(base))
        .map(|attribute| attribute.value.as_ref())
        .collect();
    forms.len() == plain + extended + usize::from(continued)
        && forms
            .iter()
            .all(|form| *form == forms[0] && !form.contains('\u{FFFD}'))
}

/// A parsed `name=value` MIME parameter: its name, its value with any
/// quotes removed and quoted pairs left as written, whether it was quoted,
/// and whether it held a quoted pair.
type PlainParameter<'a> = (&'a [u8], &'a [u8], bool, bool);

/// Splits an unfolded `type[/subtype]; name=value; ...` header value by
/// RFC 2045's grammar alone: ASCII tokens, no comments, encoded words or
/// RFC 2231 decoding. `None` if the value is anything else.
fn plain_mime_parameters(value: &[u8]) -> Option<(&[u8], Vec<PlainParameter<'_>>)> {
    fn is_token(byte: u8) -> bool {
        matches!(byte, 0x21..=0x7e) && !b"()<>@,;:\\\"/[]?=".contains(&byte)
    }
    let skip = |at: &mut usize| {
        while value
            .get(*at)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
        {
            *at += 1;
        }
    };
    let token = |at: &mut usize| {
        let start = *at;
        while value.get(*at).copied().is_some_and(is_token) {
            *at += 1;
        }
        (*at > start).then(|| &value[start..*at])
    };
    let mut at = 0;
    skip(&mut at);
    let start = at;
    token(&mut at)?;
    if value.get(at) == Some(&b'/') {
        at += 1;
        token(&mut at)?;
    }
    let kind = &value[start..at];
    let mut parameters = Vec::new();
    loop {
        skip(&mut at);
        match value.get(at) {
            None => return Some((kind, parameters)),
            Some(b';') => at += 1,
            Some(_) => return None,
        }
        skip(&mut at);
        if at == value.len() {
            return Some((kind, parameters));
        }
        let name = token(&mut at)?;
        skip(&mut at);
        if value.get(at) != Some(&b'=') {
            return None;
        }
        at += 1;
        skip(&mut at);
        if value.get(at) == Some(&b'"') {
            at += 1;
            let start = at;
            let mut escaped = false;
            loop {
                match value.get(at)? {
                    b'"' => break,
                    b'\\' => {
                        escaped = true;
                        at += 2;
                    }
                    _ => at += 1,
                }
            }
            parameters.push((name, &value[start..at], true, escaped));
            at += 1;
        } else {
            parameters.push((name, token(&mut at)?, false, false));
        }
    }
}

/// Exactly `<id>`: printable ASCII inside, and no `<` or `>`.
fn is_one_angle_id(value: &[u8]) -> bool {
    value.len() > 2
        && value[0] == b'<'
        && value[value.len() - 1] == b'>'
        && value[1..value.len() - 1]
            .iter()
            .all(|byte| matches!(byte, 0x21..=0x7e) && !matches!(byte, b'<' | b'>'))
}

/// Whether every multipart boundary delimiter is a whole line where
/// mail-parser's part tree puts it, so a client following RFC 2046 finds the
/// same parts. mail-parser also matches a boundary mid-line or with text
/// after it, which a client ignores, and a client may stop at a delimiter
/// the parser skips; either lets a client show a part nobody signed.
///
/// So: at most `MAX_V4_MULTIPARTS` multipart parts, each with a boundary of
/// 1 to 70 bytes that no other boundary starts; every `--boundary` in the
/// email starts a line that is `--boundary` or `--boundary--` with only
/// spaces or tabs after it; and those lines open and close each multipart
/// once, nested as the parser nested them.
fn multipart_delimiters_are_plain(message: &mail_parser::Message<'_>, raw: &[u8]) -> bool {
    use mail_parser::PartType;
    let mut boundaries: Vec<(usize, &str)> = Vec::new();
    let mut parents = std::collections::HashMap::new();
    for (index, part) in message.parts.iter().enumerate() {
        if let PartType::Multipart(children) = &part.body {
            let Some(boundary) = part
                .content_type()
                .and_then(|content_type| content_type.attribute("boundary"))
                .filter(|boundary| (1..=70).contains(&boundary.len()))
            else {
                return false;
            };
            boundaries.push((index, boundary));
            for child in children {
                parents.insert(*child as usize, index);
            }
        }
    }
    if boundaries.len() > MAX_V4_MULTIPARTS {
        return false;
    }
    for (i, (_, boundary)) in boundaries.iter().enumerate() {
        if boundaries[i + 1..]
            .iter()
            .any(|(_, other)| boundary.starts_with(other) || other.starts_with(boundary))
        {
            return false;
        }
    }
    // Positions only matter relative to line breaks, which lossy decoding
    // keeps.
    let text = String::from_utf8_lossy(raw);
    let bytes = text.as_bytes();
    let mut delimiters = Vec::new();
    for &(index, boundary) in &boundaries {
        let needle = format!("--{boundary}");
        for (at, _) in text.match_indices(needle.as_str()) {
            if at > 0 && bytes[at - 1] != b'\n' {
                return false;
            }
            let rest = &bytes[at + needle.len()..];
            let line = &rest[..rest
                .iter()
                .position(|byte| *byte == b'\n')
                .unwrap_or(rest.len())];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let (closes, padding) = match line.strip_prefix(b"--") {
                Some(after) => (true, after),
                None => (false, line),
            };
            if !padding.iter().all(|byte| matches!(byte, b' ' | b'\t')) {
                return false;
            }
            delimiters.push((at, index, closes));
        }
    }
    delimiters.sort_unstable();
    let mut open: Vec<usize> = Vec::new();
    let mut opened = std::collections::HashSet::new();
    for (_, index, closes) in delimiters {
        if open.last() == Some(&index) {
            if closes {
                open.pop();
            }
            continue;
        }
        if closes || !opened.insert(index) || parents.get(&index) != open.last() {
            return false;
        }
        open.push(index);
    }
    open.is_empty() && opened.len() == boundaries.len()
}
use super::types::{ParsedAttachment, ParsedBodyPart, ParsedEmailParts, UnsignedPart};

/// Parse raw RFC 5322 email bytes into structured parts.
pub fn extract_email_parts(raw_email: &[u8]) -> Result<ParsedEmailParts, EmailError> {
    let message = MessageParser::default()
        .parse(raw_email)
        .ok_or_else(|| EmailError::InvalidEmailFormat("Failed to parse RFC 5322 email".into()))?;

    let mut headers: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();

    // Extract headers from raw bytes by scanning the header block.
    // mail-parser provides typed access but we need the raw header values
    // for canonicalization. Parse the header block manually.
    let header_end = find_header_body_boundary(raw_email);
    let header_bytes = &raw_email[..header_end];
    let raw_headers = parse_raw_headers(header_bytes)?;
    for (name, value) in raw_headers {
        headers.entry(name.to_lowercase()).or_default().push(value);
    }

    // Validate that the parsed message has a From header (RFC 5322 required).
    // mail_parser accepts garbage input and returns a Message with empty headers;
    // this gate ensures we fail early on non-email input.
    if !headers.contains_key("from") {
        return Err(EmailError::InvalidEmailFormat(
            "missing required From header".into(),
        ));
    }

    // Extract body parts. `classified` marks the parts that end up in the
    // signed structure; every other leaf part is reported as unsigned.
    let mut classified = vec![false; message.parts.len()];
    let mut body_part = |target_type: &str| {
        extract_body_part(&message, target_type).map(|(index, part)| {
            classified[index] = true;
            part
        })
    };
    let body_plain = body_part("text/plain");
    let body_html = body_part("text/html");

    // Extract attachments
    let mut attachments = Vec::new();
    let mut jacs_attachments = Vec::new();

    for (index, part) in message.parts.iter().enumerate() {
        let is_attachment = part
            .content_disposition()
            .is_some_and(|d| d.ctype() == "attachment" || d.ctype() == "inline");

        let filename = part
            .attachment_name()
            .or_else(|| part.content_type().and_then(|ct| ct.attribute("name")))
            .unwrap_or("")
            .to_string();

        if !is_attachment && filename.is_empty() {
            continue;
        }

        // Skip body parts that have content types text/plain or text/html
        // unless they are explicitly attachments with filenames.
        let ct = part
            .content_type()
            .map(|ct| format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or("")))
            .unwrap_or_default();

        if filename.is_empty() && (ct == "text/plain" || ct == "text/html") {
            continue;
        }

        let raw_content = part.contents();
        // Trim trailing CRLF that MIME boundary processing may append.
        // This is a MIME extraction normalization — the trailing \r\n is a
        // boundary separator, not attachment content. Without this, the
        // attachment hash would depend on whether the content was parsed
        // from a MIME part (with trailing CRLF) or supplied directly.
        let content = strip_trailing_crlf(raw_content).to_vec();
        let content_type = ct.clone();
        let cte = part.content_transfer_encoding().map(|s| s.to_string());
        let cd = part.content_disposition().map(|d| d.ctype().to_string());

        let nfc_filename: String = filename.nfc().collect();

        let parsed_att = ParsedAttachment {
            filename: nfc_filename.clone(),
            content_type: content_type.to_lowercase(),
            content,
            content_transfer_encoding: cte,
            content_disposition: cd,
            content_id: part
                .content_id()
                .map(super::transport::normalize_content_id),
        };
        classified[index] = true;

        // Classify JACS signature attachments.
        // Matches: any file ending in `.jacs.json` (e.g., `foo.jacs.json`,
        // `hai.ai.signature.0.jacs.json`) or the legacy `jacs-signature*.json` pattern.
        if nfc_filename.ends_with(".jacs.json")
            || (nfc_filename.starts_with("jacs-signature") && nfc_filename.ends_with(".json"))
        {
            jacs_attachments.push(parsed_att);
        } else {
            attachments.push(parsed_att);
        }
    }

    // Multipart containers hold no content of their own; a nested
    // message/rfc822 part is one leaf.
    let unsigned_parts = message
        .parts
        .iter()
        .zip(classified)
        .filter(|(part, classified)| !classified && !part.is_multipart())
        .map(|(part, _)| UnsignedPart {
            content_type: part
                .content_type()
                .map(|ct| format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or("")))
                .unwrap_or_default()
                .to_lowercase(),
            content_disposition: part.content_disposition().map(|d| d.ctype().to_string()),
            content_id: part.content_id().map(|id| {
                id.trim()
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .to_string()
            }),
            size_bytes: part.len(),
        })
        .collect();

    let unbindable_mime = mime_is_unbindable(&message, raw_email);

    Ok(ParsedEmailParts {
        headers,
        body_plain,
        body_html,
        attachments,
        jacs_attachments,
        unsigned_parts,
        unbindable_mime,
    })
}

/// Find the boundary between headers and body in raw email bytes.
pub(crate) fn find_header_body_boundary(raw: &[u8]) -> usize {
    // Look for \r\n\r\n or \n\n
    for i in 0..raw.len().saturating_sub(1) {
        if raw[i] == b'\r'
            && i + 3 < raw.len()
            && raw[i + 1] == b'\n'
            && raw[i + 2] == b'\r'
            && raw[i + 3] == b'\n'
        {
            return i;
        }
        if raw[i] == b'\n' && raw[i + 1] == b'\n' {
            return i;
        }
    }
    raw.len()
}

/// Parse raw header bytes into (name, value) pairs, handling continuations.
fn parse_raw_headers(header_bytes: &[u8]) -> Result<Vec<(String, String)>, EmailError> {
    let text = String::from_utf8_lossy(header_bytes);
    let mut result = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_value = String::new();

    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');

        if line.is_empty() {
            break;
        }

        // Continuation line (starts with whitespace)
        if line.starts_with(' ') || line.starts_with('\t') {
            if current_name.is_some() {
                current_value.push(' ');
                current_value.push_str(line.trim());
            }
            continue;
        }

        // Save previous header
        if let Some(name) = current_name.take() {
            result.push((name, current_value.clone()));
            current_value.clear();
        }

        // Parse new header
        if let Some(colon_pos) = line.find(':') {
            let name = line[..colon_pos].to_string();
            let value = line[colon_pos + 1..].trim().to_string();
            current_name = Some(name);
            current_value = value;
        }
    }

    if let Some(name) = current_name {
        result.push((name, current_value));
    }

    Ok(result)
}

/// Extract the first body part of the given content type from a parsed
/// message, with its index in `message.parts`.
fn extract_body_part(
    message: &mail_parser::Message<'_>,
    target_type: &str,
) -> Option<(usize, ParsedBodyPart)> {
    for (index, part) in message.parts.iter().enumerate() {
        let ct = part.content_type();
        let type_str = ct
            .map(|ct| format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or("")))
            .unwrap_or_default();

        let is_attachment = part
            .content_disposition()
            .is_some_and(|d| d.ctype() == "attachment");
        if type_str == target_type && !is_attachment {
            let content = part.contents().to_vec();
            let content_type_full = ct.map(|ct| {
                let mut s = format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or(""));
                if let Some(attrs) = ct.attributes() {
                    for attr in attrs {
                        s.push_str(&format!("; {}={}", attr.name, attr.value));
                    }
                }
                s
            });
            let cte = part.content_transfer_encoding().map(|s| s.to_string());
            let cd = part.content_disposition().map(|d| d.ctype().to_string());

            return Some((
                index,
                ParsedBodyPart {
                    content,
                    content_type: content_type_full,
                    content_transfer_encoding: cte,
                    content_disposition: cd,
                },
            ));
        }
    }
    None
}

/// Canonicalize an email header value using DKIM-style relaxed normalization.
///
/// Steps:
/// 1. Unfold continuation lines
/// 2. Compress WSP runs to single SP
/// 3. Trim leading/trailing WSP
/// 4. For address headers: lowercase domain part only
/// 5. Decode RFC 2047 encoded words
/// 6. UTF-8 NFC normalize
pub fn canonicalize_header(name: &str, value: &str) -> Result<String, EmailError> {
    // Unfold continuations (already unfolded by parse_raw_headers, but be safe)
    let unfolded = value.replace("\r\n", "").replace('\n', "");

    // Compress WSP runs to single SP
    let mut compressed = String::with_capacity(unfolded.len());
    let mut in_wsp = false;
    for ch in unfolded.chars() {
        if ch == ' ' || ch == '\t' {
            if !in_wsp {
                compressed.push(' ');
                in_wsp = true;
            }
        } else {
            compressed.push(ch);
            in_wsp = false;
        }
    }

    // Trim leading/trailing WSP
    let trimmed = compressed.trim().to_string();

    // Decode RFC 2047 encoded words
    let decoded = decode_rfc2047(&trimmed);

    // UTF-8 NFC normalize
    let nfc: String = decoded.nfc().collect();

    // For address headers, lowercase domain part only
    let lower_name = name.to_lowercase();
    if lower_name == "from" || lower_name == "to" || lower_name == "cc" {
        Ok(lowercase_email_domain(&nfc))
    } else {
        Ok(nfc)
    }
}

/// Decode RFC 2047 encoded words in a header value.
fn decode_rfc2047(input: &str) -> String {
    // Simple RFC 2047 decoder for =?charset?encoding?text?= patterns
    let mut result = String::new();
    let mut remaining = input;

    while let Some(start) = remaining.find("=?") {
        // Add text before the encoded word
        result.push_str(&remaining[..start]);

        let after_start = &remaining[start + 2..];

        // Find charset
        let Some(q1) = after_start.find('?') else {
            result.push_str(&remaining[start..]);
            break;
        };
        let charset = &after_start[..q1];

        let after_charset = &after_start[q1 + 1..];

        // Find encoding
        let Some(q2) = after_charset.find('?') else {
            result.push_str(&remaining[start..]);
            break;
        };
        let encoding = &after_charset[..q2];

        let after_encoding = &after_charset[q2 + 1..];

        // Find end
        let Some(end) = after_encoding.find("?=") else {
            result.push_str(&remaining[start..]);
            break;
        };
        let encoded_text = &after_encoding[..end];

        // Decode
        let decoded_bytes = match encoding.to_uppercase().as_str() {
            "B" => base64_decode(encoded_text),
            "Q" => q_decode(encoded_text),
            _ => None,
        };

        if let Some(bytes) = decoded_bytes {
            let text = decode_charset(charset, &bytes);
            result.push_str(&text);
        } else {
            result.push_str(&remaining[start..start + 2 + q1 + 1 + q2 + 1 + end + 2]);
        }

        remaining = &after_encoding[end + 2..];
    }

    result.push_str(remaining);
    result
}

/// Decode base64 encoded bytes.
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(input.trim())
        .ok()
}

/// Decode Q-encoding (RFC 2047 Q). `=` takes exactly two ASCII hex digits;
/// anything else after it, including a non-ASCII character or a sign, is kept
/// as written.
fn q_decode(input: &str) -> Option<Vec<u8>> {
    fn hex_value(byte: u8) -> Option<u8> {
        (byte as char).to_digit(16).map(|digit| digit as u8)
    }
    let mut result = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'='
            && i + 2 < bytes.len()
            && let (Some(high), Some(low)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2]))
        {
            result.push(high << 4 | low);
            i += 3;
            continue;
        }
        if bytes[i] == b'_' {
            result.push(b' ');
        } else {
            result.push(bytes[i]);
        }
        i += 1;
    }
    Some(result)
}

/// Decode bytes from a given charset to UTF-8.
fn decode_charset(charset: &str, bytes: &[u8]) -> String {
    let charset_lower = charset.to_lowercase();
    match charset_lower.as_str() {
        "utf-8" | "utf8" => String::from_utf8_lossy(bytes).to_string(),
        _ => {
            let encoding = encoding_rs::Encoding::for_label(charset.as_bytes());
            match encoding {
                Some(enc) => {
                    let (result, _, _) = enc.decode(bytes);
                    result.to_string()
                }
                None => String::from_utf8_lossy(bytes).to_string(),
            }
        }
    }
}

/// Lowercase the domain part of email addresses.
fn lowercase_email_domain(value: &str) -> String {
    // Handle comma-separated addresses
    value
        .split(',')
        .map(|addr| {
            let addr = addr.trim();
            if let Some(at_pos) = addr.rfind('@') {
                // Find the domain boundary (might be inside angle brackets)
                let after_at = &addr[at_pos + 1..];
                let domain_end = after_at.find('>').unwrap_or(after_at.len());
                let domain = &after_at[..domain_end];
                format!(
                    "{}@{}{}",
                    &addr[..at_pos],
                    domain.to_lowercase(),
                    &after_at[domain_end..]
                )
            } else {
                addr.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Canonicalize a body part.
///
/// Steps:
/// 1. Content is already CTE-decoded by mail-parser
/// 2. Normalize line endings to CRLF
/// 3. Strip trailing WSP per line
/// 4. Strip trailing blank lines
pub(crate) fn canonicalize_body(content: &[u8]) -> Vec<u8> {
    // Convert to string (content is already decoded by mail-parser)
    let text = String::from_utf8_lossy(content);

    // Split into lines, normalize
    let lines: Vec<&str> = text.split('\n').collect();
    let mut result_lines: Vec<String> = Vec::new();

    for line in &lines {
        let line = line.trim_end_matches('\r');
        // Strip trailing WSP (SP, TAB) per line
        let trimmed = line.trim_end_matches([' ', '\t']);
        result_lines.push(trimmed.to_string());
    }

    // Strip trailing blank lines
    while result_lines.last().is_some_and(|l| l.is_empty()) {
        result_lines.pop();
    }

    // Join with CRLF
    let joined = result_lines.join("\r\n");
    joined.into_bytes()
}

/// Compute the SHA-256 hash of a canonicalized header value.
/// Returns `"sha256:<hex>"`.
pub(crate) fn compute_header_entry(canonicalized_value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonicalized_value.as_bytes());
    let hash = hasher.finalize();
    format!("sha256:{}", hex::encode(hash))
}

/// Compute the SHA-256 hash of canonicalized body content.
/// Returns `"sha256:<hex>"`.
pub(crate) fn compute_body_hash(canonicalized_body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonicalized_body);
    let hash = hasher.finalize();
    format!("sha256:{}", hex::encode(hash))
}

/// Compute the MIME headers hash for a body part or attachment.
///
/// Format:
/// ```text
/// sha256(
///   "content-disposition:" + canonical_disposition + "\n" +
///   "content-transfer-encoding:" + canonical_cte + "\n" +
///   "content-type:" + canonical_content_type + "\n"
/// )
/// ```
/// Omit lines for headers not present. Sort remaining lexicographically.
pub(crate) fn compute_mime_headers_hash(
    content_type: Option<&str>,
    content_transfer_encoding: Option<&str>,
    content_disposition: Option<&str>,
) -> String {
    let mut lines: Vec<String> = Vec::new();

    if let Some(cd) = content_disposition {
        let canonical = canonicalize_mime_header_value(cd);
        lines.push(format!("content-disposition:{}", canonical));
    }

    if let Some(cte) = content_transfer_encoding {
        let canonical = canonicalize_mime_header_value(cte);
        lines.push(format!("content-transfer-encoding:{}", canonical));
    }

    if let Some(ct) = content_type {
        let canonical = canonicalize_mime_header_value(ct);
        lines.push(format!("content-type:{}", canonical));
    }

    lines.sort();

    let input = lines.iter().map(|l| format!("{}\n", l)).collect::<String>();

    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let hash = hasher.finalize();
    format!("sha256:{}", hex::encode(hash))
}

/// Canonicalize a MIME header value (same rules as top-level headers).
fn canonicalize_mime_header_value(value: &str) -> String {
    let unfolded = value.replace("\r\n", "").replace('\n', "");
    let mut compressed = String::with_capacity(unfolded.len());
    let mut in_wsp = false;
    for ch in unfolded.chars() {
        if ch == ' ' || ch == '\t' {
            if !in_wsp {
                compressed.push(' ');
                in_wsp = true;
            }
        } else {
            compressed.push(ch);
            in_wsp = false;
        }
    }
    compressed.trim().to_lowercase()
}

/// Compute the attachment content hash.
///
/// `sha256(filename_utf8_nfc + ":" + content_type_lower + ":" + decoded_bytes)`
///
/// Hashes the exact decoded bytes from mail-parser without any normalization.
/// Any trailing-byte mutations will be detected as a hash mismatch.
/// MIME boundary artifacts are handled at the extraction layer (mail-parser),
/// not at the hashing layer.
pub(crate) fn compute_attachment_hash(
    filename: &str,
    content_type: &str,
    raw_bytes: &[u8],
) -> String {
    let filename_nfc: String = filename.nfc().collect();
    let content_type_lower = content_type.to_lowercase();

    let mut hasher = Sha256::new();
    hasher.update(filename_nfc.as_bytes());
    hasher.update(b":");
    hasher.update(content_type_lower.as_bytes());
    hasher.update(b":");
    hasher.update(raw_bytes);
    let hash = hasher.finalize();
    format!("sha256:{}", hex::encode(hash))
}

/// Strip trailing CRLF/LF bytes from MIME-decoded content.
///
/// Only strips line terminators (\r, \n), NOT spaces or tabs.
/// This normalizes MIME boundary artifacts at the extraction layer
/// so that content hashing operates on the actual payload bytes.
fn strip_trailing_crlf(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    &bytes[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_header_trims_and_compresses_wsp() {
        let result = canonicalize_header("Subject", "  Hello   World  ").unwrap();
        assert_eq!(result, "Hello World");
    }

    #[test]
    fn canonicalize_header_unfolds_continuation() {
        let result = canonicalize_header("Subject", "Hello\r\n World").unwrap();
        assert_eq!(result, "Hello World");
    }

    #[test]
    fn canonicalize_header_lowercases_email_domain_only() {
        let result = canonicalize_header("From", "  Agent@Example.COM  ").unwrap();
        assert_eq!(result, "Agent@example.com");
    }

    #[test]
    fn canonicalize_header_decodes_rfc2047_subject() {
        let result = canonicalize_header("Subject", "=?UTF-8?B?Q2Fmw6k=?=").unwrap();
        assert_eq!(result, "Caf\u{00e9}");
    }

    #[test]
    fn canonicalize_header_q_decoding_takes_only_two_ascii_hex_digits() {
        // A non-ASCII character after `=` used to slice inside it and panic.
        for value in [
            "=?utf-8?q?=\u{3042}?=",
            "=?utf-8?q?a=\u{3042}b?=",
            "=?utf-8?q?=4\u{3042}?=",
        ] {
            let decoded = canonicalize_header("Subject", value).unwrap();
            assert!(decoded.contains('\u{3042}'), "{value:?} -> {decoded:?}");
        }
        // A sign is not a hex digit, though `u8::from_str_radix` accepts one.
        assert_eq!(
            canonicalize_header("Subject", "=?utf-8?q?=+1?=").unwrap(),
            "=+1"
        );
        assert_eq!(
            canonicalize_header("Subject", "=?utf-8?q?caf=C3=a9_ok?=").unwrap(),
            "caf\u{00e9} ok"
        );
    }

    #[test]
    fn canonicalize_header_nfc_normalizes() {
        // NFD Cafe\u{0301} -> NFC Caf\u{00e9}
        let result = canonicalize_header("Subject", "=?UTF-8?B?Q2FmZcyB?=").unwrap();
        assert_eq!(result, "Caf\u{00e9}");
    }

    #[test]
    fn canonicalize_body_strips_trailing_wsp_and_blank_lines() {
        let body = b"Hello World   \r\nSecond line\t\t\r\n\r\n\r\n";
        let result = canonicalize_body(body);
        assert_eq!(result, b"Hello World\r\nSecond line");
    }

    #[test]
    fn canonicalize_body_normalizes_lf_to_crlf() {
        let body = b"Line one\nLine two\nLine three";
        let result = canonicalize_body(body);
        assert_eq!(result, b"Line one\r\nLine two\r\nLine three");
    }

    #[test]
    fn canonicalize_body_mixed_line_endings() {
        let body = b"LF only\nCRLF line\r\nAnother LF\n";
        let result = canonicalize_body(body);
        assert_eq!(result, b"LF only\r\nCRLF line\r\nAnother LF");
    }

    #[test]
    fn compute_header_entry_returns_sha256_hex() {
        let hash = compute_header_entry("agent@example.com");
        assert!(hash.starts_with("sha256:"));
        assert_eq!(hash.len(), 7 + 64); // "sha256:" + 64 hex chars
    }

    #[test]
    fn compute_body_hash_returns_sha256_hex() {
        let hash = compute_body_hash(b"Hello World");
        assert!(hash.starts_with("sha256:"));
        assert_eq!(hash.len(), 7 + 64);
    }

    #[test]
    fn compute_mime_headers_hash_deterministic() {
        let hash1 =
            compute_mime_headers_hash(Some("text/plain; charset=utf-8"), Some("7bit"), None);
        let hash2 =
            compute_mime_headers_hash(Some("text/plain; charset=utf-8"), Some("7bit"), None);
        assert_eq!(hash1, hash2);
        assert!(hash1.starts_with("sha256:"));
    }

    #[test]
    fn compute_mime_headers_hash_sorted_lexicographically() {
        let hash = compute_mime_headers_hash(
            Some("text/plain"),
            Some("base64"),
            Some("attachment; filename=\"test.txt\""),
        );
        assert!(hash.starts_with("sha256:"));
    }

    #[test]
    fn compute_mime_headers_hash_omits_missing() {
        let hash_with = compute_mime_headers_hash(Some("text/plain"), Some("7bit"), None);
        let hash_all = compute_mime_headers_hash(Some("text/plain"), Some("7bit"), Some("inline"));
        assert_ne!(hash_with, hash_all);
    }

    #[test]
    fn compute_attachment_hash_deterministic() {
        let hash1 = compute_attachment_hash("report.pdf", "application/pdf", b"raw content");
        let hash2 = compute_attachment_hash("report.pdf", "application/pdf", b"raw content");
        assert_eq!(hash1, hash2);
        assert!(hash1.starts_with("sha256:"));
    }

    #[test]
    fn compute_attachment_hash_case_insensitive_content_type() {
        let hash1 = compute_attachment_hash("test.pdf", "Application/PDF", b"data");
        let hash2 = compute_attachment_hash("test.pdf", "application/pdf", b"data");
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn extract_email_parts_parses_simple_text() {
        let email = b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <test@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello World\r\n";
        let parts = extract_email_parts(email).unwrap();
        assert!(parts.body_plain.is_some());
        assert!(parts.body_html.is_none());
        assert!(parts.attachments.is_empty());
        assert_eq!(parts.headers.get("from").unwrap()[0], "sender@example.com");
    }

    #[test]
    fn extract_email_parts_returns_error_on_garbage() {
        let result = extract_email_parts(b"not an email at all");
        assert!(result.is_err(), "garbage input must return Err");
    }

    #[test]
    fn rfc2047_q_encoding_decode() {
        let result = decode_rfc2047("=?UTF-8?Q?Caf=C3=A9?=");
        assert_eq!(result, "Caf\u{00e9}");
    }

    #[test]
    fn lowercase_email_domain_preserves_local_part() {
        let result = lowercase_email_domain("User.Name@EXAMPLE.COM");
        assert_eq!(result, "User.Name@example.com");
    }

    #[test]
    fn lowercase_email_domain_handles_angle_brackets() {
        let result = lowercase_email_domain("User <User@EXAMPLE.COM>");
        assert_eq!(result, "User <User@example.com>");
    }
}
