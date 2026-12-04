//! The MIME reader for inline template V4.

use std::collections::HashMap;

use base64::Engine as _;
use unicode_normalization::UnicodeNormalization;

use super::canonicalize::{parse_raw_headers, strip_trailing_crlf};
use super::error::EmailError;
use super::transport::{
    InlineEmailTemplateVersion, extract_topmost_inline_jacs_envelope_from_html,
    inline_email_template_version, normalize_content_id,
};
use super::types::{ParsedAttachment, ParsedBodyPart, ParsedEmailParts, UnsignedPart};

const MAX_V4_MIME_PARAMETERS: usize = 32;
const MAX_V4_MULTIPARTS: usize = 32;
const MAX_V4_DEPTH: usize = 8;
const MAX_V4_PARTS: usize = 128;

fn invalid(reason: &str) -> EmailError {
    EmailError::InvalidEmailFormat(reason.into())
}

/// Read the headers, bodies and attachments of an email using V4's MIME rules.
pub fn extract_v4_email_parts(raw: &[u8]) -> Result<ParsedEmailParts, EmailError> {
    super::error::check_email_size(raw)?;
    for (i, &byte) in raw.iter().enumerate() {
        if byte == 0 {
            return Err(invalid("NUL byte in email"));
        }
        if byte == b'\r' && raw.get(i + 1) != Some(&b'\n') {
            return Err(invalid("bare CR in email"));
        }
    }
    let mut parser = Parser {
        parts: ParsedEmailParts {
            headers: HashMap::new(),
            body_plain: None,
            body_html: None,
            attachments: Vec::new(),
            jacs_attachments: Vec::new(),
            unsigned_parts: Vec::new(),
            strict_mime: true,
        },
        boundaries: Vec::new(),
        delimiters: 0,
        count: 0,
    };
    parser.part(raw, 0)?;
    parser.check_delimiters(raw)?;
    Ok(parser.parts)
}

/// Return the selected HTML as UTF-8 without replacing any bytes.
pub(super) fn html_body(parts: &ParsedEmailParts) -> Option<&str> {
    std::str::from_utf8(&parts.body_html.as_ref()?.content).ok()
}

/// Read the MIME parts and confirm the selected HTML names inline template V4.
pub(super) fn extract_inline_v4_parts(raw: &[u8]) -> Result<ParsedEmailParts, EmailError> {
    let parts = extract_v4_email_parts(raw)?;
    if html_body(&parts).and_then(inline_email_template_version)
        == Some(InlineEmailTemplateVersion::V4)
    {
        Ok(parts)
    } else {
        Err(invalid("strict MIME HTML does not name inline template V4"))
    }
}

/// Read the topmost inline envelope from the HTML selected by the V4 MIME reader.
pub(crate) fn extract_v4_inline_envelope(raw: &[u8]) -> Result<String, EmailError> {
    let parts = extract_inline_v4_parts(raw)?;
    html_body(&parts)
        .and_then(extract_topmost_inline_jacs_envelope_from_html)
        .ok_or_else(|| invalid("missing V4 inline envelope"))
}

struct Parser {
    parts: ParsedEmailParts,
    /// Each marker includes the two leading dashes from its delimiter lines.
    boundaries: Vec<String>,
    delimiters: usize,
    count: usize,
}

impl Parser {
    /// Every delimiter parsed in the tree occurs in the raw bytes. Since the
    /// boundary names are prefix-free, any additional match belongs to a
    /// header, the wrong multipart, or a line outside the delimiter grammar.
    fn check_delimiters(&self, raw: &[u8]) -> Result<(), EmailError> {
        if self.boundaries.is_empty() {
            return Ok(());
        }
        let mut initials = [false; 256];
        for marker in &self.boundaries {
            initials[marker.as_bytes()[2] as usize] = true;
        }
        let occurrences = raw.windows(3).enumerate().filter(|(at, prefix)| {
            prefix.starts_with(b"--")
                && initials[prefix[2] as usize]
                && self
                    .boundaries
                    .iter()
                    .any(|m| raw[*at..].starts_with(m.as_bytes()))
        });
        if occurrences.take(self.delimiters + 1).count() != self.delimiters {
            return Err(invalid("multipart boundary outside its delimiter line"));
        }
        Ok(())
    }

    fn part(&mut self, raw: &[u8], depth: usize) -> Result<(), EmailError> {
        self.count += 1;
        if self.count > MAX_V4_PARTS || depth > MAX_V4_DEPTH {
            return Err(invalid("MIME part count or nesting limit exceeded"));
        }
        let (headers, body_at) = read_headers(raw, depth == 0)?;
        if depth == 0 {
            for (name, value) in parse_raw_headers(&raw[..body_at])? {
                self.parts
                    .headers
                    .entry(name.to_ascii_lowercase())
                    .or_default()
                    .push(value);
            }
            if !self.parts.headers.contains_key("from") {
                return Err(invalid("missing required From header"));
            }
            if headers.get("mime-version").map(String::as_str) != Some("1.0") {
                return Err(invalid("expected MIME-Version: 1.0"));
            }
        }
        let mime = PartHeaders::parse(&headers)?;
        let body = &raw[body_at..];
        if mime.media.kind.starts_with("multipart/") {
            if !matches!(
                mime.media.kind.as_str(),
                "multipart/mixed" | "multipart/alternative" | "multipart/related"
            ) {
                return Err(invalid("unsupported multipart type"));
            }
            if !matches!(mime.encoding.as_str(), "7bit" | "8bit") {
                return Err(invalid("multipart transfer encoding must be 7bit or 8bit"));
            }
            let boundary = mime
                .media
                .parameter("boundary")
                .ok_or_else(|| invalid("missing multipart boundary"))?;
            self.classify(&mime, &[], true);
            self.multipart(body, boundary, depth)
        } else {
            // Keep the delimiter's leading line break available to a nested
            // multipart's closing line, but remove it before decoding a leaf.
            let body = if depth > 0 {
                without_line_ending(body)
            } else {
                body
            };
            if mime.encoding == "quoted-printable" && matches!(body.last(), Some(b' ' | b'\t')) {
                return Err(invalid("trailing whitespace on quoted-printable line"));
            }
            let content = decode_body(body, &mime.encoding)?;
            mime.validate_text(&content)?;
            self.classify(&mime, &content, false);
            Ok(())
        }
    }

    fn multipart(&mut self, body: &[u8], boundary: &str, depth: usize) -> Result<(), EmailError> {
        if !(1..=70).contains(&boundary.len())
            || boundary.ends_with(' ')
            || !boundary
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b))
        {
            return Err(invalid("invalid multipart boundary"));
        }
        let marker = format!("--{boundary}");
        if self.boundaries.len() == MAX_V4_MULTIPARTS {
            return Err(invalid("too many multiparts"));
        }
        if self
            .boundaries
            .iter()
            .any(|other| marker.starts_with(other.as_str()) || other.starts_with(marker.as_str()))
        {
            return Err(invalid("multipart boundaries share a prefix"));
        }
        let id = self.boundaries.len();
        self.boundaries.push(marker);
        let mut start = 0;
        let mut child = None;
        for line in body.split_inclusive(|&b| b == b'\n') {
            let end = start + line.len();
            let Some(suffix) =
                without_line_ending(line).strip_prefix(self.boundaries[id].as_bytes())
            else {
                start = end;
                continue;
            };
            let (closes, padding) = match suffix.strip_prefix(b"--") {
                Some(padding) => (true, padding),
                None => (false, suffix),
            };
            // Only the root's close delimiter may end the email without a line break.
            let ends_email = closes && end == body.len();
            if !(line.ends_with(b"\n") || ends_email)
                || !padding.iter().all(|b| matches!(b, b' ' | b'\t'))
            {
                return Err(invalid("invalid multipart delimiter line"));
            }
            self.delimiters += 1;
            if let Some(child_start) = child {
                self.part(&body[child_start..start], depth + 1)?;
            } else if closes || !mime_whitespace(&body[..start]) {
                return Err(invalid(
                    "multipart needs a blank preamble and at least one part",
                ));
            }
            if closes {
                return if mime_whitespace(&body[end..]) {
                    Ok(())
                } else {
                    Err(invalid("non-whitespace multipart epilogue"))
                };
            }
            child = Some(end);
            start = end;
        }
        Err(invalid("missing multipart closing delimiter"))
    }

    fn classify(&mut self, mime: &PartHeaders<'_>, content: &[u8], multipart: bool) {
        let kind = &mime.media.kind;
        let disposition = mime.disposition.as_ref().map(|d| d.kind.as_str());
        let body = match kind.as_str() {
            "text/plain" => Some(&mut self.parts.body_plain),
            "text/html" => Some(&mut self.parts.body_html),
            _ => None,
        };
        let mut classified = false;
        if let Some(slot) = body
            && slot.is_none()
            && disposition != Some("attachment")
        {
            *slot = Some(ParsedBodyPart {
                content: content.to_vec(),
                content_type: Some(mime.media.with_parameters()),
                content_transfer_encoding: mime.cte.map(str::to_owned),
                content_disposition: disposition.map(str::to_owned),
            });
            classified = true;
        }
        let filename = mime.filename.unwrap_or("");
        if !filename.is_empty() || (disposition.is_some() && !mime.is_body_type()) {
            let attachment = ParsedAttachment {
                filename: filename.nfc().collect(),
                content_type: kind.clone(),
                content: strip_trailing_crlf(content).to_vec(),
                content_transfer_encoding: mime.cte.map(str::to_owned),
                content_disposition: disposition.map(str::to_owned),
                content_id: mime.id.map(normalize_content_id),
            };
            if attachment.filename.ends_with(".jacs.json")
                || (attachment.filename.starts_with("jacs-signature")
                    && attachment.filename.ends_with(".json"))
            {
                self.parts.jacs_attachments.push(attachment);
            } else {
                self.parts.attachments.push(attachment);
            }
        } else if !classified && !multipart {
            self.parts.unsigned_parts.push(UnsignedPart {
                content_type: kind.clone(),
                content_disposition: disposition.map(str::to_owned),
                content_id: mime.id.map(normalize_content_id),
                size_bytes: content.len(),
            });
        }
    }
}

fn mime_whitespace(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

fn without_line_ending(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line)
}

/// Check the framing of every field and retain the fields used to read MIME.
fn read_headers(raw: &[u8], root: bool) -> Result<(HashMap<String, String>, usize), EmailError> {
    let mut headers = HashMap::new();
    let mut at = 0;
    let next_line = |start: usize| {
        raw[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|len| start + len + 1)
            .ok_or_else(|| invalid("unterminated MIME header block"))
    };
    loop {
        let end = next_line(at)?;
        let line = without_line_ending(&raw[at..end]);
        if line.is_empty() {
            return Ok((headers, end));
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or_else(|| invalid("header field has no colon"))?;
        if colon == 0 || !line[..colon].iter().all(u8::is_ascii_graphic) {
            return Err(invalid("invalid header field name"));
        }
        let name = std::str::from_utf8(&line[..colon])
            .map_err(|_| invalid("invalid header field name"))?
            .to_ascii_lowercase();
        let value_at = at + colon + 1;
        at = end;
        while matches!(raw.get(at), Some(b' ' | b'\t')) {
            at = next_line(at)?;
        }
        let parameter_header = matches!(name.as_str(), "content-type" | "content-disposition");
        let value = unfold(&raw[value_at..at], parameter_header)?;
        if value.iter().any(|&b| b.is_ascii_control() && b != b'\t') {
            return Err(invalid("control byte in header value"));
        }
        let value = std::str::from_utf8(trim_spaces(&value))
            .map_err(|_| invalid("header value is not valid UTF-8"))?;
        match name.as_str() {
            "content-location" | "content-base" => {
                return Err(invalid("Content-Location and Content-Base are unsupported"));
            }
            "content-type" | "content-disposition" | "content-transfer-encoding" | "content-id" => {
            }
            "mime-version" if root => {}
            _ => continue,
        }
        if headers.insert(name.clone(), value.to_owned()).is_some() {
            return Err(invalid(&format!("duplicate {name} header")));
        }
    }
}

/// Remove the line break before each continuation's space or tab. A MIME
/// parameter stays on one line so its value survives unfolding in clients.
fn unfold(value: &[u8], parameter_header: bool) -> Result<Vec<u8>, EmailError> {
    let value = without_line_ending(value);
    let mut unfolded = Vec::with_capacity(value.len());
    let mut between_parameters = true;
    for (i, line) in value.split(|&b| b == b'\n').enumerate() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if i > 0 && !matches!(line.first(), Some(b' ' | b'\t')) {
            return Err(invalid("invalid header fold"));
        }
        if parameter_header {
            let text = trim_spaces(line);
            if !between_parameters && !text.starts_with(b";") && !text.is_empty() {
                return Err(invalid("fold inside a MIME parameter"));
            }
            if !text.is_empty() {
                between_parameters = text.ends_with(b";");
            }
            if line.iter().filter(|&&b| b == b'"').count() % 2 != 0 {
                return Err(invalid("quoted MIME parameter must fit on one line"));
            }
        }
        unfolded.extend_from_slice(line);
    }
    Ok(unfolded)
}

/// Remove the spaces and tabs around a field value.
fn trim_spaces(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t'))
        .map_or(start, |i| i + 1);
    &value[start..end]
}

struct PartHeaders<'a> {
    media: MimeValue<'a>,
    disposition: Option<MimeValue<'a>>,
    filename: Option<&'a str>,
    id: Option<&'a str>,
    /// Preserve the spelling and absence of the transfer encoding in signed metadata.
    cte: Option<&'a str>,
    encoding: String,
}

impl<'a> PartHeaders<'a> {
    fn parse(headers: &'a HashMap<String, String>) -> Result<Self, EmailError> {
        let content_type = headers
            .get("content-type")
            .ok_or_else(|| invalid("missing Content-Type"))?;
        let media = plain_mime_parameters(content_type, "name")?;
        if !media.kind.contains('/') {
            return Err(invalid("Content-Type must have a type and subtype"));
        }
        let disposition = headers
            .get("content-disposition")
            .map(|s| plain_mime_parameters(s, "filename"))
            .transpose()?;
        if disposition
            .as_ref()
            .is_some_and(|d| !matches!(d.kind.as_str(), "inline" | "attachment"))
        {
            return Err(invalid("unsupported Content-Disposition"));
        }
        let name = media.parameter("name");
        let filename = disposition.as_ref().and_then(|d| d.parameter("filename"));
        if let (Some(name), Some(filename)) = (name, filename)
            && name != filename
        {
            return Err(invalid("MIME name and filename differ"));
        }
        let id = headers.get("content-id").map(String::as_str);
        if id.is_some_and(|id| !is_one_angle_id(id.as_bytes())) {
            return Err(invalid("Content-ID must be one angle-bracketed ID"));
        }
        let cte = headers.get("content-transfer-encoding").map(String::as_str);
        let encoding = cte.unwrap_or("7bit").to_ascii_lowercase();
        if !matches!(
            encoding.as_str(),
            "7bit" | "8bit" | "base64" | "quoted-printable"
        ) {
            return Err(invalid("unsupported Content-Transfer-Encoding"));
        }
        Ok(Self {
            media,
            disposition,
            filename: filename.or(name),
            id,
            cte,
            encoding,
        })
    }

    fn is_body_type(&self) -> bool {
        matches!(self.media.kind.as_str(), "text/plain" | "text/html")
    }

    /// All text parts use the same byte representation, including attachments.
    fn validate_text(&self, content: &[u8]) -> Result<(), EmailError> {
        if self.media.kind.starts_with("text/") {
            let charset = self.media.parameter("charset").unwrap_or("utf-8");
            if charset.eq_ignore_ascii_case("us-ascii") {
                if !content.is_ascii() {
                    return Err(invalid("non-ASCII byte in US-ASCII text"));
                }
            } else if !charset.eq_ignore_ascii_case("utf-8") {
                return Err(invalid("unsupported text charset"));
            }
            std::str::from_utf8(content).map_err(|_| invalid("text part is not valid UTF-8"))?;
        }
        Ok(())
    }
}

/// A parameter's name and its value without the surrounding quotes.
type PlainParameter<'a> = (&'a str, &'a str);

struct MimeValue<'a> {
    kind: String,
    parameters: Vec<PlainParameter<'a>>,
}

impl<'a> MimeValue<'a> {
    fn parameter(&self, name: &str) -> Option<&'a str> {
        self.parameters
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|&(_, value)| value)
    }

    fn with_parameters(&self) -> String {
        let mut value = self.kind.clone();
        for &(name, parameter) in &self.parameters {
            // Empty quoted attributes carry no value in the signed MIME metadata.
            if !parameter.is_empty() {
                value.push_str("; ");
                value.push_str(&name.to_ascii_lowercase());
                value.push('=');
                value.push_str(parameter);
            }
        }
        value
    }
}

/// Read an RFC 2045 type and its parameters in wire order.
fn plain_mime_parameters<'a>(
    input: &'a str,
    unicode_name: &str,
) -> Result<MimeValue<'a>, EmailError> {
    fn token<'a>(input: &mut &'a str) -> Result<&'a str, EmailError> {
        let length = input
            .bytes()
            .take_while(|&b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
            .count();
        if length == 0 {
            return Err(invalid("expected MIME token"));
        }
        let (token, rest) = input.split_at(length);
        *input = rest;
        Ok(token)
    }
    let mut rest = input;
    token(&mut rest)?;
    if let Some(after_slash) = rest.strip_prefix('/') {
        rest = after_slash;
        token(&mut rest)?;
    }
    let kind = input[..input.len() - rest.len()].to_ascii_lowercase();
    let mut parameters: Vec<PlainParameter<'_>> = Vec::new();
    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            return Ok(MimeValue { kind, parameters });
        }
        rest = rest
            .strip_prefix(';')
            .ok_or_else(|| invalid("expected semicolon before MIME parameter"))?
            .trim_start_matches([' ', '\t']);
        if parameters.len() >= MAX_V4_MIME_PARAMETERS {
            return Err(invalid("too many MIME parameters"));
        }
        let name = token(&mut rest)?;
        if name.contains('*')
            || parameters
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case(name))
        {
            return Err(invalid("extended or duplicate MIME parameter name"));
        }
        rest = rest
            .trim_start_matches([' ', '\t'])
            .strip_prefix('=')
            .ok_or_else(|| invalid("MIME parameter has no equals sign"))?
            .trim_start_matches([' ', '\t']);
        let value = if let Some(quoted) = rest.strip_prefix('"') {
            let (value, tail) = quoted
                .split_once('"')
                .ok_or_else(|| invalid("unterminated quoted MIME parameter"))?;
            rest = tail;
            value
        } else {
            token(&mut rest)?
        };
        if value.contains('\\')
            || value.contains("=?")
            || (!value.is_ascii() && !name.eq_ignore_ascii_case(unicode_name))
        {
            return Err(invalid(
                "escaped, encoded or non-ASCII structural MIME parameter",
            ));
        }
        parameters.push((name, value));
    }
}

/// Exactly one printable ASCII ID inside angle brackets.
fn is_one_angle_id(value: &[u8]) -> bool {
    value.len() > 2
        && value[0] == b'<'
        && value[value.len() - 1] == b'>'
        && value[1..value.len() - 1]
            .iter()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>'))
}

fn decode_body(body: &[u8], encoding: &str) -> Result<Vec<u8>, EmailError> {
    match encoding {
        "7bit" if !body.is_ascii() => Err(invalid("non-ASCII byte in 7bit body")),
        "7bit" | "8bit" => Ok(body.to_vec()),
        "base64" => {
            let data: Vec<_> = body
                .iter()
                .copied()
                .filter(|b| !matches!(b, b'\r' | b'\n'))
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(data)
                .map_err(|_| invalid("invalid base64 body"))
        }
        "quoted-printable" => decode_quoted_printable(body),
        _ => Err(invalid("unsupported Content-Transfer-Encoding")),
    }
}

/// RFC 2045 quoted-printable. A hard line break decodes to the line ending
/// it is written with, as `mail-parser` decodes it: CRLF in CRLF mail, LF in
/// mail whose line endings were converted to LF. A body mixing the two (which
/// `mail-parser` decodes by the first CR it has seen) is refused.
fn decode_quoted_printable(mut input: &[u8]) -> Result<Vec<u8>, EmailError> {
    // The framing check refuses a CR without LF, so every CR starts a CRLF.
    let crlf = input.contains(&b'\r');
    if crlf
        && input
            .iter()
            .enumerate()
            .any(|(i, &b)| b == b'\n' && (i == 0 || input[i - 1] != b'\r'))
    {
        return Err(invalid(
            "quoted-printable body mixes CRLF and LF line breaks",
        ));
    }
    let mut decoded = Vec::with_capacity(input.len());
    while let Some((&byte, rest)) = input.split_first() {
        input = rest;
        match byte {
            b'=' => {
                if let Some(rest) = input
                    .strip_prefix(b"\r\n")
                    .or_else(|| input.strip_prefix(b"\n"))
                {
                    input = rest;
                } else {
                    let hex = |b: u8| (b as char).to_digit(16).map(|n| n as u8);
                    let Some([hi, lo, ..]) = input.get(..2) else {
                        return Err(invalid("invalid quoted-printable escape"));
                    };
                    let (hi, lo) = hex(*hi)
                        .zip(hex(*lo))
                        .ok_or_else(|| invalid("invalid quoted-printable escape"))?;
                    decoded.push(hi << 4 | lo);
                    input = &input[2..];
                }
            }
            b'\r' => {
                input = &input[1..]; // The message framing check requires LF after CR.
                decoded.extend_from_slice(b"\r\n");
            }
            b'\n' => decoded.push(b'\n'),
            b' ' | b'\t' if matches!(input.first(), Some(b'\r' | b'\n')) => {
                return Err(invalid("trailing whitespace on quoted-printable line"));
            }
            b'\t' | 0x20..=0x7e => decoded.push(byte),
            _ => return Err(invalid("invalid literal byte in quoted-printable body")),
        }
    }
    Ok(decoded)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::email::extract_email_parts;

    pub(in crate::email) fn assert_parser_parity(raw: &[u8]) {
        let strict = extract_v4_email_parts(raw).expect("strict MIME parse");
        let legacy = extract_email_parts(raw).expect("mail-parser parse");
        assert!(strict.strict_mime);
        assert!(!legacy.strict_mime);
        assert_eq!(strict.headers, legacy.headers);
        assert_eq!(strict.body_plain, legacy.body_plain);
        assert_eq!(strict.body_html, legacy.body_html);
        assert_eq!(strict.attachments, legacy.attachments);
        assert_eq!(strict.jacs_attachments, legacy.jacs_attachments);
        assert_eq!(strict.unsigned_parts, legacy.unsigned_parts);
    }

    fn message(headers: &str, body: &[u8]) -> Vec<u8> {
        let mut raw = format!("From: reader@example.org\r\nMIME-Version: 1.0\r\n{headers}\r\n\r\n")
            .into_bytes();
        raw.extend_from_slice(body);
        raw
    }

    fn assert_refused(raw: &[u8], case: &str) {
        assert!(
            matches!(extract_v4_email_parts(raw), Err(EmailError::InvalidEmailFormat(reason)) if !reason.is_empty()),
            "{case}"
        );
    }

    #[test]
    fn decoding_preserves_body_octets_and_rejects_malformed_encodings() {
        let encoded = |encoding: &str, body: &[u8]| {
            message(
                &format!("Content-Type: text/plain\r\nContent-Transfer-Encoding: {encoding}"),
                body,
            )
        };
        for (encoding, body) in [
            ("quoted-printable", &b"=G1"[..]),
            ("quoted-printable", b"=1X"),
            ("quoted-printable", b"x \r\ny"),
            ("quoted-printable", b"x\t\ny"),
            ("quoted-printable", b"one=\ntwo\r\nthree"),
            ("quoted-printable", b"one\r\ntwo\nthree"),
            ("quoted-printable", b"x \n"),
            ("quoted-printable", b"x="),
            ("base64", b"Y Q=="),
            ("base64", b"Y*=="),
            ("base64", b"YQ==YQ=="),
            ("base64", b"YQ="),
            ("7bit", b"\xc3\xbc"),
        ] {
            assert_refused(&encoded(encoding, body), &format!("{encoding} {body:?}"));
        }

        for (body, decoded) in [
            (&b"one=\r\ntwo=3d=C3=BC\r\nend"[..], "onetwo=ü\r\nend"),
            (b"one=\ntwo=3d=C3=BC\nend", "onetwo=ü\nend"),
        ] {
            let raw = encoded("quoted-printable", body);
            assert_parser_parity(&raw);
            let parts = extract_v4_email_parts(&raw).unwrap();
            assert_eq!(parts.body_plain.unwrap().content, decoded.as_bytes());
        }
        // The same QP HTML part, CRLF and converted to LF, reads the same in
        // both parsers.
        for newline in ["\r\n", "\n"] {
            let raw = format!(
                "From: a@example.org{newline}MIME-Version: 1.0{newline}\
                 Content-Type: multipart/alternative; boundary=b{newline}{newline}\
                 --b{newline}Content-Type: text/html; charset=utf-8{newline}\
                 Content-Transfer-Encoding: quoted-printable{newline}{newline}\
                 <p style=3D\"a\">one=C3=BC=20{newline}two</p>{newline}--b--"
            );
            assert_parser_parity(raw.as_bytes());
        }
        let base64 = encoded("base64", b"b25l\r\ndHdv");
        assert_parser_parity(&base64);
        let parts = extract_v4_email_parts(&base64).unwrap();
        assert_eq!(parts.body_plain.unwrap().content, b"onetwo");
    }

    #[test]
    fn headers_and_text_have_one_reading() {
        let plain = "Content-Type: text/plain";
        for header in [
            "X-No-Colon",
            "X-Transit : value",
            "X-Transit: a\x0cb",
            "MIME-Version: 1.0",
            "Content-Location: alternate.txt",
            "content-BASE: base",
            "Content-ID: <a b>",
            "Content-ID: <a> <b>",
            "Content-Disposition: form-data",
            "Content-Disposition: inline; x=\"für\"",
            "Content-Transfer-Encoding: binary",
        ] {
            assert_refused(&message(&format!("{plain}\r\n{header}"), b"x"), header);
        }
        for header in [
            "Content-Type: text/plain; charset=windows-1252",
            "Content-Type: text/plain; charset=\"ütf-8\"",
            "Content-Type: text/plain (comment)",
            "Content-Type: text/plain; charset=\r\n utf-8",
            "Content-Type: text/plain; name=\"a\"\r\nContent-Disposition: attachment; filename=\"b\"",
            "Content-Type: multipart/mixed; boundary=x\r\nContent-Transfer-Encoding: base64",
        ] {
            assert_refused(&message(header, b"x"), header);
        }
        for (case, raw) in [
            (
                "missing MIME-Version",
                &b"From: x\nContent-Type: text/plain\n\nx"[..],
            ),
            (
                "other MIME-Version",
                b"From: x\nMIME-Version: 2.0\nContent-Type: text/plain\n\nx",
            ),
            (
                "no From",
                b"MIME-Version: 1.0\nContent-Type: text/plain\n\nx",
            ),
            (
                "continuation before a field",
                b" folded\nFrom: x\nMIME-Version: 1.0\nContent-Type: text/plain\n\nx",
            ),
            (
                "invalid header UTF-8",
                b"From: x\nMIME-Version: 1.0\nX-Test: \xff\nContent-Type: text/plain\n\nx",
            ),
        ] {
            assert_refused(raw, case);
        }
        let html = "Content-Type: text/html\r\nContent-Transfer-Encoding: 8bit";
        for (case, body) in [
            ("NUL", &b"x\0y"[..]),
            ("bare CR", b"x\ry"),
            ("invalid UTF-8", b"x\xff"),
        ] {
            assert_refused(&message(html, body), case);
        }
    }

    #[test]
    fn multipart_delimiters_belong_to_exactly_one_container() {
        let raw = concat!(
            "From: reader@example.org\r\nMIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=outer\r\n\r\n",
            "--outer\r\nContent-Type: multipart/related; boundary=inner\r\n\r\n",
            "--inner\r\nContent-Type: text/plain\r\n\r\ntext\r\n",
            "--inner--\r\n--outer--\r\n"
        );
        let parts = extract_v4_email_parts(raw.as_bytes()).unwrap();
        assert_eq!(parts.body_plain.unwrap().content, b"text");
        let padded = raw
            .replace("--outer\r\n", " \t\r\n--outer \t\r\n")
            .replace("--inner\r\n", "--inner\t\r\n")
            .replace("--outer--\r\n", "--outer-- \t\r\n\t\r\n");
        assert_parser_parity(padded.as_bytes());
        // The root's close delimiter may end the email without a line break.
        assert_parser_parity(raw.strip_suffix("\r\n").unwrap().as_bytes());
        for (case, old, new) in [
            ("preamble", "\r\n\r\n--outer", "\r\n\r\npreamble\r\n--outer"),
            ("epilogue", "--outer--\r\n", "--outer--\r\nepilogue"),
            ("nested epilogue", "--inner--\r\n", "--inner--\r\nbytes\r\n"),
            ("unclosed", "--inner--\r\n", ""),
            (
                "closed twice",
                "--inner--\r\n",
                "--inner--\r\n--inner--\r\n",
            ),
            ("unterminated delimiter line", "--outer--\r\n", "--outer"),
            (
                "unterminated nested closing line",
                "--inner--\r\n",
                "--inner--",
            ),
            ("prefix boundary", "inner", "outer-child"),
            ("reused boundary", "inner", "outer"),
            (
                "inner delimiter in root header",
                "From: reader",
                "X-Test: --inner\r\nFrom: reader",
            ),
            (
                "inner delimiter outside its container",
                "--outer--\r\n",
                "--outer--\r\n--inner--\r\n",
            ),
            ("mid-line marker", "text\r\n", "text--outer\r\n"),
            (
                "unsupported multipart",
                "multipart/related",
                "multipart/digest",
            ),
            ("no Content-Type", "Content-Type: text/plain\r\n", ""),
            (
                "empty multipart",
                "--inner\r\nContent-Type: text/plain\r\n\r\ntext\r\n",
                "",
            ),
        ] {
            let mutated = raw.replace(old, new);
            assert_ne!(mutated, raw, "{case}");
            assert_refused(mutated.as_bytes(), case);
        }
    }

    #[test]
    fn classification_preserves_extra_leaves_and_signature_attachments() {
        let body = concat!(
            "--parts\r\nContent-Type: text/plain\r\n\r\nfirst\r\n",
            "--parts\r\nContent-Type: text/plain\r\nContent-ID: <extra@example.org>\r\n\r\nsecond\r\n",
            "--parts\r\nContent-Type: application/json; name=prior.jacs.json\r\n\r\n{}\r\n",
            "--parts\r\nContent-Type: application/json\r\nContent-Disposition: attachment; filename=jacs-signature-original.json\r\n\r\n{}\r\n",
            "--parts--\r\n"
        );
        let raw = message(
            "Content-Type: multipart/mixed; boundary=parts",
            body.as_bytes(),
        );
        assert_parser_parity(&raw);
        let parts = extract_v4_email_parts(&raw).unwrap();
        assert_eq!(parts.unsigned_parts.len(), 1);
        assert_eq!(parts.jacs_attachments.len(), 2);
    }

    #[test]
    fn calendar_attachments_require_utf8_or_ascii() {
        let headers = |charset: &str| {
            format!(
                "Content-Type: text/calendar; charset={charset}; name=invite.ics\r\n\
                 Content-Disposition: attachment; filename=invite.ics\r\n\
                 Content-Transfer-Encoding: 8bit"
            )
        };
        let body = "BEGIN:VCALENDAR\r\nSUMMARY:Grüße von Ana\r\nEND:VCALENDAR";
        let utf8 = message(&headers("utf-8"), body.as_bytes());
        assert_parser_parity(&utf8);
        let parts = extract_v4_email_parts(&utf8).unwrap();
        assert_eq!(parts.attachments[0].content, body.as_bytes());
        assert_refused(
            &message(&headers("iso-2022-jp"), b"BEGIN:VCALENDAR\r\nEND:VCALENDAR"),
            "legacy calendar charset",
        );
        assert_refused(
            &message(&headers("utf-8"), b"SUMMARY:\xff"),
            "invalid calendar UTF-8",
        );
    }

    #[test]
    fn leaf_content_and_folded_root_headers_keep_their_meaning() {
        let headers = concat!(
            "X-Transit: first\r\n\t folded\r\nX-Transit: second\r\n",
            "Content-Type: text/plain"
        );
        let raw = message(headers, b"text");
        assert_parser_parity(&raw);
        let parts = extract_v4_email_parts(&raw).unwrap();
        assert_eq!(parts.headers["x-transit"], ["first folded", "second"]);

        let mislabeled = message(
            "Content-Type: text/html; charset=us-ascii\r\nContent-Transfer-Encoding: 8bit",
            "für".as_bytes(),
        );
        assert_refused(&mislabeled, "US-ASCII text with high bytes");

        let headers = "Content-Type: message/rfc822\r\nContent-Disposition: attachment";
        let inner = b"From: nested@example.org\r\nSubject: Forwarded\r\n\r\ninner body";
        let nested = extract_v4_email_parts(&message(headers, inner)).unwrap();
        assert!(nested.body_plain.is_none() && nested.body_html.is_none());
        assert_eq!(nested.attachments[0].content, inner);
    }

    #[test]
    fn multipart_and_parameter_limits_bound_the_parse() {
        let params = (0..32).map(|i| format!("; x{i}=a")).collect::<String>();
        let headers = format!("Content-Type: text/plain{params}");
        assert!(extract_v4_email_parts(&message(&headers, b"text")).is_ok());
        let too_many = message(&format!("{headers}; extra=a"), b"text");
        assert_refused(&too_many, "parameter count");

        let mixed = "Content-Type: multipart/mixed; boundary=root";
        let leaf = "--root\r\nContent-Type: text/plain\r\n\r\nx\r\n";
        let many = format!("{}--root--\r\n", leaf.repeat(128));
        assert_refused(&message(mixed, many.as_bytes()), "total part count");
        let mut siblings = String::new();
        for i in 0..32 {
            siblings.push_str(&format!(
                "--root\r\nContent-Type: multipart/mixed; boundary=b{i:02}\r\n\r\n\
                 --b{i:02}\r\nContent-Type: text/plain\r\n\r\nx\r\n--b{i:02}--\r\n"
            ));
        }
        siblings.push_str("--root--\r\n");
        assert_refused(&message(mixed, siblings.as_bytes()), "multipart count");

        let mut child = String::from("Content-Type: text/plain\r\n\r\nx\r\n");
        for i in 0..12 {
            child = format!(
                "Content-Type: multipart/related; boundary=b{i:02}\r\n\r\n\
                 --b{i:02}\r\n{child}--b{i:02}--\r\n"
            );
        }
        let nested = format!("--root\r\n{child}--root--\r\n");
        assert_refused(&message(mixed, nested.as_bytes()), "nesting depth");
    }
}
