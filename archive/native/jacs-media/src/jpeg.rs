//! JPEG APP11 segment embedding. Identifier `JACS\0`, length-prefixed payload.
//!
//! Derived from JFIF / Adobe APP11 documentation (JPEG XT spec, 2015).
//! We walk markers directly — no reliance on `img-parts` encoder path, so this
//! stays dependency-light and the behaviour is predictable.

use crate::{JPEG_IDENTIFIER, MAX_PAYLOAD_BYTES_JPEG, MediaError};

const SOI: [u8; 2] = [0xff, 0xd8];
const APP0: u8 = 0xe0;
const APP11: u8 = 0xeb;
const SOS: u8 = 0xda;

/// A marker segment of the header, as a range of the file.
struct Segment {
    /// The single marker byte (`xx` in `ff xx`).
    marker: u8,
    /// Offset of the `ff` directly before the marker byte.
    start: usize,
    /// Offset after the body, or after the marker byte of a stand-alone marker
    /// (SOI/EOI/RST).
    end: usize,
}

/// Walk segments up to the SOS (start-of-scan) marker. Everything after SOS
/// is raw compressed data that we copy verbatim.
///
/// Every marker needs its `ff` byte. Further `ff` fill bytes before a marker
/// are legal; they belong to no segment.
fn parse_segments_until_sos(bytes: &[u8]) -> Result<(Vec<Segment>, usize), MediaError> {
    if !bytes.starts_with(&SOI) {
        return Err(MediaError::Parse("not a JPEG (missing SOI)".to_string()));
    }
    let mut out = vec![Segment {
        marker: 0xd8,
        start: 0,
        end: 2,
    }];
    let mut pos = 2usize;
    while pos < bytes.len() {
        if bytes[pos] != 0xff {
            return Err(MediaError::Parse(
                "JPEG marker without 0xFF byte".to_string(),
            ));
        }
        // Skip fill bytes.
        while pos < bytes.len() && bytes[pos] == 0xff {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(MediaError::Parse(
                "unexpected EOF in JPEG segments".to_string(),
            ));
        }
        let start = pos - 1;
        let marker = bytes[pos];
        pos += 1;
        if marker == 0x00 {
            return Err(MediaError::Parse("invalid JPEG marker 0xFF00".to_string()));
        }
        // Stand-alone markers (no length field).
        if matches!(marker, 0xd0..=0xd7) || marker == 0x01 || marker == 0xd8 || marker == 0xd9 {
            out.push(Segment {
                marker,
                start,
                end: pos,
            });
            if marker == 0xd9 {
                return Ok((out, pos));
            }
            continue;
        }
        // Length-prefixed segment.
        if pos + 2 > bytes.len() {
            return Err(MediaError::Parse(
                "JPEG segment length truncated".to_string(),
            ));
        }
        let len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if len < 2 {
            return Err(MediaError::Parse(
                "JPEG segment length too small".to_string(),
            ));
        }
        let end = pos + len;
        if end > bytes.len() {
            return Err(MediaError::Parse("JPEG segment body truncated".to_string()));
        }
        out.push(Segment { marker, start, end });
        pos = end;
        if marker == SOS {
            return Ok((out, pos));
        }
    }
    Err(MediaError::Parse("JPEG without SOS marker".to_string()))
}

/// The payload bytes of a JACS APP11 segment, `None` for any other segment.
fn jacs_payload<'a>(bytes: &'a [u8], segment: &Segment) -> Option<&'a [u8]> {
    if segment.marker != APP11 {
        return None;
    }
    // The body follows `ff eb` and the 2-byte length.
    bytes[segment.start + 4..segment.end].strip_prefix(JPEG_IDENTIFIER)
}

/// The signature segment and its payload, if the file has one. A second JACS
/// segment is an error, whatever it holds.
fn signature_segment<'a, 's>(
    bytes: &'a [u8],
    segments: &'s [Segment],
) -> Result<Option<(&'s Segment, &'a [u8])>, MediaError> {
    let mut jacs = segments
        .iter()
        .filter_map(|segment| Some((segment, jacs_payload(bytes, segment)?)));
    let signature = jacs.next();
    if jacs.next().is_some() {
        return Err(MediaError::Parse(
            "duplicate JACS-Signature segment".to_string(),
        ));
    }
    Ok(signature)
}

fn build_jacs_app11(payload: &str) -> Vec<u8> {
    // Segment: ff eb len(2) JACS\0 payload
    let body_len = JPEG_IDENTIFIER.len() + payload.len() + 2; // +2 for length-field itself
    assert!(
        body_len <= 0xffff,
        "body_len computed > u16::MAX — caller must have caught PayloadTooLarge"
    );
    let mut out = Vec::with_capacity(body_len + 2);
    out.push(0xff);
    out.push(APP11);
    out.extend_from_slice(&(body_len as u16).to_be_bytes());
    out.extend_from_slice(JPEG_IDENTIFIER);
    out.extend_from_slice(payload.as_bytes());
    out
}

pub fn embed(
    bytes: &[u8],
    payload: &str,
    robust: bool,
    refuse_overwrite: bool,
) -> Result<Vec<u8>, MediaError> {
    if payload.len() > MAX_PAYLOAD_BYTES_JPEG {
        return Err(MediaError::PayloadTooLarge {
            limit: MAX_PAYLOAD_BYTES_JPEG,
            actual: payload.len(),
        });
    }
    let (segments, _) = parse_segments_until_sos(bytes)?;
    if signature_segment(bytes, &segments)?.is_some() && refuse_overwrite {
        return Err(MediaError::Parse(
            "input already carries JACS signature".to_string(),
        ));
    }

    // Our new APP11 goes immediately after SOI (PRD §4.2.2 — before first
    // DQT/DHT), then the image without any existing signature.
    let image = unsigned_image(bytes)?;
    let mut out = Vec::with_capacity(image.len() + payload.len() + 64);
    out.extend_from_slice(&SOI);
    out.extend_from_slice(&build_jacs_app11(payload));
    out.extend_from_slice(&image[SOI.len()..]);

    if robust {
        out = crate::robust::embed_lsb_jpeg(&out, payload)?;
    }

    Ok(out)
}

pub fn extract(bytes: &[u8], scan_robust: bool) -> Result<Option<String>, MediaError> {
    let (segments, _) = parse_segments_until_sos(bytes)?;
    if let Some((_, payload)) = signature_segment(bytes, &segments)? {
        return match std::str::from_utf8(payload) {
            Ok(text) => Ok(Some(text.to_string())),
            Err(_) => Err(MediaError::Parse(
                "JACS-Signature segment is not text".to_string(),
            )),
        };
    }
    if scan_robust {
        return crate::robust::extract_lsb_jpeg(bytes);
    }
    Ok(None)
}

/// The image as [`embed`] writes it around the signature: without an existing
/// signature segment and without fill bytes in the header.
pub fn unsigned_image(bytes: &[u8]) -> Result<Vec<u8>, MediaError> {
    let (segments, sos_end) = parse_segments_until_sos(bytes)?;
    signature_segment(bytes, &segments)?;
    let mut out = Vec::with_capacity(bytes.len());
    for segment in &segments {
        if jacs_payload(bytes, segment).is_none() {
            out.extend_from_slice(&bytes[segment.start..segment.end]);
        }
    }
    out.extend_from_slice(&bytes[sos_end..]);
    Ok(out)
}

/// The bytes the content hash covers. In a signed file that is every byte
/// except the signature segment, wherever it stands in the header. For an
/// unsigned file it is the image that [`embed`] would write.
pub fn bytes_without_jacs_segment(bytes: &[u8]) -> Result<Vec<u8>, MediaError> {
    let (segments, _) = parse_segments_until_sos(bytes)?;
    match signature_segment(bytes, &segments)? {
        Some((signature, _)) => Ok([&bytes[..signature.start], &bytes[signature.end..]].concat()),
        None => unsigned_image(bytes),
    }
}

/// Whether the header holds application data that can change what a viewer
/// shows: anything but the signature and a JFIF header with square pixels.
/// Examples are an EXIF rotation, a colour profile and an index of further
/// pictures in the file.
pub(crate) fn has_display_data(bytes: &[u8]) -> Result<bool, MediaError> {
    let (segments, _) = parse_segments_until_sos(bytes)?;
    Ok(segments.iter().any(|segment| match segment.marker {
        APP0 => {
            // `JFIF\0`, version (2), unit (1), horizontal and vertical density.
            let body = &bytes[segment.start + 4..segment.end];
            !body.starts_with(b"JFIF\0") || body.get(8..10) != body.get(10..12)
        }
        0xe1..=0xef => jacs_payload(bytes, segment).is_none(),
        _ => false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_jpeg() -> Vec<u8> {
        let img = image::RgbImage::from_pixel(1, 1, image::Rgb([128, 64, 32]));
        let mut buf = Vec::new();
        let mut cur = std::io::Cursor::new(&mut buf);
        img.write_to(&mut cur, image::ImageFormat::Jpeg).unwrap();
        buf
    }

    #[test]
    fn jpeg_app11_roundtrip() {
        let input = minimal_jpeg();
        let payload = "hello-jpeg-payload";
        let signed = embed(&input, payload, false, false).expect("embed");
        let extracted = extract(&signed, false).expect("ok").expect("present");
        assert_eq!(extracted, payload);
    }

    #[test]
    fn jpeg_replaces_existing_jacs_app11() {
        let input = minimal_jpeg();
        let first = embed(&input, "v1", false, false).expect("embed1");
        let second = embed(&first, "v2", false, false).expect("embed2");
        let extracted = extract(&second, false).expect("ok").expect("present");
        assert_eq!(extracted, "v2");
    }

    #[test]
    fn jpeg_extract_from_no_segment_returns_none() {
        let input = minimal_jpeg();
        assert_eq!(extract(&input, false).unwrap(), None);
    }

    #[test]
    fn jpeg_canonical_hash_excludes_our_segment() {
        let input = minimal_jpeg();
        let h_before = crate::canonical_hash(&input).unwrap();
        let signed = embed(&input, "payload", false, false).expect("embed");
        let h_after = crate::canonical_hash(&signed).unwrap();
        assert_eq!(h_before, h_after);
    }

    #[test]
    fn jpeg_corrupted_returns_error() {
        let mut bytes = minimal_jpeg();
        bytes.truncate(15);
        assert!(extract(&bytes, false).is_err());
    }

    #[test]
    fn jpeg_payload_at_max_embeds_cleanly() {
        let input = minimal_jpeg();
        let payload = "A".repeat(MAX_PAYLOAD_BYTES_JPEG);
        let signed = embed(&input, &payload, false, false).expect("embed at exactly max");
        let extracted = extract(&signed, false).expect("ok").expect("present");
        assert_eq!(extracted.len(), MAX_PAYLOAD_BYTES_JPEG);
    }

    #[test]
    fn jpeg_payload_at_max_plus_one_returns_too_large() {
        let input = minimal_jpeg();
        let payload = "A".repeat(MAX_PAYLOAD_BYTES_JPEG + 1);
        let err = embed(&input, &payload, false, false).unwrap_err();
        match err {
            MediaError::PayloadTooLarge { limit, actual } => {
                assert_eq!(limit, MAX_PAYLOAD_BYTES_JPEG);
                assert_eq!(actual, MAX_PAYLOAD_BYTES_JPEG + 1);
            }
            other => panic!("{other:?}"),
        }
    }

    /// Issue 006 / PRD §4.2.2: third leg of the boundary triplet.
    #[test]
    fn jpeg_payload_at_max_minus_one_embeds_cleanly() {
        let input = minimal_jpeg();
        let payload = "B".repeat(MAX_PAYLOAD_BYTES_JPEG - 1);
        let signed = embed(&input, &payload, false, false).expect("embed at max-1");
        let extracted = extract(&signed, false).expect("ok").expect("present");
        assert_eq!(extracted.len(), MAX_PAYLOAD_BYTES_JPEG - 1);
    }

    /// `signed` with `extra` inserted directly after its signature segment.
    fn insert_after_signature(signed: &[u8], extra: &[u8]) -> Vec<u8> {
        assert_eq!(signed[2..4], [0xff, APP11], "signature follows SOI");
        let end = 4 + u16::from_be_bytes([signed[4], signed[5]]) as usize;
        [&signed[..end], extra, &signed[end..]].concat()
    }

    #[test]
    fn jpeg_marker_needs_its_ff_byte() {
        let signed = embed(&minimal_jpeg(), "payload", false, false).expect("embed");
        let mut segment = build_jacs_app11("x");
        *segment.last_mut().unwrap() = 0xfe; // not text
        for extra in [
            &segment[1..],
            &[0xff, 0x00, 0x00, 0x02],
            &[0x00, 0x00, 0x02],
        ] {
            let bad = insert_after_signature(&signed, extra);
            assert!(extract(&bad, false).is_err(), "extract {extra:02x?}");
            assert!(crate::canonical_hash(&bad).is_err(), "hash {extra:02x?}");
            assert!(embed(&bad, "new", false, false).is_err(), "{extra:02x?}");
        }
    }

    #[test]
    fn jpeg_allows_one_signature_segment_whatever_it_holds() {
        let input = minimal_jpeg();
        let mut segment = build_jacs_app11("x");
        *segment.last_mut().unwrap() = 0xfe; // not text
        assert!(extract(&insert_after_soi(&input, &segment), false).is_err());

        let signed = embed(&input, "payload", false, false).expect("embed");
        let bad = insert_after_signature(&signed, &segment);
        for error in [
            extract(&bad, false).unwrap_err(),
            crate::canonical_hash(&bad).unwrap_err(),
            crate::canonical_hash_robust(&bad).unwrap_err(),
            embed(&bad, "new", false, false).unwrap_err(),
        ] {
            assert!(
                matches!(error, MediaError::Parse(ref msg) if msg.contains("duplicate")),
                "{error:?}"
            );
        }
    }

    /// Fill bytes are legal. Signing drops them, as every release does, and a
    /// fill byte added to a signed file changes the content hash.
    #[test]
    fn jpeg_fill_bytes_are_legal_and_hashed_once_signed() {
        let input = minimal_jpeg();
        let filled = insert_after_soi(&input, &[0xff, 0xff]);
        let signed = embed(&input, "payload", false, false).expect("embed");
        assert_eq!(embed(&filled, "payload", false, false).unwrap(), signed);
        let hash = crate::canonical_hash(&input).unwrap();
        assert_eq!(crate::canonical_hash(&filled).unwrap(), hash);
        assert_eq!(crate::canonical_hash(&signed).unwrap(), hash);

        for bad in [
            insert_after_soi(&signed, &[0xff]),
            insert_after_signature(&signed, &[0xff]),
        ] {
            assert_eq!(extract(&bad, false).unwrap().as_deref(), Some("payload"));
            assert_ne!(crate::canonical_hash(&bad).unwrap(), hash);
            // Signing such a file again drops the fill bytes as well.
            assert_eq!(embed(&bad, "payload", false, false).unwrap(), signed);
        }
    }

    /// Lossless tools such as `jpegtran -copy all` move the signature behind
    /// the JFIF header. The picture and its hash stay the same.
    #[test]
    fn jpeg_signature_may_follow_other_header_segments() {
        let input = minimal_jpeg();
        assert_eq!(input[2..4], [0xff, 0xe0], "JFIF header follows SOI");
        let end = 4 + u16::from_be_bytes([input[4], input[5]]) as usize;
        let segment = build_jacs_app11("payload");
        let moved = [&input[..end], &segment, &input[end..]].concat();
        assert_eq!(extract(&moved, false).unwrap().as_deref(), Some("payload"));
        assert_eq!(
            crate::canonical_hash(&moved).unwrap(),
            crate::canonical_hash(&input).unwrap()
        );
    }

    fn insert_after_soi(jpeg: &[u8], extra: &[u8]) -> Vec<u8> {
        [&SOI, extra, &jpeg[2..]].concat()
    }

    /// Issue 006: duplicate APP11 JACS segments must surface as `MediaError::Parse`.
    #[test]
    fn duplicate_jacs_chunk_jpeg_returns_malformed() {
        let signed = embed(&minimal_jpeg(), "first-payload", false, false).expect("embed");
        // Splice in a second JACS APP11 segment immediately after the first.
        let extra_segment = build_jacs_app11("second-payload");
        // Find the start of the first APP11/JACS segment marker (0xFF 0xEB) so we
        // can append our extra segment right after the existing one — both end
        // up before SOS so embed/extract will see two JACS APP11s.
        let mut bad = Vec::with_capacity(signed.len() + extra_segment.len());
        let mut spliced = false;
        let mut i = 0;
        while i + 1 < signed.len() {
            // FFEB marker: APP11 segment.
            if signed[i] == 0xff && signed[i + 1] == APP11 && !spliced {
                // Read segment length (big-endian u16) at i+2..i+4.
                if i + 4 <= signed.len() {
                    let seg_len = u16::from_be_bytes([signed[i + 2], signed[i + 3]]) as usize;
                    let seg_end = i + 2 + seg_len; // marker (2 bytes not included in length field)
                    if seg_end <= signed.len() {
                        // Copy original segment, then append extra one.
                        bad.extend_from_slice(&signed[i..seg_end]);
                        bad.extend_from_slice(&extra_segment);
                        i = seg_end;
                        spliced = true;
                        continue;
                    }
                }
            }
            bad.push(signed[i]);
            i += 1;
        }
        if i < signed.len() {
            bad.push(signed[i]);
        }
        assert!(spliced, "test setup failed: did not splice extra APP11");

        let embed_err = embed(&bad, "third", false, false).unwrap_err();
        assert!(
            matches!(embed_err, MediaError::Parse(ref msg) if msg.contains("duplicate")),
            "expected Parse(duplicate) on embed; got {:?}",
            embed_err
        );
        let extract_err = extract(&bad, false).unwrap_err();
        assert!(
            matches!(extract_err, MediaError::Parse(ref msg) if msg.contains("duplicate")),
            "expected Parse(duplicate) on extract; got {:?}",
            extract_err
        );
    }
}
