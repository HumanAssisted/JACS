//! Robust LSB embedding (PNG + JPEG only in v0.10.0; WebP deferred).
//!
//! Strategy: write the base64url JACS payload bit-by-bit into the LSB of a
//! target channel (alpha if present on PNG; blue channel otherwise). Prepend a
//! 12-byte self-describing preamble so scanners can locate the payload without
//! any metadata-channel hint.
//!
//! Preamble: `"JACS" + u32_be(length) + u32_be(version=1)`.
//!
//! Canonical-hash invariant (PRD §4.2.3): `canonical_hash_robust` zeroes every
//! LSB of the target channel before hashing, so the hash is invariant to
//! robust LSB embedding on the same underlying image.

use crate::MediaError;
use crate::sha256_bytes;

const PREAMBLE_MAGIC: &[u8; 4] = b"JACS";
const PREAMBLE_VERSION: u32 = 1;
const PREAMBLE_LEN: usize = 12;

#[derive(Clone, Copy)]
enum LsbTarget {
    Alpha,
    Blue,
}

/// Decode PNG bytes to an `RgbaImage`. For robust-mode we always work in RGBA
/// (the `image` crate promotes RGB inputs to RGBA).
fn decode_png(bytes: &[u8]) -> Result<image::RgbaImage, MediaError> {
    check_palette_size(bytes)?;
    let img = image::load_from_memory_with_format(bytes, image::ImageFormat::Png)
        .map_err(|e| MediaError::Parse(format!("PNG decode failed: {e}")))?;
    Ok(img.to_rgba8())
}

/// The decoder panics on a palette that is not 1 to 256 whole colours.
fn check_palette_size(bytes: &[u8]) -> Result<(), MediaError> {
    let chunks = crate::png::parse_chunks(bytes)?;
    let broken = |body: &[u8]| body.len() % 3 != 0 || body.len() > 3 * 256;
    if png_color_type(&chunks) == Some(3) && chunks.iter().any(|c| c.0 == b"PLTE" && broken(c.1)) {
        return Err(MediaError::Parse(
            "PNG palette has a wrong size".to_string(),
        ));
    }
    Ok(())
}

/// Colour type in the header of a PNG. 3 is a picture with a palette.
fn png_color_type(chunks: &[(&[u8], &[u8], &[u8])]) -> Option<u8> {
    match chunks.first() {
        Some((b"IHDR", header, _)) => header.get(9).copied(),
        _ => None,
    }
}

fn encode_png(img: &image::RgbaImage) -> Result<Vec<u8>, MediaError> {
    let mut buf = Vec::new();
    let mut cur = std::io::Cursor::new(&mut buf);
    img.write_to(&mut cur, image::ImageFormat::Png)
        .map_err(|e| MediaError::Encode(format!("PNG encode failed: {e}")))?;
    Ok(buf)
}

fn decode_jpeg(bytes: &[u8]) -> Result<image::RgbImage, MediaError> {
    let img = image::load_from_memory_with_format(bytes, image::ImageFormat::Jpeg)
        .map_err(|e| MediaError::Parse(format!("JPEG decode failed: {e}")))?;
    Ok(img.to_rgb8())
}

fn encode_jpeg(img: &image::RgbImage) -> Result<Vec<u8>, MediaError> {
    let mut buf = Vec::new();
    let mut cur = std::io::Cursor::new(&mut buf);
    // Re-encode quality ~95 per PRD §4.2.4.
    let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut cur, 95);
    img.write_with_encoder(encoder)
        .map_err(|e| MediaError::Encode(format!("JPEG encode failed: {e}")))?;
    Ok(buf)
}

/// Detect whether an RGBA image has a non-fully-opaque alpha channel. When it
/// does, we prefer alpha (keeps RGB bit-exact). Otherwise fall back to blue.
fn rgba_target(img: &image::RgbaImage) -> LsbTarget {
    let any_non_opaque = img.pixels().any(|p| p[3] != 255);
    if any_non_opaque {
        LsbTarget::Alpha
    } else {
        LsbTarget::Blue
    }
}

/// Build the preamble + payload bit stream to embed.
fn build_bit_stream(payload: &str) -> Vec<u8> {
    let payload_bytes = payload.as_bytes();
    let mut out = Vec::with_capacity(PREAMBLE_LEN + payload_bytes.len());
    out.extend_from_slice(PREAMBLE_MAGIC);
    out.extend_from_slice(&(payload_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&PREAMBLE_VERSION.to_be_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

/// Iterator of LSB positions to write into, ordered consistently with
/// extract. For PNG-with-alpha we touch every pixel's alpha byte; for blue
/// channel we touch every pixel's blue byte.
fn pixel_bit_count_png(img: &image::RgbaImage, _target: LsbTarget) -> usize {
    img.width() as usize * img.height() as usize
}

fn pixel_bit_count_jpeg(img: &image::RgbImage) -> usize {
    img.width() as usize * img.height() as usize
}

fn capacity_exceeded(payload_bytes: usize, capacity_bits: usize) -> MediaError {
    MediaError::PayloadTooLarge {
        limit: capacity_bits / 8,
        actual: payload_bytes,
    }
}

fn embed_bits_rgba(
    img: &mut image::RgbaImage,
    target: LsbTarget,
    bits: &[u8],
) -> Result<(), MediaError> {
    let total_bits = bits.len() * 8;
    let cap_bits = pixel_bit_count_png(img, target);
    if total_bits > cap_bits {
        return Err(capacity_exceeded(bits.len(), cap_bits));
    }
    'outer: for (idx_bit, pixel) in img.pixels_mut().enumerate() {
        if idx_bit >= total_bits {
            break 'outer;
        }
        let byte = bits[idx_bit / 8];
        let bit = (byte >> (7 - (idx_bit % 8))) & 1;
        let target_byte = match target {
            LsbTarget::Alpha => &mut pixel[3],
            LsbTarget::Blue => &mut pixel[2],
        };
        *target_byte = (*target_byte & 0xfe) | bit;
    }
    Ok(())
}

fn extract_bits_rgba(img: &image::RgbaImage, target: LsbTarget) -> Vec<u8> {
    let total_bits = pixel_bit_count_png(img, target);
    let total_bytes = total_bits / 8;
    let mut out = vec![0u8; total_bytes];
    for (idx_bit, pixel) in img.pixels().enumerate() {
        if idx_bit >= total_bytes * 8 {
            break;
        }
        let target_byte = match target {
            LsbTarget::Alpha => pixel[3],
            LsbTarget::Blue => pixel[2],
        };
        let bit = target_byte & 1;
        let byte_idx = idx_bit / 8;
        let bit_in_byte = 7 - (idx_bit % 8);
        out[byte_idx] |= bit << bit_in_byte;
    }
    out
}

fn embed_bits_rgb(img: &mut image::RgbImage, bits: &[u8]) -> Result<(), MediaError> {
    let total_bits = bits.len() * 8;
    let cap_bits = pixel_bit_count_jpeg(img);
    if total_bits > cap_bits {
        return Err(capacity_exceeded(bits.len(), cap_bits));
    }
    'outer: for (idx_bit, pixel) in img.pixels_mut().enumerate() {
        if idx_bit >= total_bits {
            break 'outer;
        }
        let byte = bits[idx_bit / 8];
        let bit = (byte >> (7 - (idx_bit % 8))) & 1;
        let target_byte = &mut pixel[2];
        *target_byte = (*target_byte & 0xfe) | bit;
    }
    Ok(())
}

fn extract_bits_rgb(img: &image::RgbImage) -> Vec<u8> {
    let total_bits = pixel_bit_count_jpeg(img);
    let total_bytes = total_bits / 8;
    let mut out = vec![0u8; total_bytes];
    for (idx_bit, pixel) in img.pixels().enumerate() {
        if idx_bit >= total_bytes * 8 {
            break;
        }
        let bit = pixel[2] & 1;
        let byte_idx = idx_bit / 8;
        let bit_in_byte = 7 - (idx_bit % 8);
        out[byte_idx] |= bit << bit_in_byte;
    }
    out
}

/// Parse the 12-byte preamble. Returns None if the magic does not match or
/// the declared length exceeds available capacity.
fn parse_preamble(bits: &[u8]) -> Option<(usize, u32)> {
    if bits.len() < PREAMBLE_LEN {
        return None;
    }
    if &bits[..4] != PREAMBLE_MAGIC {
        return None;
    }
    let len = u32::from_be_bytes([bits[4], bits[5], bits[6], bits[7]]) as usize;
    let ver = u32::from_be_bytes([bits[8], bits[9], bits[10], bits[11]]);
    Some((len, ver))
}

pub fn embed_lsb_png(bytes: &[u8], payload: &str) -> Result<Vec<u8>, MediaError> {
    let mut img = decode_png(bytes)?;
    let target = rgba_target(&img);
    let bits = build_bit_stream(payload);
    embed_bits_rgba(&mut img, target, &bits)?;
    encode_png(&img)
}

pub fn embed_lsb_jpeg(bytes: &[u8], payload: &str) -> Result<Vec<u8>, MediaError> {
    let mut img = decode_jpeg(bytes)?;
    let bits = build_bit_stream(payload);
    embed_bits_rgb(&mut img, &bits)?;
    encode_jpeg(&img)
}

pub fn extract_lsb_png(bytes: &[u8]) -> Result<Option<String>, MediaError> {
    let img = decode_png(bytes)?;
    let any_non_opaque = img.pixels().any(|p| p[3] != 255);
    let target = if any_non_opaque {
        LsbTarget::Alpha
    } else {
        LsbTarget::Blue
    };
    let bits = extract_bits_rgba(&img, target);
    let (len, _ver) = match parse_preamble(&bits) {
        Some(p) => p,
        None => return Ok(None),
    };
    if PREAMBLE_LEN + len > bits.len() {
        return Err(MediaError::Parse(
            "robust LSB length exceeds pixel capacity".to_string(),
        ));
    }
    let payload = &bits[PREAMBLE_LEN..PREAMBLE_LEN + len];
    match std::str::from_utf8(payload) {
        Ok(s) => Ok(Some(s.to_string())),
        Err(_) => Ok(None),
    }
}

pub fn extract_lsb_jpeg(bytes: &[u8]) -> Result<Option<String>, MediaError> {
    let img = decode_jpeg(bytes)?;
    let bits = extract_bits_rgb(&img);
    let (len, _ver) = match parse_preamble(&bits) {
        Some(p) => p,
        None => return Ok(None),
    };
    if PREAMBLE_LEN + len > bits.len() {
        return Err(MediaError::Parse(
            "robust LSB length exceeds pixel capacity".to_string(),
        ));
    }
    let payload = &bits[PREAMBLE_LEN..PREAMBLE_LEN + len];
    match std::str::from_utf8(payload) {
        Ok(s) => Ok(Some(s.to_string())),
        Err(_) => Ok(None),
    }
}

/// Hash a PNG image's pixels with LSB of the target channel zeroed. The PNG
/// chunks other than the JACS chunk are preserved but the canonicalisation
/// also zeroes pixel LSBs on the target channel, so LSB embedding does not
/// invalidate the hash.
pub fn canonical_hash_robust_png(bytes: &[u8]) -> Result<[u8; 32], MediaError> {
    let stripped = crate::png::bytes_without_jacs_chunk(bytes)?;
    // Decode, zero LSBs on the target channel, hash the resulting raw pixel
    // bytes (in RGBA order, row by row).
    let img = decode_png(&stripped)?;
    let target = rgba_target(&img);
    let mut cleared = img.clone();
    for pixel in cleared.pixels_mut() {
        let target_byte = match target {
            LsbTarget::Alpha => &mut pixel[3],
            LsbTarget::Blue => &mut pixel[2],
        };
        *target_byte &= 0xfe;
    }
    Ok(sha256_bytes(cleared.as_raw()))
}

/// JPEG variant. Same approach but no alpha channel.
pub fn canonical_hash_robust_jpeg(bytes: &[u8]) -> Result<[u8; 32], MediaError> {
    let stripped = crate::jpeg::bytes_without_jacs_segment(bytes)?;
    let img = decode_jpeg(&stripped)?;
    let mut cleared = img.clone();
    for pixel in cleared.pixels_mut() {
        pixel[2] &= 0xfe;
    }
    Ok(sha256_bytes(cleared.as_raw()))
}

/// REVIEW_005 (1) / Issue 013: hash the decoded pixel buffer **before** LSB
/// modification — the pre-LSB pixel hash that `pixelHash` is supposed to
/// commit to per PRD §4.2.2. This is divergent from `canonical_hash_robust_*`
/// which zeroes the target-channel LSB so the hash stays invariant under
/// robust embedding. Both hashes coexist in the claim: `contentHash` covers
/// the canonicalised + LSB-zeroed pixels (so verifiers can re-derive it
/// after embed), and `pixelHash` covers the original pixels (so verifiers
/// can detect "metadata strip + pixel re-encode" tampering).
pub fn pixel_hash_pre_lsb_png(bytes: &[u8]) -> Result<[u8; 32], MediaError> {
    let stripped = crate::png::bytes_without_jacs_chunk(bytes)?;
    let img = decode_png(&stripped)?;
    Ok(sha256_bytes(img.as_raw()))
}

/// JPEG variant of [`pixel_hash_pre_lsb_png`].
pub fn pixel_hash_pre_lsb_jpeg(bytes: &[u8]) -> Result<[u8; 32], MediaError> {
    let stripped = crate::jpeg::bytes_without_jacs_segment(bytes)?;
    let img = decode_jpeg(&stripped)?;
    Ok(sha256_bytes(img.as_raw()))
}

/// Width and height as the decoder reads them from the header.
pub fn dimensions(bytes: &[u8], format: image::ImageFormat) -> Result<(u32, u32), MediaError> {
    image::ImageReader::with_format(std::io::Cursor::new(bytes), format)
        .into_dimensions()
        .map_err(|e| MediaError::Parse(format!("image header: {e}")))
}

/// Gamma and primaries of sRGB as PNG states them. Viewers use sRGB anyway for
/// a picture without colour chunks.
const SRGB_GAMMA: [u8; 4] = 45_455u32.to_be_bytes();
const SRGB_PRIMARIES: [u32; 8] = [
    31_270, 32_900, 64_000, 33_000, 30_000, 60_000, 15_000, 6_000,
];

/// Check that viewers show a PNG as its decoded pixels.
///
/// Signing writes no other chunks than those decoded into the pixels, but tools
/// add some when they save the picture again. The harmless ones are listed
/// here. Any other chunk may animate, recolour, rotate or stretch the picture,
/// so it is refused, including chunks that are not known.
///
/// Decoders disagree about a chunk with a wrong checksum, and about a palette
/// or transparency that is repeated, in the wrong place or too long. Those are
/// refused too.
pub fn check_display_png(bytes: &[u8]) -> Result<(), MediaError> {
    let chunks = crate::png::parse_chunks(bytes)?;
    let position = |kind: &[u8]| chunks.iter().position(|chunk| chunk.0 == kind);
    let color_type = png_color_type(&chunks);
    let palette = position(b"PLTE").map(|at| (at, chunks[at].1.len() / 3));
    let data = position(b"IDAT");
    // Asked for PLTE and tRNS only: a file can have very many other chunks.
    let once_before_data = |kind: &[u8], index| data > Some(index) && position(kind) == Some(index);
    for (index, &(kind, body, chunk)) in chunks.iter().enumerate() {
        let checksum = crate::png::png_crc32(kind, body).to_be_bytes();
        let harmless = match kind {
            _ if !chunk.ends_with(&checksum) => false,
            // Decoded into the pixels.
            b"IHDR" | b"IDAT" | b"IEND" => true,
            b"PLTE" => once_before_data(kind, index),
            b"tRNS" => {
                // Without a palette it makes one colour transparent. A signed
                // picture has no such colour: the alpha channel has the signature.
                let fits = |(at, colors)| at < index && body.len() <= colors;
                once_before_data(kind, index) && color_type == Some(3) && palette.is_some_and(fits)
            }
            b"bKGD" | b"hIST" | b"sBIT" | b"sPLT" | b"sRGB" | b"tIME" => true,
            b"iTXt" | b"tEXt" | b"zTXt" => !text_changes_display(kind, body),
            b"gAMA" => body == SRGB_GAMMA,
            b"cHRM" => body == SRGB_PRIMARIES.map(u32::to_be_bytes).as_flattened(),
            // Square pixels.
            b"pHYs" => body.len() == 9 && body[..4] == body[4..8],
            b"eXIf" => exif_keeps_orientation(body),
            _ => false,
        };
        if !harmless {
            return Err(MediaError::Unsupported(format!(
                "robust signature does not cover PNG chunk '{}'",
                String::from_utf8_lossy(kind)
            )));
        }
    }
    if color_type == Some(3) && !pixels_fit_palette(bytes, &chunks)? {
        return Err(MediaError::Unsupported(
            "PNG has a pixel without a colour in the palette".to_string(),
        ));
    }
    Ok(())
}

/// Viewers disagree about a pixel without a colour in the palette. The decoder
/// makes it black, so it changes when white fills up the palette.
fn pixels_fit_palette(bytes: &[u8], chunks: &[(&[u8], &[u8], &[u8])]) -> Result<bool, MediaError> {
    let mut filled = crate::png::PNG_SIGNATURE.to_vec();
    for &(kind, body, chunk) in chunks {
        if kind == b"PLTE" {
            let mut colors = body.to_vec();
            colors.resize(3 * 256, 255);
            filled.extend(crate::png::build_chunk(b"PLTE", &colors));
        } else {
            filled.extend_from_slice(chunk);
        }
    }
    Ok(decode_png(bytes)? == decode_png(&filled)?)
}

/// Some viewers rotate or recolour a picture by metadata in text chunks: XMP,
/// and EXIF or colour profiles under the keyword `Raw profile type ...`.
fn text_changes_display(kind: &[u8], body: &[u8]) -> bool {
    match body.strip_prefix(b"XML:com.adobe.xmp\0") {
        // Uncompressed XMP that names no orientation is harmless.
        Some([0, text @ ..]) if kind == b"iTXt" => {
            text.windows(11).any(|word| word == b"Orientation")
        }
        Some(_) => true,
        // Some tools ignore the case of a keyword.
        None => [&b"XML:com.adobe.xmp"[..], b"Raw profile type"]
            .iter()
            .any(|keyword| {
                body.get(..keyword.len())
                    .is_some_and(|start| start.eq_ignore_ascii_case(keyword))
            }),
    }
}

/// Whether an EXIF block names no orientation, or only the normal one.
fn exif_keeps_orientation(exif: &[u8]) -> bool {
    use image::metadata::Orientation;
    // The number of the orientation tag, in either byte order.
    let tags = exif
        .windows(2)
        .filter(|bytes| matches!(bytes, [0x01, 0x12] | [0x12, 0x01]))
        .count();
    tags == 0
        || (tags == 1 && Orientation::from_exif_chunk(exif) == Some(Orientation::NoTransforms))
}

/// JPEG variant of [`check_display_png`].
pub fn check_display_jpeg(bytes: &[u8]) -> Result<(), MediaError> {
    if crate::jpeg::has_display_data(bytes)? {
        return Err(MediaError::Unsupported(
            "robust signature does not cover JPEG application data".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_png_256() -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(256, 256, image::Rgba([32, 64, 128, 200]));
        let mut buf = Vec::new();
        let mut cur = std::io::Cursor::new(&mut buf);
        img.write_to(&mut cur, image::ImageFormat::Png).unwrap();
        buf
    }

    fn fixture_png_16() -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(16, 16, image::Rgba([32, 64, 128, 200]));
        let mut buf = Vec::new();
        let mut cur = std::io::Cursor::new(&mut buf);
        img.write_to(&mut cur, image::ImageFormat::Png).unwrap();
        buf
    }

    #[test]
    fn robust_lsb_png_round_trip() {
        let input = fixture_png_256();
        let payload = "hello-robust";
        let signed = embed_lsb_png(&input, payload).expect("embed");
        let extracted = extract_lsb_png(&signed).expect("ok").expect("present");
        assert_eq!(extracted, payload);
    }

    #[test]
    fn robust_lsb_png_capacity_exceeded_returns_error() {
        let input = fixture_png_16();
        // 16x16 alpha = 256 LSB bits = 32 bytes total capacity. Minus 12 byte
        // preamble = 20 bytes of payload capacity. 1 KiB fails.
        let payload = "A".repeat(1024);
        let err = embed_lsb_png(&input, &payload).unwrap_err();
        match err {
            MediaError::PayloadTooLarge { .. } => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn canonical_hash_robust_lsb_invariant() {
        let input = fixture_png_256();
        let h_before = canonical_hash_robust_png(&input).unwrap();
        let signed = embed_lsb_png(&input, "some-robust-payload").expect("embed");
        let h_after = canonical_hash_robust_png(&signed).unwrap();
        assert_eq!(
            h_before, h_after,
            "robust canonical hash must be LSB-invariant"
        );
    }

    #[test]
    fn robust_extract_self_describing_preamble() {
        // R-005: previous assertion was `res.is_none() || res.is_some()` —
        // a tautology that cannot detect regressions. Tighten to assert the
        // negative case: a flat fixture with no embedded payload returns None.
        // The flat fixture's alpha LSBs are deterministically 0 (alpha=200 →
        // 0b1100_1000), so the magic bytes (b"JACS") cannot match.
        let input = fixture_png_256();
        let res = extract_lsb_png(&input).unwrap();
        assert!(
            res.is_none(),
            "expected no robust LSB payload in unsigned fixture; got Some({:?})",
            res
        );
    }

    /// An EXIF block with one entry.
    fn exif(tag: u16, format: u16, value: [u8; 4]) -> Vec<u8> {
        let mut out = b"MM\0\x2a\0\0\0\x08\0\x01".to_vec();
        out.extend(tag.to_be_bytes());
        out.extend(format.to_be_bytes());
        out.extend(1u32.to_be_bytes());
        out.extend(value);
        out.extend([0; 4]);
        out
    }

    /// The robust hash covers decoded pixels only, so a verifier refuses every
    /// chunk that makes a viewer show something else.
    #[test]
    fn png_display_check_allows_only_harmless_chunks() {
        let png = fixture_png_16();
        let with = |kind: &[u8; 4], body: &[u8]| {
            // After the PNG signature (8 bytes) and IHDR (25 bytes).
            let chunk = crate::png::build_chunk(kind, body);
            check_display_png(&[&png[..33], &chunk, &png[33..]].concat())
        };
        check_display_png(&png).expect("a robust-signed file has no other chunks");

        let primaries = SRGB_PRIMARIES.map(u32::to_be_bytes);
        let xmp = |text: &str| [b"XML:com.adobe.xmp\0\0\0\0\0", text.as_bytes()].concat();
        let harmless: [(&[u8; 4], &[u8]); 11] = [
            (b"sRGB", &[0]),
            (b"gAMA", &45_455u32.to_be_bytes()),
            (b"cHRM", primaries.as_flattened()),
            (b"pHYs", &[0, 0, 11, 19, 0, 0, 11, 19, 1]),
            (b"bKGD", &[0; 6]),
            (b"tIME", &[7, 234, 12, 24, 0, 0, 0]),
            (b"tEXt", b"Software\0editor"),
            (b"iTXt", &xmp("<x:xmpmeta/>")),
            (b"iTXt", b"JACS-Signature\0\0\0en\0\0payload"),
            (b"eXIf", &exif(0xa001, 3, [0, 1, 0, 0])),
            (b"eXIf", &exif(0x0112, 3, [0, 1, 0, 0])),
        ];
        for (kind, body) in harmless {
            with(kind, body).unwrap_or_else(|e| panic!("{e}"));
        }

        let refused: [(&[u8; 4], &[u8]); 19] = [
            (b"tRNS", &[0; 6]), // The picture has an alpha channel.
            (b"tEXt", b"raw profile type exif\0\nexif\n"),
            (b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]),
            (b"fcTL", &[0; 26]),
            (b"fdAT", &[0; 4]),
            (b"gAMA", &100_000u32.to_be_bytes()),
            (b"cHRM", &[0; 32]),
            (b"iCCP", b"profile\0\0"),
            (b"cICP", &[9, 16, 0, 1]),
            (b"pHYs", &[0, 0, 11, 19, 0, 0, 22, 38, 1]),
            (b"eXIf", &exif(0x0112, 3, [0, 6, 0, 0])),
            (b"eXIf", &exif(0x0112, 4, [0, 0, 0, 6])),
            (
                b"eXIf",
                &[b"Exif\0\0", &exif(0x0112, 3, [0, 6, 0, 0])[..]].concat(),
            ),
            (b"iTXt", &xmp("<rdf:Description tiff:Orientation=\"6\"/>")),
            (b"iTXt", b"XML:com.adobe.xmp\0\x01\0\0\0compressed"),
            (b"zTXt", b"XML:com.adobe.xmp\0\0compressed"),
            (b"tEXt", b"Raw profile type exif\0\nexif\n"),
            (b"iDOT", &[0; 28]),
            (b"abCd", b""),
        ];
        for (kind, body) in refused {
            let kind_name = String::from_utf8_lossy(kind);
            let error = with(kind, body).expect_err(&kind_name).to_string();
            assert!(error.contains(&*kind_name), "{error}");
        }
    }

    /// Image data of one row: no filter, first colour (zlib, stored).
    const FIRST_COLOR: [u8; 13] = [0x78, 1, 1, 2, 0, 0xfd, 0xff, 0, 0, 0, 2, 0, 1];
    /// The same with the second colour.
    const SECOND_COLOR: [u8; 13] = [0x78, 1, 1, 2, 0, 0xfd, 0xff, 0, 1, 0, 3, 0, 2];

    /// A PNG of one pixel with 8 bits for each value.
    fn small_png(color_type: u8, chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let header = [0, 0, 0, 1, 0, 0, 0, 1, 8, color_type, 0, 0, 0];
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend(crate::png::build_chunk(b"IHDR", &header));
        for (kind, body) in chunks {
            png.extend(crate::png::build_chunk(kind, body));
        }
        png.extend(crate::png::build_chunk(b"IEND", b""));
        png
    }

    /// The time grows with the size of the file, not with its square.
    #[test]
    fn png_display_check_is_quick_for_a_file_of_many_chunks() {
        let chunks = vec![(b"tEXt", &b""[..]); 300_000];
        let png = small_png(2, &chunks);
        let start = std::time::Instant::now();
        check_display_png(&png).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(20));
    }

    /// Decoders disagree about the pixels of the refused files.
    #[test]
    fn png_display_check_allows_one_clear_form_of_transparency() {
        let check = |color_type, chunks: &[(&[u8; 4], &[u8])]| {
            check_display_png(&small_png(color_type, chunks))
        };
        let (data, palette): ((&[u8; 4], &[u8]), (&[u8; 4], &[u8])) =
            ((b"IDAT", &FIRST_COLOR), (b"PLTE", &[1, 2, 3, 4, 5, 6]));

        check(3, &[palette, (b"tRNS", &[0]), data, (b"IDAT", b"")]).unwrap();
        check(3, &[palette, (b"tRNS", &[0, 9]), data]).unwrap();

        // Repeated, in the wrong place, or too long.
        assert!(check(3, &[palette, palette, data]).is_err());
        assert!(check(3, &[palette, (b"tRNS", &[0]), (b"tRNS", &[0]), data]).is_err());
        assert!(check(3, &[palette, data, (b"tRNS", &[0])]).is_err());
        assert!(check(3, &[(b"tRNS", &[0]), palette, data]).is_err());
        assert!(check(3, &[palette, (b"tRNS", &[0; 3]), data]).is_err());
        // A pixel with the second colour of a palette with two or one.
        let second: (&[u8; 4], &[u8]) = (b"IDAT", &SECOND_COLOR);
        check(3, &[palette, second]).unwrap();
        assert!(check(3, &[(b"PLTE", &[1, 2, 3]), second]).is_err());
        // The picture has no palette.
        assert!(check(2, &[(b"tRNS", &[0, 1, 0, 2, 0, 3]), data]).is_err());
        assert!(check(0, &[(b"tRNS", &[0, 1]), data]).is_err());

        // A wrong checksum.
        let mut png = small_png(3, &[palette, (b"tRNS", &[0]), data]);
        let clear = png.windows(4).position(|kind| kind == b"tRNS").unwrap();
        png[clear + 5] ^= 1;
        assert!(check_display_png(&png).is_err());
    }

    #[test]
    fn a_broken_png_palette_is_an_error_and_no_panic() {
        let decode = |palette: &[u8]| {
            decode_png(&small_png(
                3,
                &[(b"PLTE", palette), (b"IDAT", &FIRST_COLOR)],
            ))
        };

        assert_eq!(decode(&[1, 2, 3]).unwrap().as_raw(), &[1, 2, 3, 255]);
        decode(&[7; 768]).unwrap();
        for length in [1, 2, 4, 5, 767, 769, 771] {
            assert!(decode(&vec![7; length]).is_err(), "{length}");
        }
    }

    #[test]
    fn jpeg_display_check_allows_only_the_jfif_header_and_the_signature() {
        let picture = image::RgbImage::from_pixel(8, 8, image::Rgb([200, 150, 100]));
        let jpeg = encode_jpeg(&picture).unwrap();
        check_display_jpeg(&jpeg).expect("JFIF header");
        let signed = crate::jpeg::embed(&jpeg, "payload", false, false).unwrap();
        check_display_jpeg(&signed).expect("signature");

        for segment in [
            &b"\xff\xe1\x00\x08Exif\0\0"[..],
            b"\xff\xe2\x00\x0eICC_PROFILE\0",
            b"\xff\xe2\x00\x06MPF\0", // index of further pictures
            b"\xff\xe0\x00\x10JFIF\0\x01\x01\x01\x00\x01\x00\x02\x00\x00",
        ] {
            let altered = [&jpeg[..2], segment, &jpeg[2..]].concat();
            assert!(check_display_jpeg(&altered).is_err(), "{segment:02x?}");
        }
    }
}
