//! Robust LSB embedding, for PNG. JPEG compression changes the lowest bits, so
//! a payload written there cannot be read back: signing a JPEG in robust mode
//! uses the metadata segment instead (see [`crate::robust_applies`]). WebP is
//! deferred.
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
use crate::png::png_color_type;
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
    let broken = |body: &[u8]| !(1..=256).any(|colors| body.len() == 3 * colors);
    if png_color_type(&chunks) == Some(3) && chunks.iter().any(|c| c.0 == b"PLTE" && broken(c.1)) {
        return Err(MediaError::Parse(
            "PNG palette has a wrong size".to_string(),
        ));
    }
    Ok(())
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

/// The longest payload that robust signing can hide in a picture of this size.
pub fn robust_capacity(width: u32, height: u32) -> usize {
    let bytes = u64::from(width) * u64::from(height) / 8;
    usize::try_from(bytes)
        .unwrap_or(usize::MAX)
        .saturating_sub(PREAMBLE_LEN)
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
    // The decoded pixels hold neither colour data nor an orientation. Write
    // them again directly after the header, which ends at 8 + 25 bytes.
    let mut out = encode_png(&img)?;
    out.splice(33..33, crate::display::kept_chunks(bytes)?);
    Ok(out)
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

/// Viewers disagree about a pixel without a colour in the palette. The decoder
/// makes it black, so it changes when white fills up the palette.
pub(crate) fn pixels_fit_palette(
    bytes: &[u8],
    chunks: &[(&[u8], &[u8], &[u8])],
) -> Result<bool, MediaError> {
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
    fn robust_capacity_is_the_longest_payload_that_fits() {
        for (width, height) in [(16, 16), (11, 13), (105, 1), (9, 9), (1, 1)] {
            let picture = image::RgbaImage::from_pixel(width, height, image::Rgba([9; 4]));
            let mut png = std::io::Cursor::new(Vec::new());
            picture.write_to(&mut png, image::ImageFormat::Png).unwrap();
            let embed = |length| embed_lsb_png(png.get_ref(), &"A".repeat(length));
            let capacity = robust_capacity(width, height);
            assert_eq!(
                embed(capacity).is_ok(),
                width * height >= 8 * 12,
                "{width}x{height}"
            );
            assert!(embed(capacity + 1).is_err(), "{width}x{height}");
        }
        assert!(robust_capacity(u32::MAX, u32::MAX) > 1 << 31);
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

    /// Compression changes the lowest bits, so the payload is lost. Signing in
    /// robust mode writes the standard signature to a JPEG instead.
    #[test]
    fn a_jpeg_cannot_hold_a_robust_signature() {
        use crate::{MediaFormat, embed_signature, extract_signature};
        let picture = image::RgbImage::from_pixel(256, 256, image::Rgb([200, 150, 100]));
        let mut jpeg = std::io::Cursor::new(Vec::new());
        let quality = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 100);
        picture.write_with_encoder(quality).unwrap();
        let jpeg = jpeg.into_inner();
        let lost = embed_lsb_jpeg(&jpeg, "payload").unwrap();
        assert_eq!(extract_lsb_jpeg(&lost).unwrap(), None);

        assert!(!crate::robust_applies(MediaFormat::Jpeg, true));
        let robust = embed_signature(&jpeg, "payload", true, false).unwrap();
        assert_eq!(
            robust,
            embed_signature(&jpeg, "payload", false, false).unwrap()
        );
        let found = extract_signature(&robust, false).unwrap();
        assert_eq!(found.as_deref(), Some("payload"));
        assert!(robust.ends_with(&jpeg[2..]), "the photo stays as it is");
        for read in [crate::display_data, crate::robust_display_data] {
            let error = read(MediaFormat::Jpeg, &robust).unwrap_err().to_string();
            assert!(error.contains("cannot hold a robust signature"), "{error}");
        }
    }

    /// A PNG of one pixel with a palette. The image data is one row: no filter,
    /// first colour (zlib, stored).
    fn palette_png(palette: &[u8]) -> Vec<u8> {
        let chunk = crate::png::build_chunk;
        [
            crate::png::PNG_SIGNATURE,
            &chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 3, 0, 0, 0]),
            &chunk(b"PLTE", palette),
            &chunk(b"IDAT", &[0x78, 1, 1, 2, 0, 0xfd, 0xff, 0, 0, 0, 2, 0, 1]),
            &chunk(b"IEND", b""),
        ]
        .concat()
    }

    #[test]
    fn a_broken_png_palette_is_an_error_and_no_panic() {
        let decode = |palette: &[u8]| decode_png(&palette_png(palette));
        assert_eq!(decode(&[1, 2, 3]).unwrap().as_raw(), &[1, 2, 3, 255]);
        decode(&[7; 768]).unwrap();
        for length in [0, 1, 2, 4, 5, 767, 769, 771] {
            let error = decode(&vec![7; length]).unwrap_err().to_string();
            assert!(error.contains("palette has a wrong size"), "{error}");
        }
    }
}
