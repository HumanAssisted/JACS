//! A signed file consists of the signature, exactly as `embed_signature`
//! writes it, and bytes that the content hash covers. There is nothing else.

use jacs_media::{canonical_hash, embed_signature, extract_signature};

const PAYLOAD: &str = "eyJzaWduZWQiOiJkb2N1bWVudCJ9";

fn encode(format: image::ImageFormat) -> Vec<u8> {
    let picture = image::RgbImage::from_fn(8, 8, |x, y| image::Rgb([x as u8 * 30, y as u8, 9]));
    let mut out = std::io::Cursor::new(Vec::new());
    picture.write_to(&mut out, format).unwrap();
    out.into_inner()
}

/// A WebP container with a dummy bitstream. The parser works on chunks.
fn webp() -> Vec<u8> {
    let mut out = b"RIFF\0\0\0\0WEBPVP8L\x05\0\0\0\x2f\x01\x02\x03\x04\0".to_vec();
    let size = out.len() as u32 - 8;
    out[4..8].copy_from_slice(&size.to_le_bytes());
    out
}

fn samples() -> [(&'static str, Vec<u8>); 3] {
    [
        ("png", encode(image::ImageFormat::Png)),
        ("jpeg", encode(image::ImageFormat::Jpeg)),
        ("webp", webp()),
    ]
}

/// What a verifier relies on: the signature it reads and the hash it covers.
fn verifies(file: &[u8], hash: &[u8; 32]) -> bool {
    matches!(extract_signature(file, false), Ok(Some(payload)) if payload == PAYLOAD)
        && matches!(canonical_hash(file), Ok(actual) if actual == *hash)
}

#[test]
fn no_byte_of_a_signed_file_can_change() {
    for (format, image) in samples() {
        let signed = embed_signature(&image, PAYLOAD, false, false).unwrap();
        let hash = canonical_hash(&image).unwrap();
        assert!(verifies(&signed, &hash), "{format}");

        for at in 0..=signed.len() {
            let (before, after) = signed.split_at(at);
            for byte in [0x00, 0x20, 0x31, 0xd8, 0xeb, 0xff] {
                let inserted = [before, &[byte], after].concat();
                assert!(!verifies(&inserted, &hash), "{format}: {byte:#x} at {at}");
                if let Some((&old, rest)) = after.split_first() {
                    let replaced = [before, &[byte], rest].concat();
                    assert!(
                        byte == old || !verifies(&replaced, &hash),
                        "{format}: {old:#x} to {byte:#x} at {at}"
                    );
                }
            }
            if at < signed.len() {
                let removed = [before, &after[1..]].concat();
                assert!(!verifies(&removed, &hash), "{format}: byte {at} removed");
                assert!(!verifies(before, &hash), "{format}: cut at {at}");
            }
        }
    }
}

/// Input can hold bytes that signing drops. The signature covers what is
/// written, and that is the same file with or without them.
#[test]
fn signing_drops_bytes_after_the_end_of_the_image() {
    for (format, image) in samples() {
        if format == "jpeg" {
            continue; // everything after the header is kept
        }
        let signed = embed_signature(&image, PAYLOAD, false, false).unwrap();
        let hash = canonical_hash(&image).unwrap();
        for input in [&image, &signed] {
            let longer = [&input[..], b"after the end"].concat();
            assert_eq!(
                embed_signature(&longer, PAYLOAD, false, false).unwrap(),
                signed,
                "{format}"
            );
        }
        let longer = [&image[..], b"after the end"].concat();
        assert_eq!(canonical_hash(&longer).unwrap(), hash, "{format}");
    }
}
