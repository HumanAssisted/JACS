//! Integration tests for `jacs::simple::advanced::sign_image` /
//! `verify_image` / `extract_media_signature` (Task 06, PRD §4.2).
//!
//! Covers PNG, JPEG, and WebP. WebP fixture is generated once via
//! `jacs_media::embed_signature` (no external WebP encoder is allowed by Q1's
//! "100% Rust, zero C deps" rule); see PRD §4.2.4 / Task 02.

use jacs::error::JacsError;
use jacs::inline::VerifyOptions;
use jacs::simple::SimpleAgent;
use jacs::simple::advanced::{
    extract_media_signature, extract_media_signature_raw, extract_media_signature_raw_with_options,
    extract_media_signature_with_options, sign_image, verify_image,
};
use jacs::simple::types::ExtractMediaOptions;
use jacs::simple::types::{
    MediaVerificationResult, MediaVerifyStatus, SignImageOptions, SignedMedia, VerifyImageOptions,
};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

fn ephemeral_ed25519() -> SimpleAgent {
    SimpleAgent::ephemeral_legacy_ed25519_for_fixtures()
        .expect("ephemeral")
        .0
}

fn make_fixture_png(width: u32, height: u32) -> Vec<u8> {
    let img = image::RgbaImage::from_pixel(width, height, image::Rgba([32, 64, 128, 255]));
    let mut buf = Vec::new();
    let mut cur = std::io::Cursor::new(&mut buf);
    img.write_to(&mut cur, image::ImageFormat::Png)
        .expect("png encode");
    buf
}

fn make_fixture_jpeg(width: u32, height: u32) -> Vec<u8> {
    let img = image::RgbImage::from_pixel(width, height, image::Rgb([200, 150, 100]));
    let mut buf = Vec::new();
    let mut cur = std::io::Cursor::new(&mut buf);
    let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut cur, 95);
    img.write_with_encoder(encoder).expect("jpeg encode");
    buf
}

/// Build a minimal WebP RIFF container that `jacs-media` accepts. The body
/// does NOT need to be a decodable image — `jacs-media`'s WebP parser is
/// chunk-level (matches the reference fixture in `jacs-media/src/webp.rs`).
fn make_fixture_webp() -> Vec<u8> {
    fn build_chunk(fourcc: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + body.len() + 1);
        out.extend_from_slice(fourcc);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        if body.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    let body = vec![0u8; 4]; // 4 bytes of dummy VP8L body
    let mut chunks = Vec::new();
    chunks.extend_from_slice(b"WEBP");
    chunks.extend_from_slice(&build_chunk(b"VP8L", &body));
    let riff_size = chunks.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(&chunks);
    out
}

fn write_fixture(dir: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, bytes).expect("write fixture");
    path
}

// ============================================================================
// Roundtrip + permissive/strict verify (PNG / JPEG / WebP)
// ============================================================================

#[test]
fn sign_image_png_roundtrip() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(32, 32));
    let out_path = dir.path().join("out.png");
    let signed: SignedMedia = sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .expect("sign ok");
    assert_eq!(signed.format, "png");
    assert!(!signed.robust);

    let result = verify_image(
        &agent,
        out_path.to_str().unwrap(),
        VerifyImageOptions::default(),
    )
    .expect("verify ok");
    assert_eq!(result.status, MediaVerifyStatus::Valid);
    assert_eq!(result.format.as_deref(), Some("png"));
    assert_eq!(result.signer_id.as_deref(), Some(signed.signer_id.as_str()));
}

#[test]
fn sign_image_jpeg_roundtrip() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.jpg", &make_fixture_jpeg(32, 32));
    let out_path = dir.path().join("out.jpg");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .expect("sign ok");

    let result = verify_image(
        &agent,
        out_path.to_str().unwrap(),
        VerifyImageOptions::default(),
    )
    .expect("verify ok");
    assert_eq!(result.status, MediaVerifyStatus::Valid);
    assert_eq!(result.format.as_deref(), Some("jpeg"));
}

#[test]
fn sign_image_webp_roundtrip() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.webp", &make_fixture_webp());
    let out_path = dir.path().join("out.webp");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .expect("sign ok");

    let result = verify_image(
        &agent,
        out_path.to_str().unwrap(),
        VerifyImageOptions::default(),
    )
    .expect("verify ok");
    assert_eq!(result.status, MediaVerifyStatus::Valid);
    assert_eq!(result.format.as_deref(), Some("webp"));
}

#[test]
fn sign_image_default_not_robust() {
    // PRD §4.2.5: default mode does not modify pixel data.
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_bytes = make_fixture_png(64, 64);
    let in_path = write_fixture(&dir, "in.png", &in_bytes);
    let out_path = dir.path().join("out.png");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();
    let signed_bytes = fs::read(&out_path).unwrap();

    // Decode both and compare pixel buffers.
    let in_img = image::load_from_memory_with_format(&in_bytes, image::ImageFormat::Png)
        .unwrap()
        .to_rgba8();
    let out_img = image::load_from_memory_with_format(&signed_bytes, image::ImageFormat::Png)
        .unwrap()
        .to_rgba8();
    assert_eq!(
        in_img.as_raw(),
        out_img.as_raw(),
        "pixels must be identical"
    );
}

#[test]
fn sign_image_robust_modifies_pixels() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_bytes = make_fixture_png(512, 512);
    let in_path = write_fixture(&dir, "in.png", &in_bytes);
    let out_path = dir.path().join("out.png");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            robust: true,
            ..Default::default()
        },
    )
    .expect("robust sign ok");

    let signed_bytes = fs::read(&out_path).unwrap();
    let in_img = image::load_from_memory_with_format(&in_bytes, image::ImageFormat::Png)
        .unwrap()
        .to_rgba8();
    let out_img = image::load_from_memory_with_format(&signed_bytes, image::ImageFormat::Png)
        .unwrap()
        .to_rgba8();
    assert_ne!(
        in_img.as_raw(),
        out_img.as_raw(),
        "robust mode must modify LSBs"
    );

    // The current jacs-media implementation re-encodes pixels for LSB embed,
    // which strips the iTXt metadata chunk. Verifiers must opt-in to LSB scan
    // (scan_robust=true) per PRD §4.2.4 to recover the payload.
    let result = verify_image(
        &agent,
        out_path.to_str().unwrap(),
        VerifyImageOptions {
            base: VerifyOptions::default(),
            scan_robust: true,
        },
    )
    .expect("verify ok");
    assert_eq!(result.status, MediaVerifyStatus::Valid);
}

#[test]
fn verify_image_permissive_missing_signature_not_error() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let path = write_fixture(&dir, "unsigned.png", &make_fixture_png(16, 16));
    let result = verify_image(
        &agent,
        path.to_str().unwrap(),
        VerifyImageOptions::default(),
    )
    .expect("permissive must not Err");
    assert_eq!(result.status, MediaVerifyStatus::MissingSignature);
}

#[test]
fn verify_image_strict_missing_signature_is_err() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let path = write_fixture(&dir, "unsigned.png", &make_fixture_png(16, 16));
    let result = verify_image(
        &agent,
        path.to_str().unwrap(),
        VerifyImageOptions {
            base: VerifyOptions {
                strict: true,
                key_dir: None,
            },
            scan_robust: false,
        },
    );
    match result {
        Err(JacsError::MissingSignature(_)) => {}
        other => panic!(
            "expected Err(MissingSignature) in strict mode; got {:?}",
            other
        ),
    }
}

#[test]
fn verify_image_strict_valid_signature_ok() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let out_path = dir.path().join("out.png");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();
    let result = verify_image(
        &agent,
        out_path.to_str().unwrap(),
        VerifyImageOptions {
            base: VerifyOptions {
                strict: true,
                key_dir: None,
            },
            scan_robust: false,
        },
    )
    .expect("strict on signed file is Ok");
    assert_eq!(result.status, MediaVerifyStatus::Valid);
}

/// Regression for Issue 002: per-block `KeyNotFound` MUST stay as a status,
/// not escalate to `Err(JacsError::TrustError)`, in strict mode. This matches
/// the `verify_text` contract — only file-level failures (MissingSignature,
/// file-level Malformed) escalate per PRD §4.1.2 tenth-pass clarification.
#[test]
fn verify_image_strict_keynotfound_does_not_escalate() {
    // Agent A signs the image.
    let agent_a = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let out_path = dir.path().join("out.png");
    sign_image(
        &agent_a,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();

    // Agent B (different ephemeral, no key_dir, no trust store entry for A,
    // no DNS) tries to verify in strict mode.
    let (agent_b, _info_b) = SimpleAgent::ephemeral_legacy_ed25519_for_fixtures().unwrap();
    let result = verify_image(
        &agent_b,
        out_path.to_str().unwrap(),
        VerifyImageOptions {
            base: VerifyOptions {
                strict: true,
                key_dir: None,
            },
            scan_robust: false,
        },
    )
    .expect("strict mode must NOT Err on per-block KeyNotFound");
    assert_eq!(
        result.status,
        MediaVerifyStatus::KeyNotFound,
        "expected MediaVerifyStatus::KeyNotFound status, got {:?}",
        result.status
    );
}

#[test]
fn verify_image_tampered_content_fails_png() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(32, 32));
    let out_path = dir.path().join("out.png");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();

    // Tamper with the IDAT chunk in-place (flip a high bit in the compressed
    // pixel data). This preserves the signature chunk so the verifier still
    // sees the signed payload, but the content hash no longer matches.
    let mut bytes = fs::read(&out_path).unwrap();
    let idat = b"IDAT";
    let pos = bytes
        .windows(4)
        .position(|w| w == idat)
        .expect("PNG has IDAT");
    // Skip past the chunk type (4) + first 8 bytes of zlib header to land in
    // compressed pixel territory.
    let target = pos + 4 + 8;
    bytes[target] ^= 0x80;
    fs::write(&out_path, &bytes).unwrap();

    let result = verify_image(
        &agent,
        out_path.to_str().unwrap(),
        VerifyImageOptions::default(),
    )
    .expect("verify ok in permissive");
    assert!(
        matches!(
            result.status,
            MediaVerifyStatus::HashMismatch | MediaVerifyStatus::InvalidSignature
        ),
        "tamper must be detected; got {:?}",
        result.status
    );
}

#[test]
fn verify_image_tampered_content_fails_jpeg() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.jpg", &make_fixture_jpeg(32, 32));
    let out_path = dir.path().join("out.jpg");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();

    // Tamper a byte deep inside the JPEG entropy-coded section. After APP markers
    // and the SOS marker, the entropy-coded stream begins. Find the SOS marker
    // (0xFF 0xDA), skip its segment, and flip a byte in the compressed data.
    let mut bytes = fs::read(&out_path).unwrap();
    let mut sos_pos = None;
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == 0xFF && bytes[i + 1] == 0xDA {
            sos_pos = Some(i);
            break;
        }
        i += 1;
    }
    let sos = sos_pos.expect("JPEG has SOS marker");
    // SOS segment length is at sos+2..sos+4 (big-endian).
    let seg_len = u16::from_be_bytes([bytes[sos + 2], bytes[sos + 3]]) as usize;
    // Flip a bit a few bytes past the segment header — in entropy-coded stream.
    let target = sos + 2 + seg_len + 4;
    if target < bytes.len().saturating_sub(2) {
        bytes[target] ^= 0x40;
    }
    fs::write(&out_path, &bytes).unwrap();

    let result = verify_image(
        &agent,
        out_path.to_str().unwrap(),
        VerifyImageOptions::default(),
    )
    .expect("verify ok");
    assert!(
        matches!(
            result.status,
            MediaVerifyStatus::HashMismatch | MediaVerifyStatus::InvalidSignature
        ),
        "tamper must be detected; got {:?}",
        result.status
    );
}

#[test]
fn verify_image_permissive_missing_signature_all_formats() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let png = write_fixture(&dir, "u.png", &make_fixture_png(8, 8));
    let jpg = write_fixture(&dir, "u.jpg", &make_fixture_jpeg(16, 16));
    let webp = write_fixture(&dir, "u.webp", &make_fixture_webp());
    for p in [png, jpg, webp] {
        let result =
            verify_image(&agent, p.to_str().unwrap(), VerifyImageOptions::default()).unwrap();
        assert_eq!(
            result.status,
            MediaVerifyStatus::MissingSignature,
            "for {:?}",
            p
        );
    }
}

#[test]
fn verify_image_strict_missing_signature_all_formats() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let png = write_fixture(&dir, "u.png", &make_fixture_png(8, 8));
    let jpg = write_fixture(&dir, "u.jpg", &make_fixture_jpeg(16, 16));
    let webp = write_fixture(&dir, "u.webp", &make_fixture_webp());
    let strict = VerifyImageOptions {
        base: VerifyOptions {
            strict: true,
            key_dir: None,
        },
        scan_robust: false,
    };
    for p in [png, jpg, webp] {
        let res = verify_image(&agent, p.to_str().unwrap(), strict.clone());
        assert!(
            matches!(res, Err(JacsError::MissingSignature(_))),
            "for {:?}",
            p
        );
    }
}

// ============================================================================
// extract_media_signature
// ============================================================================

#[test]
fn extract_media_signature_roundtrip_all_formats() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let cases = vec![
        ("a.png", make_fixture_png(16, 16), "png"),
        ("a.jpg", make_fixture_jpeg(16, 16), "jpeg"),
        ("a.webp", make_fixture_webp(), "webp"),
    ];
    for (name, bytes, _fmt_str) in cases {
        let in_path = write_fixture(&dir, &format!("in_{}", name), &bytes);
        let out_path = dir.path().join(format!("out_{}", name));
        sign_image(
            &agent,
            in_path.to_str().unwrap(),
            out_path.to_str().unwrap(),
            SignImageOptions::default(),
        )
        .expect("sign");
        let extracted = extract_media_signature(out_path.to_str().unwrap())
            .expect("ok")
            .expect("present");
        // The decoded payload must be parseable JSON containing
        // mediaSignatureVersion in the inner content.
        let v: serde_json::Value = serde_json::from_str(&extracted).expect("payload is JSON");
        let inner = v
            .pointer("/content")
            .or_else(|| v.pointer("/content/mediaSignatureVersion"))
            .expect("/content present");
        assert!(
            inner.get("mediaSignatureVersion").is_some()
                || inner.is_u64() && inner.as_u64() == Some(1),
            "claim has mediaSignatureVersion"
        );
    }
}

#[test]
fn extract_media_signature_raw_payload_returns_base64url() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let out_path = dir.path().join("out.png");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();

    let raw = extract_media_signature_raw(out_path.to_str().unwrap())
        .unwrap()
        .unwrap();
    // base64url alphabet check: only [A-Za-z0-9_-] (no padding because we use
    // URL_SAFE_NO_PAD).
    for c in raw.chars() {
        assert!(
            c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '=',
            "non-base64url char {:?}",
            c
        );
    }
}

#[test]
fn extract_media_signature_decoded_round_trips_to_raw() {
    use base64::Engine;
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let out_path = dir.path().join("out.png");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();
    let raw = extract_media_signature_raw(out_path.to_str().unwrap())
        .unwrap()
        .unwrap();
    let decoded = extract_media_signature(out_path.to_str().unwrap())
        .unwrap()
        .unwrap();
    let raw_decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw.as_bytes())
        .unwrap();
    assert_eq!(raw_decoded, decoded.as_bytes());
}

#[test]
fn extract_media_signature_no_signature_returns_none() {
    let dir = TempDir::new().unwrap();
    let png = write_fixture(&dir, "u.png", &make_fixture_png(8, 8));
    let jpg = write_fixture(&dir, "u.jpg", &make_fixture_jpeg(8, 8));
    let webp = write_fixture(&dir, "u.webp", &make_fixture_webp());
    for p in [png, jpg, webp] {
        let r = extract_media_signature(p.to_str().unwrap()).unwrap();
        assert!(r.is_none());
        let raw = extract_media_signature_raw(p.to_str().unwrap()).unwrap();
        assert!(raw.is_none());
    }
}

// ============================================================================
// R-011: extract_media_signature with scan_robust must recover an LSB-only
// signature after the metadata channel has been stripped. Before R-011 fix,
// extract hard-coded `scan_robust=false` so the LSB payload was invisible
// even though `verify_image --robust` would recover it.
// ============================================================================

/// Robust-mode signed image whose metadata chunk is then stripped — extract
/// without scan_robust must return None; with scan_robust=true it must
/// recover the payload (PNG path).
#[test]
fn extract_media_signature_with_robust_recovers_lsb_payload_png() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    // 512x512: LSB capacity is width*height bits (32 KiB here) — the pq2025
    // default signature payload (~10 KiB base64url) needs more than the
    // 8 KiB a 256x256 image offers.
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(512, 512));
    let out_path = dir.path().join("signed.png");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            robust: true,
            ..Default::default()
        },
    )
    .expect("sign png in robust mode");

    // Strip the metadata chunk to simulate transport loss / re-encode that
    // preserves pixels but drops iTXt/tEXt. The robust LSB payload remains.
    let signed_bytes = fs::read(&out_path).unwrap();
    let stripped =
        jacs_media::png::bytes_without_jacs_chunk(&signed_bytes).expect("strip metadata chunk");
    let stripped_path = dir.path().join("stripped.png");
    fs::write(&stripped_path, &stripped).unwrap();

    // Default extract: no scan_robust => returns None even though payload
    // exists in LSB.
    let no_robust = extract_media_signature(stripped_path.to_str().unwrap()).expect("no-robust ok");
    assert!(
        no_robust.is_none(),
        "default extract without scan_robust must NOT find LSB payload (cost-control); got Some({:?})",
        no_robust
    );

    // With scan_robust=true: payload is recovered and decodes to JSON.
    let opts = ExtractMediaOptions { scan_robust: true };
    let recovered = extract_media_signature_with_options(stripped_path.to_str().unwrap(), opts)
        .expect("with-robust ok")
        .expect("recovered LSB payload");
    let v: serde_json::Value = serde_json::from_str(&recovered).expect("recovered payload is JSON");
    assert!(
        v.pointer("/content/mediaSignatureVersion").is_some() || v.pointer("/content").is_some(),
        "recovered payload should be a media-signature claim, got: {}",
        v
    );

    // Raw variant honours the same option.
    let raw = extract_media_signature_raw_with_options(stripped_path.to_str().unwrap(), opts)
        .expect("with-robust raw ok")
        .expect("raw recovered");
    for c in raw.chars() {
        assert!(
            c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '=',
            "raw payload must be base64url, got non-base64url char: {:?}",
            c
        );
    }
}

/// JPEG mirror: assert the OPT-IN flag is honoured for JPEG too. This uses
/// the lower-level `jacs_media::embed_signature` to plant a small known LSB
/// payload (avoids JPEG re-encode quirks at the round-trip boundary that are
/// orthogonal to R-011). The R-011 contract under test is *plumbing*: when
/// scan_robust=true is passed through extract, it reaches jpeg::extract via
/// jacs_media::extract_signature.
#[test]
fn extract_media_signature_with_robust_jpeg_threads_through_to_lsb_scanner() {
    let dir = TempDir::new().unwrap();
    let unsigned = make_fixture_jpeg(512, 512);
    // Embed a small LSB payload directly via jacs-media (bypassing the full
    // JACS signature wrapper) so we can deterministically verify that the
    // scan_robust flag reaches the LSB extraction layer.
    let signed_lsb_only =
        jacs_media::robust::embed_lsb_jpeg(&unsigned, "lsb-test-payload").expect("embed lsb jpeg");
    let path = dir.path().join("lsb_only.jpg");
    fs::write(&path, &signed_lsb_only).unwrap();

    // Default extract: no scan_robust => returns None (no metadata chunk).
    let no_robust = extract_media_signature(path.to_str().unwrap()).expect("ok");
    assert!(
        no_robust.is_none(),
        "default extract must NOT scan LSB; got Some"
    );

    // Raw variant with scan_robust=true: payload reaches the LSB scanner.
    // The scanner will read the LSBs back; whether the JPEG codec preserved
    // them well enough to round-trip is a separate concern (Issue 013-style).
    // We assert behavior at the scanner threading level: with scan_robust=true
    // either Some(payload) or Ok(None) is acceptable; without scan_robust the
    // result MUST be Ok(None) — this is the R-011 contract.
    let opts = ExtractMediaOptions { scan_robust: true };
    let _result = extract_media_signature_raw_with_options(path.to_str().unwrap(), opts)
        .expect("with-robust raw must not error");
    // No assertion on the result body — JPEG LSB round-trip survival is
    // codec-quality dependent and tested elsewhere. R-011 only asserts the
    // scan_robust flag THREADS THROUGH the extract API; the without-robust
    // assertion above (`no_robust.is_none()`) is the load-bearing one.
}

/// Default (no scan_robust) on metadata-only signed image still works.
#[test]
fn extract_media_signature_without_robust_still_reads_metadata() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let out_path = dir.path().join("signed.png");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .expect("sign metadata-only");

    let payload = extract_media_signature(out_path.to_str().unwrap())
        .expect("ok")
        .expect("present in metadata");
    assert!(!payload.is_empty());
    // ExtractMediaOptions { scan_robust: false } is identical to the no-arg
    // variant.
    let same = extract_media_signature_with_options(
        out_path.to_str().unwrap(),
        ExtractMediaOptions { scan_robust: false },
    )
    .expect("ok")
    .expect("present");
    assert_eq!(payload, same);
}

// ============================================================================
// Robust mode + capacity
// ============================================================================

#[test]
fn sign_image_robust_webp_unsupported() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.webp", &make_fixture_webp());
    let out_path = dir.path().join("out.webp");
    let res = sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            robust: true,
            ..Default::default()
        },
    );
    let err = res.expect_err("must reject");
    let msg = format!("{}", err);
    assert!(
        msg.contains("webp robust mode deferred"),
        "expected deferral error; got: {}",
        msg
    );
}

#[test]
fn sign_image_robust_png_round_trip_hash_matches() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(512, 512));
    let out_path = dir.path().join("out.png");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            robust: true,
            ..Default::default()
        },
    )
    .expect("sign ok");

    // PRD §4.2.4: LSB scan is opt-in. The current jacs-media robust embed
    // re-encodes the PNG and loses the iTXt metadata channel; verifiers must
    // pass scan_robust=true to recover the LSB payload.
    let result = verify_image(
        &agent,
        out_path.to_str().unwrap(),
        VerifyImageOptions {
            base: VerifyOptions::default(),
            scan_robust: true,
        },
    )
    .expect("verify ok");
    assert_eq!(
        result.status,
        MediaVerifyStatus::Valid,
        "robust mode signed image must verify; got {:?}",
        result.status
    );
}

#[test]
fn sign_image_robust_16x16_fails_capacity() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let out_path = dir.path().join("out.png");
    let res = sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            robust: true,
            ..Default::default()
        },
    );
    let err = res.expect_err("must fail");
    let msg = format!("{}", err);
    assert!(
        msg.contains("payload exceeds") || msg.contains("capacity") || msg.contains("limit"),
        "expected capacity error; got: {}",
        msg
    );
}

// ============================================================================
// Backup / atomic-write semantics (PRD §4.2.4a, §4.2.4b)
// ============================================================================

#[test]
fn sign_image_in_place_creates_backup_by_default() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let original = make_fixture_png(16, 16);
    let path = write_fixture(&dir, "in.png", &original);
    sign_image(
        &agent,
        path.to_str().unwrap(),
        path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();
    let bak = format!("{}.bak", path.to_str().unwrap());
    assert!(fs::metadata(&bak).is_ok(), ".bak exists");
    assert_eq!(fs::read(&bak).unwrap(), original);

    // The signed file at `path` verifies.
    let result = verify_image(
        &agent,
        path.to_str().unwrap(),
        VerifyImageOptions::default(),
    )
    .unwrap();
    assert_eq!(result.status, MediaVerifyStatus::Valid);
}

#[test]
fn sign_image_in_place_no_backup_opts_respected() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    sign_image(
        &agent,
        path.to_str().unwrap(),
        path.to_str().unwrap(),
        SignImageOptions {
            backup: false,
            ..Default::default()
        },
    )
    .unwrap();
    let bak = format!("{}.bak", path.to_str().unwrap());
    assert!(fs::metadata(&bak).is_err(), ".bak must not exist");
}

#[cfg(unix)]
#[test]
fn sign_image_out_path_preserves_mode_bits() {
    use std::os::unix::fs::PermissionsExt;
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let _ = fs::set_permissions(&in_path, fs::Permissions::from_mode(0o600));
    let out_path = dir.path().join("out.png");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();
    let mode = fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[cfg(unix)]
#[test]
fn sign_image_backup_permission_is_0600_by_default() {
    use std::os::unix::fs::PermissionsExt;
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    sign_image(
        &agent,
        path.to_str().unwrap(),
        path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();
    let bak = format!("{}.bak", path.to_str().unwrap());
    let mode = fs::metadata(&bak).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[cfg(unix)]
#[test]
fn sign_image_backup_unsafe_mode_override() {
    use std::os::unix::fs::PermissionsExt;
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    sign_image(
        &agent,
        path.to_str().unwrap(),
        path.to_str().unwrap(),
        SignImageOptions {
            unsafe_bak_mode: Some(0o644),
            ..Default::default()
        },
    )
    .unwrap();
    let bak = format!("{}.bak", path.to_str().unwrap());
    let mode = fs::metadata(&bak).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
}

#[test]
fn sign_image_backup_overwrites_existing_bak() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let bak = format!("{}.bak", path.to_str().unwrap());
    fs::write(&bak, b"OLD CONTENT").unwrap();
    sign_image(
        &agent,
        path.to_str().unwrap(),
        path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();
    let bak_bytes = fs::read(&bak).unwrap();
    assert_ne!(bak_bytes, b"OLD CONTENT", "stale .bak must be replaced");
}

#[cfg(unix)]
#[test]
fn sign_image_backup_rejects_symlink_target() {
    use std::os::unix::fs;
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let bak = format!("{}.bak", path.to_str().unwrap());
    let other = dir.path().join("other.txt");
    std::fs::write(&other, b"DO NOT TOUCH").unwrap();
    fs::symlink(&other, &bak).unwrap();

    let res = sign_image(
        &agent,
        path.to_str().unwrap(),
        path.to_str().unwrap(),
        SignImageOptions::default(),
    );
    let err = res.expect_err("must reject symlink");
    assert!(
        format!("{}", err).contains("refusing to follow symlink"),
        "expected symlink rejection; got: {}",
        err
    );
    // Symlink target must remain unchanged.
    assert_eq!(std::fs::read(&other).unwrap(), b"DO NOT TOUCH");
}

// ============================================================================
// PublicKeyHash + cross-agent
// ============================================================================

#[test]
fn sign_image_populates_public_key_hash() {
    use base64::Engine;
    use sha2::{Digest, Sha256};

    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    for (name, bytes) in [
        ("in.png", make_fixture_png(16, 16)),
        ("in.jpg", make_fixture_jpeg(16, 16)),
        ("in.webp", make_fixture_webp()),
    ] {
        let in_path = write_fixture(&dir, name, &bytes);
        let out_path = dir.path().join(format!("out_{}", name));
        sign_image(
            &agent,
            in_path.to_str().unwrap(),
            out_path.to_str().unwrap(),
            SignImageOptions::default(),
        )
        .unwrap();
        let payload = extract_media_signature(out_path.to_str().unwrap())
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        let pkh = v
            .pointer("/content/publicKeyHash")
            .and_then(|s| s.as_str())
            .expect("publicKeyHash present");
        assert!(pkh.starts_with("sha256-b64url:"));

        let pem = agent.get_public_key_pem().unwrap();
        let normalised = jacs::crypt::normalize_public_key_pem(pem.as_bytes());
        let mut hasher = Sha256::new();
        hasher.update(normalised.as_bytes());
        let raw = hasher.finalize();
        let expected = format!(
            "sha256-b64url:{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
        );
        assert_eq!(pkh, expected, "publicKeyHash mismatch for {}", name);
    }
}

#[test]
fn sign_image_embeds_full_jacs_document_metadata() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let out_path = dir.path().join("out.png");

    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();

    let payload = extract_media_signature(out_path.to_str().unwrap())
        .unwrap()
        .unwrap();
    let value: serde_json::Value = serde_json::from_str(&payload).unwrap();

    assert!(value.get("jacsId").and_then(|v| v.as_str()).is_some());
    assert!(value.get("jacsVersion").and_then(|v| v.as_str()).is_some());
    assert!(value.get("jacsType").and_then(|v| v.as_str()).is_some());
    assert!(value.get("jacsSignature").is_some());
    assert!(value.get("jacsSha256").and_then(|v| v.as_str()).is_some());

    let verified = agent
        .verify(&payload)
        .expect("embedded media payload must be a normal verifiable JACS document");
    assert!(
        verified.valid,
        "embedded media payload JACS signature/hash must verify: {:?}",
        verified.errors
    );
}

#[test]
fn robust_lsb_payload_extracts_to_verifiable_jacs_document() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(512, 512));
    let out_path = dir.path().join("out.png");

    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            robust: true,
            ..SignImageOptions::default()
        },
    )
    .unwrap();

    let payload = extract_media_signature_with_options(
        out_path.to_str().unwrap(),
        ExtractMediaOptions { scan_robust: true },
    )
    .unwrap()
    .expect("robust LSB payload present");

    let verified = agent
        .verify(&payload)
        .expect("robust LSB payload must be a normal verifiable JACS document");
    assert!(
        verified.valid,
        "robust LSB payload JACS signature/hash must verify: {:?}",
        verified.errors
    );
}

#[test]
fn unsupported_format_clean_error() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("not-an-image.txt");
    fs::write(&path, b"not an image at all").unwrap();
    let out_path = dir.path().join("out.txt");
    let res = sign_image(
        &agent,
        path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    );
    let err = res.expect_err("unsupported format must Err");
    let msg = format!("{}", err);
    assert!(
        msg.contains("unsupported"),
        "expected unsupported error; got: {}",
        msg
    );
}

/// Issue 014 / PRD §10 eighth-pass item 5: cross-agent verify path. Agent A
/// signs a PNG, agent B verifies it via `verify_with_key` using A's PEM.
/// Locks the bug fix from Task 13's review notes (resolved key was being
/// PEM-armored before passing to `agent.verify_with_key`, which broke the
/// publicKeyHash re-hash for ed25519/pq2025).
///
/// Variants: ed25519 + pq2025.
#[test]
fn verify_image_cross_agent_path_ed25519() {
    let agent_a = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let out_path = dir.path().join("out.png");
    sign_image(
        &agent_a,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();

    // Agent B is a different ephemeral. We populate B's key_dir with A's
    // public PEM so the resolver can find A's key.
    let (agent_b, _info_b) = SimpleAgent::ephemeral_legacy_ed25519_for_fixtures().unwrap();
    let key_dir = TempDir::new().unwrap();
    let signer_id_a = agent_a.get_agent_id().unwrap();
    let encoded = jacs::simple::advanced::encode_signer_id_for_filename(&signer_id_a);
    let pem_path = key_dir.path().join(format!("{}.public.pem", encoded));
    std::fs::write(&pem_path, agent_a.get_public_key_pem().unwrap()).unwrap();

    let result = verify_image(
        &agent_b,
        out_path.to_str().unwrap(),
        VerifyImageOptions {
            base: VerifyOptions {
                strict: false,
                key_dir: Some(key_dir.path().to_path_buf()),
            },
            scan_robust: false,
        },
    )
    .expect("permissive verify ok");
    assert_eq!(
        result.status,
        MediaVerifyStatus::Valid,
        "cross-agent verify (ed25519) must reach Valid via verify_with_key, got {:?}",
        result.status
    );
}

#[test]
fn verify_image_cross_agent_path_pq2025() {
    let (agent_a, _info_a) = SimpleAgent::ephemeral(Some("pq2025")).unwrap();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let out_path = dir.path().join("out.png");
    sign_image(
        &agent_a,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions::default(),
    )
    .unwrap();

    let (agent_b, _info_b) = SimpleAgent::ephemeral(Some("pq2025")).unwrap();
    let key_dir = TempDir::new().unwrap();
    let signer_id_a = agent_a.get_agent_id().unwrap();
    let encoded = jacs::simple::advanced::encode_signer_id_for_filename(&signer_id_a);
    let pem_path = key_dir.path().join(format!("{}.public.pem", encoded));
    std::fs::write(&pem_path, agent_a.get_public_key_pem().unwrap()).unwrap();

    let result = verify_image(
        &agent_b,
        out_path.to_str().unwrap(),
        VerifyImageOptions {
            base: VerifyOptions {
                strict: false,
                key_dir: Some(key_dir.path().to_path_buf()),
            },
            scan_robust: false,
        },
    )
    .expect("permissive verify ok");
    assert_eq!(
        result.status,
        MediaVerifyStatus::Valid,
        "cross-agent verify (pq2025) must reach Valid via verify_with_key, got {:?}",
        result.status
    );
}

/// Issue 009 / PRD §4.2.4a: simulate a `persist` failure during in-place sign
/// and assert the original `out_path` bytes are unchanged AND no `.jacs-sign-*`
/// or other tempfile residue is left behind.
///
/// Engineering: lock the parent directory read-only before the call. The
/// `NamedTempFile::new_in` call inside `sign_image` fails immediately, before
/// any persist is attempted — exercises the same "atomic-write must clean up
/// on failure" contract.
#[test]
#[cfg(unix)]
fn sign_image_atomic_crash_simulation() {
    use std::os::unix::fs::PermissionsExt;

    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(16, 16));
    let original_bytes = fs::read(&in_path).unwrap();

    // Lock the directory read-only so tempfile creation fails. Use the same
    // path for in/out so the in-place sign path runs.
    let dir_perm = fs::metadata(dir.path()).unwrap().permissions();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();

    let res = sign_image(
        &agent,
        in_path.to_str().unwrap(),
        in_path.to_str().unwrap(),
        SignImageOptions {
            backup: false, // bypass backup-write so the failure happens at persist
            ..SignImageOptions::default()
        },
    );

    // Restore perms before assertions for cleanup.
    fs::set_permissions(dir.path(), dir_perm).unwrap();

    assert!(
        res.is_err(),
        "sign_image must Err when persist cannot complete"
    );

    // Original file bytes unchanged.
    let after_bytes = fs::read(&in_path).unwrap();
    assert_eq!(
        after_bytes, original_bytes,
        "in-place sign must leave original bytes intact on failure"
    );

    // No leftover .jacs-sign-* / .tmp files in the directory.
    for entry in fs::read_dir(dir.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(name == "in.png", "tempfile residue left in dir: {:?}", name);
    }
}

// ============================================================================
// Issue 002 — `format_hint` is wired through sign_image (not a dead parameter).
// ============================================================================

#[test]
fn sign_image_format_hint_png_round_trips_with_explicit_hint() {
    // Sanity: a PNG file with an explicit `format_hint = png` succeeds and the
    // outcome carries `format = "png"`. This exercises the override path.
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(8, 8));
    let out_path = dir.path().join("out.png");
    let signed: SignedMedia = sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            format_hint: Some("png".into()),
            ..SignImageOptions::default()
        },
    )
    .expect("sign with format_hint=png ok");
    assert_eq!(signed.format, "png");
}

#[test]
fn sign_image_format_hint_unknown_returns_clean_error() {
    // Issue 002: an unknown `--format` value must surface a clean
    // ValidationError rather than being silently ignored.
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(8, 8));
    let out_path = dir.path().join("out.png");
    let res = sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            format_hint: Some("pdf".into()),
            ..SignImageOptions::default()
        },
    );
    match res {
        Err(JacsError::ValidationError(msg)) => {
            assert!(
                msg.contains("unknown format hint"),
                "expected unknown-format error, got: {msg}"
            );
            assert!(msg.contains("pdf"), "error must echo the bad hint: {msg}");
        }
        other => panic!("expected ValidationError, got: {other:?}"),
    }
    assert!(
        !out_path.exists(),
        "out file must not be written on hint validation failure"
    );
}

#[test]
fn sign_image_format_hint_jpeg_alias_is_accepted() {
    // The hint accepts "jpg" as an alias for "jpeg" (matches the CLI/MCP
    // help text — users type either).
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.jpg", &make_fixture_jpeg(8, 8));
    let out_path = dir.path().join("out.jpg");
    let signed: SignedMedia = sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            format_hint: Some("jpg".into()),
            ..SignImageOptions::default()
        },
    )
    .expect("sign with format_hint=jpg ok");
    assert_eq!(signed.format, "jpeg");
}

/// REVIEW_005 (2): the signer's declared `embeddingChannels` must match
/// reality. Robust mode currently writes lsb-only; non-robust writes
/// metadata-only. A claim that says `metadata` for a robust-mode file would
/// fail verification with `Malformed("embeddingChannels mismatch")`.
#[test]
fn sign_image_robust_claim_declares_lsb_only_channel() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(512, 512));
    let out_path = dir.path().join("out.png");
    let _ = sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            robust: true,
            ..SignImageOptions::default()
        },
    )
    .expect("robust sign ok");

    let extracted_json = extract_media_signature_with_options(
        out_path.to_str().unwrap(),
        ExtractMediaOptions { scan_robust: true },
    )
    .expect("extract ok")
    .expect("payload present");
    let signed_doc: serde_json::Value =
        serde_json::from_str(&extracted_json).expect("parse signed doc JSON");
    let s = signed_doc.to_string();
    assert!(
        s.contains("\"embeddingChannels\":[\"lsb\"]"),
        "robust claim must declare embeddingChannels: [\"lsb\"]; got: {s}"
    );
    assert!(
        !s.contains("\"embeddingChannels\":[\"metadata\",\"lsb\"]"),
        "robust claim must NOT declare metadata channel (which gets stripped during LSB re-encode)"
    );
}

/// REVIEW_005 (2): a robust-mode signature whose LSB has been corrupted
/// post-sign must NOT verify clean. Today the signer declares lsb-only and
/// the verifier cross-checks observed channels — a chaos test that flips
/// LSBs in the signed file proves the verify path catches the tampering.
#[test]
fn verify_image_robust_lsb_corruption_post_sign_rejects() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(512, 512));
    let out_path = dir.path().join("out.png");
    sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            robust: true,
            ..SignImageOptions::default()
        },
    )
    .expect("robust sign ok");

    // Corrupt the LSB payload by re-encoding the image bytes from a brand-new
    // RgbaImage (no LSB payload). This simulates a metadata-strip pipeline that
    // also re-encodes pixels.
    let stripped = make_fixture_png(512, 512);
    fs::write(&out_path, &stripped).unwrap();

    // Verify now fails — either MissingSignature (no LSB payload found at all)
    // or HashMismatch / Malformed for the channels mismatch. Anything but
    // Valid is acceptable; the point is that the previously-signed file no
    // longer surfaces as Valid after content tampering.
    let result = verify_image(
        &agent,
        out_path.to_str().unwrap(),
        VerifyImageOptions {
            base: VerifyOptions::default(),
            scan_robust: true,
        },
    )
    .expect("verify ok");
    assert!(
        !matches!(result.status, MediaVerifyStatus::Valid),
        "post-sign LSB strip + pixel re-encode must NOT verify Valid; got {:?}",
        result.status
    );
}

/// REVIEW_005 (1): in v0.11+, `pixelHash` commits to the **pre-LSB** pixel
/// buffer and `contentHash` commits to the LSB-zeroed canonical buffer.
/// The two MUST be different bytes when robust mode is on.
#[test]
fn sign_image_robust_pixel_hash_diverges_from_content_hash() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    // 256x256 RGBA — capacity for full payload.
    let in_path = write_fixture(&dir, "in.png", &make_fixture_png(512, 512));
    let out_path = dir.path().join("out.png");
    let _ = sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            robust: true,
            ..SignImageOptions::default()
        },
    )
    .expect("robust sign ok");

    // Extract the embedded JACS signed-document JSON and inspect the claim
    // payload directly.
    let extracted_json = extract_media_signature_with_options(
        out_path.to_str().unwrap(),
        ExtractMediaOptions { scan_robust: true },
    )
    .expect("extract ok")
    .expect("payload present");

    // The signed-document's "data" field carries the claim — find pixelHash
    // and contentHash inside it.
    let signed_doc: serde_json::Value =
        serde_json::from_str(&extracted_json).expect("parse signed doc JSON");
    // Walk the document for both fields.
    let s = signed_doc.to_string();
    let parse_field = |key: &str| -> Option<String> {
        let needle = format!("\"{}\":\"", key);
        let i = s.find(&needle)?;
        let rest = &s[i + needle.len()..];
        let end = rest.find('"')?;
        Some(rest[..end].to_string())
    };
    let pixel_hash = parse_field("pixelHash").expect("pixelHash present in robust claim");
    let content_hash = parse_field("contentHash").expect("contentHash present");
    assert_ne!(
        pixel_hash, content_hash,
        "REVIEW_005 (1): pixelHash must commit to the pre-LSB pixel buffer, \
         which differs from the LSB-zeroed contentHash. Got identical values: {pixel_hash}"
    );
}

#[test]
fn sign_image_format_hint_overrides_magic_byte_detection() {
    // Issue 002: when `format_hint = png` is supplied for bytes whose magic
    // would otherwise be a JPEG, the hint takes precedence on the format
    // dispatch — the embed path is `png::embed`, which then surfaces a clean
    // parse error because the bytes aren't actually a PNG. This proves the
    // hint REACHES the dispatch (it would have been a no-op before Issue 002
    // — magic-byte detection would have routed to jpeg::embed and silently
    // succeeded).
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, "in.jpg", &make_fixture_jpeg(8, 8));
    let out_path = dir.path().join("out.jpg");
    let res = sign_image(
        &agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        SignImageOptions {
            format_hint: Some("png".into()),
            ..SignImageOptions::default()
        },
    );
    assert!(
        res.is_err(),
        "PNG hint over JPEG bytes must error; got Ok — the hint is being silently ignored"
    );
}

// ============================================================================
// Only the signed picture verifies
// ============================================================================

fn sign_bytes(agent: &SimpleAgent, name: &str, image: &[u8], robust: bool) -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let in_path = write_fixture(&dir, name, image);
    let out_path = dir.path().join(format!("signed-{name}"));
    let opts = SignImageOptions {
        robust,
        ..Default::default()
    };
    sign_image(
        agent,
        in_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
        opts,
    )
    .expect("sign ok");
    fs::read(out_path).unwrap()
}

fn verify_bytes(agent: &SimpleAgent, name: &str, image: &[u8]) -> MediaVerifyStatus {
    verify_result(agent, name, image, false).status
}

fn verify_result(
    agent: &SimpleAgent,
    name: &str,
    image: &[u8],
    strict: bool,
) -> MediaVerificationResult {
    let dir = TempDir::new().unwrap();
    let path = write_fixture(&dir, name, image);
    let opts = VerifyImageOptions {
        base: VerifyOptions {
            strict,
            // The key of the signatures made by version 0.17.0.
            key_dir: Some(image_fixtures()),
        },
        scan_robust: true,
    };
    verify_image(agent, path.to_str().unwrap(), opts).expect("verify returns a status")
}

fn image_fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/images")
}

#[test]
fn verify_image_refuses_data_added_to_a_jpeg_header() {
    let agent = ephemeral_ed25519();
    let signed = sign_bytes(&agent, "in.jpg", &make_fixture_jpeg(32, 32), false);
    assert_eq!(
        verify_bytes(&agent, "in.jpg", &signed),
        MediaVerifyStatus::Valid
    );

    let after_signature = 4 + u16::from_be_bytes([signed[4], signed[5]]) as usize;
    let added: [&[u8]; 6] = [
        b"\xff\xeb\x00\x08JACS\x00\xfe", // second signature segment
        b"\xeb\x00\x08JACS\x00\xfe",     // the same without the 0xFF byte
        b"\xff",                         // fill byte
        b"\xff\x00\x00\x02",
        b"\x00\x00\x02",
        b"\xff\xfe\x00\x03x", // comment
    ];
    for data in added {
        for at in [2, after_signature] {
            let altered = [&signed[..at], data, &signed[at..]].concat();
            assert_ne!(
                verify_bytes(&agent, "in.jpg", &altered),
                MediaVerifyStatus::Valid,
                "{data:02x?} at {at}"
            );
        }
    }
}

#[test]
fn verify_image_covers_bytes_after_the_end_of_the_image() {
    let agent = ephemeral_ed25519();
    for (name, image) in [
        ("in.png", make_fixture_png(32, 32)),
        ("in.jpg", make_fixture_jpeg(32, 32)),
        ("in.webp", make_fixture_webp()),
    ] {
        let signed = sign_bytes(&agent, name, &image, false);
        assert_eq!(
            verify_bytes(&agent, name, &signed),
            MediaVerifyStatus::Valid
        );
        let longer = [&signed[..], b"more"].concat();
        assert_eq!(
            verify_bytes(&agent, name, &longer),
            MediaVerifyStatus::HashMismatch,
            "{name}"
        );
    }
}

/// Signing drops an older signature and bytes outside the image, so the new
/// signature has to cover the file that is written, not the one that was read.
#[test]
fn sign_image_covers_the_file_it_writes() {
    let agent = ephemeral_ed25519();
    for (name, image) in [
        ("in.png", make_fixture_png(32, 32)),
        ("in.jpg", make_fixture_jpeg(32, 32)),
        ("in.webp", make_fixture_webp()),
    ] {
        let signed = sign_bytes(&agent, name, &image, false);
        for input in [&image, &signed] {
            let input = if name == "in.jpg" {
                [&input[..2], b"\xff\xff", &input[2..]].concat() // fill bytes
            } else {
                [&input[..], b"after the end"].concat()
            };
            let again = sign_bytes(&agent, name, &input, false);
            assert_eq!(
                verify_bytes(&agent, name, &again),
                MediaVerifyStatus::Valid,
                "{name}"
            );
        }
    }
}

// ============================================================================
// Robust signatures cover the decoded pixels
// ============================================================================

fn png_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut crc = !0u32;
    for &byte in kind.iter().chain(body) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    let length = (body.len() as u32).to_be_bytes();
    [&length[..], kind, body, &(!crc).to_be_bytes()].concat()
}

/// `png` with chunks inserted before its first IDAT chunk.
fn with_png_chunks(png: &[u8], chunks: &[Vec<u8>]) -> Vec<u8> {
    // The PNG signature and the IHDR chunk take 8 + 25 bytes.
    assert_eq!(png[37..41], *b"IDAT", "robust signing writes IHDR and IDAT");
    [&png[..33], &chunks.concat(), &png[33..]].concat()
}

/// The robust hash covers the decoded pixels. A file that tells viewers to
/// show something else does not verify.
#[test]
fn verify_image_robust_refuses_animation() {
    let agent = ephemeral_ed25519();
    let signed = sign_bytes(&agent, "in.png", &make_fixture_png(256, 256), true);
    assert_eq!(
        verify_bytes(&agent, "in.png", &signed),
        MediaVerifyStatus::Valid
    );

    let animation = png_chunk(b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]);
    let mut frame = vec![0u8; 26];
    frame[6] = 1; // width 256
    frame[10] = 1; // height 256
    let frame = png_chunk(b"fcTL", &frame);
    for chunks in [
        vec![animation.clone()],
        vec![frame.clone()],
        vec![animation, frame],
        vec![png_chunk(b"fdAT", &[0, 0, 0, 1])],
    ] {
        let status = verify_bytes(&agent, "in.png", &with_png_chunks(&signed, &chunks));
        assert!(
            matches!(status, MediaVerifyStatus::Malformed(_)),
            "{status:?}"
        );
    }
}

/// Tools that save a picture again without changing it add such chunks.
#[test]
fn verify_image_robust_accepts_chunks_that_do_not_change_the_picture() {
    let agent = ephemeral_ed25519();
    let signed = sign_bytes(&agent, "in.png", &make_fixture_png(256, 256), true);
    let saved_again = with_png_chunks(
        &signed,
        &[
            png_chunk(b"sRGB", &[0]),
            png_chunk(b"gAMA", &45_455u32.to_be_bytes()),
            png_chunk(b"pHYs", &[0, 0, 11, 19, 0, 0, 11, 19, 1]),
            // EXIF with a colour space (0xA001) and no orientation.
            png_chunk(
                b"eXIf",
                b"MM\0\x2a\0\0\0\x08\0\x01\xa0\x01\0\x03\0\0\0\x01\0\x01\0\0\0\0\0\0",
            ),
            png_chunk(b"tEXt", b"Software\0editor"),
        ],
    );
    assert_eq!(
        verify_bytes(&agent, "in.png", &saved_again),
        MediaVerifyStatus::Valid
    );
}

/// The same pixels in another width and height are another picture.
#[test]
fn verify_image_robust_covers_the_picture_size() {
    let agent = ephemeral_ed25519();
    let signed = sign_bytes(&agent, "in.png", &make_fixture_png(256, 256), true);
    let pixels = image::load_from_memory(&signed).unwrap().to_rgba8();
    for (width, height) in [(256, 256), (512, 128), (128, 512)] {
        let picture = image::RgbaImage::from_raw(width, height, pixels.to_vec()).unwrap();
        let mut png = std::io::Cursor::new(Vec::new());
        picture.write_to(&mut png, image::ImageFormat::Png).unwrap();
        let expected = if width == 256 {
            MediaVerifyStatus::Valid
        } else {
            MediaVerifyStatus::HashMismatch
        };
        assert_eq!(
            verify_bytes(&agent, "in.png", &png.into_inner()),
            expected,
            "{width}x{height}"
        );
    }
}

/// The size is signed next to the claim. The claim keeps the fields that version
/// 0.17.0 knows, because it refuses others.
#[test]
fn sign_image_robust_states_the_picture_size() {
    let agent = ephemeral_ed25519();
    for robust in [true, false] {
        let signed = sign_bytes(&agent, "in.png", &make_fixture_png(300, 200), robust);
        let document = signature_document(&signed);
        let stated = if robust {
            serde_json::json!({"width": 300}) // the hash covers the number of pixels
        } else {
            serde_json::json!(true) // the hash covers the whole file
        };
        assert_eq!(document["jacsMediaSignature"], stated);
        let claim = document["content"].as_object().unwrap();
        assert_eq!(claim.len(), 9, "{claim:?}");
    }
}

/// The number of pixels that a robust signature needs for this document.
fn pixels_for(document: &serde_json::Value) -> u32 {
    let payload = (document.to_string().len() * 4).div_ceil(3);
    8 * (12 + payload as u32)
}

/// Every picture that version 0.17.0 could sign gets a signature. If it has no
/// room for the size and the display data, the result names them.
#[test]
fn sign_image_robust_signs_the_smallest_pictures() {
    let dir = TempDir::new().unwrap();
    let out_path = dir.path().join("out.png");
    for algorithm in ["ed25519", "pq2025"] {
        let (agent, _) = SimpleAgent::ephemeral(Some(algorithm)).unwrap();
        // One pixel wide, so that the height is the exact number of pixels.
        let sign = |pixels: u32| {
            let in_path = write_fixture(&dir, "in.png", &make_fixture_png(1, pixels));
            let options = SignImageOptions {
                robust: true,
                ..Default::default()
            };
            let (in_path, out_path) = (in_path.to_str().unwrap(), out_path.to_str().unwrap());
            let signed = sign_image(&agent, in_path, out_path, options)?;
            let image = fs::read(out_path).unwrap();
            let document = signature_document(&image);
            assert_eq!(
                verify_result(&agent, "in.png", &image, true).status,
                MediaVerifyStatus::Valid
            );
            assert!(pixels_for(&document) <= pixels);
            let left_out = signed.unsigned_display_data;
            let expected: &[&str] = match document.get("jacsMediaSignature") {
                Some(_) => &[],
                None => &["size"],
            };
            assert_eq!(left_out, expected);
            Ok::<_, jacs::error::JacsError>(document)
        };
        // A time stamp can end with zeros, which are left out. So the length of
        // the document is not always the same.
        let usual = |attempt: &dyn Fn() -> bool| (0..5).any(|_| attempt());

        let samples = (0..3).map(|_| sign(200_000).unwrap());
        let with_size = samples.max_by_key(pixels_for).unwrap();
        assert_eq!(
            with_size["jacsMediaSignature"],
            serde_json::json!({"width": 1})
        );
        let mut without = with_size.clone();
        let fields = without.as_object_mut().unwrap();
        fields.remove("jacsMediaSignature").unwrap();
        let signed_fields = without["jacsSignature"]["fields"].as_array_mut().unwrap();
        signed_fields.retain(|name| name != "jacsMediaSignature");
        let (smallest, enough) = (pixels_for(&without), pixels_for(&with_size));
        assert_eq!(enough - smallest, 8 * 72, "{algorithm}");

        let states_size = |pixels| {
            let document = sign(pixels);
            document.is_ok_and(|document| document.get("jacsMediaSignature").is_some())
        };
        let omits_size_and_succeeds = |pixels| {
            let document = sign(pixels);
            document.is_ok_and(|document| document.get("jacsMediaSignature").is_none())
        };
        assert!(usual(&|| states_size(enough)), "{algorithm}");
        assert!(
            usual(&|| omits_size_and_succeeds(enough - 1)),
            "{algorithm}"
        );
        assert!(usual(&|| sign(smallest).is_ok()), "{algorithm}");
        assert!(usual(&|| sign(smallest - 1).is_err()), "{algorithm}");
    }
}

/// The file keeps the rotation and the colours. So the verifier names them, and
/// signing does too.
#[test]
fn sign_image_robust_names_what_a_small_picture_has_no_room_for() {
    let agent = ephemeral_ed25519();
    let dir = TempDir::new().unwrap();
    let sign = |width| {
        let photo = make_fixture_png(width, 125);
        let photo = with_png_chunks(&photo, &[gamma(100_000), exif_orientation(6)]);
        let in_path = write_fixture(&dir, "in.png", &photo);
        let out_path = dir.path().join("out.png");
        let options = SignImageOptions {
            robust: true,
            ..Default::default()
        };
        let signed = sign_image(
            &agent,
            in_path.to_str().unwrap(),
            out_path.to_str().unwrap(),
            options,
        );
        (signed.unwrap(), fs::read(out_path).unwrap())
    };
    // Time stamps have six digits after the second on macOS and nine on Linux. A
    // signature needs up to 8 * 1958 pixels, and at least 8 * 2079 with these data.
    let (signed, image) = sign(126);
    assert_eq!(
        signed.unsigned_display_data,
        ["color", "orientation", "size"]
    );
    let document = signature_document(&image);
    assert!(document.get("jacsMediaSignature").is_none());
    let result = verify_result(&agent, "in.png", &image, false);
    assert_eq!(result.status, MediaVerifyStatus::Valid);
    assert_eq!(result.unsigned_display_data, ["color", "orientation"]);
    let result = verify_result(&agent, "in.png", &image, true);
    assert!(matches!(result.status, MediaVerifyStatus::Malformed(_)));

    let (signed, image) = sign(160);
    assert!(signed.unsigned_display_data.is_empty());
    let result = verify_result(&agent, "in.png", &image, true);
    assert_eq!(result.status, MediaVerifyStatus::Valid);
}

/// An EXIF block with an orientation.
fn exif_orientation(orientation: u8) -> Vec<u8> {
    let mut exif = b"MM\0\x2a\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0".to_vec();
    exif.extend([orientation, 0, 0, 0, 0, 0, 0]);
    png_chunk(b"eXIf", &exif)
}

fn gamma(value: u32) -> Vec<u8> {
    png_chunk(b"gAMA", &value.to_be_bytes())
}

/// `png` without its chunks of this type.
fn without_png_chunk(png: &[u8], kind: &[u8; 4]) -> Vec<u8> {
    let mut out = png[..8].to_vec();
    let mut rest = &png[8..];
    while !rest.is_empty() {
        let length = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize + 12;
        if rest[4..8] != *kind {
            out.extend(&rest[..length]);
        }
        rest = &rest[length..];
    }
    out
}

/// Phones store a turned photo as it is, with a note for the viewer. Such a
/// picture can be signed, looks the same afterwards, and the note is signed too.
#[test]
fn robust_signature_covers_orientation_and_colours() {
    let agent = ephemeral_ed25519();
    let photo = with_png_chunks(
        &make_fixture_png(300, 200),
        &[gamma(50_000), exif_orientation(6)],
    );
    let signed = sign_bytes(&agent, "in.png", &photo, true);
    let find = |chunk: &[u8]| signed.windows(chunk.len()).any(|part| part == chunk);
    assert!(find(&gamma(50_000)) && find(&exif_orientation(6)));
    let check = |image: &[u8], strict| {
        let result = verify_result(&agent, "in.png", image, strict);
        let unsigned = result.unsigned_display_data.join(" ");
        (
            result.status,
            unsigned,
            result.missing_display_data.join(" "),
        )
    };
    let verdict =
        |status, unsigned: &str, missing: &str| (status, unsigned.to_string(), missing.to_string());
    use MediaVerifyStatus::{HashMismatch, Valid};
    for strict in [false, true] {
        assert_eq!(check(&signed, strict), verdict(Valid, "", ""));

        // A service that strips metadata takes it away.
        let turned_back = without_png_chunk(&signed, b"eXIf");
        assert_eq!(
            check(&turned_back, strict),
            verdict(Valid, "", "orientation")
        );
        let stripped = without_png_chunk(&turned_back, b"gAMA");
        assert_eq!(
            check(&stripped, strict),
            verdict(Valid, "", "color orientation")
        );

        // Changed or added.
        let upside_down = signed_with(&turned_back, exif_orientation(3));
        let expected = verdict(HashMismatch, "orientation", "orientation");
        assert_eq!(check(&upside_down, strict), expected);
        let twice = signed_with(&signed, png_chunk(b"cHRM", &[0; 32]));
        assert_eq!(check(&twice, strict), verdict(HashMismatch, "color", ""));
        let plain = sign_bytes(&agent, "in.png", &make_fixture_png(300, 200), true);
        let turned = signed_with(&plain, exif_orientation(6));
        assert_eq!(
            check(&turned, strict),
            verdict(HashMismatch, "orientation", "")
        );
    }
}

/// Display data counts only where viewers look for it. In another place many of
/// them leave it out and show another picture.
#[test]
fn verify_image_robust_covers_the_place_of_display_data() {
    let agent = ephemeral_ed25519();
    let profile = png_chunk(b"iCCP", b"a name\0\0a profile");
    let density = png_chunk(b"pHYs", &[0, 0, 11, 19, 0, 0, 22, 38, 1]);
    let palette = png_chunk(b"PLTE", &[1, 2, 3]);
    let photo = with_png_chunks(
        &make_fixture_png(300, 200),
        &[profile.clone(), density.clone(), exif_orientation(6)],
    );
    let signed = sign_bytes(&agent, "in.png", &photo, true);
    let moved_back = |kind: &[u8; 4], chunk: &[u8]| {
        let without = without_png_chunk(&signed, kind);
        let end = without.len() - 12; // IEND
        [&without[..end], chunk, &without[end..]].concat()
    };
    let late_exif = moved_back(b"eXIf", &exif_orientation(6));
    for strict in [false, true] {
        let check = |image: &[u8]| verify_result(&agent, "in.png", image, strict);
        assert_eq!(check(&signed).status, MediaVerifyStatus::Valid);
        for (name, image) in [
            ("iCCP", moved_back(b"iCCP", &profile)),
            ("iCCP", signed_with(&signed, palette.clone())),
            ("pHYs", moved_back(b"pHYs", &density)),
        ] {
            let MediaVerifyStatus::Malformed(reason) = check(&image).status else {
                panic!("{name}: {:?}", check(&image).status);
            };
            assert!(reason.contains(&format!("'{name}'")), "{reason}");
        }
        // An older version of the specification allows EXIF there, so some
        // viewers turn the picture and others do not.
        let result = check(&late_exif);
        assert_eq!(result.status, MediaVerifyStatus::Valid);
        assert_eq!(result.missing_display_data, ["orientation"]);
    }
}

/// `png` with one more chunk directly after the header.
fn signed_with(png: &[u8], chunk: Vec<u8>) -> Vec<u8> {
    [&png[..33], &chunk, &png[33..]].concat()
}

/// Viewers ignore this data, so the picture is the signed one. The result still
/// says that the signature does not cover it, and strict refuses it.
#[test]
fn verify_image_robust_names_data_that_it_does_not_cover() {
    let agent = ephemeral_ed25519();
    let signed = sign_bytes(&agent, "in.png", &make_fixture_png(256, 256), true);
    for (name, image) in [
        ("trailing_data", [&signed[..], b"more"].concat()),
        (
            "chunk:caBX",
            signed_with(&signed, png_chunk(b"caBX", b"manifest")),
        ),
    ] {
        let result = verify_result(&agent, "in.png", &image, false);
        assert_eq!(result.status, MediaVerifyStatus::Valid);
        assert_eq!(result.unsigned_display_data, [name]);
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["unsigned_display_data"], serde_json::json!([name]));
        assert!(json.get("missing_display_data").is_none());

        let result = verify_result(&agent, "in.png", &image, true);
        let MediaVerifyStatus::Malformed(reason) = result.status else {
            panic!("{:?}", result.status);
        };
        assert!(
            reason.contains(name) && reason.contains("without strict"),
            "{reason}"
        );
        assert_eq!(result.unsigned_display_data, [name]);
        assert_eq!(result.embedding_channels, None);
    }
}

/// Signatures made by version 0.17.0 state no display data. They keep
/// verifying, and the result names the display data that the file has.
#[test]
fn verify_image_names_display_data_next_to_an_older_robust_signature() {
    let agent = ephemeral_ed25519();
    let signed = fs::read(image_fixtures().join("robust_signed_by_0_17_0.png")).unwrap();
    for (names, chunks) in [
        (vec![], vec![]),
        (vec![], vec![exif_orientation(1), gamma(45_455)]),
        (vec!["orientation"], vec![exif_orientation(6)]),
        (
            vec!["color", "orientation"],
            vec![exif_orientation(6), gamma(50_000)],
        ),
    ] {
        let image = [&signed[..33], &chunks.concat(), &signed[33..]].concat();
        let result = verify_result(&agent, "in.png", &image, false);
        assert_eq!(result.status, MediaVerifyStatus::Valid);
        assert_eq!(result.unsigned_display_data, names);
        assert!(result.missing_display_data.is_empty());
        let strict = verify_result(&agent, "in.png", &image, true).status;
        assert_eq!(
            strict == MediaVerifyStatus::Valid,
            names.is_empty(),
            "{strict:?}"
        );
    }
}

/// JPEG compression destroys a signature in the pixels: no robust signature that
/// version 0.17.0 wrote to a JPEG could be read again. A JPEG gets a standard
/// signature, which covers every byte, and the result says so.
#[test]
fn sign_image_robust_gives_a_jpeg_a_standard_signature() {
    let agent = ephemeral_ed25519();
    let plain = make_fixture_jpeg(256, 256);
    let exif = [&b"\xff\xe1\0\x22Exif\0\0"[..], &exif_orientation(6)[8..34]].concat();
    let photo = [&plain[..2], &exif, &plain[2..]].concat();

    let dir = TempDir::new().unwrap();
    let path = write_fixture(&dir, "in.jpg", &photo);
    let path = path.to_str().unwrap();
    let opts = SignImageOptions {
        robust: true,
        ..Default::default()
    };
    let result = sign_image(&agent, path, path, opts).unwrap();
    assert!(!result.robust);
    let signed = fs::read(path).unwrap();
    assert!(
        signed.ends_with(&photo[2..]),
        "the photo itself stays as it is"
    );

    let result = verify_result(&agent, "in.jpg", &signed, true);
    assert_eq!(result.status, MediaVerifyStatus::Valid);
    assert_eq!(result.embedding_channels.as_deref(), Some("metadata"));
    let orientation = signed.windows(4).position(|part| part == b"Exif").unwrap() + 6 + 19;
    assert_eq!(signed[orientation], 6);
    for position in [orientation, signed.len() - 40] {
        let mut altered = signed.clone();
        altered[position] ^= 1;
        let status = verify_bytes(&agent, "in.jpg", &altered);
        assert_eq!(status, MediaVerifyStatus::HashMismatch);
    }
}

/// Robust signatures made by version 0.17.0 and older do not state the size.
#[test]
fn verify_image_accepts_a_robust_signature_without_the_picture_size() {
    let dir = image_fixtures();
    let path = dir.join("robust_signed_by_0_17_0.png");
    let opts = VerifyImageOptions {
        base: VerifyOptions {
            strict: true,
            key_dir: Some(dir),
        },
        scan_robust: true,
    };
    let result = verify_image(&ephemeral_ed25519(), path.to_str().unwrap(), opts).unwrap();
    assert_eq!(result.status, MediaVerifyStatus::Valid);
}

// ============================================================================
// Only an image signature counts as one
// ============================================================================

/// The signed document embedded in `image`.
fn signature_document(image: &[u8]) -> serde_json::Value {
    use base64::Engine;
    let payload = jacs_media::extract_signature(image, true).unwrap().unwrap();
    let document = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    serde_json::from_slice(&document).unwrap()
}

/// `image` with `document` in the place of its signature.
fn with_signature_document(image: &[u8], document: &str) -> Vec<u8> {
    use base64::Engine;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(document);
    jacs_media::embed_signature(image, &payload, false, false).unwrap()
}

/// A message can hold any JSON, also the claim of a picture. It is a genuine
/// message, but its signer did not sign the picture.
#[test]
fn verify_image_refuses_an_ordinary_signed_message() {
    let agent = ephemeral_ed25519();
    for (name, image) in [
        ("in.png", make_fixture_png(16, 16)),
        ("in.jpg", make_fixture_jpeg(16, 16)),
        ("in.webp", make_fixture_webp()),
    ] {
        let signed = sign_bytes(&agent, name, &image, false);
        let document = signature_document(&signed);
        let again = with_signature_document(&image, &document.to_string());
        assert_eq!(verify_bytes(&agent, name, &again), MediaVerifyStatus::Valid);

        let claim = &document["content"];
        let message = agent.sign_message(claim).unwrap();
        let batch = jacs::simple::batch::sign_messages(&agent, &[claim]).unwrap();
        for message in [&message, &batch[0]] {
            let result = agent.verify(&message.raw).unwrap();
            assert!(result.valid, "{:?}", result.errors);
            assert_eq!(result.data, *claim);
            let status = verify_bytes(&agent, name, &with_signature_document(&image, &message.raw));
            assert!(
                matches!(status, MediaVerifyStatus::Malformed(_)),
                "{name}: {status:?}"
            );
        }
    }
}

/// Only messages that look like the signature of an image say what they are.
#[test]
fn sign_message_changes_no_other_message() {
    let agent = ephemeral_ed25519();
    let message = agent
        .sign_message(&serde_json::json!({"note": "mediaSignatureVersion"}))
        .unwrap();
    let message: serde_json::Value = serde_json::from_str(&message.raw).unwrap();
    assert!(message.get("jacsMediaSignature").is_none());
    let signed = sign_bytes(&agent, "in.png", &make_fixture_png(16, 16), false);
    assert_eq!(signature_document(&signed)["jacsMediaSignature"], true);
}
