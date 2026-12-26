//! CLI integration tests for `jacs sign-image`, `jacs verify-image`,
//! `jacs extract-media-signature`. PRD §3.2 / §4.2.
//!
//! Generates fixtures in-process via the `image` crate (PNG + JPEG only;
//! WebP is built byte-by-byte as a minimal RIFF container — same approach
//! as `jacs/tests/image_signature_tests.rs`).

use assert_cmd::Command;
use predicates::prelude::*;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const TEST_PASSWORD: &str = "TestSignImage!2026";

fn cmd() -> Command {
    let mut c = Command::cargo_bin("jacs-compat").expect("jacs binary should exist");
    c.env("JACS_PRIVATE_KEY_PASSWORD", TEST_PASSWORD);
    c
}

fn fresh_tmpdir() -> TempDir {
    TempDir::new().expect("tmpdir")
}

/// Bootstrap a persistent agent in `dir` via `jacs quickstart`. Required for
/// sign + verify across multiple CLI invocations to use the same agent key.
fn bootstrap_agent(dir: &TempDir, algorithm: &str) {
    cmd()
        .current_dir(dir.path())
        .args([
            "quickstart",
            "--algorithm",
            algorithm,
            "--name",
            "test-agent",
            "--domain",
            "localhost",
        ])
        .assert()
        .success();
}

// ============================================================================
// Fixtures
// ============================================================================

fn make_png(width: u32, height: u32) -> Vec<u8> {
    let img = image::RgbaImage::from_pixel(width, height, image::Rgba([32, 64, 128, 255]));
    let mut buf = Vec::new();
    let mut cur = std::io::Cursor::new(&mut buf);
    img.write_to(&mut cur, image::ImageFormat::Png)
        .expect("png encode");
    buf
}

fn make_jpeg(width: u32, height: u32) -> Vec<u8> {
    let img = image::RgbImage::from_pixel(width, height, image::Rgb([200, 150, 100]));
    let mut buf = Vec::new();
    let mut cur = std::io::Cursor::new(&mut buf);
    let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut cur, 95);
    img.write_with_encoder(encoder).expect("jpeg encode");
    buf
}

/// Minimal valid WebP RIFF container — chunk-level only, no decodable
/// pixels. Matches the fixture pattern in jacs/tests/image_signature_tests.rs.
fn make_webp() -> Vec<u8> {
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
    let body = vec![0u8; 4];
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
    std::fs::write(&path, bytes).expect("write fixture");
    path
}

fn signed_size(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

// ============================================================================
// sign-image — formats + flags
// ============================================================================

#[test]
fn sign_image_png_exit_zero() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    let in_path = write_fixture(&dir, "in.png", &make_png(32, 32));
    let out_path = dir.path().join("out.png");

    cmd()
        .current_dir(dir.path())
        .args(["sign-image"])
        .arg(in_path.to_str().unwrap())
        .args(["--out"])
        .arg(out_path.to_str().unwrap())
        .assert()
        .success();
    assert!(out_path.exists(), "signed PNG must be written");
    assert!(signed_size(&out_path) > 0);
}

#[test]
fn sign_image_jpeg_exit_zero() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    let in_path = write_fixture(&dir, "in.jpg", &make_jpeg(32, 32));
    let out_path = dir.path().join("out.jpg");

    cmd()
        .current_dir(dir.path())
        .args(["sign-image"])
        .arg(in_path.to_str().unwrap())
        .args(["--out"])
        .arg(out_path.to_str().unwrap())
        .assert()
        .success();
    assert!(out_path.exists());
}

#[test]
fn sign_image_webp_exit_zero() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    let in_path = write_fixture(&dir, "in.webp", &make_webp());
    let out_path = dir.path().join("out.webp");

    cmd()
        .current_dir(dir.path())
        .args(["sign-image"])
        .arg(in_path.to_str().unwrap())
        .args(["--out"])
        .arg(out_path.to_str().unwrap())
        .assert()
        .success();
    assert!(out_path.exists());
}

#[test]
fn sign_image_never_replaces_the_configured_agent_with_a_temporary_key() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    write_fixture(&dir, "in.png", &make_png(16, 16));

    cmd()
        .current_dir(dir.path())
        .env("JACS_PRIVATE_KEY_PASSWORD", "Wrong-Passw0rd!77")
        .args(["sign-image", "in.png", "--out", "out.png"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("Could not load the agent"));
    assert!(!dir.path().join("out.png").exists());

    std::fs::remove_file(dir.path().join("jacs.config.json")).expect("remove config");
    cmd()
        .current_dir(dir.path())
        .env_remove("JACS_CONFIG")
        .args(["sign-image", "in.png", "--out", "out.png"])
        .assert()
        .success()
        .stderr(predicate::str::contains("temporary key"));
    assert!(dir.path().join("out.png").exists());
}

#[test]
fn verify_image_uses_the_agent_that_jacs_config_names() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    std::fs::rename(
        dir.path().join("jacs.config.json"),
        dir.path().join("reviewer.config.json"),
    )
    .expect("rename config");
    write_fixture(&dir, "in.png", &make_png(16, 16));

    for arguments in [
        &["sign-image", "in.png", "--out", "out.png"][..],
        &["verify-image", "out.png"][..],
    ] {
        cmd()
            .current_dir(dir.path())
            .env("JACS_CONFIG", "./reviewer.config.json")
            .args(arguments)
            .assert()
            .success();
    }
}

#[test]
fn sign_image_robust_flag_round_trip() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    // Robust mode embeds the JACS signed-document JSON via LSB. Capacity is
    // width*height bits (one LSB per pixel in the target channel): 512x512
    // gives 32 KiB, needed because the pq2025 default signature payload is
    // ~10 KiB base64url (256x256 = 8 KiB was enough only for Ed25519).
    let in_path = write_fixture(&dir, "in.png", &make_png(512, 512));
    let out_path = dir.path().join("out.png");

    cmd()
        .current_dir(dir.path())
        .args(["sign-image", "--robust"])
        .arg(in_path.to_str().unwrap())
        .args(["--out"])
        .arg(out_path.to_str().unwrap())
        .assert()
        .success();

    // Robust mode writes LSB-only (no metadata chunk) per Wave 2a handoff —
    // verify must use --robust to find the payload.
    cmd()
        .current_dir(dir.path())
        .args(["verify-image", "--robust"])
        .arg(out_path.to_str().unwrap())
        .assert()
        .success();
}

/// A signed PNG with chunks after its header (8 + 25 bytes).
fn with_png_chunk(png: &[u8], kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut crc = !0u32;
    for &byte in kind.iter().chain(body) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    let length = (body.len() as u32).to_be_bytes();
    [
        &png[..33],
        &length,
        kind,
        body,
        &(!crc).to_be_bytes(),
        &png[33..],
    ]
    .concat()
}

/// Exit code, stdout and stderr of `verify-image --robust`.
fn verify_robust(dir: &TempDir, image: &[u8], options: &[&str]) -> (i32, String, String) {
    let path = write_fixture(dir, "check.png", image);
    let output = cmd()
        .current_dir(dir.path())
        .args(["verify-image", "--robust"])
        .args(options)
        .arg(path)
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

/// Stdout has the answer. What the signature does not cover is on stderr, and in
/// the JSON.
#[test]
fn verify_image_robust_names_display_data() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    let gamma = 50_000u32.to_be_bytes();
    let photo = with_png_chunk(&make_png(512, 512), b"gAMA", &gamma);
    let in_path = write_fixture(&dir, "in.png", &photo);
    let out_path = dir.path().join("out.png");
    cmd()
        .current_dir(dir.path())
        .args(["sign-image", "--robust"])
        .arg(in_path)
        .arg("--out")
        .arg(&out_path)
        .assert()
        .success();
    let signed = std::fs::read(&out_path).unwrap();

    // Too small for a signature that covers the colours and the size.
    let icon = with_png_chunk(&make_png(126, 126), b"gAMA", &gamma);
    let output = cmd()
        .current_dir(dir.path())
        .args(["sign-image", "--robust", "--json"])
        .arg(write_fixture(&dir, "icon.png", &icon))
        .arg("--out")
        .arg(&out_path)
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("without --robust"), "{stderr}");
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        answer["unsigned_display_data"],
        serde_json::json!(["color", "size"])
    );

    let (code, stdout, stderr) = verify_robust(&dir, &signed, &["--json", "--strict"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!stdout.contains("display_data") && !stderr.contains("Note:"));

    let more = with_png_chunk(&signed, b"caBX", b"manifest");
    let (code, stdout, stderr) = verify_robust(&dir, &more, &[]);
    assert_eq!((code, stdout.starts_with("Status:    VALID")), (0, true));
    assert!(
        stderr.contains("chunk:caBX") && stderr.contains("--strict"),
        "{stderr}"
    );
    let (code, stdout, _) = verify_robust(&dir, &more, &["--json"]);
    let answer: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!((code, &answer["status"]), (0, &serde_json::json!("valid")));
    assert_eq!(
        answer["unsigned_display_data"],
        serde_json::json!(["chunk:caBX"])
    );
    assert!(answer.get("missing_display_data").is_none());
    let (code, _, stderr) = verify_robust(&dir, &more, &["--strict"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("chunk:caBX") && stderr.contains("without strict"),
        "{stderr}"
    );

    // The gamma chunk (4 bytes and 12 around them) directly follows the header.
    assert_eq!(&signed[37..41], b"gAMA");
    let stripped = [&signed[..33], &signed[49..]].concat();
    let (code, stdout, stderr) = verify_robust(&dir, &stripped, &["--json", "--strict"]);
    let answer: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(code, 0);
    assert_eq!(answer["missing_display_data"], serde_json::json!(["color"]));
    assert!(stderr.contains("not in the file any more"), "{stderr}");

    let changed = with_png_chunk(&stripped, b"gAMA", &90_000u32.to_be_bytes());
    let (code, stdout, stderr) = verify_robust(&dir, &changed, &["--json"]);
    let answer: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        (code, &answer["status"]),
        (1, &serde_json::json!("hash_mismatch"))
    );
    assert_eq!(
        answer["unsigned_display_data"],
        serde_json::json!(["color"])
    );
    assert!(
        stderr.contains("does not cover") && !stderr.contains("--strict"),
        "{stderr}"
    );
}

/// A JPEG cannot hold a robust signature, and the user has to know.
#[test]
fn sign_image_robust_says_that_a_jpeg_gets_a_standard_signature() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    let in_path = write_fixture(&dir, "in.jpg", &make_jpeg(64, 64));
    let output = cmd()
        .current_dir(dir.path())
        .args(["sign-image", "--robust", "--json"])
        .arg(in_path)
        .args(["--out", "out.jpg"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(answer["robust"], false);
    assert!(String::from_utf8_lossy(&output.stderr).contains("standard signature"));
    cmd()
        .current_dir(dir.path())
        .args(["verify-image", "--strict", "out.jpg"])
        .assert()
        .success();
}

#[test]
fn sign_image_format_override() {
    // --format png on a renamed file (extension doesn't match) still works
    // because the actual magic bytes match the explicit hint.
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    let in_path = write_fixture(&dir, "in.bin", &make_png(32, 32));
    let out_path = dir.path().join("out.png");

    cmd()
        .current_dir(dir.path())
        .args(["sign-image", "--format", "png"])
        .arg(in_path.to_str().unwrap())
        .args(["--out"])
        .arg(out_path.to_str().unwrap())
        .assert()
        .success();
    assert!(out_path.exists());
}

// ============================================================================
// verify-image — strict / permissive
// ============================================================================

#[test]
fn verify_image_permissive_missing_signature_exit_two() {
    let dir = fresh_tmpdir();
    let path = write_fixture(&dir, "unsigned.png", &make_png(32, 32));

    cmd()
        .current_dir(dir.path())
        .args(["verify-image"])
        .arg(path.to_str().unwrap())
        .assert()
        .code(2)
        .stderr(predicate::str::contains("no JACS signature found"));
}

#[test]
fn verify_image_strict_missing_signature_exit_one() {
    let dir = fresh_tmpdir();
    let path = write_fixture(&dir, "unsigned.png", &make_png(32, 32));

    cmd()
        .current_dir(dir.path())
        .args(["verify-image", "--strict"])
        .arg(path.to_str().unwrap())
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no JACS signature found"));
}

#[test]
fn verify_image_strict_valid_exit_zero() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    let in_path = write_fixture(&dir, "in.png", &make_png(32, 32));
    let out_path = dir.path().join("out.png");

    cmd()
        .current_dir(dir.path())
        .args(["sign-image"])
        .arg(in_path.to_str().unwrap())
        .args(["--out"])
        .arg(out_path.to_str().unwrap())
        .assert()
        .success();

    cmd()
        .current_dir(dir.path())
        .args(["verify-image", "--strict"])
        .arg(out_path.to_str().unwrap())
        .assert()
        .success();
}

// ============================================================================
// extract-media-signature — decoded vs raw
// ============================================================================

fn sign_format(dir: &TempDir, fmt: &str) -> PathBuf {
    let in_name = format!("in.{}", fmt);
    let out_name = format!("out.{}", fmt);
    let bytes = match fmt {
        "png" => make_png(32, 32),
        "jpg" | "jpeg" => make_jpeg(32, 32),
        "webp" => make_webp(),
        _ => panic!("unsupported fmt"),
    };
    let in_path = write_fixture(dir, &in_name, &bytes);
    let out_path = dir.path().join(out_name);
    cmd()
        .current_dir(dir.path())
        .args(["sign-image"])
        .arg(in_path.to_str().unwrap())
        .args(["--out"])
        .arg(out_path.to_str().unwrap())
        .assert()
        .success();
    out_path
}

#[test]
fn extract_media_signature_prints_decoded_json_by_default() {
    for fmt in ["png", "jpg", "webp"] {
        let dir = fresh_tmpdir();
        bootstrap_agent(&dir, "ed25519");
        let signed = sign_format(&dir, fmt);
        let output = cmd()
            .current_dir(dir.path())
            .args(["extract-media-signature"])
            .arg(signed.to_str().unwrap())
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        // Default behaviour: decoded JSON. Must parse, must contain
        // mediaSignatureVersion field.
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap_or_else(|e| {
            panic!(
                "extract-media-signature default must emit parseable JSON for {}: {}",
                fmt, e
            )
        });
        let stdout_str = String::from_utf8_lossy(&output);
        assert!(
            stdout_str.contains("mediaSignatureVersion"),
            "decoded JSON must contain mediaSignatureVersion field for {}: got {}",
            fmt,
            stdout_str
        );
        // Sanity: it's an object/structure (not just a number).
        assert!(
            value.is_object() || value.is_array(),
            "JSON must be a structure for {}",
            fmt
        );
    }
}

#[test]
fn extract_media_signature_raw_payload_prints_base64url() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    let signed = sign_format(&dir, "png");
    let output = cmd()
        .current_dir(dir.path())
        .args(["extract-media-signature", "--raw-payload"])
        .arg(signed.to_str().unwrap())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let s = String::from_utf8_lossy(&output);
    assert!(
        s.chars().all(|c| {
            c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '=' || c == '\n' || c == '\r'
        }),
        "raw-payload must contain only base64url chars (and newlines); got {:?}",
        s.chars()
            .filter(|c| !(c.is_ascii_alphanumeric()
                || *c == '-'
                || *c == '_'
                || *c == '='
                || *c == '\n'
                || *c == '\r'))
            .collect::<String>()
    );
    // Confirm it really is base64url (would not parse as JSON).
    assert!(
        serde_json::from_slice::<serde_json::Value>(&output).is_err(),
        "raw payload should NOT be valid JSON"
    );
}

/// REVIEW_005 (3) / R-011: `extract-media-signature --robust` must recover
/// the LSB-embedded payload on a robust-signed image, mirroring the verify
/// surface. Without this the CLI extract verb is silently inconsistent with
/// `verify-image --robust`.
#[test]
fn extract_media_signature_robust_recovers_lsb_payload() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    // Robust mode needs a sufficiently large image — 512x512 (32 KiB LSB
    // capacity) covers the ~10 KiB pq2025 signed-document payload.
    let in_path = write_fixture(&dir, "in.png", &make_png(512, 512));
    let signed_path = dir.path().join("signed.png");

    cmd()
        .current_dir(dir.path())
        .args(["sign-image", "--robust"])
        .arg(in_path.to_str().unwrap())
        .args(["--out"])
        .arg(signed_path.to_str().unwrap())
        .assert()
        .success();

    // Without --robust, extract should NOT find the LSB-only payload.
    let no_robust = cmd()
        .current_dir(dir.path())
        .args(["extract-media-signature"])
        .arg(signed_path.to_str().unwrap())
        .assert()
        .code(2);
    let stdout_no_robust = no_robust.get_output().stdout.clone();
    assert!(
        stdout_no_robust.is_empty(),
        "without --robust, extract must not surface the LSB payload (exit 2). got: {:?}",
        String::from_utf8_lossy(&stdout_no_robust)
    );

    // With --robust, extract MUST recover the LSB-embedded payload.
    let with_robust = cmd()
        .current_dir(dir.path())
        .args(["extract-media-signature", "--robust"])
        .arg(signed_path.to_str().unwrap())
        .assert()
        .success();
    let stdout_with_robust = with_robust.get_output().stdout.clone();
    let s = String::from_utf8_lossy(&stdout_with_robust);
    assert!(
        s.contains("mediaSignatureVersion"),
        "extract --robust must surface a decoded JACS signed-document JSON; got: {s}"
    );
}

#[test]
fn extract_media_signature_no_signature_exit_two_all_formats() {
    for fmt in ["png", "jpg", "webp"] {
        let dir = fresh_tmpdir();
        let bytes = match fmt {
            "png" => make_png(16, 16),
            "jpg" => make_jpeg(16, 16),
            "webp" => make_webp(),
            _ => panic!("unsupported"),
        };
        let path = write_fixture(&dir, &format!("unsigned.{}", fmt), &bytes);
        let assert = cmd()
            .current_dir(dir.path())
            .args(["extract-media-signature"])
            .arg(path.to_str().unwrap())
            .assert()
            .code(2);
        let stdout = assert.get_output().stdout.clone();
        assert!(
            stdout.is_empty(),
            "stdout must be empty when no signature ({}); got {:?}",
            fmt,
            String::from_utf8_lossy(&stdout)
        );
    }
}

// ============================================================================
// PRD §4.2.2 refuse-overwrite
// ============================================================================

#[test]
fn sign_image_refuse_overwrite_errors_on_signed_input() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    let in_path = write_fixture(&dir, "foo.png", &make_png(32, 32));
    let signed_path = dir.path().join("foo.signed.png");

    cmd()
        .current_dir(dir.path())
        .args(["sign-image"])
        .arg(in_path.to_str().unwrap())
        .args(["--out"])
        .arg(signed_path.to_str().unwrap())
        .assert()
        .success();

    // Re-sign the already-signed file with --refuse-overwrite. Must error.
    let signed2_path = dir.path().join("foo.signed2.png");
    cmd()
        .current_dir(dir.path())
        .args(["sign-image", "--refuse-overwrite"])
        .arg(signed_path.to_str().unwrap())
        .args(["--out"])
        .arg(signed2_path.to_str().unwrap())
        .assert()
        .failure()
        .stderr(predicate::str::contains("already carries a JACS signature"));
}

#[test]
fn sign_image_default_overwrites_existing_signature() {
    let dir = fresh_tmpdir();
    bootstrap_agent(&dir, "ed25519");
    let in_path = write_fixture(&dir, "foo1.png", &make_png(32, 32));
    let signed_path = dir.path().join("signed.png");

    cmd()
        .current_dir(dir.path())
        .args(["sign-image"])
        .arg(in_path.to_str().unwrap())
        .args(["--out"])
        .arg(signed_path.to_str().unwrap())
        .assert()
        .success();

    // Default sign-image (no --refuse-overwrite) replaces the signature.
    // Re-sign signed.png in place.
    cmd()
        .current_dir(dir.path())
        .args(["sign-image"])
        .arg(signed_path.to_str().unwrap())
        .args(["--out"])
        .arg(signed_path.to_str().unwrap())
        .assert()
        .success();

    // Verify still works (one signer, just the latest).
    cmd()
        .current_dir(dir.path())
        .args(["verify-image"])
        .arg(signed_path.to_str().unwrap())
        .assert()
        .success();
}
