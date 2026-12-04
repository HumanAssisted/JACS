//! Task 001 — Lock characterization fixtures for Ed25519 + pq2025 + envelopes.
//!
//! These fixtures are the cross-compat oracle for the jacs-core extraction
//! (Tasks 005-014). Every byte written here must remain readable, byte-exact,
//! after the protocol layer is moved to jacs-core. See `JACS_WASM_PRD.md` §4.5,
//! §5.2 and `JACS_WASM_PRD_TASKS/JACS_WASM_TASK_001.md`.
//!
//! ## Fixture set
//!
//! Under `jacs/tests/fixtures/wasm_compat/`:
//! - `ed25519.public.bin` — raw 32-byte Ed25519 public key.
//! - `ed25519.signed.json` — `{ "canonical": "...", "signature_b64": "..." }`.
//!   The signature is over the JCS-canonical bytes of the embedded payload —
//!   Ed25519 is deterministic, so this byte-locks the wire format.
//! - `pq2025.public.bin` — `fips204::ml_dsa_87` public key bytes.
//! - `pq2025.signed.json` — `{ "canonical": "...", "signature_b64": "..." }`.
//!   Verify-only oracle (pq2025 is randomized, no signature byte-lock).
//! - `argon2id.encrypted.json` — current V2 JSON envelope (Argon2id KDF +
//!   AES-256-GCM) wrapping the historical disposable Ed25519 key. Produced by the current
//!   native writer (`encrypt_private_key_with_password`).
//! - `pbkdf2.encrypted.bin` — synthesized legacy raw-binary envelope
//!   (`salt || nonce || ciphertext`, PBKDF2-HMAC-SHA256 @ 100k iterations)
//!   wrapping the historical disposable Ed25519 key. The current writer no longer emits this
//!   format; the fixture exercises the legacy reader path.
//! - `canonical_inputs.json` / `canonical_outputs.json` — 10 sample payloads
//!   and their JCS-canonical bytes.
//! - `agreement.json` — minimal two-party signed agreement (synthetic).
//! - `agreement.signers.json` — `[{ "id": "...", "public_key_b64": "...",
//!   "algorithm": "ed25519" }, ...]`.
//!
//! ## Fixture password
//!
//! All encrypted envelopes use the fixed password `Test#Password!2026`.
//! These are public, disposable interoperability vectors inherited from
//! commit 992953e; never use them as identities. Raw private-key files are not
//! retained. Signing tests generate fresh in-memory keys; decrypt tests derive
//! and compare the preserved public-key oracle.
//!
//! ## Regenerating
//!
//! ```bash
//! UPDATE_WASM_COMPAT_FIXTURES=1 cargo test -p jacs \
//!     --test wasm_compat_fixtures \
//!     -- --nocapture --include-ignored regenerate_wasm_compat_fixtures
//! ```
//!
//! Ed25519, canonical JSON, PBKDF2-HMAC-SHA256, and Argon2id are deterministic
//! given fixed inputs (PBKDF2 and Argon2id need a fixed salt + IV; Ed25519
//! sign is fully deterministic; canonicalization is deterministic). pq2025 +
//! Argon2id production writer use entropy from the OS RNG, so re-running the
//! generator produces different bytes — only the verification semantics are
//! locked, not the exact bytes. The regenerator commits new bytes only when
//! the user explicitly opts in.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use jacs::crypt::aes_encrypt::{
    decrypt_private_key_secure_with_password, encrypt_private_key_with_password,
};
use jacs::crypt::{composite, pq2025, ringwrapper};
use jacs::protocol::canonicalize_json;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::OnceLock;

const FIXTURE_PASSWORD: &str = "Test#Password!2026";

fn fixtures_dir() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("wasm_compat")
    })
}

fn fixture_path(name: &str) -> PathBuf {
    fixtures_dir().join(name)
}

fn read_fixture(name: &str) -> Vec<u8> {
    let path = fixture_path(name);
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "wasm_compat fixture '{}' missing or unreadable ({}). \
             Regenerate with UPDATE_WASM_COMPAT_FIXTURES=1 \
             cargo test -p jacs --test wasm_compat_fixtures \
             -- --nocapture --include-ignored regenerate_wasm_compat_fixtures.",
            path.display(),
            e
        )
    })
}

fn read_fixture_json(name: &str) -> Value {
    serde_json::from_slice(&read_fixture(name)).expect("fixture not valid JSON")
}

/// 10 canonical-payload sample inputs.
///
/// Names mirror `binding-core/tests/fixtures/parity_inputs.json` where the
/// shape applies (simple_message, nested_message, empty_object, string_value,
/// numeric_value, boolean_value, null_value, unicode_ascii_safe). The
/// remaining two cover an empty array and a unicode-with-symbols case so the
/// canonical bytes lock these edge cases too.
fn canonical_input_specs() -> Vec<(&'static str, Value)> {
    vec![
        ("simple_message", json!({"action": "test", "value": 42})),
        (
            "nested_message",
            json!({"user": {"name": "Alice", "role": "admin"}, "items": [1, 2, 3]}),
        ),
        ("empty_object", json!({})),
        ("empty_array", json!([])),
        ("string_value", json!("hello world")),
        ("numeric_value", json!(12345)),
        ("boolean_value", json!(true)),
        ("null_value", Value::Null),
        (
            "unicode_ascii_safe",
            json!({"greeting": "hello", "code": "ABC-123"}),
        ),
        (
            "unicode_symbols",
            json!({"emoji": "πŸ”", "currency": "€", "math": "ℝ ⊂ β„‚"}),
        ),
    ]
}

// ============================================================================
// Tests (run unconditionally)
// ============================================================================

/// Keep the original public verification oracle independent of runtime signing.
#[test]
fn ed25519_fixture_verify_and_runtime_sign_roundtrip() {
    let public_key = read_fixture("ed25519.public.bin");
    let signed = read_fixture_json("ed25519.signed.json");
    let canonical = signed["canonical"].as_str().expect("canonical string");
    let expected = signed["signature_b64"].as_str().expect("signature_b64");
    ringwrapper::verify_string(public_key, canonical, expected).expect("fixed oracle verifies");

    let (private, public) = ringwrapper::generate_keys().expect("fresh key");
    let private = zeroize::Zeroizing::new(private);
    let first = ringwrapper::sign_string(private.to_vec(), &canonical.to_string()).expect("sign");
    let second = ringwrapper::sign_string(private.to_vec(), &canonical.to_string()).expect("sign");
    assert_eq!(first, second, "Ed25519 remains deterministic");
    ringwrapper::verify_string(public, canonical, &first).expect("runtime signature verifies");
}

fn assert_fixture_public_key(private: &[u8]) {
    use jacs_core::sign::{DetachedSigner, Ed25519DalekSigner};
    let signer = Ed25519DalekSigner::from_pkcs8(private).expect("decoded Ed25519 key");
    assert_eq!(signer.public_key(), read_fixture("ed25519.public.bin"));
}

#[test]
fn pq2025_fixture_verify_only() {
    let public_key = read_fixture("pq2025.public.bin");
    let signed: Value = read_fixture_json("pq2025.signed.json");
    let canonical = signed["canonical"].as_str().expect("canonical string");
    let sig_b64 = signed["signature_b64"].as_str().expect("signature_b64");

    pq2025::verify_string(public_key, canonical, sig_b64).expect("pq2025 verify_string");
}

#[test]
fn composite_fixture_verify_and_runtime_sign_roundtrip() {
    let public_key = read_fixture("mldsa87-ecdsa-p384-sha512.public.bin");
    assert_eq!(
        public_key.len(),
        jacs_core::composite::COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE
    );
    let public_pem = String::from_utf8(read_fixture("mldsa87-ecdsa-p384-sha512.public.pem"))
        .expect("utf8 SPKI PEM");
    let parsed_pem = pem::parse(&public_pem).expect("parse RFC 10073 SPKI PEM");
    assert_eq!(parsed_pem.tag(), "PUBLIC KEY");
    let parsed_pk =
        jacs_core::composite::CompositeMldsa87P384Signer::decode_spki_der(parsed_pem.contents())
            .expect("decode RFC 10073 SPKI DER");
    assert_eq!(parsed_pk.as_slice(), public_key.as_slice());

    let signed: Value = read_fixture_json("mldsa87-ecdsa-p384-sha512.signed.json");
    let canonical = signed["canonical"].as_str().expect("canonical string");
    let sig_b64 = signed["signature_b64"].as_str().expect("signature_b64");
    composite::verify_string(public_key.clone(), canonical, sig_b64)
        .expect("composite detached signature oracle verifies");

    let doc_raw = String::from_utf8(read_fixture("mldsa87-ecdsa-p384-sha512.document.json"))
        .expect("utf8 signed document");
    let verifier = jacs::verification::NonSigningVerifier::new().expect("verifier");
    let report = verifier
        .verify_with_key(&doc_raw, &public_key, "mldsa87-ecdsa-p384-sha512", None)
        .expect("native verifier verifies stored composite document");
    assert!(
        report.integrity_valid,
        "stored composite document must verify: {:?}",
        report.errors
    );

    let (fresh_sk, fresh_pk) = composite::generate_keys_zeroizing().expect("fresh composite key");
    let fresh_sig =
        B64.encode(composite::sign_bytes(&fresh_sk, canonical.as_bytes()).expect("sign"));
    composite::verify_string(fresh_pk, canonical, &fresh_sig).expect("fresh verify");
}

#[test]
fn composite_argon2id_v2_envelope_fixture_decrypts_and_matches_public_key() {
    use jacs_core::composite::CompositeMldsa87P384Signer;
    use jacs_core::sign::DetachedSigner;

    let envelope = read_fixture("mldsa87-ecdsa-p384-sha512.argon2id.encrypted.json");
    let decrypted = decrypt_private_key_secure_with_password(&envelope, FIXTURE_PASSWORD)
        .expect("decrypt composite v2 envelope");
    let signer = CompositeMldsa87P384Signer::from_private_bytes(decrypted.as_slice())
        .expect("parse decrypted 96-byte composite private key");
    assert_eq!(
        signer.public_key(),
        read_fixture("mldsa87-ecdsa-p384-sha512.public.bin").as_slice()
    );
}

#[test]
fn composite_stored_keys_fixture_decrypts_and_matches_public_key() {
    use jacs_core::composite::CompositeMldsa87P384Signer;
    use jacs_core::sign::DetachedSigner;

    let keys_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("keys");
    let enc = std::fs::read(keys_dir.join("jacs.private.composite.pem.enc"))
        .expect("read encrypted composite key fixture");
    let raw_pk = std::fs::read(keys_dir.join("jacs.public.composite.pub"))
        .expect("read raw composite public key fixture");
    let pem_pk = std::fs::read_to_string(keys_dir.join("test-composite-public.pem"))
        .expect("read SPKI PEM composite public key fixture");

    let decrypted = decrypt_private_key_secure_with_password(&enc, "testpassword")
        .expect("decrypt stored keys/jacs.private.composite.pem.enc");
    let signer = CompositeMldsa87P384Signer::from_private_bytes(decrypted.as_slice())
        .expect("parse stored composite private key");
    assert_eq!(signer.public_key(), raw_pk.as_slice());
    let parsed_pem = pem::parse(&pem_pk).expect("parse pem");
    assert_eq!(parsed_pem.tag(), "PUBLIC KEY");
    let decoded_pem = CompositeMldsa87P384Signer::decode_spki_der(parsed_pem.contents())
        .expect("decode spki der");
    assert_eq!(decoded_pem.as_slice(), raw_pk.as_slice());
}

#[test]
fn argon2id_v2_envelope_fixture_decrypts() {
    let envelope = read_fixture("argon2id.encrypted.json");
    let decrypted =
        decrypt_private_key_secure_with_password(&envelope, FIXTURE_PASSWORD).expect("decrypt v2");
    assert_fixture_public_key(decrypted.as_slice());
}

#[test]
fn pbkdf2_legacy_envelope_fixture_decrypts() {
    let envelope = read_fixture("pbkdf2.encrypted.bin");
    let decrypted = decrypt_private_key_secure_with_password(&envelope, FIXTURE_PASSWORD)
        .expect("decrypt legacy");
    assert_fixture_public_key(decrypted.as_slice());
}

/// The newly updated native RustCrypto crates must read the retained envelope,
/// independently of the portable core's envelope reader.
#[test]
fn updated_argon2_aes_read_retained_v2_envelope() {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
    use argon2::{Algorithm, Argon2, Params, Version};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let envelope = read_fixture_json("argon2id.encrypted.json");
    let decode = |field: &str| {
        URL_SAFE_NO_PAD
            .decode(envelope[field].as_str().unwrap())
            .unwrap()
    };
    let salt = decode("salt");
    let nonce: [u8; 12] = decode("nonce").try_into().unwrap();
    let ciphertext = decode("ciphertext");
    let kdf = &envelope["kdf"];
    let params = Params::new(
        kdf["m_cost_kib"].as_u64().unwrap() as u32,
        kdf["t_cost"].as_u64().unwrap() as u32,
        kdf["p_cost"].as_u64().unwrap() as u32,
        Some(32),
    )
    .unwrap();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(FIXTURE_PASSWORD.as_bytes(), &salt, &mut *key)
        .unwrap();
    let cipher = Aes256Gcm::new_from_slice(&*key).unwrap();
    let plaintext = zeroize::Zeroizing::new(
        cipher
            .decrypt(&Nonce::from(nonce), ciphertext.as_slice())
            .unwrap(),
    );
    assert_fixture_public_key(&plaintext);
    let portable = decrypt_private_key_secure_with_password(
        &read_fixture("argon2id.encrypted.json"),
        FIXTURE_PASSWORD,
    )
    .unwrap();
    assert_eq!(plaintext.as_slice(), portable.as_slice());
    let mut damaged = ciphertext;
    damaged[0] ^= 1;
    assert!(
        cipher
            .decrypt(&Nonce::from(nonce), damaged.as_slice())
            .is_err()
    );
}

#[test]
fn updated_pbkdf2_sha2_aes_read_retained_legacy_envelope() {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
    use pbkdf2::pbkdf2_hmac;
    use sha2::Sha256;

    let envelope = read_fixture("pbkdf2.encrypted.bin");
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(
        FIXTURE_PASSWORD.as_bytes(),
        &envelope[..16],
        100_000,
        &mut *key,
    );
    let nonce: [u8; 12] = envelope[16..28].try_into().unwrap();
    let cipher = Aes256Gcm::new_from_slice(&*key).unwrap();
    let plaintext = zeroize::Zeroizing::new(
        cipher
            .decrypt(&Nonce::from(nonce), &envelope[28..])
            .unwrap(),
    );
    assert_fixture_public_key(&plaintext);
    let portable = decrypt_private_key_secure_with_password(&envelope, FIXTURE_PASSWORD).unwrap();
    assert_eq!(plaintext.as_slice(), portable.as_slice());
}

/// RFC 5869 test case 1 locks HKDF-SHA256 bytes across the digest upgrade.
#[test]
fn updated_hkdf_sha256_matches_rfc5869_vector() {
    let salt = hex::decode("000102030405060708090a0b0c").unwrap();
    let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
    let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &[0x0b; 22]);
    let mut output = [0u8; 42];
    hkdf.expand(&info, &mut output).unwrap();
    assert_eq!(
        hex::encode(output),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
}

#[test]
fn canonical_payload_goldens_match() {
    let inputs: Value = read_fixture_json("canonical_inputs.json");
    let outputs: Value = read_fixture_json("canonical_outputs.json");
    let inputs_arr = inputs.as_array().expect("inputs is array");
    let outputs_obj = outputs.as_object().expect("outputs is object map");
    assert_eq!(
        inputs_arr.len(),
        outputs_obj.len(),
        "canonical inputs/outputs length mismatch"
    );

    for entry in inputs_arr {
        let name = entry["name"].as_str().expect("name");
        let data = &entry["data"];
        let expected = outputs_obj
            .get(name)
            .unwrap_or_else(|| panic!("canonical output missing for '{name}'"))
            .as_str()
            .expect("output is string");
        let produced = canonicalize_json(data);
        assert_eq!(produced, expected, "canonical drift for '{name}'");
    }
}

#[test]
fn multi_party_agreement_fixture_verifies() {
    let agreement: Value = read_fixture_json("agreement.json");
    let signers: Value = read_fixture_json("agreement.signers.json");
    let signers_arr = signers.as_array().expect("signers is array");
    assert!(
        signers_arr.len() >= 2,
        "agreement fixture must have at least two signers"
    );

    let canonical_payload = agreement["canonical_payload"]
        .as_str()
        .expect("canonical_payload");
    let signatures = agreement["signatures"]
        .as_array()
        .expect("signatures is array");
    assert_eq!(
        signatures.len(),
        signers_arr.len(),
        "signers/signatures cardinality mismatch"
    );

    for entry in signatures {
        let signer_id = entry["signer_id"].as_str().expect("signer_id");
        let sig_b64 = entry["signature_b64"].as_str().expect("signature_b64");
        let signer = signers_arr
            .iter()
            .find(|s| s["id"].as_str() == Some(signer_id))
            .unwrap_or_else(|| panic!("no signer entry for id {signer_id}"));
        let public_key_b64 = signer["public_key_b64"]
            .as_str()
            .expect("signer public_key_b64");
        let public_key = B64.decode(public_key_b64).expect("base64 public key");
        ringwrapper::verify_string(public_key, canonical_payload, sig_b64)
            .unwrap_or_else(|e| panic!("signer {signer_id} verify failed: {e}"));
    }
}

// ============================================================================
// Regenerator (gated)
// ============================================================================

/// Regenerate every fixture under `jacs/tests/fixtures/wasm_compat/`.
///
/// Gated on the `UPDATE_WASM_COMPAT_FIXTURES` env var. Marked `#[ignore]` so
/// it does not run during normal `cargo test` invocations.
///
/// ```bash
/// UPDATE_WASM_COMPAT_FIXTURES=1 cargo test -p jacs \
///     --test wasm_compat_fixtures \
///     -- --nocapture --include-ignored regenerate_wasm_compat_fixtures
/// ```
#[test]
#[ignore = "regenerator — gated on UPDATE_WASM_COMPAT_FIXTURES"]
fn regenerate_wasm_compat_fixtures() {
    if std::env::var_os("UPDATE_WASM_COMPAT_FIXTURES").is_none() {
        panic!(
            "Refusing to overwrite fixtures without UPDATE_WASM_COMPAT_FIXTURES=1. \
             Run `UPDATE_WASM_COMPAT_FIXTURES=1 cargo test -p jacs \
             --test wasm_compat_fixtures -- --include-ignored \
             regenerate_wasm_compat_fixtures`."
        );
    }
    regen::regenerate_all();
}

// ============================================================================
// Regenerator internals — module so the unit tests above stay focused.
// ============================================================================

mod regen {
    use super::*;
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
    use pbkdf2::pbkdf2_hmac;
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use sha2::Sha256;

    const FIXTURE_PBKDF2_ITERATIONS: u32 = 100_000;
    const PBKDF2_SALT_SIZE: usize = 16;
    const AES_GCM_NONCE_SIZE: usize = 12;
    const AES_256_KEY_SIZE: usize = 32;

    pub fn regenerate_all() {
        let dir = super::fixtures_dir();
        std::fs::create_dir_all(dir).expect("mkdir wasm_compat");

        let pkcs8 = write_ed25519_fixtures();
        write_pq2025_fixtures();
        write_canonical_fixtures();
        // Only public vectors and encrypted test envelopes are written.
        // The fresh private key remains in memory and is zeroized on return.
        write_argon2id_envelope(&pkcs8);
        write_pbkdf2_envelope(&pkcs8);
        write_agreement_fixtures();
    }

    fn write_json(path: std::path::PathBuf, value: &Value) {
        let mut bytes = serde_json::to_vec_pretty(value).expect("json serialize");
        bytes.push(b'\n');
        std::fs::write(&path, bytes)
            .unwrap_or_else(|e| panic!("write {} failed: {}", path.display(), e));
    }

    fn write_ed25519_fixtures() -> zeroize::Zeroizing<Vec<u8>> {
        // We generate a fresh keypair via ring, then sign the canonical bytes
        // of a fixed payload. Re-running flips the bytes (random keygen) but
        // the test suite only requires byte-equality at *verify* time against
        // whatever was committed.
        let (pkcs8, public) = ringwrapper::generate_keys().expect("ringwrapper generate");
        let pkcs8 = zeroize::Zeroizing::new(pkcs8);
        let payload = json!({"fixture": "wasm_compat::ed25519", "ts": "2026-05-16"});
        let canonical = canonicalize_json(&payload);
        let sig_b64 = ringwrapper::sign_string(pkcs8.to_vec(), &canonical).expect("sign");

        std::fs::write(super::fixture_path("ed25519.public.bin"), &public).expect("write public");
        let signed = json!({
            "canonical": canonical,
            "signature_b64": sig_b64,
            "payload": payload,
        });
        write_json(super::fixture_path("ed25519.signed.json"), &signed);
        pkcs8
    }

    fn write_pq2025_fixtures() {
        let (private_key, public_key) = pq2025::generate_keys().expect("pq2025 generate");
        let payload = json!({"fixture": "wasm_compat::pq2025", "ts": "2026-05-16"});
        let canonical = canonicalize_json(&payload);
        let sig_b64 = pq2025::sign_string(private_key.clone(), &canonical).expect("pq2025 sign");

        std::fs::write(super::fixture_path("pq2025.public.bin"), &public_key)
            .expect("write pq public");
        let signed = json!({
            "canonical": canonical,
            "signature_b64": sig_b64,
            "payload": payload,
        });
        write_json(super::fixture_path("pq2025.signed.json"), &signed);
    }

    fn write_canonical_fixtures() {
        let specs = canonical_input_specs();
        let inputs: Vec<_> = specs
            .iter()
            .map(|(name, data)| json!({"name": name, "data": data}))
            .collect();
        let mut outputs = serde_json::Map::new();
        for (name, data) in &specs {
            outputs.insert((*name).to_string(), Value::String(canonicalize_json(data)));
        }
        write_json(
            super::fixture_path("canonical_inputs.json"),
            &Value::Array(inputs),
        );
        write_json(
            super::fixture_path("canonical_outputs.json"),
            &Value::Object(outputs),
        );
    }

    fn write_argon2id_envelope(pkcs8: &[u8]) {
        let envelope = encrypt_private_key_with_password(pkcs8, FIXTURE_PASSWORD)
            .expect("encrypt v2 envelope");
        std::fs::write(super::fixture_path("argon2id.encrypted.json"), envelope)
            .expect("write argon2id envelope");
    }

    /// Build a legacy `salt || nonce || ciphertext` envelope using
    /// PBKDF2-HMAC-SHA256 @ 100k iterations (the deprecated reader path).
    ///
    /// The current production writer emits V2 JSON / Argon2id; this generator
    /// reaches under the API so the fixture exercises the legacy reader path
    /// that jacs-core::envelope must continue to support.
    fn write_pbkdf2_envelope(pkcs8: &[u8]) {
        // Seeded RNG so re-running the generator twice in the same checkout
        // produces the same envelope bytes for this single fixture (Argon2id
        // and pq2025 still rotate — those use OS entropy by design).
        // Deterministic seed so re-running the regenerator twice yields the
        // same envelope bytes for this single fixture. Random-looking hex,
        // committed once and never rotated.
        let mut rng = StdRng::seed_from_u64(0xAC5_BA5E_5EED_F1FE_u64);
        let mut salt = [0u8; PBKDF2_SALT_SIZE];
        rng.fill_bytes(&mut salt);
        let mut nonce_bytes = [0u8; AES_GCM_NONCE_SIZE];
        rng.fill_bytes(&mut nonce_bytes);

        let mut key = [0u8; AES_256_KEY_SIZE];
        pbkdf2_hmac::<Sha256>(
            FIXTURE_PASSWORD.as_bytes(),
            &salt,
            FIXTURE_PBKDF2_ITERATIONS,
            &mut key,
        );
        let cipher = Aes256Gcm::new_from_slice(&key).expect("aes key");
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher.encrypt(&nonce, pkcs8).expect("aes encrypt");

        let mut envelope = Vec::with_capacity(salt.len() + nonce_bytes.len() + ciphertext.len());
        envelope.extend_from_slice(&salt);
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&ciphertext);
        std::fs::write(super::fixture_path("pbkdf2.encrypted.bin"), envelope)
            .expect("write pbkdf2 envelope");
    }

    /// Synthetic two-party signed agreement. Each "signer" is a fresh Ed25519
    /// keypair; both sign the canonical bytes of the same agreement payload.
    /// This avoids the optional `agreements` feature flag while still locking
    /// the multi-party verification semantics. See `jacs::agreements` for the
    /// production multi-party flow.
    fn write_agreement_fixtures() {
        let payload = json!({
            "fixture": "wasm_compat::agreement",
            "subject": "Approve the wasm port",
            "agents": ["agent-alpha", "agent-beta"],
            "context": "Two-party agreement fixture for jacs-core::agreements cross-compat.",
        });
        let canonical_payload = canonicalize_json(&payload);

        let signers_meta = ["agent-alpha", "agent-beta"];
        let mut signers = Vec::with_capacity(signers_meta.len());
        let mut signatures = Vec::with_capacity(signers_meta.len());
        for id in signers_meta {
            let (pkcs8, public_key) =
                ringwrapper::generate_keys().expect("ringwrapper generate (agreement)");
            let sig_b64 = ringwrapper::sign_string(pkcs8, &canonical_payload).expect("sign");
            signers.push(json!({
                "id": id,
                "public_key_b64": B64.encode(&public_key),
                "algorithm": "ed25519",
            }));
            signatures.push(json!({
                "signer_id": id,
                "signature_b64": sig_b64,
            }));
        }
        let agreement = json!({
            "payload": payload,
            "canonical_payload": canonical_payload,
            "signatures": signatures,
        });
        write_json(super::fixture_path("agreement.json"), &agreement);
        write_json(
            super::fixture_path("agreement.signers.json"),
            &Value::Array(signers),
        );
    }

    /// Additively generate the RFC 10073 composite (`mldsa87-ecdsa-p384-sha512`)
    /// compatibility fixtures, stored encrypted test keys, and CLI public
    /// verification fixture without disturbing historical Ed25519/pq2025 files.
    #[test]
    #[ignore]
    fn generate_composite_compat_and_key_fixtures() {
        use jacs_core::composite::CompositeMldsa87P384Signer;
        use jacs_core::sign::{DetachedSigner, SigningAlgorithm};

        assert_eq!(
            std::env::var("UPDATE_WASM_COMPAT_FIXTURES").ok().as_deref(),
            Some("1"),
            "Refusing to regenerate composite fixtures without UPDATE_WASM_COMPAT_FIXTURES=1."
        );

        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..");
        let portable_wasm_compat = repo_root
            .join("tests")
            .join("fixtures")
            .join("native_compat")
            .join("wasm_compat");
        let native_wasm_compat = super::fixtures_dir().clone();
        let native_keys = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("keys");
        let cli_fixtures = repo_root.join("jacs-cli").join("tests").join("fixtures");

        // 1. Disposable composite identity for wasm_compat + portable tests.
        let agent = jacs_core::CoreAgent::ephemeral(SigningAlgorithm::CompositeMldsa87P384)
            .expect("ephemeral composite CoreAgent");
        let raw_pk = agent.public_key().to_vec();
        let spki_pem = agent.public_key_pem().expect("composite SPKI PEM");
        let exported = agent
            .export_encrypted_material(super::FIXTURE_PASSWORD)
            .expect("export encrypted composite agent");
        let private_envelope_bytes = exported.encrypted_private_key;

        let payload =
            json!({"fixture": "wasm_compat::mldsa87-ecdsa-p384-sha512", "ts": "2026-12-03"});
        let canonical = canonicalize_json(&payload);
        let raw_sig = agent
            .sign_raw_bytes(canonical.as_bytes())
            .expect("sign canonical");
        let signed_detached = json!({
            "payload": payload,
            "canonical": canonical,
            "signature_b64": B64.encode(&raw_sig),
        });

        let signed_doc = agent
            .sign_document(&json!({
                "purpose": "jacs.rfc10073-composite.cross-language-fixture.v1",
                "algorithm": "mldsa87-ecdsa-p384-sha512",
                "test_only": true,
            }))
            .expect("sign composite JACS document");

        for dir in [&native_wasm_compat, &portable_wasm_compat] {
            std::fs::create_dir_all(dir).expect("mkdir wasm_compat");
            std::fs::write(dir.join("mldsa87-ecdsa-p384-sha512.public.bin"), &raw_pk)
                .expect("write composite public.bin");
            std::fs::write(
                dir.join("mldsa87-ecdsa-p384-sha512.public.pem"),
                spki_pem.as_bytes(),
            )
            .expect("write composite public.pem");
            write_json(
                dir.join("mldsa87-ecdsa-p384-sha512.signed.json"),
                &signed_detached,
            );
            write_json(
                dir.join("mldsa87-ecdsa-p384-sha512.document.json"),
                &signed_doc,
            );
            std::fs::write(
                dir.join("mldsa87-ecdsa-p384-sha512.argon2id.encrypted.json"),
                &private_envelope_bytes,
            )
            .expect("write composite argon2id envelope");
        }

        // 2. Stored encrypted test key fixture under archive/native/jacs/tests/fixtures/keys/.
        let (keys_sk, keys_pk) =
            composite::generate_keys_zeroizing().expect("generate composite fixture key");
        let keys_signer =
            CompositeMldsa87P384Signer::from_private_bytes(&keys_sk).expect("parse composite sk");
        assert_eq!(keys_signer.public_key(), keys_pk.as_slice());
        let keys_pem = jacs::crypt::normalize_public_key_pem(&keys_pk);
        let keys_enc = encrypt_private_key_with_password(&keys_sk, "testpassword")
            .expect("encrypt composite key with testpassword");
        std::fs::write(
            native_keys.join("jacs.private.composite.pem.enc"),
            &keys_enc,
        )
        .expect("write jacs.private.composite.pem.enc");
        std::fs::write(native_keys.join("jacs.public.composite.pub"), &keys_pk)
            .expect("write jacs.public.composite.pub");
        std::fs::write(
            native_keys.join("test-composite-public.pem"),
            keys_pem.as_bytes(),
        )
        .expect("write test-composite-public.pem");

        // 3. CLI public verification fixture matching pq_public_verification.json.
        let cli_fixture = json!({
            "public_identity": {
                "agent_id": exported.agent["jacsId"].as_str().expect("jacsId"),
                "agent_version": exported.agent["jacsVersion"].as_str().expect("jacsVersion"),
                "algorithm": "mldsa87-ecdsa-p384-sha512",
                "public_key": B64.encode(&raw_pk),
            },
            "signed_document": signed_doc,
        });
        write_json(
            cli_fixtures.join("composite_public_verification.json"),
            &cli_fixture,
        );
    }
}
