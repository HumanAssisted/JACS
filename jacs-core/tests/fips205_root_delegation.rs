//! Copious TDD test suite for FIPS 205 (SLH-DSA) DNSSEC-sized cold identity
//! roots and self-signing CA operational key delegation.
//!
//! Architecture verified here:
//! - Cold identity root (`IdentityProfileMode::Separated`): FIPS 205 SLH-DSA
//!   (`slh-dsa-sha2-128s` 32B pubkey or `slh-dsa-sha2-256s` 64B pubkey) — zero
//!   structured-lattice assumption, raw public key fits directly inside a single
//!   255-octet RFC 1035 DNSSEC TXT record.
//! - Operational keys delegated by root-signed `IdentityManifest`:
//!   - `pq2025` (ML-DSA-87) for fast everyday JACS documents and HTTP request auth
//!   - `ed25519` for W3C DID / A2A / DNSSEC interoperability
//!   - `es256` strictly confined to compatibility exports (`agreement-vc`, etc.)
//! - Everyday user UX stays identical because SLH-DSA signs only rare lifecycle
//!   control-plane events (`Genesis`, `AuthorizeOperationalKey`, `RotateOperationalKey`,
//!   `RevokeOperationalKey`, `CompromiseRecovery`), never hot HTTP headers.

use jacs_core::dns_pubkey::{
    DNS_PUBKEY_RECORD_VERSION, DNS_TXT_MAX_SINGLE_STRING_BYTES, DnsInlinePublicKeyRecord,
};
use jacs_core::envelope::{decrypt_private_key, encrypt_private_key};
use jacs_core::identity::{self, IdentityAnchor, JacsTime, KeyPurpose};
use jacs_core::lifecycle::{
    AuthorityScope, BindingReplacement, CurrentBinding, IdentityManifest, IdentityProfileMode,
    KeyRecord, KeyStatus, LegacyBinding, LifecycleEvent, LifecyclePolicy, LifecycleSignature,
    ReasonCategory, RecoveryAuthority, RevocationSemantics, StatusBootstrapMode,
    StatusCheckpointPayload, StatusTransitionMode, StructuralLifecycleState,
    verify_portable_status_checkpoint,
};
use jacs_core::sign::{
    DetachedSigner, Ed25519DalekSigner, P256Signer, Pq2025Signer, SigningAlgorithm,
};
use jacs_core::signing::SigningOperation;
use jacs_core::slh_dsa::{
    SLH_DSA_SHA2_128S_ALGORITHM, SLH_DSA_SHA2_128S_PRIVATE_KEY_SIZE,
    SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE, SLH_DSA_SHA2_128S_SIGNATURE_SIZE,
    SLH_DSA_SHA2_256S_ALGORITHM, SLH_DSA_SHA2_256S_PRIVATE_KEY_SIZE,
    SLH_DSA_SHA2_256S_PUBLIC_KEY_SIZE, SLH_DSA_SHA2_256S_SIGNATURE_SIZE, SlhDsaSha2_128sSigner,
    SlhDsaSha2_256sSigner,
};
use jacs_core::{CoreAgent, CoreError};
use serde_json::json;

const AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
const VERSION_PQ: &str = "550e8400-e29b-41d4-a716-446655440001";
const VERSION_ED_1: &str = "550e8400-e29b-41d4-a716-446655440002";
const VERSION_ED_2: &str = "550e8400-e29b-41d4-a716-446655440003";

fn ts(second: u8) -> JacsTime {
    JacsTime::parse(&format!("2026-12-01T00:00:{second:02}Z")).unwrap()
}

fn deterministic_128s(seed_byte: u8) -> SlhDsaSha2_128sSigner {
    SlhDsaSha2_128sSigner::from_seed(
        &[seed_byte; 16],
        &[seed_byte.wrapping_add(1); 16],
        &[seed_byte.wrapping_add(2); 16],
    )
}

fn deterministic_256s(seed_byte: u8) -> SlhDsaSha2_256sSigner {
    SlhDsaSha2_256sSigner::from_seed(
        &[seed_byte; 32],
        &[seed_byte.wrapping_add(1); 32],
        &[seed_byte.wrapping_add(2); 32],
    )
}

fn key_record(
    algorithm: &str,
    public_key: &[u8],
    purposes: Vec<KeyPurpose>,
    legacy_version: Option<&str>,
) -> KeyRecord {
    let mut legacy_bindings = Vec::new();
    if let Some(version) = legacy_version {
        legacy_bindings.push(LegacyBinding {
            jacs_version: version.into(),
            signer_lookup_id: format!("{AGENT_ID}:{version}"),
            legacy_hash_profile: "jacs-core-raw-public-key-hash-v1".into(),
            legacy_public_key_material: None,
            public_key_hash: jacs_core::verify::sha256_hex(public_key),
        });
    }
    KeyRecord {
        key_id: identity::canonical_key_id(algorithm, public_key).unwrap(),
        algorithm: algorithm.into(),
        public_key: identity::encode_binary(public_key),
        purposes,
        legacy_bindings,
        status: KeyStatus::Active,
        not_before: ts(0),
        not_after: None,
        retirement: None,
        revocation: None,
    }
}

fn sign_manifest_with<F>(manifest: &mut IdentityManifest, signers: &[(&str, &[u8], F)])
where
    F: Fn(&[u8]) -> Result<Vec<u8>, CoreError>,
{
    manifest.signatures = signers
        .iter()
        .map(|(alg, pk, _)| LifecycleSignature {
            key_id: identity::canonical_key_id(alg, pk).unwrap(),
            algorithm: (*alg).to_string(),
            value: String::new(),
        })
        .collect();
    manifest
        .signatures
        .sort_by(|left, right| left.key_id.cmp(&right.key_id));
    let bytes = manifest.signature_input().unwrap();
    for sig in &mut manifest.signatures {
        let (_, _, sign_fn) = signers
            .iter()
            .find(|(alg, pk, _)| identity::canonical_key_id(alg, pk).unwrap() == sig.key_id)
            .unwrap();
        let raw_sig = sign_fn(&bytes).expect("manifest signature");
        sig.value = identity::encode_binary(&raw_sig);
    }
}

fn next_manifest(
    state: &StructuralLifecycleState,
    event: LifecycleEvent,
    issued_second: u8,
) -> IdentityManifest {
    let mut manifest = state.manifest().clone();
    manifest.sequence += 1;
    manifest.previous_manifest = Some(state.digest().into());
    manifest.event = event;
    manifest.issued_at = ts(issued_second);
    manifest.signatures.clear();
    manifest
}

// =========================================================================
// 1. Algorithm normalization & canonical key ID domain separation
// =========================================================================

#[test]
fn canonical_algorithm_normalizes_fips205_variants_and_rejects_sphincs_alias() {
    assert_eq!(
        identity::canonical_algorithm("slh-dsa-sha2-128s").unwrap(),
        SLH_DSA_SHA2_128S_ALGORITHM
    );
    assert_eq!(
        identity::canonical_algorithm("SLH-DSA-SHA2-128s").unwrap(),
        SLH_DSA_SHA2_128S_ALGORITHM
    );
    assert_eq!(
        identity::canonical_algorithm("slh-dsa-sha2-256s").unwrap(),
        SLH_DSA_SHA2_256S_ALGORITHM
    );
    assert_eq!(
        identity::canonical_algorithm("SLH-DSA-SHA2-256s").unwrap(),
        SLH_DSA_SHA2_256S_ALGORITHM
    );

    // Pre-standard and unknown aliases must remain rejected.
    for bad in [
        "sphincs+",
        "SPHINCS+",
        "slh-dsa-128s",
        "slh-dsa-sha2-192s",
        "slh-dsa-shake-256s",
        "",
    ] {
        assert!(
            matches!(
                identity::canonical_algorithm(bad),
                Err(CoreError::UnsupportedAlgorithm(_))
            ),
            "algorithm '{bad}' must be rejected"
        );
    }
}

#[test]
fn canonical_key_id_validates_exact_lengths_for_128s_32b_and_256s_64b() {
    let s128 = deterministic_128s(0x11);
    let s256 = deterministic_256s(0x22);

    assert_eq!(s128.public_key().len(), SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE);
    assert_eq!(s256.public_key().len(), SLH_DSA_SHA2_256S_PUBLIC_KEY_SIZE);

    let id128 = identity::canonical_key_id(SLH_DSA_SHA2_128S_ALGORITHM, s128.public_key()).unwrap();
    let id256 = identity::canonical_key_id(SLH_DSA_SHA2_256S_ALGORITHM, s256.public_key()).unwrap();
    assert!(id128.starts_with("jacs-key-v1:slh-dsa-sha2-128s:"));
    assert!(id256.starts_with("jacs-key-v1:slh-dsa-sha2-256s:"));

    // Cross-length mismatches must fail closed.
    assert!(identity::canonical_key_id(SLH_DSA_SHA2_256S_ALGORITHM, s128.public_key()).is_err());
    assert!(identity::canonical_key_id(SLH_DSA_SHA2_128S_ALGORITHM, s256.public_key()).is_err());

    for bad_len in [0usize, 16, 31, 33, 63, 65, 128, 2592] {
        let bytes = vec![0x42u8; bad_len];
        assert!(identity::canonical_key_id(SLH_DSA_SHA2_128S_ALGORITHM, &bytes).is_err());
        assert!(identity::canonical_key_id(SLH_DSA_SHA2_256S_ALGORITHM, &bytes).is_err());
    }
}

#[test]
fn canonical_key_id_domain_separates_32b_ed25519_from_32b_slh_dsa_128s() {
    let ed = Ed25519DalekSigner::generate().unwrap();
    let shared_32_bytes = ed.public_key();
    assert_eq!(shared_32_bytes.len(), 32);

    let ed_key_id = identity::canonical_key_id("ed25519", shared_32_bytes).unwrap();
    let slh_key_id =
        identity::canonical_key_id(SLH_DSA_SHA2_128S_ALGORITHM, shared_32_bytes).unwrap();

    assert_ne!(
        ed_key_id, slh_key_id,
        "identical 32-byte keys under Ed25519 vs SLH-DSA-SHA2-128s MUST produce distinct canonical key IDs"
    );
    assert!(ed_key_id.starts_with("jacs-key-v1:ed25519:"));
    assert!(slh_key_id.starts_with("jacs-key-v1:slh-dsa-sha2-128s:"));
}

// =========================================================================
// 2. FIPS 205 KeyGen, Sign, Verify, Tamper Rejection, Zeroize, Envelopes
// =========================================================================

#[test]
fn slh_dsa_128s_keygen_sign_verify_roundtrip_and_tamper_rejection() {
    let signer = SlhDsaSha2_128sSigner::generate().expect("generate 128s");
    let other = deterministic_128s(0x99);
    let message = b"JACS FIPS 205 SLH-DSA-SHA2-128s root manifest test";

    assert_eq!(signer.public_key().len(), SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE);
    assert_eq!(signer.algorithm_id(), SLH_DSA_SHA2_128S_ALGORITHM);

    let sig = signer.sign(message).expect("sign 128s");
    assert_eq!(sig.len(), SLH_DSA_SHA2_128S_SIGNATURE_SIZE);

    SlhDsaSha2_128sSigner::verify(signer.public_key(), message, &sig).expect("direct verify");
    identity::verify_signature(
        SLH_DSA_SHA2_128S_ALGORITHM,
        signer.public_key(),
        message,
        &sig,
    )
    .expect("identity verify_signature");

    // 1. Flipped message bit fails.
    let mut bad_msg = message.to_vec();
    bad_msg[0] ^= 0x01;
    assert!(SlhDsaSha2_128sSigner::verify(signer.public_key(), &bad_msg, &sig).is_err());

    // 2. Flipped signature bit fails.
    let mut bad_sig = sig.clone();
    let mid = bad_sig.len() / 2;
    bad_sig[mid] ^= 0x80;
    assert!(SlhDsaSha2_128sSigner::verify(signer.public_key(), message, &bad_sig).is_err());

    // 3. Flipped public key bit fails.
    let mut bad_pk = signer.public_key().to_vec();
    bad_pk[0] ^= 0x01;
    assert!(SlhDsaSha2_128sSigner::verify(&bad_pk, message, &sig).is_err());

    // 4. Wrong key fails.
    assert!(SlhDsaSha2_128sSigner::verify(other.public_key(), message, &sig).is_err());

    // 5. Truncated / extended / empty signature fails.
    assert!(SlhDsaSha2_128sSigner::verify(signer.public_key(), message, &[]).is_err());
    assert!(
        SlhDsaSha2_128sSigner::verify(signer.public_key(), message, &sig[..sig.len() - 1]).is_err()
    );
    let mut long_sig = sig.clone();
    long_sig.push(0);
    assert!(SlhDsaSha2_128sSigner::verify(signer.public_key(), message, &long_sig).is_err());
}

#[test]
fn slh_dsa_256s_keygen_sign_verify_roundtrip_and_tamper_rejection() {
    let signer = deterministic_256s(0x33);
    let other = deterministic_256s(0x44);
    let message = b"JACS FIPS 205 SLH-DSA-SHA2-256s NIST Category 5 root test";

    assert_eq!(signer.public_key().len(), SLH_DSA_SHA2_256S_PUBLIC_KEY_SIZE);
    assert_eq!(signer.algorithm_id(), SLH_DSA_SHA2_256S_ALGORITHM);

    let sig = signer.sign_deterministic(message).expect("sign 256s");
    assert_eq!(sig.len(), SLH_DSA_SHA2_256S_SIGNATURE_SIZE);

    SlhDsaSha2_256sSigner::verify(signer.public_key(), message, &sig).expect("direct verify");
    identity::verify_signature(
        SLH_DSA_SHA2_256S_ALGORITHM,
        signer.public_key(),
        message,
        &sig,
    )
    .expect("identity verify_signature");

    let mut bad_msg = message.to_vec();
    let last = bad_msg.len() - 1;
    bad_msg[last] ^= 0x01;
    assert!(SlhDsaSha2_256sSigner::verify(signer.public_key(), &bad_msg, &sig).is_err());

    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0x01;
    assert!(SlhDsaSha2_256sSigner::verify(signer.public_key(), message, &bad_sig).is_err());

    assert!(SlhDsaSha2_256sSigner::verify(other.public_key(), message, &sig).is_err());
    assert!(SlhDsaSha2_256sSigner::verify(signer.public_key(), message, &sig[..64]).is_err());
}

#[test]
fn slh_dsa_deterministic_seed_and_export_import_roundtrip() {
    let a128 = deterministic_128s(0x55);
    let b128 = deterministic_128s(0x55);
    assert_eq!(a128.public_key(), b128.public_key());

    let sk128 = a128.export_private_key_bytes().expect("export 128s sk");
    assert_eq!(sk128.len(), SLH_DSA_SHA2_128S_PRIVATE_KEY_SIZE);
    let imported128 = SlhDsaSha2_128sSigner::from_private_bytes(&sk128).expect("import 128s");
    assert_eq!(imported128.public_key(), a128.public_key());
    let sig128 = imported128.sign_deterministic(b"roundtrip-128s").unwrap();
    SlhDsaSha2_128sSigner::verify(a128.public_key(), b"roundtrip-128s", &sig128).unwrap();

    // Deterministic signature must match byte-for-byte.
    assert_eq!(sig128, b128.sign_deterministic(b"roundtrip-128s").unwrap());

    let a256 = deterministic_256s(0x66);
    let sk256 = a256.export_private_key_bytes().expect("export 256s sk");
    assert_eq!(sk256.len(), SLH_DSA_SHA2_256S_PRIVATE_KEY_SIZE);
    let imported256 = SlhDsaSha2_256sSigner::from_private_bytes(&sk256).expect("import 256s");
    assert_eq!(imported256.public_key(), a256.public_key());

    // Malformed private key lengths must fail closed.
    assert!(SlhDsaSha2_128sSigner::from_private_bytes(&[0u8; 32]).is_err());
    assert!(SlhDsaSha2_128sSigner::from_private_bytes(&[0u8; 128]).is_err());
    assert!(SlhDsaSha2_256sSigner::from_private_bytes(&[0u8; 64]).is_err());
    assert!(SlhDsaSha2_256sSigner::from_private_bytes(&[]).is_err());
}

#[test]
fn slh_dsa_clear_secrets_locks_signer_preserves_pubkey_and_redacts_debug() {
    let mut s128 = deterministic_128s(0x77);
    let pk128 = s128.public_key().to_vec();
    let sk128_hex = hex::encode(s128.export_private_key_bytes().unwrap());

    let dbg_before = format!("{s128:?}");
    assert!(
        !dbg_before.contains(&sk128_hex[..16]),
        "Debug must never expose private key bytes: {dbg_before}"
    );
    assert!(dbg_before.contains("REDACTED") || dbg_before.contains("unlocked"));
    assert!(!s128.is_locked());

    s128.clear_secrets();
    s128.clear_secrets(); // idempotent
    assert!(s128.is_locked());
    assert_eq!(s128.public_key(), pk128.as_slice());
    assert!(matches!(s128.sign(b"after-clear"), Err(CoreError::Locked)));
    assert!(matches!(
        s128.sign_deterministic(b"after-clear"),
        Err(CoreError::Locked)
    ));
    assert!(matches!(
        s128.export_private_key_bytes(),
        Err(CoreError::Locked)
    ));

    let mut s256 = deterministic_256s(0x88);
    let pk256 = s256.public_key().to_vec();
    s256.clear_secrets();
    assert!(s256.is_locked());
    assert_eq!(s256.public_key(), pk256.as_slice());
    assert!(matches!(s256.sign(b"after-clear"), Err(CoreError::Locked)));
    assert!(matches!(
        s256.export_private_key_bytes(),
        Err(CoreError::Locked)
    ));
}

#[test]
fn slh_dsa_private_keys_roundtrip_through_v2_argon2id_encrypted_envelope() {
    let password = "Correct-Horse-Battery-Staple!2026";

    let s128 = deterministic_128s(0x12);
    let sk128 = s128.export_private_key_bytes().unwrap();
    let enc128 = encrypt_private_key(&sk128, password).expect("encrypt 128s");
    let dec128 = decrypt_private_key(&enc128, password).expect("decrypt 128s");
    assert_eq!(dec128.as_slice(), sk128.as_slice());
    let restored128 = SlhDsaSha2_128sSigner::from_private_bytes(dec128.as_slice()).unwrap();
    assert_eq!(restored128.public_key(), s128.public_key());

    let s256 = deterministic_256s(0x23);
    let sk256 = s256.export_private_key_bytes().unwrap();
    let enc256 = encrypt_private_key(&sk256, password).expect("encrypt 256s");
    let dec256 = decrypt_private_key(&enc256, password).expect("decrypt 256s");
    assert_eq!(dec256.as_slice(), sk256.as_slice());
    let restored256 = SlhDsaSha2_256sSigner::from_private_bytes(dec256.as_slice()).unwrap();
    assert_eq!(restored256.public_key(), s256.public_key());
}

#[test]
fn slh_dsa_128s_and_ed25519_cannot_be_confused_during_verification() {
    let ed = Ed25519DalekSigner::generate().unwrap();
    let slh = deterministic_128s(0x41);
    let msg = b"cross-algorithm-confusion-test";

    let ed_sig = ed.sign(msg).unwrap();
    let slh_sig = slh.sign_deterministic(msg).unwrap();

    // Ed25519 signature (64B) cannot verify as SLH-DSA-SHA2-128s (7856B).
    assert!(
        identity::verify_signature(SLH_DSA_SHA2_128S_ALGORITHM, ed.public_key(), msg, &ed_sig)
            .is_err()
    );
    // SLH-DSA-SHA2-128s signature cannot verify as Ed25519.
    assert!(identity::verify_signature("ed25519", slh.public_key(), msg, &slh_sig).is_err());
    // SLH-DSA-SHA2-128s signature cannot verify as SLH-DSA-SHA2-256s.
    assert!(
        identity::verify_signature(SLH_DSA_SHA2_256S_ALGORITHM, slh.public_key(), msg, &slh_sig)
            .is_err()
    );
}

// =========================================================================
// 3. DNSSEC Single-TXT Inline Public Key Record (<= 255 octets)
// =========================================================================

#[test]
fn dns_txt_inline_pubkey_fits_single_255_octet_record_for_128s_256s_and_ed25519() {
    let s128 = deterministic_128s(0x01);
    let s256 = deterministic_256s(0x02);
    let ed = Ed25519DalekSigner::generate().unwrap();
    let es = P256Signer::generate().unwrap();

    for (alg, pk) in [
        (SLH_DSA_SHA2_128S_ALGORITHM, s128.public_key()),
        (SLH_DSA_SHA2_256S_ALGORITHM, s256.public_key()),
        ("ed25519", ed.public_key()),
        ("es256", es.public_key()),
    ] {
        let rec = DnsInlinePublicKeyRecord {
            agent_id: AGENT_ID.to_string(),
            algorithm: alg.to_string(),
            public_key: pk.to_vec(),
            genesis_digest: Some(format!("sha256:{}", "a".repeat(64))),
        };
        let txt = rec.encode_txt().expect("encode inline DNS TXT");
        assert!(
            txt.len() <= DNS_TXT_MAX_SINGLE_STRING_BYTES,
            "TXT for {alg} (including 64-hex genesis digest pin) exceeded 255 octets: len={} txt={txt}",
            txt.len()
        );
        assert!(txt.starts_with(&format!("v={DNS_PUBKEY_RECORD_VERSION}; ")));

        let parsed = DnsInlinePublicKeyRecord::parse_txt(&txt).expect("parse inline DNS TXT");
        assert_eq!(parsed, rec);
        assert_eq!(
            parsed.canonical_key_id().unwrap(),
            identity::canonical_key_id(alg, pk).unwrap()
        );
    }
}

#[test]
fn dns_txt_inline_pubkey_rejects_mldsa87_as_exceeding_single_txt_limit() {
    let pq = Pq2025Signer::generate().unwrap();
    let rec = DnsInlinePublicKeyRecord {
        agent_id: AGENT_ID.to_string(),
        algorithm: "pq2025".to_string(),
        public_key: pq.public_key().to_vec(),
        genesis_digest: None,
    };
    let err = rec
        .encode_txt()
        .expect_err("2592-byte ML-DSA-87 raw pubkey cannot fit in a single 255-octet DNS TXT");
    assert!(
        err.to_string().contains("255"),
        "error should explain 255-octet RFC 1035 single-TXT limit: {err}"
    );
}

#[test]
fn dns_txt_inline_pubkey_strict_parser_rejects_malformed_duplicate_unknown_and_weak_keys() {
    let s128 = deterministic_128s(0x05);
    let pk_b64 = identity::encode_binary(s128.public_key());

    // Valid baseline succeeds.
    let valid = format!("v=jacs2; id={AGENT_ID}; alg={SLH_DSA_SHA2_128S_ALGORITHM}; pk={pk_b64}");
    assert!(DnsInlinePublicKeyRecord::parse_txt(&valid).is_ok());

    let weak_ed_b64 = identity::encode_binary(&[0u8; 32]); // identity/order-4 weak point
    let padded_b64 = format!("{pk_b64}=");
    let over_255 = format!("{valid}; pad={}", "a".repeat(200));

    let bad_cases = [
        // Wrong version
        format!("v=jacs; id={AGENT_ID}; alg={SLH_DSA_SHA2_128S_ALGORITHM}; pk={pk_b64}"),
        format!("v=jacs3; id={AGENT_ID}; alg={SLH_DSA_SHA2_128S_ALGORITHM}; pk={pk_b64}"),
        // Duplicate field
        format!(
            "v=jacs2; id={AGENT_ID}; alg={SLH_DSA_SHA2_128S_ALGORITHM}; alg=ed25519; pk={pk_b64}"
        ),
        // Unknown field
        format!("v=jacs2; id={AGENT_ID}; alg={SLH_DSA_SHA2_128S_ALGORITHM}; pk={pk_b64}; extra=1"),
        // Missing field
        format!("v=jacs2; id={AGENT_ID}; alg={SLH_DSA_SHA2_128S_ALGORITHM}"),
        // Non-UUID id
        format!("v=jacs2; id=not-a-uuid; alg={SLH_DSA_SHA2_128S_ALGORITHM}; pk={pk_b64}"),
        // Non-canonical base64url padding
        format!("v=jacs2; id={AGENT_ID}; alg={SLH_DSA_SHA2_128S_ALGORITHM}; pk={padded_b64}"),
        // Length mismatch (32B key labeled as 64B slh-dsa-sha2-256s)
        format!("v=jacs2; id={AGENT_ID}; alg={SLH_DSA_SHA2_256S_ALGORITHM}; pk={pk_b64}"),
        // Weak Ed25519 point rejected via canonical_key_id
        format!("v=jacs2; id={AGENT_ID}; alg=ed25519; pk={weak_ed_b64}"),
        // Non-canonical alias spelling
        format!("v=jacs2; id={AGENT_ID}; alg=SLH-DSA-SHA2-128s; pk={pk_b64}"),
        // Embedded quotes / control chars
        format!("v=jacs2; id={AGENT_ID}; alg={SLH_DSA_SHA2_128S_ALGORITHM}; pk=\"{pk_b64}\""),
        format!("v=jacs2; id={AGENT_ID}; alg={SLH_DSA_SHA2_128S_ALGORITHM}; pk={pk_b64}\n"),
        // Exceeds 255 octets
        over_255,
    ];

    for bad in &bad_cases {
        assert!(
            DnsInlinePublicKeyRecord::parse_txt(bad).is_err(),
            "malformed DNS TXT record MUST be rejected: {bad}"
        );
    }
}

#[test]
fn dns_txt_inline_pubkey_directly_verifies_root_signature_without_https_fetch() {
    let root = deterministic_256s(0x7A);
    let txt = DnsInlinePublicKeyRecord {
        agent_id: AGENT_ID.to_string(),
        algorithm: SLH_DSA_SHA2_256S_ALGORITHM.to_string(),
        public_key: root.public_key().to_vec(),
        genesis_digest: None,
    }
    .encode_txt()
    .expect("encode 64B FIPS 205 root in single TXT");

    assert!(
        txt.len() <= DNS_TXT_MAX_SINGLE_STRING_BYTES,
        "Category 5 SLH-DSA-SHA2-256s inline TXT length {} must be <= 255",
        txt.len()
    );

    // Verifier reads ONLY the single DNSSEC TXT record (zero HTTPS fetch!) and verifies.
    let parsed = DnsInlinePublicKeyRecord::parse_txt(&txt).expect("parse DNS TXT");
    let manifest_payload = b"genesis-manifest-canonical-bytes";
    let sig = root.sign_deterministic(manifest_payload).unwrap();
    parsed
        .verify_signature(manifest_payload, &sig)
        .expect("single DNS TXT record directly verifies FIPS 205 root signature");

    assert!(parsed.verify_signature(b"tampered", &sig).is_err());
}

// =========================================================================
// 4. Self-Signing CA: FIPS 205 Cold Root + Operational Delegation
// =========================================================================

fn separated_delegation_policy(require_status: bool) -> LifecyclePolicy {
    LifecyclePolicy {
        profile_mode: IdentityProfileMode::Separated,
        require_portable_status: require_status,
        allowed_bindings: vec![
            (
                SigningOperation::SignDocument,
                "jacs-document-v2".into(),
                KeyPurpose::Document,
            ),
            (
                SigningOperation::AuthenticateHttpRequest,
                "jacs-request-auth-v2".into(),
                KeyPurpose::ApiRequest,
            ),
            (
                SigningOperation::SignA2aArtifact,
                "jacs-a2a-artifact-v1".into(),
                KeyPurpose::A2aArtifact,
            ),
            (
                SigningOperation::ExportEcosystem("agreement-vc".into()),
                "ecosystem_export:agreement-vc".into(),
                KeyPurpose::EcosystemExport("agreement-vc".into()),
            ),
        ],
    }
}

#[test]
fn fips205_cold_root_genesis_and_delegates_pq2025_ed25519_es256_operational_keys() {
    let root = deterministic_128s(0xA1);
    let recovery = deterministic_128s(0xA2);
    // Use the ACTUAL operational CoreAgent's pq2025 public key in the FIPS-205-signed manifest!
    let operational_agent =
        CoreAgent::ephemeral(SigningAlgorithm::Pq2025).expect("operational pq2025 agent");
    let unrelated_agent =
        CoreAgent::ephemeral(SigningAlgorithm::Pq2025).expect("unrelated pq2025 agent");
    let ed_op = Ed25519DalekSigner::generate().unwrap();
    let es_op = P256Signer::generate().unwrap();

    let policy = separated_delegation_policy(false);

    // Step 0: Genesis with FIPS 205 cold root + fast pq2025 operational document/request key.
    let pq_record = key_record(
        "pq2025",
        operational_agent.public_key(),
        vec![KeyPurpose::ApiRequest, KeyPurpose::Document],
        Some(VERSION_PQ),
    );
    let mut genesis = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: AGENT_ID.into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: key_record(
            SLH_DSA_SHA2_128S_ALGORITHM,
            root.public_key(),
            vec![KeyPurpose::IdentityRoot],
            None,
        ),
        independent_compromise_recovery: true,
        recovery_authorities: vec![RecoveryAuthority {
            key_id: recovery.canonical_key_id(),
            algorithm: SLH_DSA_SHA2_128S_ALGORITHM.into(),
            public_key: identity::encode_binary(recovery.public_key()),
            status: KeyStatus::Active,
            not_before: ts(0),
            not_after: None,
            threshold_weight: 1,
            retirement: None,
            revocation: None,
        }],
        recovery_threshold: Some(1),
        current_bindings: vec![
            CurrentBinding {
                operation: SigningOperation::AuthenticateHttpRequest,
                purpose: KeyPurpose::ApiRequest,
                signature_profile: "jacs-request-auth-v2".into(),
                canonical_key_id: pq_record.key_id.clone(),
                jacs_version: Some(VERSION_PQ.into()),
                signer_lookup_id: Some(format!("{AGENT_ID}:{VERSION_PQ}")),
            },
            CurrentBinding {
                operation: SigningOperation::SignDocument,
                purpose: KeyPurpose::Document,
                signature_profile: "jacs-document-v2".into(),
                canonical_key_id: pq_record.key_id.clone(),
                jacs_version: Some(VERSION_PQ.into()),
                signer_lookup_id: Some(format!("{AGENT_ID}:{VERSION_PQ}")),
            },
        ],
        keys: vec![pq_record.clone()],
        issued_at: ts(0),
        event: LifecycleEvent::Genesis {},
        signatures: vec![],
    };
    sign_manifest_with(
        &mut genesis,
        &[(SLH_DSA_SHA2_128S_ALGORITHM, root.public_key(), |m| {
            root.sign_deterministic(m)
        })],
    );

    // Pin root key + immutable genesis digest independently inside the single DNSSEC TXT record!
    let dns_txt = DnsInlinePublicKeyRecord {
        agent_id: AGENT_ID.into(),
        algorithm: SLH_DSA_SHA2_128S_ALGORITHM.into(),
        public_key: root.public_key().to_vec(),
        genesis_digest: Some(genesis.digest().unwrap()),
    }
    .encode_txt()
    .unwrap();
    assert!(dns_txt.len() <= DNS_TXT_MAX_SINGLE_STRING_BYTES);
    let dns_root = DnsInlinePublicKeyRecord::parse_txt(&dns_txt).unwrap();
    // Must fail if requested identity disagrees with DNS TXT id!
    assert!(
        dns_root
            .bootstrap_identity_anchor("00000000-0000-4000-8000-000000000000")
            .is_err()
    );
    let anchor = dns_root
        .bootstrap_identity_anchor(AGENT_ID)
        .expect("DNSSEC TXT independently pins identity, root key, and genesis digest");

    // An equivocating second genesis manifest signed by the SAME FIPS 205 root for
    // the SAME identity must be rejected against the DNS-pinned anchor!
    let mut equivocating_genesis = genesis.clone();
    equivocating_genesis.issued_at = ts(1);
    sign_manifest_with(
        &mut equivocating_genesis,
        &[(SLH_DSA_SHA2_128S_ALGORITHM, root.public_key(), |m| {
            root.sign_deterministic(m)
        })],
    );
    assert!(
        StructuralLifecycleState::genesis(equivocating_genesis, &anchor, &ts(1), &policy).is_err(),
        "equivocating genesis manifest must fail against DNS-pinned genesis digest"
    );

    let state0 = StructuralLifecycleState::genesis(genesis, &anchor, &ts(0), &policy)
        .expect("FIPS 205 cold-root genesis must succeed");

    // Step 1: Cold FIPS 205 root delegates Ed25519 key for W3C DID / A2A artifacts.
    let ed_record = key_record(
        "ed25519",
        ed_op.public_key(),
        vec![KeyPurpose::A2aArtifact],
        Some(VERSION_ED_1),
    );
    let ed_binding = CurrentBinding {
        operation: SigningOperation::SignA2aArtifact,
        purpose: KeyPurpose::A2aArtifact,
        signature_profile: "jacs-a2a-artifact-v1".into(),
        canonical_key_id: ed_record.key_id.clone(),
        jacs_version: Some(VERSION_ED_1.into()),
        signer_lookup_id: Some(format!("{AGENT_ID}:{VERSION_ED_1}")),
    };
    let mut m1 = next_manifest(
        &state0,
        LifecycleEvent::AuthorizeOperationalKey {
            key: ed_record.clone(),
            status_bootstrap_mode: StatusBootstrapMode::NotApplicable,
            new_current_binding: Some(ed_binding.clone()),
        },
        1,
    );
    m1.keys.push(ed_record.clone());
    m1.keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    m1.current_bindings.push(ed_binding);
    m1.current_bindings
        .sort_by(|a, b| a.operation.to_wire().cmp(&b.operation.to_wire()));
    sign_manifest_with(
        &mut m1,
        &[(SLH_DSA_SHA2_128S_ALGORITHM, root.public_key(), |m| {
            root.sign_deterministic(m)
        })],
    );
    let state1 = state0
        .advance(m1, &ts(1), &policy)
        .expect("FIPS 205 root authorizes delegated Ed25519 key");

    // Step 2: Cold FIPS 205 root delegates ES256 key strictly for agreement-vc export.
    let es_record = key_record(
        "es256",
        es_op.public_key(),
        vec![KeyPurpose::EcosystemExport("agreement-vc".into())],
        None,
    );
    let es_binding = CurrentBinding {
        operation: SigningOperation::ExportEcosystem("agreement-vc".into()),
        purpose: KeyPurpose::EcosystemExport("agreement-vc".into()),
        signature_profile: "ecosystem_export:agreement-vc".into(),
        canonical_key_id: es_record.key_id.clone(),
        jacs_version: None,
        signer_lookup_id: None,
    };
    let mut m2 = next_manifest(
        &state1,
        LifecycleEvent::AuthorizeOperationalKey {
            key: es_record.clone(),
            status_bootstrap_mode: StatusBootstrapMode::NotApplicable,
            new_current_binding: Some(es_binding.clone()),
        },
        2,
    );
    m2.keys.push(es_record.clone());
    m2.keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    m2.current_bindings.push(es_binding);
    m2.current_bindings
        .sort_by(|a, b| a.operation.to_wire().cmp(&b.operation.to_wire()));
    sign_manifest_with(
        &mut m2,
        &[(SLH_DSA_SHA2_128S_ALGORITHM, root.public_key(), |m| {
            root.sign_deterministic(m)
        })],
    );
    let state2 = state1
        .advance(m2, &ts(2), &policy)
        .expect("FIPS 205 root authorizes delegated ES256 export key");

    // Resolve every operational key — identical everyday signing UX!
    let resolved_doc = state2
        .resolve_current(
            &SigningOperation::SignDocument,
            "jacs-document-v2",
            &KeyPurpose::Document,
            &ts(3),
        )
        .unwrap();
    assert_eq!(resolved_doc.algorithm, "pq2025");
    assert_eq!(resolved_doc.key_id, pq_record.key_id);

    let resolved_a2a = state2
        .resolve_current(
            &SigningOperation::SignA2aArtifact,
            "jacs-a2a-artifact-v1",
            &KeyPurpose::A2aArtifact,
            &ts(3),
        )
        .unwrap();
    assert_eq!(resolved_a2a.algorithm, "ed25519");
    assert_eq!(resolved_a2a.key_id, ed_record.key_id);

    let resolved_vc = state2
        .resolve_current(
            &SigningOperation::ExportEcosystem("agreement-vc".into()),
            "ecosystem_export:agreement-vc",
            &KeyPurpose::EcosystemExport("agreement-vc".into()),
            &ts(3),
        )
        .unwrap();
    assert_eq!(resolved_vc.algorithm, "es256");
    assert_eq!(resolved_vc.key_id, es_record.key_id);

    // Sign a real JACS document using the EXACT delegated pq2025 operational key & verify
    // against the key resolved from the FIPS-205-rooted lifecycle state (NOT the agent itself!).
    let signed_doc = operational_agent
        .sign_document(&json!({"hello": "fips205-delegated-ux"}))
        .expect("normal pq2025 signing UX unchanged");
    let resolved_doc_key_bytes = identity::decode_binary(&resolved_doc.public_key).unwrap();
    let outcome = CoreAgent::verify_with_key(
        &signed_doc,
        &resolved_doc_key_bytes,
        SigningAlgorithm::Pq2025,
    )
    .expect("normal pq2025 verification UX unchanged");
    assert!(outcome.valid);

    // An unrelated pq2025 agent's document MUST fail verification against the lifecycle-resolved key!
    let unrelated_doc = unrelated_agent
        .sign_document(&json!({"hello": "unrelated-key"}))
        .unwrap();
    let unrelated_outcome = CoreAgent::verify_with_key(
        &unrelated_doc,
        &resolved_doc_key_bytes,
        SigningAlgorithm::Pq2025,
    )
    .unwrap();
    assert!(
        !unrelated_outcome.valid,
        "document signed by unrelated key must NOT verify against lifecycle-resolved delegated key"
    );

    // Verify detached A2A payload signed by delegated Ed25519 key & reject unrelated Ed25519 key.
    let a2a_payload = b"a2a-agent-card-payload";
    let a2a_sig = ed_op.sign(a2a_payload).unwrap();
    let resolved_ed_bytes = identity::decode_binary(&resolved_a2a.public_key).unwrap();
    identity::verify_signature(
        &resolved_a2a.algorithm,
        &resolved_ed_bytes,
        a2a_payload,
        &a2a_sig,
    )
    .expect("delegated Ed25519 signature verifies against FIPS-205-anchored lifecycle state");
    let rogue_ed = Ed25519DalekSigner::generate().unwrap();
    let rogue_sig = rogue_ed.sign(a2a_payload).unwrap();
    assert!(
        identity::verify_signature(
            &resolved_a2a.algorithm,
            &resolved_ed_bytes,
            a2a_payload,
            &rogue_sig,
        )
        .is_err(),
        "unrelated Ed25519 signature must be rejected"
    );

    // Verify detached ecosystem-export payload signed by delegated ES256 key & reject unrelated key.
    let vc_payload = b"agreement-vc-export-payload";
    let vc_sig = es_op.sign(vc_payload).unwrap();
    let resolved_es_bytes = identity::decode_binary(&resolved_vc.public_key).unwrap();
    identity::verify_signature(
        &resolved_vc.algorithm,
        &resolved_es_bytes,
        vc_payload,
        &vc_sig,
    )
    .expect("delegated ES256 signature verifies against FIPS-205-anchored lifecycle state");
    let rogue_es = P256Signer::generate().unwrap();
    let rogue_vc_sig = rogue_es.sign(vc_payload).unwrap();
    assert!(
        identity::verify_signature(
            &resolved_vc.algorithm,
            &resolved_es_bytes,
            vc_payload,
            &rogue_vc_sig,
        )
        .is_err(),
        "unrelated ES256 signature must be rejected"
    );
}

#[test]
fn fips205_cold_root_rotates_and_revokes_delegated_keys_with_status_checkpoint() {
    let root = deterministic_128s(0xB1);
    let recovery = deterministic_128s(0xB2);
    let status_signer = Pq2025Signer::generate().unwrap();
    let ed_v1 = Ed25519DalekSigner::generate().unwrap();
    let ed_v2 = Ed25519DalekSigner::generate().unwrap();

    let policy = separated_delegation_policy(true);

    let status_record = key_record(
        "pq2025",
        status_signer.public_key(),
        vec![KeyPurpose::Status],
        None,
    );
    let ed1_record = key_record(
        "ed25519",
        ed_v1.public_key(),
        vec![KeyPurpose::A2aArtifact],
        Some(VERSION_ED_1),
    );
    let status_binding = CurrentBinding {
        operation: SigningOperation::PublishStatusCheckpoint,
        purpose: KeyPurpose::Status,
        signature_profile: "jacs-status-checkpoint-v1".into(),
        canonical_key_id: status_record.key_id.clone(),
        jacs_version: None,
        signer_lookup_id: None,
    };
    let ed1_binding = CurrentBinding {
        operation: SigningOperation::SignA2aArtifact,
        purpose: KeyPurpose::A2aArtifact,
        signature_profile: "jacs-a2a-artifact-v1".into(),
        canonical_key_id: ed1_record.key_id.clone(),
        jacs_version: Some(VERSION_ED_1.into()),
        signer_lookup_id: Some(format!("{AGENT_ID}:{VERSION_ED_1}")),
    };

    let mut keys = vec![status_record.clone(), ed1_record.clone()];
    keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    let mut bindings = vec![status_binding.clone(), ed1_binding.clone()];
    bindings.sort_by(|a, b| a.operation.to_wire().cmp(&b.operation.to_wire()));

    let mut genesis = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: AGENT_ID.into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: key_record(
            SLH_DSA_SHA2_128S_ALGORITHM,
            root.public_key(),
            vec![KeyPurpose::IdentityRoot],
            None,
        ),
        independent_compromise_recovery: true,
        recovery_authorities: vec![RecoveryAuthority {
            key_id: recovery.canonical_key_id(),
            algorithm: SLH_DSA_SHA2_128S_ALGORITHM.into(),
            public_key: identity::encode_binary(recovery.public_key()),
            status: KeyStatus::Active,
            not_before: ts(0),
            not_after: None,
            threshold_weight: 1,
            retirement: None,
            revocation: None,
        }],
        recovery_threshold: Some(1),
        current_bindings: bindings,
        keys,
        issued_at: ts(0),
        event: LifecycleEvent::Genesis {},
        signatures: vec![],
    };
    sign_manifest_with(
        &mut genesis,
        &[(SLH_DSA_SHA2_128S_ALGORITHM, root.public_key(), |m| {
            root.sign_deterministic(m)
        })],
    );
    let anchor = IdentityAnchor::Portable {
        jacs_id: AGENT_ID.into(),
        genesis_manifest_digest: genesis.digest().unwrap(),
        genesis_root_canonical_key_id: root.canonical_key_id(),
    };
    let state0 = StructuralLifecycleState::genesis(genesis, &anchor, &ts(0), &policy).unwrap();

    // Rotate delegated Ed25519 key from ed_v1 -> ed_v2 under the SAME FIPS 205 root anchor!
    let ed2_record = key_record(
        "ed25519",
        ed_v2.public_key(),
        vec![KeyPurpose::A2aArtifact],
        Some(VERSION_ED_2),
    );
    let ed2_binding = CurrentBinding {
        operation: SigningOperation::SignA2aArtifact,
        purpose: KeyPurpose::A2aArtifact,
        signature_profile: "jacs-a2a-artifact-v1".into(),
        canonical_key_id: ed2_record.key_id.clone(),
        jacs_version: Some(VERSION_ED_2.into()),
        signer_lookup_id: Some(format!("{AGENT_ID}:{VERSION_ED_2}")),
    };
    let old_ed1_digest = ed1_record.digest().unwrap();
    let mut m1 = next_manifest(
        &state0,
        LifecycleEvent::RotateOperationalKey {
            old_key_id: ed1_record.key_id.clone(),
            old_key_record_digest: old_ed1_digest,
            new_key: ed2_record.clone(),
            retired_at: ts(5),
            reason_category: ReasonCategory::Superseded,
            binding_replacements: vec![BindingReplacement {
                old: ed1_binding.clone(),
                new: ed2_binding.clone(),
            }],
            status_transition_mode: StatusTransitionMode::NotApplicable,
        },
        5,
    );
    for k in &mut m1.keys {
        if k.key_id == ed1_record.key_id {
            k.status = KeyStatus::Retired;
            k.retirement = Some(Some(jacs_core::lifecycle::Retirement {
                declared_at: ts(5),
                reason_category: ReasonCategory::Superseded,
                lifecycle_sequence: 1,
            }));
        }
    }
    m1.keys.push(ed2_record.clone());
    m1.keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    m1.current_bindings.retain(|b| b != &ed1_binding);
    m1.current_bindings.push(ed2_binding);
    m1.current_bindings
        .sort_by(|a, b| a.operation.to_wire().cmp(&b.operation.to_wire()));
    sign_manifest_with(
        &mut m1,
        &[(SLH_DSA_SHA2_128S_ALGORITHM, root.public_key(), |m| {
            root.sign_deterministic(m)
        })],
    );
    let state1 = state0
        .advance(m1, &ts(5), &policy)
        .expect("FIPS 205 root rotates delegated Ed25519 key cleanly");

    // Identity anchor did NOT change; active A2A key is now ed_v2!
    assert_eq!(state1.anchor(), &anchor);
    let active_a2a = state1
        .resolve_current(
            &SigningOperation::SignA2aArtifact,
            "jacs-a2a-artifact-v1",
            &KeyPurpose::A2aArtifact,
            &ts(6),
        )
        .unwrap();
    assert_eq!(active_a2a.key_id, ed2_record.key_id);

    // Revoke ed_v2 immediately (DenyAll) via FIPS 205 cold root!
    let ed2_digest = ed2_record.digest().unwrap();
    let mut m2 = next_manifest(
        &state1,
        LifecycleEvent::RevokeOperationalKey {
            key_id: ed2_record.key_id.clone(),
            prior_key_record_digest: ed2_digest,
            reason_category: ReasonCategory::ConfirmedCompromise,
            semantics: RevocationSemantics::DenyAll,
            cutoff: None,
            cutoff_evidence: None,
            removed_current_bindings: vec![CurrentBinding {
                operation: SigningOperation::SignA2aArtifact,
                purpose: KeyPurpose::A2aArtifact,
                signature_profile: "jacs-a2a-artifact-v1".into(),
                canonical_key_id: ed2_record.key_id.clone(),
                jacs_version: Some(VERSION_ED_2.into()),
                signer_lookup_id: Some(format!("{AGENT_ID}:{VERSION_ED_2}")),
            }],
        },
        10,
    );
    for k in &mut m2.keys {
        if k.key_id == ed2_record.key_id {
            k.status = KeyStatus::Revoked;
            k.retirement = Some(None);
            k.revocation = Some(jacs_core::lifecycle::Revocation {
                reason_category: ReasonCategory::ConfirmedCompromise,
                semantics: RevocationSemantics::DenyAll,
                cutoff: None,
                cutoff_evidence: None,
                lifecycle_sequence: 2,
            });
        }
    }
    m2.current_bindings
        .retain(|b| b.canonical_key_id != ed2_record.key_id);
    sign_manifest_with(
        &mut m2,
        &[(SLH_DSA_SHA2_128S_ALGORITHM, root.public_key(), |m| {
            root.sign_deterministic(m)
        })],
    );
    let state2 = state1
        .advance(m2, &ts(10), &policy)
        .expect("FIPS 205 root revokes compromised operational key");

    assert!(
        state2
            .resolve_current(
                &SigningOperation::SignA2aArtifact,
                "jacs-a2a-artifact-v1",
                &KeyPurpose::A2aArtifact,
                &ts(11),
            )
            .is_err(),
        "revoked operational Ed25519 key must no longer resolve"
    );

    // Publish and verify chained portable StatusCheckpointPayloads signed by the
    // FIPS-205-authorized status key!
    let status_authority = identity::StatusAuthority::PortableRootStatus {
        identity_anchor: anchor.clone(),
    };
    let cp0 = StatusCheckpointPayload {
        profile: "jacs-status-checkpoint-v1".into(),
        operation: SigningOperation::PublishStatusCheckpoint,
        purpose: KeyPurpose::Status,
        identity_anchor: anchor.clone(),
        status_authority: status_authority.clone(),
        authority_scope: AuthorityScope::Portable,
        status_sequence: 0,
        checkpoint_time: ts(1),
        complete_through: ts(1),
        lifecycle_sequence: 0,
        lifecycle_record_digest: state0.digest().to_string(),
        current_status_key_id: Some(status_record.key_id.clone()),
        revocation_epoch: 0,
        previous_status_checkpoint_digest: None,
    };
    let mut sig0 = LifecycleSignature {
        key_id: root.canonical_key_id(),
        algorithm: SLH_DSA_SHA2_128S_ALGORITHM.into(),
        value: String::new(),
    };
    sig0.value = identity::encode_binary(
        &root
            .sign_deterministic(&cp0.signature_input(&sig0).unwrap())
            .unwrap(),
    );
    verify_portable_status_checkpoint(&state0, None, None, &cp0, &sig0, &ts(1))
        .expect("genesis portable status checkpoint signed by FIPS 205 root verifies");

    let cp1 = StatusCheckpointPayload {
        profile: "jacs-status-checkpoint-v1".into(),
        operation: SigningOperation::PublishStatusCheckpoint,
        purpose: KeyPurpose::Status,
        identity_anchor: anchor.clone(),
        status_authority,
        authority_scope: AuthorityScope::Portable,
        status_sequence: 1,
        checkpoint_time: ts(12),
        complete_through: ts(12),
        lifecycle_sequence: 2,
        lifecycle_record_digest: state2.digest().to_string(),
        current_status_key_id: Some(status_record.key_id.clone()),
        revocation_epoch: 2,
        previous_status_checkpoint_digest: Some(cp0.digest().unwrap()),
    };
    let mut sig1 = LifecycleSignature {
        key_id: status_record.key_id.clone(),
        algorithm: "pq2025".into(),
        value: String::new(),
    };
    sig1.value = identity::encode_binary(
        &status_signer
            .sign(&cp1.signature_input(&sig1).unwrap())
            .unwrap(),
    );
    verify_portable_status_checkpoint(&state2, Some(&state0), Some(&cp0), &cp1, &sig1, &ts(12))
        .expect("chained status checkpoint signed by FIPS-205-authorized status key verifies");
}

#[test]
fn fips205_separated_root_blocks_direct_operational_use_and_api_request_bloat() {
    let root = deterministic_128s(0xC1);
    let bad_slh_api = deterministic_128s(0xC2);
    let policy = separated_delegation_policy(false);

    // 1. Reject using SLH-DSA for KeyPurpose::ApiRequest (prevents 8KB HTTP header UX break!).
    let slh_api_key = key_record(
        SLH_DSA_SHA2_128S_ALGORITHM,
        bad_slh_api.public_key(),
        vec![KeyPurpose::ApiRequest],
        None,
    );
    let mut bad_manifest = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: AGENT_ID.into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: key_record(
            SLH_DSA_SHA2_128S_ALGORITHM,
            root.public_key(),
            vec![KeyPurpose::IdentityRoot],
            None,
        ),
        independent_compromise_recovery: false,
        recovery_authorities: vec![],
        recovery_threshold: None,
        current_bindings: vec![CurrentBinding {
            operation: SigningOperation::AuthenticateHttpRequest,
            purpose: KeyPurpose::ApiRequest,
            signature_profile: "jacs-request-auth-v2".into(),
            canonical_key_id: slh_api_key.key_id.clone(),
            jacs_version: None,
            signer_lookup_id: None,
        }],
        keys: vec![slh_api_key],
        issued_at: ts(0),
        event: LifecycleEvent::Genesis {},
        signatures: vec![],
    };
    sign_manifest_with(
        &mut bad_manifest,
        &[(SLH_DSA_SHA2_128S_ALGORITHM, root.public_key(), |m| {
            root.sign_deterministic(m)
        })],
    );
    let anchor = IdentityAnchor::Portable {
        jacs_id: AGENT_ID.into(),
        genesis_manifest_digest: bad_manifest.digest().unwrap(),
        genesis_root_canonical_key_id: root.canonical_key_id(),
    };
    let err = StructuralLifecycleState::genesis(bad_manifest, &anchor, &ts(0), &policy)
        .expect_err("SLH-DSA key MUST NOT be authorized for HTTP ApiRequest");
    assert!(
        err.to_string().to_lowercase().contains("slh-dsa")
            || err.to_string().to_lowercase().contains("api_request"),
        "unexpected error: {err}"
    );

    // 2. Reject binding Separated FIPS 205 root directly to SignDocument.
    let mut direct_root_manifest = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: AGENT_ID.into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: key_record(
            SLH_DSA_SHA2_128S_ALGORITHM,
            root.public_key(),
            vec![KeyPurpose::Document, KeyPurpose::IdentityRoot],
            None,
        ),
        independent_compromise_recovery: false,
        recovery_authorities: vec![],
        recovery_threshold: None,
        current_bindings: vec![CurrentBinding {
            operation: SigningOperation::SignDocument,
            purpose: KeyPurpose::Document,
            signature_profile: "jacs-document-v2".into(),
            canonical_key_id: root.canonical_key_id(),
            jacs_version: None,
            signer_lookup_id: None,
        }],
        keys: vec![],
        issued_at: ts(0),
        event: LifecycleEvent::Genesis {},
        signatures: vec![],
    };
    sign_manifest_with(
        &mut direct_root_manifest,
        &[(SLH_DSA_SHA2_128S_ALGORITHM, root.public_key(), |m| {
            root.sign_deterministic(m)
        })],
    );
    let anchor2 = IdentityAnchor::Portable {
        jacs_id: AGENT_ID.into(),
        genesis_manifest_digest: direct_root_manifest.digest().unwrap(),
        genesis_root_canonical_key_id: root.canonical_key_id(),
    };
    assert!(
        StructuralLifecycleState::genesis(direct_root_manifest, &anchor2, &ts(0), &policy).is_err(),
        "Separated profile must forbid operational use of the cold FIPS 205 root"
    );

    // 3. Forged operational key signature cannot impersonate the FIPS 205 root!
    let rogue_ed = Ed25519DalekSigner::generate().unwrap();
    let pq_op = Pq2025Signer::generate().unwrap();
    let pq_rec = key_record(
        "pq2025",
        pq_op.public_key(),
        vec![KeyPurpose::Document],
        None,
    );
    let mut forged = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: AGENT_ID.into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: key_record(
            SLH_DSA_SHA2_128S_ALGORITHM,
            root.public_key(),
            vec![KeyPurpose::IdentityRoot],
            None,
        ),
        independent_compromise_recovery: false,
        recovery_authorities: vec![],
        recovery_threshold: None,
        current_bindings: vec![CurrentBinding {
            operation: SigningOperation::SignDocument,
            purpose: KeyPurpose::Document,
            signature_profile: "jacs-document-v2".into(),
            canonical_key_id: pq_rec.key_id.clone(),
            jacs_version: None,
            signer_lookup_id: None,
        }],
        keys: vec![pq_rec],
        issued_at: ts(0),
        event: LifecycleEvent::Genesis {},
        signatures: vec![],
    };
    sign_manifest_with(
        &mut forged,
        &[("ed25519", rogue_ed.public_key(), |m| rogue_ed.sign(m))],
    );
    let anchor3 = IdentityAnchor::Portable {
        jacs_id: AGENT_ID.into(),
        genesis_manifest_digest: forged.digest().unwrap(),
        genesis_root_canonical_key_id: root.canonical_key_id(),
    };
    assert!(
        StructuralLifecycleState::genesis(forged, &anchor3, &ts(0), &policy).is_err(),
        "manifest signed by rogue Ed25519 key instead of FIPS 205 root must fail"
    );
    // 4. Reject SLH-DSA operational key for KeyPurpose::Document AND compatibility root for ApiRequest.
    let slh_doc_key = key_record(
        SLH_DSA_SHA2_128S_ALGORITHM,
        bad_slh_api.public_key(),
        vec![KeyPurpose::Document],
        None,
    );
    let mut bad_doc_manifest = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: AGENT_ID.into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: key_record(
            SLH_DSA_SHA2_128S_ALGORITHM,
            root.public_key(),
            vec![KeyPurpose::IdentityRoot],
            None,
        ),
        independent_compromise_recovery: false,
        recovery_authorities: vec![],
        recovery_threshold: None,
        current_bindings: vec![CurrentBinding {
            operation: SigningOperation::SignDocument,
            purpose: KeyPurpose::Document,
            signature_profile: "jacs-document-v2".into(),
            canonical_key_id: slh_doc_key.key_id.clone(),
            jacs_version: None,
            signer_lookup_id: None,
        }],
        keys: vec![slh_doc_key],
        issued_at: ts(0),
        event: LifecycleEvent::Genesis {},
        signatures: vec![],
    };
    sign_manifest_with(
        &mut bad_doc_manifest,
        &[(SLH_DSA_SHA2_128S_ALGORITHM, root.public_key(), |m| {
            root.sign_deterministic(m)
        })],
    );
    let anchor4 = IdentityAnchor::Portable {
        jacs_id: AGENT_ID.into(),
        genesis_manifest_digest: bad_doc_manifest.digest().unwrap(),
        genesis_root_canonical_key_id: root.canonical_key_id(),
    };
    assert!(
        StructuralLifecycleState::genesis(bad_doc_manifest, &anchor4, &ts(0), &policy).is_err(),
        "SLH-DSA operational key must not be bound to SignDocument"
    );

    let compat_policy = LifecyclePolicy {
        profile_mode: IdentityProfileMode::LocalCompatibilityCombined,
        require_portable_status: false,
        allowed_bindings: vec![(
            SigningOperation::AuthenticateHttpRequest,
            "jacs-request-auth-v2".into(),
            KeyPurpose::ApiRequest,
        )],
    };
    let mut bad_compat_manifest = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: AGENT_ID.into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: key_record(
            SLH_DSA_SHA2_128S_ALGORITHM,
            root.public_key(),
            vec![KeyPurpose::ApiRequest, KeyPurpose::IdentityRoot],
            None,
        ),
        independent_compromise_recovery: false,
        recovery_authorities: vec![],
        recovery_threshold: None,
        current_bindings: vec![CurrentBinding {
            operation: SigningOperation::AuthenticateHttpRequest,
            purpose: KeyPurpose::ApiRequest,
            signature_profile: "jacs-request-auth-v2".into(),
            canonical_key_id: root.canonical_key_id(),
            jacs_version: None,
            signer_lookup_id: None,
        }],
        keys: vec![],
        issued_at: ts(0),
        event: LifecycleEvent::Genesis {},
        signatures: vec![],
    };
    sign_manifest_with(
        &mut bad_compat_manifest,
        &[(SLH_DSA_SHA2_128S_ALGORITHM, root.public_key(), |m| {
            root.sign_deterministic(m)
        })],
    );
    let anchor5 = IdentityAnchor::Portable {
        jacs_id: AGENT_ID.into(),
        genesis_manifest_digest: bad_compat_manifest.digest().unwrap(),
        genesis_root_canonical_key_id: root.canonical_key_id(),
    };
    assert!(
        StructuralLifecycleState::genesis(bad_compat_manifest, &anchor5, &ts(0), &compat_policy)
            .is_err(),
        "compatibility root using SLH-DSA must not be bound to ApiRequest"
    );
}

#[test]
fn fips205_cat5_256s_cold_root_full_end_to_end_genesis_and_delegation() {
    // Full NIST Category 5 (SLH-DSA-SHA2-256s, 64B pubkey) matching ML-DSA-87's Category 5 bar!
    let root256 = deterministic_256s(0xD1);
    let pq_op = Pq2025Signer::generate().unwrap();
    let ed_op = Ed25519DalekSigner::generate().unwrap();
    let policy = separated_delegation_policy(false);

    // 1. Genesis manifest signed by Cat 5 FIPS 205 root authorizing both pq2025 + ed25519.
    let pq_rec = key_record(
        "pq2025",
        pq_op.public_key(),
        vec![KeyPurpose::Document],
        Some(VERSION_PQ),
    );
    let ed_rec = key_record(
        "ed25519",
        ed_op.public_key(),
        vec![KeyPurpose::A2aArtifact],
        Some(VERSION_ED_1),
    );
    let mut keys = vec![pq_rec.clone(), ed_rec.clone()];
    keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    let mut bindings = vec![
        CurrentBinding {
            operation: SigningOperation::SignDocument,
            purpose: KeyPurpose::Document,
            signature_profile: "jacs-document-v2".into(),
            canonical_key_id: pq_rec.key_id.clone(),
            jacs_version: Some(VERSION_PQ.into()),
            signer_lookup_id: Some(format!("{AGENT_ID}:{VERSION_PQ}")),
        },
        CurrentBinding {
            operation: SigningOperation::SignA2aArtifact,
            purpose: KeyPurpose::A2aArtifact,
            signature_profile: "jacs-a2a-artifact-v1".into(),
            canonical_key_id: ed_rec.key_id.clone(),
            jacs_version: Some(VERSION_ED_1.into()),
            signer_lookup_id: Some(format!("{AGENT_ID}:{VERSION_ED_1}")),
        },
    ];
    bindings.sort_by(|a, b| a.operation.to_wire().cmp(&b.operation.to_wire()));

    let mut genesis = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: AGENT_ID.into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: key_record(
            SLH_DSA_SHA2_256S_ALGORITHM,
            root256.public_key(),
            vec![KeyPurpose::IdentityRoot],
            None,
        ),
        independent_compromise_recovery: false,
        recovery_authorities: vec![],
        recovery_threshold: None,
        current_bindings: bindings,
        keys,
        issued_at: ts(0),
        event: LifecycleEvent::Genesis {},
        signatures: vec![],
    };
    sign_manifest_with(
        &mut genesis,
        &[(SLH_DSA_SHA2_256S_ALGORITHM, root256.public_key(), |m| {
            root256.sign_deterministic(m)
        })],
    );

    // 2. Publish 64-byte FIPS 205 Cat 5 root + 64-hex genesis digest in a SINGLE 255-octet DNSSEC TXT!
    let txt = DnsInlinePublicKeyRecord {
        agent_id: AGENT_ID.into(),
        algorithm: SLH_DSA_SHA2_256S_ALGORITHM.into(),
        public_key: root256.public_key().to_vec(),
        genesis_digest: Some(genesis.digest().unwrap()),
    }
    .encode_txt()
    .unwrap();
    assert!(txt.len() <= DNS_TXT_MAX_SINGLE_STRING_BYTES);
    let dns_pin = DnsInlinePublicKeyRecord::parse_txt(&txt).unwrap();
    let anchor = dns_pin.bootstrap_identity_anchor(AGENT_ID).unwrap();

    let state = StructuralLifecycleState::genesis(genesis, &anchor, &ts(0), &policy)
        .expect("NIST Cat 5 SLH-DSA-SHA2-256s cold root genesis must verify");

    assert_eq!(
        state
            .resolve_current(
                &SigningOperation::SignDocument,
                "jacs-document-v2",
                &KeyPurpose::Document,
                &ts(1)
            )
            .unwrap()
            .algorithm,
        "pq2025"
    );
    assert_eq!(
        state
            .resolve_current(
                &SigningOperation::SignA2aArtifact,
                "jacs-a2a-artifact-v1",
                &KeyPurpose::A2aArtifact,
                &ts(1)
            )
            .unwrap()
            .algorithm,
        "ed25519"
    );
}

#[test]
fn fips205_rotate_root_migrates_existing_pq2025_root_to_cat5_slh_dsa_256s_preserving_anchor() {
    // Migration path: an existing agent whose genesis root was lattice-based `pq2025`
    // upgrades its cold IdentityRoot to hash-based FIPS 205 `slh-dsa-sha2-256s` via
    // `LifecycleEvent::RotateRoot` without changing its IdentityAnchor or operational UX.
    let old_pq_root = Pq2025Signer::generate().unwrap();
    let new_slh_root = deterministic_256s(0xE1);
    let doc_key = Pq2025Signer::generate().unwrap();
    let policy = separated_delegation_policy(false);

    let old_root_rec = key_record(
        "pq2025",
        old_pq_root.public_key(),
        vec![KeyPurpose::IdentityRoot],
        None,
    );
    let doc_rec = key_record(
        "pq2025",
        doc_key.public_key(),
        vec![KeyPurpose::Document],
        Some(VERSION_PQ),
    );
    let mut genesis = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: AGENT_ID.into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: old_root_rec.clone(),
        independent_compromise_recovery: false,
        recovery_authorities: vec![],
        recovery_threshold: None,
        current_bindings: vec![CurrentBinding {
            operation: SigningOperation::SignDocument,
            purpose: KeyPurpose::Document,
            signature_profile: "jacs-document-v2".into(),
            canonical_key_id: doc_rec.key_id.clone(),
            jacs_version: Some(VERSION_PQ.into()),
            signer_lookup_id: Some(format!("{AGENT_ID}:{VERSION_PQ}")),
        }],
        keys: vec![doc_rec.clone()],
        issued_at: ts(0),
        event: LifecycleEvent::Genesis {},
        signatures: vec![],
    };
    sign_manifest_with(
        &mut genesis,
        &[("pq2025", old_pq_root.public_key(), |m| old_pq_root.sign(m))],
    );
    let anchor = IdentityAnchor::Portable {
        jacs_id: AGENT_ID.into(),
        genesis_manifest_digest: genesis.digest().unwrap(),
        genesis_root_canonical_key_id: old_root_rec.key_id.clone(),
    };
    let state0 = StructuralLifecycleState::genesis(genesis, &anchor, &ts(0), &policy).unwrap();

    // Rotate root: old pq2025 root co-signs with new SLH-DSA-SHA2-256s root.
    let mut retired_old_root = old_root_rec.clone();
    retired_old_root.status = KeyStatus::Retired;
    retired_old_root.retirement = Some(Some(jacs_core::lifecycle::Retirement {
        declared_at: ts(5),
        reason_category: ReasonCategory::Superseded,
        lifecycle_sequence: 1,
    }));
    let new_root_rec = key_record(
        SLH_DSA_SHA2_256S_ALGORITHM,
        new_slh_root.public_key(),
        vec![KeyPurpose::IdentityRoot],
        None,
    );

    let mut m1 = next_manifest(
        &state0,
        LifecycleEvent::RotateRoot {
            old_root_key_id: old_root_rec.key_id.clone(),
            old_root_key_record_digest: old_root_rec.digest().unwrap(),
            retired_old_root,
            new_root: new_root_rec.clone(),
            retired_at: ts(5),
            reason_category: ReasonCategory::Superseded,
            binding_replacements: vec![],
        },
        5,
    );
    m1.identity_root = new_root_rec.clone();

    // Both old pq2025 root AND new FIPS 205 root sign the rotation manifest.
    m1.signatures = vec![
        LifecycleSignature {
            key_id: old_root_rec.key_id.clone(),
            algorithm: "pq2025".into(),
            value: String::new(),
        },
        LifecycleSignature {
            key_id: new_root_rec.key_id.clone(),
            algorithm: SLH_DSA_SHA2_256S_ALGORITHM.into(),
            value: String::new(),
        },
    ];
    m1.signatures.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    let sig_input = m1.signature_input().unwrap();
    for sig in &mut m1.signatures {
        if sig.key_id == old_root_rec.key_id {
            sig.value = identity::encode_binary(&old_pq_root.sign(&sig_input).unwrap());
        } else {
            sig.value =
                identity::encode_binary(&new_slh_root.sign_deterministic(&sig_input).unwrap());
        }
    }

    let state1 = state0
        .advance(m1, &ts(5), &policy)
        .expect("pq2025 -> SLH-DSA-SHA2-256s root migration must succeed");

    assert_eq!(
        state1.anchor(),
        &anchor,
        "IdentityAnchor must remain unchanged"
    );
    assert_eq!(
        state1.manifest().identity_root.algorithm,
        SLH_DSA_SHA2_256S_ALGORITHM
    );
    assert_eq!(
        state1
            .resolve_current(
                &SigningOperation::SignDocument,
                "jacs-document-v2",
                &KeyPurpose::Document,
                &ts(6)
            )
            .unwrap()
            .key_id,
        doc_rec.key_id,
        "operational document key remains uninterrupted across root migration"
    );
}

#[test]
fn dns_txt_inline_pubkey_rejects_malformed_and_duplicate_genesis_digest_pins() {
    let s128 = deterministic_128s(0xF1);
    let pk_b64 = identity::encode_binary(s128.public_key());
    let good_gd = format!("sha256:{}", "a".repeat(64));
    let good = format!(
        "v=jacs2; id={AGENT_ID}; alg={SLH_DSA_SHA2_128S_ALGORITHM}; pk={pk_b64}; gd={good_gd}"
    );
    assert!(DnsInlinePublicKeyRecord::parse_txt(&good).is_ok());

    for bad_gd in [
        format!("sha256:{}", "A".repeat(64)), // uppercase hex
        format!("sha256:{}", "a".repeat(63)), // too short
        format!("sha256:{}", "a".repeat(65)), // too long
        format!("sha512:{}", "a".repeat(64)), // wrong prefix
        format!("sha256:{}", "g".repeat(64)), // non-hex
        format!("{good_gd}; gd={good_gd}"),   // duplicate gd
    ] {
        let candidate = format!(
            "v=jacs2; id={AGENT_ID}; alg={SLH_DSA_SHA2_128S_ALGORITHM}; pk={pk_b64}; gd={bad_gd}"
        );
        assert!(
            DnsInlinePublicKeyRecord::parse_txt(&candidate).is_err(),
            "malformed/duplicate gd pin must be rejected: {candidate}"
        );
    }
}

#[test]
fn slh_dsa_in_manifest_keys_is_rejected_for_operational_signing_purpose() {
    let root = deterministic_128s(0xF2);
    let bad_op_slh = deterministic_128s(0xF3);
    let policy = separated_delegation_policy(false);

    let bad_op_rec = key_record(
        SLH_DSA_SHA2_128S_ALGORITHM,
        bad_op_slh.public_key(),
        vec![KeyPurpose::Document],
        Some(VERSION_PQ),
    );
    let mut genesis = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: AGENT_ID.into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: key_record(
            SLH_DSA_SHA2_128S_ALGORITHM,
            root.public_key(),
            vec![KeyPurpose::IdentityRoot],
            None,
        ),
        independent_compromise_recovery: false,
        recovery_authorities: vec![],
        recovery_threshold: None,
        current_bindings: vec![CurrentBinding {
            operation: SigningOperation::SignDocument,
            purpose: KeyPurpose::Document,
            signature_profile: "jacs-document-v2".into(),
            canonical_key_id: bad_op_rec.key_id.clone(),
            jacs_version: Some(VERSION_PQ.into()),
            signer_lookup_id: Some(format!("{AGENT_ID}:{VERSION_PQ}")),
        }],
        keys: vec![bad_op_rec],
        issued_at: ts(0),
        event: LifecycleEvent::Genesis {},
        signatures: vec![],
    };
    sign_manifest_with(
        &mut genesis,
        &[(SLH_DSA_SHA2_128S_ALGORITHM, root.public_key(), |m| {
            root.sign_deterministic(m)
        })],
    );
    let anchor = IdentityAnchor::Portable {
        jacs_id: AGENT_ID.into(),
        genesis_manifest_digest: genesis.digest().unwrap(),
        genesis_root_canonical_key_id: root.canonical_key_id(),
    };
    assert!(
        StructuralLifecycleState::genesis(genesis, &anchor, &ts(0), &policy).is_err(),
        "SLH-DSA in manifest.keys must be restricted to cold control-plane purposes"
    );
}
