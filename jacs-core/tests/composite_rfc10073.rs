//! Comprehensive tests for RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` across
//! `jacs-core`: KATs, DER canonicalization, component stripping/swapping, JOSE
//! isolation, encrypted envelopes, request-auth, key rotation policies,
//! agreements, and FIPS 205 SLH-DSA cold-root + DNSSEC delegation.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use jacs_core::agreements::{self, v3::AgreementAlgorithmV3};
use jacs_core::composite::{
    COMPOSITE_MLDSA87_P384_ALGORITHM, COMPOSITE_MLDSA87_P384_LABEL,
    COMPOSITE_MLDSA87_P384_MAX_SIGNATURE_SIZE, COMPOSITE_MLDSA87_P384_PKCS8_DER_SIZE,
    COMPOSITE_MLDSA87_P384_PRIVATE_KEY_SIZE, COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE,
    COMPOSITE_MLDSA87_P384_RFC_NAME, COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE,
    CompositeMldsa87P384Signer, build_message_representative,
};
use jacs_core::dns_pubkey::DnsInlinePublicKeyRecord;
use jacs_core::identity::{
    self, JacsTime, KeyPurpose, canonical_algorithm, canonical_key_id, verify_signature,
};
use jacs_core::jose;
use jacs_core::lifecycle::{
    CurrentBinding, IdentityManifest, IdentityProfileMode, KeyRecord, KeyStatus, LegacyBinding,
    LifecycleEvent, LifecyclePolicy, LifecycleSignature, RecoveryAuthority,
    StructuralLifecycleState,
};
use jacs_core::request_auth::{
    build_request_auth_header_at,
    verify_request_auth_header_with_trusted_key_and_algorithm_without_replay,
};
use jacs_core::sign::{
    DetachedSigner, ML_DSA_87_PUBLIC_KEY_SIZE, ML_DSA_87_SIGNATURE_SIZE, SigningAlgorithm,
    public_key_pem,
};
use jacs_core::signing::SigningOperation;
use jacs_core::slh_dsa::SLH_DSA_SHA2_256S_ALGORITHM;
use jacs_core::{CoreAgent, CoreError, SlhDsaSha2_256sSigner, UnlockSecret, verify_key_rotation};
use secrecy::SecretBox;
use serde_json::json;

#[test]
fn algorithm_wire_tokens_and_aliases() {
    assert_eq!(
        SigningAlgorithm::CompositeMldsa87P384.as_str(),
        "mldsa87-ecdsa-p384-sha512"
    );
    assert!(SigningAlgorithm::CompositeMldsa87P384.is_post_quantum());
    assert!(SigningAlgorithm::Pq2025.is_post_quantum());
    assert!(!SigningAlgorithm::Ed25519.is_post_quantum());
    assert!(!SigningAlgorithm::Es256.is_post_quantum());

    for token in [
        "mldsa87-ecdsa-p384-sha512",
        "id-MLDSA87-ECDSA-P384-SHA512",
        "MLDSA87-ECDSA-P384-SHA512",
    ] {
        assert_eq!(
            SigningAlgorithm::from_wire_str(token),
            Some(SigningAlgorithm::CompositeMldsa87P384)
        );
        assert_eq!(
            canonical_algorithm(token).unwrap(),
            COMPOSITE_MLDSA87_P384_ALGORITHM
        );
    }

    // Serde round-trip uses canonical lowercase wire identifier.
    let encoded = serde_json::to_string(&SigningAlgorithm::CompositeMldsa87P384).unwrap();
    assert_eq!(encoded, "\"mldsa87-ecdsa-p384-sha512\"");
    let decoded: SigningAlgorithm = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, SigningAlgorithm::CompositeMldsa87P384);
}

#[test]
fn rfc10073_preimage_layout_and_kat_verification() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "fixtures/rfc10073-mldsa87-ecdsa-p384-sha512-vector.json"
    ))
    .unwrap();
    let m = STANDARD.decode(vector["m"].as_str().unwrap()).unwrap();
    let ctx = STANDARD.decode(vector["ctx"].as_str().unwrap()).unwrap();
    let pk = STANDARD.decode(vector["pk"].as_str().unwrap()).unwrap();
    let sk = STANDARD.decode(vector["sk"].as_str().unwrap()).unwrap();
    let sk_pkcs8 = STANDARD
        .decode(vector["sk_pkcs8"].as_str().unwrap())
        .unwrap();
    let sig = STANDARD.decode(vector["s"].as_str().unwrap()).unwrap();
    let sig_ctx = STANDARD
        .decode(vector["sWithContext"].as_str().unwrap())
        .unwrap();

    // Check M' = Prefix (32) || Label (33) || len(ctx) (1) || ctx || SHA-512(m) (64)
    let m_prime_empty = build_message_representative(&m, &[]).unwrap();
    assert_eq!(m_prime_empty.len(), 32 + 33 + 1 + 64);
    assert_eq!(&m_prime_empty[..32], b"CompositeAlgorithmSignatures2025");
    assert_eq!(&m_prime_empty[32..65], COMPOSITE_MLDSA87_P384_LABEL);
    assert_eq!(m_prime_empty[65], 0);

    let m_prime_ctx = build_message_representative(&m, &ctx).unwrap();
    assert_eq!(m_prime_ctx.len(), 32 + 33 + 1 + ctx.len() + 64);
    assert_eq!(m_prime_ctx[65] as usize, ctx.len());
    assert_eq!(&m_prime_ctx[66..66 + ctx.len()], ctx.as_slice());

    // Official RFC 10073 Appendix E signatures (which carry high-S ECDSA P-384 values)
    // verify via the RFC 10073 EUF-CMA primitive entry points.
    CompositeMldsa87P384Signer::verify(&pk, &m, &sig).unwrap();
    CompositeMldsa87P384Signer::verify_with_context(&pk, &m, &sig_ctx, &ctx).unwrap();

    // JACS protocol control-plane verifier (`identity::verify_signature`) enforces strict
    // low-S non-malleability: rejects high-S KAT `sig`, accepts JACS-emitted low-S signatures.
    assert!(matches!(
        verify_signature(COMPOSITE_MLDSA87_P384_ALGORITHM, &pk, &m, &sig),
        Err(CoreError::SignatureInvalid(_))
    ));

    // Re-importing from PKCS#8 and raw sk yields identical canonical key IDs and public keys,
    // and newly signed low-S signatures pass both RFC 10073 and strict TP-07 verifiers.
    let from_raw = CompositeMldsa87P384Signer::from_private_bytes(&sk).unwrap();
    let from_pkcs8 = CompositeMldsa87P384Signer::from_pkcs8_der(&sk_pkcs8).unwrap();
    assert_eq!(from_raw.public_key(), from_pkcs8.public_key());
    assert_eq!(from_raw.public_key(), pk.as_slice());
    let fresh_low_s = from_raw.sign(&m).unwrap();
    verify_signature(COMPOSITE_MLDSA87_P384_ALGORITHM, &pk, &m, &fresh_low_s).unwrap();
    verify_signature(COMPOSITE_MLDSA87_P384_RFC_NAME, &pk, &m, &fresh_low_s).unwrap();
    let key_id = canonical_key_id(COMPOSITE_MLDSA87_P384_ALGORITHM, &pk).unwrap();
    assert!(key_id.starts_with("jacs-key-v1:mldsa87-ecdsa-p384-sha512:"));
    assert_eq!(
        canonical_key_id(COMPOSITE_MLDSA87_P384_RFC_NAME, &pk).unwrap(),
        key_id
    );
}

#[test]
fn component_key_swapping_and_non_canonical_der_rejected() {
    let signer_a = CompositeMldsa87P384Signer::generate().unwrap();
    let signer_b = CompositeMldsa87P384Signer::generate().unwrap();
    let pk_a = signer_a.public_key();
    let pk_b = signer_b.public_key();
    let msg = b"strict composite non-separability check";

    let sig_a = signer_a.sign(msg).unwrap();
    let sig_b = signer_b.sign(msg).unwrap();

    // Mix ML-DSA key from A with P-384 key from B: neither sig_a nor sig_b can verify.
    let mut mixed_pk = Vec::with_capacity(COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE);
    mixed_pk.extend_from_slice(&pk_a[..ML_DSA_87_PUBLIC_KEY_SIZE]);
    mixed_pk.extend_from_slice(&pk_b[ML_DSA_87_PUBLIC_KEY_SIZE..]);
    assert!(CompositeMldsa87P384Signer::verify(&mixed_pk, msg, &sig_a).is_err());
    assert!(CompositeMldsa87P384Signer::verify(&mixed_pk, msg, &sig_b).is_err());

    // Mix ML-DSA signature from A with ECDSA signature from B under pk_a: MUST fail.
    let mut mixed_sig = Vec::new();
    mixed_sig.extend_from_slice(&sig_a[..ML_DSA_87_SIGNATURE_SIZE]);
    mixed_sig.extend_from_slice(&sig_b[ML_DSA_87_SIGNATURE_SIZE..]);
    assert!(CompositeMldsa87P384Signer::verify(pk_a, msg, &mixed_sig).is_err());

    // Non-canonical DER ECDSA (long-form 0x81 length byte on SEQUENCE) MUST fail.
    let orig_der = &sig_a[ML_DSA_87_SIGNATURE_SIZE..];
    assert_eq!(orig_der[0], 0x30);
    let mut non_canonical = sig_a[..ML_DSA_87_SIGNATURE_SIZE].to_vec();
    non_canonical.push(0x30);
    non_canonical.push(0x81); // non-minimal long-form length for <128 bytes
    non_canonical.push(orig_der[1]);
    non_canonical.extend_from_slice(&orig_der[2..]);
    assert!(CompositeMldsa87P384Signer::verify(pk_a, msg, &non_canonical).is_err());

    // Extra superfluous leading zero on INTEGER r in DER MUST fail.
    let mut padded_r = sig_a[..ML_DSA_87_SIGNATURE_SIZE].to_vec();
    let r_len = orig_der[3] as usize;
    let mut bad_der = Vec::new();
    bad_der.push(0x30);
    bad_der.push(orig_der[1] + 1);
    bad_der.push(0x02);
    bad_der.push((r_len + 1) as u8);
    bad_der.push(0x00); // superfluous leading zero
    bad_der.extend_from_slice(&orig_der[4..]);
    padded_r.extend_from_slice(&bad_der);
    assert!(CompositeMldsa87P384Signer::verify(pk_a, msg, &padded_r).is_err());
}

#[test]
fn rfc9964_pure_mldsa87_jose_rejects_composite_keys() {
    let signer = CompositeMldsa87P384Signer::generate().unwrap();
    // Pure ML-DSA-87 JWK requires exact 2592-byte key; composite 2689-byte key must fail.
    assert!(matches!(
        jose::mldsa87_public_jwk(signer.public_key()),
        Err(CoreError::MalformedKey(_))
    ));
}

#[test]
fn core_agent_document_envelope_pem_and_request_auth_roundtrip() {
    let mut agent = CoreAgent::ephemeral(SigningAlgorithm::CompositeMldsa87P384).unwrap();
    assert_eq!(agent.algorithm(), SigningAlgorithm::CompositeMldsa87P384);
    assert_eq!(
        agent.public_key().len(),
        COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE
    );

    // Public key PEM uses standard RFC 10073 SPKI DER.
    let pem = public_key_pem(agent.public_key(), agent.algorithm()).unwrap();
    assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
    let pem_b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let pem_der = STANDARD.decode(&pem_b64).unwrap();
    assert_eq!(pem_der.len(), COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE);
    assert_eq!(
        CompositeMldsa87P384Signer::decode_spki_der(&pem_der).unwrap(),
        agent.public_key()
    );

    // Sign and verify JACS document v2.
    let doc = json!({
        "jacsType": "message",
        "body": "Signed with RFC 10073 ML-DSA-87 + ECDSA-P384-SHA512"
    });
    let signed = agent.sign_message(&doc).unwrap();
    assert_eq!(
        signed["jacsSignature"]["signingAlgorithm"],
        "mldsa87-ecdsa-p384-sha512"
    );
    let outcome = CoreAgent::verify_with_key(
        &signed,
        agent.public_key(),
        SigningAlgorithm::CompositeMldsa87P384,
    )
    .unwrap();
    assert!(outcome.valid);

    // Wrong algorithm on verify must fail closed (no cross-algorithm confusion).
    assert!(
        CoreAgent::verify_with_key(&signed, agent.public_key(), SigningAlgorithm::Pq2025).is_err()
    );

    // Export encrypted material (V2 Argon2id + AES-256-GCM) and restore from password.
    let password = "Correct-Horse-Battery-Staple-2026!";
    let material = agent.export_encrypted_material(password).unwrap();
    assert_eq!(material.algorithm, SigningAlgorithm::CompositeMldsa87P384);
    let material_json = serde_json::to_vec(&material).unwrap();
    // Comfortably under HAI's 128 KiB JSON / 64 KiB recovery ciphertext caps.
    assert!(material_json.len() < 16 * 1024);
    assert!(material.encrypted_private_key.len() < 4 * 1024);

    let mut restored =
        CoreAgent::from_encrypted_material(material.clone(), UnlockSecret::Password(password))
            .unwrap();
    assert_eq!(restored.public_key(), agent.public_key());
    let signed2 = restored.sign_message(&doc).unwrap();
    assert!(
        CoreAgent::verify_with_key(
            &signed2,
            agent.public_key(),
            SigningAlgorithm::CompositeMldsa87P384,
        )
        .unwrap()
        .valid
    );

    // Restore from raw PKCS#8 DER (115 bytes) via UnlockSecret::RawPrivateKey.
    let raw_sk = agent.export_encrypted_material(password).unwrap();
    let decrypted =
        jacs_core::envelope::decrypt_private_key(&raw_sk.encrypted_private_key, password).unwrap();
    assert_eq!(
        decrypted.as_slice().len(),
        COMPOSITE_MLDSA87_P384_PRIVATE_KEY_SIZE
    );
    let temp_signer = CompositeMldsa87P384Signer::from_private_bytes(decrypted.as_slice()).unwrap();
    let pkcs8 = temp_signer.export_pkcs8_der().unwrap();
    assert_eq!(pkcs8.len(), COMPOSITE_MLDSA87_P384_PKCS8_DER_SIZE);
    let mut from_pkcs8_agent = CoreAgent::from_encrypted_material(
        material,
        UnlockSecret::RawPrivateKey(SecretBox::new(Box::new(pkcs8.to_vec()))),
    )
    .unwrap();
    let signed3 = from_pkcs8_agent.sign_message(&doc).unwrap();
    assert!(
        CoreAgent::verify_with_key(
            &signed3,
            agent.public_key(),
            SigningAlgorithm::CompositeMldsa87P384,
        )
        .unwrap()
        .valid
    );

    // Request-auth header round-trip.
    let exported = agent.export_agent();
    let key_id = format!(
        "{}:{}",
        exported["jacsId"].as_str().unwrap(),
        exported["jacsVersion"].as_str().unwrap()
    );
    let now = 1_796_256_000u64;
    let auth_header = build_request_auth_header_at(
        &agent,
        "POST",
        "https://api.hai.ai/v1/messages",
        b"{\"hello\":\"pq-hybrid\"}",
        "api.hai.ai",
        now,
    )
    .unwrap();
    let verified = verify_request_auth_header_with_trusted_key_and_algorithm_without_replay(
        &auth_header,
        agent.public_key(),
        SigningAlgorithm::CompositeMldsa87P384,
        &key_id,
        "POST",
        "https://api.hai.ai/v1/messages",
        b"{\"hello\":\"pq-hybrid\"}",
        "api.hai.ai",
        60,
        now + 5,
    )
    .unwrap();
    assert_eq!(verified.signing_algorithm, "mldsa87-ecdsa-p384-sha512");
}

#[test]
fn key_rotation_policy_enforces_monotonic_upgrade_and_blocks_downgrade() {
    // 1. Ed25519 -> CompositeMldsa87P384 upgrade allowed.
    let ed_agent = CoreAgent::ephemeral(SigningAlgorithm::Ed25519).unwrap();
    let old_ed_pk = ed_agent.public_key().to_vec();
    let old_ed_doc = ed_agent.export_agent();
    let rotated_from_ed = ed_agent
        .prepare_key_rotation(Some(SigningAlgorithm::CompositeMldsa87P384))
        .unwrap();
    assert_eq!(
        rotated_from_ed.algorithm(),
        SigningAlgorithm::CompositeMldsa87P384
    );
    verify_key_rotation(
        &old_ed_doc,
        &old_ed_pk,
        SigningAlgorithm::Ed25519,
        &rotated_from_ed.agent(),
        rotated_from_ed.public_key(),
        SigningAlgorithm::CompositeMldsa87P384,
    )
    .unwrap();

    // 2. Pq2025 -> CompositeMldsa87P384 upgrade allowed.
    let pq_agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let old_pq_pk = pq_agent.public_key().to_vec();
    let old_pq_doc = pq_agent.export_agent();
    let rotated_from_pq = pq_agent
        .prepare_key_rotation(Some(SigningAlgorithm::CompositeMldsa87P384))
        .unwrap();
    assert_eq!(
        rotated_from_pq.algorithm(),
        SigningAlgorithm::CompositeMldsa87P384
    );
    verify_key_rotation(
        &old_pq_doc,
        &old_pq_pk,
        SigningAlgorithm::Pq2025,
        &rotated_from_pq.agent(),
        rotated_from_pq.public_key(),
        SigningAlgorithm::CompositeMldsa87P384,
    )
    .unwrap();

    // 3. CompositeMldsa87P384 -> None preserves CompositeMldsa87P384.
    let comp_agent = CoreAgent::ephemeral(SigningAlgorithm::CompositeMldsa87P384).unwrap();
    let old_comp_pk = comp_agent.public_key().to_vec();
    let old_comp_doc = comp_agent.export_agent();
    let rotated_default = comp_agent.prepare_key_rotation(None).unwrap();
    assert_eq!(
        rotated_default.algorithm(),
        SigningAlgorithm::CompositeMldsa87P384
    );
    verify_key_rotation(
        &old_comp_doc,
        &old_comp_pk,
        SigningAlgorithm::CompositeMldsa87P384,
        &rotated_default.agent(),
        rotated_default.public_key(),
        SigningAlgorithm::CompositeMldsa87P384,
    )
    .unwrap();

    // 4. CompositeMldsa87P384 -> Pq2025 / Ed25519 / Es256 hot-key downgrade MUST fail.
    for forbidden in [
        SigningAlgorithm::Pq2025,
        SigningAlgorithm::Ed25519,
        SigningAlgorithm::Es256,
    ] {
        assert!(
            matches!(
                comp_agent.prepare_key_rotation(Some(forbidden)),
                Err(CoreError::UnsupportedAlgorithm(_))
            ),
            "hot-key rotation from composite to {forbidden:?} must be rejected"
        );
    }
}

#[test]
fn agreements_v2_post_quantum_strength_and_v3_algorithm_enum() {
    let mut comp_agent = CoreAgent::ephemeral(SigningAlgorithm::CompositeMldsa87P384).unwrap();
    let mut pq_agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let comp_id = comp_agent.export_agent()["jacsId"]
        .as_str()
        .unwrap()
        .to_string();
    let pq_id = pq_agent.export_agent()["jacsId"]
        .as_str()
        .unwrap()
        .to_string();

    let agreement = agreements::v2::create(
        &mut comp_agent,
        &json!({
            "title": "Hybrid + PQ2025 Agreement",
            "description": "Heterogeneous PQ + RFC 10073 composite agreement test",
            "terms": "Both parties agree under post-quantum strength.",
            "termsFormat": "text/plain",
            "parties": [
                {"agentId": comp_id, "agentType": "ai", "role": "signer"},
                {"agentId": pq_id, "agentType": "ai", "role": "signer"}
            ],
            "signaturePolicy": {
                "partyQuorum": "all",
                "minimumStrength": "post-quantum",
                "requiredAlgorithms": ["pq2025", "mldsa87-ecdsa-p384-sha512"]
            },
            "controllers": [comp_id]
        }),
    )
    .unwrap();

    let signed_once = agreements::v2::sign(&mut comp_agent, &agreement, "signer").unwrap();
    let signed_both = agreements::v2::sign(&mut pq_agent, &signed_once, "signer").unwrap();
    jacs_core::schema::validate_agreement_v2_document(&signed_both).unwrap();

    let report = agreements::v2::verify(
        &signed_both,
        &[
            (
                comp_id.as_str(),
                comp_agent.public_key(),
                SigningAlgorithm::CompositeMldsa87P384,
            ),
            (
                pq_id.as_str(),
                pq_agent.public_key(),
                SigningAlgorithm::Pq2025,
            ),
        ],
    )
    .unwrap();
    assert_eq!(
        report["valid"],
        json!(true),
        "heterogeneous composite + pq2025 agreement must verify: {report}"
    );

    // Agreement v3 enum serialization matches schema vocabulary.
    let v3_alg = AgreementAlgorithmV3::from(SigningAlgorithm::CompositeMldsa87P384);
    assert_eq!(v3_alg.as_str(), "mldsa87-ecdsa-p384-sha512");
    assert_eq!(
        serde_json::to_string(&v3_alg).unwrap(),
        "\"mldsa87-ecdsa-p384-sha512\""
    );
}

#[test]
fn slh_dsa_cold_root_dnssec_txt_delegates_hot_composite_operational_key() {
    let cold_root = SlhDsaSha2_256sSigner::from_seed(&[0x31; 32], &[0x32; 32], &[0x33; 32]);
    let recovery = SlhDsaSha2_256sSigner::from_seed(&[0x41; 32], &[0x42; 32], &[0x43; 32]);
    let hot_composite = CompositeMldsa87P384Signer::generate().unwrap();

    let agent_id = "11111111-1111-4111-8111-111111111111";
    let version_id = "11111111-1111-4111-8111-111111111112";
    let root_key_id =
        canonical_key_id(SLH_DSA_SHA2_256S_ALGORITHM, cold_root.public_key()).unwrap();
    let hot_key_id =
        canonical_key_id(COMPOSITE_MLDSA87_P384_ALGORITHM, hot_composite.public_key()).unwrap();

    // 1. Direct inline DNSSEC TXT for a 2,689-byte composite key MUST be rejected
    //    (> 255-octet RFC 1035 single-string limit; use hash-pin + HTTPS discovery).
    let oversized_inline = DnsInlinePublicKeyRecord {
        agent_id: agent_id.into(),
        algorithm: COMPOSITE_MLDSA87_P384_ALGORITHM.into(),
        public_key: hot_composite.public_key().to_vec(),
        genesis_digest: None,
    };
    assert!(oversized_inline.encode_txt().is_err());

    // 2. Compact 64-byte SLH-DSA-SHA2-256s cold root fits in a single 255-octet
    //    v=jacs2 DNSSEC TXT record and signs a genesis manifest authorizing the
    //    hot RFC 10073 composite operational key.
    let issued_at = JacsTime::parse("2026-12-01T00:00:00Z").unwrap();
    let hot_record = KeyRecord {
        key_id: hot_key_id.clone(),
        algorithm: COMPOSITE_MLDSA87_P384_ALGORITHM.into(),
        public_key: identity::encode_binary(hot_composite.public_key()),
        purposes: vec![KeyPurpose::ApiRequest, KeyPurpose::Document],
        legacy_bindings: vec![LegacyBinding {
            jacs_version: version_id.into(),
            signer_lookup_id: format!("{agent_id}:{version_id}"),
            legacy_hash_profile: "jacs-core-raw-public-key-hash-v1".into(),
            legacy_public_key_material: None,
            public_key_hash: jacs_core::verify::sha256_hex(hot_composite.public_key()),
        }],
        status: KeyStatus::Active,
        not_before: issued_at.clone(),
        not_after: None,
        retirement: None,
        revocation: None,
    };
    let mut genesis = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: agent_id.into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: KeyRecord {
            key_id: root_key_id.clone(),
            algorithm: SLH_DSA_SHA2_256S_ALGORITHM.into(),
            public_key: identity::encode_binary(cold_root.public_key()),
            purposes: vec![KeyPurpose::IdentityRoot],
            legacy_bindings: vec![],
            status: KeyStatus::Active,
            not_before: issued_at.clone(),
            not_after: None,
            retirement: None,
            revocation: None,
        },
        independent_compromise_recovery: true,
        recovery_authorities: vec![RecoveryAuthority {
            key_id: recovery.canonical_key_id(),
            algorithm: SLH_DSA_SHA2_256S_ALGORITHM.into(),
            public_key: identity::encode_binary(recovery.public_key()),
            status: KeyStatus::Active,
            not_before: issued_at.clone(),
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
                canonical_key_id: hot_key_id.clone(),
                jacs_version: Some(version_id.into()),
                signer_lookup_id: Some(format!("{agent_id}:{version_id}")),
            },
            CurrentBinding {
                operation: SigningOperation::SignDocument,
                purpose: KeyPurpose::Document,
                signature_profile: "jacs-document-v2".into(),
                canonical_key_id: hot_key_id.clone(),
                jacs_version: Some(version_id.into()),
                signer_lookup_id: Some(format!("{agent_id}:{version_id}")),
            },
        ],
        keys: vec![hot_record],
        issued_at: issued_at.clone(),
        event: LifecycleEvent::Genesis {},
        signatures: vec![LifecycleSignature {
            key_id: root_key_id.clone(),
            algorithm: SLH_DSA_SHA2_256S_ALGORITHM.into(),
            value: String::new(),
        }],
    };
    let sig_input = genesis.signature_input().unwrap();
    let root_sig = cold_root.sign(&sig_input).unwrap();
    genesis.signatures[0].value = identity::encode_binary(&root_sig);

    let policy = LifecyclePolicy {
        profile_mode: IdentityProfileMode::Separated,
        require_portable_status: false,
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
        ],
    };

    let dns_root = DnsInlinePublicKeyRecord {
        agent_id: agent_id.into(),
        algorithm: SLH_DSA_SHA2_256S_ALGORITHM.into(),
        public_key: cold_root.public_key().to_vec(),
        genesis_digest: Some(genesis.digest().unwrap()),
    };
    let txt = dns_root.encode_txt().unwrap();
    assert!(
        txt.len() <= 255,
        "SLH-DSA-256s + gd TXT must fit 255 octets"
    );
    let parsed = DnsInlinePublicKeyRecord::parse_txt(&txt).unwrap();
    assert_eq!(parsed, dns_root);
    let anchor = parsed.bootstrap_identity_anchor(agent_id).unwrap();

    let state = StructuralLifecycleState::genesis(genesis, &anchor, &issued_at, &policy).unwrap();
    assert_eq!(state.digest(), dns_root.genesis_digest.as_deref().unwrap());

    // Hot composite key signs an operational payload verified against the manifest record.
    let payload = b"delegated hot RFC 10073 composite signature";
    let sig = hot_composite.sign(payload).unwrap();
    assert!(sig.len() <= COMPOSITE_MLDSA87_P384_MAX_SIGNATURE_SIZE);
    verify_signature(
        COMPOSITE_MLDSA87_P384_ALGORITHM,
        hot_composite.public_key(),
        payload,
        &sig,
    )
    .unwrap();
}

/// SEC 2 / FIPS 186-5 secp384r1 group order `n` (48 bytes big-endian).
const P384_ORDER: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

fn sub_be_48(a: &[u8; 48], b: &[u8; 48]) -> [u8; 48] {
    let mut out = [0u8; 48];
    let mut borrow: u16 = 0;
    for i in (0..48).rev() {
        let ai = u16::from(a[i]);
        let bi = u16::from(b[i]) + borrow;
        if ai >= bi {
            out[i] = (ai - bi) as u8;
            borrow = 0;
        } else {
            out[i] = (ai + 256 - bi) as u8;
            borrow = 1;
        }
    }
    assert_eq!(borrow, 0, "subtraction underflow");
    out
}

fn encode_der_uint(bytes: &[u8]) -> Vec<u8> {
    let mut trimmed = bytes;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    let mut out = Vec::with_capacity(trimmed.len() + 3);
    out.push(0x02);
    if trimmed[0] & 0x80 != 0 {
        out.push((trimmed.len() + 1) as u8);
        out.push(0x00);
    } else {
        out.push(trimmed.len() as u8);
    }
    out.extend_from_slice(trimmed);
    out
}

fn encode_der_ecdsa_sig(r: &[u8], s: &[u8]) -> Vec<u8> {
    let r_der = encode_der_uint(r);
    let s_der = encode_der_uint(s);
    let mut out = Vec::with_capacity(2 + r_der.len() + s_der.len());
    out.push(0x30);
    out.push((r_der.len() + s_der.len()) as u8);
    out.extend_from_slice(&r_der);
    out.extend_from_slice(&s_der);
    out
}

/// Minimal DER TLV reader returning `(tag, full_tlv_slice, value_slice, rest)`.
fn read_der_tlv(input: &[u8]) -> (u8, &[u8], &[u8], &[u8]) {
    assert!(input.len() >= 2, "truncated DER TLV");
    let tag = input[0];
    let (len, header_len) = if input[1] & 0x80 == 0 {
        (input[1] as usize, 2usize)
    } else {
        let n = (input[1] & 0x7f) as usize;
        assert!((1..=4).contains(&n) && input.len() >= 2 + n);
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + n)
    };
    let end = header_len + len;
    assert!(input.len() >= end, "DER TLV overflows buffer");
    (tag, &input[..end], &input[header_len..end], &input[end..])
}

#[test]
fn rfc10073_x5c_self_signed_certificate_verifies_and_detects_tampering() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "fixtures/rfc10073-mldsa87-ecdsa-p384-sha512-vector.json"
    ))
    .unwrap();
    let pk = STANDARD.decode(vector["pk"].as_str().unwrap()).unwrap();
    let x5c = STANDARD.decode(vector["x5c"].as_str().unwrap()).unwrap();

    // Parse X.509 Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_tag, _, cert_body, cert_rest) = read_der_tlv(&x5c);
    assert_eq!(cert_tag, 0x30);
    assert!(cert_rest.is_empty());

    let (tbs_tag, tbs_full, _, after_tbs) = read_der_tlv(cert_body);
    assert_eq!(tbs_tag, 0x30);

    let (alg_tag, alg_full, _, after_alg) = read_der_tlv(after_tbs);
    assert_eq!(alg_tag, 0x30);
    // Exact RFC 10073 AlgorithmIdentifier with absent parameters (no NULL).
    assert_eq!(
        alg_full,
        &[
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31
        ]
    );

    let (sig_tag, _, sig_bits, after_sig) = read_der_tlv(after_alg);
    assert_eq!(sig_tag, 0x03);
    assert!(after_sig.is_empty());
    assert_eq!(sig_bits[0], 0x00, "BIT STRING unused bits must be 0");
    let cert_sig = &sig_bits[1..];

    // Live cryptographic verification of the official RFC 10073 self-signed certificate!
    CompositeMldsa87P384Signer::verify(&pk, tbs_full, cert_sig)
        .expect("RFC 10073 Appendix E self-signed x5c certificate must verify");

    // Flipping a single bit in tbsCertificate must fail verification.
    let mut tampered_tbs = tbs_full.to_vec();
    tampered_tbs[10] ^= 0x01;
    assert!(matches!(
        CompositeMldsa87P384Signer::verify(&pk, &tampered_tbs, cert_sig),
        Err(CoreError::SignatureInvalid(_))
    ));
}

#[test]
fn adversarial_ecdsa_der_low_s_signing_and_high_s_euf_cma_interop() {
    let signer = CompositeMldsa87P384Signer::generate().unwrap();
    let pk = signer.public_key();
    let msg = b"adversarial DER and low-S/high-S test message";

    // 1. Every signature we emit must be canonical low-S DER.
    let mut sample_sig = Vec::new();
    for i in 0..20u8 {
        let mut iter_msg = msg.to_vec();
        iter_msg.push(i);
        let sig = signer.sign(&iter_msg).unwrap();
        CompositeMldsa87P384Signer::verify(pk, &iter_msg, &sig).unwrap();
        let ec_der = &sig[ML_DSA_87_SIGNATURE_SIZE..];
        let parsed = p384::ecdsa::Signature::from_der(ec_der).unwrap();
        assert_eq!(parsed.to_der().as_bytes(), ec_der);
        assert_eq!(
            parsed.normalize_s(),
            parsed,
            "emitted ECDSA P-384 signature #{i} must be normalized to low-S"
        );
        if i == 0 {
            sample_sig = sig;
        }
    }

    // 2. Construct the high-S counterpart (r, n - s) for sample_sig: per RFC 10073
    //    EUF-CMA interoperability, verification MUST accept valid canonical high-S DER.
    let mut iter0_msg = msg.to_vec();
    iter0_msg.push(0);
    let orig_ec =
        p384::ecdsa::Signature::from_der(&sample_sig[ML_DSA_87_SIGNATURE_SIZE..]).unwrap();
    let orig_rs = orig_ec.to_bytes();
    let r_bytes: [u8; 48] = orig_rs[..48].try_into().unwrap();
    let s_bytes: [u8; 48] = orig_rs[48..].try_into().unwrap();
    let high_s = sub_be_48(&P384_ORDER, &s_bytes);
    assert_ne!(high_s, s_bytes);

    let mut high_s_composite = sample_sig[..ML_DSA_87_SIGNATURE_SIZE].to_vec();
    high_s_composite.extend_from_slice(&encode_der_ecdsa_sig(&r_bytes, &high_s));
    CompositeMldsa87P384Signer::verify(pk, &iter0_msg, &high_s_composite)
        .expect("RFC 10073 verifier must accept canonical high-S ECDSA DER");

    // 3. Adversarial malformed / out-of-range ECDSA DER encodings MUST ALL fail closed.
    let mldsa_part = &sample_sig[..ML_DSA_87_SIGNATURE_SIZE];
    let zero_48 = [0u8; 48];
    let one_48 = {
        let mut b = [0u8; 48];
        b[47] = 1;
        b
    };

    let mut bad_trad_cases: Vec<(&str, Vec<u8>)> = vec![
        ("r=0", encode_der_ecdsa_sig(&zero_48, &s_bytes)),
        ("s=0", encode_der_ecdsa_sig(&r_bytes, &zero_48)),
        ("r=n", encode_der_ecdsa_sig(&P384_ORDER, &s_bytes)),
        ("s=n", encode_der_ecdsa_sig(&r_bytes, &P384_ORDER)),
        ("r=0,s=0", encode_der_ecdsa_sig(&zero_48, &zero_48)),
        ("empty trad", vec![]),
        (
            "too short trad (7 B)",
            vec![0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x00],
        ),
        ("overlong >104 B", vec![0x30; 105]),
    ];

    // Wrong SEQUENCE tag (0x31 SET instead of 0x30 SEQUENCE).
    let mut wrong_tag = sample_sig[ML_DSA_87_SIGNATURE_SIZE..].to_vec();
    wrong_tag[0] = 0x31;
    bad_trad_cases.push(("wrong SEQUENCE tag 0x31", wrong_tag));

    // Truncated DER.
    let mut truncated = sample_sig[ML_DSA_87_SIGNATURE_SIZE..].to_vec();
    truncated.pop();
    bad_trad_cases.push(("truncated DER", truncated));

    // Negative ASN.1 INTEGER (high bit set without leading 0x00 on r).
    let neg_r = {
        let mut r = r_bytes;
        r[0] |= 0x80;
        let s_der = encode_der_uint(&s_bytes);
        let mut v = vec![0x30, (2 + r.len() + s_der.len()) as u8, 0x02, r.len() as u8];
        v.extend_from_slice(&r);
        v.extend_from_slice(&s_der);
        v
    };
    bad_trad_cases.push(("negative INTEGER r", neg_r));

    // Negative ASN.1 INTEGER on s.
    let neg_s = {
        let mut s = s_bytes;
        s[0] |= 0x80;
        let r_der = encode_der_uint(&r_bytes);
        let mut v = vec![0x30, (r_der.len() + 2 + s.len()) as u8];
        v.extend_from_slice(&r_der);
        v.push(0x02);
        v.push(s.len() as u8);
        v.extend_from_slice(&s);
        v
    };
    bad_trad_cases.push(("negative INTEGER s", neg_s));

    // Superfluous leading 0x00 on s: always splice an extra 0x00 onto the already
    // canonical DER INTEGER for s (guaranteed non-minimal regardless of random MSB).
    let super_zero_s = {
        let r_der = encode_der_uint(&r_bytes);
        let s_der = encode_der_uint(&s_bytes);
        let s_payload = &s_der[2..]; // already minimal DER integer content
        let mut v = vec![0x30, (r_der.len() + 2 + 1 + s_payload.len()) as u8];
        v.extend_from_slice(&r_der);
        v.push(0x02);
        v.push((1 + s_payload.len()) as u8);
        v.push(0x00); // guaranteed superfluous extra zero byte
        v.extend_from_slice(s_payload);
        v
    };
    bad_trad_cases.push(("superfluous leading 0x00 on s", super_zero_s));

    // 3rd INTEGER inside SEQUENCE.
    let third_int = {
        let r_der = encode_der_uint(&r_bytes);
        let s_der = encode_der_uint(&s_bytes);
        let extra = encode_der_uint(&one_48);
        let mut v = vec![0x30, (r_der.len() + s_der.len() + extra.len()) as u8];
        v.extend_from_slice(&r_der);
        v.extend_from_slice(&s_der);
        v.extend_from_slice(&extra);
        v
    };
    bad_trad_cases.push(("third INTEGER in SEQUENCE", third_int));

    for (label, bad_trad) in bad_trad_cases {
        let mut candidate = Vec::with_capacity(mldsa_part.len() + bad_trad.len());
        candidate.extend_from_slice(mldsa_part);
        candidate.extend_from_slice(&bad_trad);
        assert!(
            matches!(
                CompositeMldsa87P384Signer::verify(pk, &iter0_msg, &candidate),
                Err(CoreError::SignatureInvalid(_))
            ),
            "adversarial DER case '{label}' must be rejected with SignatureInvalid"
        );
    }
}

#[test]
fn adversarial_key_pkcs8_spki_and_context_boundaries() {
    let base_signer = CompositeMldsa87P384Signer::generate().unwrap();
    let base_sk = base_signer.export_private_bytes().unwrap();
    let base_pkcs8 = base_signer.export_pkcs8_der().unwrap();
    let base_spki = CompositeMldsa87P384Signer::encode_spki_der(base_signer.public_key()).unwrap();

    // Helper to splice a 48-byte P-384 scalar into a 96-byte RFC 10073 sk.
    let sk_with_scalar = |scalar: &[u8; 48]| -> Vec<u8> {
        let mut sk = base_sk.to_vec();
        sk[32 + 7..32 + 7 + 48].copy_from_slice(scalar);
        sk
    };

    // 1. P-384 scalar boundaries: 0, n, 0xff..ff MUST be rejected; 1 and n-1 MUST work.
    let zero_scalar = [0u8; 48];
    let max_u384 = [0xffu8; 48];
    let one_scalar = {
        let mut b = [0u8; 48];
        b[47] = 1;
        b
    };
    let n_minus_one = sub_be_48(&P384_ORDER, &one_scalar);

    for (label, bad_scalar) in [
        ("scalar = 0", &zero_scalar),
        ("scalar = n", &P384_ORDER),
        ("scalar = 2^384 - 1", &max_u384),
    ] {
        assert!(
            matches!(
                CompositeMldsa87P384Signer::from_private_bytes(&sk_with_scalar(bad_scalar)),
                Err(CoreError::MalformedKey(_))
            ),
            "out-of-range P-384 {label} must fail"
        );
    }

    for (label, valid_scalar) in [
        ("scalar = 1", &one_scalar),
        ("scalar = n - 1", &n_minus_one),
    ] {
        let signer = CompositeMldsa87P384Signer::from_private_bytes(&sk_with_scalar(valid_scalar))
            .unwrap_or_else(|e| panic!("boundary P-384 {label} must be accepted: {e}"));
        let sig = signer.sign(b"scalar boundary roundtrip").unwrap();
        CompositeMldsa87P384Signer::verify(signer.public_key(), b"scalar boundary roundtrip", &sig)
            .unwrap();
    }

    // 2. RFC 5915 structural rejections: wrong version, secp256r1 OID, extra [1] publicKey.
    let mut bad_rfc5915_ver = base_sk.clone();
    bad_rfc5915_ver[32 + 4] = 0x02;
    assert!(matches!(
        CompositeMldsa87P384Signer::from_private_bytes(&bad_rfc5915_ver),
        Err(CoreError::MalformedKey(_))
    ));

    let mut with_public_key_field = base_sk.clone();
    with_public_key_field.extend_from_slice(&[0xa1, 0x02, 0x03, 0x00]);
    assert!(matches!(
        CompositeMldsa87P384Signer::from_private_bytes(&with_public_key_field),
        Err(CoreError::MalformedKey(_))
    ));

    // 3. PKCS#8 rejections: explicit NULL params, wrong OID, wrong version, trailing byte.
    let mut pkcs8_wrong_ver = base_pkcs8.to_vec();
    pkcs8_wrong_ver[4] = 0x01;
    assert!(CompositeMldsa87P384Signer::from_pkcs8_der(&pkcs8_wrong_ver).is_err());

    let mut pkcs8_wrong_oid = base_pkcs8.to_vec();
    pkcs8_wrong_oid[16] = 0x30; // OID ...48 instead of ...49
    assert!(CompositeMldsa87P384Signer::from_pkcs8_der(&pkcs8_wrong_oid).is_err());

    let mut pkcs8_trailing = base_pkcs8.to_vec();
    pkcs8_trailing.push(0x00);
    assert!(CompositeMldsa87P384Signer::from_pkcs8_der(&pkcs8_trailing).is_err());

    let mut pkcs8_with_null = vec![
        0x30, 0x73, // SEQUENCE len 115
        0x02, 0x01, 0x00, // version 0
        0x30, 0x0c, // AlgorithmIdentifier len 12 (OID + NULL)
        0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31, 0x05,
        0x00, // forbidden explicit NULL
        0x04, 0x60,
    ];
    pkcs8_with_null.extend_from_slice(&base_sk);
    assert!(CompositeMldsa87P384Signer::from_pkcs8_der(&pkcs8_with_null).is_err());

    // 4. SPKI rejections: non-zero unused bits, explicit NULL, wrong OID, off-curve, compressed.
    let mut spki_unused_bits = base_spki.clone();
    spki_unused_bits[20] = 0x01;
    assert!(CompositeMldsa87P384Signer::decode_spki_der(&spki_unused_bits).is_err());

    let mut spki_wrong_oid = base_spki.clone();
    spki_wrong_oid[15] = 0x30;
    assert!(CompositeMldsa87P384Signer::decode_spki_der(&spki_wrong_oid).is_err());

    let mut spki_with_null = vec![
        0x30, 0x82, 0x0a, 0x94, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06,
        0x31, 0x05, 0x00, // forbidden explicit NULL
        0x03, 0x82, 0x0a, 0x82, 0x00,
    ];
    spki_with_null.extend_from_slice(base_signer.public_key());
    assert!(CompositeMldsa87P384Signer::decode_spki_der(&spki_with_null).is_err());

    let mut spki_off_curve = base_spki.clone();
    let p384_start = 21 + ML_DSA_87_PUBLIC_KEY_SIZE;
    spki_off_curve[p384_start + 1..].fill(0x01);
    assert!(CompositeMldsa87P384Signer::decode_spki_der(&spki_off_curve).is_err());

    let mut spki_compressed = base_spki.clone();
    spki_compressed[p384_start] = 0x03;
    assert!(CompositeMldsa87P384Signer::decode_spki_der(&spki_compressed).is_err());

    // 5. Context boundary: exact 255 bytes succeeds; 256 bytes fails.
    let ctx_255 = [0xA5u8; 255];
    let sig_255 = base_signer
        .sign_with_context(b"max-context-boundary", &ctx_255)
        .unwrap();
    CompositeMldsa87P384Signer::verify_with_context(
        base_signer.public_key(),
        b"max-context-boundary",
        &sig_255,
        &ctx_255,
    )
    .unwrap();
    assert!(
        CompositeMldsa87P384Signer::verify_with_context(
            base_signer.public_key(),
            b"max-context-boundary",
            &sig_255,
            &ctx_255[..254],
        )
        .is_err()
    );
    let ctx_256 = [0xA5u8; 256];
    assert!(
        base_signer
            .sign_with_context(b"overflow", &ctx_256)
            .is_err()
    );
    // RFC 10073 §3.3 Step 1: oversized context returns SignatureInvalid even with a truncated signature.
    let ctx_err = CompositeMldsa87P384Signer::verify_with_context(
        base_signer.public_key(),
        b"overflow",
        &[0u8; 4],
        &ctx_256,
    )
    .unwrap_err();
    assert!(
        matches!(ctx_err, CoreError::SignatureInvalid(ref msg) if msg.contains("255")),
        "expected RFC 10073 §3.3 context-length SignatureInvalid, got {ctx_err:?}"
    );
}

#[test]
fn secret_hygiene_debug_never_leaks_composite_key_material() {
    let mut signer = CompositeMldsa87P384Signer::generate().unwrap();
    let sk = signer.export_private_bytes().unwrap();
    let seed_hex: String = sk[..8].iter().map(|b| format!("{b:02x}")).collect();
    let scalar_hex: String = sk[39..47].iter().map(|b| format!("{b:02x}")).collect();

    let unlocked_debug = format!("{signer:?}");
    assert!(unlocked_debug.contains("unlocked: true"));
    assert!(!unlocked_debug.to_lowercase().contains(&seed_hex));
    assert!(!unlocked_debug.to_lowercase().contains(&scalar_hex));

    signer.clear_secrets();
    let locked_debug = format!("{signer:?}");
    assert!(locked_debug.contains("unlocked: false"));

    let agent = CoreAgent::ephemeral(SigningAlgorithm::CompositeMldsa87P384).unwrap();
    let rotation = agent.prepare_key_rotation(None).unwrap();
    let rot_debug = format!("{rotation:?}");
    assert!(rot_debug.contains("CompositeMldsa87P384"));
    assert!(!rot_debug.contains("private_key"));
}

#[test]
fn transfer_bundle_and_verification_policy_report_for_composite() {
    let agent = CoreAgent::ephemeral(SigningAlgorithm::CompositeMldsa87P384).unwrap();
    let agent_doc = agent.export_agent();
    let agent_id = agent_doc["jacsId"].as_str().unwrap().to_string();
    let pk = agent.public_key().to_vec();

    // 1. Device transfer round-trip with pinned algorithm and re-encryption.
    let transfer_code = jacs_core::transfer::generate_transfer_code().unwrap();
    let material = agent.export_encrypted_material(&transfer_code).unwrap();
    jacs_core::transfer::validate_transfer_material(&material).unwrap();

    // Wrong pinned algorithm MUST fail closed before KDF decryption.
    assert!(
        jacs_core::transfer::import_transferred_agent(
            material.clone(),
            &transfer_code,
            &agent_id,
            &pk,
            SigningAlgorithm::Pq2025,
        )
        .is_err()
    );

    let rewrapped = jacs_core::transfer::reencrypt_transferred_material(
        material,
        &transfer_code,
        &agent_id,
        &pk,
        SigningAlgorithm::CompositeMldsa87P384,
        "Destination-Vault-Secret-2026!",
    )
    .unwrap();
    let restored = CoreAgent::from_encrypted_material(
        rewrapped,
        UnlockSecret::Password("Destination-Vault-Secret-2026!"),
    )
    .unwrap();
    let signed = restored
        .sign_document(&json!({"title": "Transferred composite doc"}))
        .unwrap();
    let raw_signed = serde_json::to_string(&signed).unwrap();

    // 2. TP-26 VerificationReport accepts composite under integrity_only policy
    //    and denies when algorithm allowlist excludes it.
    let registry_digest = format!("sha256:{}", "a".repeat(64));
    let policy = jacs_core::verification::VerificationPolicy::integrity_only(
        "https://api.hai.ai".into(),
        registry_digest,
    )
    .unwrap();
    let intent = jacs_core::verification::VerificationIntent::document_integrity();
    let checks = jacs_core::verification::DocumentIntegrityChecks {
        header_valid: true,
        content_hash_valid: true,
        public_key_hash_valid: true,
        referenced_content_valid: None,
    };

    let report = jacs_core::verification::document_integrity_report(
        &raw_signed,
        &pk,
        COMPOSITE_MLDSA87_P384_ALGORITHM,
        &intent,
        &policy,
        checks,
    )
    .unwrap();
    assert_eq!(
        report
            .field(jacs_core::verification::ReportField::SignatureValid)
            .value,
        json!(true)
    );
    assert_eq!(
        report
            .field(jacs_core::verification::ReportField::ActualAlgorithm)
            .value,
        json!("mldsa87-ecdsa-p384-sha512")
    );
    assert_eq!(
        report
            .field(jacs_core::verification::ReportField::AlgorithmPolicyValid)
            .value,
        json!(true)
    );

    let mut restricted_policy = policy.clone();
    restricted_policy.allowed_algorithms = vec!["pq2025".into()];
    let denied_report = jacs_core::verification::document_integrity_report(
        &raw_signed,
        &pk,
        COMPOSITE_MLDSA87_P384_ALGORITHM,
        &intent,
        &restricted_policy,
        checks,
    )
    .unwrap();
    assert_eq!(
        denied_report
            .field(jacs_core::verification::ReportField::AlgorithmPolicyValid)
            .status,
        jacs_core::verification::FieldStatus::Invalid
    );
}

#[test]
fn protocol_control_plane_rejects_high_s_malleability_and_lifecycle_downgrades() {
    use jacs_core::lifecycle::{BindingReplacement, ReasonCategory, StatusTransitionMode};

    // 1. High-S malleability twin (r, n - s) is accepted by general RFC 10073 verify()
    //    but REJECTED by JACS protocol verifiers (verify_strict_low_s, identity::verify_signature,
    //    CoreAgent::verify_with_key, and StructuralLifecycleState) — preventing third-party
    //    fork injection on manifest digests.
    let agent = CoreAgent::ephemeral(SigningAlgorithm::CompositeMldsa87P384).unwrap();
    let signed_doc = agent
        .sign_document(&json!({"title": "non-malleable composite envelope"}))
        .unwrap();
    let orig_sig = STANDARD
        .decode(signed_doc["jacsSignature"]["signature"].as_str().unwrap())
        .unwrap();
    let orig_ec = p384::ecdsa::Signature::from_der(&orig_sig[ML_DSA_87_SIGNATURE_SIZE..]).unwrap();
    let orig_rs = orig_ec.to_bytes();
    let r_bytes: [u8; 48] = orig_rs[..48].try_into().unwrap();
    let s_bytes: [u8; 48] = orig_rs[48..].try_into().unwrap();
    let high_s = sub_be_48(&P384_ORDER, &s_bytes);
    let mut high_s_sig = orig_sig[..ML_DSA_87_SIGNATURE_SIZE].to_vec();
    high_s_sig.extend_from_slice(&encode_der_ecdsa_sig(&r_bytes, &high_s));

    let mut malleable_doc = signed_doc.clone();
    malleable_doc["jacsSignature"]["signature"] = json!(STANDARD.encode(&high_s_sig));
    let outcome = CoreAgent::verify_with_key(
        &malleable_doc,
        agent.public_key(),
        SigningAlgorithm::CompositeMldsa87P384,
    )
    .unwrap();
    assert!(
        !outcome.valid,
        "JACS document verification must reject the malleable high-S twin"
    );

    // 2. Lifecycle reducer rejects operational-key downgrade from composite -> pq2025 or ed25519
    //    and rejects a high-S malleated genesis manifest signature!
    let cold_root = CompositeMldsa87P384Signer::generate().unwrap();
    let recovery = SlhDsaSha2_256sSigner::from_seed(&[0x51; 32], &[0x52; 32], &[0x53; 32]);
    let hot_comp = CompositeMldsa87P384Signer::generate().unwrap();
    let weak_pq = jacs_core::sign::Pq2025Signer::generate().unwrap();

    let agent_id = "22222222-2222-4222-8222-222222222222";
    let version1 = "22222222-2222-4222-8222-222222222223";
    let version2 = "22222222-2222-4222-8222-222222222224";
    let root_kid =
        canonical_key_id(COMPOSITE_MLDSA87_P384_ALGORITHM, cold_root.public_key()).unwrap();
    let hot_kid =
        canonical_key_id(COMPOSITE_MLDSA87_P384_ALGORITHM, hot_comp.public_key()).unwrap();
    let weak_kid = canonical_key_id("pq2025", weak_pq.public_key()).unwrap();
    let t0 = JacsTime::parse("2026-12-01T00:00:00Z").unwrap();
    let t1 = JacsTime::parse("2026-12-02T00:00:00Z").unwrap();

    let hot_record = KeyRecord {
        key_id: hot_kid.clone(),
        algorithm: COMPOSITE_MLDSA87_P384_ALGORITHM.into(),
        public_key: identity::encode_binary(hot_comp.public_key()),
        purposes: vec![KeyPurpose::Document],
        legacy_bindings: vec![LegacyBinding {
            jacs_version: version1.into(),
            signer_lookup_id: format!("{agent_id}:{version1}"),
            legacy_hash_profile: "jacs-core-raw-public-key-hash-v1".into(),
            legacy_public_key_material: None,
            public_key_hash: jacs_core::verify::sha256_hex(hot_comp.public_key()),
        }],
        status: KeyStatus::Active,
        not_before: t0.clone(),
        not_after: None,
        retirement: None,
        revocation: None,
    };
    let old_binding = CurrentBinding {
        operation: SigningOperation::SignDocument,
        purpose: KeyPurpose::Document,
        signature_profile: "jacs-document-v2".into(),
        canonical_key_id: hot_kid.clone(),
        jacs_version: Some(version1.into()),
        signer_lookup_id: Some(format!("{agent_id}:{version1}")),
    };
    let mut genesis = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: agent_id.into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: KeyRecord {
            key_id: root_kid.clone(),
            algorithm: COMPOSITE_MLDSA87_P384_ALGORITHM.into(),
            public_key: identity::encode_binary(cold_root.public_key()),
            purposes: vec![KeyPurpose::IdentityRoot],
            legacy_bindings: vec![],
            status: KeyStatus::Active,
            not_before: t0.clone(),
            not_after: None,
            retirement: None,
            revocation: None,
        },
        independent_compromise_recovery: true,
        recovery_authorities: vec![RecoveryAuthority {
            key_id: recovery.canonical_key_id(),
            algorithm: SLH_DSA_SHA2_256S_ALGORITHM.into(),
            public_key: identity::encode_binary(recovery.public_key()),
            status: KeyStatus::Active,
            not_before: t0.clone(),
            not_after: None,
            threshold_weight: 1,
            retirement: None,
            revocation: None,
        }],
        recovery_threshold: Some(1),
        current_bindings: vec![old_binding.clone()],
        keys: vec![hot_record.clone()],
        issued_at: t0.clone(),
        event: LifecycleEvent::Genesis {},
        signatures: vec![LifecycleSignature {
            key_id: root_kid.clone(),
            algorithm: COMPOSITE_MLDSA87_P384_ALGORITHM.into(),
            value: String::new(),
        }],
    };
    let sig_input = genesis.signature_input().unwrap();
    let root_sig = cold_root.sign(&sig_input).unwrap();
    genesis.signatures[0].value = identity::encode_binary(&root_sig);

    let policy = LifecyclePolicy {
        profile_mode: IdentityProfileMode::Separated,
        require_portable_status: false,
        allowed_bindings: vec![(
            SigningOperation::SignDocument,
            "jacs-document-v2".into(),
            KeyPurpose::Document,
        )],
    };
    let anchor = identity::IdentityAnchor::Portable {
        jacs_id: agent_id.into(),
        genesis_manifest_digest: genesis.digest().unwrap(),
        genesis_root_canonical_key_id: root_kid.clone(),
    };

    // High-S twin on the genesis manifest MUST be rejected by StructuralLifecycleState::genesis!
    let mut malleated_genesis = genesis.clone();
    let root_ec = p384::ecdsa::Signature::from_der(&root_sig[ML_DSA_87_SIGNATURE_SIZE..]).unwrap();
    let root_rs = root_ec.to_bytes();
    let root_r: [u8; 48] = root_rs[..48].try_into().unwrap();
    let root_s: [u8; 48] = root_rs[48..].try_into().unwrap();
    let mut root_high_s = root_sig[..ML_DSA_87_SIGNATURE_SIZE].to_vec();
    root_high_s.extend_from_slice(&encode_der_ecdsa_sig(
        &root_r,
        &sub_be_48(&P384_ORDER, &root_s),
    ));
    malleated_genesis.signatures[0].value = identity::encode_binary(&root_high_s);
    let malleated_anchor = identity::IdentityAnchor::Portable {
        jacs_id: agent_id.into(),
        genesis_manifest_digest: malleated_genesis.digest().unwrap(),
        genesis_root_canonical_key_id: root_kid.clone(),
    };
    assert!(
        StructuralLifecycleState::genesis(malleated_genesis, &malleated_anchor, &t0, &policy)
            .is_err(),
        "malleable high-S genesis manifest must be rejected"
    );

    // The independent SLH-DSA recovery authority is valid under both policies.
    let pinned = StructuralLifecycleState::genesis_with_hybrid_authority(
        genesis.clone(),
        &anchor,
        &t0,
        &policy,
    )
    .unwrap();
    let state0 = StructuralLifecycleState::genesis(genesis, &anchor, &t0, &policy).unwrap();

    // Attempt to downgrade operational composite key -> pq2025 via RotateOperationalKey: MUST FAIL!
    let weak_record = KeyRecord {
        key_id: weak_kid.clone(),
        algorithm: "pq2025".into(),
        public_key: identity::encode_binary(weak_pq.public_key()),
        purposes: vec![KeyPurpose::Document],
        legacy_bindings: vec![LegacyBinding {
            jacs_version: version2.into(),
            signer_lookup_id: format!("{agent_id}:{version2}"),
            legacy_hash_profile: "jacs-core-raw-public-key-hash-v1".into(),
            legacy_public_key_material: None,
            public_key_hash: jacs_core::verify::sha256_hex(weak_pq.public_key()),
        }],
        status: KeyStatus::Active,
        not_before: t1.clone(),
        not_after: None,
        retirement: None,
        revocation: None,
    };
    let new_binding = CurrentBinding {
        operation: SigningOperation::SignDocument,
        purpose: KeyPurpose::Document,
        signature_profile: "jacs-document-v2".into(),
        canonical_key_id: weak_kid.clone(),
        jacs_version: Some(version2.into()),
        signer_lookup_id: Some(format!("{agent_id}:{version2}")),
    };
    let mut retired_hot = hot_record.clone();
    retired_hot.status = KeyStatus::Retired;
    retired_hot.retirement = Some(Some(jacs_core::lifecycle::Retirement {
        declared_at: t1.clone(),
        reason_category: ReasonCategory::Superseded,
        lifecycle_sequence: 1,
    }));
    let mut keys_m1 = vec![retired_hot, weak_record.clone()];
    keys_m1.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    let mut m1 = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: agent_id.into(),
        sequence: 1,
        previous_manifest: Some(state0.digest().to_string()),
        identity_root: state0.manifest().identity_root.clone(),
        independent_compromise_recovery: true,
        recovery_authorities: state0.manifest().recovery_authorities.clone(),
        recovery_threshold: Some(1),
        current_bindings: vec![new_binding.clone()],
        keys: keys_m1,
        issued_at: t1.clone(),
        event: LifecycleEvent::RotateOperationalKey {
            old_key_id: hot_kid.clone(),
            old_key_record_digest: hot_record.digest().unwrap(),
            new_key: weak_record,
            retired_at: t1.clone(),
            reason_category: ReasonCategory::Superseded,
            binding_replacements: vec![BindingReplacement {
                old: old_binding.clone(),
                new: new_binding,
            }],
            status_transition_mode: StatusTransitionMode::NotApplicable,
        },
        signatures: vec![LifecycleSignature {
            key_id: root_kid.clone(),
            algorithm: COMPOSITE_MLDSA87_P384_ALGORITHM.into(),
            value: String::new(),
        }],
    };
    let m1_input = m1.signature_input().unwrap();
    m1.signatures[0].value = identity::encode_binary(&cold_root.sign(&m1_input).unwrap());
    let err_direct = state0
        .advance(m1, &t1, &policy)
        .expect_err("lifecycle reducer must refuse operational composite -> pq2025 downgrade");
    assert!(
        err_direct.to_string().contains("downgrade"),
        "expected operational monotonicity error, got: {err_direct}"
    );

    // 2. Two-step downgrade bypass attempt: revoke the composite operational key
    //    under ConfirmedCompromise (non-Superseded), then try AuthorizeOperationalKey
    //    with a weaker pq2025 or ed25519 key for the same Document purpose -> MUST FAIL!
    let mut revoked_hot = hot_record.clone();
    revoked_hot.status = KeyStatus::Revoked;
    revoked_hot.retirement = Some(None);
    revoked_hot.revocation = Some(jacs_core::lifecycle::Revocation {
        reason_category: ReasonCategory::ConfirmedCompromise,
        semantics: jacs_core::lifecycle::RevocationSemantics::DenyAll,
        cutoff: None,
        cutoff_evidence: None,
        lifecycle_sequence: 1,
    });
    let mut m_revoke = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: agent_id.into(),
        sequence: 1,
        previous_manifest: Some(state0.digest().to_string()),
        identity_root: state0.manifest().identity_root.clone(),
        independent_compromise_recovery: true,
        recovery_authorities: state0.manifest().recovery_authorities.clone(),
        recovery_threshold: Some(1),
        current_bindings: vec![],
        keys: vec![revoked_hot.clone()],
        issued_at: t1.clone(),
        event: LifecycleEvent::RevokeOperationalKey {
            key_id: hot_kid.clone(),
            prior_key_record_digest: hot_record.digest().unwrap(),
            reason_category: ReasonCategory::ConfirmedCompromise,
            semantics: jacs_core::lifecycle::RevocationSemantics::DenyAll,
            removed_current_bindings: vec![old_binding.clone()],
            cutoff: None,
            cutoff_evidence: None,
        },
        signatures: vec![LifecycleSignature {
            key_id: root_kid.clone(),
            algorithm: COMPOSITE_MLDSA87_P384_ALGORITHM.into(),
            value: String::new(),
        }],
    };
    let rev_input = m_revoke.signature_input().unwrap();
    m_revoke.signatures[0].value = identity::encode_binary(&cold_root.sign(&rev_input).unwrap());
    let state_revoked = state0
        .advance(m_revoke, &t1, &policy)
        .expect("revoking compromised composite operational key must succeed");

    let t2 = JacsTime::parse("2026-12-03T00:02:00Z").unwrap();
    let ed_weak = jacs_core::sign::Ed25519DalekSigner::generate().unwrap();
    let ed_weak_kid = identity::canonical_key_id("ed25519", ed_weak.public_key()).unwrap();
    for (label, alg, pk_bytes, kid) in [
        ("pq2025", "pq2025", weak_pq.public_key(), weak_kid.clone()),
        ("ed25519", "ed25519", ed_weak.public_key(), ed_weak_kid),
    ] {
        let replacement = KeyRecord {
            key_id: kid.clone(),
            algorithm: alg.into(),
            public_key: identity::encode_binary(pk_bytes),
            purposes: vec![KeyPurpose::Document],
            legacy_bindings: vec![],
            status: KeyStatus::Active,
            not_before: t2.clone(),
            not_after: None,
            retirement: None,
            revocation: None,
        };
        let replacement_binding = CurrentBinding {
            operation: SigningOperation::SignDocument,
            purpose: KeyPurpose::Document,
            signature_profile: "jacs-document-v2".into(),
            canonical_key_id: kid.clone(),
            jacs_version: None,
            signer_lookup_id: None,
        };
        let mut keys_m2 = vec![revoked_hot.clone(), replacement.clone()];
        keys_m2.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        let mut m2 = IdentityManifest {
            profile: "jacs-identity-v1".into(),
            identity: agent_id.into(),
            sequence: 2,
            previous_manifest: Some(state_revoked.digest().to_string()),
            identity_root: state_revoked.manifest().identity_root.clone(),
            independent_compromise_recovery: true,
            recovery_authorities: state_revoked.manifest().recovery_authorities.clone(),
            recovery_threshold: Some(1),
            current_bindings: vec![replacement_binding.clone()],
            keys: keys_m2,
            issued_at: t2.clone(),
            event: LifecycleEvent::AuthorizeOperationalKey {
                key: replacement,
                status_bootstrap_mode: jacs_core::lifecycle::StatusBootstrapMode::NotApplicable,
                new_current_binding: Some(replacement_binding),
            },
            signatures: vec![LifecycleSignature {
                key_id: root_kid.clone(),
                algorithm: COMPOSITE_MLDSA87_P384_ALGORITHM.into(),
                value: String::new(),
            }],
        };
        let m2_input = m2.signature_input().unwrap();
        m2.signatures[0].value = identity::encode_binary(&cold_root.sign(&m2_input).unwrap());
        let err_two_step = state_revoked.advance(m2, &t2, &policy).expect_err(&format!(
            "two-step operational downgrade composite -> {label} after revocation must be rejected"
        ));
        assert!(
            err_two_step.to_string().contains("downgrade"),
            "expected operational monotonicity error for {label}, got: {err_two_step}"
        );
    }

    // 3. Cross-family root replacement attempt: composite root -> slh-dsa-sha2-256s
    //    strips the classical P-384 hybrid component and MUST FAIL!
    let slh_root =
        jacs_core::slh_dsa::SlhDsaSha2_256sSigner::from_seed(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
    let slh_root_kid = identity::canonical_key_id(
        jacs_core::slh_dsa::SLH_DSA_SHA2_256S_ALGORITHM,
        slh_root.public_key(),
    )
    .unwrap();
    let mut retired_root = state0.manifest().identity_root.clone();
    retired_root.status = KeyStatus::Retired;
    retired_root.retirement = Some(Some(jacs_core::lifecycle::Retirement {
        declared_at: t1.clone(),
        reason_category: ReasonCategory::Superseded,
        lifecycle_sequence: 1,
    }));
    let new_slh_root_rec = KeyRecord {
        key_id: slh_root_kid.clone(),
        algorithm: jacs_core::slh_dsa::SLH_DSA_SHA2_256S_ALGORITHM.into(),
        public_key: identity::encode_binary(slh_root.public_key()),
        purposes: vec![KeyPurpose::IdentityRoot],
        legacy_bindings: vec![],
        status: KeyStatus::Active,
        not_before: t1.clone(),
        not_after: None,
        retirement: None,
        revocation: None,
    };
    let mut m_root_swap = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: agent_id.into(),
        sequence: 1,
        previous_manifest: Some(state0.digest().to_string()),
        identity_root: new_slh_root_rec.clone(),
        independent_compromise_recovery: true,
        recovery_authorities: state0.manifest().recovery_authorities.clone(),
        recovery_threshold: Some(1),
        current_bindings: state0.manifest().current_bindings.clone(),
        keys: state0.manifest().keys.clone(),
        issued_at: t1.clone(),
        event: LifecycleEvent::RotateRoot {
            old_root_key_id: root_kid.clone(),
            old_root_key_record_digest: state0.manifest().identity_root.digest().unwrap(),
            retired_old_root: retired_root,
            new_root: new_slh_root_rec,
            retired_at: t1.clone(),
            reason_category: ReasonCategory::Superseded,
            binding_replacements: vec![],
        },
        signatures: vec![
            LifecycleSignature {
                key_id: root_kid.clone(),
                algorithm: COMPOSITE_MLDSA87_P384_ALGORITHM.into(),
                value: String::new(),
            },
            LifecycleSignature {
                key_id: slh_root_kid.clone(),
                algorithm: jacs_core::slh_dsa::SLH_DSA_SHA2_256S_ALGORITHM.into(),
                value: String::new(),
            },
        ],
    };
    m_root_swap
        .signatures
        .sort_by(|a, b| a.key_id.cmp(&b.key_id));
    let root_swap_input = m_root_swap.signature_input().unwrap();
    for sig in &mut m_root_swap.signatures {
        if sig.key_id == root_kid {
            sig.value = identity::encode_binary(&cold_root.sign(&root_swap_input).unwrap());
        } else {
            sig.value = identity::encode_binary(&slh_root.sign(&root_swap_input).unwrap());
        }
    }
    assert!(pinned.advance(m_root_swap.clone(), &t1, &policy).is_err());
    let err_root_swap = state0
        .advance(m_root_swap, &t1, &policy)
        .expect_err("root replacement composite -> slh-dsa-sha2-256s must be rejected");
    assert!(
        err_root_swap
            .to_string()
            .contains("strip cryptographic family guarantees"),
        "expected root replacement monotonicity error, got: {err_root_swap}"
    );
}

#[test]
fn unbinding_a_profile_cannot_reset_its_algorithm_requirement() {
    use jacs_core::lifecycle::StatusTransitionMode;

    let at = JacsTime::parse("2026-12-01T00:00:00Z").unwrap();
    let record = |signer: &dyn DetachedSigner, purpose| KeyRecord {
        key_id: canonical_key_id(signer.algorithm().as_str(), signer.public_key()).unwrap(),
        algorithm: signer.algorithm().as_str().into(),
        public_key: identity::encode_binary(signer.public_key()),
        purposes: vec![purpose],
        legacy_bindings: vec![],
        status: KeyStatus::Active,
        not_before: at.clone(),
        not_after: None,
        retirement: None,
        revocation: None,
    };
    let root = CompositeMldsa87P384Signer::generate().unwrap();
    let hybrid = record(
        &CompositeMldsa87P384Signer::generate().unwrap(),
        KeyPurpose::Document,
    );
    let pq = record(
        &jacs_core::sign::Pq2025Signer::generate().unwrap(),
        KeyPurpose::Document,
    );
    let classical = record(
        &jacs_core::sign::Ed25519DalekSigner::generate().unwrap(),
        KeyPurpose::Document,
    );
    let binding = |profile: &str, key: &KeyRecord| CurrentBinding {
        operation: SigningOperation::SignDocument,
        purpose: KeyPurpose::Document,
        signature_profile: profile.into(),
        canonical_key_id: key.key_id.clone(),
        jacs_version: None,
        signer_lookup_id: None,
    };
    let sign = |manifest: &mut IdentityManifest| {
        manifest.signatures = vec![LifecycleSignature {
            key_id: manifest.identity_root.key_id.clone(),
            algorithm: manifest.identity_root.algorithm.clone(),
            value: String::new(),
        }];
        let input = manifest.signature_input().unwrap();
        manifest.signatures[0].value = identity::encode_binary(&root.sign(&input).unwrap());
    };
    let profile = "jacs-document-v2";
    let other = "other-document-profile";
    let policy = LifecyclePolicy {
        profile_mode: IdentityProfileMode::Separated,
        require_portable_status: false,
        allowed_bindings: [profile, other]
            .map(|name| {
                (
                    SigningOperation::SignDocument,
                    name.to_owned(),
                    KeyPurpose::Document,
                )
            })
            .into(),
    };
    let mut genesis = IdentityManifest {
        profile: "jacs-identity-v1".into(),
        identity: "22222222-2222-4222-8222-222222222222".into(),
        sequence: 0,
        previous_manifest: None,
        identity_root: record(&root, KeyPurpose::IdentityRoot),
        independent_compromise_recovery: false,
        recovery_authorities: vec![],
        recovery_threshold: None,
        keys: vec![hybrid.clone(), pq.clone(), classical.clone()],
        current_bindings: vec![binding(profile, &hybrid)],
        issued_at: at.clone(),
        event: LifecycleEvent::Genesis {},
        signatures: vec![],
    };
    genesis.keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    sign(&mut genesis);
    let anchor = identity::IdentityAnchor::Portable {
        jacs_id: genesis.identity.clone(),
        genesis_manifest_digest: genesis.digest().unwrap(),
        genesis_root_canonical_key_id: genesis.identity_root.key_id.clone(),
    };
    let initial = StructuralLifecycleState::genesis(genesis, &anchor, &at, &policy).unwrap();
    let update = |state: &StructuralLifecycleState, bindings: Vec<CurrentBinding>| {
        let mut next = state.manifest().clone();
        next.sequence += 1;
        next.previous_manifest = Some(state.digest().into());
        next.event = LifecycleEvent::UpdateCurrentBindings {
            prior_current_bindings_digest: identity::digest_json(
                "JACS-CURRENT-BINDINGS-V1",
                &json!(next.current_bindings),
            )
            .unwrap(),
            new_current_bindings: bindings.clone(),
            status_transition_mode: StatusTransitionMode::NotApplicable,
        };
        next.current_bindings = bindings;
        sign(&mut next);
        next
    };

    // Both keys already exist. No rotation or key authorization is involved.
    let unbind = update(&initial, vec![binding(other, &pq)]);
    let gap = initial.advance(unbind, &at, &policy).unwrap();
    let empty = gap.advance(update(&gap, vec![]), &at, &policy).unwrap();
    let downgrade = update(&empty, vec![binding(other, &classical)]);
    assert!(empty.advance(downgrade, &at, &policy).is_err());
    empty
        .advance(update(&empty, vec![binding(other, &pq)]), &at, &policy)
        .unwrap();
    let rebind = |key| update(&gap, vec![binding(profile, key), binding(other, &pq)]);
    let weaker = rebind(&pq);
    assert!(gap.advance(weaker.clone(), &at, &policy).is_err());
    assert!(gap.advance_candidates(&[weaker], &at, &policy).is_err());

    let restored = gap
        .advance_candidates(&[rebind(&hybrid)], &at, &policy)
        .unwrap();
    for (name, expected) in [(profile, &hybrid), (other, &pq)] {
        assert_eq!(
            restored
                .resolve_current(
                    &SigningOperation::SignDocument,
                    name,
                    &KeyPurpose::Document,
                    &at
                )
                .unwrap(),
            expected
        );
    }

    // A binding first upgraded after genesis acquires the same protection.
    let upgrade = update(&restored, vec![binding(other, &hybrid)]);
    let upgraded = restored.advance(upgrade, &at, &policy).unwrap();
    let unbound = upgraded
        .advance(update(&upgraded, vec![]), &at, &policy)
        .unwrap();
    let downgrade = update(&unbound, vec![binding(other, &pq)]);
    assert!(unbound.advance(downgrade, &at, &policy).is_err());
}

#[test]
fn verification_policy_pq_only_allowlist_accepts_composite_and_denies_classical() {
    let comp_agent = CoreAgent::ephemeral(SigningAlgorithm::CompositeMldsa87P384).unwrap();
    let ed_agent = CoreAgent::ephemeral(SigningAlgorithm::Ed25519).unwrap();
    let raw_comp = serde_json::to_string(
        &comp_agent
            .sign_document(&json!({"title": "PQ allowlist composite"}))
            .unwrap(),
    )
    .unwrap();
    let raw_ed = serde_json::to_string(
        &ed_agent
            .sign_document(&json!({"title": "PQ allowlist ed25519"}))
            .unwrap(),
    )
    .unwrap();

    let registry_digest = format!("sha256:{}", "b".repeat(64));
    let mut policy = jacs_core::verification::VerificationPolicy::integrity_only(
        "https://api.hai.ai".into(),
        registry_digest,
    )
    .unwrap();
    policy.allowed_algorithms = vec!["mldsa87-ecdsa-p384-sha512".into(), "pq2025".into()];
    let intent = jacs_core::verification::VerificationIntent::document_integrity();
    let checks = jacs_core::verification::DocumentIntegrityChecks {
        header_valid: true,
        content_hash_valid: true,
        public_key_hash_valid: true,
        referenced_content_valid: None,
    };

    let comp_report = jacs_core::verification::document_integrity_report(
        &raw_comp,
        comp_agent.public_key(),
        COMPOSITE_MLDSA87_P384_ALGORITHM,
        &intent,
        &policy,
        checks,
    )
    .unwrap();
    assert_eq!(
        comp_report
            .field(jacs_core::verification::ReportField::AlgorithmPolicyValid)
            .value,
        json!(true),
        "PQ-only allowlist must accept RFC 10073 composite"
    );

    let ed_report = jacs_core::verification::document_integrity_report(
        &raw_ed,
        ed_agent.public_key(),
        "ed25519",
        &intent,
        &policy,
        checks,
    )
    .unwrap();
    assert_eq!(
        ed_report
            .field(jacs_core::verification::ReportField::AlgorithmPolicyValid)
            .status,
        jacs_core::verification::FieldStatus::Invalid,
        "PQ-only allowlist must reject classical Ed25519"
    );
}

#[test]
fn hybrid_only_policy_rejects_valid_standalone_pq_signature() {
    use jacs_core::verification::{
        DocumentIntegrityChecks, FieldStatus, ReasonCode, ReportField, VerificationIntent,
        VerificationPolicy, document_integrity_report,
    };

    let mut policy = VerificationPolicy::integrity_only(
        "https://example.org".into(),
        format!("sha256:{}", "a".repeat(64)),
    )
    .unwrap();
    policy.allowed_algorithms = vec![COMPOSITE_MLDSA87_P384_ALGORITHM.into()];
    for (algorithm, expected) in [
        (
            SigningAlgorithm::CompositeMldsa87P384,
            (FieldStatus::Valid, None),
        ),
        (
            SigningAlgorithm::Pq2025,
            (FieldStatus::Invalid, Some(ReasonCode::PolicyMismatch)),
        ),
    ] {
        let agent = CoreAgent::ephemeral(algorithm).unwrap();
        let raw = serde_json::to_string(
            &agent
                .sign_document(&json!({"title":"hybrid required"}))
                .unwrap(),
        )
        .unwrap();
        let report = document_integrity_report(
            &raw,
            agent.public_key(),
            algorithm.as_str(),
            &VerificationIntent::document_integrity(),
            &policy,
            DocumentIntegrityChecks {
                header_valid: true,
                content_hash_valid: true,
                public_key_hash_valid: true,
                referenced_content_valid: None,
            },
        )
        .unwrap();
        let field = report.field(ReportField::AlgorithmPolicyValid);
        assert_eq!((field.status, field.reason_code), expected);
    }
}

#[test]
fn stored_wasm_compat_composite_fixtures_verify_and_decrypt_to_public_key_oracle() {
    let raw_pk: &[u8] = include_bytes!(
        "../../tests/fixtures/native_compat/wasm_compat/mldsa87-ecdsa-p384-sha512.public.bin"
    );
    let spki_pem: &str = include_str!(
        "../../tests/fixtures/native_compat/wasm_compat/mldsa87-ecdsa-p384-sha512.public.pem"
    );
    let signed_detached: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/native_compat/wasm_compat/mldsa87-ecdsa-p384-sha512.signed.json"
    ))
    .unwrap();
    let signed_doc: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/native_compat/wasm_compat/mldsa87-ecdsa-p384-sha512.document.json"
    ))
    .unwrap();
    let encrypted_key: &[u8] = include_bytes!(
        "../../tests/fixtures/native_compat/wasm_compat/mldsa87-ecdsa-p384-sha512.argon2id.encrypted.json"
    );

    assert_eq!(raw_pk.len(), COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE);
    assert!(spki_pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
    assert!(spki_pem.trim_end().ends_with("-----END PUBLIC KEY-----"));
    let pem_b64: String = spki_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let pem_der = STANDARD.decode(&pem_b64).expect("valid SPKI PEM base64");
    assert_eq!(pem_der.len(), COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE);
    let spki_raw = CompositeMldsa87P384Signer::decode_spki_der(&pem_der).unwrap();
    assert_eq!(spki_raw.as_slice(), raw_pk);
    assert_eq!(
        spki_pem.trim_end(),
        public_key_pem(raw_pk, SigningAlgorithm::CompositeMldsa87P384)
            .unwrap()
            .trim_end()
    );

    // Decrypt stored Argon2id V2 encrypted test key envelope and verify derived public key.
    let decrypted = jacs_core::envelope::decrypt_private_key(encrypted_key, "Test#Password!2026")
        .expect("stored composite Argon2id envelope must decrypt");
    let signer = CompositeMldsa87P384Signer::from_private_bytes(decrypted.as_slice())
        .expect("decrypted 96-byte composite private key");
    assert_eq!(signer.public_key(), raw_pk);

    // Verify stored detached canonical signature oracle.
    let canonical = signed_detached["canonical"].as_str().unwrap();
    let sig_bytes = STANDARD
        .decode(signed_detached["signature_b64"].as_str().unwrap())
        .unwrap();
    CompositeMldsa87P384Signer::verify_strict_low_s(raw_pk, canonical.as_bytes(), &sig_bytes)
        .expect("stored detached composite signature verifies under strict low-S");

    // Verify stored full JACS document and reject tampering.
    let outcome =
        CoreAgent::verify_with_key(&signed_doc, raw_pk, SigningAlgorithm::CompositeMldsa87P384)
            .unwrap();
    assert!(outcome.valid, "stored composite document must verify");

    let mut tampered = signed_doc;
    tampered["content"]["purpose"] = json!("tampered");
    let bad = CoreAgent::verify_with_key(&tampered, raw_pk, SigningAlgorithm::CompositeMldsa87P384)
        .unwrap();
    assert!(!bad.valid, "tampered stored composite document must fail");
}
