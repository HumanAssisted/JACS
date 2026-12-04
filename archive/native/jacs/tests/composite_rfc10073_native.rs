//! Native integration tests for RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512`:
//! KAT verification, Agent / SimpleAgent / persistent encrypted keystore
//! lifecycle, monotonic key-rotation policy, NonSigningVerifier, portable<->native
//! interop, email algorithm normalization, inline-text signing, and DNSSEC
//! hash-pin discovery.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use jacs::agent::agreement::algorithm_strength;
use jacs::crypt::{
    resolve_new_agent_algorithm, resolve_rotation_algorithm, verify_string_with_algorithm,
};
use jacs::dns::bootstrap::{
    DigestEncoding, build_agent_dns_txt, parse_agent_txt, pubkey_digest_b64, pubkey_digest_hex,
};
use jacs::inline::{
    KeyResolver, ResolvedKey, SignatureStatus, VerifyOptions, VerifyTextResult, sign_inline,
    verify_inline,
};
use jacs::simple::{CreateAgentParams, SimpleAgent, advanced};
use jacs::verification::NonSigningVerifier;
use jacs_core::composite::{
    COMPOSITE_MLDSA87_P384_ALGORITHM, COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE,
    COMPOSITE_MLDSA87_P384_RFC_NAME, COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE,
    CompositeMldsa87P384Signer,
};
use jacs_core::{CoreAgent, SigningAlgorithm};

#[test]
fn native_verifies_official_rfc10073_appendix_e_kat() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../jacs-core/tests/fixtures/rfc10073-mldsa87-ecdsa-p384-sha512-vector.json"
    ))
    .unwrap();
    let m = String::from_utf8(STANDARD.decode(vector["m"].as_str().unwrap()).unwrap()).unwrap();
    let pk = STANDARD.decode(vector["pk"].as_str().unwrap()).unwrap();
    let sig_b64 = vector["s"].as_str().unwrap();

    verify_string_with_algorithm(pk.clone(), &m, sig_b64, COMPOSITE_MLDSA87_P384_ALGORITHM)
        .expect("canonical wire token must verify RFC 10073 KAT");
    verify_string_with_algorithm(pk.clone(), &m, sig_b64, COMPOSITE_MLDSA87_P384_RFC_NAME)
        .expect("RFC 10073 OID name alias must verify KAT");

    // Wrong algorithm or tampered message must fail closed.
    assert!(verify_string_with_algorithm(pk.clone(), &m, sig_b64, "pq2025").is_err());
    assert!(
        verify_string_with_algorithm(pk, "tampered", sig_b64, COMPOSITE_MLDSA87_P384_ALGORITHM)
            .is_err()
    );
}

#[test]
fn native_resolution_and_rotation_policies_are_monotonic() {
    assert_eq!(resolve_new_agent_algorithm("").unwrap(), "pq2025");
    assert_eq!(
        resolve_new_agent_algorithm("mldsa87-ecdsa-p384-sha512").unwrap(),
        "mldsa87-ecdsa-p384-sha512"
    );
    assert_eq!(
        resolve_new_agent_algorithm("id-MLDSA87-ECDSA-P384-SHA512").unwrap(),
        "mldsa87-ecdsa-p384-sha512"
    );

    // Upgrades allowed.
    assert_eq!(
        resolve_rotation_algorithm("ring-Ed25519", Some("mldsa87-ecdsa-p384-sha512")).unwrap(),
        "mldsa87-ecdsa-p384-sha512"
    );
    assert_eq!(
        resolve_rotation_algorithm("pq2025", Some("mldsa87-ecdsa-p384-sha512")).unwrap(),
        "mldsa87-ecdsa-p384-sha512"
    );
    // Same-tier preservation allowed.
    assert_eq!(
        resolve_rotation_algorithm("mldsa87-ecdsa-p384-sha512", None).unwrap(),
        "mldsa87-ecdsa-p384-sha512"
    );
    assert_eq!(
        resolve_rotation_algorithm(
            "mldsa87-ecdsa-p384-sha512",
            Some("mldsa87-ecdsa-p384-sha512")
        )
        .unwrap(),
        "mldsa87-ecdsa-p384-sha512"
    );
    // Downgrades from composite rejected.
    assert!(resolve_rotation_algorithm("mldsa87-ecdsa-p384-sha512", Some("pq2025")).is_err());
    assert!(resolve_rotation_algorithm("mldsa87-ecdsa-p384-sha512", Some("ed25519")).is_err());
    assert!(resolve_rotation_algorithm("mldsa87-ecdsa-p384-sha512", Some("ring-Ed25519")).is_err());
}

#[test]
fn native_simple_agent_signs_verifies_interops_with_portable_and_publishes_dnssec_pin() {
    let (agent, info) = SimpleAgent::ephemeral(Some(COMPOSITE_MLDSA87_P384_ALGORITHM)).unwrap();
    assert_eq!(info.algorithm, COMPOSITE_MLDSA87_P384_ALGORITHM);
    assert!(agent.verify_self().unwrap().valid);

    let public_key_raw = agent.get_public_key().unwrap();
    assert_eq!(public_key_raw.len(), COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE);

    let pem = agent.get_public_key_pem().unwrap();
    assert_eq!(
        pem,
        jacs_core::sign::public_key_pem(&public_key_raw, SigningAlgorithm::CompositeMldsa87P384)
            .unwrap(),
        "native and portable PEM exports must match byte-for-byte"
    );
    assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
    let pem_b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let pem_der = STANDARD.decode(&pem_b64).unwrap();
    assert_eq!(pem_der.len(), COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE);
    assert_eq!(
        CompositeMldsa87P384Signer::decode_spki_der(&pem_der).unwrap(),
        public_key_raw
    );

    let signed = agent
        .sign_message(&serde_json::json!({
            "jacsType": "message",
            "content": "native RFC 10073 hybrid signing"
        }))
        .unwrap();
    let signed_val: serde_json::Value = serde_json::from_str(&signed.raw).unwrap();
    assert_eq!(
        signed_val["jacsSignature"]["signingAlgorithm"],
        COMPOSITE_MLDSA87_P384_ALGORITHM
    );

    // 1. Native NonSigningVerifier verifies the native-signed document.
    let verifier = NonSigningVerifier::new().unwrap();
    let report = verifier
        .verify_with_key(
            &signed.raw,
            &public_key_raw,
            COMPOSITE_MLDSA87_P384_ALGORITHM,
            None,
        )
        .unwrap();
    assert!(report.integrity_valid, "errors: {:?}", report.errors);
    assert!(report.signature_valid);
    assert!(report.algorithm_matches);

    // Wrong algorithm on NonSigningVerifier fails closed.
    assert!(
        verifier
            .verify_with_key(&signed.raw, &public_key_raw, "pq2025", None)
            .is_err()
    );

    // 2. Cross-implementation interop: portable CoreAgent verifies native-signed document!
    let portable_outcome = CoreAgent::verify_with_key(
        &signed_val,
        &public_key_raw,
        SigningAlgorithm::CompositeMldsa87P384,
    )
    .unwrap();
    assert!(portable_outcome.valid);

    // 3. Reverse interop: native NonSigningVerifier verifies portable CoreAgent document!
    let portable_agent = CoreAgent::ephemeral(SigningAlgorithm::CompositeMldsa87P384).unwrap();
    let portable_signed = portable_agent
        .sign_document(&serde_json::json!({
            "content": "portable -> native RFC 10073 interop"
        }))
        .unwrap();
    let native_from_portable = verifier
        .verify_with_key(
            &portable_signed.to_string(),
            portable_agent.public_key(),
            COMPOSITE_MLDSA87_P384_ALGORITHM,
            None,
        )
        .unwrap();
    assert!(
        native_from_portable.integrity_valid,
        "errors: {:?}",
        native_from_portable.errors
    );

    // 4. DNSSEC TXT hash-pin record fits cleanly and binds the exact 2689-byte composite key.
    let digest_hex = pubkey_digest_hex(&public_key_raw);
    let txt = build_agent_dns_txt(&info.agent_id, &digest_hex, DigestEncoding::Hex);
    assert!(txt.len() < 255, "DNSSEC hash-pin TXT must fit 255 octets");
    let parsed = parse_agent_txt(&txt).unwrap();
    assert_eq!(parsed.jacs_agent_id, info.agent_id);
    assert_eq!(parsed.digest, digest_hex);

    let digest_b64 = pubkey_digest_b64(&public_key_raw);
    let txt_b64 = build_agent_dns_txt(&info.agent_id, &digest_b64, DigestEncoding::Base64);
    assert!(txt_b64.len() < 255);
    let parsed_b64 = parse_agent_txt(&txt_b64).unwrap();
    assert_eq!(parsed_b64.digest, digest_b64);
}

#[test]
fn native_persistent_encrypted_store_reload_rotate_and_inline_sign_verify() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let data_dir = root.join("data");
    let key_dir = root.join("keys");
    let config_path = root.join("jacs.config.json");
    let password = "Native-Hybrid-Keystore-Password-2026!";

    let params = CreateAgentParams {
        name: "hybrid-native-test".to_string(),
        password: password.to_string(),
        algorithm: COMPOSITE_MLDSA87_P384_ALGORITHM.to_string(),
        data_directory: data_dir.to_string_lossy().into_owned(),
        key_directory: key_dir.to_string_lossy().into_owned(),
        config_path: config_path.to_string_lossy().into_owned(),
        no_compat_key: true,
        ..Default::default()
    };

    let (agent, info) = SimpleAgent::create_with_params(params).unwrap();
    assert_eq!(info.algorithm, COMPOSITE_MLDSA87_P384_ALGORITHM);
    assert!(agent.verify_self().unwrap().valid);

    let old_pk = agent.get_public_key().unwrap();
    let old_pem = agent.get_public_key_pem().unwrap();
    assert_eq!(old_pk.len(), COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE);

    // Inline-text sign and verify round-trip using exported RFC 10073 SPKI PEM!
    struct SingleKeyResolver {
        expected_id: String,
        key: ResolvedKey,
    }
    impl KeyResolver for SingleKeyResolver {
        fn resolve(&self, signer_id: &str) -> Option<ResolvedKey> {
            (signer_id == self.expected_id).then(|| self.key.clone())
        }
    }
    let framed = sign_inline("# RFC 10073 Hybrid Inline Doc\n\nBody text.\n", &agent).unwrap();
    // Re-signing identical content with the same active key is idempotent.
    assert_eq!(
        sign_inline(&framed, &agent).unwrap(),
        framed,
        "idempotent inline re-sign with active key must preserve bytes"
    );

    let resolver = SingleKeyResolver {
        expected_id: info.agent_id.clone(),
        key: ResolvedKey {
            public_key_pem: old_pk.clone(),
            algorithm: COMPOSITE_MLDSA87_P384_ALGORITHM.to_string(),
        },
    };
    let verified = verify_inline(
        &framed,
        &resolver,
        VerifyOptions {
            strict: true,
            key_dir: None,
        },
    )
    .expect("inline composite verification must succeed");
    match verified {
        VerifyTextResult::Signed { signatures } => {
            assert_eq!(signatures.len(), 1);
            assert_eq!(signatures[0].algorithm, COMPOSITE_MLDSA87_P384_ALGORITHM);
            assert_eq!(signatures[0].status, SignatureStatus::Valid);
        }
        other => panic!("expected VerifyTextResult::Signed, got {other:?}"),
    }

    // Downgrade rotation from composite to pq2025 or ed25519 MUST fail closed.
    assert!(advanced::rotate(&agent, Some("pq2025")).is_err());
    assert!(advanced::rotate(&agent, Some("ed25519")).is_err());

    // Default rotation (None) preserves composite and issues a fresh valid keypair.
    let rot = advanced::rotate(&agent, None).unwrap();
    assert_ne!(rot.old_version, rot.new_version);
    let new_pk = agent.get_public_key().unwrap();
    assert_eq!(new_pk.len(), COMPOSITE_MLDSA87_P384_PUBLIC_KEY_SIZE);
    assert_ne!(new_pk, old_pk);
    assert!(agent.verify_self().unwrap().valid);

    // Relying-party transition proof verification accepts valid composite -> composite
    // proof and rejects crafted downgrade attempts.
    let proof: serde_json::Value =
        serde_json::from_str(rot.transition_proof.as_deref().unwrap()).unwrap();
    jacs::agent::Agent::verify_transition_proof_for_rotation(
        &proof,
        &info.agent_id,
        &old_pk,
        &new_pk,
    )
    .expect("valid composite -> composite transition proof must verify");

    // Re-signing the same inline content after rotation MUST NOT keep the old key's footer.
    let re_signed = sign_inline(&framed, &agent).unwrap();
    assert_ne!(
        re_signed, framed,
        "inline re-sign after key rotation must produce a fresh signature with the active key"
    );

    // Verify PEM normalization parity across raw, raw-armored PEM, and SPKI PEM inputs.
    let raw_armored_pem = pem::encode(&pem::Pem::new("PUBLIC KEY", old_pk.clone()));
    assert_eq!(jacs::crypt::normalize_public_key_pem(&old_pk), old_pem);
    assert_eq!(
        jacs::crypt::normalize_public_key_pem(raw_armored_pem.as_bytes()),
        old_pem
    );
    assert_eq!(
        jacs::crypt::normalize_public_key_pem(old_pem.as_bytes()),
        old_pem
    );
    assert_eq!(
        jacs::crypt::detect_algorithm_from_public_key(old_pem.as_bytes())
            .unwrap()
            .as_ref(),
        COMPOSITE_MLDSA87_P384_ALGORITHM
    );
}

#[test]
fn native_keystore_signs_binary_bytes_and_relying_party_rejects_downgrade_transition_proofs() {
    use jacs::keystore::{InMemoryKeyStore, KeySpec, KeyStore};

    // 1. InMemoryKeyStore signs arbitrary non-UTF-8 binary data with zero UTF-8 rejection
    //    and portable Core verifier validates the signature.
    let store = InMemoryKeyStore::new(COMPOSITE_MLDSA87_P384_ALGORITHM);
    let (sk, pk) = store
        .generate(&KeySpec {
            algorithm: COMPOSITE_MLDSA87_P384_ALGORITHM.to_string(),
            key_id: None,
        })
        .unwrap();
    let binary_msg = [0xFFu8, 0x00, 0xFE, 0x80, 0x01, 0xAB, 0xCD];
    let sig = store
        .sign_detached(&sk, &binary_msg, COMPOSITE_MLDSA87_P384_ALGORITHM)
        .expect("composite keystore must sign arbitrary non-UTF-8 binary payloads");
    CompositeMldsa87P384Signer::verify_strict_low_s(&pk, &binary_msg, &sig)
        .expect("portable verifier must verify binary native composite signature");

    // 2. SPKI PEM verifies directly via verify_string_with_algorithm, and malformed key
    //    errors precede base64 signature decoding errors.
    let spki_pem = jacs::crypt::normalize_public_key_pem(&pk);
    let text_sig = store
        .sign_detached(
            &sk,
            b"spki-pem-verify-test",
            COMPOSITE_MLDSA87_P384_ALGORITHM,
        )
        .unwrap();
    verify_string_with_algorithm(
        spki_pem.into_bytes(),
        "spki-pem-verify-test",
        &STANDARD.encode(&text_sig),
        COMPOSITE_MLDSA87_P384_ALGORITHM,
    )
    .expect("SPKI PEM must verify through verify_string_with_algorithm");

    let bad_key_err = verify_string_with_algorithm(
        vec![0u8; 16],
        "msg",
        "not-valid-base64!!!",
        COMPOSITE_MLDSA87_P384_ALGORITHM,
    )
    .unwrap_err();
    assert!(
        !bad_key_err.to_string().contains("Invalid base64"),
        "malformed public key must be rejected before base64 signature decoding: {bad_key_err}"
    );

    // 3. Relying-party transition proof verifier rejects composite -> pq2025 & ed25519 downgrades
    //    even when duly signed by the old composite key!
    let agent_id = "33333333-3333-4333-8333-333333333333";
    let old_hash = jacs::crypt::hash::hash_public_key(&pk);
    let (_, pq_pk) = jacs::crypt::pq2025::generate_keys().unwrap();
    let (_, ed_pk) = jacs::crypt::ringwrapper::generate_keys().unwrap();
    for (label, target_pk) in [("pq2025", pq_pk), ("ed25519", ed_pk)] {
        let new_hash = jacs::crypt::hash::hash_public_key(&target_pk);
        let ts = "2026-12-03T00:00:00Z";
        let msg = format!("JACS_KEY_ROTATION:{agent_id}:{old_hash}:{new_hash}:{ts}");
        let proof_sig = store
            .sign_detached(&sk, msg.as_bytes(), COMPOSITE_MLDSA87_P384_ALGORITHM)
            .unwrap();
        let forged_downgrade_proof = serde_json::json!({
            "oldPublicKeyHash": old_hash,
            "newPublicKeyHash": new_hash,
            "timestamp": ts,
            "transitionMessage": msg,
            "signature": STANDARD.encode(&proof_sig),
            "signingAlgorithm": COMPOSITE_MLDSA87_P384_ALGORITHM,
        });
        assert!(
            jacs::agent::Agent::verify_transition_proof_for_rotation(
                &forged_downgrade_proof,
                agent_id,
                &pk,
                &target_pk,
            )
            .is_err(),
            "relying-party transition proof verifier must reject composite -> {label} downgrade"
        );
    }
}

#[test]
fn native_agreement_strength_treats_composite_as_post_quantum() {
    assert_eq!(
        algorithm_strength("mldsa87-ecdsa-p384-sha512"),
        "post-quantum"
    );
    assert_eq!(
        algorithm_strength(" id-MLDSA87-ECDSA-P384-SHA512 "),
        "post-quantum"
    );
    assert_eq!(algorithm_strength("PQ2025"), "post-quantum");
}
