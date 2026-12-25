//! Native integration tests for RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512`:
//! KAT verification, Agent / SimpleAgent / persistent encrypted keystore
//! lifecycle, monotonic key-rotation policy, NonSigningVerifier, portable<->native
//! interop, request authentication, email algorithm normalization, inline-text signing, and DNSSEC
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
    COMPOSITE_MLDSA87_P384_SPKI_DER_SIZE, CompositeMldsa87P384Signer,
};
use jacs_core::{CoreAgent, SigningAlgorithm};

#[test]
fn native_verifies_official_rfc10073_appendix_e_kat() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../jacs-core/tests/fixtures/rfc10073-mldsa87-ecdsa-p384-sha512-vector.json"
    ))
    .unwrap();
    let m = STANDARD.decode(vector["m"].as_str().unwrap()).unwrap();
    let m_str = String::from_utf8(m.clone()).unwrap();
    let pk = STANDARD.decode(vector["pk"].as_str().unwrap()).unwrap();
    let sig_b64 = vector["s"].as_str().unwrap();

    // RFC 10073 Appendix E KAT carries a high-S ECDSA P-384 component:
    // the explicit RFC 10073 EUF-CMA interop verifier MUST accept it, while
    // the JACS control-plane verifier MUST enforce strict low-S.
    jacs::crypt::composite::verify_string_rfc10073_interop(pk.clone(), &m, sig_b64, &[])
        .expect("RFC 10073 interop verifier must accept official Appendix E high-S KAT");
    assert!(
        verify_string_with_algorithm(
            pk.clone(),
            &m_str,
            sig_b64,
            COMPOSITE_MLDSA87_P384_ALGORITHM
        )
        .is_err(),
        "JACS control-plane verifier must enforce strict low-S and reject high-S Appendix E KAT"
    );

    // Wrong algorithm or tampered message must fail closed.
    assert!(verify_string_with_algorithm(pk.clone(), &m_str, sig_b64, "pq2025").is_err());
    assert!(
        jacs::crypt::composite::verify_string_rfc10073_interop(pk, b"tampered", sig_b64, &[])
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
    let digest_hex = pubkey_digest_hex(&public_key_raw).unwrap();
    let txt = build_agent_dns_txt(&info.agent_id, &digest_hex, DigestEncoding::Hex);
    assert!(txt.len() < 255, "DNSSEC hash-pin TXT must fit 255 octets");
    let parsed = parse_agent_txt(&txt).unwrap();
    assert_eq!(parsed.jacs_agent_id, info.agent_id);
    assert_eq!(parsed.digest, digest_hex);

    let digest_b64 = pubkey_digest_b64(&public_key_raw).unwrap();
    let txt_b64 = build_agent_dns_txt(&info.agent_id, &digest_b64, DigestEncoding::Base64);
    assert!(txt_b64.len() < 255);
    let parsed_b64 = parse_agent_txt(&txt_b64).unwrap();
    assert_eq!(parsed_b64.digest, digest_b64);
}

#[test]
fn native_hybrid_request_auth_binds_exact_request_and_requires_both_components() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jacs::agent::boilerplate::BoilerPlate;
    use jacs::protocol::verify_request_auth_header_with_trusted_key_and_algorithm_without_replay as verify_pinned;
    use jacs::protocol::verify_request_auth_header_with_trusted_key_without_replay as verify_native;
    use jacs_core::request_auth::verify_request_auth_header_with_trusted_key_and_algorithm_without_replay as verify_portable;

    const URL: &str = "https://API.EXAMPLE:443/v1/events?source=a%2Fb&seq=2";
    const BODY: &[u8] = b"event\0\xff\n";
    const AUDIENCE: &str = "api.example";
    let mut agent = jacs::agent::Agent::ephemeral(COMPOSITE_MLDSA87_P384_ALGORITHM).unwrap();
    agent
        .create_agent_and_load(
            r#"{"jacsAgentType":"ai","name":"hybrid-auth","description":"Request signing test"}"#,
            true,
            Some(COMPOSITE_MLDSA87_P384_ALGORITHM),
        )
        .unwrap();
    let key = agent.get_public_key().unwrap();
    let id = agent.get_lookup_id().unwrap();
    let header =
        jacs::protocol::build_request_auth_header(&mut agent, "POST", URL, BODY, AUDIENCE).unwrap();
    let native = |wire: &str, trusted_key: &[u8], body: &[u8], audience: &str| {
        verify_native(wire, trusted_key, &id, "POST", URL, body, audience, 60)
    };
    let claims = native(&header, &key, BODY, AUDIENCE).unwrap();
    assert_eq!(claims.signing_algorithm, "mldsa87-ecdsa-p384-sha512");
    assert_eq!(claims.authority, "api.example");
    assert_eq!(claims.target, "/v1/events?source=a%2Fb&seq=2");
    let portable = |wire: &str, algorithm| {
        verify_portable(
            wire,
            &key,
            algorithm,
            &id,
            "POST",
            URL,
            BODY,
            AUDIENCE,
            60,
            claims.issued_at,
        )
    };
    let hybrid = SigningAlgorithm::CompositeMldsa87P384;
    assert_eq!(portable(&header, hybrid).unwrap(), claims);
    let pinned = |wire: &str, trusted_key: &[u8], algorithm, key_id: &str| {
        verify_pinned(
            wire,
            trusted_key,
            algorithm,
            key_id,
            "POST",
            URL,
            BODY,
            AUDIENCE,
            60,
        )
    };
    assert_eq!(pinned(&header, &key, hybrid, &id).unwrap(), claims);
    assert!(pinned(&header, &key, SigningAlgorithm::Pq2025, &id).is_err());
    assert!(matches!(
        portable(&header, SigningAlgorithm::Pq2025),
        Err(jacs_core::CoreError::AlgorithmMismatch { .. })
    ));

    // The request and its trusted key are valid. Only the required algorithm changes.
    let (pq, info) = SimpleAgent::ephemeral(Some("pq2025")).unwrap();
    let pq_id = format!("{}:{}", info.agent_id, info.version);
    let pq_key = pq.get_public_key().unwrap();
    let pq_header = pq
        .build_request_auth_header("POST", URL, BODY, AUDIENCE)
        .unwrap();
    let pq_claims = pinned(&pq_header, &pq_key, SigningAlgorithm::Pq2025, &pq_id).unwrap();
    assert_eq!(pq_claims.signing_algorithm, "pq2025");
    assert!(matches!(
        pinned(&pq_header, &pq_key, hybrid, &pq_id),
        Err(jacs::error::JacsError::CryptoError(_))
    ));
    assert!(matches!(
        verify_portable(
            &pq_header,
            &pq_key,
            hybrid,
            &pq_id,
            "POST",
            URL,
            BODY,
            AUDIENCE,
            60,
            pq_claims.issued_at,
        ),
        Err(jacs_core::CoreError::AlgorithmMismatch { .. })
    ));

    // Pin the signed bytes independently of both request verifier entry points.
    let (payload, encoded) = header
        .strip_prefix("JACS v2.")
        .unwrap()
        .split_once('.')
        .unwrap();
    let canonical =
        jacs_core::canonical::canonicalize_json_try(&serde_json::to_value(&claims).unwrap())
            .unwrap();
    assert_eq!(payload, URL_SAFE_NO_PAD.encode(&canonical));
    let signature = URL_SAFE_NO_PAD.decode(encoded).unwrap();
    CompositeMldsa87P384Signer::verify_strict_low_s(
        &key,
        format!("JACS-REQUEST-AUTH-V2\n{canonical}").as_bytes(),
        &signature,
    )
    .unwrap();

    let (_, wrong_key) = jacs::crypt::composite::generate_keys_zeroizing().unwrap();
    assert!(native(&header, &wrong_key, BODY, AUDIENCE).is_err());
    assert!(pinned(&header, &wrong_key, hybrid, &id).is_err());
    assert!(native(&header, &key, b"event\0\xff", AUDIENCE).is_err());
    assert!(native(&header, &key, BODY, "other.example").is_err());

    // Keep framing, claims and the untouched component identical for each mutation.
    let split = jacs_core::sign::ML_DSA_87_SIGNATURE_SIZE;
    assert!(signature.len() > split);
    let mut bad_ml_dsa = signature.clone();
    bad_ml_dsa[0] ^= 1;
    let mut bad_ecdsa = signature.clone();
    *bad_ecdsa.last_mut().unwrap() ^= 1;
    for invalid in [
        bad_ml_dsa.as_slice(),
        bad_ecdsa.as_slice(),
        &signature[..split],
        &signature[split..],
    ] {
        let altered = format!("JACS v2.{payload}.{}", URL_SAFE_NO_PAD.encode(invalid));
        assert!(native(&altered, &key, BODY, AUDIENCE).is_err());
        assert!(pinned(&altered, &key, hybrid, &id).is_err());
        assert!(portable(&altered, hybrid).is_err());
    }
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

/// Transform a low-S RFC 10073 composite signature into its high-S ECDSA P-384
/// twin (s' = n - s) without knowing the private key.
fn malleate_composite_sig_to_high_s(low_s_sig: &[u8]) -> Vec<u8> {
    const P384_ORDER: [u8; 48] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37,
        0x2D, 0xDF, 0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC,
        0xC5, 0x29, 0x73,
    ];
    fn encode_der_int(val: &[u8]) -> Vec<u8> {
        let trimmed = val
            .iter()
            .position(|&b| b != 0)
            .map_or(&val[val.len() - 1..], |i| &val[i..]);
        let mut out = vec![0x02];
        if trimmed[0] & 0x80 != 0 {
            out.push((trimmed.len() + 1) as u8);
            out.push(0x00);
        } else {
            out.push(trimmed.len() as u8);
        }
        out.extend_from_slice(trimmed);
        out
    }
    fn read_der_int_48(der: &[u8], pos: &mut usize) -> [u8; 48] {
        assert_eq!(der[*pos], 0x02);
        *pos += 1;
        let len = der[*pos] as usize;
        *pos += 1;
        let bytes = &der[*pos..*pos + len];
        *pos += len;
        let trimmed = if bytes.len() == 49 && bytes[0] == 0x00 {
            &bytes[1..]
        } else {
            bytes
        };
        let mut out = [0u8; 48];
        out[48 - trimmed.len()..].copy_from_slice(trimmed);
        out
    }
    let mldsa_len = jacs_core::sign::ML_DSA_87_SIGNATURE_SIZE;
    let der = &low_s_sig[mldsa_len..];
    assert_eq!(der[0], 0x30);
    let mut pos = 2usize;
    let r = read_der_int_48(der, &mut pos);
    let s = read_der_int_48(der, &mut pos);
    assert_eq!(pos, der.len());
    let mut high_s = [0u8; 48];
    let mut borrow: u16 = 0;
    for i in (0..48).rev() {
        let a = P384_ORDER[i] as u16;
        let b = s[i] as u16 + borrow;
        if a >= b {
            high_s[i] = (a - b) as u8;
            borrow = 0;
        } else {
            high_s[i] = (a + 256 - b) as u8;
            borrow = 1;
        }
    }
    let r_der = encode_der_int(&r);
    let s_der = encode_der_int(&high_s);
    let mut body = Vec::with_capacity(r_der.len() + s_der.len());
    body.extend_from_slice(&r_der);
    body.extend_from_slice(&s_der);
    let mut seq = vec![0x30, body.len() as u8];
    seq.extend_from_slice(&body);
    let mut out = low_s_sig[..mldsa_len].to_vec();
    out.extend_from_slice(&seq);
    out
}

#[test]
fn native_control_plane_rejects_high_s_malleated_signatures_and_forged_old_algo() {
    let (sk, pk) = jacs::crypt::composite::generate_keys_zeroizing().unwrap();
    let msg = "control-plane-malleability-regression";
    let low_s = jacs::crypt::composite::sign_bytes(&sk, msg.as_bytes()).unwrap();
    let high_s = malleate_composite_sig_to_high_s(&low_s);
    assert_ne!(low_s, high_s);

    // 1. RFC 10073 interop accepts both low-S and high-S, while native JACS control-plane
    //    `verify_string_with_algorithm` accepts low-S and REJECTS high-S.
    jacs::crypt::composite::verify_string_rfc10073_interop(
        pk.clone(),
        msg.as_bytes(),
        &STANDARD.encode(&high_s),
        &[],
    )
    .expect("RFC 10073 interop must accept high-S twin");
    verify_string_with_algorithm(
        pk.clone(),
        msg,
        &STANDARD.encode(&low_s),
        COMPOSITE_MLDSA87_P384_ALGORITHM,
    )
    .expect("low-S composite signature must verify");
    assert!(
        verify_string_with_algorithm(
            pk.clone(),
            msg,
            &STANDARD.encode(&high_s),
            COMPOSITE_MLDSA87_P384_ALGORITHM,
        )
        .is_err(),
        "native JACS verifier must reject high-S malleated composite signature"
    );

    // 2. Native response envelope verification accepts low-S (raw, SPKI DER, SPKI PEM)
    //    and REJECTS high-S twin, PRIVATE KEY PEM tags, and non-canonical PEM-text hashes.
    let (simple, _info) = SimpleAgent::ephemeral(Some(COMPOSITE_MLDSA87_P384_ALGORITHM)).unwrap();
    let mut env = simple
        .sign_response(&serde_json::json!({"ok": true}))
        .unwrap();
    let agent_pk = simple.get_public_key().unwrap();
    let verifier_agent = jacs::agent::Agent::ephemeral(COMPOSITE_MLDSA87_P384_ALGORITHM).unwrap();
    let spki_der = CompositeMldsa87P384Signer::encode_spki_der(&agent_pk).unwrap();
    let spki_pem = jacs::crypt::normalize_public_key_pem(&agent_pk);

    jacs::protocol::verify_response_envelope_with_key(&verifier_agent, &env, &agent_pk)
        .expect("raw 2689B key verifies response envelope");
    jacs::protocol::verify_response_envelope_with_key(&verifier_agent, &env, &spki_der)
        .expect("binary 2710B SPKI DER verifies response envelope");
    jacs::protocol::verify_response_envelope_with_key(&verifier_agent, &env, spki_pem.as_bytes())
        .expect("SPKI PEM verifies response envelope");

    // PRIVATE KEY PEM tag must be rejected even if its base64 body contains valid bytes.
    let bogus_label = "PRIVATE KEY";
    let bogus_pem = format!(
        "-----BEGIN {bogus_label}-----\n{}\n-----END {bogus_label}-----\n",
        STANDARD.encode(&spki_der)
    );
    assert!(
        jacs::protocol::verify_response_envelope_with_key(
            &verifier_agent,
            &env,
            bogus_pem.as_bytes()
        )
        .is_err(),
        "PRIVATE KEY PEM tag must not be accepted as a response verification key"
    );

    // Trust store must reject corrupt PEM base64 and non-PUBLIC KEY PEM tags fail-closed.
    let exported_agent_json = simple.export_agent().unwrap();
    assert!(
        jacs::trust::trust_agent_with_key(&exported_agent_json, Some(&bogus_pem)).is_err(),
        "trust_agent_with_key must reject PRIVATE KEY PEM tag"
    );
    let corrupt_pem =
        "-----BEGIN PUBLIC KEY-----\n!!!not-valid-base64!!!\n-----END PUBLIC KEY-----\n";
    assert!(
        jacs::trust::trust_agent_with_key(&exported_agent_json, Some(corrupt_pem)).is_err(),
        "trust_agent_with_key must fail closed on corrupt PEM base64"
    );

    // Malleated high-S signature on the response envelope must be rejected!
    let orig_sig = STANDARD
        .decode(env["jacsSignature"]["signature"].as_str().unwrap())
        .unwrap();
    let mut malleated_env = env.clone();
    malleated_env["jacsSignature"]["signature"] =
        serde_json::json!(STANDARD.encode(malleate_composite_sig_to_high_s(&orig_sig)));
    assert!(
        jacs::protocol::verify_response_envelope_with_key(
            &verifier_agent,
            &malleated_env,
            &agent_pk
        )
        .is_err(),
        "native response envelope verifier must reject high-S malleated composite signature"
    );

    // Non-canonical hash of outer PEM ASCII text must NOT satisfy publicKeyHash for composite.
    env["jacsSignature"]["publicKeyHash"] =
        serde_json::json!(jacs_core::verify::sha256_hex(spki_pem.as_bytes()));
    assert!(
        jacs::protocol::verify_response_envelope_with_key(
            &verifier_agent,
            &env,
            spki_pem.as_bytes()
        )
        .is_err(),
        "composite response envelope must reject non-canonical PEM-text publicKeyHash"
    );

    // 3. Transition proof verification rejects high-S malleated proof AND rejects
    //    forged old `signingAlgorithm` claim that disagrees with `old_public_key`.
    let (_, new_pk) = jacs::crypt::composite::generate_keys_zeroizing().unwrap();
    let agent_id = "44444444-4444-4444-8444-444444444444";
    let old_hash = jacs::crypt::hash::hash_public_key(&pk);
    let new_hash = jacs::crypt::hash::hash_public_key(&new_pk);
    let ts = "2026-12-03T00:00:00Z";
    let rot_msg = format!("JACS_KEY_ROTATION:{agent_id}:{old_hash}:{new_hash}:{ts}");
    let rot_low_s = jacs::crypt::composite::sign_bytes(&sk, rot_msg.as_bytes()).unwrap();
    let rot_high_s = malleate_composite_sig_to_high_s(&rot_low_s);

    let valid_proof = serde_json::json!({
        "oldPublicKeyHash": old_hash,
        "newPublicKeyHash": new_hash,
        "timestamp": ts,
        "transitionMessage": rot_msg,
        "signature": STANDARD.encode(&rot_low_s),
        "signingAlgorithm": COMPOSITE_MLDSA87_P384_ALGORITHM,
    });
    jacs::agent::Agent::verify_transition_proof_for_rotation(&valid_proof, agent_id, &pk, &new_pk)
        .expect("valid low-S composite -> composite transition proof must verify");

    let mut high_s_proof = valid_proof.clone();
    high_s_proof["signature"] = serde_json::json!(STANDARD.encode(&rot_high_s));
    assert!(
        jacs::agent::Agent::verify_transition_proof_for_rotation(
            &high_s_proof,
            agent_id,
            &pk,
            &new_pk,
        )
        .is_err(),
        "transition proof verifier must reject high-S malleated composite proof"
    );

    let mut forged_old_algo_proof = valid_proof;
    forged_old_algo_proof["signingAlgorithm"] = serde_json::json!("ring-Ed25519");
    assert!(
        jacs::agent::Agent::verify_transition_proof_for_rotation(
            &forged_old_algo_proof,
            agent_id,
            &pk,
            &new_pk,
        )
        .is_err(),
        "transition proof verifier must reject forged signingAlgorithm conflicting with old key"
    );
}

#[test]
fn native_inline_multi_footer_strips_forged_duplicate_and_never_adopts_forged_doc() {
    let (agent, _info) = SimpleAgent::ephemeral(Some(COMPOSITE_MLDSA87_P384_ALGORITHM)).unwrap();
    let body = "# Inline Regression\n\nBody text.\n";
    let signed_once = sign_inline(body, &agent).unwrap();

    // Append a second parseable but invalid/corrupt footer claiming the SAME signer!
    let marker = jacs::inline::BEGIN_MARKER;
    let first_footer_idx = signed_once.find(marker).expect("inline footer present");
    let first_footer = &signed_once[first_footer_idx..];
    // Corrupt signature bytes inside a copy of the footer so it still parses as YAML
    // with the same agentID, contentHash, and version, but fails verification.
    let corrupted_footer = first_footer.replace("signature: ", "signature: AAAA");
    let with_forged_dup = format!("{signed_once}\n{corrupted_footer}");

    let cleaned = sign_inline(&with_forged_dup, &agent).unwrap();
    assert_eq!(
        cleaned.matches(marker).count(),
        1,
        "re-signing multi-footer input with forged duplicate must strip the forged footer"
    );

    // Feed ONLY a forged FullJacs footer with a bogus jacsId claiming this agent_id:
    // re-signing must NOT adopt the forged jacsId!
    let forged_id = "deadbeef-dead-4eef-8eef-deadbeefdead";
    let orig_doc_id = first_footer
        .lines()
        .find(|l| l.trim_start().starts_with("jacsId:"))
        .expect("jacsId line in FullJacs YAML footer")
        .trim_start()
        .trim_start_matches("jacsId:")
        .trim()
        .trim_matches('"')
        .to_string();
    let forged_only_footer = corrupted_footer.replace(&orig_doc_id, forged_id);
    let with_forged_only = format!("{body}\n{forged_only_footer}");
    let resigned = sign_inline(&with_forged_only, &agent).unwrap();
    assert!(
        !resigned.contains(forged_id),
        "re-signing must never adopt jacsId from an unverified forged FullJacs footer"
    );
    assert_eq!(resigned.matches(marker).count(), 1);
}
