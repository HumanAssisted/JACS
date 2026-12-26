use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use jacs_core::agreements::v2 as agreements_v2;
use jacs_core::envelope::{
    PBKDF2_ITERATIONS, PBKDF2_ITERATIONS_LEGACY, decrypt_private_key, derive_key_with_iterations,
};
use jacs_core::sign::{DetachedSigner, Ed25519DalekSigner, Pq2025Signer, SigningAlgorithm};
use jacs_core::strict_json::parse_strict_json;
use jacs_core::verify::{unsigned_sections, verify_detached, verify_document};
use jacs_core::{CoreAgent, CoreError};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

// =========================================================================
// CORE-H1: Strict Ed25519 verification rejects weak small-order keys & R
// =========================================================================

#[test]
fn core_h1_ed25519_verify_rejects_identity_point_universal_forgery() {
    // Compressed Edwards identity point A = O = [1, 0, ..., 0]
    let mut weak_pk = [0u8; 32];
    weak_pk[0] = 1;
    // Signature (R = O, s = 0)
    let mut forged_sig = [0u8; 64];
    forged_sig[0] = 1;

    assert!(
        Ed25519DalekSigner::verify(&weak_pk, b"arbitrary message", &forged_sig).is_err(),
        "weak identity-point Ed25519 public key must be rejected"
    );
    assert!(
        verify_detached(
            SigningAlgorithm::Ed25519,
            &weak_pk,
            b"arbitrary message",
            &forged_sig
        )
        .is_err(),
        "verify_detached must reject weak identity-point Ed25519 key"
    );

    // Also verify document-level verification fails closed on forged identity-point sig.
    let forged_doc = json!({
        "jacsId": "00000000-0000-4000-8000-000000000001",
        "jacsVersion": "00000000-0000-4000-8000-000000000002",
        "message": "forged",
        "jacsSignature": {
            "agentID": "00000000-0000-4000-8000-000000000001",
            "agentVersion": "00000000-0000-4000-8000-000000000002",
            "date": "2026-11-30T00:00:00Z",
            "iat": 1_796_000_000,
            "jti": "00000000-0000-7000-8000-000000000003",
            "signingAlgorithm": "ed25519",
            "publicKeyHash": "00",
            "signatureContentVersion": "jacs-signature-v2",
            "fields": ["jacsId", "jacsVersion", "message"],
            "signature": STANDARD.encode(forged_sig),
        }
    });
    match verify_document(
        &forged_doc,
        &weak_pk,
        SigningAlgorithm::Ed25519,
        "jacsSignature",
    ) {
        Ok(outcome) => assert!(
            !outcome.valid,
            "weak Ed25519 document must not verify valid"
        ),
        Err(_) => {}
    }
}

#[test]
fn core_h1_ed25519_verify_rejects_small_order_r_matching_identity_verify() {
    // Low-order 8-torsion point R = O with a real honest key:
    // Use an honest keypair; generate a normal sig and confirm honest sig passes,
    // and confirm all 8 small-order Edwards points as public keys are rejected.
    let signer = Ed25519DalekSigner::generate().unwrap();
    let honest_sig = signer.sign(b"hello").unwrap();
    assert!(Ed25519DalekSigner::verify(signer.public_key(), b"hello", &honest_sig).is_ok());

    // Eight small-order points on Ed25519 (order 1, 2, 4, 8):
    let small_order_points: [[u8; 32]; 4] = [
        // Identity (0, 1)
        [
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ],
        // (0, -1) of order 2
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        // Order 4 point
        [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ],
        // Order 8 point
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ],
    ];
    for pt in &small_order_points {
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(pt);
        let res = Ed25519DalekSigner::verify(pt, b"msg", &sig);
        assert!(
            matches!(res, Err(CoreError::MalformedKey(_))),
            "small-order Ed25519 key must fail with MalformedKey, got {res:?}"
        );
    }
}

// =========================================================================
// CORE-H2: agreements::v2 policy enforcement, downgrade guards & empty quorum
// =========================================================================

fn agent_id(agent: &CoreAgent) -> String {
    agent.export_agent()["jacsId"]
        .as_str()
        .expect("agent jacsId")
        .to_string()
}

fn sample_v2_agreement(controller_id: &str, signer_id: &str, policy: Value) -> Value {
    json!({
        "title": "Security Test Agreement",
        "description": "Security test description",
        "terms": "Test terms",
        "termsFormat": "text/plain",
        "parties": [
            { "agentId": signer_id, "agentType": "ai", "role": "signer" }
        ],
        "signaturePolicy": policy,
        "controllers": [controller_id],
        "status": "proposed"
    })
}

#[test]
fn core_h2_agreements_v2_downgrade_guard_rejects_disjoint_and_overlapping_replacements() {
    let mut pq_agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let id = agent_id(&pq_agent);

    let base = agreements_v2::create(
        &mut pq_agent,
        &sample_v2_agreement(
            &id,
            &id,
            json!({
                "partyQuorum": "all",
                "requiredAlgorithms": ["pq2025"]
            }),
        ),
    )
    .unwrap();

    // Disjoint replacement: ["pq2025"] -> ["ed25519"] admits a new algorithm!
    let disjoint_policy = json!({
        "partyQuorum": "all",
        "requiredAlgorithms": ["ed25519"]
    });
    assert!(
        agreements_v2::signature_policy_is_weaker(&base, &disjoint_policy),
        "replacing [pq2025] with disjoint [ed25519] must be rejected as weaker"
    );
    let err = agreements_v2::apply(
        &mut pq_agent,
        &base,
        &json!({ "type": "setSignaturePolicy", "signaturePolicy": disjoint_policy }),
    );
    assert!(
        err.is_err(),
        "v2::apply must reject disjoint algorithm replacement after reliance"
    );

    // Partially overlapping replacement: ["pq2025", "ed25519"] -> ["ed25519", "es256"]
    let multi = agreements_v2::create(
        &mut pq_agent,
        &sample_v2_agreement(
            &id,
            &id,
            json!({
                "partyQuorum": "all",
                "requiredAlgorithms": ["pq2025", "ed25519"]
            }),
        ),
    )
    .unwrap();
    let overlapping_policy = json!({
        "partyQuorum": "all",
        "requiredAlgorithms": ["ed25519", "es256"]
    });
    assert!(
        agreements_v2::signature_policy_is_weaker(&multi, &overlapping_policy),
        "partially overlapping replacement admitting es256 must be rejected as weaker"
    );

    // Narrowing subset (["pq2025", "ed25519"] -> ["pq2025"]) must remain allowed.
    let stricter_policy = json!({
        "partyQuorum": "all",
        "requiredAlgorithms": ["pq2025"]
    });
    assert!(
        !agreements_v2::signature_policy_is_weaker(&multi, &stricter_policy),
        "narrowing requiredAlgorithms to a subset must be allowed"
    );

    // resolve_branch_conflict must ALSO enforce signature_policy_is_weaker!
    let left = agreements_v2::apply(
        &mut pq_agent,
        &base,
        &json!({
            "type": "appendTranscript",
            "entry": {
                "jacsId": "00000000-0000-4000-8000-000000000101",
                "jacsVersion": "10000000-0000-4000-8000-000000000101",
                "jacsSha256": "left-branch-hash"
            }
        }),
    )
    .unwrap();
    let right = agreements_v2::apply(
        &mut pq_agent,
        &base,
        &json!({
            "type": "appendTranscript",
            "entry": {
                "jacsId": "00000000-0000-4000-8000-000000000102",
                "jacsVersion": "10000000-0000-4000-8000-000000000102",
                "jacsSha256": "right-branch-hash"
            }
        }),
    )
    .unwrap();
    let branch_err = agreements_v2::resolve_branch_conflict(
        &mut pq_agent,
        &base,
        &left,
        &right,
        &json!({ "type": "setSignaturePolicy", "signaturePolicy": disjoint_policy }),
    );
    assert!(
        branch_err.is_err(),
        "resolve_branch_conflict must enforce signature_policy_is_weaker"
    );
}

#[test]
fn core_h2_agreements_v2_verify_enforces_signature_policy_and_hash_matched_signers() {
    let mut ed_agent = CoreAgent::ephemeral(SigningAlgorithm::Ed25519).unwrap();
    let ed_id = agent_id(&ed_agent);

    // Policy requires post-quantum / pq2025.
    let doc = agreements_v2::create(
        &mut ed_agent,
        &sample_v2_agreement(
            &ed_id,
            &ed_id,
            json!({
                "partyQuorum": "all",
                "requiredAlgorithms": ["pq2025"],
                "minimumStrength": "post-quantum"
            }),
        ),
    )
    .unwrap();

    // Signing with an Ed25519 agent must fail v2::sign or v2::verify.
    match agreements_v2::sign(&mut ed_agent, &doc, "signer") {
        Err(_) => {}
        Ok(signed) => {
            let report = agreements_v2::verify(
                &signed,
                &[(
                    ed_id.as_str(),
                    ed_agent.public_key(),
                    SigningAlgorithm::Ed25519,
                )],
            )
            .unwrap();
            assert_eq!(
                report["valid"],
                json!(false),
                "v2::verify must reject Ed25519 signature when signaturePolicy requires pq2025/post-quantum: {report}"
            );
        }
    }

    // Key-lookup by publicKeyHash when multiple keys exist for the same agentId (e.g., rotated key).
    let old_agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let mut new_agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let shared_id = agent_id(&new_agent);
    let open_doc = agreements_v2::create(
        &mut new_agent,
        &sample_v2_agreement(&shared_id, &shared_id, json!({ "partyQuorum": "all" })),
    )
    .unwrap();
    let signed_by_new = agreements_v2::sign(&mut new_agent, &open_doc, "signer").unwrap();
    // Supply OLD key first, NEW key second under the same agentId: hash-aware lookup must pick NEW key.
    let report = agreements_v2::verify(
        &signed_by_new,
        &[
            (
                shared_id.as_str(),
                old_agent.public_key(),
                SigningAlgorithm::Pq2025,
            ),
            (
                shared_id.as_str(),
                new_agent.public_key(),
                SigningAlgorithm::Pq2025,
            ),
        ],
    )
    .unwrap();
    assert_eq!(
        report["valid"],
        json!(true),
        "v2::verify must select matching key by publicKeyHash when multiple keys share an agentId: {report}"
    );
    let _ = old_agent.public_key();
}

#[test]
fn core_h2_agreements_v2_empty_signer_quorum_cannot_reach_final() {
    let mut agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let id = agent_id(&agent);
    let witness_only = json!({
        "title": "Witness Only",
        "description": "No signers listed",
        "terms": "No signers listed",
        "termsFormat": "text/plain",
        "parties": [
            { "agentId": id, "agentType": "ai", "role": "witness" }
        ],
        "signaturePolicy": { "partyQuorum": "all" },
        "controllers": [id],
        "status": "proposed"
    });
    assert!(
        agreements_v2::create(&mut agent, &witness_only).is_err(),
        "portable creation must reject witness-only agreements with zero signer-role parties"
    );

    // Also verify empty requiredAlgorithms: [] fails closed (deny-all, matching native).
    let deny_all = json!({
        "title": "Deny All Algorithms",
        "description": "Empty allowlist",
        "terms": "Empty allowlist",
        "termsFormat": "text/plain",
        "parties": [
            { "agentId": id, "agentType": "ai", "role": "signer" }
        ],
        "signaturePolicy": {
            "partyQuorum": "all",
            "requiredAlgorithms": []
        },
        "controllers": [id],
        "status": "proposed"
    });
    let deny_doc = agreements_v2::create(&mut agent, &deny_all).unwrap();
    assert!(
        agreements_v2::sign(&mut agent, &deny_doc, "signer").is_err(),
        "empty requiredAlgorithms: [] must fail closed and reject signing"
    );
    let widen = json!({
        "type": "setSignaturePolicy",
        "signaturePolicy": {
            "partyQuorum": "all",
            "requiredAlgorithms": ["pq2025"]
        }
    });
    assert!(
        agreements_v2::apply(&mut agent, &deny_doc, &widen).is_err(),
        "widening empty requiredAlgorithms: [] to [pq2025] after proposal must be blocked"
    );
}

// =========================================================================
// A message or document that holds a media claim is not the signature of an image
// =========================================================================

#[test]
fn signed_messages_and_documents_say_that_they_sign_no_image() {
    let mut agent = CoreAgent::ephemeral(SigningAlgorithm::Ed25519).unwrap();
    let claim = json!({ "mediaSignatureVersion": 1, "contentHash": "chosen by others" });

    let message = agent.sign_message(&claim).unwrap();
    let mut document = json!({ "content": claim, "jacsMediaSignature": true });
    agent
        .sign_document_inplace(&mut document, "jacsSignature")
        .unwrap();
    for signed in [message, document] {
        assert_eq!(signed["jacsMediaSignature"], false);
        let outcome = verify_document(
            &signed,
            agent.public_key(),
            SigningAlgorithm::Ed25519,
            "jacsSignature",
        )
        .unwrap();
        assert!(outcome.valid);
        assert!(
            signed["jacsSignature"]["fields"]
                .as_array()
                .unwrap()
                .contains(&json!("jacsMediaSignature"))
        );
    }

    let other = agent.sign_message(&json!({ "note": "no claim" })).unwrap();
    assert!(other.get("jacsMediaSignature").is_none());

    // A document that cannot be signed stays as it was.
    agent.clear_secrets();
    let mut document = json!({ "content": claim });
    let before = document.clone();
    assert!(
        agent
            .sign_document_inplace(&mut document, "jacsSignature")
            .is_err()
    );
    assert_eq!(document, before);
}

// =========================================================================
// CORE-H4: verify_document must not expose unsigned JACS_IGNORE_FIELDS in data
// =========================================================================

#[test]
fn core_h4_verify_document_strips_unsigned_sibling_fields_from_outcome_data() {
    let mut agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let mut doc = json!({
        "jacsId": "00000000-0000-4000-8000-000000000010",
        "jacsVersion": "00000000-0000-4000-8000-000000000011",
        "message": "legitimate payload"
    });
    agent
        .sign_document_inplace(&mut doc, "jacsSignature")
        .unwrap();

    // Attacker appends unsigned reserved sibling fields (including tampered jacsSha256).
    doc["jacsAgreement"] = json!({ "injected": true, "terms": "pay attacker" });
    doc["jacsRegistration"] = json!({ "verified": true, "spoofed": true });
    doc["jacsSha256"] = json!("attacker-controlled-unverified-digest");

    let outcome = verify_document(
        &doc,
        agent.public_key(),
        SigningAlgorithm::Pq2025,
        "jacsSignature",
    )
    .unwrap();
    assert!(outcome.valid, "legitimate compound document still verifies");
    assert_eq!(outcome.data["message"], json!("legitimate payload"));
    assert!(
        outcome.data.get("jacsAgreement").is_none(),
        "unsigned jacsAgreement must not be echoed as authenticated outcome.data"
    );
    assert!(
        outcome.data.get("jacsRegistration").is_none(),
        "unsigned jacsRegistration must not be echoed as authenticated outcome.data"
    );
    assert!(
        outcome.data.get("jacsSha256").is_none(),
        "unsigned jacsSha256 must not be echoed in authenticated outcome.data"
    );
}

#[test]
fn unsigned_sections_names_what_the_document_signature_leaves_out() {
    let mut agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let signed = agent.sign_message(&json!({ "amount": 100 })).unwrap();
    assert!(unsigned_sections(&signed).is_empty(), "{signed}");

    // A correct checksum is no news; a wrong one is.
    let mut document = signed.clone();
    document["jacsSha256"] = json!(jacs_core::document_hash_v1(&document).unwrap());
    assert!(unsigned_sections(&document).is_empty());
    document["jacsSha256"] = json!("0".repeat(64));
    assert_eq!(unsigned_sections(&document), ["jacsSha256"]);

    // Every section that signing skips is named when somebody adds it.
    for name in jacs_core::verify::JACS_IGNORE_FIELDS {
        if ["jacsSignature", "jacsSha256"].contains(name) {
            continue;
        }
        let mut document = signed.clone();
        document[*name] = json!({ "note": "approved" });
        let outcome =
            CoreAgent::verify_with_key(&document, agent.public_key(), agent.algorithm()).unwrap();
        assert!(outcome.valid, "{name}: added after signing by design");
        assert_eq!(unsigned_sections(&document), [*name]);
    }

    assert!(unsigned_sections(&json!({ "jacsRegistration": {} })).is_empty());
    assert!(unsigned_sections(&json!("text")).is_empty());
}

// =========================================================================
// CORE-M5: Legacy PBKDF2 keys with '{' or whitespace+'{' salt must decrypt
// =========================================================================

fn encrypt_legacy_pbkdf2_with_salt(
    plaintext: &[u8],
    password: &str,
    salt: [u8; 16],
    iterations: u32,
) -> Vec<u8> {
    let key = derive_key_with_iterations(password, &salt, iterations);
    let cipher = Aes256Gcm::new((&key).into());
    let nonce_bytes = [0x42u8; 12];
    let nonce = <&Nonce<aes_gcm::aead::consts::U12>>::try_from(nonce_bytes.as_slice()).unwrap();
    let ciphertext = cipher.encrypt(nonce, plaintext).unwrap();
    let mut out = Vec::with_capacity(16 + 12 + ciphertext.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    out
}

#[test]
fn core_m5_legacy_pbkdf2_brace_and_whitespace_salts_decrypt() {
    let password = "correct-horse-battery-staple";
    let secret = b"legacy-ed25519-private-key-bytes-for-m5-test";

    let brace_salt: [u8; 16] = *b"{randomsalt12345";
    let ws_brace_salt: [u8; 16] = *b" \n\t{salt12345678";

    for (salt, iters) in [
        (brace_salt, PBKDF2_ITERATIONS),
        (brace_salt, PBKDF2_ITERATIONS_LEGACY),
        (ws_brace_salt, PBKDF2_ITERATIONS),
        (ws_brace_salt, PBKDF2_ITERATIONS_LEGACY),
    ] {
        let blob = encrypt_legacy_pbkdf2_with_salt(secret, password, salt, iters);
        let recovered = decrypt_private_key(&blob, password)
            .expect("legacy PBKDF2 key with '{' salt must decrypt instead of permanent lockout");
        assert_eq!(recovered.as_slice(), secret);
    }

    // Malformed V2 JSON must still fail closed with MalformedEnvelope.
    let bad_v2 = br#"{"jacsEncryptedPrivateKeyVersion":2,"cipher":"AES-256-GCM","kdf":{"name":"argon2id","m_cost_kib":1024,"t_cost":1,"p_cost":1},"salt":"AAAA","nonce":"AAAA","ciphertext":"AAAA"}"#;
    assert!(matches!(
        decrypt_private_key(bad_v2, password),
        Err(CoreError::MalformedEnvelope(_))
    ));
}

// =========================================================================
// CORE-L2: verify_document rejects non-string/duplicate fields & bad version
// =========================================================================

#[test]
fn core_l2_verify_document_rejects_malformed_fields_and_bad_signature_content_version() {
    let mut agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let mut doc = json!({
        "jacsId": "00000000-0000-4000-8000-000000000020",
        "jacsVersion": "00000000-0000-4000-8000-000000000021",
        "message": "hello"
    });
    agent
        .sign_document_inplace(&mut doc, "jacsSignature")
        .unwrap();

    // Non-string entry in fields
    let mut non_string = doc.clone();
    non_string["jacsSignature"]["fields"] = json!(["jacsId", "jacsVersion", "message", 123]);
    assert!(
        verify_document(
            &non_string,
            agent.public_key(),
            SigningAlgorithm::Pq2025,
            "jacsSignature"
        )
        .is_err(),
        "non-string element in jacsSignature.fields must be rejected"
    );

    // Duplicate entry in fields
    let mut dup_fields = doc.clone();
    dup_fields["jacsSignature"]["fields"] = json!(["jacsId", "jacsId", "jacsVersion", "message"]);
    assert!(
        verify_document(
            &dup_fields,
            agent.public_key(),
            SigningAlgorithm::Pq2025,
            "jacsSignature"
        )
        .is_err(),
        "duplicate entry in jacsSignature.fields must be rejected"
    );

    // Wrong signatureContentVersion
    let mut wrong_ver = doc.clone();
    wrong_ver["jacsSignature"]["signatureContentVersion"] = json!("jacs-signature-v99");
    assert!(
        verify_document(
            &wrong_ver,
            agent.public_key(),
            SigningAlgorithm::Pq2025,
            "jacsSignature"
        )
        .is_err(),
        "unexpected signatureContentVersion must be rejected"
    );
}

// =========================================================================
// CORE-L3: parse_strict_json rejects floats rounding to unsafe integers (2^53)
// =========================================================================

#[test]
fn core_l3_parse_strict_json_rejects_float_rounding_to_unsafe_integer() {
    assert!(
        parse_strict_json("9007199254740991.5").is_err(),
        "9007199254740991.5 rounds to 2^53 and must be rejected by parse_strict_json"
    );
    assert!(
        parse_strict_json("-9007199254740991.5").is_err(),
        "-9007199254740991.5 rounds to -2^53 and must be rejected by parse_strict_json"
    );
    // Safe boundaries remain accepted.
    assert!(parse_strict_json("9007199254740991.0").is_ok());
    assert!(parse_strict_json("9007199254740990.5").is_ok());
    assert!(parse_strict_json("1.5").is_ok());
}

// =========================================================================
// CORE-L6: CoreAgent::drop invokes clear_secrets on external DetachedSigner
// =========================================================================

struct CountingSigner {
    inner: Pq2025Signer,
    clears: Arc<AtomicUsize>,
}

impl DetachedSigner for CountingSigner {
    fn algorithm(&self) -> SigningAlgorithm {
        self.inner.algorithm()
    }
    fn public_key(&self) -> &[u8] {
        self.inner.public_key()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.inner.sign(message)
    }
    fn clear_secrets(&mut self) {
        self.clears.fetch_add(1, Ordering::SeqCst);
        self.inner.clear_secrets();
    }
}

#[test]
fn core_l6_core_agent_drop_invokes_clear_secrets_on_external_signer() {
    let clears = Arc::new(AtomicUsize::new(0));
    let signer = CountingSigner {
        inner: Pq2025Signer::generate().unwrap(),
        clears: Arc::clone(&clears),
    };
    {
        let _agent = CoreAgent::from_signer(Box::new(signer), json!({})).unwrap();
        assert_eq!(clears.load(Ordering::SeqCst), 0);
    }
    assert!(
        clears.load(Ordering::SeqCst) >= 1,
        "dropping CoreAgent must invoke clear_secrets() on the held signer"
    );
}

// =========================================================================
// CORE-L1: request_auth algorithm-pinned verifier rejects mismatched alg
// =========================================================================

#[test]
fn core_l1_request_auth_pinned_algorithm_rejects_mismatch() {
    let agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let doc = agent.export_agent();
    let key_id = format!(
        "{}:{}",
        doc["jacsId"].as_str().unwrap(),
        doc["jacsVersion"].as_str().unwrap()
    );
    let now = 1_796_000_000u64;
    let header = jacs_core::request_auth::build_request_auth_header_at(
        &agent,
        "POST",
        "https://api.example.com/v1/items",
        b"{}",
        "api.example.com",
        now,
    )
    .unwrap();

    // Matching pinned algorithm succeeds.
    assert!(
        jacs_core::request_auth::verify_request_auth_header_with_trusted_key_and_algorithm_without_replay(
            &header,
            agent.public_key(),
            SigningAlgorithm::Pq2025,
            &key_id,
            "POST",
            "https://api.example.com/v1/items",
            b"{}",
            "api.example.com",
            300,
            now,
        )
        .is_ok()
    );

    // Mismatched pinned algorithm fails with AlgorithmMismatch.
    let err = jacs_core::request_auth::verify_request_auth_header_with_trusted_key_and_algorithm_without_replay(
        &header,
        agent.public_key(),
        SigningAlgorithm::Ed25519,
        &key_id,
        "POST",
        "https://api.example.com/v1/items",
        b"{}",
        "api.example.com",
        300,
        now,
    );
    assert!(matches!(err, Err(CoreError::AlgorithmMismatch { .. })));
}

#[test]
fn core_rsa_algorithms_and_jwks_are_rejected() {
    let mut agent = CoreAgent::ephemeral(SigningAlgorithm::Pq2025).unwrap();
    let mut signed = agent.sign_message(&json!({"msg": "no-rsa"})).unwrap();

    for alg in [
        "rsa",
        "RSA",
        "rsa-pss",
        "RSA-PSS",
        "rsa-pss-sha256",
        "rsa2048",
        "rsa4096",
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "PS384",
        "PS512",
        "rs256",
        "ps256",
    ] {
        assert!(
            SigningAlgorithm::from_wire_str(alg).is_none(),
            "SigningAlgorithm::from_wire_str must reject RSA label '{alg}'"
        );
        signed["jacsSignature"]["signingAlgorithm"] = json!(alg);
        let err = CoreAgent::verify_with_key(&signed, agent.public_key(), SigningAlgorithm::Pq2025)
            .expect_err("verify_with_key must reject document claiming RSA signingAlgorithm");
        assert!(
            matches!(
                err,
                CoreError::UnsupportedAlgorithm(_) | CoreError::AlgorithmMismatch { .. }
            ),
            "expected algorithm rejection for '{alg}', got {err:?}"
        );
    }

    for rsa_alg in ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"] {
        let rsa_jwk = json!({
            "kty": "RSA",
            "alg": rsa_alg,
            "use": "sig",
            "n": "AQAB",
            "e": "AQAB"
        });
        assert!(
            jacs_core::jose::mldsa87_public_key(&rsa_jwk).is_err(),
            "JOSE AKP parser must reject RSA JWK ({rsa_alg})"
        );
    }
}
