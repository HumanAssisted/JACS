use jacs_core::sign::P256Signer;
use jacs_core::{CoreAgent, DetachedSigner, SigningAlgorithm};
use jacs_mobile::*;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc,
};
use std::time::Duration;

#[test]
fn portable_material_roundtrip_and_locked_lifecycle() {
    for algorithm in [
        MobileAlgorithm::Ed25519,
        MobileAlgorithm::Pq2025,
        MobileAlgorithm::Es256,
        MobileAlgorithm::CompositeMldsa87P384,
    ] {
        let sender = MobileAgent::create(algorithm).unwrap();
        let code = generate_transfer_code().unwrap();
        assert_eq!(code.split(' ').count(), 6);
        let encrypted = sender.export_encrypted_agent(code.clone()).unwrap();
        let material_json = material_to_json(encrypted.clone()).unwrap();
        // Portable core consumes EXACTLY the wire JSON emitted by mobile.
        let core_material: jacs_core::AgentMaterial = serde_json::from_str(&material_json).unwrap();
        let core = CoreAgent::from_encrypted_material(
            core_material,
            jacs_core::UnlockSecret::Password(&code),
        )
        .unwrap();
        let agent_id = core.export_agent()["jacsId"].as_str().unwrap().to_string();
        let restored = MobileAgent::import_pinned(
            material_from_json(material_json).unwrap(),
            code.clone(),
            agent_id.clone(),
            sender.public_key().unwrap(),
            algorithm,
        )
        .unwrap();
        let signed = restored
            .sign_message_json(r#"{"hello":"mobile"}"#.into())
            .unwrap();
        assert!(sender.verify_json(signed.clone()).unwrap().valid);
        assert!(
            core.verify(&serde_json::from_str(&signed).unwrap())
                .unwrap()
                .valid
        );
        assert!(
            MobileAgent::import_encrypted_agent(encrypted.clone(), "wrong-password".into())
                .is_err()
        );
        assert!(
            MobileAgent::import_pinned(
                encrypted.clone(),
                code.clone(),
                "wrong-id".into(),
                sender.public_key().unwrap(),
                algorithm
            )
            .is_err()
        );
        let saved = reencrypt_transferred_material(
            encrypted,
            code,
            agent_id,
            sender.public_key().unwrap(),
            algorithm,
            "long-destination-secret".into(),
        )
        .unwrap();
        assert!(
            MobileAgent::import_encrypted_agent(saved, "long-destination-secret".into()).is_ok()
        );
        restored.clear_secrets().unwrap();
        restored.clear_secrets().unwrap();
        assert!(!restored.is_unlocked().unwrap());
        assert!(restored.sign_message_json("{}".into()).is_err());
        assert!(restored.export_encrypted_agent("password".into()).is_err());
        assert!(restored.verify_json(signed).unwrap().valid);
    }
}

const SIGNING_PAUSE_TIMEOUT: Duration = Duration::from_secs(5);

struct SigningPause {
    entered: mpsc::Sender<()>,
    resume: Mutex<mpsc::Receiver<()>>,
}

struct FakeHardware {
    signer: Box<dyn DetachedSigner>,
    cleared: Arc<AtomicBool>,
    denied: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
    pause_signing: Option<SigningPause>,
}
impl PlatformSigner for FakeHardware {
    fn algorithm(&self) -> MobileAlgorithm {
        self.signer.algorithm().into()
    }
    fn public_key(&self) -> Result<Vec<u8>, PlatformSignerError> {
        Ok(self.signer.public_key().to_vec())
    }
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, PlatformSignerError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        // Initial identity signing must complete before the handle is shared.
        if call > 0
            && let Some(pause) = &self.pause_signing
        {
            pause.entered.send(()).unwrap();
            pause
                .resume
                .lock()
                .unwrap()
                .recv_timeout(SIGNING_PAUSE_TIMEOUT)
                .expect("resume the platform signing callback");
        }
        if self.denied.load(Ordering::SeqCst) {
            return Err(PlatformSignerError::Cancelled);
        }
        self.signer
            .sign(&message)
            .map_err(|e| PlatformSignerError::Failed {
                detail: e.to_string(),
            })
    }
    fn clear_secrets(&self) {
        self.cleared.store(true, Ordering::SeqCst);
    }
}

#[test]
fn relock_discards_pending_platform_signing_results() {
    type Operation = fn(&MobileAgent, String) -> Result<String, MobileError>;

    for (operation, input) in [
        (
            MobileAgent::sign_string as Operation,
            "mobile lifecycle check",
        ),
        (MobileAgent::update_agent, r#"{"jacsName":"updated name"}"#),
    ] {
        let (entered, signing_started) = mpsc::channel();
        let (resume_signing, resume) = mpsc::channel();
        let cleared = Arc::new(AtomicBool::new(false));
        let callback = FakeHardware {
            signer: Box::new(P256Signer::generate().unwrap()),
            cleared: cleared.clone(),
            denied: Arc::new(AtomicBool::new(false)),
            calls: Arc::new(AtomicUsize::new(0)),
            pause_signing: Some(SigningPause {
                entered,
                resume: Mutex::new(resume),
            }),
        };
        let agent = MobileAgent::from_platform_signer(Box::new(callback), "{}".into()).unwrap();
        let original_identity = agent.export_agent_json().unwrap();

        let outcome = std::thread::scope(|scope| {
            let signing = scope.spawn(|| operation(&agent, input.into()));
            signing_started
                .recv_timeout(SIGNING_PAUSE_TIMEOUT)
                .expect("enter the platform signing callback");
            let relock = agent.clear_secrets();
            resume_signing.send(()).unwrap();
            relock.unwrap();
            signing.join().unwrap()
        });
        assert!(matches!(outcome, Err(MobileError::Core { code, .. }) if code == "Locked"));
        assert!(cleared.load(Ordering::SeqCst));
        assert!(!agent.is_unlocked().unwrap());
        assert_eq!(agent.export_agent_json().unwrap(), original_identity);
    }
}

#[test]
fn callback_signer_cannot_export_and_identity_updates_remain_signed() {
    let template = CoreAgent::ephemeral(SigningAlgorithm::Es256).unwrap();
    let mut identity = template.export_agent();
    identity.as_object_mut().unwrap().remove("jacsSignature");
    identity.as_object_mut().unwrap().remove("jacsSha256");
    // from_signer fills/replaces the public key binding for unsigned identities.
    identity
        .as_object_mut()
        .unwrap()
        .remove("jacsPublicKeyHash");
    identity.as_object_mut().unwrap().remove("publicKey");
    let cleared = Arc::new(AtomicBool::new(false));
    let denied = Arc::new(AtomicBool::new(false));
    let callback = FakeHardware {
        signer: Box::new(P256Signer::generate().unwrap()),
        cleared: cleared.clone(),
        denied: denied.clone(),
        calls: Arc::new(AtomicUsize::new(0)),
        pause_signing: None,
    };
    let agent =
        MobileAgent::from_platform_signer(Box::new(callback), identity.to_string()).unwrap();
    let signed = agent.sign_message_json("{\"x\":1}".into()).unwrap();
    assert!(agent.verify_json(signed).unwrap().valid);
    match agent.export_encrypted_agent("secret".into()).unwrap_err() {
        MobileError::Core { code, .. } => assert_eq!(code, "NotExportable"),
        e => panic!("unexpected error: {e}"),
    }
    let prior = agent.export_agent_json().unwrap();
    let updated = agent
        .update_agent("{\"jacsName\":\"Phone\"}".into())
        .unwrap();
    assert_ne!(
        serde_json::from_str::<serde_json::Value>(&prior).unwrap()["jacsVersion"],
        serde_json::from_str::<serde_json::Value>(&updated).unwrap()["jacsVersion"]
    );
    assert!(agent.verify_json(updated.clone()).unwrap().valid);
    denied.store(true, Ordering::SeqCst);
    assert!(
        agent
            .update_agent("{\"jacsName\":\"Denied\"}".into())
            .is_err()
    );
    assert_eq!(agent.export_agent_json().unwrap(), updated);
    agent.clear_secrets().unwrap();
    assert!(cleared.load(Ordering::SeqCst));
}

#[test]
fn strict_json_rejects_duplicate_keys() {
    let agent = MobileAgent::create_default().unwrap();
    assert!(agent.sign_message_json("{\"x\":1,\"x\":2}".into()).is_err());
}

#[test]
fn staged_update_preserves_active_identity_until_commit() {
    let agent = MobileAgent::create_default().unwrap();
    let original = agent.export_agent_json().unwrap();
    let candidate = agent
        .prepare_agent_update_json(r#"{"jacsName":"Phone"}"#.into())
        .unwrap();
    assert_eq!(agent.export_agent_json().unwrap(), original);
    assert!(agent.verify_json(candidate.clone()).unwrap().valid);
    let signed = agent.sign_message_json("{}".into()).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&signed).unwrap()["jacsSignature"]["agentVersion"],
        serde_json::from_str::<serde_json::Value>(&original).unwrap()["jacsVersion"]
    );
    let committed = agent.commit_agent_update_json(candidate.clone()).unwrap();
    assert_eq!(committed, candidate);
    assert_eq!(agent.export_agent_json().unwrap(), candidate);
}

#[test]
fn default_creation_is_post_quantum() {
    assert_eq!(MobileAlgorithm::default(), MobileAlgorithm::Pq2025);
    let agent = MobileAgent::create_default().unwrap();
    assert_eq!(agent.algorithm().unwrap(), MobileAlgorithm::Pq2025);
    assert!(
        agent
            .verify_json(agent.sign_message_json("{}".into()).unwrap())
            .unwrap()
            .valid
    );
}

#[test]
fn hardware_high_s_signatures_are_normalized_and_verified_before_release() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::sync::Mutex;

    struct HighSHardware {
        signer: P256Signer,
        returned_signature: Arc<Mutex<Vec<u8>>>,
    }
    impl PlatformSigner for HighSHardware {
        fn algorithm(&self) -> MobileAlgorithm {
            MobileAlgorithm::Es256
        }
        fn public_key(&self) -> Result<Vec<u8>, PlatformSignerError> {
            Ok(self.signer.public_key().to_vec())
        }
        fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, PlatformSignerError> {
            // Hardware ECDSA commonly returns either S representative. Force
            // n-s using public curve metadata, independently of normalize_s.
            const ORDER: [u8; 32] = [
                0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
                0xfc, 0x63, 0x25, 0x51,
            ];
            let mut signature = self.signer.sign(&message).unwrap();
            let mut borrow = 0i16;
            for i in (0..32).rev() {
                let difference = i16::from(ORDER[i]) - i16::from(signature[32 + i]) - borrow;
                signature[32 + i] = difference as u8;
                borrow = i16::from(difference < 0);
            }
            assert_eq!(borrow, 0);
            let parsed = p256::ecdsa::Signature::from_slice(&signature).unwrap();
            assert_ne!(
                parsed.normalize_s(),
                parsed,
                "callback really returns high-S"
            );
            *self.returned_signature.lock().unwrap() = signature.clone();
            Ok(signature)
        }
        fn clear_secrets(&self) {}
    }

    let signer = P256Signer::generate().unwrap();
    let public_key = signer.public_key().to_vec();
    let returned_signature = Arc::new(Mutex::new(Vec::new()));
    let agent = MobileAgent::from_platform_signer(
        Box::new(HighSHardware {
            signer,
            returned_signature: returned_signature.clone(),
        }),
        r#"{"jacsName":"High-S platform test"}"#.into(),
    )
    .expect("platform identity self-signature is normalized too");
    let identity = agent.export_agent_json().unwrap();
    assert!(agent.verify_json(identity).unwrap().valid);

    let message = "hardware-origin ES256 signature";
    let emitted = STANDARD
        .decode(agent.sign_string(message.into()).unwrap())
        .unwrap();
    let high = returned_signature.lock().unwrap().clone();
    assert_ne!(emitted, high, "raw hardware high-S bytes must not escape");
    assert_eq!(
        p256::ecdsa::Signature::from_slice(&high)
            .unwrap()
            .normalize_s()
            .to_bytes()
            .as_slice(),
        emitted,
    );
    jacs_core::verify::verify_detached(
        SigningAlgorithm::Es256,
        &public_key,
        message.as_bytes(),
        &emitted,
    )
    .expect("normalized callback output verifies with the advertised key");
    assert!(
        jacs_core::verify::verify_detached(
            SigningAlgorithm::Es256,
            &public_key,
            message.as_bytes(),
            &high,
        )
        .is_err()
    );

    let document = agent
        .sign_message_json(r#"{"platform":"high-S"}"#.into())
        .unwrap();
    assert!(agent.verify_json(document).unwrap().valid);
}

#[test]
fn human_recovery_interoperates_with_core_and_rejects_wrong_pins() {
    let mobile = MobileAgent::create_human().unwrap();
    let identity: serde_json::Value =
        serde_json::from_str(&mobile.export_agent_json().unwrap()).unwrap();
    let id = identity["jacsId"].as_str().unwrap().to_string();
    assert_eq!(identity["jacsAgentType"], "human");
    assert_eq!(mobile.algorithm().unwrap(), MobileAlgorithm::Pq2025);
    assert!(mobile.verify_json(identity.to_string()).unwrap().valid);
    let backup = mobile.export_recovery().unwrap();
    let wire = material_to_json(backup.material.clone()).unwrap();
    let core = jacs_core::recovery::import_recovery(
        serde_json::from_str(&wire).unwrap(),
        &backup.code,
        &id,
        &mobile.public_key().unwrap(),
        SigningAlgorithm::Pq2025,
    )
    .unwrap();
    assert_eq!(core.export_agent(), identity);
    let core_backup = jacs_core::recovery::export_recovery(&core).unwrap();
    let restored = MobileAgent::import_recovery(
        core_backup.material.into(),
        core_backup.code.to_lowercase(),
        id.clone(),
        mobile.public_key().unwrap(),
        MobileAlgorithm::Pq2025,
    )
    .unwrap();
    let signed = restored
        .sign_message_json(r#"{"human":"restored"}"#.into())
        .unwrap();
    assert!(
        core.verify(&serde_json::from_str(&signed).unwrap())
            .unwrap()
            .valid
    );
    assert!(
        MobileAgent::import_recovery(
            backup.material.clone(),
            generate_recovery_code().unwrap(),
            id.clone(),
            mobile.public_key().unwrap(),
            MobileAlgorithm::Pq2025
        )
        .is_err()
    );
    assert!(
        MobileAgent::import_recovery(
            backup.material.clone(),
            backup.code.clone(),
            "wrong-id".into(),
            mobile.public_key().unwrap(),
            MobileAlgorithm::Pq2025
        )
        .is_err()
    );
    let mut malformed = backup.material;
    malformed.encrypted_private_key.truncate(2);
    assert!(
        MobileAgent::import_recovery(
            malformed,
            backup.code,
            id,
            mobile.public_key().unwrap(),
            MobileAlgorithm::Pq2025
        )
        .is_err()
    );
    assert!(
        mobile
            .verify_json(mobile.sign_message_json("{}".into()).unwrap())
            .unwrap()
            .valid
    );
    mobile.clear_secrets().unwrap();
    assert!(mobile.export_recovery().is_err());
}

#[test]
fn recovery_readback_and_complete_document_use_public_only_results() {
    let agent = MobileAgent::create_human().unwrap();
    let identity: serde_json::Value =
        serde_json::from_str(&agent.export_agent_json().unwrap()).unwrap();
    let backup = agent.export_recovery().unwrap();
    assert_eq!(
        normalize_recovery_code(backup.code.to_lowercase()).unwrap(),
        backup.code
    );
    let verified = verify_recovery(
        backup.material,
        backup.code,
        identity["jacsId"].as_str().unwrap().into(),
        agent.public_key().unwrap(),
        MobileAlgorithm::Pq2025,
    )
    .unwrap();
    assert_eq!(verified, agent.export_agent_json().unwrap());
    let signed = agent
        .sign_document_json(r#"{"exact":"terms"}"#.into())
        .unwrap();
    let document: serde_json::Value = serde_json::from_str(&signed).unwrap();
    assert_eq!(document["content"], serde_json::json!({"exact":"terms"}));
    assert_eq!(
        document["jacsSha256"],
        jacs_core::document_hash_v1(&document).unwrap()
    );
    assert!(agent.verify_json(signed).unwrap().valid);
    agent.clear_secrets().unwrap();
    assert!(agent.sign_document_json("{}".into()).is_err());
}

fn prepare_mobile_document(
    agent: &MobileAgent,
    algorithm: SigningAlgorithm,
    content: &serde_json::Value,
) -> jacs_core::PreparedDocumentV2 {
    let identity: serde_json::Value =
        serde_json::from_str(&agent.export_agent_json().unwrap()).unwrap();
    let scope = jacs_core::SigningKeyScope::from_public_key(
        identity["jacsId"].as_str().unwrap(),
        identity["jacsVersion"].as_str().unwrap(),
        algorithm,
        &agent.public_key().unwrap(),
        [
            jacs_core::SigningPurpose::Document,
            jacs_core::SigningPurpose::LegacyRaw,
        ],
        jacs_core::PurposeIsolationAssurance::SharedRawCapable,
    )
    .unwrap();
    jacs_core::prepare_message_v2(&scope, content, jacs_core::SignatureMetadataV2::now()).unwrap()
}

#[test]
fn prepared_document_roundtrip_refuses_changed_context_wrong_key_duplicates_and_locked_handle() {
    let agent = MobileAgent::create_human().unwrap();
    let prepared = prepare_mobile_document(
        &agent,
        SigningAlgorithm::Pq2025,
        &serde_json::json!({"full": "frozen mobile document"}),
    );
    let serialized = serde_json::to_string(&prepared).unwrap();
    let signed = agent
        .sign_prepared_document_json(serialized.clone())
        .unwrap();
    assert!(agent.verify_json(signed.clone()).unwrap().valid);
    let mut unsigned: serde_json::Value = serde_json::from_str(&signed).unwrap();
    assert_eq!(
        unsigned["jacsSha256"],
        jacs_core::document_hash_v1(&unsigned).unwrap()
    );
    unsigned.as_object_mut().unwrap().remove("jacsSha256");
    unsigned["jacsSignature"]["signature"] = serde_json::json!("");
    assert_eq!(&unsigned, prepared.unsigned_envelope());
    let mut changed = serde_json::to_value(&prepared).unwrap();
    changed["signingRequestContext"]["identity"] = serde_json::json!("another-owner");
    assert!(
        agent
            .sign_prepared_document_json(changed.to_string())
            .is_err()
    );
    let other = MobileAgent::create_human().unwrap();
    assert!(
        other
            .sign_prepared_document_json(serialized.clone())
            .is_err()
    );
    let duplicate = format!("{{\"profile\":\"duplicate\",{}", &serialized[1..]);
    assert!(agent.sign_prepared_document_json(duplicate).is_err());
    agent.clear_secrets().unwrap();
    assert!(matches!(agent.sign_prepared_document_json(serialized),
        Err(MobileError::Core { code, .. }) if code == "Locked"));
}

#[test]
fn prepared_transport_supports_existing_document_capacity_with_a_separate_bound() {
    let agent = MobileAgent::create_human().unwrap();
    let prepared = prepare_mobile_document(
        &agent,
        SigningAlgorithm::Pq2025,
        &serde_json::json!({"exact": "界".repeat(160_000)}),
    );
    let serialized = serde_json::to_string(&prepared).unwrap();
    assert!(serialized.len() > 1024 * 1024);
    let signed = agent
        .sign_prepared_document_json(serialized.clone())
        .unwrap();
    assert!(signed.len() < 512 * 1024);
    assert!(agent.verify_json(signed.clone()).unwrap().valid);
    let mut unsigned: serde_json::Value = serde_json::from_str(&signed).unwrap();
    assert_eq!(
        unsigned["jacsSha256"],
        jacs_core::document_hash_v1(&unsigned).unwrap()
    );
    unsigned.as_object_mut().unwrap().remove("jacsSha256");
    unsigned["jacsSignature"]["signature"] = serde_json::json!("");
    assert_eq!(&unsigned, prepared.unsigned_envelope());
    let duplicate = format!("{{\"profile\":\"duplicate\",{}", &serialized[1..]);
    assert!(agent.sign_prepared_document_json(duplicate).is_err());
    // Other JSON entry points retain their existing bound.
    assert!(matches!(agent.sign_document_json(serialized),
        Err(MobileError::Core { code, detail }) if code == "MalformedDocument" && detail.contains("1 MiB")));

    let calls = Arc::new(AtomicUsize::new(0));
    let hardware = MobileAgent::from_platform_signer(
        Box::new(FakeHardware {
            signer: Box::new(jacs_core::Pq2025Signer::generate().unwrap()),
            cleared: Arc::new(AtomicBool::new(false)),
            denied: Arc::new(AtomicBool::new(false)),
            calls: calls.clone(),
            pause_signing: None,
        }),
        "{}".into(),
    )
    .unwrap();
    let small = prepare_mobile_document(
        &hardware,
        SigningAlgorithm::Pq2025,
        &serde_json::json!({"exact": "bounded"}),
    );
    let mut at_limit = serde_json::to_string(&small).unwrap();
    at_limit.extend(std::iter::repeat_n(' ', 3 * 1024 * 1024 - at_limit.len()));
    calls.store(0, Ordering::SeqCst);
    // Valid JSON padded to the exact transport bound still signs once.
    assert!(
        hardware
            .sign_prepared_document_json(at_limit.clone())
            .is_ok()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    calls.store(0, Ordering::SeqCst);
    at_limit.push(' ');
    assert!(matches!(hardware.sign_prepared_document_json(at_limit),
        Err(MobileError::Core { code, detail }) if code == "MalformedDocument" && detail.contains("3 MiB")));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "oversized transport must not reach the private signer"
    );
}

#[test]
fn staged_rotation_reopens_ciphertext_and_checks_public_acceptance() {
    let agent = MobileAgent::create_human().unwrap();
    let password = "mobile rotation local wrapping secret".to_string();
    let old = agent.export_agent_json().unwrap();
    let old_material = agent.export_encrypted_agent(password.clone()).unwrap();
    let stage = agent.prepare_key_rotation(password.clone()).unwrap();
    agent.clear_secrets().unwrap();
    assert!(
        agent
            .sign_rotation_document_json(stage.clone(), password.clone(), "{}".into())
            .is_err()
    );
    let agent = MobileAgent::import_encrypted_agent(old_material, password.clone()).unwrap();
    assert_eq!(
        agent
            .validate_key_rotation(stage.clone(), password.clone())
            .unwrap(),
        stage.agent_json
    );
    let proof = agent
        .sign_rotation_document_json(stage.clone(), password.clone(), "{\"challenge\":1}".into())
        .unwrap();
    assert!(
        jacs_mobile::verify_with_key(proof, stage.public_key.clone(), MobileAlgorithm::Pq2025)
            .unwrap()
            .valid
    );
    let recovery = agent
        .export_rotation_recovery(stage.clone(), password.clone())
        .unwrap();
    let identity: serde_json::Value = serde_json::from_str(&stage.agent_json).unwrap();
    assert_eq!(
        jacs_mobile::verify_recovery(
            recovery.material,
            recovery.code,
            identity["jacsId"].as_str().unwrap().into(),
            stage.public_key.clone(),
            MobileAlgorithm::Pq2025
        )
        .unwrap(),
        stage.agent_json
    );
    assert_eq!(agent.export_agent_json().unwrap(), old);
    agent
        .commit_key_rotation(
            stage.clone(),
            password,
            stage.agent_json.clone(),
            stage.public_key.clone(),
        )
        .unwrap();
    let metadata = agent.describe().unwrap();
    assert_eq!(metadata.agent_json, stage.agent_json);
    assert_eq!(
        metadata.public_key_hash,
        jacs_core::verify::sha256_hex(&stage.public_key)
    );
    assert!(
        metadata
            .public_key_pem
            .starts_with("-----BEGIN PUBLIC KEY-----")
    );
}

#[test]
fn composite_staged_rotation_preserves_algorithm_and_emits_rfc10073_spki_pem() {
    let agent = MobileAgent::create(MobileAlgorithm::CompositeMldsa87P384).unwrap();
    let old = agent.export_agent_json().unwrap();
    let password = "Composite-mobile-rotation-pw-1!".to_string();
    let stage = agent.prepare_key_rotation(password.clone()).unwrap();
    assert_eq!(stage.algorithm, MobileAlgorithm::CompositeMldsa87P384);
    assert_eq!(stage.public_key.len(), 2689);
    assert_eq!(
        agent
            .validate_key_rotation(stage.clone(), password.clone())
            .unwrap(),
        stage.agent_json
    );
    let proof = agent
        .sign_rotation_document_json(
            stage.clone(),
            password.clone(),
            r#"{"challenge":"hybrid"}"#.into(),
        )
        .unwrap();
    assert!(
        jacs_mobile::verify_with_key(
            proof,
            stage.public_key.clone(),
            MobileAlgorithm::CompositeMldsa87P384
        )
        .unwrap()
        .valid
    );
    let recovery = agent
        .export_rotation_recovery(stage.clone(), password.clone())
        .unwrap();
    let identity: serde_json::Value = serde_json::from_str(&stage.agent_json).unwrap();
    assert_eq!(
        jacs_mobile::verify_recovery(
            recovery.material,
            recovery.code,
            identity["jacsId"].as_str().unwrap().into(),
            stage.public_key.clone(),
            MobileAlgorithm::CompositeMldsa87P384
        )
        .unwrap(),
        stage.agent_json
    );
    assert_eq!(agent.export_agent_json().unwrap(), old);
    agent
        .commit_key_rotation(
            stage.clone(),
            password,
            stage.agent_json.clone(),
            stage.public_key.clone(),
        )
        .unwrap();
    let metadata = agent.describe().unwrap();
    assert_eq!(metadata.algorithm, MobileAlgorithm::CompositeMldsa87P384);
    assert_eq!(metadata.agent_json, stage.agent_json);
    assert_eq!(
        metadata.public_key_pem,
        jacs_core::sign::public_key_pem(&stage.public_key, SigningAlgorithm::CompositeMldsa87P384)
            .unwrap()
    );

    // Cross-PQ algorithm mismatch & partial hybrid signature corruption regressions:
    let signed = agent
        .sign_document_json(r#"{"check":"hybrid-mobile"}"#.into())
        .unwrap();
    let pk = agent.public_key().unwrap();
    let id_json: serde_json::Value =
        serde_json::from_str(&agent.export_agent_json().unwrap()).unwrap();
    let jacs_id = id_json["jacsId"].as_str().unwrap().to_string();

    // Cross-PQ mismatch: composite material cannot verify or import as Pq2025.
    let rec = agent.export_recovery().unwrap();
    assert!(
        jacs_mobile::verify_recovery(
            rec.material.clone(),
            rec.code.clone(),
            jacs_id.clone(),
            pk.clone(),
            MobileAlgorithm::Pq2025,
        )
        .is_err()
    );
    assert!(
        MobileAgent::import_recovery(
            rec.material,
            rec.code,
            jacs_id,
            pk.clone(),
            MobileAlgorithm::Pq2025,
        )
        .is_err()
    );

    // Partial corruption of ONLY the ML-DSA-87 component OR ONLY the ECDSA P-384
    // component of a signed document MUST fail verification.
    let mut doc_mldsa: serde_json::Value = serde_json::from_str(&signed).unwrap();
    let sig_b64 = doc_mldsa["jacsSignature"]["signature"]
        .as_str()
        .unwrap()
        .to_string();
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let mut sig_mldsa = STANDARD.decode(&sig_b64).unwrap();
    sig_mldsa[0] ^= 0x01; // flip 1 bit in ML-DSA-87 component only
    doc_mldsa["jacsSignature"]["signature"] = serde_json::json!(STANDARD.encode(&sig_mldsa));
    assert!(
        !jacs_mobile::verify_with_key(
            doc_mldsa.to_string(),
            pk.clone(),
            MobileAlgorithm::CompositeMldsa87P384,
        )
        .unwrap()
        .valid
    );

    let mut doc_p384: serde_json::Value = serde_json::from_str(&signed).unwrap();
    let mut sig_p384 = STANDARD.decode(&sig_b64).unwrap();
    let last = sig_p384.len() - 1;
    sig_p384[last] ^= 0x01; // flip 1 bit in ECDSA P-384 component only
    doc_p384["jacsSignature"]["signature"] = serde_json::json!(STANDARD.encode(&sig_p384));
    assert!(
        !jacs_mobile::verify_with_key(
            doc_p384.to_string(),
            pk,
            MobileAlgorithm::CompositeMldsa87P384,
        )
        .unwrap()
        .valid
    );
}

#[test]
fn stored_composite_fixture_verifies_and_decrypts_in_mobile_core() {
    let raw_pk: &[u8] = include_bytes!(
        "../../tests/fixtures/native_compat/wasm_compat/mldsa87-ecdsa-p384-sha512.public.bin"
    );
    let signed_doc_str: &str = include_str!(
        "../../tests/fixtures/native_compat/wasm_compat/mldsa87-ecdsa-p384-sha512.document.json"
    );
    let encrypted_key: &[u8] = include_bytes!(
        "../../tests/fixtures/native_compat/wasm_compat/mldsa87-ecdsa-p384-sha512.argon2id.encrypted.json"
    );

    let ok = jacs_mobile::verify_with_key(
        signed_doc_str.to_string(),
        raw_pk.to_vec(),
        MobileAlgorithm::CompositeMldsa87P384,
    )
    .unwrap();
    assert!(ok.valid, "mobile core must verify stored composite fixture");

    let mut tampered: serde_json::Value = serde_json::from_str(signed_doc_str).unwrap();
    tampered["content"]["purpose"] = serde_json::json!("tampered-mobile-fixture");
    let bad = jacs_mobile::verify_with_key(
        tampered.to_string(),
        raw_pk.to_vec(),
        MobileAlgorithm::CompositeMldsa87P384,
    )
    .unwrap();
    assert!(!bad.valid);

    let decrypted = jacs_core::envelope::decrypt_private_key(encrypted_key, "Test#Password!2026")
        .expect("stored composite Argon2id envelope decrypts");
    let signer =
        jacs_core::composite::CompositeMldsa87P384Signer::from_private_bytes(decrypted.as_slice())
            .expect("parse decrypted composite key");
    use jacs_core::sign::DetachedSigner as _;
    assert_eq!(signer.public_key(), raw_pk);
}
