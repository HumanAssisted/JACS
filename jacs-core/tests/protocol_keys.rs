//! Exercise the same owner-facing API with no adapter, A2A alone and A2A
//! with scoped ES256. Nothing in these tests needs a clock or an owner store.

use jacs_core::{
    CoreAgent,
    SigningAlgorithm::{CompositeMldsa87P384 as Hybrid, Pq2025},
    algorithm_policy::capabilities,
    request_auth::{
        build_request_auth_header_at,
        verify_request_auth_header_with_trusted_key_and_algorithm_without_replay as verify_request,
    },
};

const NOW: u64 = 1_800_000_000;

#[test]
fn removing_adapters_preserves_pinned_hybrid_request_auth() {
    let report = capabilities();
    assert_eq!(report["a2a"]["scopedMlDsa87"], cfg!(feature = "a2a"));
    assert_eq!(report["a2a"]["scopedEs256"], cfg!(feature = "a2a-es256"));
    let agent = CoreAgent::ephemeral(Hybrid).unwrap();
    let identity = agent.export_agent();
    let pin = format!(
        "{}:{}",
        identity["jacsId"].as_str().unwrap(),
        identity["jacsVersion"].as_str().unwrap()
    );
    let url = "https://agent.example/api";
    let header = build_request_auth_header_at(&agent, "POST", url, b"{}", "service", NOW).unwrap();
    let verify = |algorithm| {
        verify_request(
            &header,
            agent.public_key(),
            algorithm,
            &pin,
            "POST",
            url,
            b"{}",
            "service",
            30,
            NOW,
        )
    };
    assert_eq!(verify(Hybrid).unwrap().signing_algorithm, Hybrid.as_str());
    assert!(verify(Pq2025).is_err());
}

#[cfg(feature = "a2a")]
mod a2a {
    use super::*;
    use jacs_core::{
        CoreError,
        SigningAlgorithm::{self, Ed25519, Es256},
        SigningOperation, SigningPurpose,
        identity::{decode_binary, digest_bytes, encode_binary, new_profile_signature_input},
        jose::{mldsa87_public_jwk, mldsa87_public_key},
        protocol::{CardIssuer, CardRoute, LocalCardKey, sign_direct},
        sign::ML_DSA_87_PUBLIC_KEY_SIZE,
        strict_json::deserialize_strict_json,
        verify::verify_detached,
    };
    use serde_json::{Value, json};

    const URI: &str = "https://agent.example/.well-known/agent-card.json";
    const OTHER_URI: &str = "https://agent.example/other-card.json";
    const END: u64 = NOW + 3600;
    const PASSWORD: &str = "test-only local protocol key";

    fn template() -> Value {
        json!({
            "name":"Report", "description":"Return one report",
            "supportedInterfaces":[{"url":"https://agent.example/a2a",
                "protocolBinding":"JSONRPC","protocolVersion":"1.0"}],
            "capabilities":{"streaming":false,"pushNotifications":false,"extendedAgentCard":false},
            "defaultInputModes":["text/plain"],"defaultOutputModes":["application/json"],
            "skills":[{"id":"report","name":"Report","description":"Return a report","tags":["report"]}]
        })
    }

    fn provision(agent: &CoreAgent, algorithm: SigningAlgorithm) -> LocalCardKey {
        LocalCardKey::provision(agent, PASSWORD, URI, algorithm, NOW, END).unwrap()
    }

    #[test]
    fn only_a_pure_pq_root_can_sign_directly() {
        let route = CardRoute::new(URI, Pq2025, None).unwrap();
        let agent = CoreAgent::ephemeral(Pq2025).unwrap();
        let issuer = CardIssuer::from_agent(&agent).unwrap();
        let card = sign_direct(&agent, route, &template()).unwrap();
        let result = issuer.verify_direct(route, &card).unwrap();
        assert_eq!(result["scope"], "direct_root");
        assert_eq!(
            mldsa87_public_key(&result["jwk"]).unwrap(),
            agent.public_key()
        );
        let other = CardRoute::new(OTHER_URI, Pq2025, None).unwrap();
        assert!(issuer.verify_direct(other, &card).is_err());

        let hybrid = CoreAgent::ephemeral(Hybrid).unwrap();
        assert!(matches!(
            sign_direct(&hybrid, route, &template()),
            Err(CoreError::ScopeMismatch)
        ));
        assert!(matches!(
            CardIssuer::from_agent(&hybrid)
                .unwrap()
                .verify_direct(route, &card),
            Err(CoreError::ScopeMismatch)
        ));
        for algorithm in [Hybrid, Es256, Ed25519] {
            assert!(matches!(
                CardRoute::new(URI, algorithm, None),
                Err(CoreError::ScopeMismatch)
            ));
        }
        for algorithm in [Es256, Ed25519] {
            let classical = CoreAgent::ephemeral(algorithm).unwrap();
            assert!(matches!(
                CardIssuer::from_agent(&classical),
                Err(CoreError::ScopeMismatch)
            ));
        }
    }

    #[test]
    fn scoped_pq_keys_are_fresh_and_never_interchangeable_with_the_root_or_each_other() {
        for root in [Hybrid, Pq2025] {
            let agent = CoreAgent::ephemeral(root).unwrap();
            let issuer = CardIssuer::from_agent(&agent).unwrap();
            let first = provision(&agent, Pq2025);
            let second = provision(&agent, Pq2025);
            let route = CardRoute::new(URI, Pq2025, Some(first.kid())).unwrap();
            let successor = CardRoute::new(URI, Pq2025, Some(second.kid())).unwrap();
            assert_ne!(first.kid(), second.kid());
            let description = first.describe(issuer, route, NOW).unwrap();
            assert_eq!(description["issuerAlgorithm"], root.as_str());
            assert_eq!(description["kid"], first.kid());
            assert_ne!(
                mldsa87_public_key(&description["jwk"]).unwrap(),
                &agent.public_key()[..ML_DSA_87_PUBLIC_KEY_SIZE]
            );
            for field in ["encryptedKey", "authorization", "possession", "grant"] {
                assert!(description.get(field).is_none());
            }
            let card = first
                .sign(issuer, route, NOW, PASSWORD, &template())
                .unwrap();
            let result = first.verify(issuer, route, END - 1, &card).unwrap();
            assert_eq!(result["valid"], true);
            assert_eq!(result["scope"], "local_only");
            assert_eq!(result["freshness"], "unchecked");
            assert!(second.verify(issuer, successor, NOW, &card).is_err());
            let direct = CardRoute::new(URI, Pq2025, None).unwrap();
            assert!(issuer.verify_direct(direct, &card).is_err());
            let other = CardRoute::new(OTHER_URI, Pq2025, Some(first.kid())).unwrap();
            for wrong in [direct, successor, other] {
                assert!(matches!(
                    first.verify(issuer, wrong, NOW, &card),
                    Err(CoreError::ScopeMismatch)
                ));
                assert!(matches!(
                    first.sign(issuer, wrong, NOW, PASSWORD, &template()),
                    Err(CoreError::ScopeMismatch)
                ));
            }
            for stale in [NOW - 1, END] {
                assert!(matches!(
                    first.verify(issuer, route, stale, &card),
                    Err(CoreError::ScopeMismatch)
                ));
                assert!(matches!(
                    first.sign(issuer, route, stale, PASSWORD, &template()),
                    Err(CoreError::ScopeMismatch)
                ));
            }
            if root == Pq2025 {
                let root_card = sign_direct(&agent, direct, &template()).unwrap();
                assert!(first.verify(issuer, route, NOW, &root_card).is_err());
            }
        }
    }

    // Reproduce the root authorization separately so a test can present a
    // valid owner signature over a bad proof or a substituted key envelope.
    fn reauthorize(agent: &CoreAgent, record: &mut Value) {
        let digest = digest_bytes(
            "JACS-LOCAL-CIPHERTEXT-V1",
            record["encryptedKey"].as_str().unwrap().as_bytes(),
        );
        let input = new_profile_signature_input("JACS-LOCAL-KEY-GRANT-V1", "jacs-local-a2a-key-v1",
            &json!({"grant":record["grant"], "possession":record["possession"], "ciphertextDigest":digest})).unwrap();
        record["authorization"] = json!(encode_binary(&agent.sign_raw_bytes(&input).unwrap()));
    }

    #[test]
    fn retirement_validates_owner_and_exact_grant_even_outside_its_lifetime() {
        let agent = CoreAgent::ephemeral(Hybrid).unwrap();
        let key = provision(&agent, Pq2025);
        for now in [NOW - 1, END + 1] {
            let mut retired = key.retirement(&agent, URI, Pq2025, key.kid(), now).unwrap();
            let signature = retired
                .as_object_mut()
                .unwrap()
                .remove("signature")
                .unwrap();
            let input = new_profile_signature_input(
                "JACS-LOCAL-KEY-RETIREMENT-V1",
                "jacs-local-a2a-key-v1",
                &retired,
            )
            .unwrap();
            verify_detached(
                Hybrid,
                agent.public_key(),
                &input,
                &decode_binary(signature.as_str().unwrap()).unwrap(),
            )
            .unwrap();
        }
        for (uri, alg, kid) in [
            (OTHER_URI, Pq2025, key.kid()),
            (URI, Es256, key.kid()),
            (URI, Pq2025, "substituted"),
        ] {
            assert!(matches!(
                key.retirement(&agent, uri, alg, kid, END),
                Err(CoreError::ScopeMismatch)
            ));
        }
        let mut changed = serde_json::to_value(&key).unwrap();
        changed["encryptedKey"] = json!("AA");
        let tampered: LocalCardKey = serde_json::from_value(changed).unwrap();
        assert!(
            tampered
                .retirement(&agent, URI, Pq2025, key.kid(), END)
                .is_err()
        );
    }

    #[test]
    fn even_the_owner_cannot_authorize_a_split_hybrid_component() {
        let agent = CoreAgent::ephemeral(Hybrid).unwrap();
        let key = provision(&agent, Pq2025);
        let mut changed = serde_json::to_value(&key).unwrap();
        let component = &agent.public_key()[..ML_DSA_87_PUBLIC_KEY_SIZE];
        changed["grant"]["publicKey"] = json!(encode_binary(component));
        changed["grant"]["kid"] = mldsa87_public_jwk(component).unwrap()["kid"].clone();
        reauthorize(&agent, &mut changed);
        let reused: LocalCardKey = serde_json::from_value(changed).unwrap();
        let route = CardRoute::new(URI, Pq2025, Some(reused.kid())).unwrap();
        assert!(matches!(
            reused.describe(CardIssuer::from_agent(&agent).unwrap(), route, NOW),
            Err(CoreError::ScopeMismatch)
        ));
    }

    #[test]
    fn strict_reload_checks_both_signatures_and_the_exact_encrypted_slot() {
        let agent = CoreAgent::ephemeral(Hybrid).unwrap();
        let issuer = CardIssuer::from_agent(&agent).unwrap();
        let key = provision(&agent, Pq2025);
        let route = CardRoute::new(URI, Pq2025, Some(key.kid())).unwrap();
        let wire = serde_json::to_string(&key).unwrap();
        let restored: LocalCardKey = deserialize_strict_json(&wire).unwrap();
        assert!(matches!(
            restored.sign(issuer, route, NOW, "incorrect", &template()),
            Err(CoreError::InvalidPassword)
        ));
        let card = restored
            .sign(issuer, route, NOW, PASSWORD, &template())
            .unwrap();
        key.verify(issuer, route, NOW, &card).unwrap();
        let duplicate = wire.replacen(r#""kid":"#, r#""k\u0069d":"another","kid":"#, 1);
        assert!(deserialize_strict_json::<LocalCardKey>(&duplicate).is_err());
        let original = serde_json::to_value(&key).unwrap();
        let mut unknown = original.clone();
        unknown["grant"]["extra"] = json!(true);
        assert!(serde_json::from_value::<LocalCardKey>(unknown).is_err());
        let reload = |record: Value| serde_json::from_value::<LocalCardKey>(record).unwrap();
        for field in ["authorization", "possession", "encryptedKey"] {
            let mut changed = original.clone();
            let mut bytes = decode_binary(changed[field].as_str().unwrap()).unwrap();
            bytes[0] ^= 1;
            changed[field] = json!(encode_binary(&bytes));
            assert!(
                reload(changed).describe(issuer, route, NOW).is_err(),
                "{field}"
            );
        }
        let mut repurposed = original.clone();
        repurposed["grant"]["operation"] = json!(SigningOperation::SignDocument);
        repurposed["grant"]["purpose"] = json!(SigningPurpose::Document);
        assert!(matches!(
            reload(repurposed).describe(issuer, route, NOW),
            Err(CoreError::ScopeMismatch)
        ));
        let other = serde_json::to_value(provision(&agent, Pq2025)).unwrap();
        assert_ne!(original["grant"]["challenge"], other["grant"]["challenge"]);
        let mut replay = original.clone();
        replay["grant"]["challenge"] = other["grant"]["challenge"].clone();
        reauthorize(&agent, &mut replay);
        assert!(matches!(
            reload(replay).describe(issuer, route, NOW),
            Err(CoreError::SignatureInvalid(_))
        ));
        let mut swapped = original;
        swapped["encryptedKey"] = other["encryptedKey"].clone();
        assert!(
            reload(swapped.clone())
                .describe(issuer, route, NOW)
                .is_err()
        );
        reauthorize(&agent, &mut swapped);
        let swapped = reload(swapped);
        swapped.describe(issuer, route, NOW).unwrap();
        assert!(matches!(
            swapped.check_password(issuer, route, NOW, PASSWORD),
            Err(CoreError::ScopeMismatch)
        ));
    }

    #[test]
    fn a_rotated_issuer_cannot_replay_its_old_grant() {
        let mut agent = CoreAgent::ephemeral(Hybrid).unwrap();
        let key = provision(&agent, Pq2025);
        let route = CardRoute::new(URI, Pq2025, Some(key.kid())).unwrap();
        let pending = agent.prepare_key_rotation(None).unwrap();
        agent.commit_key_rotation(pending).unwrap();
        let issuer = CardIssuer::from_agent(&agent).unwrap();
        assert_eq!(issuer.algorithm, Hybrid);
        assert!(matches!(
            key.describe(issuer, route, NOW),
            Err(CoreError::ScopeMismatch)
        ));
        assert!(matches!(
            key.sign(issuer, route, NOW, PASSWORD, &template()),
            Err(CoreError::ScopeMismatch)
        ));
        assert!(matches!(
            key.retirement(&agent, URI, Pq2025, key.kid(), NOW),
            Err(CoreError::ScopeMismatch)
        ));
    }

    #[test]
    fn provisioning_requires_a_live_authority_and_bounded_lifetime() {
        let mut agent = CoreAgent::ephemeral(Pq2025).unwrap();
        for expiry in [NOW, NOW + 90 * 86_400 + 1, u64::MAX] {
            assert!(matches!(
                LocalCardKey::provision(&agent, PASSWORD, URI, Pq2025, NOW, expiry),
                Err(CoreError::ScopeMismatch)
            ));
        }
        agent.clear_secrets();
        assert!(matches!(
            LocalCardKey::provision(&agent, PASSWORD, URI, Pq2025, NOW, END),
            Err(CoreError::Locked)
        ));
    }

    #[cfg(not(feature = "a2a-es256"))]
    #[test]
    fn disabled_es256_fails_before_key_generation_without_fallback() {
        let agent = CoreAgent::ephemeral(Hybrid).unwrap();
        assert!(matches!(
            CardRoute::new(URI, Es256, Some("missing")),
            Err(CoreError::ProfileUnavailable)
        ));
        assert!(matches!(
            LocalCardKey::provision(&agent, PASSWORD, URI, Es256, NOW, END),
            Err(CoreError::ProfileUnavailable)
        ));
    }

    #[cfg(feature = "a2a-es256")]
    #[test]
    fn scoped_es256_cannot_satisfy_a_pq_pin_or_change_the_issuer() {
        for root in [Hybrid, Pq2025] {
            let agent = CoreAgent::ephemeral(root).unwrap();
            let issuer = CardIssuer::from_agent(&agent).unwrap();
            let key = provision(&agent, Es256);
            let route = CardRoute::new(URI, Es256, Some(key.kid())).unwrap();
            let card = key.sign(issuer, route, NOW, PASSWORD, &template()).unwrap();
            let result = key.verify(issuer, route, NOW, &card).unwrap();
            assert_eq!(result["issuerAlgorithm"], root.as_str());
            assert_eq!(result["jwk"]["alg"], "ES256");
            assert_eq!(result["jwk"]["crv"], "P-256");
            assert!(result["jwk"].get("d").is_none());
            let pq = CardRoute::new(URI, Pq2025, Some(key.kid())).unwrap();
            assert!(matches!(
                key.verify(issuer, pq, NOW, &card),
                Err(CoreError::ScopeMismatch)
            ));
            assert!(matches!(
                key.sign(issuer, pq, NOW, PASSWORD, &template()),
                Err(CoreError::ScopeMismatch)
            ));
        }
    }
}
