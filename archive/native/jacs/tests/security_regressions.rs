use base64::Engine as _;
use jacs::agent::Agent;
use jacs::agent::boilerplate::BoilerPlate;
use jacs::agent::document::DocumentTraits;
use jacs::crypt::private_key::LockedVec;
use jacs::dns::bootstrap::{
    DnsRecord, emit_azure_cli, emit_cloudflare_curl, emit_gcloud_dns, emit_plain_bind,
    emit_route53_change_batch,
};
use jacs::keystore::{FsEncryptedStore, KeyPaths, KeyStore};
use jacs::schema::utils::resolve_schema_with_config;
use jacs::validation::require_relative_path_safe;
use serde_json::{Value, json};
use serial_test::serial;

fn make_pq_agent(name: &str) -> Agent {
    let mut agent = Agent::ephemeral("pq2025").expect("ephemeral pq2025 agent");
    let doc = json!({
        "jacsAgentType": "ai",
        "name": name,
        "description": format!("Test agent {name}")
    });
    agent
        .create_agent_and_load(&doc.to_string(), true, Some("pq2025"))
        .expect("create pq2025 agent");
    agent
}

#[test]
fn core_h3_fs_encrypted_store_debug_redacts_password() {
    let sentinel = "SuperSecretKeystorePass!2026#XYZ";
    let paths = KeyPaths {
        key_directory: "/tmp/nonexistent-jacs-keys".to_string(),
        private_key_filename: "jacs.private.pem.enc".to_string(),
        public_key_filename: "jacs.public.pem".to_string(),
    };
    let store = FsEncryptedStore::with_password(paths, Some(sentinel.to_string()));
    let concrete_dbg = format!("{store:?}");
    assert!(
        !concrete_dbg.contains(sentinel),
        "FsEncryptedStore Debug leaked password: {concrete_dbg}"
    );
    let dyn_store: &dyn KeyStore = &store;
    let trait_dbg = format!("{dyn_store:?}");
    assert!(
        !trait_dbg.contains(sentinel),
        "dyn KeyStore Debug leaked password: {trait_dbg}"
    );
}

#[test]
fn core_m6_locked_vec_isolation_and_equality() {
    let secret_a = vec![0xA5u8; 4896];
    let secret_b = vec![0x5Au8; 4896];
    let locked_a = LockedVec::new(secret_a.clone());
    let locked_b = LockedVec::new(secret_b.clone());

    assert_eq!(locked_a, secret_a);
    assert_eq!(secret_a, locked_a);
    assert_ne!(locked_a, locked_b);

    // Dropping one LockedVec must never disturb another live key's contents.
    drop(locked_a);
    assert_eq!(locked_b.as_slice(), secret_b.as_slice());
}

#[cfg(feature = "a2a")]
#[test]
fn id_l2_legacy_jws_rejects_crit_and_b64_false() {
    use jacs::crypt::KeyManager;
    let mut agent = Agent::ephemeral_legacy_ed25519_for_fixtures().expect("ed25519 fixture agent");
    let doc = json!({
        "jacsAgentType": "ai",
        "name": "jws-crit-test",
        "description": "Ed25519 JWS header security test"
    });
    agent
        .create_agent_and_load(&doc.to_string(), true, Some("ring-Ed25519"))
        .expect("create ed25519 agent");
    let pub_key = agent.get_public_key().expect("pub key");
    let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{\"ok\":true}");

    for bad_header in [
        json!({"alg": "EdDSA", "typ": "JWT", "crit": ["exp"]}),
        json!({"alg": "EdDSA", "typ": "JWT", "b64": false}),
    ] {
        let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&bad_header).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig_std_b64 = agent.sign_string(&signing_input).expect("sign input");
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(&sig_std_b64)
            .unwrap();
        let sig_url_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&sig_bytes);
        let jws = format!("{signing_input}.{sig_url_b64}");

        let err = jacs::a2a::keys::verify_jws(&jws, &pub_key, "ring-Ed25519")
            .expect_err("legacy JWS must reject crit and b64:false headers");
        assert!(
            err.to_string().contains("crit") || err.to_string().contains("b64"),
            "unexpected error for {bad_header}: {err}"
        );
    }
}

#[cfg(feature = "a2a")]
#[test]
fn id_l3_provenance_failed_grandparent_propagates_and_depth_is_bounded() {
    use jacs::a2a::provenance::{verify_wrapped_artifact, wrap_artifact_with_provenance};
    let mut agent = make_pq_agent("chain-agent");

    let mut grandparent =
        wrap_artifact_with_provenance(&mut agent, json!({"step": "grandparent"}), "a2a-task", None)
            .expect("wrap grandparent");
    grandparent["a2aArtifact"]["step"] = json!("tampered-grandparent");

    let parent = wrap_artifact_with_provenance(
        &mut agent,
        json!({"step": "parent"}),
        "a2a-task",
        Some(vec![grandparent]),
    )
    .expect("wrap parent");

    let child = wrap_artifact_with_provenance(
        &mut agent,
        json!({"step": "child"}),
        "a2a-task",
        Some(vec![parent]),
    )
    .expect("wrap child");

    let result = verify_wrapped_artifact(&agent, &child).expect("verify child");
    assert!(result.valid, "child's own signature is still valid");
    assert!(
        !result.parent_signatures_valid,
        "failed grandparent MUST propagate to top-level parent_signatures_valid=false"
    );

    let mut deep = json!({
        "jacsId": "deep-leaf",
        "jacsType": "a2a-task",
        "a2aArtifact": {}
    });
    for i in 0..40 {
        deep = json!({
            "jacsId": format!("deep-{i}"),
            "jacsType": "a2a-task",
            "a2aArtifact": {},
            "jacsParentSignatures": [deep]
        });
    }
    let wrapped_deep = wrap_artifact_with_provenance(
        &mut agent,
        json!({"step": "root"}),
        "a2a-task",
        Some(vec![deep]),
    )
    .expect("wrap deep");
    let deep_result = verify_wrapped_artifact(&agent, &wrapped_deep).expect("verify deep");
    assert!(
        !deep_result.parent_signatures_valid,
        "overly deep parent chain must fail closed"
    );
}

#[cfg(feature = "a2a")]
#[test]
#[serial(trust_store)]
fn id_h2_provenance_policy_binds_signer_to_assessed_card_and_never_trusts_invalid() {
    use jacs::a2a::AgentCard;
    use jacs::a2a::provenance::{
        verify_wrapped_artifact_with_policy, wrap_artifact_with_provenance,
    };
    use jacs::a2a::trust::{A2ATrustPolicy, TrustLevel};
    use jacs::agent::loaders::FileLoader;

    let trust_tmp = tempfile::tempdir().expect("temp trust store");
    let canonical_trust_dir = trust_tmp
        .path()
        .canonicalize()
        .expect("canonical trust dir");
    let prev_trust_dir = std::env::var_os("JACS_TRUST_STORE_DIR");
    unsafe {
        std::env::set_var("JACS_TRUST_STORE_DIR", &canonical_trust_dir);
    }
    struct RestoreTrust(Option<std::ffi::OsString>);
    impl Drop for RestoreTrust {
        fn drop(&mut self) {
            unsafe {
                match &self.0 {
                    Some(v) => std::env::set_var("JACS_TRUST_STORE_DIR", v),
                    None => std::env::remove_var("JACS_TRUST_STORE_DIR"),
                }
            }
        }
    }
    let _restore_trust = RestoreTrust(prev_trust_dir);

    let agent_a = make_pq_agent("trusted-a");
    let mut agent_b = make_pq_agent("untrusted-b");
    let verifier = make_pq_agent("verifier-v");

    let id_a = agent_a.get_id().expect("id a");
    let ver_a = agent_a.get_version().expect("ver a");
    let id_b = agent_b.get_id().expect("id b");
    let ver_b = agent_b.get_version().expect("ver b");

    let hash_b = jacs::crypt::hash::hash_public_key(&agent_b.get_public_key().unwrap());
    verifier
        .fs_save_remote_public_key(&hash_b, &agent_b.get_public_key().unwrap(), b"pq2025")
        .expect("save agent b key");

    // Explicitly trust ONLY Agent A in the trust store.
    let agent_a_json = agent_a.as_string().expect("agent a json");
    let agent_a_pem = pem::encode(&pem::Pem::new(
        "PUBLIC KEY",
        agent_a.get_public_key().unwrap(),
    ));
    let lookup_a = jacs::trust::trust_agent_with_key(&agent_a_json, Some(&agent_a_pem))
        .expect("trust agent a");

    let card_a: AgentCard = serde_json::from_value(json!({
        "name": "Agent A",
        "description": "Trusted agent A",
        "version": "1.0.0",
        "protocolVersions": ["1.0"],
        "supportedInterfaces": [{"url": "https://a.example.com/a2a", "protocolBinding": "JSONRPC"}],
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "capabilities": {
            "extensions": [{
                "uri": jacs::a2a::JACS_EXTENSION_URI,
                "description": "JACS provenance"
            }]
        },
        "skills": [],
        "metadata": {
            "jacsId": id_a,
            "jacsVersion": ver_a
        }
    }))
    .expect("card a");

    let artifact_from_b =
        wrap_artifact_with_provenance(&mut agent_b, json!({"claim": "from-b"}), "a2a-task", None)
            .expect("wrap by b");

    let res = verify_wrapped_artifact_with_policy(
        &verifier,
        &artifact_from_b,
        &card_a,
        A2ATrustPolicy::Strict,
    )
    .expect("verify with policy");

    let _ = jacs::trust::untrust_agent(&lookup_a);

    assert!(
        !res.valid,
        "artifact signed by B ({id_b}:{ver_b}) must NOT verify as valid under A's card"
    );
    assert_ne!(
        res.trust_level,
        Some(TrustLevel::ExplicitlyTrusted),
        "signer mismatch must NEVER receive ExplicitlyTrusted"
    );
}

#[test]
fn id_l4_dns_txt_splits_over_255_octets_and_templates_are_valid() {
    let long_txt = format!(
        "v=jacs; jacs_agent_id=11111111-1111-4111-8111-111111111111; alg=SHA-256; enc=hex; jac_public_key_hash={}; uri=https://very-long-publisher-domain.example.com/jacs/v1/agents/11111111-1111-4111-8111-111111111111/keys/22222222-2222-4222-8222-222222222222",
        "a".repeat(64)
    );
    assert!(long_txt.len() > 255);
    let rr = DnsRecord {
        owner: "_v1.agent.jacs.example.com.".to_string(),
        ttl: 300,
        txt: long_txt.clone(),
    };

    let bind = emit_plain_bind(&rr);
    let quoted_segments: Vec<&str> = bind.split('"').skip(1).step_by(2).collect();
    assert!(
        quoted_segments.len() >= 2,
        "BIND record >255 bytes must split into multiple quoted strings: {bind}"
    );
    for seg in &quoted_segments {
        assert!(
            seg.len() <= 255,
            "BIND TXT character-string exceeded 255 bytes: len={}",
            seg.len()
        );
    }
    assert_eq!(quoted_segments.concat(), long_txt);

    let r53 = emit_route53_change_batch(&rr);
    let parsed: Value = serde_json::from_str(&r53).expect("Route53 output must be valid JSON");
    let r53_val = parsed["Changes"][0]["ResourceRecordSet"]["ResourceRecords"][0]["Value"]
        .as_str()
        .expect("Route53 Value string");
    let r53_segments: Vec<&str> = r53_val.split('"').skip(1).step_by(2).collect();
    assert!(
        r53_segments.len() >= 2,
        "Route53 record >255 bytes must split into multiple quoted strings: {r53_val}"
    );
    for seg in &r53_segments {
        assert!(seg.len() <= 255);
    }
    assert_eq!(r53_segments.concat(), long_txt);

    let gcloud = emit_gcloud_dns(&rr, "my-zone");
    assert!(
        !gcloud.contains("\n+"),
        "gcloud template has literal + typo: {gcloud}"
    );
    assert!(
        !gcloud.contains("--txt-data"),
        "gcloud dns transaction add takes positional RDATA, not --txt-data: {gcloud}"
    );
    assert!(
        gcloud.contains("'\"v=jacs;"),
        "gcloud chunked TXT must be emitted as a single shell-quoted positional argument: {gcloud}"
    );

    // Also verify v=jacs2 inline root TXT selection on authenticated RRsets.
    let slh_pk = vec![0x42u8; 32];
    let v2_rec = jacs_core::dns_pubkey::DnsInlinePublicKeyRecord {
        agent_id: "11111111-1111-4111-8111-111111111111".to_string(),
        algorithm: jacs_core::slh_dsa::SLH_DSA_SHA2_128S_ALGORITHM.to_string(),
        public_key: slh_pk.clone(),
        genesis_digest: Some(format!("sha256:{}", "a".repeat(64))),
    };
    let v2_txt = v2_rec.encode_txt().expect("encode v=jacs2");
    let selected = jacs::dns::bootstrap::select_inline_root_txt_records(
        &[v2_txt],
        "example.com",
        "11111111-1111-4111-8111-111111111111",
    )
    .expect("v=jacs2 inline root record must be selected");
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].public_key, slh_pk);
    let azure = emit_azure_cli(&rr, "rg", "example.com", "_v1.agent.jacs");
    assert!(
        !azure.contains("\n+"),
        "azure template has literal + typo: {azure}"
    );
    let cf = emit_cloudflare_curl(&rr, "zone123");
    assert!(
        !cf.contains("\\n+"),
        "cloudflare template has literal \\n+ typo: {cf}"
    );
    assert!(
        !cf.contains("\n+"),
        "cloudflare template has literal + typo: {cf}"
    );
}

#[test]
#[serial(jacs_env)]
fn plat_h2_schema_fs_fails_closed_without_roots_and_cache_respects_policy() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir_a = tmp.path().join("agent_a");
    let dir_b = tmp.path().join("agent_b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();

    let schema_a = dir_a.join("policy_isolated.schema.json");
    std::fs::write(
        &schema_a,
        r#"{"$schema":"http://json-schema.org/draft-07/schema#","type":"object"}"#,
    )
    .unwrap();

    struct RestoreEnv(Vec<(&'static str, Option<std::ffi::OsString>)>);
    impl Drop for RestoreEnv {
        fn drop(&mut self) {
            for (k, v) in &self.0 {
                unsafe {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }
    }
    let vars = [
        "JACS_ALLOW_FILESYSTEM_SCHEMAS",
        "JACS_DATA_DIRECTORY",
        "JACS_SCHEMA_DIRECTORY",
    ];
    let _restore = RestoreEnv(vars.iter().map(|k| (*k, std::env::var_os(k))).collect());

    unsafe {
        std::env::set_var("JACS_ALLOW_FILESYSTEM_SCHEMAS", "true");
        std::env::remove_var("JACS_DATA_DIRECTORY");
        std::env::remove_var("JACS_SCHEMA_DIRECTORY");
    }

    assert!(
        resolve_schema_with_config(schema_a.to_str().unwrap(), None).is_err(),
        "filesystem schema lookup with no configured root must fail closed"
    );

    let cfg_a = jacs::config::Config::new(
        None,
        Some(dir_a.to_string_lossy().into_owned()),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    );
    assert!(
        resolve_schema_with_config(schema_a.to_str().unwrap(), Some(&cfg_a)).is_ok(),
        "Agent A should resolve schema inside dir_a"
    );

    let cfg_b = jacs::config::Config::new(
        None,
        Some(dir_b.to_string_lossy().into_owned()),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    );
    assert!(
        resolve_schema_with_config(schema_a.to_str().unwrap(), Some(&cfg_b)).is_err(),
        "Agent B must not bypass directory confinement via shared schema cache"
    );

    unsafe {
        std::env::set_var("JACS_ALLOW_FILESYSTEM_SCHEMAS", "false");
    }
    assert!(
        resolve_schema_with_config(schema_a.to_str().unwrap(), Some(&cfg_a)).is_err(),
        "disabling JACS_ALLOW_FILESYSTEM_SCHEMAS must block previously cached filesystem schema"
    );
}

#[test]
fn plat_h3_validation_rejects_windows_drive_relative_path() {
    assert!(
        require_relative_path_safe("D:secret.pem").is_err(),
        "drive-relative Windows path D:secret.pem must be rejected"
    );
    assert!(
        require_relative_path_safe("c:foo/bar.json").is_err(),
        "drive-relative Windows path c:foo/bar.json must be rejected"
    );
}

#[test]
fn plat_h4_email_rejects_duplicate_logo_cid_and_rawtext_spoofed_envelope() {
    let spoofed_textarea = concat!(
        "<!doctype html><html><body>",
        "<textarea><script type=\"application/jacs+json\" data-hai-jacs-envelope=\"v1\">{\"spoof\":1}</script></textarea>",
        "</body></html>"
    );
    assert!(
        jacs::email::extract_topmost_inline_jacs_envelope_from_html(spoofed_textarea).is_none(),
        "script tag inside <textarea> RCDATA must not be captured as an envelope"
    );

    let spoofed_style = concat!(
        "<!doctype html><html><head><style>",
        "<script type=\"application/jacs+json\" data-hai-jacs-envelope=\"v1\">{\"spoof\":2}</script>",
        "</style></head><body>hi</body></html>"
    );
    assert!(
        jacs::email::extract_topmost_inline_jacs_envelope_from_html(spoofed_style).is_none(),
        "script tag inside <style> RAWTEXT must not be captured as an envelope"
    );

    let spoofed_plaintext = concat!(
        "<!doctype html><html><body><plaintext>",
        "<script type=\"application/jacs+json\" data-hai-jacs-envelope=\"v1\">{\"spoof\":3}</script>"
    );
    assert!(
        jacs::email::extract_topmost_inline_jacs_envelope_from_html(spoofed_plaintext).is_none(),
        "script tag inside <plaintext> must not be captured as an envelope"
    );

    let huge = "x".repeat(128 * 1024);
    let huge_html = format!(
        "<!doctype html><html><body><script type=\"application/jacs+json\" data-hai-jacs-envelope=\"v1\">{huge}</script></body></html>"
    );
    assert!(
        jacs::email::extract_topmost_inline_jacs_envelope_from_html(&huge_html).is_none(),
        "oversized inline JACS envelope must be rejected"
    );

    let duplicate_logo_eml = concat!(
        "From: a@example.com\r\n",
        "To: b@example.com\r\n",
        "Subject: dup logo\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/related; boundary=\"b1\"\r\n\r\n",
        "--b1\r\n",
        "Content-Type: text/html; charset=utf-8\r\n\r\n",
        "<html><body><img src=\"cid:hai-jacs-logo@hai.ai\"></body></html>\r\n",
        "--b1\r\n",
        "Content-Type: image/png\r\n",
        "Content-Disposition: inline; filename=\"hai-jacs-logo.png\"\r\n",
        "Content-ID: <hai-jacs-logo@hai.ai>\r\n\r\n",
        "FIRST_LOGO\r\n",
        "--b1\r\n",
        "Content-Type: image/png\r\n",
        "Content-Disposition: inline; filename=\"hai-jacs-logo.png\"\r\n",
        "Content-ID: <hai-jacs-logo@hai.ai>\r\n\r\n",
        "SECOND_LOGO\r\n",
        "--b1--\r\n"
    );
    assert!(
        jacs::email::extract_inline_logo_part(duplicate_logo_eml.as_bytes()).is_err(),
        "duplicate HAI_LOGO_CID MIME parts must be rejected"
    );

    // Order-independence: non-inline first + inline second must STILL fail as duplicate, not MissingJacsSignature.
    let reordered_dup_logo_eml = concat!(
        "From: a@example.com\r\n",
        "To: b@example.com\r\n",
        "Subject: reordered dup logo\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/related; boundary=\"b2\"\r\n\r\n",
        "--b2\r\n",
        "Content-Type: image/png\r\n",
        "Content-Disposition: attachment; filename=\"hai-jacs-logo.png\"\r\n",
        "Content-ID: <hai-jacs-logo@hai.ai>\r\n\r\n",
        "FIRST_NON_INLINE\r\n",
        "--b2\r\n",
        "Content-Type: image/png\r\n",
        "Content-Disposition: inline; filename=\"hai-jacs-logo.png\"\r\n",
        "Content-ID: <hai-jacs-logo@hai.ai>\r\n\r\n",
        "SECOND_INLINE\r\n",
        "--b2--\r\n"
    );
    let err2 = jacs::email::extract_inline_logo_part(reordered_dup_logo_eml.as_bytes())
        .expect_err("reordered duplicate HAI_LOGO_CID must also fail as duplicate");
    assert!(
        err2.to_string().to_lowercase().contains("duplicate"),
        "reordered duplicate must report duplicate error (not MissingJacsSignature), got: {err2}"
    );
}

#[test]
fn id_h4_dns_required_or_strict_fails_closed_on_domainless_signature() {
    let mut agent = make_pq_agent("dns-required-agent");
    let doc = agent
        .create_document_and_load(r#"{"payload":"dns-required-test"}"#, None, None)
        .expect("sign doc");

    agent.set_dns_required(true);
    let err = agent
        .verify_document_signature_value(&doc.value, None, None, None, None)
        .expect_err("dns_required(true) must not skip validation when no domain is configured");
    assert!(
        err.to_string().to_lowercase().contains("dns")
            || err.to_string().to_lowercase().contains("domain"),
        "expected DNS/domain error, got: {err}"
    );

    let mut strict_agent = make_pq_agent("dns-strict-agent");
    let doc2 = strict_agent
        .create_document_and_load(r#"{"payload":"dns-strict-test"}"#, None, None)
        .expect("sign doc");
    strict_agent.set_dns_strict(true);
    let err2 = strict_agent
        .verify_document_signature_value(&doc2.value, None, None, None, None)
        .expect_err(
            "dns_strict(true) must imply required DNS validation and fail closed without domain",
        );
    assert!(
        err2.to_string().to_lowercase().contains("dns")
            || err2.to_string().to_lowercase().contains("domain"),
        "expected DNS/domain error, got: {err2}"
    );
}

#[test]
fn id_m2_w3c_auth_rejects_es256_public_key_base64_and_invalid_did_origins() {
    let verifier = make_pq_agent("w3c-verifier");
    let did = "did:wba:example.com:agent:test";
    let vm = format!("{did}#key-1");
    let did_doc = json!({
        "id": did,
        "authentication": [vm],
        "verificationMethod": [{
            "id": vm,
            "controller": did,
            "jacsSigningAlgorithm": "ES256",
            "publicKeyBase64": base64::engine::general_purpose::STANDARD.encode(b"-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n-----END PUBLIC KEY-----")
        }]
    });
    let proof = json!({
        "did": did,
        "verificationMethod": vm,
        "created": jacs::time_utils::now_rfc3339(),
        "nonce": "nonce-es256-test",
        "method": "GET",
        "url": "https://example.com/resource",
        "signature": base64::engine::general_purpose::STANDARD.encode([0u8; 64])
    });
    let err = jacs::w3c::auth::verify_request_proof_value_for_request(
        &verifier,
        &proof,
        &did_doc,
        None,
        300,
        Some("GET"),
        Some("https://example.com/resource"),
    )
    .expect_err("W3C publicKeyBase64 must not accept ES256");
    assert!(
        err.to_string().contains("algorithm") || err.to_string().contains("Unsupported"),
        "expected algorithm rejection, got: {err}"
    );

    let agent = make_pq_agent("w3c-origin");
    for bad_origin in [
        "https://user:pass@example.com",
        "https://example.com/subpath",
        "https://example.com?q=1",
        "https://example.com#frag",
        "http://example.com",
    ] {
        let res = jacs::w3c::did_wba::export_did_document(
            &agent,
            jacs::w3c::did_wba::W3cDidOptions {
                origin: Some(bad_origin.to_string()),
            },
        );
        assert!(
            res.is_err(),
            "export_did_document must reject unsafe W3C origin '{bad_origin}'"
        );
    }
}

#[cfg(unix)]
#[test]
#[serial(jacs_env)]
fn plat_h2_schema_fs_rejects_symlink_escaping_configured_root() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().expect("tempdir");
    let root_dir = tmp.path().join("allowed_root");
    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(&root_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let outside_schema = outside_dir.join("secret.schema.json");
    std::fs::write(
        &outside_schema,
        r#"{"$schema":"http://json-schema.org/draft-07/schema#","type":"object"}"#,
    )
    .unwrap();
    let link_inside = root_dir.join("escape.schema.json");
    symlink(&outside_schema, &link_inside).unwrap();

    let prev = std::env::var_os("JACS_ALLOW_FILESYSTEM_SCHEMAS");
    struct Restore(Option<std::ffi::OsString>);
    impl Drop for Restore {
        fn drop(&mut self) {
            unsafe {
                match &self.0 {
                    Some(v) => std::env::set_var("JACS_ALLOW_FILESYSTEM_SCHEMAS", v),
                    None => std::env::remove_var("JACS_ALLOW_FILESYSTEM_SCHEMAS"),
                }
            }
        }
    }
    let _restore = Restore(prev);
    unsafe {
        std::env::set_var("JACS_ALLOW_FILESYSTEM_SCHEMAS", "true");
    }

    let cfg = jacs::config::Config::new(
        None,
        Some(root_dir.to_string_lossy().into_owned()),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    );
    assert!(
        resolve_schema_with_config(link_inside.to_str().unwrap(), Some(&cfg)).is_err(),
        "symlink escaping configured schema root must be rejected by dirfd openat"
    );
}

#[test]
fn plat_m1_create_file_json_normalizes_absolute_path_inside_data_directory() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let nested_dir = data_dir.join("attachments");
    std::fs::create_dir_all(&nested_dir).unwrap();
    let abs_file = nested_dir.join("report.txt");
    std::fs::write(&abs_file, b"hello attachment").unwrap();

    let mut agent = make_pq_agent("file-path-norm-agent");
    agent.config = Some(jacs::config::Config::new(
        None,
        Some(data_dir.to_string_lossy().into_owned()),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ));
    let abs_str = abs_file.to_string_lossy().into_owned();
    agent
        .storage_ref()
        .save_file(&abs_str, b"hello attachment")
        .expect("seed file content");

    let file_json = agent
        .create_file_json(&abs_str, false)
        .expect("create_file_json");
    let recorded_path = file_json["path"].as_str().expect("recorded path");
    assert!(
        !std::path::Path::new(recorded_path).is_absolute(),
        "create_file_json must not leak host absolute path into jacsFiles[].path: {recorded_path}"
    );
    assert_eq!(recorded_path, "attachments/report.txt");
}
