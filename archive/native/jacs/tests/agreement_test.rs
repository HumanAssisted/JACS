use jacs::agent::AGENT_AGREEMENT_FIELDNAME;
use jacs::agent::agreement::Agreement;
use jacs::agent::boilerplate::BoilerPlate;
use jacs::agent::document::DocumentTraits;
use jacs::agent::loaders::FileLoader;
use jacs::crypt::hash::hash_public_key;
use jacs::storage::StorageDocumentTraits;
use secrecy::ExposeSecret;
use serial_test::serial;
mod utils;

use utils::{
    create_owned_config_fixture_document, load_test_agent_one_ed25519, load_test_agent_two_ed25519,
};

#[test]
#[serial(jacs_env)]
fn test_create_agreement() {
    // cargo test   --test agreement_test -- --nocapture test_create_agreement
    let mut agent = load_test_agent_one_ed25519();
    let agent_two = load_test_agent_two_ed25519();
    let agentids: Vec<String> = vec![
        agent.get_id().expect("REASON"),
        agent_two.get_id().expect("REASON"),
    ];

    let document_key = create_owned_config_fixture_document(&mut agent);
    // agent one creates agreement document
    let unsigned_doc = agent
        .create_agreement(
            &document_key,
            &agentids,
            None,
            None,
            Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
        )
        .expect("create_agreement");

    println!("{}", unsigned_doc);

    // agent one  tries and fails to creates agreement document
    let _result = agent.create_agreement(
        &document_key,
        &agentids,
        None,
        None,
        Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
    );

    // agent two signs document

    // agent one checks document

    // agent one signs document

    // agent one checks document

    // agent two checks document
}

#[test]
#[serial(jacs_env)]
fn test_add_and_remove_agents() {
    // cargo test   --test agreement_test -- --nocapture test_add_and_remove_agents
    let mut agent = load_test_agent_one_ed25519();
    let agents_orig: Vec<String> = vec!["mariko".to_string(), "takeda".to_string()];
    let agents_to_add: Vec<String> = vec!["gaijin".to_string()];
    let agents_to_remove: Vec<String> = vec!["mariko".to_string()];

    let document_key = create_owned_config_fixture_document(&mut agent);
    let doc_v1 = agent
        .create_agreement(
            &document_key,
            &agents_orig,
            None,
            None,
            Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
        )
        .expect("create_agreement");
    let doc_v1_key = doc_v1.getkey();
    println!(
        "doc_v1_key agents requested {:?} unsigned {:?}",
        doc_v1
            .agreement_requested_agents(Some(AGENT_AGREEMENT_FIELDNAME.to_string()),)
            .unwrap(),
        doc_v1
            .agreement_unsigned_agents(Some(AGENT_AGREEMENT_FIELDNAME.to_string()),)
            .unwrap()
    );
    let doc_v2 = agent
        .add_agents_to_agreement(
            &doc_v1_key,
            &agents_to_add,
            Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
        )
        .expect("add_agents_to_agreement");
    let doc_v2_key = doc_v2.getkey();
    println!(
        "doc_v2_key agents {:?}",
        doc_v2
            .agreement_requested_agents(Some(AGENT_AGREEMENT_FIELDNAME.to_string()),)
            .unwrap()
    );
    let doc_v3 = agent
        .remove_agents_from_agreement(
            &doc_v2_key,
            &agents_to_remove,
            Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
        )
        .expect("remove_agents_from_agreement");
    let _doc_v3_key = doc_v3.getkey();
    println!(
        "doc_v3 agents {:?}",
        doc_v3
            .agreement_requested_agents(Some(AGENT_AGREEMENT_FIELDNAME.to_string()),)
            .unwrap()
    );

    // println!(
    //     "final signature requests were\n {}",
    //     serde_json::to_string_pretty(&doc_v3.value).expect("pretty print")
    // );
    let result = agent.check_agreement(
        &doc_v3.getkey(),
        Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
    );
    assert!(
        result.is_err(),
        "check_agreement should fail for incomplete agreement"
    );
}

#[test]
#[serial(jacs_env)]
fn test_sign_agreement() -> Result<(), Box<dyn std::error::Error>> {
    // cargo test   --test agreement_test -- --nocapture test_sign_agreement
    let mut agent = load_test_agent_one_ed25519();
    let mut agent_two = load_test_agent_two_ed25519();

    let a1k = agent.get_private_key().unwrap();
    let a2k = agent_two.get_private_key().unwrap();
    assert!(
        !a1k.expose_secret().is_empty(),
        "agent one private key should be loaded"
    );
    assert!(
        !a2k.expose_secret().is_empty(),
        "agent two private key should be loaded"
    );

    // println!(
    //     "public \n {:?}\n{:?}\nprivate\n{:?}\n{:?}",
    //     String::from_utf8(agent.get_public_key().unwrap()).unwrap(),
    //     String::from_utf8(agent_two.get_public_key().unwrap()).unwrap(),
    //     String::from_utf8(key_vec).unwrap(),
    //     String::from_utf8(key_vec2).unwrap()
    // );

    let agentids: Vec<String> = vec![
        agent.get_id().expect("REASON"),
        agent_two.get_id().expect("REASON"),
    ];

    let agent_one_public_key = agent.get_public_key().unwrap();
    let agent_one_public_key_hash = hash_public_key(&agent_one_public_key);
    let agent_two_public_key = agent_two.get_public_key().unwrap();
    let agent_two_public_key_hash = hash_public_key(&agent_two_public_key);
    for receiver in [&agent, &agent_two] {
        receiver
            .fs_save_remote_public_key(
                &agent_one_public_key_hash,
                &agent_one_public_key,
                b"ring-Ed25519",
            )
            .expect("cache agent one public key");
        receiver
            .fs_save_remote_public_key(
                &agent_two_public_key_hash,
                &agent_two_public_key,
                b"ring-Ed25519",
            )
            .expect("cache agent two public key");
    }

    let document_key = create_owned_config_fixture_document(&mut agent);
    // agent one creates agreement document
    let unsigned_doc = agent
        .create_agreement(
            &document_key,
            &agentids,
            None,
            None,
            Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
        )
        .expect("create_agreement");

    let unsigned_doc_key = unsigned_doc.getkey();

    let signed_document = agent
        .sign_agreement(
            &unsigned_doc_key,
            Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
        )
        .expect("signed_document ");
    let signed_document_key = signed_document.getkey();
    let pending_for_agent_one = agent.check_agreement(
        &signed_document_key,
        Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
    );
    assert!(
        pending_for_agent_one.is_err(),
        "agreement should be incomplete until all requested agents sign"
    );

    let signed_document_string =
        serde_json::to_string_pretty(&signed_document.value).expect("pretty print");

    let _ = agent_two.load_document(&signed_document_string).unwrap();
    let pending_for_agent_two = agent_two.check_agreement(
        &signed_document_key,
        Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
    );
    assert!(
        pending_for_agent_two.is_err(),
        "agreement should remain incomplete for other agents before they sign"
    );

    let both_signed_document = agent_two
        .sign_agreement(
            &signed_document_key,
            Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
        )
        .expect("signed_document ");

    println!(
        "SIGNED DOCUMENT was {} now {}, then {} \n {}",
        unsigned_doc_key,
        signed_document_key,
        both_signed_document.getkey(),
        serde_json::to_string_pretty(&both_signed_document.value).expect("pretty print")
    );

    println!(
        "both_signed_document agents requested {:?} unsigned {:?} signed {:?}",
        both_signed_document
            .agreement_requested_agents(Some(AGENT_AGREEMENT_FIELDNAME.to_string()))
            .unwrap(),
        both_signed_document
            .agreement_unsigned_agents(Some(AGENT_AGREEMENT_FIELDNAME.to_string()),)
            .unwrap(),
        both_signed_document
            .agreement_signed_agents(Some(AGENT_AGREEMENT_FIELDNAME.to_string()),)
            .unwrap()
    );

    let result = agent_two.check_agreement(
        &both_signed_document.getkey(),
        Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
    );
    let report: serde_json::Value = serde_json::from_str(
        &result.unwrap_or_else(|err| panic!("agent_two check_agreement failed: {}", err)),
    )
    .expect("legacy v1 inspection report");
    assert_eq!(report["mathematical_checks_valid"], true);
    assert_eq!(report["complete"], false);
    assert_eq!(report["policy_authenticated"], false);
    assert_eq!(report["policy_accepted"], false);

    let both_signed_document_string =
        serde_json::to_string_pretty(&both_signed_document.value).expect("pretty print");

    let cli_report_json = jacs::shared::document_check_agreement(
        &mut agent,
        &both_signed_document_string,
        None,
        Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
    )
    .expect("shared CLI agreement inspection");
    let cli_report: serde_json::Value =
        serde_json::from_str(&cli_report_json).expect("legacy v1 inspection report");
    assert_eq!(cli_report["mathematical_checks_valid"], true);
    assert_eq!(cli_report["complete"], false);
    assert_eq!(cli_report["policy_accepted"], false);

    let agent_one_both_signed_document = agent.load_document(&both_signed_document_string).unwrap();
    let agent_one_both_signed_document_key = agent_one_both_signed_document.getkey();
    let result = agent.check_agreement(
        &agent_one_both_signed_document_key,
        Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
    );
    let report: serde_json::Value = serde_json::from_str(
        &result.unwrap_or_else(|err| panic!("agent_one check_agreement failed: {}", err)),
    )
    .expect("legacy v1 inspection report");
    assert_eq!(report["mathematical_checks_valid"], true);
    assert_eq!(report["complete"], false);
    assert_eq!(report["policy_authenticated"], false);
    assert_eq!(report["policy_accepted"], false);
    let (question, context) = agent
        .agreement_get_question_and_context(
            &agent_one_both_signed_document_key,
            Some(AGENT_AGREEMENT_FIELDNAME.to_string()),
        )
        .unwrap();
    println!(" question {}, context {}", question, context);

    Ok(())
}

/// An agent with its documents in memory, and an agreement that waits for its signature.
fn agent_with_unsigned_agreement() -> (jacs::agent::Agent, String) {
    let mut agent = jacs::agent::Agent::ephemeral("ring-Ed25519").expect("agent");
    let template = jacs::create_minimal_blank_agent("ai".to_string(), None, None, None)
        .expect("agent template");
    agent
        .create_agent_and_load(&template, true, Some("ring-Ed25519"))
        .expect("agent identity");
    let document = agent
        .create_document_and_load(
            r#"{"jacsType":"artifact","jacsLevel":"artifact","proposal":"genuine"}"#,
            None,
            None,
        )
        .expect("document");
    let signers = vec![agent.get_id().expect("agent id")];
    let agreement = jacs::shared::document_add_agreement(
        &mut agent,
        &document.to_string(),
        signers,
        None,
        None,
        None,
        None,
        None,
        None,
        true,
        None,
    )
    .expect("agreement");
    (agent, agreement)
}

/// The same id and version with another proposal, and hashes that fit it.
fn with_other_proposal(agent: &jacs::agent::Agent, agreement: &str) -> String {
    let mut value: serde_json::Value = serde_json::from_str(agreement).expect("JSON");
    value["proposal"] = "changed".into();
    value["jacsAgreementHash"] = agent
        .agreement_hash(value.clone(), AGENT_AGREEMENT_FIELDNAME)
        .expect("agreement hash")
        .into();
    value["jacsSha256"] = agent.hash_doc(&value).expect("document hash").into();
    value.to_string()
}

fn sign_given(agent: &mut jacs::agent::Agent, agreement: &str) -> serde_json::Value {
    let signed =
        jacs::shared::document_sign_agreement(agent, agreement, None, None, None, None, true, None)
            .expect("sign agreement");
    serde_json::from_str(&signed).expect("JSON")
}

#[test]
fn an_agreement_is_checked_as_given_and_not_as_stored() {
    let (mut agent, unsigned) = agent_with_unsigned_agreement();
    let signed = sign_given(&mut agent, &unsigned);
    let changed = with_other_proposal(&agent, &signed.to_string());
    let mut check =
        |agreement: &str| jacs::shared::document_check_agreement(&mut agent, agreement, None, None);

    // The genuine agreement is stored.
    assert!(check(&signed.to_string()).is_ok());
    assert!(check(&changed).is_err());
    assert!(check(&signed.to_string()).is_ok());

    // The changed agreement is stored.
    let key = format!(
        "{}:{}",
        signed["jacsId"].as_str().unwrap(),
        signed["jacsVersion"].as_str().unwrap()
    );
    agent.storage_ref().remove_document(&key).expect("remove");
    agent.load_document(&changed).expect("load");
    let report =
        jacs::shared::document_check_agreement(&mut agent, &signed.to_string(), None, None);
    assert!(report.is_ok(), "{report:?}");
}

#[test]
fn an_agreement_is_signed_as_given_and_not_as_stored() {
    let (mut agent, unsigned) = agent_with_unsigned_agreement();
    let changed = with_other_proposal(&agent, &unsigned);
    // The unsigned agreement is stored, because this agent created it.
    assert_eq!(sign_given(&mut agent, &changed)["proposal"], "changed");
    assert_eq!(sign_given(&mut agent, &unsigned)["proposal"], "genuine");
}

#[test]
fn no_agreement_is_created_on_a_document_that_differs_from_the_stored_one() {
    let (mut agent, unsigned) = agent_with_unsigned_agreement();
    let changed = with_other_proposal(&agent, &unsigned);
    let mut create = |document: &str| {
        jacs::shared::document_add_agreement(
            &mut agent,
            document,
            vec!["someone".to_string()],
            None,
            None,
            None,
            None,
            None,
            None,
            true,
            None,
        )
    };
    let error = create(&changed).expect_err("a different document is stored");
    assert!(error.to_string().contains("differs from"), "{error}");
    assert!(create(&unsigned).is_ok());
}

#[test]
fn an_agreement_is_created_on_a_document_with_numbers_written_in_another_way() {
    let (mut agent, _) = agent_with_unsigned_agreement();
    let document = agent
        .create_document_and_load(
            r#"{"jacsType":"artifact","jacsLevel":"artifact","price":1.0}"#,
            None,
            None,
        )
        .expect("document");
    // JavaScript writes 1.0 as 1. The signature covers both in the same way.
    let mut rewritten = document.value.clone();
    rewritten["price"] = 1.into();
    assert_ne!(document.value, rewritten);
    let created = jacs::shared::document_add_agreement(
        &mut agent,
        &rewritten.to_string(),
        vec!["someone".to_string()],
        None,
        None,
        None,
        None,
        None,
        None,
        true,
        None,
    );
    assert!(created.is_ok(), "{created:?}");
}
