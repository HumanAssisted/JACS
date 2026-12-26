//! Documents that are given from outside: only a verified one is stored for good, and no stored
//! copy is used in place of the given one.

use jacs::agent::agreement::Agreement;
use jacs::agent::boilerplate::BoilerPlate;
use jacs::agent::document::{DocumentTraits, JACSDocument};
use jacs::agent::loaders::FileLoader;
use jacs::agent::{AGENT_AGREEMENT_FIELDNAME, Agent, SHA256_FIELDNAME};
use jacs::crypt::hash::hash_public_key;
use jacs::shared::{
    document_add_agreement, document_check_agreement, document_load_and_save,
    document_sign_agreement,
};
use jacs::storage::StorageDocumentTraits;
use serde_json::{Value, json};
use serial_test::serial;

/// Sets variables of the environment, and puts them back at the end.
struct Environment(Vec<(&'static str, Option<std::ffi::OsString>)>);

const SWITCH: &str = "JACS_STORE_UNVERIFIED_DOCUMENTS";

impl Environment {
    /// Keys come from the agent alone.
    fn local() -> Self {
        let names = ["JACS_KEY_RESOLUTION", SWITCH];
        let saved = names.map(|name| (name, std::env::var_os(name))).to_vec();
        // SAFETY: the tests of this file that use the environment are serial.
        unsafe {
            std::env::set_var("JACS_KEY_RESOLUTION", "local");
            std::env::remove_var(SWITCH);
        }
        Self(saved)
    }

    fn set_switch(&self, value: &str) {
        // SAFETY: as above.
        unsafe { std::env::set_var(SWITCH, value) }
    }
}

impl Drop for Environment {
    fn drop(&mut self) {
        for (name, value) in &self.0 {
            // SAFETY: as above.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }
}

/// An agent that keeps its documents in memory.
fn new_agent() -> Agent {
    let mut agent = Agent::ephemeral("ring-Ed25519").expect("agent");
    let template =
        jacs::create_minimal_blank_agent("ai".to_string(), None, None, None).expect("template");
    agent
        .create_agent_and_load(&template, true, Some("ring-Ed25519"))
        .expect("agent identity");
    agent
}

fn learn_key(receiver: &Agent, signer: &Agent) {
    let key = signer.get_public_key().expect("public key");
    receiver
        .fs_save_remote_public_key(&hash_public_key(&key), &key, b"ring-Ed25519")
        .expect("save public key");
}

fn new_document(signer: &mut Agent) -> Value {
    signer
        .create_document_and_load(
            r#"{"jacsType":"artifact","jacsLevel":"artifact","proposal":"genuine"}"#,
            None,
            None,
        )
        .expect("document")
        .value
}

fn new_agreement(signer: &mut Agent, agents: Vec<String>) -> Value {
    let document = new_document(signer).to_string();
    let agreement = document_add_agreement(
        signer, &document, agents, None, None, None, None, None, None, true, None,
    )
    .expect("agreement");
    serde_json::from_str(&agreement).expect("JSON")
}

/// The same id and version with other content, and hashes that fit it.
fn changed(agent: &Agent, document: &Value) -> Value {
    let mut value = document.clone();
    value["proposal"] = json!("changed");
    if value.get(AGENT_AGREEMENT_FIELDNAME).is_some() {
        value["jacsAgreementHash"] = agent
            .agreement_hash(value.clone(), AGENT_AGREEMENT_FIELDNAME)
            .expect("agreement hash")
            .into();
    }
    value["jacsSha256"] = agent.hash_doc(&value).expect("document hash").into();
    value
}

/// The same id and version with other content and a valid signature.
fn signed_again(signer: &mut Agent, document: &Value) -> Value {
    let mut value = document.clone();
    value["proposal"] = json!("signed again");
    value["jacsSignature"] = signer
        .signing_procedure(&value, None, "jacsSignature")
        .expect("signature");
    value["jacsSha256"] = signer.hash_doc(&value).expect("document hash").into();
    value
}

/// The same document with another section that its signature does not cover, or without it.
fn with_section(agent: &Agent, document: &Value, name: &str, section: Option<Value>) -> Value {
    let mut value = document.clone();
    let fields = value.as_object_mut().expect("document");
    match section {
        Some(section) => fields.insert(name.to_string(), section),
        None => fields.remove(name),
    };
    value["jacsSha256"] = agent.hash_doc(&value).expect("document hash").into();
    value
}

fn stored(agent: &Agent, document: &Value) -> Value {
    let stored = agent.storage_ref().get_document(&key_of(document));
    stored.expect("stored document").value
}

fn key_of(document: &Value) -> String {
    let field = |name: &str| document[name].as_str().expect("header field").to_string();
    format!("{}:{}", field("jacsId"), field("jacsVersion"))
}

fn is_listed(agent: &mut Agent, document: &Value) -> bool {
    agent.get_document_keys().contains(&key_of(document))
}

fn proposal(agent: &Agent, key: &str) -> Value {
    agent.get_document(key).expect("document").value["proposal"].clone()
}

#[test]
#[serial(jacs_env)]
fn a_changed_document_does_not_take_the_place_of_the_genuine_one() {
    type Take = fn(&mut Agent, &str) -> Result<String, jacs::error::JacsError>;
    let ways: [(&str, Take); 5] = [
        ("load", |agent, document| {
            agent.load_document(document).map(|doc| doc.to_string())
        }),
        ("load and save", |agent, document| {
            document_load_and_save(agent, document, None, None, None, None, true)
        }),
        ("check the agreement", |agent, document| {
            document_check_agreement(agent, document, None, None)
        }),
        ("sign the agreement", |agent, document| {
            document_sign_agreement(agent, document, None, None, None, None, true, None)
        }),
        ("create an agreement", |agent, document| {
            let agents = vec!["someone".to_string()];
            document_add_agreement(
                agent, document, agents, None, None, None, None, None, None, true, None,
            )
        }),
    ];
    let _environment = Environment::local();
    let mut signer = new_agent();
    for (way, take) in ways {
        let mut receiver = new_agent();
        learn_key(&receiver, &signer);
        let genuine = if way == "create an agreement" {
            new_document(&mut signer)
        } else {
            let agents = vec![receiver.get_id().expect("agent id")];
            new_agreement(&mut signer, agents)
        };
        let forged = changed(&signer, &genuine);

        let _ = take(&mut receiver, &forged.to_string());
        assert!(!is_listed(&mut receiver, &forged), "{way}");

        let taken = receiver.load_document(&genuine.to_string());
        assert!(taken.is_ok(), "{way}: {taken:?}");
        assert!(is_listed(&mut receiver, &genuine), "{way}");
        assert_eq!(
            proposal(&receiver, &key_of(&genuine)),
            "genuine",
            "{way}: the genuine document is stored"
        );

        // From now on, the changed one is not taken for it.
        let error = receiver
            .load_document(&forged.to_string())
            .expect_err("another document is stored");
        assert!(error.to_string().contains("differs from"), "{way}: {error}");
        assert_eq!(proposal(&receiver, &key_of(&genuine)), "genuine", "{way}");
    }
}

#[test]
#[serial(jacs_env)]
fn a_document_of_an_unknown_signer_is_used_by_its_key_and_stored_when_it_is_verified() {
    let _environment = Environment::local();
    let (mut signer, mut receiver) = (new_agent(), new_agent());
    let document = new_document(&mut signer);
    let key = key_of(&document);

    let loaded = receiver.load_document(&document.to_string()).expect("load");
    assert_eq!(loaded.value, document);
    assert_eq!(receiver.get_document(&key).expect("by key").value, document);
    assert!(!is_listed(&mut receiver, &document));
    assert!(receiver.verify_external_document_signature(&key).is_err());

    // A caller that has the key from elsewhere verifies the document by its id.
    let public_key = signer.get_public_key().expect("public key");
    receiver
        .verify_document_signature(&key, None, None, Some(public_key), None)
        .expect("verify with a given key");
    // The last given document is the one that is meant.
    let other = changed(&signer, &document);
    receiver.load_document(&other.to_string()).expect("load");
    assert_eq!(proposal(&receiver, &key), "changed");
    receiver.load_document(&document.to_string()).expect("load");
    assert_eq!(proposal(&receiver, &key), "genuine");

    learn_key(&receiver, &signer);
    receiver
        .verify_external_document_signature(&key)
        .expect("the key is known now");
    assert!(is_listed(&mut receiver, &document));
    assert!(receiver.load_document(&other.to_string()).is_err());

    let removed = receiver.remove_document(&key).expect("remove");
    assert_eq!(removed.value, document);
    assert!(receiver.get_document(&key).is_err(), "nothing is left");
}

#[test]
#[serial(jacs_env)]
fn an_unverified_document_can_be_removed() {
    let _environment = Environment::local();
    let (mut signer, mut receiver) = (new_agent(), new_agent());
    let document = new_document(&mut signer);
    let key = key_of(&document);
    receiver.load_document(&document.to_string()).expect("load");
    assert_eq!(
        receiver.remove_document(&key).expect("remove").value,
        document
    );
    assert!(receiver.get_document(&key).is_err());
}

#[test]
#[serial(jacs_env)]
fn a_setting_stores_unverified_documents_like_all_others() {
    let environment = Environment::local();
    environment.set_switch("true");
    let (mut signer, mut receiver) = (new_agent(), new_agent());
    let document = new_document(&mut signer);
    receiver.load_document(&document.to_string()).expect("load");
    assert!(is_listed(&mut receiver, &document));
}

#[test]
#[serial(jacs_env)]
fn a_genuine_document_replaces_a_stored_one_without_a_valid_signature() {
    let _environment = Environment::local();
    let (mut signer, mut receiver) = (new_agent(), new_agent());
    learn_key(&receiver, &signer);
    let genuine = new_document(&mut signer);
    let forged = changed(&signer, &genuine);
    // Earlier versions stored documents without looking at the signature.
    receiver.store_jacs_document(&forged).expect("store");
    let key = key_of(&genuine);
    assert_eq!(proposal(&receiver, &key), "changed");

    receiver.load_document(&genuine.to_string()).expect("load");
    assert_eq!(proposal(&receiver, &key), "genuine");
    assert!(is_listed(&mut receiver, &genuine));
}

#[test]
#[serial(jacs_env)]
fn a_stored_document_stays_if_its_signature_cannot_be_checked() {
    let _environment = Environment::local();
    let (mut signer, mut other, mut receiver) = (new_agent(), new_agent(), new_agent());
    learn_key(&receiver, &other);
    let first = new_document(&mut signer);
    // Earlier versions stored documents of unknown signers.
    receiver.store_jacs_document(&first).expect("store");
    let second = signed_again(&mut other, &first);

    let error = receiver
        .load_document(&second.to_string())
        .expect_err("another document is stored")
        .to_string();
    assert!(error.contains("differs from"), "{error}");
    assert!(error.contains("key of its signer"), "{error}");
    assert_eq!(stored(&receiver, &first), first);
    assert!(is_listed(&mut receiver, &first));
    receiver.load_document(&first.to_string()).expect("load");

    // Now it is known that both are valid, and the first one stays.
    learn_key(&receiver, &signer);
    let error = receiver
        .load_document(&second.to_string())
        .expect_err("another document is stored")
        .to_string();
    let way_out = format!("documents/{}.json", key_of(&first));
    assert!(error.contains(&way_out), "{error}");
    assert_eq!(stored(&receiver, &first), first);
    receiver.remove_document(&key_of(&first)).expect("remove");
    receiver.load_document(&second.to_string()).expect("load");
    assert_eq!(stored(&receiver, &second), second);
}

#[test]
#[serial(jacs_env)]
fn a_stored_document_stays_if_its_kind_of_signature_is_not_known() {
    let _environment = Environment::local();
    let (mut signer, mut receiver) = (new_agent(), new_agent());
    learn_key(&receiver, &signer);
    let genuine = new_document(&mut signer);
    let mut newer = genuine.clone();
    newer["jacsSignature"]["signatureContentVersion"] = json!("jacs-signature-v3");
    newer["jacsSignature"]["signature"] = json!("AAAA");
    newer["jacsSha256"] = receiver.hash_doc(&newer).expect("document hash").into();
    receiver.store_jacs_document(&newer).expect("store");

    let error = receiver
        .load_document(&genuine.to_string())
        .expect_err("another document is stored")
        .to_string();
    assert!(error.contains("cannot be checked"), "{error}");
    assert_eq!(stored(&receiver, &genuine), newer);
}

#[test]
#[serial(jacs_env)]
fn an_unverified_document_that_makes_room_for_another_one_goes_to_the_archive() {
    let _environment = Environment::local();
    let (mut signer, mut other, mut receiver) = (new_agent(), new_agent(), new_agent());
    learn_key(&receiver, &other);
    let first = new_document(&mut signer);
    let second = signed_again(&mut other, &first);
    receiver.load_document(&first.to_string()).expect("load");
    receiver.load_document(&second.to_string()).expect("load");
    assert_eq!(stored(&receiver, &second), second);
    let read = |folder: &str| {
        let path = format!("documents/{folder}/{}.json", key_of(&first));
        let contents = receiver.storage_ref().get_file(&path, None).ok()?;
        serde_json::from_slice::<Value>(&contents).ok()
    };
    assert_eq!(read("unverified"), None);
    assert_eq!(read("archive/unverified"), Some(first.clone()));
}

#[test]
#[serial(jacs_env)]
fn sections_outside_of_the_signature_do_not_stand_in_the_way_of_the_genuine_document() {
    type Take = fn(&mut Agent, &str) -> Result<String, jacs::error::JacsError>;
    let ways: [(&str, Take); 4] = [
        ("load", |agent, document| {
            agent.load_document(document).map(|doc| doc.to_string())
        }),
        ("load and save", |agent, document| {
            document_load_and_save(agent, document, None, None, None, None, true)
        }),
        ("load and use the key", |agent, document| {
            let key = agent.load_document(document)?.getkey();
            Ok(agent.get_document(&key)?.to_string())
        }),
        ("create an agreement", |agent, document| {
            let agents = vec!["someone".to_string()];
            document_add_agreement(
                agent, document, agents, None, None, None, None, None, None, true, None,
            )
        }),
    ];
    let _environment = Environment::local();
    for (way, take) in ways {
        for name in ["jacsAgreement", "jacsRegistration"] {
            // The agent that receives the document has signed it, so that it may add an agreement.
            let mut receiver = new_agent();
            let genuine = new_document(&mut receiver);
            let section = if name == "jacsAgreement" {
                json!({"agentIDs": ["someone else"], "signatures": [], "question": "", "context": ""})
            } else {
                genuine["jacsSignature"].clone()
            };
            let edited = with_section(&receiver, &genuine, name, Some(section));
            receiver.remove_document(&key_of(&genuine)).expect("remove");
            receiver.load_document(&edited.to_string()).expect("load");
            assert_eq!(stored(&receiver, &genuine), edited, "{way}, {name}");

            let taken = take(&mut receiver, &genuine.to_string())
                .unwrap_or_else(|error| panic!("{way}, {name}: {error}"));
            assert!(!taken.contains("someone else"), "{way}, {name}: {taken}");
            assert!(!taken.contains("jacsRegistration"), "{way}, {name}");
            // The signature accounts for every section of the genuine one, so that one is kept.
            assert_eq!(stored(&receiver, &genuine), genuine, "{way}, {name}");
            if way.starts_with("load") && way != "load and save" {
                let named = receiver.get_document(&key_of(&genuine)).expect("by key");
                assert_eq!(named.value, genuine, "{way}, {name}");
            }

            let taken = take(&mut receiver, &edited.to_string());
            assert!(taken.is_ok(), "{way}, {name}: {taken:?}");
            assert_eq!(stored(&receiver, &genuine), genuine, "{way}, {name}");
            // The key still means what this agent loaded last, whatever is stored.
            let named = receiver.get_document(&key_of(&genuine)).expect("by key");
            assert_eq!(named.value, edited, "{way}, {name}");
        }
    }
}

#[test]
#[serial(jacs_env)]
fn a_document_with_an_unsigned_field_is_no_copy_of_the_genuine_one() {
    let _environment = Environment::local();
    let mut agent = new_agent();
    let genuine = new_document(&mut agent);
    let edited = with_section(&agent, &genuine, "note", Some(json!("added")));

    // Only the reserved sections may be there without a signature.
    let error = agent
        .load_document(&edited.to_string())
        .expect_err("its signature is not valid")
        .to_string();
    assert!(error.contains("differs from"), "{error}");
    assert!(error.contains("'note'"), "{error}");
    let agents = vec!["someone".to_string()];
    let signed = document_add_agreement(
        &mut agent,
        &edited.to_string(),
        agents,
        None,
        None,
        None,
        None,
        None,
        None,
        true,
        None,
    );
    assert!(signed.is_err(), "signed an added field: {signed:?}");
    assert_eq!(stored(&agent, &genuine), genuine);

    // A stored one like that makes room for the genuine one, whatever else it says.
    let other = signed_again(&mut agent, &genuine);
    let other = with_section(&agent, &other, "note", Some(json!("added")));
    for wrong in [&edited, &other] {
        agent.remove_document(&key_of(&genuine)).expect("remove");
        agent.store_jacs_document(wrong).expect("store");
        assert_eq!(&stored(&agent, &genuine), wrong);
        agent.load_document(&genuine.to_string()).expect("load");
        assert_eq!(stored(&agent, &genuine), genuine);
    }
}

#[test]
#[serial(jacs_env)]
fn another_spelling_of_the_same_signature_does_not_stand_in_the_way() {
    let _environment = Environment::local();
    let (mut signer, mut receiver) = (new_agent(), new_agent());
    learn_key(&receiver, &signer);
    let genuine = new_document(&mut signer);
    let signature = genuine["jacsSignature"]["signature"].as_str();
    let mut edited = genuine.clone();
    edited["jacsSignature"]["signature"] = json!(format!("\"{}\"", signature.expect("text")));
    edited["jacsSha256"] = signer.hash_doc(&edited).expect("document hash").into();
    receiver.load_document(&edited.to_string()).expect("load");

    let loaded = receiver.load_document(&genuine.to_string()).expect("load");
    assert_eq!(loaded.value, genuine);
    let named = receiver.get_document(&key_of(&genuine)).expect("by key");
    assert_eq!(named.value, genuine);

    // A signature that is wrong is no other spelling.
    edited["jacsSignature"]["signature"] = json!("AAAA");
    edited["jacsSha256"] = signer.hash_doc(&edited).expect("document hash").into();
    assert!(receiver.load_document(&edited.to_string()).is_err());
    receiver.remove_document(&key_of(&genuine)).expect("remove");
    receiver.store_jacs_document(&edited).expect("store");
    receiver.load_document(&genuine.to_string()).expect("load");
    assert_eq!(stored(&receiver, &genuine), genuine);
}

#[test]
#[serial(jacs_env)]
fn a_document_with_an_agreement_is_never_stored_without_it() {
    let _environment = Environment::local();
    let (mut signer, mut receiver) = (new_agent(), new_agent());
    learn_key(&receiver, &signer);
    let agents = vec![receiver.get_id().expect("agent id")];
    let agreement = new_agreement(&mut signer, agents.clone());
    let name = AGENT_AGREEMENT_FIELDNAME;
    let without = with_section(&signer, &agreement, name, None);

    receiver.load_document(&without.to_string()).expect("load");
    receiver
        .load_document(&agreement.to_string())
        .expect("load");
    assert_eq!(stored(&receiver, &agreement), agreement);
    receiver.load_document(&without.to_string()).expect("load");
    assert_eq!(stored(&receiver, &agreement), agreement);

    // An agreement in a field with another name is signed like all other content, so that nothing
    // belongs in the usual place.
    let document = new_document(&mut signer).to_string();
    let field = Some("otherAgreement".to_string());
    let agreement = document_add_agreement(
        &mut signer,
        &document,
        agents,
        None,
        None,
        None,
        None,
        None,
        None,
        true,
        field,
    )
    .expect("agreement");
    let agreement: Value = serde_json::from_str(&agreement).expect("JSON");
    let edited = with_section(&signer, &agreement, name, Some(json!({"agentIDs": []})));
    receiver.load_document(&edited.to_string()).expect("load");
    receiver
        .load_document(&agreement.to_string())
        .expect("load");
    assert_eq!(stored(&receiver, &agreement), agreement);
}

#[test]
#[serial(jacs_env)]
fn a_given_agreement_is_used_although_an_edited_copy_is_stored() {
    let _environment = Environment::local();
    let mut signer = new_agent();
    let signer_id = signer.get_id().expect("agent id");
    // Nothing tells which of the two copies of an Agreement v1 is genuine: the first one stays.
    let new_receiver = |signer: &mut Agent| {
        let mut receiver = new_agent();
        learn_key(&receiver, signer);
        let agents = vec![signer_id.clone(), receiver.get_id().expect("agent id")];
        let genuine = new_agreement(signer, agents);
        let mut section = genuine[AGENT_AGREEMENT_FIELDNAME].clone();
        section["context"] = json!("edited");
        let edited = with_section(signer, &genuine, AGENT_AGREEMENT_FIELDNAME, Some(section));
        receiver.load_document(&edited.to_string()).expect("load");
        (receiver, genuine, edited)
    };
    let context = |document: &Value| document[AGENT_AGREEMENT_FIELDNAME]["context"].clone();

    let (mut receiver, genuine, edited) = new_receiver(&mut signer);
    let key = receiver
        .load_document(&genuine.to_string())
        .expect("load the genuine agreement")
        .getkey();
    let signed = receiver.sign_agreement(&key, None).expect("sign by key");
    assert_eq!(context(&signed.value), "");
    let copied = receiver.copy_document(&key).expect("copy by key");
    assert_eq!(context(&copied.value), "");
    assert_eq!(stored(&receiver, &genuine), edited);

    let (mut receiver, genuine, edited) = new_receiver(&mut signer);
    let signed = document_sign_agreement(
        &mut receiver,
        &genuine.to_string(),
        None,
        None,
        None,
        None,
        true,
        None,
    )
    .expect("sign");
    assert_eq!(context(&serde_json::from_str(&signed).expect("JSON")), "");
    assert_eq!(stored(&receiver, &genuine), edited);

    // An update keeps what the given document holds, and an edited copy never replaces the first.
    let folder = tempfile::tempdir().expect("folder");
    let file = folder.path().join("agreement.json");
    std::fs::write(&file, genuine.to_string()).expect("write document");
    let file = file.to_str().expect("UTF-8 path").to_string();
    jacs::cli_utils::document::update_documents(
        &mut receiver,
        &file,
        &file,
        None,
        None,
        None,
        true,
        None,
    )
    .expect("update the given agreement");
    receiver.load_document(&signed).expect("the signed version");
    let signed: Value = serde_json::from_str(&signed).expect("JSON");
    let mut section = signed[AGENT_AGREEMENT_FIELDNAME].clone();
    section["agentIDs"] = json!([signer_id]);
    let edited = with_section(&signer, &signed, AGENT_AGREEMENT_FIELDNAME, Some(section));
    receiver.load_document(&edited.to_string()).expect("load");
    assert_eq!(stored(&receiver, &signed), signed);
}

/// A call that fails can still be the reason why an agent has a document: an agreement that is not
/// signed by all fails its check, and is needed until the others have signed.
#[test]
#[serial(jacs_env)]
fn a_document_is_kept_although_the_call_that_it_was_given_to_fails() {
    let _environment = Environment::local();
    for is_known in [true, false] {
        let (mut signer, mut receiver) = (new_agent(), new_agent());
        if is_known {
            learn_key(&receiver, &signer);
        }
        let agents = vec![signer.get_id().expect("agent id"), "someone".to_string()];
        let given = new_agreement(&mut signer, agents);
        document_check_agreement(&mut receiver, &given.to_string(), None, None)
            .expect_err("not all have signed");
        let kept = receiver.get_document(&key_of(&given)).expect("kept");
        assert_eq!(kept.value, given);
        // Only a verified one is stored with the others.
        assert_eq!(is_listed(&mut receiver, &given), is_known);
    }
}

/// Two agents that keep their documents in the same place.
fn agents_with_shared_documents() -> (Agent, Agent) {
    let (first, mut second) = (new_agent(), new_agent());
    second.set_storage(first.storage_ref().clone());
    (first, second)
}

#[test]
#[serial(jacs_env)]
fn a_key_names_the_document_that_the_agent_loaded_last() {
    let _environment = Environment::local();
    let mut signer = new_agent();
    let (mut agent, mut other) = agents_with_shared_documents();
    let agents = vec![agent.get_id().expect("agent id")];
    let given = new_agreement(&mut signer, agents);
    let swapped = changed(&signer, &given);

    let key = agent
        .load_document(&given.to_string())
        .expect("load")
        .getkey();
    other.load_document(&swapped.to_string()).expect("load");
    assert_eq!(proposal(&other, &key), "changed");
    assert_eq!(proposal(&agent, &key), "genuine");
    let signed = agent.sign_agreement(&key, None).expect("sign");
    assert_eq!(signed.value["proposal"], "genuine");
    let more = vec!["one more".to_string()];
    let added = agent
        .add_agents_to_agreement(&key, &more, None)
        .expect("add an agent");
    assert_eq!(added.value["proposal"], "genuine");

    // The other agent learns the key, and stores what this one did not load.
    let other_content = signed_again(&mut signer, &given);
    let public_key = signer.get_public_key().expect("public key");
    learn_key(&other, &signer);
    other
        .load_document(&other_content.to_string())
        .expect("load");
    let result = agent.verify_document_signature(&key, None, None, Some(public_key), None);
    assert!(result.is_err(), "another document was verified");
    assert!(agent.get_document(&key).is_err());
    agent
        .load_document(&other_content.to_string())
        .expect("load the stored one");
    assert_eq!(proposal(&agent, &key), "signed again");
}

/// A copy of an agreement with these signatures, under the same key.
fn with_signatures(agent: &Agent, agreement: &Value, signatures: Value) -> Value {
    let mut section = agreement[AGENT_AGREEMENT_FIELDNAME].clone();
    section["signatures"] = signatures;
    with_section(agent, agreement, AGENT_AGREEMENT_FIELDNAME, Some(section))
}

/// Puts a document in the place of the stored one, like another program on the same folder.
fn replace_stored(agent: &Agent, document: &Value) {
    let storage = agent.storage_ref();
    storage.remove_document(&key_of(document)).expect("remove");
    let document = JACSDocument {
        id: document["jacsId"].as_str().expect("id").to_string(),
        version: document["jacsVersion"]
            .as_str()
            .expect("version")
            .to_string(),
        jacs_type: document["jacsType"].as_str().expect("type").to_string(),
        value: document.clone(),
    };
    storage.store_document(&document).expect("store");
}

#[test]
#[serial(jacs_env)]
fn agents_with_shared_documents_see_by_key_what_the_other_one_signed() {
    let _environment = Environment::local();
    let (mut first, mut second) = agents_with_shared_documents();
    learn_key(&first, &second);
    learn_key(&second, &first);
    let id = |agent: &Agent| agent.get_id().expect("agent id");
    let agents = vec![id(&first), id(&second)];
    let given = new_agreement(&mut first, agents);
    let key = key_of(&given);
    first.load_document(&given.to_string()).expect("load");
    second.load_document(&given.to_string()).expect("load");

    // Each signature makes a new version, and the one before stays as it is.
    let one = second.sign_agreement(&key, None).expect("sign");
    assert_ne!(one.getkey(), key);
    let seen = first.get_document(&one.getkey()).expect("by key");
    assert_eq!(seen.value, one.value);
    first
        .check_agreement(&one.getkey(), None)
        .expect_err("the first agent has not signed");
    let both = first.sign_agreement(&one.getkey(), None).expect("sign");
    for agent in [&mut first, &mut second] {
        agent
            .check_agreement(&both.getkey(), None)
            .expect("both have signed");
        assert_eq!(agent.get_document(&key).expect("by key").value, given);
    }
}

#[test]
#[serial(jacs_env)]
fn a_key_names_the_stored_copy_if_that_one_got_more_signatures() {
    let _environment = Environment::local();
    let (mut agent, mut other) = agents_with_shared_documents();
    learn_key(&agent, &other);
    learn_key(&other, &agent);
    let id = |agent: &Agent| agent.get_id().expect("agent id");
    let agents = vec![id(&agent), id(&other)];
    let given = new_agreement(&mut agent, agents);
    let key = key_of(&given);
    let read = other.read_document(&given.to_string()).expect("read");
    let signed = other.sign_agreement_document(&read, None).expect("sign");
    let signatures = signed.value[AGENT_AGREEMENT_FIELDNAME]["signatures"].clone();
    let more = with_signatures(&agent, &given, signatures);
    let named = |agent: &Agent| agent.get_document(&key).expect("by key").value;

    // Another program adds a signature to the stored copy after this agent loaded it.
    agent.load_document(&given.to_string()).expect("load");
    replace_stored(&agent, &more);
    assert_eq!(named(&agent), more);
    let loaded = agent.load_given_document(&given.to_string()).expect("load");
    assert_eq!(loaded.value, given, "a given document is used as it is");

    // A copy with fewer signatures never takes the place of the loaded one, and neither does one
    // that says anything else.
    agent.load_document(&more.to_string()).expect("load");
    replace_stored(&agent, &given);
    assert_eq!(named(&agent), more);
    for (name, value) in [
        ("question", json!("Pay twice?")),
        ("context", json!("edited")),
        ("agentIDs", json!(["someone else"])),
    ] {
        let mut section = more[AGENT_AGREEMENT_FIELDNAME].clone();
        section[name] = value;
        let edited = with_section(&agent, &more, AGENT_AGREEMENT_FIELDNAME, Some(section));
        agent.load_document(&given.to_string()).expect("load");
        replace_stored(&agent, &edited);
        assert_eq!(named(&agent), given, "{name}");
    }

    // One that was there before does not stand in the way of the genuine one.
    let wrong = with_signatures(&agent, &given, json!([{"agentID": "x", "signature": "x"}]));
    replace_stored(&agent, &wrong);
    agent.load_document(&given.to_string()).expect("load");
    assert_eq!(named(&agent), given);

    // Checksum tampering or removal does not qualify as adding signatures.
    let mut bad_hash = more.clone();
    bad_hash[SHA256_FIELDNAME] = json!("0".repeat(64));
    agent.load_document(&given.to_string()).expect("load");
    replace_stored(&agent, &bad_hash);
    assert_eq!(named(&agent), given);

    // Removing a signature from a pre-existing copy (`other_copy`) — or simultaneously
    // removing some signatures while adding another — must not make the modified copy
    // authoritative over the loaded document.
    let make_sig = |agent_id: &str, sig_val: &str| {
        let mut sig = signed.value[AGENT_AGREEMENT_FIELDNAME]["signatures"][0].clone();
        sig["agentID"] = json!(agent_id);
        sig["signature"] = json!(sig_val);
        sig
    };
    let sig_a = make_sig("a", "sig-a");
    let sig_b = make_sig("b", "sig-b");
    let sig_c = make_sig("c", "sig-c");
    let sig_d = make_sig("d", "sig-d");
    let with_a = with_signatures(&agent, &given, json!([sig_a.clone()]));
    let with_ab = with_signatures(&agent, &given, json!([sig_a.clone(), sig_b.clone()]));
    let with_ad = with_signatures(&agent, &given, json!([sig_a.clone(), sig_d]));
    let with_abc = with_signatures(&agent, &given, json!([sig_a, sig_b, sig_c]));
    replace_stored(&agent, &with_abc);
    agent.load_document(&with_a.to_string()).expect("load");
    replace_stored(&agent, &with_ab);
    assert_eq!(named(&agent), with_a);
    replace_stored(&agent, &with_ad);
    assert_eq!(named(&agent), with_a);
}

#[test]
#[serial(jacs_env)]
fn a_key_names_what_the_agent_itself_stored_after_it_loaded_another_document() {
    let _environment = Environment::local();
    let mut agent = new_agent();
    let given = new_document(&mut agent);
    let key = key_of(&given);
    for other in [
        changed(&agent, &given),
        signed_again(&mut agent, &given),
        with_section(&agent, &given, "jacsRegistration", Some(json!({}))),
    ] {
        agent.load_document(&given.to_string()).expect("load");
        agent.storage_ref().remove_document(&key).expect("remove");
        agent.store_jacs_document(&other).expect("store");
        assert_eq!(agent.get_document(&key).expect("by key").value, other);

        // The storage keeps the first one, so this duplicate call is not stored and
        // must not overwrite what the key names.
        let _ = agent.store_jacs_document(&given);
        assert_eq!(stored(&agent, &given), other);
        assert_eq!(agent.get_document(&key).expect("by key").value, other);
        agent.remove_document(&key).expect("remove");
        assert!(agent.get_document(&key).is_err());
    }
}

#[test]
#[serial(jacs_env)]
fn non_agreement_document_is_rejected_without_panic_or_persistence() {
    let _environment = Environment::local();
    let mut agent = new_agent();
    let mut other = new_agent();
    learn_key(&agent, &other);
    let plain = new_document(&mut other);
    let plain_key = key_of(&plain);
    let plain_json = plain.to_string();

    assert!(jacs::shared::document_check_agreement(&mut agent, &plain_json, None, None).is_err());
    assert!(
        jacs::shared::document_sign_agreement(
            &mut agent,
            &plain_json,
            None,
            None,
            None,
            None,
            true,
            None
        )
        .is_err()
    );
    assert!(
        !agent.storage_ref().document_exists(&plain_key).unwrap(),
        "non-agreement artifact must not be persisted into primary storage"
    );
    assert!(
        agent.storage_ref().get_document(&plain_key).is_err(),
        "non-agreement artifact must not be kept in unverified storage either"
    );
}

#[test]
#[serial(jacs_env)]
fn an_agent_signs_the_given_document_while_another_agent_loads_a_changed_one() {
    let _environment = Environment::local();
    let mut signer = new_agent();
    let (mut agent, mut other) = agents_with_shared_documents();
    let agents = vec![agent.get_id().expect("agent id")];
    let given = new_agreement(&mut signer, agents.clone());
    let swapped = changed(&signer, &given).to_string();
    let given = given.to_string();
    let is_done = std::sync::atomic::AtomicBool::new(false);
    let signed_others = std::thread::scope(|threads| {
        threads.spawn(|| {
            while !is_done.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = other.load_document(&swapped);
            }
        });
        let signed_others = (0..200)
            .filter(|_| {
                let agreement = document_add_agreement(
                    &mut agent,
                    &given,
                    agents.clone(),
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
                !agreement.contains("genuine")
            })
            .count();
        is_done.store(true, std::sync::atomic::Ordering::Relaxed);
        signed_others
    });
    assert_eq!(signed_others, 0, "signed what it was not given");
}

#[test]
#[serial(jacs_env)]
fn a_key_never_names_a_document_that_another_agent_stored_at_the_same_time() {
    let _environment = Environment::local();
    let mut signer = new_agent();
    let (mut agent, mut other) = agents_with_shared_documents();
    learn_key(&agent, &signer);
    let start = std::sync::Barrier::new(2);
    let mix_ups = (0..200)
        .filter(|_| {
            let given = new_document(&mut signer);
            let same_key = signed_again(&mut signer, &given).to_string();
            std::thread::scope(|threads| {
                threads.spawn(|| {
                    start.wait();
                    let _ = other.load_document(&same_key);
                });
                start.wait();
                // One of the two can fail. If it does not, its key means what it was given.
                agent.load_document(&given.to_string()).is_ok()
            }) && agent
                .get_document(&key_of(&given))
                .is_ok_and(|named| named.value != given)
        })
        .count();
    assert_eq!(mix_ups, 0, "a key named another document");
}

#[test]
#[serial(jacs_env)]
fn no_document_replaces_the_stored_one_if_neither_is_verified() {
    let _environment = Environment::local();
    let (mut signer, mut receiver) = (new_agent(), new_agent());
    let document = new_document(&mut signer);
    receiver.store_jacs_document(&document).expect("store");
    let other = changed(&signer, &document);
    assert!(receiver.load_document(&other.to_string()).is_err());
    assert_eq!(proposal(&receiver, &key_of(&document)), "genuine");
}

#[test]
#[serial(jacs_env)]
fn a_cached_storage_returns_what_is_stored() {
    let _environment = Environment::local();
    let mut signer = new_agent();
    let genuine = new_document(&mut signer);
    let storage = jacs::storage::CachedMultiStorage::new(signer.storage_ref().clone(), true);
    let mut other = signer
        .get_document(&key_of(&genuine))
        .expect("stored document");
    other.value = changed(&signer, &genuine);
    storage.store_document(&other).expect("the first one stays");
    let read = storage.get_document(&key_of(&genuine)).expect("document");
    assert_eq!(read.value, genuine);
}

#[test]
#[serial(jacs_env)]
fn an_update_never_uses_a_stored_document_in_place_of_the_given_one() {
    let _environment = Environment::local();
    let mut agent = new_agent();
    let stored = new_document(&mut agent);
    let given = changed(&agent, &stored);
    let folder = tempfile::tempdir().expect("folder");
    let write = |name: &str, document: &Value| {
        let path = folder.path().join(name);
        std::fs::write(&path, document.to_string()).expect("write document");
        path.to_str().expect("UTF-8 path").to_string()
    };
    let (stored_file, given_file) = (write("a.json", &stored), write("b.json", &given));
    let mut update = |original: &String| {
        jacs::cli_utils::document::update_documents(
            &mut agent, original, original, None, None, None, true, None,
        )
    };
    let error = update(&given_file).expect_err("another document is stored");
    assert!(error.to_string().contains("differs from"), "{error}");
    update(&stored_file).expect("update the stored document");
}

#[cfg(feature = "agreements")]
mod agreement_v2 {
    use super::*;
    use jacs::agreements::v2::{
        AgreementV2Mutation, AgreementV2Role, CreateAgreementV2, apply_with_agent,
        compute_agreement_hash, create_with_agent, sign_with_agent, verify_with_agent,
    };

    fn agreement(owner: &mut Agent, other: &Agent) -> Value {
        let parties: Vec<Value> = [&*owner, other]
            .iter()
            .map(|agent| {
                let id = agent.get_id().expect("agent id");
                json!({
                    "agentId": id.split(':').next().expect("id"),
                    "agentType": "ai",
                    "role": "signer"
                })
            })
            .collect();
        let controllers: Vec<Value> = parties
            .iter()
            .map(|party| party["agentId"].clone())
            .collect();
        let input: CreateAgreementV2 = serde_json::from_value(json!({
            "title": "Delivery",
            "description": "A test agreement",
            "terms": "Deliver on Monday.",
            "termsFormat": "text/plain",
            "status": "proposed",
            "parties": parties,
            "controllers": controllers,
            "signaturePolicy": {"partyQuorum": "all"}
        }))
        .expect("agreement input");
        create_with_agent(owner, input).expect("agreement").value
    }

    fn with_other_terms(agent: &Agent, document: &Value) -> Value {
        let mut value = document.clone();
        value["terms"] = json!("Deliver never.");
        value["jacsAgreementHash"] = compute_agreement_hash(&value).expect("hash").into();
        value["jacsSha256"] = agent.hash_doc(&value).expect("document hash").into();
        value
    }

    #[test]
    #[serial(jacs_env)]
    fn a_changed_agreement_does_not_take_the_place_of_the_genuine_one() {
        let _environment = Environment::local();
        let (mut owner, mut receiver) = (new_agent(), new_agent());
        learn_key(&receiver, &owner);
        let genuine = agreement(&mut owner, &receiver);
        let forged = with_other_terms(&owner, &genuine).to_string();

        let _ = sign_with_agent(&mut receiver, &forged, AgreementV2Role::Signer);
        let _ = apply_with_agent(
            &mut receiver,
            &forged,
            AgreementV2Mutation::SetStatus {
                status: "disputed".to_string(),
            },
        );
        assert!(!is_listed(&mut receiver, &genuine));

        let signed = sign_with_agent(&mut receiver, &genuine.to_string(), AgreementV2Role::Signer)
            .expect("sign the genuine agreement");
        assert_eq!(signed.value["terms"], "Deliver on Monday.");
        assert!(is_listed(&mut receiver, &genuine));
        let stored = receiver.get_document(&key_of(&genuine)).expect("stored");
        assert_eq!(stored.value, genuine);
        let report = verify_with_agent(&mut receiver, &signed.to_string()).expect("verify");
        assert!(report.mathematical_checks_valid, "{:?}", report.errors);
    }

    #[test]
    #[serial(jacs_env)]
    fn agents_with_shared_documents_see_by_key_what_the_other_one_signed() {
        let _environment = Environment::local();
        let (mut first, mut second) = agents_with_shared_documents();
        learn_key(&first, &second);
        learn_key(&second, &first);
        let given = agreement(&mut first, &second);
        first.load_document(&given.to_string()).expect("load");
        second.load_document(&given.to_string()).expect("load");

        let one = sign_with_agent(&mut second, &given.to_string(), AgreementV2Role::Signer)
            .expect("sign");
        assert_ne!(one.getkey(), key_of(&given));
        let seen = first.get_document(&one.getkey()).expect("by key");
        assert_eq!(seen.value, one.value);
        let both = sign_with_agent(&mut first, &seen.value.to_string(), AgreementV2Role::Signer)
            .expect("sign");
        let seen = second.get_document(&both.getkey()).expect("by key");
        let signatures = seen.value["agreementSignatures"].as_array();
        assert_eq!(signatures.map(Vec::len), Some(2));
        for agent in [&first, &second] {
            let named = agent.get_document(&key_of(&given)).expect("by key");
            assert_eq!(named.value, given);
        }
    }

    #[test]
    #[serial(jacs_env)]
    fn an_agreement_is_kept_although_the_call_that_it_was_given_to_fails() {
        let _environment = Environment::local();
        let (mut owner, other, mut outsider) = (new_agent(), new_agent(), new_agent());
        learn_key(&outsider, &owner);

        let given = agreement(&mut owner, &other);
        sign_with_agent(&mut outsider, &given.to_string(), AgreementV2Role::Signer)
            .expect_err("only a party can sign");
        assert!(is_listed(&mut outsider, &given));
        assert_eq!(stored(&outsider, &given), given);

        let given = agreement(&mut owner, &other);
        let mutation = AgreementV2Mutation::SetStatus {
            status: "disputed".to_string(),
        };
        apply_with_agent(&mut outsider, &given.to_string(), mutation)
            .expect_err("only a controller can change it");
        assert_eq!(stored(&outsider, &given), given);
    }

    #[test]
    #[serial(jacs_env)]
    fn an_added_section_does_not_stand_in_the_way_of_an_agreement() {
        let _environment = Environment::local();
        let (mut owner, mut receiver) = (new_agent(), new_agent());
        learn_key(&receiver, &owner);
        let first = agreement(&mut owner, &receiver);
        let second = sign_with_agent(&mut owner, &first.to_string(), AgreementV2Role::Signer)
            .expect("sign")
            .value;
        let section = json!({"agentIDs": [], "signatures": []});
        let edited = with_section(&owner, &first, AGENT_AGREEMENT_FIELDNAME, Some(section));
        receiver.load_document(&edited.to_string()).expect("load");

        // The stored copy has a valid signature, so the chain is complete.
        let report = verify_with_agent(&mut receiver, &second.to_string()).expect("verify");
        assert!(report.mathematical_checks_valid, "{:?}", report.errors);
        assert!(report.chain_fully_verified, "{:?}", report.notes);

        sign_with_agent(&mut receiver, &first.to_string(), AgreementV2Role::Signer)
            .expect("sign the genuine agreement");
        assert_eq!(stored(&receiver, &first), first);
    }

    #[test]
    #[serial(jacs_env)]
    fn an_unverified_copy_of_an_earlier_version_is_no_evidence_against_an_agreement() {
        let _environment = Environment::local();
        let (mut owner, mut receiver) = (new_agent(), new_agent());
        learn_key(&receiver, &owner);
        let first = agreement(&mut owner, &receiver);
        let second = sign_with_agent(&mut owner, &first.to_string(), AgreementV2Role::Signer)
            .expect("sign")
            .value;
        let forged = with_other_terms(&owner, &first);
        receiver.load_document(&forged.to_string()).expect("load");

        let report = verify_with_agent(&mut receiver, &second.to_string()).expect("verify");
        assert!(report.mathematical_checks_valid, "{:?}", report.errors);
        assert!(!report.chain_fully_verified, "{:?}", report.notes);

        receiver.load_document(&first.to_string()).expect("load");
        let report = verify_with_agent(&mut receiver, &second.to_string()).expect("verify");
        assert!(report.chain_fully_verified, "{:?}", report.notes);
    }
}

#[cfg(feature = "conflict")]
#[test]
#[serial(jacs_env)]
fn agents_with_shared_documents_see_by_key_what_the_other_one_changed_in_a_conflict() {
    use jacs::conflict::{Mutation, create, update};
    use jacs::simple::SimpleAgent;
    use std::sync::{Arc, Mutex};

    let _environment = Environment::local();
    let (first, second) = agents_with_shared_documents();
    learn_key(&first, &second);
    learn_key(&second, &first);
    let agents = [first, second].map(|agent| Arc::new(Mutex::new(agent)));
    let simple =
        |agent: &Arc<Mutex<Agent>>| SimpleAgent::from_shared_agent(agent.clone(), None, false);
    let body = json!({
        "title": "Delivery",
        "description": "A test conflict",
        "participants": [{
            "agentId": "018ff6c4-9a42-7dc0-8bf4-bb7f3e100010",
            "agentType": "human",
            "displayName": "Alice",
            "role": "party"
        }],
        "positions": [],
        "divergences": [],
        "phase": "surfacing"
    });
    let given: Value = {
        let created = create(&simple(&agents[0]), body).expect("conflict");
        serde_json::from_str(&created.raw).expect("JSON")
    };
    for agent in &agents {
        let mut agent = agent.lock().expect("agent");
        agent.load_document(&given.to_string()).expect("load");
    }

    let mut latest = given.clone();
    for (changes, reads) in [(1, 0), (0, 1)] {
        let participant = json!({
            "agentId": format!("018ff6c4-9a42-7dc0-8bf4-bb7f3e10002{changes}"),
            "agentType": "human",
            "role": "observer"
        });
        let changed = update(
            &simple(&agents[changes]),
            &latest.to_string(),
            Mutation::AddParticipant(participant),
        )
        .expect("update");
        latest = serde_json::from_str(&changed.raw).expect("JSON");
        assert_ne!(key_of(&latest), key_of(&given));
        let agent = agents[reads].lock().expect("agent");
        let seen = agent.get_document(&key_of(&latest)).expect("by key");
        assert_eq!(seen.value, latest);
        let named = agent.get_document(&key_of(&given)).expect("by key");
        assert_eq!(named.value, given);
    }
}
