//! A signed document contains every file that the caller asked to attach, or signing fails.
//! Extracting the files of a document never touches an agent, a key, the configuration or trust data.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use jacs::agent::Agent;
use jacs::agent::document::DocumentTraits;
use jacs::cli_utils::document::update_documents;
use jacs::config::Config;
use jacs::error::JacsError;
use jacs::shared::document_create;
use jacs::simple::{CreateAgentParams, SimpleAgent};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const TEST_PASSWORD: &str = "TestP@ss123!#";
const DOCUMENT: &str = r#"{"title":"with a file"}"#;

/// A temporary folder with an agent in `agent/`. Files outside `agent/` do not belong to it.
struct Workspace {
    _tmp: TempDir,
    root: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        Self::with_folders("agent/jacs_data", "agent/jacs_keys")
    }

    fn with_folders(data: &str, keys: &str) -> Self {
        let tmp = TempDir::new().expect("temp dir");
        let root = tmp.path().canonicalize().expect("canonical temp dir");
        std::fs::create_dir(root.join("agent")).expect("agent folder");
        let path = |name: &str| root.join(name).to_string_lossy().into_owned();
        SimpleAgent::create_with_params(
            CreateAgentParams::builder()
                .name("file-attachment-test")
                .password(TEST_PASSWORD)
                .algorithm("ring-Ed25519")
                .data_directory(&path(data))
                .key_directory(&path(keys))
                .config_path(&path("agent/jacs.config.json"))
                .build(),
        )
        .expect("create agent");
        Self { _tmp: tmp, root }
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.root.join(name);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create folder");
        std::fs::write(&path, contents).expect("write file");
        path
    }

    fn config(&self) -> Config {
        let path = self.root.join("agent/jacs.config.json");
        Config::from_file(path.to_str().expect("UTF-8 path")).expect("read config")
    }

    fn agent(&self) -> Agent {
        Agent::from_config(self.config(), Some(TEST_PASSWORD)).expect("load agent")
    }

    fn simple_agent(&self) -> SimpleAgent {
        SimpleAgent::from_config(self.config(), Some(TEST_PASSWORD), None).expect("load agent")
    }
}

fn in_memory_agent() -> SimpleAgent {
    SimpleAgent::ephemeral(Some("ed25519"))
        .expect("in-memory agent")
        .0
}

fn text(path: &Path) -> String {
    path.to_str().expect("UTF-8 path").to_string()
}

/// The same path, written from the current folder with `../`.
fn from_current_folder(path: &Path) -> String {
    let current = std::env::current_dir().expect("current folder");
    let up = "../".repeat(current.components().count() - 1);
    format!("{up}{}", text(path).trim_start_matches('/'))
}

fn files(document: &Value) -> &Vec<Value> {
    document["jacsFiles"].as_array().expect("jacsFiles")
}

/// The recorded paths, sorted, with the text that each entry embeds.
fn embedded(document: &Value) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = files(document)
        .iter()
        .map(|file| {
            let compressed = STANDARD
                .decode(file["contents"].as_str().expect("embedded contents"))
                .expect("base64");
            let mut contents = String::new();
            flate2::read::GzDecoder::new(compressed.as_slice())
                .read_to_string(&mut contents)
                .expect("gzip");
            let path = file["path"].as_str().expect("recorded path").to_string();
            (path, contents)
        })
        .collect();
    found.sort();
    found
}

fn entry(path: &str, contents: &str) -> (String, String) {
    (path.to_string(), contents.to_string())
}

#[test]
fn in_memory_agents_embed_the_file_they_sign() {
    let workspace = Workspace::new();
    let report = workspace.write("files/report.txt", "signed contents");
    let agent = in_memory_agent();

    for path in [text(&report), from_current_folder(&report)] {
        let signed = agent.sign_file(&path, true).expect("sign file");
        let document: Value = serde_json::from_str(&signed.raw).expect("signed JSON");
        assert_eq!(
            embedded(&document),
            [entry("report.txt", "signed contents")],
            "attached as {path}"
        );
        let result = agent.verify(&signed.raw).expect("verify");
        assert!(result.valid, "{:?}", result.errors);

        // Anybody with the public key can check the embedded file, too.
        let public_key = agent.get_public_key().expect("public key");
        let result = in_memory_agent()
            .verify_with_key(&signed.raw, public_key)
            .expect("verify with key");
        assert!(result.valid, "{:?}", result.errors);
    }
}

#[test]
fn in_memory_agents_attach_the_folder_and_not_their_own_documents() {
    let workspace = Workspace::new();
    workspace.write("documents/report.txt", "from the folder");
    let agent = in_memory_agent();
    agent
        .sign_message(&json!({"earlier": "document"}))
        .expect("sign message");

    let signed = agent
        .sign_file(&text(&workspace.root.join("documents")), true)
        .expect("sign folder");
    let document: Value = serde_json::from_str(&signed.raw).expect("signed JSON");
    assert_eq!(
        embedded(&document),
        [entry("documents/report.txt", "from the folder")]
    );
}

#[test]
fn a_path_with_parent_folders_is_attached() {
    let workspace = Workspace::new();
    let report = workspace.write("files/report.txt", "signed contents");
    let agent = workspace.simple_agent();
    let path = from_current_folder(&report);
    assert!(path.starts_with("../"));

    let signed = agent.sign_file(&path, true).expect("sign file");
    let document: Value = serde_json::from_str(&signed.raw).expect("signed JSON");
    assert_eq!(
        embedded(&document),
        [entry("report.txt", "signed contents")]
    );
    assert!(agent.verify(&signed.raw).expect("verify").valid);

    // Without embedding, the document has the same name and hash as for the absolute path.
    let relative = agent.sign_file(&path, false).expect("sign file");
    let absolute = agent.sign_file(&text(&report), false).expect("sign file");
    let relative: Value = serde_json::from_str(&relative.raw).expect("signed JSON");
    let absolute: Value = serde_json::from_str(&absolute.raw).expect("signed JSON");
    assert_eq!(files(&relative).len(), 1);
    assert_eq!(relative["jacsFiles"], absolute["jacsFiles"]);
}

#[test]
fn a_path_from_the_current_folder_is_attached_when_the_agent_lives_elsewhere() {
    let workspace = Workspace::new();
    let agent = workspace.simple_agent();

    // Tests run in the folder of this crate.
    let signed = agent
        .sign_file("tests/fixtures/raw/not-fruit.json", true)
        .expect("sign file");
    let document: Value = serde_json::from_str(&signed.raw).expect("signed JSON");
    assert_eq!(
        embedded(&document),
        [entry(
            "not-fruit.json",
            include_str!("fixtures/raw/not-fruit.json")
        )]
    );
}

#[test]
fn a_file_in_the_agent_folder_keeps_its_recorded_path() {
    let workspace = Workspace::new();
    workspace.write("agent/files/report.txt", "signed contents");
    let mut agent = workspace.agent();

    for path in ["files/report.txt", "files", "files/"] {
        let document = agent
            .create_document_and_load(DOCUMENT, Some(vec![path.to_string()]), Some(true))
            .expect("create document");
        assert_eq!(
            embedded(&document.value),
            [entry("files/report.txt", "signed contents")],
            "attached as {path}"
        );
    }
}

#[test]
fn a_folder_is_attached_with_every_file_at_its_place_in_the_folder() {
    let workspace = Workspace::new();
    workspace.write("files/a/readme.txt", "first");
    workspace.write("files/b/readme.txt", "second");
    // This name starts like the agent folder but is not inside it.
    workspace.write("agent-files/readme.txt", "third");
    let mut agent = workspace.agent();

    let folder = workspace.root.join("files");
    for path in [text(&folder), from_current_folder(&folder)] {
        let expected = [
            entry("files/a/readme.txt", "first"),
            entry("files/b/readme.txt", "second"),
        ];
        let document = agent
            .create_document_and_load(DOCUMENT, Some(vec![path.clone()]), Some(true))
            .expect("create document");
        assert_eq!(embedded(&document.value), expected, "attached as {path}");

        let created = document_create(
            &mut agent,
            DOCUMENT,
            None,
            None,
            true,
            Some(&path),
            Some(true),
        )
        .expect("create document");
        let created: Value = serde_json::from_str(&created).expect("signed JSON");
        assert_eq!(embedded(&created), expected, "attached as {path}");
    }

    let neighbour = text(&workspace.root.join("agent-files"));
    let document = agent
        .create_document_and_load(DOCUMENT, Some(vec![neighbour]), Some(true))
        .expect("create document");
    assert_eq!(
        embedded(&document.value),
        [entry("agent-files/readme.txt", "third")]
    );
}

#[test]
fn a_file_that_cannot_be_read_is_never_left_out() {
    let workspace = Workspace::new();
    workspace.write("agent/input.txt", "contents");
    let missing = text(&workspace.root.join("files/missing.txt"));
    let mut persistent = workspace.agent();
    let mut in_memory = Agent::ephemeral("ring-Ed25519").expect("in-memory agent");
    in_memory
        .create_agent_and_load(
            &jacs::create_minimal_blank_agent("ai".to_string(), None, None, None)
                .expect("agent document"),
            true,
            Some("ring-Ed25519"),
        )
        .expect("create in-memory agent");

    for path in [
        missing.as_str(),
        "missing.txt",
        "../missing.txt",
        "missing/../missing.txt",
    ] {
        for embed in [None, Some(false), Some(true)] {
            for agent in [&mut persistent, &mut in_memory] {
                let before = agent.get_document_keys().len();

                let error = agent
                    .create_document_and_load(DOCUMENT, Some(vec![path.to_string()]), embed)
                    .expect_err("a missing file must stop signing");
                assert!(
                    matches!(&error, JacsError::FileNotFound { path: named } if named == path),
                    "unexpected error for {path}: {error}"
                );

                let error = document_create(agent, DOCUMENT, None, None, true, Some(path), embed)
                    .expect_err("a missing file must stop signing");
                assert!(
                    error.to_string().contains(path),
                    "unexpected error: {error}"
                );

                assert_eq!(agent.get_document_keys().len(), before);
            }
        }
    }

    // One missing file is enough, also after a file that is there.
    let both = vec!["input.txt".to_string(), missing];
    persistent
        .create_document_and_load(DOCUMENT, Some(both), Some(true))
        .expect_err("a missing file must stop signing");
}

#[test]
fn an_empty_folder_attaches_nothing() {
    let workspace = Workspace::new();
    let outside = workspace.root.join("empty");
    std::fs::create_dir(&outside).expect("empty folder");
    std::fs::create_dir(workspace.root.join("agent/empty")).expect("empty folder");
    let mut agent = workspace.agent();

    for path in [text(&outside), "empty".to_string()] {
        let document = agent
            .create_document_and_load(DOCUMENT, Some(vec![path.clone()]), Some(true))
            .expect("create document");
        assert_eq!(document.value["jacsFiles"], json!([]));

        let created = document_create(
            &mut agent,
            DOCUMENT,
            None,
            None,
            true,
            Some(&path),
            Some(true),
        )
        .expect("create document");
        let created: Value = serde_json::from_str(&created).expect("signed JSON");
        assert!(created.get("jacsFiles").is_none());
        assert_eq!(agent.parse_attachement_arg(Some(&path)), None);
    }
}

#[test]
fn in_memory_agents_do_not_record_a_file_they_could_not_check_later() {
    let workspace = Workspace::new();
    let report = workspace.write("files/report.txt", "contents");
    let agent = in_memory_agent();

    let signed = agent.sign_file(&text(&report), false).expect("sign file");
    let document: Value = serde_json::from_str(&signed.raw).expect("signed JSON");
    assert_eq!(document["jacsFiles"], json!([]));
    let result = agent.verify(&signed.raw).expect("verify");
    assert!(result.valid, "{:?}", result.errors);
}

#[test]
fn an_update_attaches_the_file_or_fails() {
    let workspace = Workspace::new();
    let report = workspace.write("files/report.txt", "signed contents");
    std::fs::create_dir(workspace.root.join("empty")).expect("empty folder");
    let mut agent = workspace.agent();
    let original = agent
        .create_document_and_load(r#"{"jacsLevel":"artifact"}"#, None, None)
        .expect("create document");
    let original_text = original.value.to_string();

    for path in [
        text(&report),
        from_current_folder(&report),
        text(&workspace.root.join("files")),
    ] {
        // This is what the command line does with `--attach`.
        let attachments = agent.parse_attachement_arg(Some(&path));
        let updated = agent
            .update_document(&original.getkey(), &original_text, attachments, Some(true))
            .expect("update document");
        let attached = embedded(&updated.value);
        assert_eq!(attached.len(), 1, "attached as {path}");
        assert_eq!(attached[0].1, "signed contents");
    }

    let missing = text(&workspace.root.join("files/missing.txt"));
    let attachments = agent.parse_attachement_arg(Some(&missing));
    assert_eq!(attachments, Some(vec![missing.clone()]));
    let saved = text(&workspace.write("original.json", &original_text));
    update_documents(
        &mut agent,
        &saved,
        &saved,
        None,
        attachments.clone(),
        Some(true),
        true,
        None,
    )
    .expect_err("the command must fail without a panic");
    let empty = text(&workspace.root.join("empty"));
    for attachments in [attachments, Some(vec![empty])] {
        agent
            .update_document(&original.getkey(), &original_text, attachments, Some(true))
            .expect_err("an update must not leave out a file");
    }
}

#[cfg(unix)]
#[test]
fn a_link_keeps_its_own_name() {
    let workspace = Workspace::new();
    let report = workspace.write("files/report-v3.txt", "signed contents");
    let link = workspace.root.join("files/latest.txt");
    std::os::unix::fs::symlink(report, &link).expect("create link");

    let signed = in_memory_agent()
        .sign_file(&from_current_folder(&link), true)
        .expect("sign file");
    let document: Value = serde_json::from_str(&signed.raw).expect("signed JSON");
    assert_eq!(
        embedded(&document),
        [entry("latest.txt", "signed contents")]
    );
}

/// A document that nobody signed, with one embedded file for each of `paths`.
fn with_files(agent: &mut Agent, paths: &[&str], contents: &str) -> String {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), Default::default());
    encoder.write_all(contents.as_bytes()).expect("gzip");
    let contents = STANDARD.encode(encoder.finish().expect("gzip"));

    let mut value = agent
        .create_document_and_load(DOCUMENT, None, None)
        .expect("create document")
        .value;
    value["jacsId"] = json!(uuid::Uuid::new_v4().to_string());
    value["jacsSignature"]["signature"] = json!("AAAA");
    value["jacsFiles"] = paths
        .iter()
        .map(|path| {
            json!({
                "mimetype": "text/plain",
                "path": path,
                "embed": true,
                "contents": contents,
                "sha256": jacs::crypt::hash::hash_bytes(contents.as_bytes()),
            })
        })
        .collect();
    value["jacsSha256"] = json!(agent.hash_doc(&value).expect("hash document"));
    value.to_string()
}

/// Extracts the files of such a document.
fn extract(agent: &mut Agent, paths: &[&str], contents: &str) -> Result<(), JacsError> {
    let document = with_files(agent, paths, contents);
    let document = agent.load_document(&document).expect("load document");
    agent.save_document(&document.getkey(), None, Some(true), Some(true))
}

/// Every file below `folder` with its contents.
fn snapshot(folder: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for item in std::fs::read_dir(folder).expect("read folder") {
        let path = item.expect("folder item").path();
        if path.is_dir() {
            found.extend(snapshot(&path));
        } else {
            let contents = std::fs::read(&path).expect("read file");
            found.push((path, contents));
        }
    }
    found.sort();
    found
}

/// Every one of `paths` is refused, and so is every other file of the same document.
fn assert_refused(workspace: &Workspace, agent: &mut Agent, paths: &[&str]) {
    let before = snapshot(&workspace.root);
    for path in paths {
        let error = extract(agent, &["notes/first.txt", path], "replaced")
            .expect_err(&format!("{path} must be refused"));
        assert!(error.to_string().contains(path), "{error}");
    }
    let after = snapshot(&workspace.root);
    // Loading a document stores it. Nothing else may change.
    let changed: Vec<_> = after
        .iter()
        .filter(|file| !before.contains(file))
        .filter(|(path, _)| {
            !path
                .components()
                .any(|part| part.as_os_str() == "documents")
        })
        .map(|(path, _)| path)
        .collect();
    assert!(changed.is_empty(), "changed files: {changed:?}");
}

#[test]
fn extraction_never_writes_to_the_agent_or_its_keys() {
    let workspace = Workspace::new();
    let mut agent = workspace.agent();
    let config: Value = serde_json::from_slice(
        &std::fs::read(workspace.root.join("agent/jacs.config.json")).expect("read config"),
    )
    .expect("config JSON");
    let id = config["jacs_agent_id_and_version"].as_str().expect("id");
    assert!(
        workspace
            .root
            .join(format!("agent/jacs_data/agent/{id}.json"))
            .is_file()
    );

    let identity = format!("agent/{id}.json");
    let other_case = format!("Agent/{id}.json");
    let doubled = format!("agent//{id}.json");
    let dotted = format!("./agent/{id}.json");
    let inner_dot = format!("agent/./{id}.json");
    assert_refused(
        &workspace,
        &mut agent,
        &[
            &identity,
            &other_case,
            &doubled,
            &dotted,
            &inner_dot,
            "agent/new/nested.json",
            "public_keys",
            "public_keys/new.pem",
            "PUBLIC_KEYS/new.pem",
            "public_keys./new.pem",
            "public_key\u{17f}/new.pem",
            "public_keys/new.enc_type",
        ],
    );
}

#[test]
fn extraction_works_beside_the_keys_when_they_share_the_data_folder() {
    let workspace = Workspace::with_folders("agent/store", "agent/store");
    let mut agent = workspace.agent();
    assert_refused(
        &workspace,
        &mut agent,
        &[
            "jacs.private.pem.enc",
            "jacs.public.pem",
            "JACS.Private.pem.enc",
            "jacs.keyring.json",
            ".jacs_rotation_journal.json",
        ],
    );
    extract(&mut agent, &["report.txt", "notes/report.txt"], "text").expect("extract");
    for name in ["report.txt", "notes/report.txt"] {
        let extracted = workspace.root.join("agent/store").join(name);
        assert_eq!(std::fs::read_to_string(extracted).expect("file"), "text");
    }
}

#[cfg(unix)]
#[test]
fn extraction_does_not_follow_a_link_to_a_reserved_folder() {
    let workspace = Workspace::new();
    let mut agent = workspace.agent();
    let data = workspace.root.join("agent/jacs_data");
    for (target, link) in [
        ("../jacs_keys", "keys-link"),
        ("..", "parent-link"),
        ("agent", "agent-link"),
        ("../jacs.config.json", "config-link"),
    ] {
        std::os::unix::fs::symlink(target, data.join(link)).expect("create link");
    }
    let before = std::fs::read(workspace.root.join("agent/jacs.config.json")).expect("config");
    for path in [
        "keys-link/jacs.private.pem.enc",
        "keys-link/new.pem",
        "parent-link/jacs.config.json",
        "parent-link/jacs_keys/jacs.public.pem",
        "parent-link/jacs_data/public_keys/new.pem",
        "agent-link/new.json",
        "config-link",
    ] {
        extract(&mut agent, &[path], "replaced").expect_err(&format!("{path} must be refused"));
    }
    let after = std::fs::read(workspace.root.join("agent/jacs.config.json")).expect("config");
    assert_eq!(before, after);
    assert!(!workspace.root.join("agent/jacs_keys/new.pem").exists());
    assert!(!data.join("public_keys/new.pem").exists());
    assert!(!data.join("agent/new.json").exists());
}

#[test]
fn extraction_writes_other_files_as_before() {
    let workspace = Workspace::new();
    let mut agent = workspace.agent();
    let data = workspace.root.join("agent/jacs_data");
    let names = [
        "report.txt",
        "agent.txt",
        "agents/report.txt",
        "public_keys.txt",
        "notes/agent/report.txt",
        "notes/public_keys/key.pem",
        "jacs.config.json.txt",
    ];
    extract(&mut agent, &names, "first").expect("extract");
    extract(&mut agent, &names, "second").expect("extract again");

    for name in names {
        let path = data.join(name);
        assert_eq!(std::fs::read_to_string(&path).expect("file"), "second");
        // The earlier file is kept under a new name.
        let start = format!("{}.", text(&path));
        let backups: Vec<_> = snapshot(path.parent().expect("folder"))
            .into_iter()
            .filter(|(path, _)| text(path).starts_with(&start) && text(path).ends_with(".bkp"))
            .collect();
        assert_eq!(backups.len(), 1, "{name}");
        assert_eq!(backups[0].1, b"first");
    }
}

#[cfg(unix)]
#[test]
#[serial_test::serial(jacs_env)]
fn extraction_through_a_link_stays_in_the_data_directory() {
    use std::os::unix::fs::symlink;

    let workspace = Workspace::new();
    let mut agent = workspace.agent();
    let path = |name: &str| workspace.root.join(name);
    let data = path("agent/jacs_data");
    let kept = workspace.write("disk/kept.txt", "kept");
    std::fs::create_dir(path("disk2")).expect("create folder");
    std::fs::create_dir_all(data.join("notes")).expect("create folder");
    for (target, link) in [
        (path("disk"), "out"),
        (path("not-there-yet"), "new"),
        (data.join("new"), "chain"),
        (path("disk2"), "allowed"),
        (path("agent"), "parent"),
        (data.join("notes"), "inside"),
        (kept.clone(), "kept.txt"),
    ] {
        symlink(target, data.join(link)).expect("create link");
    }

    let outside = ["out/a.txt", "out/sub/a.txt", "new/a.txt", "chain/a.txt"];
    for name in outside {
        let error = extract(&mut agent, &["first.txt", name], "text").expect_err(name);
        let error = error.to_string();
        assert!(error.contains(name), "{error}");
        assert!(error.contains("JACS_EXTRACT_DIRECTORIES"), "{error}");
    }
    assert!(!data.join("first.txt").exists());
    assert_eq!(snapshot(&path("disk")), [(kept.clone(), b"kept".to_vec())]);
    assert!(!path("not-there-yet").exists());

    // A link to another place in the data directory is no way out. A link with the name of the
    // file is replaced, like any other file.
    extract(&mut agent, &["inside/a.txt", "kept.txt"], "text").expect("extract");
    let read = |path: PathBuf| std::fs::read_to_string(path).expect("read file");
    assert_eq!(read(data.join("notes/a.txt")), "text");
    assert_eq!(read(data.join("kept.txt")), "text");
    assert_eq!(read(kept), "kept");

    // The setting opens the folders that it names, and no key or configuration in them.
    std::fs::create_dir(path("not-there-yet")).expect("create folder");
    let folders = std::env::join_paths([path("disk2"), path("not-there-yet"), path("agent")])
        .expect("list of folders");
    let folders = folders.to_str().expect("UTF-8 path");
    jacs::storage::jenv::set_env_var("JACS_EXTRACT_DIRECTORIES", folders).expect("set");
    let allowed = extract(&mut agent, &["allowed/sub/a.txt", "chain/a.txt"], "text");
    let refused = [
        "out/a.txt",
        "parent/jacs_keys/new.pem",
        "parent/jacs.config.json",
    ]
    .map(|name| (name, extract(&mut agent, &[name], "text").is_err()));
    jacs::storage::jenv::clear_env_var("JACS_EXTRACT_DIRECTORIES").expect("clear");
    allowed.expect("extract to the named folders");
    assert_eq!(read(path("disk2/sub/a.txt")), "text");
    assert_eq!(read(path("not-there-yet/a.txt")), "text");
    assert_eq!(
        refused.map(|(_, refused)| refused),
        [true; 3],
        "{refused:?}"
    );
}

/// The other names that macOS has for a path. No link leads from one to the other.
#[cfg(target_os = "macos")]
fn second_names(path: &Path) -> Vec<PathBuf> {
    let starts = ["/System/Volumes/Data", "/.nofollow"];
    let names = starts.map(|start| PathBuf::from(format!("{start}{}", text(path))));
    let names: Vec<PathBuf> = names.into_iter().filter(|name| name.exists()).collect();
    assert!(!names.is_empty(), "no second name for {path:?}");
    names
}

#[cfg(target_os = "macos")]
#[test]
#[serial_test::serial(jacs_env)]
fn extraction_knows_the_files_of_the_agent_by_every_name() {
    let workspace = Workspace::with_folders("agent/jacs_data", "agent/jacs_data/keys");
    let folder = workspace.root.join("agent");
    let private_key = "keys/jacs.private.pem.enc";
    let mut agent = workspace.agent();
    for (number, second) in second_names(&folder).iter().enumerate() {
        // The data directory has the second name, and the keys in it have the first.
        let mut config = workspace.config();
        config
            .set_runtime_filesystem_directories(
                &text(&second.join("jacs_data")),
                &text(&folder.join("jacs_data/keys")),
            )
            .expect("set the directories");
        let mut other = Agent::from_config(config, Some(TEST_PASSWORD)).expect("load agent");
        let mut extract_with_other = |name: &str| {
            let document = with_files(&mut agent, &[name], "text");
            let document = other.read_document(&document).expect("read document");
            other.save_given_document(&document, None, Some(true), Some(true))
        };
        extract_with_other("notes/a.txt").expect("other files are written");
        let result = extract_with_other(private_key);
        assert!(result.is_err(), "wrote a key below {second:?}");

        // A link leads to the second name, and the setting allows it.
        let link = format!("second-{number}");
        let path = folder.join("jacs_data").join(&link);
        std::os::unix::fs::symlink(second, &path).expect("create link");
        jacs::storage::jenv::set_env_var("JACS_EXTRACT_DIRECTORIES", &text(second)).expect("set");
        let mut extract_by_link =
            |name: &str| extract(&mut agent, &[&format!("{link}/{name}")], "text");
        let written = extract_by_link(&format!("other-{number}.txt"));
        let results = [
            "jacs.config.json",
            "jacs_data/agent/new.json",
            "jacs_data/public_keys/new.pem",
            "jacs_data/keys/jacs.private.pem.enc",
            "documents/new:1.json",
        ]
        .map(|name| (name, extract_by_link(name)));
        jacs::storage::jenv::clear_env_var("JACS_EXTRACT_DIRECTORIES").expect("clear");
        // macOS does not follow a link to each of these names.
        assert!(written.is_ok() || !path.is_dir(), "{written:?}");
        for (name, result) in results {
            assert!(result.is_err(), "wrote {name} by a link to {second:?}");
        }
    }
}

#[cfg(unix)]
#[test]
fn extraction_works_when_the_data_directory_is_a_link() {
    let workspace = Workspace::new();
    let data = workspace.root.join("agent/jacs_data");
    let moved = workspace.root.join("disk/jacs_data");
    std::fs::create_dir(workspace.root.join("disk")).expect("create folder");
    std::fs::rename(&data, &moved).expect("move the data directory");
    std::os::unix::fs::symlink(&moved, &data).expect("create link");

    let mut agent = workspace.agent();
    extract(&mut agent, &["report.txt", "notes/report.txt"], "text").expect("extract");
    for name in ["report.txt", "notes/report.txt"] {
        let extracted = std::fs::read_to_string(moved.join(name)).expect("file");
        assert_eq!(extracted, "text");
    }
    assert_refused(
        &workspace,
        &mut agent,
        &["agent/new.json", "public_keys/new.pem"],
    );
}
