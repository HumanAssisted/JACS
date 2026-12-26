//! The private key that a stored agent keeps unlocked between signatures if it
//! was told to.
//!
//! The password is resolved for every signature; only the slow key derivation
//! is skipped. Which key a signature really used is covered by the unit tests
//! in `src/agent/mod.rs`, and that nothing is kept by default by
//! `key_in_memory.rs`.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use jacs::agent::Agent;
use jacs::agent::boilerplate::BoilerPlate;
use jacs::crypt::KeyManager;
use jacs::crypt::aes_encrypt::decrypt_private_key_secure_with_password;
use jacs::crypt::hash::hash_public_key;
use jacs::keystore::RotationJournal;
use jacs::simple::{CreateAgentParams, SimpleAgent, advanced};
use serde_json::json;
use serial_test::serial;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const PASSWORD: &str = "TestP@ss123!#";
const NEW_PASSWORD: &str = "An0ther!TestP@ss";
const PASSWORD_ENV: &str = "JACS_PRIVATE_KEY_PASSWORD";
const PASSWORD_FILE_ENV: &str = "JACS_PASSWORD_FILE";
const KEEP_ENV: &str = "JACS_KEEP_KEY_UNLOCKED";

/// Sets environment variables and restores the old values on drop.
struct Env(Vec<(&'static str, Option<String>)>);

impl Env {
    /// The operator lets agents keep their key.
    fn keeping() -> Self {
        let mut env = Self::new();
        env.set(KEEP_ENV, Some("true"));
        env
    }

    fn new() -> Self {
        let mut env = Self(Vec::new());
        // Never ask the keychain of the machine that runs the tests.
        env.set("JACS_KEYCHAIN_BACKEND", Some("disabled"));
        env.set(PASSWORD_ENV, Some(PASSWORD));
        env.set(PASSWORD_FILE_ENV, None);
        env.set(KEEP_ENV, None);
        env
    }

    fn set(&mut self, name: &'static str, value: Option<&str>) {
        if self.0.iter().all(|(known, _)| *known != name) {
            self.0.push((name, std::env::var(name).ok()));
        }
        // SAFETY: every test in this file is #[serial].
        match value {
            Some(value) => unsafe { std::env::set_var(name, value) },
            None => unsafe { std::env::remove_var(name) },
        }
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        for (name, old) in &self.0 {
            // SAFETY: every test in this file is #[serial].
            match old {
                Some(old) => unsafe { std::env::set_var(name, old) },
                None => unsafe { std::env::remove_var(name) },
            }
        }
    }
}

/// A stored agent on disk, protected by [`PASSWORD`].
struct Stored {
    agent: SimpleAgent,
    agent_id: String,
    version: String,
    root: PathBuf,
    _dir: tempfile::TempDir,
}

impl Stored {
    fn new(algorithm: &str) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().canonicalize().expect("canonical temp dir");
        let path = |name: &str| root.join(name).to_str().unwrap().to_string();
        let params = CreateAgentParams::builder()
            .name("unlocked-key")
            .password(PASSWORD)
            .algorithm(algorithm)
            .data_directory(&path("jacs_data"))
            .key_directory(&path("jacs_keys"))
            .config_path(&path("jacs.config.json"))
            .build();
        let (agent, info) = SimpleAgent::create_with_params(params).expect("create agent");
        Self {
            agent,
            agent_id: info.agent_id,
            version: info.version,
            root,
            _dir: dir,
        }
    }

    fn config(&self) -> String {
        let path = self.root.join("jacs.config.json");
        path.to_str().unwrap().to_string()
    }

    fn private_key_file(&self) -> PathBuf {
        self.root.join("jacs_keys/jacs.private.pem.enc")
    }

    /// The same identity as a low-level agent that takes its password from the
    /// environment or a file.
    fn load(&self) -> Agent {
        let mut agent = jacs::get_empty_agent();
        agent.load_by_config(self.config()).expect("load agent");
        agent
    }
}

fn verifies(agent: &Agent, signature: &str, public_key: Vec<u8>) -> bool {
    let algorithm = agent.get_key_algorithm().cloned();
    agent
        .verify_string("text", signature, public_key, algorithm)
        .is_ok()
}

fn assert_signs(agent: &mut Agent) {
    let signature = agent.sign_string("text").expect("sign");
    let public_key = agent.get_public_key().expect("public key");
    assert!(verifies(agent, &signature, public_key));
}

fn assert_refuses(agent: &mut Agent, reason: &str) {
    for error in [
        agent.sign_string("text").expect_err("sign_string"),
        agent.sign_batch(&["text"]).expect_err("sign_batch"),
        agent.sign_bytes(b"text").expect_err("sign_bytes"),
    ] {
        let error = error.to_string();
        assert!(error.contains("could not decrypt private key"), "{error}");
        assert!(error.contains(reason), "{error}");
    }
    assert!(!agent.has_unlocked_key());
}

#[test]
#[serial(jacs_env)]
fn password_from_the_environment_is_needed_for_every_signature() {
    let mut env = Env::keeping();
    let stored = Stored::new("ring-Ed25519");
    let mut agent = stored.load();

    assert_signs(&mut agent);
    assert!(agent.has_unlocked_key());
    env.set(PASSWORD_ENV, None);
    assert_refuses(&mut agent, "No private key password available");

    env.set(PASSWORD_ENV, Some(PASSWORD));
    assert_signs(&mut agent);
    env.set(PASSWORD_ENV, Some(NEW_PASSWORD));
    assert_refuses(&mut agent, "password");

    env.set(PASSWORD_ENV, Some(PASSWORD));
    assert_signs(&mut agent);
    env.set(PASSWORD_ENV, Some(" "));
    assert_refuses(&mut agent, "empty or whitespace-only");

    env.set(PASSWORD_ENV, Some(PASSWORD));
    assert_signs(&mut agent);
}

#[cfg(unix)]
#[test]
#[serial(jacs_env)]
fn password_file_is_read_for_every_signature() {
    use std::os::unix::fs::PermissionsExt;

    let mut env = Env::keeping();
    let stored = Stored::new("ring-Ed25519");
    let file = stored.root.join("password");
    let write = |password: &str| {
        std::fs::write(&file, password).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    write(PASSWORD);
    env.set(PASSWORD_ENV, None);
    env.set(PASSWORD_FILE_ENV, file.to_str());
    let mut agent = stored.load();

    assert_signs(&mut agent);
    assert!(agent.has_unlocked_key());
    write(NEW_PASSWORD);
    assert_refuses(&mut agent, "password");

    write(PASSWORD);
    assert_signs(&mut agent);
    // The checks on the file itself still apply as well.
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_refuses(&mut agent, "insecure permissions");

    write(PASSWORD);
    assert_signs(&mut agent);
    std::fs::remove_file(&file).unwrap();
    assert_refuses(&mut agent, "No private key password available");
}

#[test]
#[serial(jacs_env)]
fn agent_password_is_needed_for_every_signature() {
    let mut env = Env::keeping();
    let stored = Stored::new("ring-Ed25519");
    env.set(PASSWORD_ENV, None);
    let config = jacs::config::Config::from_file(&stored.config()).unwrap();
    let mut agent = Agent::from_config(config, Some(PASSWORD)).unwrap();

    assert_signs(&mut agent);
    assert!(agent.has_unlocked_key());
    agent.set_password(None);
    assert_refuses(&mut agent, "No private key password available");
    agent.set_password(Some(NEW_PASSWORD.to_string()));
    assert_refuses(&mut agent, "password");
    agent.set_password(Some(PASSWORD.to_string()));
    assert_signs(&mut agent);
}

#[test]
#[serial(jacs_env)]
fn environment_switches_it_on_and_off() {
    let mut env = Env::new();
    let stored = Stored::new("ring-Ed25519");
    let mut agent = stored.load();

    assert_signs(&mut agent);
    assert!(!agent.has_unlocked_key(), "off by default");
    env.set(KEEP_ENV, Some("true"));
    assert_signs(&mut agent);
    assert!(agent.has_unlocked_key());
    // It applies to a running process from the next signature on.
    env.set(KEEP_ENV, None);
    assert_signs(&mut agent);
    assert!(!agent.has_unlocked_key());

    env.set(KEEP_ENV, Some("false"));
    // The method cannot undo the decision of the operator.
    agent.set_keep_key_unlocked(true);
    assert_signs(&mut agent);
    assert!(!agent.has_unlocked_key());
    env.set(KEEP_ENV, None);
    assert_signs(&mut agent);
    assert!(agent.has_unlocked_key());

    // One agent can stay without it.
    env.set(KEEP_ENV, Some("true"));
    agent.set_keep_key_unlocked(false);
    assert_signs(&mut agent);
    assert!(!agent.has_unlocked_key());
}

#[test]
#[serial(jacs_env)]
fn methods_forget_the_key_and_switch_it_on_and_off() {
    let _env = Env::new();
    let stored = Stored::new("ring-Ed25519");
    let mut agent = stored.load();
    assert_eq!(agent.keep_key_unlocked(), None);
    assert_signs(&mut agent);
    assert!(!agent.has_unlocked_key(), "off by default");

    agent.set_keep_key_unlocked(true);
    assert!(
        !agent.has_unlocked_key(),
        "only a signature unlocks the key"
    );
    assert_signs(&mut agent);
    assert!(agent.has_unlocked_key());
    agent.forget_unlocked_key();
    assert!(!agent.has_unlocked_key());
    assert_signs(&mut agent);
    assert!(agent.has_unlocked_key());

    agent.set_keep_key_unlocked(false);
    assert!(!agent.has_unlocked_key());
    assert_signs(&mut agent);
    assert!(!agent.has_unlocked_key());

    // Loading again changes nothing.
    for keep in [false, true] {
        agent.set_keep_key_unlocked(keep);
        agent.load_by_config(stored.config()).unwrap();
        assert_eq!(agent.keep_key_unlocked(), Some(keep));
        assert_signs(&mut agent);
        assert_eq!(agent.has_unlocked_key(), keep);
    }
}

#[cfg(unix)]
#[test]
#[serial(jacs_env)]
fn a_key_is_not_kept_in_memory_that_cannot_be_locked() {
    use jacs::crypt::private_key::LockedVec;

    let _env = Env::keeping();
    let stored = Stored::new("ring-Ed25519");
    let mut agent = stored.load();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain calls, and every test in this file is #[serial].
    unsafe { assert_eq!(libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit), 0) };
    let nothing = libc::rlimit {
        rlim_cur: 0,
        ..limit
    };
    unsafe { assert_eq!(libc::setrlimit(libc::RLIMIT_MEMLOCK, &nothing), 0) };
    // A privileged user has no limit.
    let limited = !LockedVec::new(vec![1]).is_locked();
    let signature = agent.sign_string("text");
    let has_key = agent.has_unlocked_key();
    unsafe { assert_eq!(libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit), 0) };

    let public_key = agent.get_public_key().unwrap();
    assert!(verifies(&agent, &signature.unwrap(), public_key));
    assert_eq!(has_key, !limited);
    if limited {
        assert_eq!(
            agent.keep_key_unlocked(),
            None,
            "failed mlock must not clobber the explicit setting"
        );
        // Even after restoring the limit, it tries only once until explicitly re-enabled.
        assert_signs(&mut agent);
        assert!(!agent.has_unlocked_key(), "it tries only once");
        agent.set_keep_key_unlocked(true);
        assert_signs(&mut agent);
        assert!(agent.has_unlocked_key());
    }
}

#[test]
#[serial(jacs_env)]
fn loading_again_forgets_the_key() {
    let _env = Env::keeping();
    let stored = Stored::new("ring-Ed25519");
    let mut agent = stored.load();

    assert_signs(&mut agent);
    agent.load_by_config(stored.config()).unwrap();
    assert!(!agent.has_unlocked_key());

    assert_signs(&mut agent);
    agent.load_by_config_file_only(stored.config()).unwrap();
    assert!(!agent.has_unlocked_key());
    assert_signs(&mut agent);

    // A load that fails changes nothing.
    assert!(agent.load_by_config("no-such-file.json".into()).is_err());
    assert!(agent.has_unlocked_key());
    assert_signs(&mut agent);
}

#[test]
#[serial(jacs_env)]
fn rotation_signs_with_the_right_keys_while_one_is_kept() {
    let _env = Env::keeping();
    let stored = Stored::new("pq2025");
    let mut agent = stored.load();
    assert_signs(&mut agent);
    let old_public_key = agent.get_public_key().unwrap();
    assert!(agent.has_unlocked_key());

    let (_, new_public_key, document) = agent.rotate_self(None).unwrap();
    assert_ne!(new_public_key, old_public_key);
    // The proof is signed with the old key, everything after it with the new.
    Agent::verify_transition_proof(&document["jacsKeyRotationProof"], &old_public_key).unwrap();
    let signature = agent.sign_string("text").unwrap();
    assert!(verifies(&agent, &signature, new_public_key));
    assert!(!verifies(&agent, &signature, old_public_key));
}

#[test]
#[serial(jacs_env)]
fn rotation_and_crash_recovery_work_while_a_key_is_kept() {
    let _env = Env::keeping();
    let stored = Stored::new("pq2025");
    let mut other = stored.load();
    assert_signs(&mut other);
    let old_public_key = other.get_public_key().unwrap();

    stored.agent.sign_message(&json!({"before": 1})).unwrap();
    let config_before = std::fs::read_to_string(stored.config()).unwrap();
    advanced::rotate(&stored.agent, None).unwrap();
    let signed = stored.agent.sign_message(&json!({"after": 1})).unwrap();
    assert!(stored.agent.verify(&signed.raw).unwrap().valid);

    // As after a crash: the new agent is saved, the config is still the old.
    std::fs::write(stored.config(), config_before).unwrap();
    let key_directory = stored.root.join("jacs_keys");
    RotationJournal::create(
        key_directory.to_str().unwrap(),
        &stored.agent_id,
        &stored.version,
        &hash_public_key(&old_public_key),
        "pq2025",
        &stored.config(),
    )
    .unwrap()
    .advance("agent_saved")
    .unwrap();

    // This agent still holds the old key when it recovers.
    assert!(other.has_unlocked_key());
    other.load_by_config(stored.config()).unwrap();
    assert_ne!(other.get_public_key().unwrap(), old_public_key);
    assert_signs(&mut other);
    other.verify_self_signature().unwrap();
}

#[test]
#[serial(jacs_env)]
fn reencryption_works_as_before_while_a_key_is_kept() {
    let mut env = Env::keeping();
    let stored = Stored::new("ring-Ed25519");
    let sign = |agent: &SimpleAgent| agent.sign_message(&json!({"n": 1}));
    sign(&stored.agent).unwrap();
    advanced::reencrypt_key(&stored.agent, PASSWORD, NEW_PASSWORD).unwrap();
    // Re-encryption replaces the loaded encrypted key and wipes the unlocked cache,
    // so the superseded password no longer works on the loaded agent.
    assert!(sign(&stored.agent).is_err());

    assert!(SimpleAgent::load(Some(&stored.config()), None).is_err());
    env.set(PASSWORD_ENV, Some(NEW_PASSWORD));
    // Once the password matches the re-encrypted key, the loaded agent signs again.
    sign(&stored.agent).unwrap();
    sign(&SimpleAgent::load(Some(&stored.config()), None).unwrap()).unwrap();
}

#[test]
#[serial(jacs_env)]
fn one_stored_agent_signs_from_several_threads() {
    let _env = Env::keeping();
    let stored = Stored::new("ring-Ed25519");
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let agent = &stored.agent;
            scope.spawn(move || {
                for n in 0..5 {
                    let content = json!({"thread": thread, "n": n});
                    let signed = agent.sign_message(&content).unwrap();
                    assert!(agent.verify(&signed.raw).unwrap().valid);
                }
            });
        }
    });
}

/// Everything that was logged.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every form in which 32 secret bytes could show up in a text or a file.
fn traces(secret: &[u8]) -> Vec<Vec<u8>> {
    let decimal: Vec<String> = secret.iter().map(u8::to_string).collect();
    let mut forms = vec![
        secret.to_vec(),
        hex::encode(secret).into_bytes(),
        hex::encode_upper(secret).into_bytes(),
        decimal.join(", ").into_bytes(),
        decimal.join(",").into_bytes(),
    ];
    // Base64 of a longer value that contains the secret, for each alignment.
    for start in 0..3 {
        forms.push(STANDARD.encode(&secret[start..start + 27]).into_bytes());
    }
    forms
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|part| part == needle)
}

fn all_files(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            all_files(&path, found);
        } else {
            found.push(path);
        }
    }
}

#[test]
#[serial(jacs_env)]
fn a_kept_key_shows_up_nowhere() {
    let mut env = Env::keeping();
    let stored = Stored::new("ring-Ed25519");
    let encrypted = std::fs::read(stored.private_key_file()).unwrap();
    let key = decrypt_private_key_secure_with_password(&encrypted, PASSWORD).unwrap();
    // PKCS#8: the 32 secret bytes follow a 16 byte header.
    let secret = key.as_slice()[16..48].to_vec();
    let forms = traces(&secret);
    assert!(contains(key.as_slice(), &forms[0]));
    assert!(
        forms[5..]
            .iter()
            .any(|form| contains(STANDARD.encode(key.as_slice()).as_bytes(), form)),
        "the search must find a key in Base64"
    );

    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let mut texts = Vec::new();
    tracing::subscriber::with_default(subscriber, || {
        let mut agent = stored.load();
        assert_signs(&mut agent);
        assert_signs(&mut agent);
        assert!(agent.has_unlocked_key());
        texts.push(format!("{agent:?}"));
        texts.push(format!("{agent:#?}"));
        texts.push(agent.to_string());
        agent.save().unwrap();
        env.set(PASSWORD_ENV, Some(NEW_PASSWORD));
        let error = agent.sign_string("text").unwrap_err();
        texts.push(format!("{error} {error:?}"));
        env.set(PASSWORD_ENV, Some(PASSWORD));
        assert_signs(&mut agent);
        agent.forget_unlocked_key();
    });
    let log = log.0.lock().unwrap().clone();
    assert!(contains(&log, b"Document signed"), "no log was captured");

    let mut files = Vec::new();
    all_files(&stored.root, &mut files);
    assert!(files.contains(&stored.private_key_file()));
    for form in &forms {
        assert!(!contains(&log, form), "the key is in the log");
        for text in &texts {
            assert!(!contains(text.as_bytes(), form), "the key is in: {text}");
        }
        for file in &files {
            let content = std::fs::read(file).unwrap();
            assert!(!contains(&content, form), "the key is in {file:?}");
        }
    }
    for text in texts.iter().map(String::as_bytes).chain([&log[..]]) {
        assert!(!contains(text, PASSWORD.as_bytes()), "password in a text");
    }
}
