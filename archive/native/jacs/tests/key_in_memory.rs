//! Where the private key of a stored agent is in memory between signatures.
//!
//! By default it must be nowhere, whatever the password comes from. These tests
//! search all memory that the process can write to: heap, stack and mappings.
//! The registers of the processor are not covered.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jacs::agent::Agent;
use jacs::cli_utils::read_password_file_checked;
use jacs::config::Config;
use jacs::crypt::aes_encrypt::{check_password_strength, decrypt_private_key_secure_with_password};
use jacs::crypt::{KeyManager, composite, pq2025, ringwrapper};
use jacs::signer::LocalSigningProvider;
use jacs::simple::{CreateAgentParams, SimpleAgent};
use serial_test::serial;
use sha2::Digest;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// The search leaves out read-only memory, where these are.
const PASSWORD: &str = "TestP@ss123!#";

/// Only the helper process and the native code have this one in memory. It is
/// long, because an allocator may write into small blocks that are freed, and
/// into the first bytes of large ones. The search is for its end.
fn password_in_file() -> String {
    let numbers: Vec<String> = (0..999).map(|number| number.to_string()).collect();
    format!("An0ther!TestP@ss-{}", numbers.join("-"))
}

/// A secret to look for. It is kept inverted, so that the search does not find
/// the secret here.
struct Secret {
    name: String,
    inverted: Vec<u8>,
}

impl Secret {
    /// How often it is in the memory of this process.
    fn count(&self) -> usize {
        const CHUNK: usize = 1024 * 1024;
        let mut buffer = vec![0u8; CHUNK];
        let own = buffer.as_ptr() as usize..buffer.as_ptr() as usize + CHUNK;
        let mut found = 0;
        for (mut at, end) in memory::writable() {
            while at < end {
                if own.contains(&at) {
                    at = own.end;
                    continue;
                }
                let border = if at < own.start {
                    own.start.min(end)
                } else {
                    end
                };
                let length = CHUNK.min(border - at);
                if memory::read(at, &mut buffer[..length]) {
                    found += self.count_in(&buffer[..length]);
                }
                at += length;
                // The secret may lie across the border of two chunks.
                if at < border {
                    at -= self.inverted.len() - 1;
                }
            }
        }
        buffer.fill(0);
        std::hint::black_box(&buffer);
        found
    }

    fn count_in(&self, bytes: &[u8]) -> usize {
        let mut found = 0;
        let mut rest = bytes;
        while rest.len() >= self.inverted.len() {
            let candidates = rest.len() - self.inverted.len() + 1;
            // SAFETY: `candidates` is not more than the length of `rest`.
            let hit = unsafe {
                libc::memchr(
                    rest.as_ptr().cast(),
                    i32::from(!self.inverted[0]),
                    candidates,
                )
            };
            if hit.is_null() {
                break;
            }
            rest = &rest[hit as usize - rest.as_ptr() as usize..];
            let same = |(byte, inverted): (&u8, &u8)| *byte == !inverted;
            found += usize::from(rest.iter().zip(&self.inverted).all(same));
            rest = &rest[1..];
        }
        found
    }
}

#[cfg(target_os = "linux")]
mod memory {
    use std::os::unix::fs::FileExt;

    pub fn writable() -> Vec<(usize, usize)> {
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        maps.lines()
            .filter_map(|line| {
                let (range, rest) = line.split_once(' ')?;
                let (start, end) = range.split_once('-')?;
                let number = |text| usize::from_str_radix(text, 16).unwrap();
                rest.starts_with("rw").then(|| (number(start), number(end)))
            })
            .collect()
    }

    pub fn read(at: usize, into: &mut [u8]) -> bool {
        let memory = std::fs::File::open("/proc/self/mem").unwrap();
        memory.read_exact_at(into, at as u64).is_ok()
    }
}

#[cfg(target_os = "macos")]
mod memory {
    unsafe extern "C" {
        static mach_task_self_: u32;
        fn mach_vm_region(
            task: u32,
            address: *mut u64,
            size: *mut u64,
            flavor: i32,
            info: *mut i32,
            count: *mut u32,
            object: *mut u32,
        ) -> i32;
        fn mach_vm_read_overwrite(
            task: u32,
            address: u64,
            size: u64,
            into: u64,
            read: *mut u64,
        ) -> i32;
    }

    pub fn writable() -> Vec<(usize, usize)> {
        const VM_REGION_BASIC_INFO_64: i32 = 9;
        const READ_AND_WRITE: i32 = 3;
        let mut regions = Vec::new();
        let mut address = 0;
        loop {
            let (mut size, mut info, mut count, mut object) = (0, [0; 9], 9, 0);
            // SAFETY: `info` has the size of this kind of information.
            let result = unsafe {
                mach_vm_region(
                    mach_task_self_,
                    &mut address,
                    &mut size,
                    VM_REGION_BASIC_INFO_64,
                    info.as_mut_ptr(),
                    &mut count,
                    &mut object,
                )
            };
            if result != 0 {
                return regions;
            }
            if info[0] & READ_AND_WRITE == READ_AND_WRITE {
                regions.push((address as usize, (address + size) as usize));
            }
            address += size;
        }
    }

    pub fn read(at: usize, into: &mut [u8]) -> bool {
        let mut read = 0;
        // SAFETY: the system checks the source, and `into` has this length.
        let result = unsafe {
            mach_vm_read_overwrite(
                mach_task_self_,
                at as u64,
                into.len() as u64,
                into.as_mut_ptr() as u64,
                &mut read,
            )
        };
        result == 0 && read == into.len() as u64
    }
}

// ---------------------------------------------------------------------------
// The agent comes from another process, which leaves no copies here.
// ---------------------------------------------------------------------------

const HELPER_FOLDER: &str = "KEY_IN_MEMORY_FOLDER";
const HELPER_ALGORITHM: &str = "KEY_IN_MEMORY_ALGORITHM";
const HELPER_PASSWORD_IN_FILE: &str = "KEY_IN_MEMORY_PASSWORD_IN_FILE";

/// Not a test of its own: with these variables set, this process is the helper.
#[test]
fn helper_process_creates_an_agent() {
    let Ok(folder) = std::env::var(HELPER_FOLDER) else {
        return;
    };
    let algorithm = std::env::var(HELPER_ALGORITHM).unwrap();
    let password = match std::env::var(HELPER_PASSWORD_IN_FILE) {
        Ok(_) => password_in_file(),
        Err(_) => PASSWORD.to_string(),
    };
    let password = password.as_str();
    let folder = Path::new(&folder);
    let path = |name: &str| folder.join(name).to_str().unwrap().to_string();
    let params = CreateAgentParams::builder()
        .name("key-in-memory")
        .password(password)
        .algorithm(&algorithm)
        .data_directory(&path("jacs_data"))
        .key_directory(&path("jacs_keys"))
        .config_path(&path("jacs.config.json"))
        .build();
    let (agent, _) = SimpleAgent::create_with_params(params).unwrap();
    drop(agent);

    let encrypted = std::fs::read(path("jacs_keys/jacs.private.pem.enc")).unwrap();
    let key = decrypt_private_key_secure_with_password(&encrypted, password).unwrap();
    let key = key.as_slice();
    let mut secrets = match algorithm.as_str() {
        "ring-Ed25519" => {
            // PKCS#8. A signature uses two values that come from the seed; the
            // second one and any signature give the key away.
            let seed = &key[16..48];
            let expanded = sha2::Sha512::digest(seed);
            vec![
                ("seed", seed.to_vec()),
                ("hash prefix", expanded[32..].to_vec()),
            ]
        }
        // FIPS 204: `rho`, which is public, `K`, `tr`, then the other secrets.
        "pq2025" => vec![
            ("K", key[32..64].to_vec()),
            ("s1", key[128..160].to_vec()),
            ("t0", key[key.len() - 32..].to_vec()),
        ],
        // The seed for ML-DSA, then the P-384 key as DER. A signature uses `K`,
        // which comes from the seed (FIPS 204, algorithm 6), and the number in
        // the DER, with its lowest byte first.
        _ => {
            let seed = &key[..32];
            let number = &key[39..87];
            vec![
                ("ML-DSA seed", seed.to_vec()),
                ("P-384 key", number.to_vec()),
                (
                    "derived K",
                    shake256(&[seed, &[8, 7]].concat())[96..].to_vec(),
                ),
                ("P-384 number", number.iter().rev().copied().collect()),
            ]
        }
    };
    secrets.push((
        "key for the key file",
        key_for_the_key_file(&encrypted, password),
    ));
    if password != PASSWORD {
        let end = &password.as_bytes()[password.len() - 32..];
        secrets.push(("password", end.to_vec()));
        std::fs::write(path("password"), password).unwrap();
        std::fs::set_permissions(path("password"), PermissionsExt::from_mode(0o600)).unwrap();
    }
    let lines: Vec<String> = secrets
        .iter()
        .map(|(name, secret)| {
            let inverted: Vec<u8> = secret.iter().map(|byte| !byte).collect();
            format!("{name}={}\n", hex::encode(inverted))
        })
        .collect();
    std::fs::write(path("secrets"), lines.concat()).unwrap();
}

/// The first 128 bytes of SHAKE256, for an input that fits into one block.
fn shake256(input: &[u8]) -> [u8; 128] {
    const ROTATIONS: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const LANES: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];
    let mut block = [0u8; 200];
    block[..input.len()].copy_from_slice(input);
    block[input.len()] = 0x1f;
    block[135] |= 0x80;
    let mut state = [0u64; 25];
    for (lane, bytes) in state.iter_mut().zip(block.chunks_exact(8)) {
        *lane = u64::from_le_bytes(bytes.try_into().unwrap());
    }
    let mut register = 1u8;
    for _ in 0..24 {
        let column = |x: usize| (0..5).fold(0, |sum, y| sum ^ state[x % 5 + 5 * y]);
        let columns: [u64; 5] = std::array::from_fn(column);
        for (at, lane) in state.iter_mut().enumerate() {
            *lane ^= columns[(at + 4) % 5] ^ columns[(at + 1) % 5].rotate_left(1);
        }
        let mut moved = state[1];
        for (lane, rotation) in LANES.into_iter().zip(ROTATIONS) {
            moved = std::mem::replace(&mut state[lane], moved.rotate_left(rotation));
        }
        for row in state.chunks_exact_mut(5) {
            let old: [u64; 5] = std::array::from_fn(|x| row[x]);
            for x in 0..5 {
                row[x] = old[x] ^ (!old[(x + 1) % 5] & old[(x + 2) % 5]);
            }
        }
        for bit in 0..7 {
            if register & 1 == 1 {
                state[0] ^= 1 << ((1u32 << bit) - 1);
            }
            register = (register << 1) ^ if register & 0x80 == 0 { 0 } else { 0x71 };
        }
    }
    let mut output = [0; 128];
    for (bytes, lane) in output.chunks_exact_mut(8).zip(state) {
        bytes.copy_from_slice(&lane.to_le_bytes());
    }
    output
}

#[test]
fn shake256_gives_the_published_result() {
    let published = "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f";
    assert_eq!(hex::encode(&shake256(b"")[..32]), published);
}

/// What Argon2id makes of the password. It opens the encrypted key.
fn key_for_the_key_file(encrypted: &[u8], password: &str) -> Vec<u8> {
    let envelope: serde_json::Value = serde_json::from_slice(encrypted).unwrap();
    let cost = |name: &str| envelope["kdf"][name].as_u64().unwrap() as u32;
    let params = argon2::Params::new(cost("m_cost_kib"), cost("t_cost"), cost("p_cost"), Some(32));
    let salt = URL_SAFE_NO_PAD
        .decode(envelope["salt"].as_str().unwrap())
        .unwrap();
    let mut key = vec![0; 32];
    argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params.unwrap(),
    )
    .hash_password_into(password.as_bytes(), &salt, &mut key)
    .unwrap();
    key
}

struct Stored {
    root: PathBuf,
    secrets: Vec<Secret>,
    _dir: tempfile::TempDir,
}

impl Stored {
    fn new(algorithm: &str, password_in_file: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let mut helper = std::process::Command::new(std::env::current_exe().unwrap());
        helper
            .args(["--exact", "helper_process_creates_an_agent"])
            .env(HELPER_FOLDER, &root)
            .env(HELPER_ALGORITHM, algorithm)
            .env("JACS_KEYCHAIN_BACKEND", "disabled");
        if password_in_file {
            helper.env(HELPER_PASSWORD_IN_FILE, "1");
        }
        let output = helper.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let secrets: Vec<Secret> = std::fs::read_to_string(root.join("secrets"))
            .unwrap()
            .lines()
            .map(|line| {
                let (name, inverted) = line.split_once('=').unwrap();
                Secret {
                    name: name.to_string(),
                    inverted: hex::decode(inverted).unwrap(),
                }
            })
            .collect();
        for secret in &secrets {
            let mut copy: Vec<u8> = secret.inverted.iter().map(|byte| !byte).collect();
            assert_eq!(secret.count(), 1, "the search must find {}", secret.name);
            copy.fill(0);
            std::hint::black_box(&copy);
        }
        let stored = Self {
            root,
            secrets,
            _dir: dir,
        };
        stored.assert_nothing_in_memory("before the first use");
        stored
    }

    fn config(&self) -> String {
        let path = self.root.join("jacs.config.json");
        path.to_str().unwrap().to_string()
    }

    fn load(&self) -> Agent {
        let mut agent = jacs::get_empty_agent();
        agent.load_by_config(self.config()).expect("load agent");
        agent
    }

    fn found(&self) -> Vec<(&str, usize)> {
        self.secrets
            .iter()
            .map(|secret| (secret.name.as_str(), secret.count()))
            .filter(|(_, count)| *count > 0)
            .collect()
    }

    #[track_caller]
    fn assert_nothing_in_memory(&self, when: &str) {
        assert_eq!(self.found(), [], "{when}");
    }

    /// One copy of the key, and nothing of the way to it or derived from it.
    #[track_caller]
    fn assert_only_the_key_in_memory(&self, when: &str) {
        let found = self.found();
        assert!(!found.is_empty(), "{when}");
        let of_the_key = ["seed", "ML-DSA seed", "P-384 key", "K", "s1", "t0"];
        for (secret, count) in found {
            assert_eq!(count, 1, "{when}: {secret}");
            assert!(of_the_key.contains(&secret), "{when}: {secret}");
        }
    }
}

/// Every way to sign with a stored agent.
fn signing_calls() -> [(&'static str, fn(&mut Agent)); 4] {
    [
        ("sign_string", |agent| {
            agent.sign_string("text").unwrap();
        }),
        ("sign_batch", |agent| {
            agent.sign_batch(&["one", "two", "three"]).unwrap();
        }),
        ("sign_bytes", |agent| {
            agent.sign_bytes(b"text").unwrap();
        }),
        ("LocalSigningProvider", |agent| {
            LocalSigningProvider::local_compatibility_combined(agent)
                .and_then(|provider| provider.legacy_raw_sign(b"text"))
                .unwrap();
        }),
    ]
}

/// All sources of a password lead to the same code, so one call is enough for
/// all of them but one.
fn check(stored: &Stored, agent: &mut Agent) {
    check_calls(stored, agent, &signing_calls()[..1]);
}

/// The default, then with the key kept on request, then without it again.
fn check_calls(stored: &Stored, agent: &mut Agent, calls: &[(&str, fn(&mut Agent))]) {
    stored.assert_nothing_in_memory("after loading");
    for &(name, sign) in calls {
        sign(agent);
        assert!(!agent.has_unlocked_key(), "{name}");
        stored.assert_nothing_in_memory(name);
    }

    agent.set_keep_key_unlocked(true);
    stored.assert_nothing_in_memory("switched on, but not signed yet");
    for &(name, sign) in calls {
        sign(agent);
        assert!(agent.has_unlocked_key() || name == "LocalSigningProvider");
        stored.assert_only_the_key_in_memory(name);
    }
    agent.forget_unlocked_key();
    stored.assert_nothing_in_memory("forgotten");
    agent.sign_string("text").unwrap();
    assert!(agent.has_unlocked_key());
    agent.set_keep_key_unlocked(false);
    stored.assert_nothing_in_memory("switched off");
}

/// Each step on its own. In a whole signature, the next step often writes over
/// what the one before has left, so the other tests may not see it.
#[test]
#[serial]
fn each_step_wipes_what_it_used() {
    type Sign = fn(&[u8]);
    let steps: [(&str, Sign); 3] = [
        ("ring-Ed25519", |key| {
            ringwrapper::sign_string(key.to_vec(), &"text".to_string()).unwrap();
        }),
        ("pq2025", |key| {
            pq2025::sign_string(key.to_vec(), &"text".to_string()).unwrap();
        }),
        ("mldsa87-ecdsa-p384-sha512", |key| {
            composite::sign_bytes(key, b"text").unwrap();
        }),
    ];
    let _env = Env::new();
    for (algorithm, sign) in steps {
        let stored = Stored::new(algorithm, false);
        let encrypted = std::fs::read(stored.root.join("jacs_keys/jacs.private.pem.enc")).unwrap();
        let key = decrypt_private_key_secure_with_password(&encrypted, PASSWORD).unwrap();
        stored.assert_only_the_key_in_memory("decrypted");
        sign(key.as_slice());
        stored.assert_only_the_key_in_memory("signed");
        drop(key);
        stored.assert_nothing_in_memory("dropped");
    }

    let stored = Stored::new("ring-Ed25519", true);
    let path = stored.root.join("password");
    let password = zeroize::Zeroizing::new(read_password_file_checked(&path).unwrap());
    assert_eq!(stored.found(), [("password", 1)]);
    check_password_strength(&password).unwrap();
    assert_eq!(stored.found(), [("password", 1)]);
    drop(password);
    stored.assert_nothing_in_memory("password dropped");
}

/// Sets environment variables and restores the old values on drop.
struct Env(Vec<(&'static str, Option<String>)>);

impl Env {
    /// No source of a password, and nothing said about the unlocked key.
    fn new() -> Self {
        let mut env = Self(Vec::new());
        env.set("JACS_KEYCHAIN_BACKEND", Some("disabled"));
        env.set("JACS_PRIVATE_KEY_PASSWORD", None);
        env.set("JACS_PASSWORD_FILE", None);
        env.set("JACS_KEEP_KEY_UNLOCKED", None);
        env
    }

    fn set(&mut self, name: &'static str, value: Option<&str>) {
        if self.0.iter().all(|(known, _)| *known != name) {
            self.0.push((name, std::env::var(name).ok()));
        }
        put(name, value);
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        for (name, old) in &self.0 {
            put(name, old.as_deref());
        }
    }
}

fn put(name: &str, value: Option<&str>) {
    // SAFETY: every test that uses the environment is #[serial]; the one that
    // is not reads only variables that no test sets.
    match value {
        Some(value) => unsafe { std::env::set_var(name, value) },
        None => unsafe { std::env::remove_var(name) },
    }
}

#[test]
#[serial]
fn password_from_the_environment() {
    for algorithm in ["ring-Ed25519", "pq2025", "mldsa87-ecdsa-p384-sha512"] {
        let mut env = Env::new();
        let stored = Stored::new(algorithm, false);
        env.set("JACS_PRIVATE_KEY_PASSWORD", Some(PASSWORD));
        check_calls(&stored, &mut stored.load(), &signing_calls());
    }
}

#[test]
#[serial]
fn password_of_the_agent() {
    let _env = Env::new();
    let stored = Stored::new("pq2025", false);
    let config = Config::from_file(&stored.config()).unwrap();
    let mut agent = Agent::from_config(config, Some(PASSWORD)).unwrap();
    check(&stored, &mut agent);
}

#[test]
#[serial]
fn password_from_a_file() {
    let mut env = Env::new();
    let stored = Stored::new("pq2025", true);
    env.set("JACS_PASSWORD_FILE", stored.root.join("password").to_str());
    check(&stored, &mut stored.load());
}

#[test]
#[serial]
fn password_from_the_file_next_to_the_keys() {
    struct Back(PathBuf);
    impl Drop for Back {
        fn drop(&mut self) {
            std::env::set_current_dir(&self.0).unwrap();
        }
    }

    let _env = Env::new();
    let stored = Stored::new("pq2025", true);
    let _back = Back(std::env::current_dir().unwrap());
    std::env::set_current_dir(&stored.root).unwrap();
    std::fs::rename("password", "jacs_keys/.jacs_password").unwrap();
    check(&stored, &mut stored.load());
}

/// The keychain of the system is replaced: these tests never ask the real one.
#[cfg(feature = "keychain")]
mod keychain {
    use super::*;
    use keyring::credential::{Credential, CredentialApi, CredentialBuilderApi};
    use std::any::Any;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

    static LOCKED: AtomicBool = AtomicBool::new(false);
    static ASKED: AtomicUsize = AtomicUsize::new(0);

    /// Has the same password for every agent.
    struct TestKeychain;

    impl CredentialBuilderApi for TestKeychain {
        fn build(&self, _: Option<&str>, _: &str, _: &str) -> keyring::Result<Box<Credential>> {
            Ok(Box::new(TestKeychain))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    impl CredentialApi for TestKeychain {
        fn get_secret(&self) -> keyring::Result<Vec<u8>> {
            ASKED.fetch_add(1, SeqCst);
            if LOCKED.load(SeqCst) {
                return Err(keyring::Error::NoStorageAccess("locked".into()));
            }
            Ok(PASSWORD.as_bytes().to_vec())
        }

        fn set_secret(&self, _: &[u8]) -> keyring::Result<()> {
            unreachable!("nothing here stores a password")
        }

        fn delete_credential(&self) -> keyring::Result<()> {
            unreachable!("nothing here deletes a password")
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    fn unlock_test_keychain(env: &mut Env) {
        keyring::set_default_credential_builder(Box::new(TestKeychain));
        env.set("JACS_KEYCHAIN_BACKEND", None);
        LOCKED.store(false, SeqCst);
    }

    #[test]
    #[serial]
    fn password_from_the_keychain() {
        let mut env = Env::new();
        let stored = Stored::new("pq2025", false);
        unlock_test_keychain(&mut env);
        check(&stored, &mut stored.load());
    }

    #[test]
    #[serial]
    fn a_locked_keychain_stops_signing_also_while_the_key_is_kept() {
        let mut env = Env::new();
        let stored = Stored::new("ring-Ed25519", false);
        unlock_test_keychain(&mut env);
        let mut agent = stored.load();
        for keep in [false, true] {
            agent.set_keep_key_unlocked(keep);
            for _ in 0..3 {
                let before = ASKED.load(SeqCst);
                agent.sign_string("text").unwrap();
                assert!(ASKED.load(SeqCst) > before, "kept: {keep}");
                assert_eq!(agent.has_unlocked_key(), keep);
            }
            LOCKED.store(true, SeqCst);
            let error = agent.sign_string("text").unwrap_err().to_string();
            assert!(
                error.contains("No private key password available"),
                "{error}"
            );
            stored.assert_nothing_in_memory("locked");
            LOCKED.store(false, SeqCst);
        }
    }
}
