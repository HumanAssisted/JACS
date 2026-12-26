//! Memory that held the private key is wiped before it goes back to the
//! allocator. Otherwise a key that the agent has forgotten could still be found
//! in the memory of the process.

use jacs::crypt::KeyManager;
use jacs::crypt::aes_encrypt::decrypt_private_key_secure_with_password;
use jacs::simple::{CreateAgentParams, SimpleAgent};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering::SeqCst};

const PASSWORD: &str = "TestP@ss123!#";
const PART: usize = 32;

/// Counts the freed blocks that still hold a part of the key.
struct Checking;

static ARMED: AtomicBool = AtomicBool::new(false);
static LEFT_BEHIND: AtomicUsize = AtomicUsize::new(0);
static KEY_PART: [AtomicU8; PART] = [const { AtomicU8::new(0) }; PART];

// SAFETY: passes everything on to the system allocator.
unsafe impl GlobalAlloc for Checking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // Only Argon2id uses larger blocks, and searching those takes long.
        if ARMED.load(SeqCst) && layout.size() < 1024 * 1024 {
            let first = KEY_PART[0].load(SeqCst);
            // SAFETY: the block is still allocated and has this size.
            let byte = |at: usize| unsafe { block.add(at).read_volatile() };
            let holds_key = (0..(layout.size() + 1).saturating_sub(PART)).any(|start| {
                byte(start) == first
                    && (1..PART).all(|n| byte(start + n) == KEY_PART[n].load(SeqCst))
            });
            if holds_key {
                LEFT_BEHIND.fetch_add(1, SeqCst);
            }
        }
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Checking = Checking;

/// How many blocks with the key `work` gives back without wiping them.
fn left_behind_by(work: impl FnOnce()) -> usize {
    LEFT_BEHIND.store(0, SeqCst);
    ARMED.store(true, SeqCst);
    work();
    ARMED.store(false, SeqCst);
    LEFT_BEHIND.load(SeqCst)
}

// One test in this file: the allocator is the same for all threads.
#[test]
fn loading_and_signing_wipe_every_copy_of_the_key() {
    // SAFETY: no other test runs in this process.
    unsafe {
        std::env::set_var("JACS_KEYCHAIN_BACKEND", "disabled");
        std::env::set_var("JACS_PRIVATE_KEY_PASSWORD", PASSWORD);
        std::env::remove_var("JACS_KEEP_KEY_UNLOCKED");
    }
    // Where the 32 bytes lie: the seed in PKCS#8, and `K` in FIPS 204.
    for (algorithm, offset) in [("ring-Ed25519", 16), ("pq2025", 32)] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = |name: &str| root.join(name).to_str().unwrap().to_string();
        let params = CreateAgentParams::builder()
            .name("freed-memory")
            .password(PASSWORD)
            .algorithm(algorithm)
            .data_directory(&path("jacs_data"))
            .key_directory(&path("jacs_keys"))
            .config_path(&path("jacs.config.json"))
            .build();
        SimpleAgent::create_with_params(params).unwrap();
        let encrypted = std::fs::read(path("jacs_keys/jacs.private.pem.enc")).unwrap();
        let key = decrypt_private_key_secure_with_password(&encrypted, PASSWORD).unwrap();
        for (kept, byte) in KEY_PART.iter().zip(&key.as_slice()[offset..]) {
            kept.store(*byte, SeqCst);
        }
        let copy = key.as_slice().to_vec();
        assert_eq!(left_behind_by(|| drop(copy)), 1, "the check must work");

        let mut agent = jacs::get_empty_agent();
        let config = path("jacs.config.json");
        assert_eq!(left_behind_by(|| agent.load_by_config(config).unwrap()), 0);
        for keep in [true, false] {
            agent.set_keep_key_unlocked(keep);
            let left_behind = left_behind_by(|| {
                agent.sign_string("text").unwrap();
                agent.sign_string("text").unwrap();
                agent.sign_batch(&["text", "text"]).unwrap();
                agent.sign_bytes(b"text").unwrap();
                agent.forget_unlocked_key();
            });
            assert_eq!(left_behind, 0, "{algorithm}, kept: {keep}");
        }
    }
}
