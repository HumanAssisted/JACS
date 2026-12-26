//! Secure private key handling with automatic memory zeroization and memory pinning.
//!
//! This module provides types that ensure private key material is securely
//! erased from memory when it goes out of scope, preventing potential
//! exposure through memory dumps or other side-channel attacks.
//!
//! ## Types
//!
//! - [`ZeroizingVec`]: Zeroizes memory on drop. Suitable for transient decryption buffers.
//! - [`LockedVec`]: Pins memory with `mlock()` (prevents swap), excludes from core dumps
//!   via `madvise(MADV_DONTDUMP)` on Linux, and zeroizes on drop. Preferred for long-lived
//!   key storage (e.g., `InMemoryKeyStore`).
//! - `UnlockedKey` (crate-private): the decrypted key that a loaded agent keeps between
//!   signatures if it was told to. In a [`LockedVec`], and bound to its encrypted form,
//!   its password and its process.

use hkdf::hmac::digest::CtOutput;
use hkdf::hmac::{Hmac, KeyInit, Mac};
use rand::TryRng as _;
use rand::rngs::SysRng;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

// ---------------------------------------------------------------------------
// Platform-specific memory locking helpers
// ---------------------------------------------------------------------------

/// Lock a memory region so it cannot be paged to swap.
/// Returns `true` if mlock succeeded, `false` otherwise (non-fatal).
#[cfg(unix)]
fn lock_memory(ptr: *const u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    unsafe { libc::mlock(ptr as *const libc::c_void, len) == 0 }
}

/// Unlock a previously mlocked memory region.
#[cfg(unix)]
fn unlock_memory(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    unsafe {
        libc::munlock(ptr as *const libc::c_void, len);
    }
}

/// Exclude a memory region from core dumps (Linux only).
/// macOS has no such setting. Its default limit for the size of a core dump is
/// zero; with a higher limit (`ulimit -c`), a dump contains the region.
#[cfg(unix)]
fn exclude_from_core_dump(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    #[cfg(target_os = "linux")]
    unsafe {
        libc::madvise(ptr as *mut libc::c_void, len, libc::MADV_DONTDUMP);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (ptr, len);
}

/// Keep the contents of a memory region from child processes that are forked
/// later. Returns `false` if the system cannot do that.
///
/// On Linux a child finds zeros there. On Apple systems it has no memory at this
/// address, so it must not touch it.
#[cfg(unix)]
fn hide_from_children(ptr: *mut u8, len: usize) -> bool {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::madvise(ptr as *mut libc::c_void, len, libc::MADV_WIPEONFORK) == 0
    }
    #[cfg(target_vendor = "apple")]
    unsafe {
        libc::minherit(ptr as *mut libc::c_void, len, libc::VM_INHERIT_NONE) == 0
    }
    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    {
        let _ = (ptr, len);
        false
    }
}

#[cfg(not(unix))]
fn lock_memory(_ptr: *const u8, _len: usize) -> bool {
    false
}
#[cfg(not(unix))]
fn unlock_memory(_ptr: *const u8, _len: usize) {}
#[cfg(not(unix))]
fn exclude_from_core_dump(_ptr: *const u8, _len: usize) {}

// ---------------------------------------------------------------------------
// LockedVec — mlock'd + zeroize-on-drop wrapper for private key bytes
// ---------------------------------------------------------------------------

/// Constant-time byte-slice equality (avoids short-circuiting on first differing byte).
pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[cfg(unix)]
fn os_page_size() -> usize {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 { ps as usize } else { 4096 }
}

#[cfg(unix)]
fn round_up_to_page(len: usize) -> usize {
    let page = os_page_size();
    len.checked_add(page - 1)
        .map(|v| v & !(page - 1))
        .unwrap_or(len)
        .max(page)
}

#[cfg(unix)]
enum LockedBacking {
    /// Page-isolated anonymous mapping so `mlock`/`munlock`/`madvise(MADV_DONTDUMP)`
    /// operate strictly on dedicated pages and never unlock a neighboring heap key.
    Mmap {
        ptr: *mut u8,
        len: usize,
        map_len: usize,
        /// The only process that has this mapping. `None` if forked children
        /// have it, too.
        owner: Option<u32>,
    },
    /// Fallback when `mmap` is unavailable or `len == 0`.
    Heap { inner: Vec<u8>, lock_len: usize },
}

#[cfg(unix)]
unsafe impl Send for LockedBacking {}
#[cfg(unix)]
unsafe impl Sync for LockedBacking {}

#[cfg(not(unix))]
enum LockedBacking {
    Heap { inner: Vec<u8>, lock_len: usize },
}

/// A secret byte buffer whose backing memory is page-isolated (on Unix via
/// anonymous `mmap`), `mlock`'d (pinned to RAM), excluded from core dumps on
/// Linux (`madvise(MADV_DONTDUMP)`), and zeroized before unlocking on drop.
///
/// Falls back gracefully if `mlock()` fails (e.g., `RLIMIT_MEMLOCK` exhausted
/// in an unprivileged container). In that case a `tracing::warn!` is emitted
/// but the buffer remains fully usable — security is degraded, not broken.
///
/// Preferred over [`ZeroizingVec`] for long-lived key storage such as
/// `InMemoryKeyStore`.
pub struct LockedVec {
    backing: LockedBacking,
    /// Whether `mlock()` succeeded on construction.
    locked: bool,
    /// Whether forked child processes get no copy.
    hidden: bool,
}

impl LockedVec {
    /// Create a new `LockedVec`, moving secret bytes into page-isolated memory
    /// (on Unix), calling `mlock()` on the exact mapped span, and
    /// `madvise(MADV_DONTDUMP)` on Linux. Zeroizes the source `Vec` after copy.
    pub fn new(data: Vec<u8>) -> Self {
        let bytes = data.len();
        let vec = Self::build(data, false);
        if !vec.locked {
            tracing::warn!(
                bytes,
                "mlock failed for key material; memory may be swappable. \
                 This is non-fatal but reduces security on this platform."
            );
        }
        vec
    }

    /// Like [`LockedVec::new`], for a key that only this process uses: forked
    /// child processes get no copy.
    ///
    /// Signing calls use this for the time that they run, so it logs nothing if
    /// the system cannot lock the memory. Whoever keeps the key for longer has to
    /// ask [`LockedVec::is_locked`] and [`LockedVec::is_hidden_from_children`].
    pub(crate) fn for_this_process(data: Vec<u8>) -> Self {
        Self::build(data, true)
    }

    fn build(mut data: Vec<u8>, hide: bool) -> Self {
        if data.is_empty() {
            return LockedVec {
                backing: LockedBacking::Heap {
                    inner: data,
                    lock_len: 0,
                },
                locked: true,
                hidden: true,
            };
        }

        #[cfg(unix)]
        {
            let map_len = round_up_to_page(data.len());
            let raw_ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    map_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if raw_ptr != libc::MAP_FAILED && !raw_ptr.is_null() {
                let ptr = raw_ptr as *mut u8;
                // Everything is set before the secret goes in.
                let locked = lock_memory(ptr, map_len);
                exclude_from_core_dump(ptr, map_len);
                let hidden = hide && hide_from_children(ptr, map_len);
                let owner = (hidden && cfg!(target_vendor = "apple")).then(std::process::id);
                let len = data.len();
                unsafe {
                    std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, len);
                }
                data.zeroize();
                return LockedVec {
                    backing: LockedBacking::Mmap {
                        ptr,
                        len,
                        map_len,
                        owner,
                    },
                    locked,
                    hidden,
                };
            }
        }

        // On Unix, never call `mlock`/`munlock` on ordinary shared heap pages when
        // page-isolated `mmap` fails — `munlock` would unlock unrelated secrets
        // sharing the same allocator page. Mark fallback explicitly unlocked.
        #[cfg(unix)]
        let (lock_len, locked) = (0usize, false);
        #[cfg(not(unix))]
        let (lock_len, locked) = {
            let _ = hide;
            let lock_len = data.len();
            let locked = lock_memory(data.as_ptr(), lock_len);
            exclude_from_core_dump(data.as_ptr(), lock_len);
            (lock_len, locked)
        };
        LockedVec {
            backing: LockedBacking::Heap {
                inner: data,
                lock_len,
            },
            locked,
            hidden: false,
        }
    }

    /// Whether this is a forked child of the only process that has the memory.
    /// Then there is nothing to read, to wipe or to give back.
    fn belongs_to_parent(&self) -> bool {
        match &self.backing {
            #[cfg(unix)]
            LockedBacking::Mmap { owner, .. } => {
                owner.is_some_and(|owner| owner != std::process::id())
            }
            LockedBacking::Heap { .. } => false,
        }
    }

    /// Returns `true` if the memory was successfully mlocked.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Returns `true` if forked child processes get no copy of the memory.
    pub(crate) fn is_hidden_from_children(&self) -> bool {
        self.hidden
    }

    /// Get a reference to the underlying bytes. Empty in a forked child process
    /// that did not get the memory.
    pub fn as_slice(&self) -> &[u8] {
        if self.belongs_to_parent() {
            return &[];
        }
        match &self.backing {
            #[cfg(unix)]
            LockedBacking::Mmap { ptr, len, .. } => unsafe {
                std::slice::from_raw_parts(*ptr, *len)
            },
            LockedBacking::Heap { inner, .. } => inner.as_slice(),
        }
    }

    /// Get the length of the key material.
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    /// Check if the key material is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl PartialEq for LockedVec {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_bytes(self.as_slice(), other.as_slice())
    }
}

impl Eq for LockedVec {}

impl PartialEq<Vec<u8>> for LockedVec {
    fn eq(&self, other: &Vec<u8>) -> bool {
        ct_eq_bytes(self.as_slice(), other.as_slice())
    }
}

impl PartialEq<LockedVec> for Vec<u8> {
    fn eq(&self, other: &LockedVec) -> bool {
        ct_eq_bytes(self.as_slice(), other.as_slice())
    }
}

impl AsRef<[u8]> for LockedVec {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Zeroize for LockedVec {
    fn zeroize(&mut self) {
        if self.belongs_to_parent() {
            return;
        }
        match &mut self.backing {
            #[cfg(unix)]
            LockedBacking::Mmap {
                ptr, len, map_len, ..
            } => {
                let slice = unsafe { std::slice::from_raw_parts_mut(*ptr, *map_len) };
                slice.zeroize();
                *len = 0;
            }
            LockedBacking::Heap { inner, .. } => {
                inner.zeroize();
            }
        }
    }
}

impl Drop for LockedVec {
    fn drop(&mut self) {
        if self.belongs_to_parent() {
            return;
        }
        // Zeroize BEFORE unlocking so the zeroed pages cannot be swapped out
        // between zeroize and munlock/munmap.
        self.zeroize();
        match &mut self.backing {
            #[cfg(unix)]
            LockedBacking::Mmap { ptr, map_len, .. } => {
                if self.locked {
                    unlock_memory(*ptr, *map_len);
                }
                unsafe {
                    libc::munmap(*ptr as *mut libc::c_void, *map_len);
                }
            }
            LockedBacking::Heap { inner, lock_len } => {
                if self.locked && *lock_len > 0 {
                    // Unlock the exact length that was locked.
                    unlock_memory(inner.as_ptr(), *lock_len);
                }
            }
        }
    }
}

impl ZeroizeOnDrop for LockedVec {}

impl std::fmt::Debug for LockedVec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "LockedVec([REDACTED, {} bytes, locked={}])",
            self.len(),
            self.locked
        )
    }
}

// ---------------------------------------------------------------------------
// Copies of a key on the stack
// ---------------------------------------------------------------------------

/// Stack to wipe after a key derivation or an Ed25519 signature, in 8 byte words.
///
/// Such a size covers the copies that were found, with a margin, and is about
/// what the work itself needs, so that wiping needs no larger stack. Without
/// optimization, the same work uses several times as much.
pub(crate) const SMALL_STACK: usize = if cfg!(debug_assertions) { 64 } else { 16 } * 1024 / 8;
/// The same for an ML-DSA-87 signature, which itself needs more than 300 KiB.
pub(crate) const LARGE_STACK: usize = 128 * 1024 / 8;

/// Runs `work`, which handles a secret, and then wipes the top of the stack that
/// it used.
///
/// The cryptographic libraries wipe a key when they drop it, but they also move
/// it, and each move can leave a copy behind in a part of the stack that is not
/// in use any more. What `work` returns must not hold a secret itself, only
/// point to one.
#[inline(never)]
pub(crate) fn wiping_the_stack<const WORDS: usize, T>(work: impl FnOnce() -> T) -> T {
    // Both functions get their stack from the same address on.
    #[inline(never)]
    fn run<T>(work: impl FnOnce() -> T) -> T {
        work()
    }
    #[inline(never)]
    fn wipe<const WORDS: usize>() {
        let mut stack = [0u64; WORDS];
        // Written in a way that the compiler does not leave out.
        stack.zeroize();
        std::hint::black_box(&stack);
    }
    struct StackWipe<const WORDS: usize>;
    impl<const WORDS: usize> Drop for StackWipe<WORDS> {
        fn drop(&mut self) {
            wipe::<WORDS>();
        }
    }
    let _wipe = StackWipe::<WORDS>;
    run(work)
}

// ---------------------------------------------------------------------------
// UnlockedKey — a decrypted key kept between signatures
// ---------------------------------------------------------------------------

/// A decrypted private key that a loaded agent keeps between signatures, after
/// it was told to do so.
///
/// It belongs to one encrypted key and one password, and [`UnlockedKey::get`]
/// answers only for exactly these two. Neither of them is stored: a fingerprint
/// under a random key stands for both, so that nothing here helps to guess the
/// password.
///
/// It also belongs to one process. A forked child does not get the key and has to
/// unlock it again into memory of its own.
///
/// There is no `Debug`, `Clone` or serialization on purpose.
pub(crate) struct UnlockedKey {
    /// The random key of the fingerprint, then the private key.
    secret: LockedVec,
    fingerprint: CtOutput<Hmac<Sha256>>,
    process: u32,
}

const FINGERPRINT_KEY_LEN: usize = 32;

impl UnlockedKey {
    /// `None` if the system cannot lock the memory, cannot keep it from forked
    /// child processes or has no randomness. Then the key must not be kept.
    pub(crate) fn new(key: &[u8], encrypted_key: &[u8], password: &str) -> Option<Self> {
        // `LockedVec` can lock memory on Unix only.
        if cfg!(not(unix)) {
            return None;
        }
        // The full capacity from the start: growing would leave a copy behind.
        let mut secret = Vec::with_capacity(FINGERPRINT_KEY_LEN + key.len());
        secret.resize(FINGERPRINT_KEY_LEN, 0);
        SysRng.try_fill_bytes(&mut secret).ok()?;
        secret.extend_from_slice(key);
        Self::keep(LockedVec::for_this_process(secret), encrypted_key, password)
    }

    fn keep(secret: LockedVec, encrypted_key: &[u8], password: &str) -> Option<Self> {
        if !secret.is_locked() || !secret.is_hidden_from_children() {
            return None;
        }
        Some(Self {
            fingerprint: Self::fingerprint(&secret, encrypted_key, password)?,
            secret,
            process: std::process::id(),
        })
    }

    /// `false` in a forked child process, which does not have the key.
    pub(crate) fn belongs_to_this_process(&self) -> bool {
        self.process == std::process::id()
    }

    /// The key, if this password unlocked it from this encrypted key in this
    /// process.
    pub(crate) fn get(&self, encrypted_key: &[u8], password: &str) -> Option<&[u8]> {
        if !self.belongs_to_this_process() {
            return None;
        }
        // `CtOutput` compares in constant time.
        (Self::fingerprint(&self.secret, encrypted_key, password)? == self.fingerprint)
            .then(|| &self.secret.as_slice()[FINGERPRINT_KEY_LEN..])
    }

    fn fingerprint(
        secret: &LockedVec,
        encrypted_key: &[u8],
        password: &str,
    ) -> Option<CtOutput<Hmac<Sha256>>> {
        let fingerprint_key = secret.as_slice().get(..FINGERPRINT_KEY_LEN)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(fingerprint_key).ok()?;
        // The length keeps the two values apart.
        mac.update(&(encrypted_key.len() as u64).to_le_bytes());
        mac.update(encrypted_key);
        mac.update(password.as_bytes());
        Some(mac.finalize())
    }
}

// ---------------------------------------------------------------------------
// ZeroizingVec — zeroize-on-drop wrapper (no mlock)
// ---------------------------------------------------------------------------

/// A wrapper for decrypted private key material that is zeroized on drop.
///
/// This type should be used whenever working with unencrypted private key
/// bytes to ensure the sensitive data is securely erased from memory.
///
/// For long-lived key storage, prefer [`LockedVec`] which additionally pins
/// memory to RAM and, on Linux, excludes it from core dumps.
///
/// # Example
/// ```ignore
/// let decrypted = ZeroizingVec::new(decrypt_private_key(encrypted)?);
/// // Use decrypted key...
/// // When decrypted goes out of scope, memory is automatically zeroized
/// ```
///
/// Canonical home moved to `jacs_core::envelope::ZeroizingVec` so wasm
/// builds can return secure buffers from the portable envelope reader
/// (PRD §4.6). This re-export keeps every existing `use
/// crate::crypt::private_key::ZeroizingVec` import path working.
pub use jacs_core::envelope::ZeroizingVec;

#[cfg(test)]
mod tests {
    use super::*;

    // ===== ZeroizingVec tests (existing) =====

    #[test]
    fn test_zeroizing_vec_basic() {
        let data = vec![1, 2, 3, 4, 5];
        let zv = ZeroizingVec::new(data);
        assert_eq!(zv.as_slice(), &[1, 2, 3, 4, 5]);
        assert_eq!(zv.len(), 5);
        assert!(!zv.is_empty());
    }

    #[test]
    fn test_zeroizing_vec_debug_redacted() {
        let zv = ZeroizingVec::new(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let debug_str = format!("{:?}", zv);
        assert!(debug_str.contains("REDACTED"));
        assert!(!debug_str.contains("DE"));
        assert!(!debug_str.contains("AD"));
    }

    #[test]
    fn test_as_ref() {
        let zv = ZeroizingVec::new(vec![1, 2, 3]);
        let slice: &[u8] = zv.as_ref();
        assert_eq!(slice, &[1, 2, 3]);
    }

    // ===== LockedVec tests =====

    #[test]
    fn test_locked_vec_basic_operations() {
        let data = vec![10, 20, 30, 40, 50];
        let lv = LockedVec::new(data);
        assert_eq!(lv.as_slice(), &[10, 20, 30, 40, 50]);
        assert_eq!(lv.len(), 5);
        assert!(!lv.is_empty());

        // AsRef should work
        let slice: &[u8] = lv.as_ref();
        assert_eq!(slice, &[10, 20, 30, 40, 50]);
    }

    #[test]
    fn test_locked_vec_empty() {
        let lv = LockedVec::new(vec![]);
        assert!(lv.is_empty());
        assert_eq!(lv.len(), 0);
        let empty: &[u8] = &[];
        assert_eq!(lv.as_slice(), empty);
        // mlock on empty data should report locked=true (vacuously)
        assert!(lv.is_locked());
    }

    #[test]
    fn test_locked_vec_zeroizes_on_drop() {
        // Verify that LockedVec's Zeroize impl zeroes the bytes.
        // We call zeroize() explicitly (rather than relying on Drop + raw pointer
        // inspection, which is racy due to allocator reuse). This verifies the
        // Zeroize trait implementation that Drop delegates to.
        let mut lv = LockedVec::new(vec![0xAA_u8; 64]);
        assert_eq!(lv.as_slice()[0], 0xAA);

        // Explicitly zeroize (same code path as Drop)
        lv.zeroize();
        assert!(lv.is_empty(), "LockedVec should be empty after zeroize");
        match &lv.backing {
            #[cfg(unix)]
            LockedBacking::Mmap { ptr, map_len, .. } => {
                let zeroed_bytes = unsafe { std::slice::from_raw_parts(*ptr, *map_len) };
                assert!(
                    zeroed_bytes.iter().all(|&b| b == 0),
                    "LockedVec mmap backing memory should be zeroed after zeroize (map_len={map_len})"
                );
            }
            LockedBacking::Heap { inner, .. } => {
                let cap = inner.capacity();
                if cap > 0 {
                    let zeroed_bytes = unsafe { std::slice::from_raw_parts(inner.as_ptr(), cap) };
                    assert!(
                        zeroed_bytes.iter().all(|&b| b == 0),
                        "LockedVec heap backing memory should be zeroed after zeroize (capacity={cap})"
                    );
                }
            }
        }
    }

    #[test]
    fn test_locked_vec_debug_redacted() {
        let lv = LockedVec::new(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let debug_str = format!("{:?}", lv);
        assert!(
            debug_str.contains("REDACTED"),
            "Debug output should contain REDACTED, got: {}",
            debug_str
        );
        assert!(
            !debug_str.contains("222"), // 0xDE = 222 decimal
            "Debug output should not leak byte values, got: {}",
            debug_str
        );
        assert!(
            debug_str.contains("locked="),
            "Debug output should show lock status, got: {}",
            debug_str
        );
    }

    #[test]
    fn test_locked_vec_mlock_called() {
        // On Unix, mlock should succeed for a small allocation (well within
        // RLIMIT_MEMLOCK). On non-Unix, locked will be false.
        let data = vec![1_u8; 128];
        let lv = LockedVec::new(data);

        if cfg!(unix) {
            assert!(lv.is_locked(), "mlock should succeed for 128 bytes on Unix");
        }
        // Regardless of platform, the data should be accessible
        assert_eq!(lv.len(), 128);
    }

    #[test]
    fn test_locked_vec_fallback_on_mlock_failure() {
        // We cannot easily simulate mlock failure in a unit test without
        // manipulating RLIMIT_MEMLOCK (which requires privileges). Instead,
        // we verify the contract: even when locked=false, the vec is usable.
        //
        // On non-Unix platforms, locked is always false, so this exercises
        // the fallback path naturally.
        let data = vec![42_u8; 256];
        let lv = LockedVec::new(data);
        // Data is accessible regardless of lock status
        assert_eq!(lv.as_slice()[0], 42);
        assert_eq!(lv.len(), 256);
        // Dropping should not panic even if unlocked
        drop(lv);
    }

    // ===== UnlockedKey tests =====

    #[test]
    fn unlocked_key_answers_only_for_its_encrypted_key_and_password() {
        let kept = UnlockedKey::new(b"key", b"encrypted", "password").expect("kept");
        assert_eq!(kept.get(b"encrypted", "password"), Some(&b"key"[..]));
        assert_eq!(kept.get(b"encrypted", "Password"), None);
        assert_eq!(kept.get(b"encrypted", ""), None);
        assert_eq!(kept.get(b"Encrypted", "password"), None);
        // The same bytes, cut at another place.
        assert_eq!(kept.get(b"encryptedp", "assword"), None);
        assert_eq!(kept.get(b"encrypte", "dpassword"), None);
    }

    #[test]
    fn unlocked_key_fingerprints_have_a_random_key_each() {
        let new = || UnlockedKey::new(b"key", b"encrypted", "password").expect("kept");
        let (one, other) = (new(), new());
        assert!(one.secret.is_locked());
        // The same input: a hash without a random key would be the same, too,
        // and could be used to guess the password.
        assert_ne!(one.fingerprint.as_bytes(), other.fingerprint.as_bytes());
        assert_ne!(
            one.secret.as_slice()[..FINGERPRINT_KEY_LEN],
            other.secret.as_slice()[..FINGERPRINT_KEY_LEN]
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_key_that_children_would_get_is_not_kept() {
        let kept = |secret| UnlockedKey::keep(secret, b"encrypted", "password").is_some();
        assert!(kept(LockedVec::for_this_process(vec![7; 64])));
        assert!(!kept(LockedVec::new(vec![7; 64])));
    }

    /// Runs `check` in a forked child and returns its exit code. A crash is -1.
    ///
    /// `check` must not allocate: another thread of the parent could have held
    /// the lock of the allocator.
    #[cfg(unix)]
    fn in_forked_child(check: impl FnOnce() -> i32) -> i32 {
        // SAFETY: the child runs `check` and leaves at once.
        let child = unsafe { libc::fork() };
        if child == 0 {
            let code = check();
            unsafe { libc::_exit(code) };
        }
        assert!(child > 0, "fork failed");
        let mut status = 0;
        // SAFETY: waits for the child from above.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            -1
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_forked_child_does_not_get_the_memory_of_an_unlocked_key() {
        let mut kept = Some(UnlockedKey::new(b"key", b"encrypted", "password").expect("kept"));
        let code = in_forked_child(|| {
            let kept = kept.as_mut().unwrap();
            let LockedBacking::Mmap { ptr, map_len, .. } = &kept.secret.backing else {
                return 1;
            };
            // `write` reports memory that is not there instead of crashing.
            let mut pipe = [0; 2];
            let mut copy = [0u8; 64];
            let copied = unsafe {
                libc::pipe(pipe.as_mut_ptr());
                let length = copy.len().min(*map_len);
                libc::write(pipe[1], ptr.cast(), length) > 0
                    && libc::read(pipe[0], copy.as_mut_ptr().cast(), length) > 0
            };
            if copied && copy.iter().any(|&byte| byte != 0) {
                return 2;
            }
            if copied == cfg!(target_vendor = "apple") {
                return 3;
            }
            0
        });
        assert_eq!(code, 0, "the child has the key of its parent");
        assert!(kept.take().unwrap().get(b"encrypted", "password").is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_forked_child_can_read_wipe_and_drop_an_unlocked_key() {
        let mut kept = Some(UnlockedKey::new(b"key", b"encrypted", "password").expect("kept"));
        let code = in_forked_child(|| {
            let mut kept = kept.take().unwrap();
            if kept.get(b"encrypted", "password").is_some() {
                return 1;
            }
            if kept.secret.as_slice().iter().any(|&byte| byte != 0) {
                return 2;
            }
            kept.secret.zeroize();
            // The address may belong to something else by now. On Apple systems
            // the child must not wipe or unmap that.
            #[cfg(target_vendor = "apple")]
            {
                let LockedBacking::Mmap { ptr, map_len, .. } = kept.secret.backing else {
                    return 3;
                };
                let other = unsafe {
                    libc::mmap(
                        ptr.cast(),
                        map_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                        -1,
                        0,
                    )
                };
                if other != ptr.cast() {
                    return 4;
                }
                unsafe { ptr.write(7) };
                drop(kept);
                if unsafe { ptr.read() } != 7 {
                    return 5;
                }
            }
            #[cfg(not(target_vendor = "apple"))]
            drop(kept);
            0
        });
        assert_eq!(code, 0);
        assert!(kept.unwrap().get(b"encrypted", "password").is_some());
    }

    /// Agents without a stored key hold it in such memory, and a forked child
    /// can go on using them.
    #[cfg(unix)]
    #[test]
    fn a_forked_child_still_gets_an_ordinary_locked_vec() {
        let ordinary = LockedVec::new(vec![7; 64]);
        assert!(!ordinary.is_hidden_from_children());
        assert_eq!(
            in_forked_child(|| i32::from(ordinary.as_slice() != [7; 64])),
            0
        );
    }

    #[test]
    fn test_locked_vec_large_allocation() {
        // ML-DSA-87 private key is ~4896 bytes. Test with a larger buffer.
        let data = vec![0xFF_u8; 8192];
        let lv = LockedVec::new(data);
        assert_eq!(lv.len(), 8192);
        if cfg!(unix) {
            assert!(
                lv.is_locked(),
                "mlock should succeed for 8192 bytes on Unix"
            );
        }
    }
}
