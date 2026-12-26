//! Replay-attack protection for HTTP / API payload signatures.
//!
//! This is the **only** place in JACS that enforces signature freshness.
//! Document signatures (`agent::*`, `trust::*`, inline media) have no
//! age check by design: a JACS-signed document is valid for the working
//! life of its signing key. Anything in this module applies exclusively
//! to short-lived payload envelopes used over HTTP / RPC transports.
//!
//! Knobs: `JACS_PAYLOAD_MAX_REPLAY_SECONDS` (default 300s / 5 min) and
//! `JACS_REPLAY_STORE_MAX_ENTRIES` (default 6,000,000, see [`InMemoryReplayStore`]).
//!
//! Future work: cross-check payload `iat` against the signing key's
//! rotation timeline so payloads produced by a rotated-out key are
//! rejected even if their nonce is still within the replay window.

use crate::error::JacsError;
use crate::observability::convenience::{
    SecurityOutcome, SecurityPolicy, SecuritySource, record_security_outcome,
};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::binary_heap::PeekMut;
use std::collections::hash_map::Entry;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};
use tracing::{debug, warn};

pub const DEFAULT_PAYLOAD_MAX_REPLAY_SECONDS: u64 = 300;
const MIN_REPLAY_TTL_SECONDS: i64 = DEFAULT_PAYLOAD_MAX_REPLAY_SECONDS as i64;
/// How many live nonces the default in-memory store remembers at most, for any replay window.
///
/// One process verifies about 3,000 messages a second. With the default window of 300 seconds, and
/// 300 seconds more for a signer whose clock is fast, at most 1,800,000 of them are valid at the
/// same time. One signer may fill half of the store, so this has room for all of them.
const DEFAULT_STORE_MAX_ENTRIES: u64 = 6_000_000;
const STORE_MAX_ENTRIES_VARIABLE: &str = "JACS_REPLAY_STORE_MAX_ENTRIES";

/// Returns the payload replay window used by payload verification.
///
/// `JACS_PAYLOAD_MAX_REPLAY_SECONDS` overrides the default.
pub fn payload_replay_window_seconds() -> u64 {
    std::env::var("JACS_PAYLOAD_MAX_REPLAY_SECONDS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_PAYLOAD_MAX_REPLAY_SECONDS)
}

fn effective_replay_window_seconds() -> i64 {
    i64::try_from(payload_replay_window_seconds()).unwrap_or(i64::MAX)
}

/// The size of the default in-memory store. `JACS_REPLAY_STORE_MAX_ENTRIES` overrides it.
fn default_store_max_entries() -> u64 {
    let Ok(value) = std::env::var(STORE_MAX_ENTRIES_VARIABLE) else {
        return DEFAULT_STORE_MAX_ENTRIES;
    };
    match value.trim().parse() {
        Ok(entries) if entries > 0 => entries,
        _ => {
            warn!(
                event = "replay_store_setting_ignored",
                setting = STORE_MAX_ENTRIES_VARIABLE,
                "The setting is not a number above zero; the default is used"
            );
            DEFAULT_STORE_MAX_ENTRIES
        }
    }
}

/// Whether a replay backend is isolated to one process or shared atomically
/// across service replicas.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ReplayStoreScope {
    ProcessLocal,
    Shared,
}

/// Atomic nonce-consumption backend.
///
/// Implementations must return `Ok(true)` to exactly one concurrent caller
/// for a new key and `Ok(false)` to every duplicate until `ttl` expires.
/// Backend errors must be returned; JACS fails closed on them.
pub trait ReplayStore: Send + Sync {
    fn consume(&self, key: &str, ttl: Duration) -> Result<bool, JacsError>;

    /// Like [`ReplayStore::consume`], and tells the store who signed the message.
    ///
    /// JACS calls this one. A store with limited room can use `signer` to keep one signer from
    /// taking the room of all others. `key` alone still decides what a duplicate is.
    fn consume_for_signer(
        &self,
        signer: &str,
        key: &str,
        ttl: Duration,
    ) -> Result<bool, JacsError> {
        let _ = signer;
        self.consume(key, ttl)
    }

    fn name(&self) -> &'static str;
    fn scope(&self) -> ReplayStoreScope;
}

/// Bounded process-local replay store.
///
/// It never forgets a nonce before its TTL has passed, also when the system clock is changed. When
/// it is full of such nonces, [`ReplayStore::consume`] returns an error, because a replay could not
/// be detected later.
///
/// One signer never gets more room than is left free for all others. It can fill half of the store,
/// a second one half of the rest, and so on, so that no single signer can keep the others out.
///
/// Memory grows only with use, by at most about 200 bytes for each nonce, and is given back when
/// most nonces have ended. The default store holds 6,000,000 nonces; set
/// `JACS_REPLAY_STORE_MAX_ENTRIES` to change that.
///
/// This is suitable for single-process/local development. Multi-replica
/// services should install a shared atomic implementation and set
/// `JACS_REQUIRE_SHARED_REPLAY_STORE=true`.
pub struct InMemoryReplayStore {
    live: Mutex<LiveNonces>,
    max_entries: u64,
}

/// The first half of a SHA-256 digest, so that a long text needs no more memory than a short one.
///
/// Two nonces with the same half would make the second one look like a replay. That cannot make a
/// replay look new.
type ShortDigest = [u8; 16];

fn short_digest(text: &str) -> ShortDigest {
    let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
    std::array::from_fn(|index| digest[index])
}

#[derive(Default)]
struct LiveNonces {
    seen: HashSet<ShortDigest>,
    /// How many nonces in `seen` each signer has.
    of_signer: HashMap<ShortDigest, u64>,
    ends: BinaryHeap<Reverse<NonceEnd>>,
}

/// When a nonce in `seen` can be forgotten. The soonest on the steady clock comes first.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct NonceEnd {
    steady: Instant,
    system: SystemTime,
    nonce: ShortDigest,
    signer: Option<ShortDigest>,
}

impl LiveNonces {
    /// Forgets the nonces whose messages are no longer valid.
    ///
    /// The system clock decides whether a message is valid, and it can be set back. A nonce ends
    /// when its TTL has passed on that clock and on the one that never goes back.
    fn forget_expired(&mut self, now: Instant, system_time: SystemTime) {
        while let Some(mut next) = self.ends.peek_mut() {
            let end = &mut next.0;
            if end.steady > now {
                break;
            }
            match end.system.duration_since(system_time) {
                // Look again soon: the system clock can be corrected before that time has passed.
                Ok(left) if !left.is_zero() => {
                    match now.checked_add(left.min(Duration::from_secs(60))) {
                        Some(later) => end.steady = later,
                        None => break,
                    }
                }
                _ => {
                    let Reverse(end) = PeekMut::pop(next);
                    self.seen.remove(&end.nonce);
                    if let Some(signer) = end.signer
                        && let Entry::Occupied(mut count) = self.of_signer.entry(signer)
                    {
                        *count.get_mut() -= 1;
                        if *count.get() == 0 {
                            count.remove();
                        }
                    }
                }
            }
        }
        self.give_memory_back();
    }

    /// Shrinks what is mostly empty, and keeps room for twice the present use.
    fn give_memory_back(&mut self) {
        let mostly_empty = |capacity: usize, used: usize| capacity > 1_024 && used < capacity / 4;
        if mostly_empty(self.seen.capacity(), self.seen.len()) {
            self.seen.shrink_to(self.seen.len() * 2);
        }
        if mostly_empty(self.of_signer.capacity(), self.of_signer.len()) {
            self.of_signer.shrink_to(self.of_signer.len() * 2);
        }
        if mostly_empty(self.ends.capacity(), self.ends.len()) {
            self.ends.shrink_to(self.ends.len() * 2);
        }
    }
}

impl InMemoryReplayStore {
    /// Build a process-local store for at most `max_capacity` live nonces, of which one signer can
    /// use half.
    ///
    /// The legacy `default_ttl` argument is retained for source compatibility;
    /// each [`ReplayStore::consume`] call now supplies the authoritative TTL.
    pub fn new(_default_ttl: Duration, max_capacity: u64) -> Self {
        Self {
            live: Mutex::default(),
            max_entries: max_capacity,
        }
    }

    fn consume_at(
        &self,
        signer: Option<&str>,
        key: &str,
        ttl: Duration,
        now: Instant,
        system_time: SystemTime,
    ) -> Result<bool, JacsError> {
        if ttl.is_zero() {
            return Err(JacsError::ValidationError(
                "Replay nonce TTL must be greater than zero".to_string(),
            ));
        }
        // About a hundred years, because a clock has a last date.
        let ttl = ttl.min(Duration::from_secs(100 * 365 * 24 * 60 * 60));
        let (Some(steady), Some(system)) = (now.checked_add(ttl), system_time.checked_add(ttl))
        else {
            return Err(JacsError::Internal {
                message: "The clock is too near its last date to remember a message".to_string(),
            });
        };
        let nonce = short_digest(key);
        let signer = signer.map(short_digest);

        let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        live.forget_expired(now, system_time);
        if live.seen.contains(&nonce) {
            return Ok(false);
        }
        let free = self.max_entries.saturating_sub(live.seen.len() as u64);
        let of_signer = signer.map_or(0, |signer| {
            live.of_signer.get(&signer).copied().unwrap_or_default()
        });
        // Keep each signer within half of the remaining capacity (floor),
        // while still allowing 1 entry when max_entries == 1.
        if free == 0 || (signer.is_some() && self.max_entries > 1 && of_signer + 1 >= free) {
            let full = if free == 0 {
                format!(
                    "is full: it remembers {} messages that are still valid",
                    self.max_entries
                )
            } else {
                format!(
                    "is full for this signer: it remembers {of_signer} of its messages that are \
                     still valid, and keeps the room that is left for other signers"
                )
            };
            return Err(JacsError::Internal {
                message: format!(
                    "The in-memory replay store {full}. Another message is refused, because a \
                     replay of it could not be detected. Set {STORE_MAX_ENTRIES_VARIABLE} to a \
                     higher number than {}, or install a shared replay store.",
                    self.max_entries
                ),
            });
        }
        live.seen.insert(nonce);
        if let Some(signer) = signer {
            *live.of_signer.entry(signer).or_default() += 1;
        }
        live.ends.push(Reverse(NonceEnd {
            steady,
            system,
            nonce,
            signer,
        }));
        Ok(true)
    }
}

impl Default for InMemoryReplayStore {
    fn default() -> Self {
        let ttl = effective_replay_window_seconds().max(MIN_REPLAY_TTL_SECONDS) as u64;
        Self::new(Duration::from_secs(ttl), default_store_max_entries())
    }
}

impl ReplayStore for InMemoryReplayStore {
    /// Every signer shares the room of the whole store.
    fn consume(&self, key: &str, ttl: Duration) -> Result<bool, JacsError> {
        self.consume_at(None, key, ttl, Instant::now(), SystemTime::now())
    }

    fn consume_for_signer(
        &self,
        signer: &str,
        key: &str,
        ttl: Duration,
    ) -> Result<bool, JacsError> {
        self.consume_at(Some(signer), key, ttl, Instant::now(), SystemTime::now())
    }

    /// Metrics and logs of released versions have this name.
    fn name(&self) -> &'static str {
        "moka-process-local"
    }

    fn scope(&self) -> ReplayStoreScope {
        ReplayStoreScope::ProcessLocal
    }
}

static REPLAY_STORE: LazyLock<RwLock<Arc<dyn ReplayStore>>> =
    LazyLock::new(|| RwLock::new(Arc::new(InMemoryReplayStore::default())));

/// Install an application-owned replay backend and return the previous one.
///
/// Services should call this once during startup. Returning the old backend
/// makes scoped test configuration and rollback explicit.
pub fn install_replay_store(
    store: Arc<dyn ReplayStore>,
) -> Result<Arc<dyn ReplayStore>, JacsError> {
    let mut current = REPLAY_STORE.write().map_err(|_| JacsError::Internal {
        message: "Replay store lock poisoned while installing backend".to_string(),
    })?;
    Ok(std::mem::replace(&mut *current, store))
}

fn replay_window_enabled() -> bool {
    effective_replay_window_seconds() > 0
}

fn require_shared_replay_store() -> bool {
    std::env::var("JACS_REQUIRE_SHARED_REPLAY_STORE")
        .ok()
        .is_some_and(|value| value.eq_ignore_ascii_case("true") || value == "1")
}

/// Build the domain-separated key passed to every replay backend.
///
/// This is crate-visible so protocol preparation APIs can hand application-
/// owned stores the exact same key that native verification consumes.
pub(crate) fn replay_key(scope: &str, nonce: &str) -> String {
    let scope = scope.trim();
    let nonce = nonce.trim();
    format!("jacs-replay-v1:{}:{scope}:{nonce}", scope.len())
}

fn record_replay_outcome(backend: &str, outcome: &str) {
    let mut labels = HashMap::new();
    labels.insert("backend".to_string(), backend.to_string());
    labels.insert("outcome".to_string(), outcome.to_string());
    crate::observability::metrics::increment_counter("jacs_replay_checks_total", 1, Some(labels));
}

fn check_and_store_nonce_with_policy_and_ttl(
    store: &dyn ReplayStore,
    signer: &str,
    scope: &str,
    nonce: &str,
    require_shared: bool,
    ttl: Duration,
) -> Result<(), JacsError> {
    if scope.trim().is_empty() || nonce.trim().is_empty() {
        record_replay_outcome(store.name(), "invalid_input");
        record_security_outcome(
            SecuritySource::Replay,
            SecurityOutcome::ParserRejected,
            SecurityPolicy::Strict,
            None,
            Some(nonce),
        );
        warn!(
            event = "replay_nonce_rejected",
            backend = store.name(),
            reason = "empty_scope_or_nonce",
            "Replay nonce rejected before store access"
        );
        return Err(JacsError::ValidationError(
            "Replay scope and nonce must be non-empty".to_string(),
        ));
    }

    if ttl.is_zero() {
        record_replay_outcome(store.name(), "invalid_ttl");
        return Err(JacsError::ValidationError(
            "Replay nonce TTL must be greater than zero".to_string(),
        ));
    }

    if require_shared && store.scope() != ReplayStoreScope::Shared {
        record_replay_outcome(store.name(), "shared_store_required");
        record_security_outcome(
            SecuritySource::Replay,
            SecurityOutcome::StoreUnavailable,
            SecurityPolicy::Strict,
            None,
            Some(nonce),
        );
        warn!(
            event = "replay_store_unavailable",
            backend = store.name(),
            reason = "shared_store_required",
            "Replay verification failed closed because the configured store is process-local"
        );
        return Err(JacsError::Internal {
            message:
                "A shared replay store is required, but only a process-local backend is installed"
                    .to_string(),
        });
    }

    let fresh = match store.consume_for_signer(signer, &replay_key(scope, nonce), ttl) {
        Ok(fresh) => fresh,
        Err(error) => {
            record_replay_outcome(store.name(), "store_error");
            record_security_outcome(
                SecuritySource::Replay,
                SecurityOutcome::StoreUnavailable,
                SecurityPolicy::Strict,
                None,
                Some(nonce),
            );
            warn!(
                event = "replay_store_error",
                backend = store.name(),
                error_kind = "replay_store_unavailable",
                "Replay verification failed closed because the store returned an error"
            );
            return Err(error);
        }
    };

    if fresh {
        record_replay_outcome(store.name(), "accepted");
        record_security_outcome(
            SecuritySource::Replay,
            SecurityOutcome::Valid,
            SecurityPolicy::Strict,
            None,
            Some(nonce),
        );
        debug!(
            event = "replay_nonce_accepted",
            backend = store.name(),
            "Replay nonce consumed atomically"
        );
        Ok(())
    } else {
        record_replay_outcome(store.name(), "duplicate");
        record_security_outcome(
            SecuritySource::Replay,
            SecurityOutcome::Duplicate,
            SecurityPolicy::Strict,
            None,
            Some(nonce),
        );
        warn!(
            event = "replay_nonce_rejected",
            backend = store.name(),
            reason = "duplicate",
            "Replay nonce rejected"
        );
        Err(JacsError::SignatureVerificationFailed {
            reason: "Replay attack detected: nonce has already been used in this replay window."
                .to_string(),
        })
    }
}

fn check_and_store_nonce_with_policy(
    store: &dyn ReplayStore,
    scope: &str,
    nonce: &str,
    require_shared: bool,
) -> Result<(), JacsError> {
    check_and_store_nonce_with_policy_and_ttl(
        store,
        scope,
        scope,
        nonce,
        require_shared,
        Duration::from_secs(payload_replay_window_seconds().max(1)),
    )
}

/// Atomically consume a nonce in an explicitly supplied backend for `ttl`.
///
/// This path is suitable for application-owned shared stores: the backend's
/// atomic `consume` implementation is used directly, and backend errors fail
/// verification closed.
pub fn check_and_store_nonce_with_store(
    store: &dyn ReplayStore,
    scope: &str,
    nonce: &str,
    ttl: Duration,
) -> Result<(), JacsError> {
    check_and_store_nonce_with_policy_and_ttl(store, scope, scope, nonce, false, ttl)
}

/// Atomically consume a nonce in the installed backend for the caller's
/// effective credential lifetime.
pub fn check_and_store_nonce_with_ttl(
    scope: &str,
    nonce: &str,
    ttl: Duration,
) -> Result<(), JacsError> {
    check_and_store_nonce_of_signer(scope, scope, nonce, ttl)
}

/// Like [`check_and_store_nonce_with_ttl`], for a `scope` that the signer can choose.
///
/// `signer` is the SHA-256 of the raw public key that the signature was verified with. Names and
/// hashes in the message do not count: a signer can have more than one of them for the same key.
/// The in-memory store limits how much room one signer gets.
pub(crate) fn check_and_store_nonce_of_signer(
    signer: &str,
    scope: &str,
    nonce: &str,
    ttl: Duration,
) -> Result<(), JacsError> {
    let store = REPLAY_STORE
        .read()
        .map_err(|_| JacsError::Internal {
            message: "Replay store lock poisoned while consuming nonce".to_string(),
        })?
        .clone();
    check_and_store_nonce_with_policy_and_ttl(
        store.as_ref(),
        signer,
        scope,
        nonce,
        require_shared_replay_store(),
        ttl,
    )
}

/// Rejects duplicate nonces observed within the replay window.
///
/// `scope` should identify the signer context (e.g. `agentID`) so two different
/// agents using the same nonce value do not collide.
pub fn check_and_store_nonce(scope: &str, nonce: &str) -> Result<(), JacsError> {
    if !replay_window_enabled() {
        return Ok(());
    }
    let store = REPLAY_STORE
        .read()
        .map_err(|_| JacsError::Internal {
            message: "Replay store lock poisoned while consuming nonce".to_string(),
        })?
        .clone();
    check_and_store_nonce_with_policy(store.as_ref(), scope, nonce, require_shared_replay_store())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;
    use std::time::UNIX_EPOCH;

    #[test]
    fn concurrent_nonce_consumption_accepts_exactly_once() {
        const WORKERS: usize = 64;
        let store = Arc::new(InMemoryReplayStore::new(Duration::from_secs(60), 10_000));
        for trial in 0..20 {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos();
            let scope = format!("atomic-replay-test-{}-{trial}", std::process::id());
            let nonce = format!("{unique}");
            let barrier = Arc::new(Barrier::new(WORKERS));
            let mut joins = Vec::with_capacity(WORKERS);

            for _ in 0..WORKERS {
                let barrier = Arc::clone(&barrier);
                let scope = scope.clone();
                let nonce = nonce.clone();
                let store = Arc::clone(&store);
                joins.push(thread::spawn(move || {
                    barrier.wait();
                    check_and_store_nonce_with_policy(store.as_ref(), &scope, &nonce, false).is_ok()
                }));
            }

            let accepted = joins
                .into_iter()
                .map(|join| usize::from(join.join().expect("replay worker must not panic")))
                .sum::<usize>();
            assert_eq!(
                accepted, 1,
                "trial {trial}: one nonce must be consumed exactly once"
            );
        }
    }

    #[derive(Default)]
    struct SharedTestStore {
        seen: Mutex<HashSet<String>>,
    }

    impl ReplayStore for SharedTestStore {
        fn consume(&self, key: &str, _ttl: Duration) -> Result<bool, JacsError> {
            let mut seen = self.seen.lock().map_err(|_| JacsError::Internal {
                message: "test replay store lock poisoned".to_string(),
            })?;
            Ok(seen.insert(key.to_string()))
        }

        fn name(&self) -> &'static str {
            "shared-test"
        }

        fn scope(&self) -> ReplayStoreScope {
            ReplayStoreScope::Shared
        }
    }

    struct FailingStore;

    impl ReplayStore for FailingStore {
        fn consume(&self, _key: &str, _ttl: Duration) -> Result<bool, JacsError> {
            Err(JacsError::Internal {
                message: "shared replay backend unavailable".to_string(),
            })
        }

        fn name(&self) -> &'static str {
            "failing-test"
        }

        fn scope(&self) -> ReplayStoreScope {
            ReplayStoreScope::Shared
        }
    }

    #[test]
    fn shared_backend_satisfies_required_policy_and_rejects_duplicate() {
        let store = SharedTestStore::default();
        check_and_store_nonce_with_policy(&store, "agent-a", "nonce-a", true)
            .expect("first shared consumption succeeds");
        let duplicate = check_and_store_nonce_with_policy(&store, "agent-a", "nonce-a", true)
            .expect_err("duplicate must fail");
        assert!(matches!(
            duplicate,
            JacsError::SignatureVerificationFailed { .. }
        ));
    }

    #[test]
    fn required_shared_policy_rejects_process_local_backend() {
        let store = InMemoryReplayStore::new(Duration::from_secs(60), 100);
        let error = check_and_store_nonce_with_policy(&store, "agent", "nonce", true)
            .expect_err("process-local store must fail closed");
        assert!(
            matches!(error, JacsError::Internal { ref message } if message.contains("shared replay store"))
        );
    }

    #[test]
    fn replay_store_error_fails_closed() {
        let error = check_and_store_nonce_with_policy(&FailingStore, "agent", "nonce", true)
            .expect_err("backend failure must reject verification");
        assert!(
            matches!(error, JacsError::Internal { ref message } if message.contains("unavailable"))
        );
    }

    #[test]
    fn empty_scope_or_nonce_is_rejected_before_store_access() {
        let store = SharedTestStore::default();
        assert!(check_and_store_nonce_with_policy(&store, "", "nonce", false).is_err());
        assert!(check_and_store_nonce_with_policy(&store, "agent", " ", false).is_err());
        assert!(store.seen.lock().expect("test store lock").is_empty());
    }

    #[test]
    fn in_memory_store_honors_each_callers_ttl() {
        let store = InMemoryReplayStore::new(Duration::from_secs(60), 100);

        assert!(
            store
                .consume("short-lived", Duration::from_millis(20))
                .expect("first short-lived consume")
        );
        assert!(
            store
                .consume("long-lived", Duration::from_secs(2))
                .expect("first long-lived consume")
        );

        thread::sleep(Duration::from_millis(80));

        assert!(
            store
                .consume("short-lived", Duration::from_millis(20))
                .expect("expired entry should be fresh again"),
            "the per-entry TTL must not be replaced by the constructor TTL"
        );
        assert!(
            !store
                .consume("long-lived", Duration::from_secs(2))
                .expect("long-lived duplicate check"),
            "a longer caller TTL must keep the nonce consumed"
        );
    }

    #[test]
    fn full_store_refuses_new_nonces_and_remembers_the_old_ones() {
        // One signer can use half of the store.
        let store = InMemoryReplayStore::new(Duration::from_secs(60), 6);
        let nonces = ["first", "second", "third"];
        for nonce in nonces {
            check_and_store_nonce_with_policy(&store, "agent", nonce, false)
                .expect("below the limit");
        }
        for attempt in 0..20 {
            let error = check_and_store_nonce_with_policy(
                &store,
                "agent",
                &format!("new-{attempt}"),
                false,
            )
            .expect_err("a nonce that cannot be remembered must be refused");
            assert!(
                matches!(&error, JacsError::Internal { message } if message.contains("full")),
                "{error}"
            );
        }
        for nonce in nonces {
            let error = check_and_store_nonce_with_policy(&store, "agent", nonce, false)
                .expect_err("a live nonce must stay consumed");
            assert!(
                matches!(error, JacsError::SignatureVerificationFailed { .. }),
                "{error}"
            );
        }
    }

    #[test]
    fn full_store_accepts_again_after_nonces_expire() {
        let store = InMemoryReplayStore::new(Duration::from_secs(60), 2);
        let long = Duration::from_secs(60);
        assert!(store.consume("long-lived", long).expect("first"));
        assert!(
            store
                .consume("short-lived", Duration::from_millis(50))
                .expect("second")
        );
        store
            .consume("too-early", long)
            .expect_err("the store is full");

        let accepted = (0..100).any(|_| {
            thread::sleep(Duration::from_millis(50));
            store.consume("later", long).is_ok()
        });
        assert!(accepted, "expired entries must make room");
        assert!(!store.consume("long-lived", long).expect("duplicate"));
        assert!(!store.consume("later", long).expect("duplicate"));
    }

    #[test]
    fn a_changed_system_clock_does_not_make_the_store_forget() {
        let seconds = Duration::from_secs;
        let (start, system_start) = (Instant::now(), SystemTime::now());
        let ttl = seconds(300);

        // Set back by a minute: the message stays valid for a minute longer.
        let store = InMemoryReplayStore::new(ttl, 1);
        let consume = |key: &str, passed, on_system_clock| {
            let system_time = system_start + seconds(on_system_clock);
            store.consume_at(None, key, ttl, start + seconds(passed), system_time)
        };
        assert!(consume("message", 0, 0).unwrap());
        for passed in [299, 301, 359] {
            assert!(
                !consume("message", passed, passed - 60).unwrap(),
                "{passed}"
            );
            consume("other", passed, passed - 60).expect_err("the store is full");
        }
        assert!(consume("message", 361, 301).unwrap());

        // Set back by a year, which is corrected soon after.
        assert!(!consume("message", 700, 0).unwrap());
        assert!(consume("message", 761, 761).unwrap());

        // Set forward by an hour, and back again.
        let store = InMemoryReplayStore::new(ttl, 1);
        let consume = |passed, on_system_clock| {
            let system_time = system_start + seconds(on_system_clock);
            store.consume_at(None, "message", ttl, start + seconds(passed), system_time)
        };
        assert!(consume(0, 0).unwrap());
        assert!(!consume(10, 3_610).unwrap());
        assert!(!consume(20, 20).unwrap());
        assert!(consume(300, 300).unwrap());
    }

    #[test]
    fn full_store_keeps_the_limit_with_several_threads() {
        const LIMIT: usize = 100;
        let ttl = Duration::from_secs(60);
        let store = InMemoryReplayStore::new(ttl, LIMIT as u64);
        let barrier = Barrier::new(8);
        let accepted: Vec<String> = thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|worker| {
                    let (store, barrier) = (&store, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        (0..50)
                            .map(|n| format!("{worker}-{n}"))
                            .filter(|nonce| store.consume(nonce, ttl).unwrap_or(false))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            workers
                .into_iter()
                .flat_map(|worker| worker.join().expect("replay worker must not panic"))
                .collect()
        });
        assert_eq!(accepted.len(), LIMIT);
        for nonce in accepted {
            assert!(!store.consume(&nonce, ttl).expect("duplicate"), "{nonce}");
        }
    }

    #[test]
    fn signers_cannot_take_the_room_of_others() {
        let ttl = Duration::from_secs(60);
        let store = InMemoryReplayStore::new(ttl, 1_000);
        let fill = |signer: &str| {
            (0..)
                .take_while(|n| {
                    store
                        .consume_for_signer(signer, &format!("{signer}-{n}"), ttl)
                        .is_ok()
                })
                .count()
        };
        assert_eq!(fill("alone"), 500);
        let error = store
            .consume_for_signer("alone", "one more", ttl)
            .expect_err("the share is used up")
            .to_string();
        assert!(error.contains("full for this signer"), "{error}");
        assert!(error.contains(STORE_MAX_ENTRIES_VARIABLE), "{error}");

        // Each of the next signers that sends as much as it can gets at most half of what is left.
        let next = [1, 2, 3, 4].map(|signer| fill(&format!("greedy-{signer}")));
        assert_eq!(next, [250, 125, 62, 31]);

        // Odd total capacity still holds one signer to floor(capacity / 2).
        let odd = InMemoryReplayStore::new(ttl, 5);
        let accepted = (0..5)
            .take_while(|n| {
                odd.consume_for_signer("odd", &format!("odd-{n}"), ttl)
                    .is_ok()
            })
            .count();
        assert_eq!(accepted, 2);
        assert!(store.consume_for_signer("new", "hello", ttl).expect("room"));
        // Nothing was forgotten for that.
        assert!(!store.consume_for_signer("alone", "alone-0", ttl).unwrap());
        assert!(!store.consume_for_signer("other", "alone-0", ttl).unwrap());
    }

    #[test]
    fn a_signer_does_not_get_more_room_with_other_scopes() {
        let ttl = Duration::from_secs(60);
        let store = InMemoryReplayStore::new(ttl, 10);
        let accepted = (0..10)
            .filter(|n| {
                let scope = format!("agent-{n}");
                check_and_store_nonce_with_policy_and_ttl(
                    &store, "one key", &scope, "nonce", false, ttl,
                )
                .is_ok()
            })
            .count();
        assert_eq!(accepted, 5);
    }

    #[test]
    fn the_room_and_memory_of_ended_nonces_are_given_back() {
        const NONCES: usize = 20_000;
        let ttl = Duration::from_secs(300);
        let (start, system_start) = (Instant::now(), SystemTime::now());
        let store = InMemoryReplayStore::new(ttl, 2 * NONCES as u64);
        let consume = |signer: &str, key: &str, passed: u64| {
            let passed = Duration::from_secs(passed);
            store.consume_at(
                Some(signer),
                key,
                ttl,
                start + passed,
                system_start + passed,
            )
        };
        let capacities = || {
            let live = store.live.lock().unwrap();
            [
                live.seen.capacity(),
                live.ends.capacity(),
                live.of_signer.capacity(),
            ]
        };

        for n in 0..NONCES {
            // Half of the messages come from one signer, the others from many.
            let signer = format!("signer-{}", if n % 2 == 0 { 0 } else { n });
            assert!(consume(&signer, &n.to_string(), 0).unwrap());
        }
        assert!(capacities().iter().all(|capacity| *capacity >= NONCES / 2));
        assert!(consume("signer-0", "after the spike", 301).unwrap());
        assert!(
            capacities().iter().all(|capacity| *capacity <= 1_024),
            "{:?}",
            capacities()
        );
        let live = store.live.lock().unwrap();
        assert_eq!((live.seen.len(), live.of_signer.len()), (1, 1));
    }

    #[test]
    fn a_clock_at_its_last_date_is_an_error() {
        let store = InMemoryReplayStore::new(Duration::from_secs(60), 10);
        let mut last = SystemTime::now();
        for exponent in (0..63).rev() {
            let step = Duration::from_secs(1 << exponent);
            last = last.checked_add(step).unwrap_or(last);
        }
        store
            .consume_at(
                None,
                "message",
                Duration::from_secs(60),
                Instant::now(),
                last,
            )
            .expect_err("the end of the message cannot be stored");
        assert!(store.consume("message", Duration::from_secs(60)).unwrap());
    }

    #[test]
    #[serial_test::serial(jacs_env)]
    fn the_size_of_the_default_store_has_a_limit_and_a_setting() {
        const WINDOW: &str = "JACS_PAYLOAD_MAX_REPLAY_SECONDS";
        let saved = [WINDOW, STORE_MAX_ENTRIES_VARIABLE].map(|name| (name, std::env::var_os(name)));
        let size_with = |window: &str, entries: Option<&str>| {
            unsafe {
                std::env::set_var(WINDOW, window);
                match entries {
                    Some(entries) => std::env::set_var(STORE_MAX_ENTRIES_VARIABLE, entries),
                    None => std::env::remove_var(STORE_MAX_ENTRIES_VARIABLE),
                }
            }
            InMemoryReplayStore::default().max_entries
        };
        let sizes = [
            size_with("300", None),
            size_with("86400", None),
            size_with(&u64::MAX.to_string(), None),
            size_with("86400", Some("250000000")),
            size_with("300", Some(" 10 ")),
            size_with("300", Some("0")),
            size_with("300", Some("many")),
        ];
        for (name, value) in saved {
            unsafe {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
        let default = DEFAULT_STORE_MAX_ENTRIES;
        assert_eq!(
            sizes,
            [default, default, default, 250_000_000, 10, default, default]
        );
    }

    #[test]
    #[serial_test::serial(jacs_env)]
    fn default_store_has_room_for_more_than_a_verifier_can_check() {
        // At most 3,000 messages a second, each valid for at most the window and the clock skew.
        let live = 3_000 * (DEFAULT_PAYLOAD_MAX_REPLAY_SECONDS + 300);
        let store = InMemoryReplayStore::default();
        assert!(store.max_entries / 2 > live);
        assert!(
            store
                .consume("no expiry", Duration::MAX)
                .expect("first use")
        );
        assert!(
            !store
                .consume("no expiry", Duration::MAX)
                .expect("duplicate")
        );
    }

    #[derive(Default)]
    struct TtlRecordingStore {
        ttls: Mutex<Vec<Duration>>,
    }

    impl ReplayStore for TtlRecordingStore {
        fn consume(&self, _key: &str, ttl: Duration) -> Result<bool, JacsError> {
            self.ttls.lock().expect("recording store lock").push(ttl);
            Ok(true)
        }

        fn name(&self) -> &'static str {
            "ttl-recording-test"
        }

        fn scope(&self) -> ReplayStoreScope {
            ReplayStoreScope::Shared
        }
    }

    #[test]
    fn explicit_store_path_forwards_the_effective_credential_ttl() {
        let store = TtlRecordingStore::default();
        check_and_store_nonce_with_store(
            &store,
            "signed-event:agent",
            "document-id",
            Duration::from_secs(937),
        )
        .expect("explicit replay store should accept first use");

        assert_eq!(
            store.ttls.lock().expect("recording store lock").as_slice(),
            &[Duration::from_secs(937)]
        );
    }
}
