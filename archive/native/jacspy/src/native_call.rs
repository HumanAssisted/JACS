//! Native work without Python's interpreter lock.
//!
//! As long as the binding held that lock, two calls of one program never ran at
//! the same time, and never while another thread called `os.fork()`. Programs
//! rely on that in two places, so it still holds there:
//!
//! - A call that rewrites files runs alone among the calls that rewrite or load
//!   them. Otherwise a load could see half a key rotation, or one of two
//!   signatures added to the same text file could get lost.
//! - `os.fork()` waits for the native calls that run. A child has only the thread
//!   that forked, so an agent in use by another thread would stay locked in the
//!   child for ever.
//!
//! Native work never waits for the interpreter lock, so a thread that holds it
//! may wait for native work.

use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{PoisonError, RwLock};
use std::time::Duration;

/// Held shared by calls that load files, and alone by calls that rewrite them.
static FILES: RwLock<()> = RwLock::new(());
/// Native calls that run now.
static RUNNING: AtomicUsize = AtomicUsize::new(0);
/// Threads between the start and the end of an `os.fork()`.
static FORKING: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Whether this thread is the one that forks. Its own calls must not wait.
    static FORKS_HERE: Cell<bool> = const { Cell::new(false) };
}

/// One of the calls in [`RUNNING`].
struct Running;

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, SeqCst);
    }
}

fn wait_a_moment(py: Python<'_>) {
    py.detach(|| std::thread::sleep(Duration::from_micros(200)));
}

/// Ways to run native work while other Python threads go on.
pub(crate) trait NativeCall<'py> {
    /// For work that shares no files with other calls.
    fn native<T: Send>(self, work: impl Send + FnOnce() -> T) -> T;
    /// For work that loads files which another call could be rewriting.
    fn native_load<T: Send>(self, work: impl Send + FnOnce() -> T) -> T;
    /// For work that rewrites files, or creates files with a fixed name.
    fn native_alone<T: Send>(self, work: impl Send + FnOnce() -> T) -> T;
}

impl<'py> NativeCall<'py> for Python<'py> {
    fn native<T: Send>(self, work: impl Send + FnOnce() -> T) -> T {
        let running = loop {
            // Counted first, then checked; `before_fork` does it the other way
            // round. So at least one of the two sees the other.
            RUNNING.fetch_add(1, SeqCst);
            let running = Running;
            if FORKING.load(SeqCst) == 0 || FORKS_HERE.get() {
                break running;
            }
            drop(running);
            wait_a_moment(self);
        };
        self.detach(move || {
            // Dropped before the thread waits for the interpreter lock again.
            let _running = running;
            work()
        })
    }

    fn native_load<T: Send>(self, work: impl Send + FnOnce() -> T) -> T {
        self.native(|| {
            let _files = FILES.read().unwrap_or_else(PoisonError::into_inner);
            work()
        })
    }

    fn native_alone<T: Send>(self, work: impl Send + FnOnce() -> T) -> T {
        self.native(|| {
            let _files = FILES.write().unwrap_or_else(PoisonError::into_inner);
            work()
        })
    }
}

#[pyfunction]
fn before_fork(py: Python<'_>) {
    FORKING.fetch_add(1, SeqCst);
    FORKS_HERE.set(true);
    while RUNNING.load(SeqCst) > 0 {
        wait_a_moment(py);
    }
}

#[pyfunction]
fn after_fork_in_parent() {
    FORKS_HERE.set(false);
    FORKING.fetch_sub(1, SeqCst);
}

#[pyfunction]
fn after_fork_in_child() {
    FORKS_HERE.set(false);
    // Other threads could have been about to fork or to call. They are not here.
    FORKING.store(0, SeqCst);
    RUNNING.store(0, SeqCst);
}

/// Let `os.fork()` wait for native calls.
pub(crate) fn watch_forks(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let os = py.import("os")?;
    // Windows has no fork.
    if !os.hasattr("register_at_fork")? {
        return Ok(());
    }
    let hooks = PyDict::new(py);
    hooks.set_item("before", wrap_pyfunction!(before_fork, m)?)?;
    hooks.set_item(
        "after_in_parent",
        wrap_pyfunction!(after_fork_in_parent, m)?,
    )?;
    hooks.set_item("after_in_child", wrap_pyfunction!(after_fork_in_child, m)?)?;
    os.call_method("register_at_fork", (), Some(&hooks))?;
    Ok(())
}
