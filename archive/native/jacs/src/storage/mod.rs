//! Storage backends for JACS documents.
//!
//! This module provides the [`MultiStorage`] abstraction layer and the
//! [`StorageDocumentTraits`] base trait that all storage backends implement.
//!
//! # Built-in Backends
//!
//! | Backend | Type | Feature Flag | Description |
//! |---------|------|-------------|-------------|
//! | Filesystem | `fs` | (always) | Documents as JSON files on disk. Default. |
//! | Memory | `memory` | (always) | In-memory store for testing. |
//! | AWS S3 | `aws` | `s3` | Object storage via `object_store` crate. |
//! | SQLite | `rusqlite` | `sqlite` (default) | Local indexed storage via rusqlite. |
//!
//! # External Backend Crates
//!
//! These backends have been extracted to standalone crates:
//!
//! | Crate | Install | Description |
//! |-------|---------|-------------|
//! | [`jacs-postgresql`](https://crates.io/crates/jacs-postgresql) | `cargo add jacs-postgresql` | PostgreSQL with pgvector search |
//! | [`jacs-surrealdb`](https://crates.io/crates/jacs-surrealdb) | `cargo add jacs-surrealdb@0.15 jacs@0.15` | SurrealDB multi-model backend; held at 0.15.0, which implements `jacs` 0.15's traits and does not work with this version |
//! | [`jacs-duckdb`](https://crates.io/crates/jacs-duckdb) | `cargo add jacs-duckdb` | DuckDB analytical queries |
//! | [`jacs-redb`](https://crates.io/crates/jacs-redb) | `cargo add jacs-redb` | Redb embedded key-value store |
//!
//! External crates implement [`StorageDocumentTraits`], [`DatabaseDocumentTraits`],
//! and [`SearchProvider`](crate::search::SearchProvider).
//!
//! # Trait Hierarchy
//!
//! ```text
//! StorageDocumentTraits        (base -- CRUD, list, versions, bulk)
//!     +-- DatabaseDocumentTraits   (indexed queries -- type, field, agent, pagination)
//!         +-- SearchProvider       (fulltext/vector/hybrid search -- in crate::search)
//! ```
//!
//! # Usage
//!
//! ```rust,ignore
//! use jacs::storage::{MultiStorage, StorageType, StorageDocumentTraits};
//!
//! // Default: filesystem storage rooted in the current directory
//! let storage = MultiStorage::default_new()?;
//!
//! // Or specify a backend type
//! let memory_storage = MultiStorage::new("memory".to_string())?;
//!
//! // With SQLite (requires `sqlite` feature, enabled by default)
//! #[cfg(feature = "sqlite")]
//! {
//!     use jacs::storage::RusqliteStorage;
//!     // RusqliteStorage provides indexed queries + FTS5 search
//! }
//! ```

// use futures_util::stream::stream::StreamExt;
#[cfg(feature = "s3")]
use crate::storage::jenv::get_required_env_var;
#[cfg(target_arch = "wasm32")]
use crate::time_utils;
// wasm32 has no tokio runtime: futures_executor's single-threaded poll loop
// is the only option there. Everywhere else, storage futures MUST be driven
// by tokio — see `bridge_block_on`.
#[cfg(target_arch = "wasm32")]
use futures_executor::block_on;
use futures_util::StreamExt;
#[cfg(feature = "s3")]
use object_store::aws::{AmazonS3, AmazonS3Builder};
use object_store::{
    Error as ObjectStoreError, ObjectStore, ObjectStoreExt as _, PutMode, PutOptions, PutPayload,
    local::LocalFileSystem, memory::InMemory, path::Path as ObjectPath,
};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use strum_macros::{AsRefStr, Display, EnumString};
use tracing::debug;

pub mod common;
pub mod jenv;

// Database trait definitions are always available (no feature gate) so external
// storage backend crates (jacs-postgresql, jacs-surrealdb, etc.) can implement
// them without pulling in any storage-specific dependencies.
#[cfg(not(target_arch = "wasm32"))]
pub mod database_traits;
#[cfg(not(target_arch = "wasm32"))]
pub use database_traits::DatabaseDocumentTraits;

#[cfg(all(not(target_arch = "wasm32"), feature = "sqlite"))]
pub mod rusqlite_storage;
#[cfg(all(not(target_arch = "wasm32"), feature = "sqlite"))]
pub use rusqlite_storage::RusqliteStorage;
#[cfg(all(not(target_arch = "wasm32"), feature = "sqlite"))]
pub use rusqlite_storage::SqliteDocumentService;

// Extracted storage backends (now standalone crates):
// - PostgreSQL: `jacs-postgresql`
// - SurrealDB:  `jacs-surrealdb`
// - DuckDB:     `jacs-duckdb`
// - Redb:       `jacs-redb`

#[cfg(target_arch = "wasm32")]
use web_sys::window;

#[cfg(target_arch = "wasm32")]
#[derive(Clone)]
pub struct WebLocalStorage {
    storage: web_sys::Storage,
}

#[cfg(target_arch = "wasm32")]
impl WebLocalStorage {
    pub fn new() -> Result<Self, ObjectStoreError> {
        let storage = window()
            .ok_or_else(|| ObjectStoreError::Generic {
                store: "WebLocalStorage",
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "No global window exists",
                )),
            })?
            .local_storage()
            .map_err(|e| ObjectStoreError::Generic {
                store: "WebLocalStorage",
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    e.as_string().unwrap_or_default(),
                )),
            })?
            .ok_or_else(|| ObjectStoreError::Generic {
                store: "WebLocalStorage",
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "localStorage is not available",
                )),
            })?;

        Ok(Self { storage })
    }
}

#[cfg(target_arch = "wasm32")]
#[async_trait::async_trait]
impl ObjectStore for WebLocalStorage {
    async fn put(&self, location: &ObjectPath, bytes: PutPayload) -> Result<(), ObjectStoreError> {
        let data = bytes.into_vec().await?;
        let encoded = crate::crypt::base64_encode(&data);
        self.storage
            .set_item(location.as_ref(), &encoded)
            .map_err(|e| ObjectStoreError::Generic {
                store: "WebLocalStorage",
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    e.as_string().unwrap_or_default(),
                )),
            })?;
        Ok(())
    }

    async fn get(&self, location: &ObjectPath) -> Result<GetResult, ObjectStoreError> {
        let value = self
            .storage
            .get_item(location.as_ref())
            .map_err(|e| ObjectStoreError::Generic {
                store: "WebLocalStorage",
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    e.as_string().unwrap_or_default(),
                )),
            })?
            .ok_or_else(|| ObjectStoreError::NotFound {
                path: location.to_string(),
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "Key not found in localStorage",
                )),
            })?;

        let decoded =
            crate::crypt::base64_decode(&value).map_err(|e| ObjectStoreError::Generic {
                store: "WebLocalStorage",
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    e.to_string(),
                )),
            })?;

        Ok(GetResult::Stream(Box::pin(futures_util::stream::once(
            async move { Ok(bytes::Bytes::from(decoded)) },
        ))))
    }

    fn list(
        &self,
        prefix: Option<&ObjectPath>,
    ) -> BoxStream<'_, Result<ObjectMeta, ObjectStoreError>> {
        let mut items = Vec::new();
        for i in 0..self.storage.length().unwrap_or(0) {
            if let Ok(Some(key)) = self.storage.key(i) {
                if let Some(prefix) = prefix {
                    if !key.starts_with(prefix.as_ref()) {
                        continue;
                    }
                }
                if let Ok(Some(value)) = self.storage.get_item(&key) {
                    items.push(Ok(ObjectMeta {
                        location: ObjectPath::parse(&key).unwrap(),
                        last_modified: time_utils::now_utc(),
                        size: value.len(),
                    }));
                }
            }
        }
        Box::pin(futures_util::stream::iter(items))
    }
}

/// Drive a storage future to completion from synchronous code.
///
/// `object_store`'s `LocalFileSystem` cooperates with an ambient tokio
/// runtime (`maybe_spawn_blocking`): when a tokio context is present its
/// futures resolve via `tokio::task::spawn_blocking`. Polling such futures
/// on `futures_executor`'s local pool — the previous implementation —
/// livelocks under a tokio context: the future self-wakes without ever
/// progressing, pinning one core (observed as the hai temporal-memory demo
/// freeze, episodic, in `fact_versions` re-reads; stack: `local_pool::
/// run_executor` spinning in `wake_by_ref`). `database_traits.rs` already
/// documents that sync facades must bridge through a tokio handle.
///
/// Strategy:
/// - no ambient tokio context → `block_on` a dedicated, lazily-built
///   storage runtime (cheap, current-thread);
/// - inside a tokio context (worker thread or a `Runtime::block_on`
///   region, where `Handle::block_on` would panic) → run the future on
///   the storage runtime from a scoped thread. The caller's thread stays
///   blocked exactly as before; the storage runtime drives the future
///   with a real tokio timer/blocking pool.
#[cfg(not(target_arch = "wasm32"))]
fn block_on<F>(fut: F) -> F::Output
where
    F: std::future::Future + Send,
    F::Output: Send,
{
    use std::sync::OnceLock;
    use tokio::runtime::{Builder, Handle, Runtime};
    static STORAGE_RT: OnceLock<Runtime> = OnceLock::new();
    fn storage_rt() -> &'static Runtime {
        STORAGE_RT.get_or_init(|| {
            Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("jacs storage bridge runtime")
        })
    }
    match Handle::try_current() {
        Err(_) => storage_rt().block_on(fut),
        Ok(_) => std::thread::scope(|scope| {
            scope
                .spawn(|| storage_rt().block_on(fut))
                .join()
                .expect("jacs storage bridge thread panicked")
        }),
    }
}

/// Multi-backend storage abstraction that delegates to filesystem, in-memory, S3, or SQLite.
///
/// You pick **one** backend at construction via a storage-type string (`"fs"`, `"memory"`,
/// `"aws"`, `"rusqlite"`, or `"local"` on wasm32). All file operations are
/// then routed to that backend through the [`ObjectStore`] trait.
#[derive(Debug, Clone)]
pub struct MultiStorage {
    #[cfg(feature = "s3")]
    aws: Option<Arc<AmazonS3>>,
    fs: Option<Arc<LocalFileSystem>>,
    memory: Option<Arc<InMemory>>,
    #[cfg(target_arch = "wasm32")]
    web_local: Option<Arc<WebLocalStorage>>,
    default_storage: StorageType,
    #[cfg(not(target_arch = "wasm32"))]
    filesystem_base_dir: Option<PathBuf>,
    storages: Vec<Arc<dyn ObjectStore>>,
}

/// Storage backend type selector for `MultiStorage`.
///
/// FS, Memory, and WebLocal are always available. AWS construction requires
/// the `s3` feature; keeping the enum variant available preserves config-file
/// parsing and lets disabled builds return an actionable error.
/// The rusqlite variant requires the `sqlite` feature.
///
/// PostgreSQL, SurrealDB, DuckDB, and Redb have been extracted to
/// standalone crates (`jacs-postgresql`, `jacs-surrealdb`, `jacs-duckdb`,
/// `jacs-redb`) and are no longer part of jacs core.
#[derive(Debug, AsRefStr, Display, EnumString, Clone, PartialEq)]
pub enum StorageType {
    #[strum(serialize = "aws")]
    AWS,
    #[strum(serialize = "fs")]
    FS,
    #[strum(serialize = "memory")]
    Memory,
    #[cfg(target_arch = "wasm32")]
    #[strum(serialize = "local")]
    WebLocal,
    #[cfg(all(not(target_arch = "wasm32"), feature = "sqlite"))]
    #[strum(serialize = "rusqlite")]
    Rusqlite,
}

impl MultiStorage {
    /// Strip leading slashes from a path for non-filesystem backends. Returns `"."` if empty.
    pub fn clean_path(path: &str) -> String {
        // Non-filesystem backends use object-store paths, which are always relative.
        let cleaned = path.trim_start_matches('/');

        // If path is empty after cleaning, return "." to indicate current directory
        if cleaned.is_empty() {
            ".".to_string()
        } else {
            cleaned.to_string()
        }
    }

    /// Returns the filesystem base directory, if this storage uses a filesystem backend.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn root(&self) -> Option<&std::path::Path> {
        self.filesystem_base_dir.as_deref()
    }

    /// True when this storage keeps everything in memory.
    pub(crate) fn is_memory(&self) -> bool {
        self.default_storage == StorageType::Memory
    }

    /// Create a new `MultiStorage` with the default filesystem backend.
    pub fn default_new() -> Result<Self, ObjectStoreError> {
        let storage_type = "fs".to_string();
        Self::new(storage_type)
    }

    /// Create a new `MultiStorage` with the given backend type, rooted at the process CWD.
    pub fn new(storage_type: String) -> Result<Self, ObjectStoreError> {
        let absolute_path = std::env::current_dir().unwrap();
        Self::_new(storage_type, absolute_path)
    }

    /// Create a new `MultiStorage` with an explicit base directory for filesystem storage.
    pub fn _new(storage_type: String, absolute_path: PathBuf) -> Result<Self, ObjectStoreError> {
        let mut _local;
        let mut _memory: Option<Arc<InMemory>>;

        let default_storage: StorageType =
            StorageType::from_str(&storage_type).map_err(|_| ObjectStoreError::Generic {
                store: "MultiStorage",
                source: Box::new(std::io::Error::other(format!(
                    "Unknown storage type '{}'. Supported types: fs, memory, aws{}",
                    storage_type,
                    if cfg!(all(not(target_arch = "wasm32"), feature = "sqlite")) {
                        ", rusqlite, sqlite"
                    } else {
                        ""
                    }
                ))),
            })?;

        let mut storages: Vec<Arc<dyn ObjectStore>> = Vec::new();

        #[cfg(not(feature = "s3"))]
        if default_storage == StorageType::AWS {
            return Err(ObjectStoreError::Generic {
                store: "MultiStorage",
                source: Box::new(std::io::Error::other(
                    "AWS storage requires the `s3` feature",
                )),
            });
        }

        // Check AWS storage only when the cloud backend is compiled in.
        #[cfg(feature = "s3")]
        let s3 = if default_storage == StorageType::AWS {
            let bucket_name = get_required_env_var("JACS_ENABLE_AWS_BUCKET_NAME", true).expect(
                "JACS_ENABLE_AWS_BUCKET_NAME must be set when JACS_ENABLE_AWS_STORAGE is set",
            );
            let allow_http = std::env::var("AWS_ALLOW_HTTP")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false);
            let s3 = AmazonS3Builder::from_env()
                .with_bucket_name(bucket_name)
                .with_allow_http(allow_http)
                .build()?;
            let tmps3 = Arc::new(s3);
            storages.push(tmps3.clone());
            Some(tmps3)
        } else {
            None
        };

        let is_fs = default_storage == StorageType::FS;

        // Check filesystem storage
        if is_fs {
            // Use the filesystem root so callers can mix relative paths (resolved below
            // against the startup CWD) and true absolute paths from config files.
            let local: LocalFileSystem = LocalFileSystem::new();
            let tmplocal = Arc::new(local);
            _local = Some(tmplocal.clone());
            storages.push(tmplocal);
        } else {
            _local = None;
        }

        // Add memory storage initialization
        let memory = if default_storage == StorageType::Memory {
            let mem = InMemory::new();
            let tmp_mem = Arc::new(mem);
            storages.push(tmp_mem.clone());
            Some(tmp_mem)
        } else {
            None
        };

        #[cfg(target_arch = "wasm32")]
        let web_local = if default_storage == StorageType::WebLocal {
            let storage = WebLocalStorage::new()?;
            let tmp_storage = Arc::new(storage);
            storages.push(tmp_storage.clone());
            Some(tmp_storage)
        } else {
            None
        };

        #[cfg(target_arch = "wasm32")]
        if _local.is_none() && web_local.is_none() {
            return Err(ObjectStoreError::Generic {
                store: "MultiStorage",
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "At least one storage option must be enabled",
                )),
            });
        }

        Ok(Self {
            #[cfg(feature = "s3")]
            aws: s3,
            fs: _local,
            memory,
            #[cfg(target_arch = "wasm32")]
            web_local,
            default_storage,
            #[cfg(not(target_arch = "wasm32"))]
            filesystem_base_dir: is_fs.then_some(absolute_path),
            storages,
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn object_path(&self, path: &str) -> Result<ObjectPath, ObjectStoreError> {
        if self.default_storage == StorageType::FS {
            let raw = PathBuf::from(path);
            let absolute = if raw.is_absolute() {
                raw
            } else {
                self.filesystem_base_dir
                    .as_ref()
                    .map(|base| base.join(raw))
                    .ok_or_else(|| ObjectStoreError::Generic {
                        store: "MultiStorage",
                        source: Box::new(std::io::Error::other(
                            "filesystem base directory missing for fs storage",
                        )),
                    })?
            };
            return ObjectPath::from_absolute_path(absolute).map_err(ObjectStoreError::from);
        }

        ObjectPath::parse(Self::clean_path(path)).map_err(ObjectStoreError::from)
    }

    #[cfg(target_arch = "wasm32")]
    fn object_path(&self, path: &str) -> Result<ObjectPath, ObjectStoreError> {
        ObjectPath::parse(Self::clean_path(path)).map_err(ObjectStoreError::from)
    }

    /// Atomically write `contents` to `path` only if it does not already exist.
    /// Returns `Ok(true)` if newly created across all backends, or `Ok(false)` if
    /// the object already existed in at least one backend.
    pub fn create_file_if_absent(
        &self,
        path: &str,
        contents: &[u8],
    ) -> Result<bool, ObjectStoreError> {
        let object_path = self.object_path(path)?;
        let contents_payload = PutPayload::from(contents.to_vec());
        let opts = PutOptions::from(PutMode::Create);
        let mut created_any = false;
        let mut already_exists_any = false;
        let mut errors = Vec::new();

        for storage in &self.storages {
            match block_on(storage.put_opts(&object_path, contents_payload.clone(), opts.clone())) {
                Ok(_) => created_any = true,
                Err(ObjectStoreError::AlreadyExists { .. }) => already_exists_any = true,
                Err(e) => errors.push(e),
            }
        }

        if !errors.is_empty() {
            Err(ObjectStoreError::Generic {
                store: "MultiStorage",
                source: Box::new(std::io::Error::other(format!(
                    "Failed to create in some storages: {:?}",
                    errors
                ))),
            })
        } else {
            Ok(created_any && !already_exists_any)
        }
    }

    /// Write `contents` to `path` in all configured storage backends.
    pub fn save_file(&self, path: &str, contents: &[u8]) -> Result<(), ObjectStoreError> {
        let object_path = self.object_path(path)?;
        let mut errors = Vec::new();
        let contents_vec = contents.to_vec();
        let contents_payload = PutPayload::from(contents_vec);

        for storage in &self.storages {
            if let Err(e) = block_on(storage.put(&object_path, contents_payload.clone())) {
                errors.push(e);
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(ObjectStoreError::Generic {
                store: "MultiStorage",
                source: Box::new(std::io::Error::other(format!(
                    "Failed to save to some storages: {:?}",
                    errors
                ))),
            })
        }
    }

    /// Read a file from the preferred (or default) storage backend.
    pub fn get_file(
        &self,
        path: &str,
        preference: Option<StorageType>,
    ) -> Result<Vec<u8>, ObjectStoreError> {
        let object_path = self.object_path(path)?;
        let storage = self.get_read_storage(preference)?;
        let get_result = block_on(storage.get(&object_path))?;
        let bytes = block_on(get_result.bytes())?;
        Ok(bytes.to_vec())
    }

    /// Check whether a file exists in the preferred (or default) storage backend.
    pub fn file_exists(
        &self,
        path: &str,
        preference: Option<StorageType>,
    ) -> Result<bool, ObjectStoreError> {
        let object_path = self.object_path(path)?;
        let storage = self.get_read_storage(preference)?;

        // --- Debugging Start ---
        let current_process_cwd =
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from("unknown_cwd"));
        debug!(
            "[MultiStorage::file_exists DEBUG]\n  - Input Path: '{}'\n  - Object Path: '{}'\n  - Process CWD: {:?}\n  - Attempting storage.head...",
            path, object_path, current_process_cwd
        );
        // --- Debugging End ---

        match block_on(storage.head(&object_path)) {
            Ok(_) => {
                debug!("  - storage.head: OK (Found)"); // Log success
                Ok(true)
            }
            Err(ObjectStoreError::NotFound { path: _, source: _ }) => {
                debug!("  - storage.head: Err (NotFound)"); // Log not found
                Ok(false)
            }
            Err(e) => {
                debug!("  - storage.head: Err ({:?})", e); // Log other errors
                Err(e)
            }
        }
    }

    /// List all files under `prefix` in the preferred (or default) storage backend.
    pub fn list(
        &self,
        prefix: &str,
        preference: Option<StorageType>,
    ) -> Result<Vec<String>, ObjectStoreError> {
        let mut file_list = Vec::new();
        let object_store = self.get_read_storage(preference)?;
        let prefix_path = self.object_path(prefix)?;
        // One bridge call for the whole listing: per-item bridging would poll
        // the stream across executor entries (and spawn a scoped thread per
        // item when called from inside a tokio context).
        let metas: Vec<Result<object_store::ObjectMeta, ObjectStoreError>> = block_on(async {
            let mut list_stream = object_store.list(Some(&prefix_path));
            let mut metas = Vec::new();
            while let Some(meta) = list_stream.next().await {
                metas.push(meta);
            }
            metas
        });

        for meta in metas {
            let meta = meta?;
            debug!("Name: {}, size: {}", meta.location, meta.size);
            let loc = meta.location.to_string();
            // ObjectPath strips the leading '/' from absolute paths, so
            // LocalFileSystem locations look like "Users/foo/bar" instead of
            // "/Users/foo/bar". When the filesystem_base_dir is set, strip
            // the root prefix (also without leading /) so callers get a
            // path relative to the storage root for use with get_file().
            #[cfg(not(target_arch = "wasm32"))]
            let loc = if self.default_storage == StorageType::FS {
                if let Some(ref base) = self.filesystem_base_dir {
                    let base_str = base.to_string_lossy();
                    // base is e.g. "/Users/foo/jacs", ObjectPath gives "Users/foo/jacs/..."
                    let base_no_slash = base_str.strip_prefix('/').unwrap_or(&base_str);
                    if let Some(relative) = loc.strip_prefix(base_no_slash) {
                        relative.strip_prefix('/').unwrap_or(relative).to_string()
                    } else {
                        loc
                    }
                } else {
                    loc
                }
            } else {
                loc
            };
            file_list.push(loc);
        }

        Ok(file_list)
    }

    /// Rename (move) a file across all configured storage backends.
    pub fn rename_file(&self, from: &str, to: &str) -> Result<(), ObjectStoreError> {
        let from_path = self.object_path(from)?;
        let to_path = self.object_path(to)?;
        let mut errors = Vec::new();

        for storage in &self.storages {
            if let Err(e) = block_on(storage.rename(&from_path, &to_path)) {
                errors.push(e);
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(ObjectStoreError::Generic {
                store: "MultiStorage",
                source: Box::new(std::io::Error::other(format!(
                    "Failed to rename in some storages: {:?}",
                    errors
                ))),
            })
        }
    }

    /// Delete a file from all configured storage backends. A missing file is no error.
    fn delete_file(&self, path: &str) -> Result<(), ObjectStoreError> {
        let object_path = self.object_path(path)?;
        for storage in &self.storages {
            match block_on(storage.delete(&object_path)) {
                Ok(()) | Err(ObjectStoreError::NotFound { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Atomically store `doc` in primary storage only if no document already exists
    /// under its key. Returns `Ok(true)` when newly inserted, `Ok(false)` when a
    /// document already existed.
    pub(crate) fn store_document_if_absent(&self, doc: &JACSDocument) -> Result<bool, JacsError> {
        validate_document_key_component("id", &doc.id)?;
        validate_document_key_component("version", &doc.version)?;
        let key = doc.getkey();
        let path = format!("documents/{}.json", key);
        let json_string = serde_json::to_string_pretty(&doc.value)?;
        self.create_file_if_absent(&path, json_string.as_bytes())
            .map_err(|e| JacsError::StorageError(e.to_string()))
    }

    /// Read a document together with whether it was served from primary storage (`true`)
    /// or the unverified area (`false`), eliminating primary-vs-unverified TOCTOU.
    pub(crate) fn get_document_with_source(
        &self,
        key: &str,
    ) -> Result<(JACSDocument, bool), JacsError> {
        let path = format!("documents/{}.json", key);
        let (contents, is_primary) = match self.get_file(&path, None) {
            Ok(bytes) => (bytes, true),
            Err(error @ ObjectStoreError::NotFound { .. }) => {
                let bytes = self
                    .get_file(&unverified_document_path(key), None)
                    .map_err(|_| JacsError::StorageError(error.to_string()))?;
                (bytes, false)
            }
            Err(error) => return Err(JacsError::StorageError(error.to_string())),
        };
        let json_string = String::from_utf8(contents)
            .map_err(|e| JacsError::StorageError(format!("Invalid UTF-8 in document: {}", e)))?;
        let doc = common::document_from_raw_json(&json_string)?;
        Ok((doc, is_primary))
    }

    /// Archive `archived_primary` and atomically overwrite primary storage with `replacement`.
    /// Because primary storage is overwritten in place rather than removed first, readers never
    /// observe an absent primary and a failed write leaves the existing primary intact.
    pub(crate) fn replace_primary_document(
        &self,
        key: &str,
        archived_primary: &serde_json::Value,
        replacement: &JACSDocument,
    ) -> Result<(), JacsError> {
        validate_document_key_component("id", &replacement.id)?;
        validate_document_key_component("version", &replacement.version)?;
        let archive_path = format!("documents/archive/{}.json", key);
        let archive_json = serde_json::to_string_pretty(archived_primary)?;
        self.save_file(&archive_path, archive_json.as_bytes())
            .map_err(|e| JacsError::StorageError(e.to_string()))?;
        let primary_path = format!("documents/{}.json", key);
        let replacement_json = serde_json::to_string_pretty(&replacement.value)?;
        self.save_file(&primary_path, replacement_json.as_bytes())
            .map_err(|e| JacsError::StorageError(e.to_string()))
    }

    /// Keep a document whose signature is not verified, outside of the stored documents.
    ///
    /// A stored version never changes, so an unverified document must not take the place of a
    /// genuine one. [`StorageDocumentTraits::get_document`] returns the unverified document only
    /// while no document is stored under its key, and no list names it. The last document that is
    /// kept under a key replaces the one before.
    pub(crate) fn keep_unverified_document(&self, doc: &JACSDocument) -> Result<(), JacsError> {
        validate_document_key_component("id", &doc.id)?;
        validate_document_key_component("version", &doc.version)?;
        let json_string = serde_json::to_string_pretty(&doc.value)?;
        self.save_file(
            &unverified_document_path(&doc.getkey()),
            json_string.as_bytes(),
        )
        .map_err(|e| JacsError::StorageError(e.to_string()))
    }

    /// Take away the unverified document with this key, because `stored` is stored or removed.
    ///
    /// Another document goes to the archive: it can be genuine, too.
    pub(crate) fn drop_unverified_document(
        &self,
        key: &str,
        stored: &serde_json::Value,
    ) -> Result<(), JacsError> {
        let path = unverified_document_path(key);
        let is_same = match self.get_file(&path, None) {
            Ok(kept) => {
                serde_json::from_slice::<serde_json::Value>(&kept).is_ok_and(|kept| kept == *stored)
            }
            Err(ObjectStoreError::NotFound { .. }) => return Ok(()),
            Err(error) => return Err(JacsError::StorageError(error.to_string())),
        };
        let result = if is_same {
            self.delete_file(&path)
        } else {
            self.rename_file(&path, &archived_unverified_document_path(key))
        };
        match result {
            // Another agent can use the same storage and have taken it away.
            Err(error) if self.file_exists(&path, None).unwrap_or(true) => {
                Err(JacsError::StorageError(error.to_string()))
            }
            _ => Ok(()),
        }
    }

    fn get_read_storage(
        &self,
        preference: Option<StorageType>,
    ) -> Result<Arc<dyn ObjectStore>, ObjectStoreError> {
        let selected = match preference {
            Some(pref) => pref,
            _ => self.default_storage.clone(),
        };

        match selected {
            StorageType::AWS => {
                #[cfg(feature = "s3")]
                {
                    self.aws
                        .clone()
                        .map(|a| a as Arc<dyn ObjectStore>)
                        .ok_or_else(|| ObjectStoreError::Generic {
                            store: "MultiStorage",
                            source: Box::new(std::io::Error::other("AWS storage not loaded")),
                        })
                }
                #[cfg(not(feature = "s3"))]
                {
                    Err(ObjectStoreError::Generic {
                        store: "MultiStorage",
                        source: Box::new(std::io::Error::other(
                            "AWS storage requires the `s3` feature",
                        )),
                    })
                }
            }
            StorageType::FS => self
                .fs
                .clone()
                .map(|f| f as Arc<dyn ObjectStore>)
                .ok_or_else(|| ObjectStoreError::Generic {
                    store: "MultiStorage",
                    source: Box::new(std::io::Error::other("Filesystem storage not loaded")),
                }),
            StorageType::Memory => self
                .memory
                .clone()
                .map(|m| m as Arc<dyn ObjectStore>)
                .ok_or_else(|| ObjectStoreError::Generic {
                    store: "MultiStorage",
                    source: Box::new(std::io::Error::other("Memory storage not loaded")),
                }),
            #[cfg(target_arch = "wasm32")]
            StorageType::WebLocal => {
                self.web_local
                    .clone()
                    .ok_or_else(|| ObjectStoreError::Generic {
                        store: "MultiStorage",
                        source: Box::new(std::io::Error::other("Web local storage not loaded")),
                    })
            }
            #[cfg(all(not(target_arch = "wasm32"), feature = "sqlite"))]
            StorageType::Rusqlite => Err(ObjectStoreError::Generic {
                store: "MultiStorage",
                source: Box::new(std::io::Error::other(
                    "Rusqlite storage does not use ObjectStore. Use SqliteDocumentService directly.",
                )),
            }),
            // SurrealDB, DuckDB, Redb have been extracted to standalone crates.
        }
    }
}

use crate::agent::document::JACSDocument;
use crate::error::JacsError;
use std::collections::HashMap;

/// Validate a single component (id or version) of a document storage key.
///
/// Document object paths/keys are derived from `jacsId`/`jacsVersion`. Raw,
/// attacker-controlled values containing path separators, traversal sequences,
/// control characters, or an extra `:` could traverse the storage key space or
/// collide/confuse the `id:version` key. We reject them before a path is built.
/// We intentionally do NOT require UUID shape — friendly ids/versions
/// (e.g. `v1`) are valid in conformance backends.
fn validate_document_key_component(label: &str, component: &str) -> Result<(), JacsError> {
    if component.is_empty() {
        return Err(JacsError::ValidationError(format!(
            "document {label} must not be empty"
        )));
    }
    // Reject path separators, traversal, the key separator ':', NUL, and any
    // other ASCII control character.
    if component.contains('/')
        || component.contains('\\')
        || component.contains("..")
        || component.contains(':')
        || component.chars().any(|c| c.is_control())
    {
        return Err(JacsError::ValidationError(format!(
            "document {label} '{component}' contains unsafe characters (path separators, '..', ':', or control chars)"
        )));
    }
    Ok(())
}

/// Where [`MultiStorage`] keeps a document whose signature is not verified.
fn unverified_document_path(key: &str) -> String {
    format!("documents/unverified/{key}.json")
}

/// Where such a document goes when it is removed.
fn archived_unverified_document_path(key: &str) -> String {
    format!("documents/archive/unverified/{key}.json")
}

/// Base trait for document storage operations (Level 1 in the trait hierarchy).
///
/// Provides CRUD, listing, versioning, and bulk operations for JACS documents.
/// All storage backends (filesystem, in-memory, S3, SQLite, and extracted crates)
/// implement this trait.
///
/// # Trait Hierarchy
///
/// ```text
/// StorageDocumentTraits        (base -- CRUD, list, versions, bulk)
///     └── DatabaseDocumentTraits   (indexed queries -- type, field, agent, pagination)
///         └── SearchProvider       (fulltext/vector/hybrid search -- defined in search/)
/// ```
///
/// External backend crates (`jacs-postgresql`, `jacs-surrealdb`, `jacs-duckdb`,
/// `jacs-redb`) implement all three levels. Built-in backends (filesystem,
/// in-memory, S3) implement only `StorageDocumentTraits`.
pub trait StorageDocumentTraits: Send + Sync {
    // Basic document operations
    fn store_document(&self, doc: &JACSDocument) -> Result<(), JacsError>;
    fn get_document(&self, key: &str) -> Result<JACSDocument, JacsError>;
    fn remove_document(&self, key: &str) -> Result<JACSDocument, JacsError>;
    fn list_documents(&self, prefix: &str) -> Result<Vec<String>, JacsError>;
    fn document_exists(&self, key: &str) -> Result<bool, JacsError>;

    // Advanced query operations (placeholders for now)
    fn get_documents_by_agent(&self, agent_id: &str) -> Result<Vec<String>, JacsError>;
    fn get_document_versions(&self, document_id: &str) -> Result<Vec<String>, JacsError>;
    fn get_latest_document(&self, document_id: &str) -> Result<JACSDocument, JacsError>;
    fn merge_documents(&self, doc_id: &str, v1: &str, v2: &str) -> Result<JACSDocument, JacsError>;

    // Bulk operations
    fn store_documents(&self, docs: Vec<JACSDocument>) -> Result<Vec<String>, Vec<JacsError>> {
        let mut stored_keys = Vec::new();
        let mut errors = Vec::new();

        for doc in docs {
            let key = doc.getkey();
            match self.store_document(&doc) {
                Ok(_) => stored_keys.push(key),
                Err(e) => errors.push(e),
            }
        }

        if errors.is_empty() {
            Ok(stored_keys)
        } else {
            Err(errors)
        }
    }

    fn get_documents(&self, keys: Vec<String>) -> Result<Vec<JACSDocument>, Vec<JacsError>> {
        let mut documents = Vec::new();
        let mut errors = Vec::new();

        for key in keys {
            match self.get_document(&key) {
                Ok(doc) => documents.push(doc),
                Err(e) => errors.push(e),
            }
        }

        if errors.is_empty() {
            Ok(documents)
        } else {
            Err(errors)
        }
    }
}

/// Caching wrapper over [`MultiStorage`] that keeps recently-accessed documents in an
/// in-memory `HashMap`. Thread-safe via `Arc<Mutex<...>>`. Disable caching by passing
/// `cache_enabled: false` at construction.
pub struct CachedMultiStorage {
    storage: MultiStorage,
    cache: Arc<Mutex<HashMap<String, JACSDocument>>>,
    cache_enabled: bool,
}

impl CachedMultiStorage {
    /// Wrap an existing `MultiStorage` with an optional document cache.
    pub fn new(storage: MultiStorage, cache_enabled: bool) -> Self {
        Self {
            storage,
            cache: Arc::new(Mutex::new(HashMap::new())),
            cache_enabled,
        }
    }

    /// Evict all entries from the document cache (no-op if caching is disabled).
    pub fn clear_cache(&self) {
        if self.cache_enabled
            && let Ok(mut cache) = self.cache.lock()
        {
            cache.clear();
        }
    }
}

impl StorageDocumentTraits for MultiStorage {
    fn store_document(&self, doc: &JACSDocument) -> Result<(), JacsError> {
        // Document versions are immutable: do not clobber an existing
        // documents/{id}:{version}.json. Mirror the SQLite backends'
        // INSERT OR IGNORE / ON CONFLICT DO NOTHING no-op-on-duplicate behavior.
        self.store_document_if_absent(doc).map(|_| ())
    }

    fn get_document(&self, key: &str) -> Result<JACSDocument, JacsError> {
        self.get_document_with_source(key).map(|(doc, _)| doc)
    }

    fn remove_document(&self, key: &str) -> Result<JACSDocument, JacsError> {
        // Read the document and its actual source together so we archive the
        // exact location (primary vs unverified) that supplied `doc`.
        let (doc, is_primary) = self.get_document_with_source(key)?;

        // Archive the document
        let (old_path, archive_path) = if is_primary {
            // An unverified document must not appear in the place of the removed one.
            self.drop_unverified_document(key, &doc.value)?;
            (
                format!("documents/{}.json", key),
                format!("documents/archive/{}.json", key),
            )
        } else {
            (
                unverified_document_path(key),
                archived_unverified_document_path(key),
            )
        };

        // Move the object so the primary key no longer resolves after removal.
        self.rename_file(&old_path, &archive_path)
            .map_err(|e| JacsError::StorageError(e.to_string()))?;

        Ok(doc)
    }

    fn list_documents(&self, prefix: &str) -> Result<Vec<String>, JacsError> {
        let search_prefix = if prefix.is_empty() {
            "documents/".to_string()
        } else {
            format!("documents/{}", prefix)
        };

        let files = self
            .list(&search_prefix, None)
            .map_err(|e| JacsError::StorageError(e.to_string()))?;

        // Extract document keys from file paths.
        // object_store returns paths relative to the store root (e.g.
        // "path/to/workspace/documents/id:version.json" for LocalFileSystem
        // rooted at "/"). We match on "documents/" anywhere in the path.
        let mut document_keys = Vec::new();
        for file in files {
            if file.ends_with(".json")
                && !file.contains("/archive/")
                && let Some(pos) = file.rfind("documents/")
            {
                let after_prefix = &file[pos + "documents/".len()..];
                if let Some(key) = after_prefix.strip_suffix(".json") {
                    // Reject keys with path separators to prevent traversal
                    if !key.contains('/') && !key.contains('\\') {
                        document_keys.push(key.to_string());
                    }
                }
            }
        }

        Ok(document_keys)
    }

    fn document_exists(&self, key: &str) -> Result<bool, JacsError> {
        let path = format!("documents/{}.json", key);
        self.file_exists(&path, None)
            .map_err(|e| JacsError::StorageError(e.to_string()))
    }

    fn get_documents_by_agent(&self, agent_id: &str) -> Result<Vec<String>, JacsError> {
        // List all documents and filter by agent_id
        let all_docs = self.list_documents("")?;
        let mut agent_docs = Vec::new();

        for doc_key in all_docs {
            // Document keys are in format "id:version", extract the id
            if let Some(id) = doc_key.split(':').next()
                && id == agent_id
            {
                agent_docs.push(doc_key);
            }
        }

        Ok(agent_docs)
    }

    fn get_document_versions(&self, document_id: &str) -> Result<Vec<String>, JacsError> {
        // List all documents with this ID prefix
        let all_docs = self.list_documents("")?;
        let mut versions = Vec::new();

        for doc_key in all_docs {
            if doc_key.starts_with(&format!("{}:", document_id)) {
                versions.push(doc_key);
            }
        }

        Ok(versions)
    }

    fn get_latest_document(&self, document_id: &str) -> Result<JACSDocument, JacsError> {
        let versions = self.get_document_versions(document_id)?;

        if versions.is_empty() {
            return Err(JacsError::DocumentError(format!(
                "No documents found with ID: {}",
                document_id
            )));
        }

        // Select deterministically by latest `jacsVersionDate` (RFC3339), falling back to key.
        let mut latest_doc: Option<JACSDocument> = None;
        let mut latest_date = String::new();
        let mut latest_key = String::new();

        for key in versions {
            let doc = self.get_document(&key)?;
            let date = doc
                .value
                .get("jacsVersionDate")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if latest_doc.is_none()
                || date > latest_date
                || (date == latest_date && key > latest_key)
            {
                latest_date = date;
                latest_key = key;
                latest_doc = Some(doc);
            }
        }

        latest_doc.ok_or_else(|| {
            JacsError::DocumentError(format!("No documents found with ID: {}", document_id))
        })
    }

    fn merge_documents(
        &self,
        _doc_id: &str,
        _v1: &str,
        _v2: &str,
    ) -> Result<JACSDocument, JacsError> {
        // Document merging is intentionally unimplemented — it is not needed for
        // the shipped product. Implement when a concrete merge use case arises.
        Err("Document merging not yet implemented: feature pending".into())
    }
}

impl StorageDocumentTraits for CachedMultiStorage {
    fn store_document(&self, doc: &JACSDocument) -> Result<(), JacsError> {
        // Store in underlying storage
        self.storage.store_document(doc)?;

        // The storage keeps the first document with a key, which can be another one. The next read
        // takes what is stored.
        if self.cache_enabled
            && let Ok(mut cache) = self.cache.lock()
        {
            cache.remove(&doc.getkey());
        }

        Ok(())
    }

    fn get_document(&self, key: &str) -> Result<JACSDocument, JacsError> {
        // Check cache first if enabled
        if self.cache_enabled
            && let Ok(cache) = self.cache.lock()
            && let Some(doc) = cache.get(key)
        {
            return Ok(doc.clone());
        }

        // Not in cache, get from storage together with its actual source
        let (doc, is_primary) = self.storage.get_document_with_source(key)?;

        // Update cache only when the read actually came from primary storage.
        // An unverified document can still be replaced.
        if self.cache_enabled
            && is_primary
            && let Ok(mut cache) = self.cache.lock()
        {
            cache.insert(key.to_string(), doc.clone());
        }

        Ok(doc)
    }

    fn remove_document(&self, key: &str) -> Result<JACSDocument, JacsError> {
        let doc = self.storage.remove_document(key)?;

        // Remove from cache if enabled
        if self.cache_enabled
            && let Ok(mut cache) = self.cache.lock()
        {
            cache.remove(key);
        }

        Ok(doc)
    }

    // Delegate other methods to underlying storage
    fn list_documents(&self, prefix: &str) -> Result<Vec<String>, JacsError> {
        self.storage.list_documents(prefix)
    }

    fn document_exists(&self, key: &str) -> Result<bool, JacsError> {
        // Check cache first
        if self.cache_enabled
            && let Ok(cache) = self.cache.lock()
            && cache.contains_key(key)
        {
            return Ok(true);
        }
        self.storage.document_exists(key)
    }

    fn get_documents_by_agent(&self, agent_id: &str) -> Result<Vec<String>, JacsError> {
        self.storage.get_documents_by_agent(agent_id)
    }

    fn get_document_versions(&self, document_id: &str) -> Result<Vec<String>, JacsError> {
        self.storage.get_document_versions(document_id)
    }

    fn get_latest_document(&self, document_id: &str) -> Result<JACSDocument, JacsError> {
        self.storage.get_latest_document(document_id)
    }

    fn merge_documents(&self, doc_id: &str, v1: &str, v2: &str) -> Result<JACSDocument, JacsError> {
        self.storage.merge_documents(doc_id, v1, v2)
    }
}

#[cfg(test)]
mod tests {
    use super::MultiStorage;
    use super::StorageDocumentTraits;
    use crate::agent::document::JACSDocument;
    use serde_json::json;
    use serial_test::serial;
    use std::path::PathBuf;

    struct CwdGuard {
        original: PathBuf,
    }

    impl Drop for CwdGuard {
        fn drop(&mut self) {
            std::env::set_current_dir(&self.original).expect("restore cwd");
        }
    }

    fn chdir_guard(target: &std::path::Path) -> CwdGuard {
        let original = std::env::current_dir().expect("current cwd");
        std::env::set_current_dir(target).expect("set cwd");
        CwdGuard { original }
    }

    #[cfg(not(feature = "s3"))]
    #[test]
    fn aws_storage_requires_explicit_s3_feature() {
        let error = MultiStorage::new("aws".to_string())
            .expect_err("AWS storage must not activate cloud XML parsing in the default build");
        assert!(
            error.to_string().contains("requires the `s3` feature"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn rename_file_moves_content_and_removes_source() {
        let storage = MultiStorage::new("memory".to_string()).expect("memory storage");
        storage
            .save_file("source/path.txt", b"hello world")
            .expect("write source");

        storage
            .rename_file("source/path.txt", "dest/path.txt")
            .expect("rename should succeed");

        let moved = storage
            .get_file("dest/path.txt", None)
            .expect("destination file should exist");
        assert_eq!(moved, b"hello world");

        let source_exists = storage
            .file_exists("source/path.txt", None)
            .expect("source exists check");
        assert!(!source_exists, "source file should not exist after rename");
    }

    #[test]
    fn rename_file_accepts_paths_with_leading_slashes() {
        let storage = MultiStorage::new("memory".to_string()).expect("memory storage");
        storage
            .save_file("/source/leading.txt", b"slash-test")
            .expect("write source with leading slash");

        storage
            .rename_file("/source/leading.txt", "/dest/leading.txt")
            .expect("rename should succeed");

        let moved = storage
            .get_file("dest/leading.txt", None)
            .expect("destination file should exist");
        assert_eq!(moved, b"slash-test");
    }

    #[test]
    fn rename_file_missing_source_returns_error() {
        let storage = MultiStorage::new("memory".to_string()).expect("memory storage");
        let result = storage.rename_file("missing/source.txt", "dest/path.txt");
        assert!(result.is_err(), "renaming a missing source should fail");
    }

    #[test]
    #[serial(cwd_env)]
    fn fs_storage_supports_absolute_paths() {
        let temp = tempfile::tempdir().expect("tempdir");
        let _cwd = chdir_guard(temp.path());
        let storage = MultiStorage::new("fs".to_string()).expect("fs storage");
        let absolute_path = temp.path().join("nested").join("absolute.txt");

        storage
            .save_file(absolute_path.to_string_lossy().as_ref(), b"absolute")
            .expect("save absolute path");

        assert_eq!(
            std::fs::read(&absolute_path).expect("read saved absolute file"),
            b"absolute"
        );
        assert_eq!(
            storage
                .get_file(absolute_path.to_string_lossy().as_ref(), None)
                .expect("load absolute path"),
            b"absolute"
        );
    }

    #[test]
    #[serial(cwd_env)]
    fn fs_storage_resolves_relative_paths_against_creation_cwd() {
        let home = tempfile::tempdir().expect("home tempdir");
        let elsewhere = tempfile::tempdir().expect("elsewhere tempdir");
        let _cwd = chdir_guard(home.path());
        let storage = MultiStorage::new("fs".to_string()).expect("fs storage");

        std::env::set_current_dir(elsewhere.path()).expect("move cwd after storage creation");
        storage
            .save_file("relative/path.txt", b"stable")
            .expect("save relative path");

        assert_eq!(
            std::fs::read(home.path().join("relative").join("path.txt"))
                .expect("read file under original cwd"),
            b"stable"
        );
        assert!(
            !elsewhere.path().join("relative").join("path.txt").exists(),
            "relative writes must stay rooted to the storage creation cwd"
        );
    }

    #[test]
    fn hai_storage_type_is_rejected() {
        use super::StorageType;
        use std::str::FromStr;
        assert!(
            StorageType::from_str("hai").is_err(),
            "\"hai\" should not be accepted as a storage type"
        );
    }

    #[test]
    fn store_rejects_traversal_in_id() {
        let storage = MultiStorage::new("memory".to_string()).expect("memory storage");
        let traversal_id = JACSDocument {
            id: "../evil".to_string(),
            version: "v1".to_string(),
            jacs_type: "document".to_string(),
            value: json!({
                "jacsId": "../evil",
                "jacsVersion": "v1",
                "jacsType": "document",
                "jacsLevel": "raw",
                "content": {"ok": false}
            }),
        };

        let result = storage.store_document(&traversal_id);
        assert!(result.is_err());
        assert!(
            !storage
                .file_exists("documents/../evil:v1.json", None)
                .unwrap_or(false)
        );

        let traversal_version = JACSDocument {
            id: "clean-id".to_string(),
            version: "v1/../x".to_string(),
            jacs_type: "document".to_string(),
            value: json!({
                "jacsId": "clean-id",
                "jacsVersion": "v1/../x",
                "jacsType": "document",
                "jacsLevel": "raw",
                "content": {"ok": false}
            }),
        };

        let result = storage.store_document(&traversal_version);
        assert!(result.is_err());

        let clean = JACSDocument {
            id: "clean-id".to_string(),
            version: "v1".to_string(),
            jacs_type: "document".to_string(),
            value: json!({
                "jacsId": "clean-id",
                "jacsVersion": "v1",
                "jacsType": "document",
                "jacsLevel": "raw",
                "content": {"ok": true}
            }),
        };

        storage
            .store_document(&clean)
            .expect("clean document should store");
    }

    #[test]
    fn store_rejects_colon_in_component() {
        let storage = MultiStorage::new("memory".to_string()).expect("memory storage");
        let colon_id = JACSDocument {
            id: "a:b".to_string(),
            version: "v1".to_string(),
            jacs_type: "document".to_string(),
            value: json!({
                "jacsId": "a:b",
                "jacsVersion": "v1",
                "jacsType": "document",
                "jacsLevel": "raw",
                "content": {"ok": false}
            }),
        };

        assert!(storage.store_document(&colon_id).is_err());

        let colon_version = JACSDocument {
            id: "clean-id".to_string(),
            version: "1:2".to_string(),
            jacs_type: "document".to_string(),
            value: json!({
                "jacsId": "clean-id",
                "jacsVersion": "1:2",
                "jacsType": "document",
                "jacsLevel": "raw",
                "content": {"ok": false}
            }),
        };

        assert!(storage.store_document(&colon_version).is_err());
    }

    #[test]
    fn object_store_does_not_overwrite_existing_version() {
        let storage = MultiStorage::new("memory".to_string()).expect("memory storage");
        let original = JACSDocument {
            id: "imm-1".to_string(),
            version: "v1".to_string(),
            jacs_type: "document".to_string(),
            value: json!({
                "jacsId": "imm-1",
                "jacsVersion": "v1",
                "jacsType": "document",
                "jacsLevel": "raw",
                "content": "A"
            }),
        };
        let replacement = JACSDocument {
            id: "imm-1".to_string(),
            version: "v1".to_string(),
            jacs_type: "document".to_string(),
            value: json!({
                "jacsId": "imm-1",
                "jacsVersion": "v1",
                "jacsType": "document",
                "jacsLevel": "raw",
                "content": "B"
            }),
        };

        storage
            .store_document(&original)
            .expect("store original document");
        storage
            .store_document(&replacement)
            .expect("duplicate version should be a no-op");

        let stored = storage
            .get_document("imm-1:v1")
            .expect("stored document should load");
        assert_eq!(
            stored.value.get("content").and_then(|v| v.as_str()),
            Some("A")
        );
    }

    #[test]
    fn idempotent_store_same_content_is_ok() {
        let storage = MultiStorage::new("memory".to_string()).expect("memory storage");
        let doc = JACSDocument {
            id: "idem-1".to_string(),
            version: "v1".to_string(),
            jacs_type: "document".to_string(),
            value: json!({
                "jacsId": "idem-1",
                "jacsVersion": "v1",
                "jacsType": "document",
                "jacsLevel": "raw",
                "content": "same"
            }),
        };

        storage.store_document(&doc).expect("first store");
        storage.store_document(&doc).expect("second store is ok");

        let versions = storage
            .get_document_versions("idem-1")
            .expect("versions should list");
        assert_eq!(versions.len(), 1);
    }

    #[test]
    fn remove_document_removes_primary_copy() {
        let storage = MultiStorage::new("memory".to_string()).expect("memory storage");
        let doc = JACSDocument {
            id: "rm-doc".to_string(),
            version: "v1".to_string(),
            jacs_type: "document".to_string(),
            value: json!({
                "jacsId": "rm-doc",
                "jacsVersion": "v1",
                "jacsType": "document",
                "jacsLevel": "raw",
                "content": {"ok": true}
            }),
        };

        storage.store_document(&doc).expect("store document");
        assert!(
            storage
                .document_exists("rm-doc:v1")
                .expect("exists before remove"),
            "document should exist before remove_document"
        );

        storage
            .remove_document("rm-doc:v1")
            .expect("remove_document should succeed");

        assert!(
            !storage
                .document_exists("rm-doc:v1")
                .expect("exists after remove"),
            "document should not remain at primary location after remove_document"
        );
    }
}
