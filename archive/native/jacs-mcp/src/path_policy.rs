//! MCP file-path policy (Issue 001 / PRD §4.2.6).
//!
//! Centralised path validation for every MCP tool that accepts a caller-
//! supplied file path. The previous implementation called
//! `jacs::validation::require_relative_path_safe`, which only catches
//! traversal/empty-segment/Windows-drive cases — it does NOT reject
//! attacker-planted symlinks or confine reads to a base directory.
//!
//! This module fills the security gap with a single helper:
//! [`resolve_input_path`] / [`resolve_output_path`]. Both run a six-layer
//! check (in this order):
//!
//! 1. **Base directory** — paths are interpreted relative to the MCP server's
//!    data dir (current working directory by default; overridable via
//!    `JACS_MCP_BASE_DIR`). The resolved canonical path MUST stay inside the
//!    base dir.
//! 2. **Reject absolute paths** — both Unix `/foo` and Windows `C:\foo`.
//! 3. **Reject traversal sequences** — `..` / `.` / empty / NUL.
//! 4. **Reject symlinks** — refuse if `<base>/<input>` resolves to a path
//!    that contains a symlink anywhere up the chain. (Default; can be
//!    relaxed via `JACS_MCP_FOLLOW_SYMLINKS=1` for tests.)
//! 5. **Output-overwrite policy** — for `Output` kind, refuse if the target
//!    already exists unless `JACS_MCP_OVERWRITE_OK=1`.
//! 6. **Backup-file placement** — the implicit `<path>.bak` (when callers
//!    request a backup) MUST land in the same directory; this is enforced by
//!    the [`crate::simple::advanced::write_backup_or_err`] helper, but we
//!    surface a friendly error here when the caller's path itself rules it
//!    out (e.g., empty filename).
//!
//! Active local file tools use [`LocalFilePolicy`], captured at construction.
//! They additionally exclude identity/key/trust/document-store material and
//! validate implicit backups before invoking the shared atomic file helpers.
//! The Node and Python file tools exclude the same material through
//! [`resolve_for_agent`].
//!
//! REVIEW_006 / Issue 006: the policy is *containment-only*; absent leaf
//! files inside `base_dir` pass the policy (the calling tool surfaces a clean
//! `FileReadFailed` if it cannot open the file). This is intentional —
//! "input must exist" is not one of the six layers above.
//!
//! See `tests/path_policy_test.rs` for the full case matrix.

use jacs::error::JacsError;
use jacs::storage::MultiStorage;
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

/// Operation kind. Today only `Input` is wired through every call site;
/// `Output` is reserved for the in-place sign tools and is enforced by
/// [`resolve_output_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Input,
    Output,
    /// An existing file that JACS rewrites, after it wrote the old content to
    /// `<file>.bak`. Otherwise like `Input`.
    InPlace,
}

/// Six-layer path policy. Returns the resolved canonical path on success.
///
/// `raw` is the caller-supplied path. `base_dir` defaults to
/// `std::env::var("JACS_MCP_BASE_DIR")`, falling back to the current working
/// directory. Tests can override either via environment variables.
pub fn resolve(raw: &str, kind: PathKind) -> Result<PathBuf, JacsError> {
    resolve_with_policy(
        raw,
        kind,
        &mcp_base_dir()?,
        follow_symlinks_allowed(),
        overwrite_ok(),
    )
}

/// Where a loaded agent keeps its own files, as the Node and Python clients
/// report it. An empty path means that there is no such file, as for an agent
/// that only lives in memory.
#[derive(Debug, Clone, Default)]
pub struct AgentStorage {
    pub config_path: PathBuf,
    pub key_directory: PathBuf,
    pub data_directory: PathBuf,
    pub private_key_path: PathBuf,
    pub public_key_path: PathBuf,
}

impl AgentStorage {
    /// Folders where the agent may start a relative path, the likeliest first:
    /// the folder of its configuration, or `/` if its keys or data lie elsewhere.
    fn storage_roots(&self) -> Vec<&Path> {
        let home = self.config_path.parent().unwrap_or(Path::new(""));
        let is_inside = |folder: &PathBuf| folder != home && folder.starts_with(home);
        if is_inside(&self.key_directory) && is_inside(&self.data_directory) {
            vec![home]
        } else {
            vec![Path::new("/"), home]
        }
    }

    /// Real paths of the agent's configuration and keys, the agents that it
    /// stores, the document database, the password files and the trust store.
    /// No file tool may read, sign or overwrite anything below them.
    fn protected_paths(&self) -> anyhow::Result<Vec<PathBuf>> {
        let mut config_backup = self.config_path.clone().into_os_string();
        if !config_backup.is_empty() {
            config_backup.push(".bak");
        }
        let password_file = std::env::var("JACS_PASSWORD_FILE").unwrap_or_default();
        let mut paths = vec![
            self.config_path.clone(),
            config_backup.into(),
            self.key_directory.clone(),
            self.private_key_path.clone(),
            self.public_key_path.clone(),
            // The two files that JACS reads the password of the key from.
            password_file.trim().into(),
            "jacs_keys/.jacs_password".into(),
            jacs::paths::trust_store_dir(),
        ];
        if !self.data_directory.as_os_str().is_empty() {
            paths.push(self.data_directory.join("public_keys"));
            // JACS reads every file in there as an agent. Only a data directory
            // that is the project folder may have a user's folder of that name;
            // then the names of the stored agents protect them.
            let data = absolute_with_existing_parent(self.data_directory.clone())?;
            let is_project = match self.config_path.parent() {
                Some(home) => absolute_with_existing_parent(home.into())?.starts_with(data),
                None => false,
            };
            if !is_project {
                paths.push(self.data_directory.join("agent"));
            }
            // SQLite keeps recent writes in files beside the database.
            paths.extend(["", "-journal", "-wal", "-shm"].map(|suffix| {
                let mut database =
                    jacs::document::sqlite_database_path(&self.data_directory).into_os_string();
                database.push(suffix);
                PathBuf::from(database)
            }));
        }
        absolute_paths(paths)
    }

    /// Real paths of the folders where JACS stores agents and documents. The
    /// user may keep files there too.
    fn record_folders(&self) -> anyhow::Result<Vec<PathBuf>> {
        let mut folders = vec![self.data_directory.clone()];
        if !self.config_path.as_os_str().is_empty() {
            let roots = self.storage_roots();
            folders.extend(roots.iter().map(|root| root.join("documents")));
        }
        absolute_paths(folders)
    }

    fn protects(&self, base: PathBuf, path: &Path) -> anyhow::Result<bool> {
        Ok(self.first_protected(base, &[path.to_path_buf()])?.is_some())
    }

    /// Position of the first of `paths` that no file tool may touch.
    fn first_protected(&self, base: PathBuf, paths: &[PathBuf]) -> anyhow::Result<Option<usize>> {
        let mut protected = self.protected_paths()?;
        // Refuse the whole data directory, unless the base directory lies in
        // it: then it is the project folder, which holds the user's files.
        if !self.data_directory.as_os_str().is_empty() {
            let base = absolute_with_existing_parent(base)?;
            let data = absolute_with_existing_parent(self.data_directory.clone())?;
            if !reserved_path_contains(&data, &base) {
                protected.push(data);
            }
        }
        let record_folders = self.record_folders()?;
        let is_own = |path: &Path| {
            is_protected(&protected, path)
                || (has_record_name(path) && is_protected(&record_folders, path))
        };
        // Most files have a single link, so look for the others when needed.
        let mut linked = None;
        for (position, path) in paths.iter().enumerate() {
            let path = absolute_with_existing_parent(path.clone())?;
            if is_own(&path) {
                return Ok(Some(position));
            }
            if let Some(file) = hard_linked_file(&path)
                && linked
                    .get_or_insert_with(|| {
                        hard_linked_files([&protected[..], &record_folders].concat(), is_own)
                    })
                    .contains(&file)
            {
                return Ok(Some(position));
            }
        }
        Ok(None)
    }
}

/// [`resolve`] for the file tools of a loaded agent in the Node and Python
/// clients. Like [`LocalFilePolicy`], it also refuses the agent's own
/// configuration, keys and data and the trust store, also as the backup of a
/// file that is written over. It compares real paths, so another spelling, a
/// symlink or a hard link makes no difference.
pub fn resolve_for_agent(
    raw: &str,
    kind: PathKind,
    agent: &AgentStorage,
) -> Result<PathBuf, JacsError> {
    let path = resolve(raw, kind)?;
    refuse_agent_file(&path, agent)?;
    if kind == PathKind::InPlace || (kind == PathKind::Output && path.exists()) {
        let mut backup = path.clone().into_os_string();
        backup.push(".bak");
        refuse_agent_file(Path::new(&backup), agent)?;
    }
    Ok(path)
}

/// Check a file or folder that the agent may sign wherever it lies: it must
/// exist and, as in [`resolve_for_agent`], hold none of the agent's own files.
/// There is no base directory.
///
/// Returns the name to give to the agent. That is `raw` itself, which the
/// signed document records, or the full path if the agent does not find the
/// file or folder by that name.
pub fn resolve_anywhere(raw: &str, agent: &AgentStorage) -> Result<PathBuf, JacsError> {
    // The agent's storage ignores `.` and a slash at the end, and so do the
    // components of a path.
    let locate = |root: &Path| root.join(raw).components().collect::<PathBuf>();
    let is_absolute = Path::new(raw).is_absolute();
    let roots = agent.storage_roots();
    let found: Vec<PathBuf> = roots
        .iter()
        .map(|root| locate(root))
        // The whole disk is only meant by `/`, not by `.` or an empty path.
        .filter(|path| !raw.is_empty() && (is_absolute || path.parent().is_some()))
        .filter(|path| path.is_file() || path.is_dir())
        .collect();
    let mut file_counts = Vec::new();
    for path in &found {
        file_counts.push(check_files_to_sign(path, agent)?);
    }
    let path = found.first().ok_or_else(|| {
        JacsError::ValidationError(format!(
            "MCP path policy rejected '{raw}': it is not an existing regular file or folder"
        ))
    })?;
    // The storage does not open a path with `..` in it.
    let has_parent = Path::new(raw)
        .components()
        .any(|part| part == Component::ParentDir);
    // It takes a folder from the working directory if it has no files of its
    // own by that name, or if it starts at `/`.
    let is_stored = path.is_file() || (file_counts[0] > 0 && roots[0].parent().is_some());
    if !has_parent && *path == locate(roots[0]) && (is_absolute || is_stored) {
        return Ok(raw.into());
    }
    // Keep the name of the file, also of a link: the document records it.
    match (path.parent(), path.file_name()) {
        (Some(folder), Some(name)) => {
            absolute_with_existing_parent(folder.to_path_buf()).map(|folder| folder.join(name))
        }
        _ => absolute_with_existing_parent(path.clone()),
    }
    .map_err(policy_failure)
}

/// Refuse `path` if signing it would take in one of the agent's own files, and
/// return the number of files. A folder stands for every file below it, listed
/// as the agent does it: links are followed, and special files are left out.
fn check_files_to_sign(path: &Path, agent: &AgentStorage) -> Result<usize, JacsError> {
    refuse_agent_file(path, agent)?;
    if path.is_file() {
        return Ok(1);
    }
    let folder = absolute_with_existing_parent(path.to_path_buf()).map_err(policy_failure)?;
    let names = MultiStorage::_new("fs".into(), folder.clone())
        .and_then(|storage| storage.list("", None))
        .map_err(|e| policy_failure(e.into()))?;
    let files: Vec<PathBuf> = names.iter().map(|name| folder.join(name)).collect();
    match agent
        .first_protected(mcp_base_dir()?, &files)
        .map_err(policy_failure)?
    {
        None => Ok(files.len()),
        Some(position) => Err(JacsError::ValidationError(format!(
            "{PROTECTED_STORAGE}: the folder contains '{}'. Sign the other files and folders in it one by one",
            names[position]
        ))),
    }
}

fn refuse_agent_file(path: &Path, agent: &AgentStorage) -> Result<(), JacsError> {
    match mcp_base_dir()
        .map_err(Into::into)
        .and_then(|base| agent.protects(base, path))
    {
        Ok(false) => Ok(()),
        Ok(true) => Err(protected_storage_error()),
        Err(e) => Err(policy_failure(e)),
    }
}

fn policy_failure(error: anyhow::Error) -> JacsError {
    JacsError::ValidationError(format!("MCP path policy failed: {error}"))
}

/// Resolve an optional `key_dir` override for non-Rust MCP adapters (e.g., Python).
///
/// Mirrors [`CapturedPathPolicy::key_dir`]: requires explicit operator opt-in
/// via `JACS_MCP_ALLOW_KEY_DIR=true` (or `1`) and confines the directory within
/// the MCP base directory via [`resolve`].
pub fn resolve_key_dir(raw: Option<&str>) -> Result<Option<PathBuf>, JacsError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let allow_key_dir = std::env::var("JACS_MCP_ALLOW_KEY_DIR")
        .ok()
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    if !allow_key_dir {
        return Err(JacsError::ValidationError(
            "key_dir override is disabled; the operator must select JACS_MCP_ALLOW_KEY_DIR=true before startup"
                .into(),
        ));
    }
    resolve(raw, PathKind::Input).map(Some)
}

fn resolve_with_policy(
    raw: &str,
    kind: PathKind,
    base_dir: &Path,
    follow_symlinks: bool,
    overwrite: bool,
) -> Result<PathBuf, JacsError> {
    // Layer 2 + 3: structural checks (absolute / traversal / NUL).
    jacs::validation::require_relative_path_safe(raw).map_err(|e| {
        JacsError::ValidationError(format!("MCP path policy rejected '{}': {}", raw, e))
    })?;

    // Layer 1: base directory + canonicalisation.
    let canon_base = std::fs::canonicalize(base_dir).map_err(|e| {
        JacsError::ValidationError(format!("MCP path policy base directory unreadable: {}", e))
    })?;

    // Layer 4: symlink rejection across every relative component from base_dir,
    // including dangling symlinks (whose `.exists()` returns false).
    if !follow_symlinks {
        let mut cursor = canon_base.clone();
        for component in Path::new(raw).components() {
            cursor.push(component);
            if let Err(e) = reject_symlinks(&cursor) {
                return Err(JacsError::ValidationError(format!(
                    "MCP path policy rejected '{}': {}",
                    raw, e
                )));
            }
        }
    }

    let candidate = canon_base.join(raw);

    // Canonical-path confinement: walk up to the deepest existing ancestor
    // (never silently falling back past existing intermediate directories),
    // verify it stays inside `canon_base`, and re-anchor any non-existent
    // output tail onto that canonical ancestor.
    let mut existing_ancestor = candidate.as_path();
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing_ancestor.exists() {
        match (existing_ancestor.file_name(), existing_ancestor.parent()) {
            (Some(name), Some(parent)) => {
                missing_tail.push(name.to_os_string());
                existing_ancestor = parent;
            }
            _ => {
                existing_ancestor = canon_base.as_path();
                break;
            }
        }
    }
    let canon_anchor = std::fs::canonicalize(existing_ancestor).map_err(|e| {
        JacsError::ValidationError(format!(
            "MCP path policy could not canonicalise '{}': {}",
            existing_ancestor.display(),
            e
        ))
    })?;
    if !canon_anchor.starts_with(&canon_base) {
        return Err(JacsError::ValidationError(format!(
            "MCP path policy rejected '{}': resolves outside base directory",
            raw
        )));
    }
    let mut resolved = canon_anchor;
    for component in missing_tail.into_iter().rev() {
        resolved.push(component);
    }

    // Layer 5: output-overwrite policy (also catch dangling symlinks via symlink_metadata).
    if kind == PathKind::Output
        && (resolved.exists() || std::fs::symlink_metadata(&resolved).is_ok())
        && !overwrite
    {
        return Err(JacsError::ValidationError(format!(
            "MCP path policy rejected output path '{}': already exists. \
             Set JACS_MCP_OVERWRITE_OK=1 to allow overwrite.",
            raw
        )));
    }

    // Layer 6: backup-file placement.
    if kind == PathKind::Output && resolved.parent().is_none() {
        return Err(JacsError::ValidationError(format!(
            "MCP path policy rejected '{}': cannot determine parent directory for .bak placement",
            raw
        )));
    }

    Ok(resolved)
}

/// Immutable operator-selected policy for the five local text/image tools.
/// This is a path boundary for the MCP caller, not a sandbox against the local
/// host owner concurrently replacing directories. Shared JACS IO still performs
/// its descriptor-relative no-follow reads and atomic replacements.
// The local-signing file policy is only constructed by the `mcp` server
// modules; bindings that consume this module without that feature only need
// `resolve`, so keep the policy out of their dead-code lint surface.
#[cfg(feature = "mcp")]
#[derive(Debug, Clone)]
pub(crate) struct LocalFilePolicy {
    root: PathBuf,
    overwrite: bool,
    allow_key_dir: bool,
    excluded: Vec<PathBuf>,
    trust_directory: PathBuf,
}

#[cfg(feature = "mcp")]
impl LocalFilePolicy {
    pub(crate) fn capture(
        config_path: &Path,
        config: &jacs::config::Config,
    ) -> anyhow::Result<Option<Self>> {
        use anyhow::{Context, ensure};
        let Some(selected) = std::env::var_os("JACS_MCP_BASE_DIR") else {
            return Ok(None);
        };
        ensure!(
            !selected.is_empty(),
            "JACS_MCP_BASE_DIR must name an existing content directory"
        );
        let root = PathBuf::from(selected)
            .canonicalize()
            .context("Resolve MCP content directory")?;
        ensure!(root.is_dir(), "MCP content root must be a directory");
        let config_dir = config_path.parent().context("Config has no parent")?;
        let configured_path = |raw: Option<String>, fallback: &str| -> anyhow::Result<PathBuf> {
            absolute_with_existing_parent(
                config.resolve_config_relative_path(raw.as_deref().unwrap_or(fallback))?,
            )
        };
        let trust_directory = absolute_with_existing_parent(jacs::paths::trust_store_dir())?;
        let agent = AgentStorage {
            config_path: config_path.to_path_buf(),
            key_directory: configured_path(config.jacs_key_directory().clone(), "jacs_keys")?,
            data_directory: configured_path(config.jacs_data_directory().clone(), "jacs_data")?,
            ..AgentStorage::default()
        };
        let mut excluded = agent.protected_paths()?;
        excluded.extend(absolute_paths(vec![
            agent.data_directory,
            config_dir.join("documents"),
        ])?);
        ensure!(
            !excluded
                .iter()
                .any(|path| reserved_path_contains(path, &root)),
            "MCP content root overlaps protected config/key/trust/document storage"
        );
        let policy = Self {
            root,
            overwrite: overwrite_ok(),
            allow_key_dir: matches!(
                std::env::var("JACS_MCP_ALLOW_KEY_DIR").as_deref(),
                Ok("1") | Ok("true")
            ),
            excluded,
            trust_directory,
        };
        tracing::info!(event = "mcp_local_files_authorized", content_directory = %policy.root.display(),
            overwrite = policy.overwrite, public_key_directory_override = policy.allow_key_dir,
            "Five local text/image tools enabled; backups retain original plaintext content in sibling .bak files");
        Ok(Some(policy))
    }

    pub(crate) fn validate_environment(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            absolute_with_existing_parent(jacs::paths::trust_store_dir())? == self.trust_directory,
            "Local trust directory changed after file authorization"
        );
        Ok(())
    }

    pub(crate) fn resolve(&self, raw: &str, kind: PathKind) -> Result<PathBuf, JacsError> {
        let path = resolve_with_policy(raw, kind, &self.root, false, self.overwrite)?;
        let canonical = absolute_with_existing_parent(path.clone()).map_err(|e| {
            JacsError::ValidationError(format!("MCP path policy could not resolve target: {e}"))
        })?;
        if is_protected(&self.excluded, &canonical) {
            return Err(protected_storage_error());
        }
        // Unlike legacy standalone helpers, an active grant never permits
        // symlinked ancestors (including dangling links) or hard-linked files.
        let mut component_path = self.root.clone();
        reject_symlinks(&component_path).map_err(JacsError::ValidationError)?;
        for component in Path::new(raw).components() {
            component_path.push(component);
            reject_symlinks(&component_path).map_err(JacsError::ValidationError)?;
        }
        #[cfg(unix)]
        if let Ok(metadata) = std::fs::symlink_metadata(&path) {
            use std::os::unix::fs::MetadataExt;
            if metadata.is_file() && metadata.nlink() != 1 {
                return Err(JacsError::ValidationError(
                    "MCP path policy rejected a hard-linked file".into(),
                ));
            }
        }
        Ok(path)
    }

    /// Backups retain the existing atomic refresh behavior. As with the
    /// explicitly selected in-place source, they still undergo containment,
    /// protected-material, symlink and hard-link checks before any signing.
    pub(crate) fn check_backup(&self, raw: &str) -> Result<(), JacsError> {
        self.resolve(&format!("{raw}.bak"), PathKind::Input)
            .map(|_| ())
    }

    pub(crate) fn key_dir(&self, raw: Option<&str>) -> Result<Option<PathBuf>, String> {
        raw.map(|raw| {
            if !self.allow_key_dir {
                return Err("key_dir override is disabled; the operator must select JACS_MCP_ALLOW_KEY_DIR=true before startup".into());
            }
            self.resolve(raw, PathKind::Input).map_err(|e| format!("PATH_POLICY_BLOCKED: {e}"))
        }).transpose()
    }
}

const PROTECTED_STORAGE: &str =
    "MCP path policy rejected protected config/key/trust/document storage";

fn protected_storage_error() -> JacsError {
    JacsError::ValidationError(PROTECTED_STORAGE.into())
}

fn is_protected(protected: &[PathBuf], path: &Path) -> bool {
    protected
        .iter()
        .any(|protected| reserved_path_contains(protected, path))
}

/// JACS names the agents and documents that it stores `<id>:<version>`.
fn has_record_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str()?.split_once(':'))
        .is_some_and(|(id, _)| uuid::Uuid::parse_str(id).is_ok())
}

/// A hard link is a second real path to the same file, so compare the files
/// themselves. This is the identity of a file with several links.
#[cfg(unix)]
fn hard_linked_file(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .ok()
        .filter(|file| file.is_file() && file.nlink() > 1)
        .map(|file| (file.dev(), file.ino()))
}

#[cfg(not(unix))]
fn hard_linked_file(_: &Path) -> Option<(u64, u64)> {
    None
}

/// The agent's own files with several links, in and below the given paths.
fn hard_linked_files(
    mut pending: Vec<PathBuf>,
    is_own: impl Fn(&Path) -> bool,
) -> HashSet<(u64, u64)> {
    let mut files = HashSet::new();
    while let Some(next) = pending.pop() {
        if let Ok(entries) = std::fs::symlink_metadata(&next)
            .and_then(|found| found.is_dir().then(|| std::fs::read_dir(&next)).transpose())
        {
            match entries {
                Some(entries) => pending.extend(entries.flatten().map(|entry| entry.path())),
                None if is_own(&next) => files.extend(hard_linked_file(&next)),
                None => {}
            }
        }
    }
    files
}

/// Reserve case-equivalent protected names even before the final component
/// exists. Existing-parent canonicalization alone cannot normalize the absent
/// `.bak` suffix or an as-yet-uncreated `documents` directory. Conservatively
/// applying this on case-sensitive hosts also avoids platform-dependent grants.
fn reserved_path_contains(reserved: &Path, candidate: &Path) -> bool {
    // Some letters have no lowercase of their own and still equal another one
    // on such a disk, for example the long s. Only their uppercase shows that.
    let fold = |part: Component| {
        let name = part.as_os_str().to_string_lossy().to_lowercase();
        name.to_uppercase()
    };
    let mut parts = candidate.components();
    reserved.components().all(|reserved| {
        parts
            .next()
            .is_some_and(|candidate| fold(reserved) == fold(candidate))
    })
}

fn absolute_paths(paths: Vec<PathBuf>) -> anyhow::Result<Vec<PathBuf>> {
    paths
        .into_iter()
        .filter(|path| !path.as_os_str().is_empty())
        .map(absolute_with_existing_parent)
        .collect()
}

/// Canonicalize the existing part without requiring a not-yet-created trust
/// or document directory. Missing suffixes remain explicit protected paths.
fn absolute_with_existing_parent(path: PathBuf) -> anyhow::Result<PathBuf> {
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    let anchor = path
        .ancestors()
        .find(|part| part.exists())
        .ok_or_else(|| anyhow::anyhow!("Path has no existing parent"))?;
    let path = anchor.canonicalize()?.join(path.strip_prefix(anchor)?);
    // Joining an empty rest adds a slash, and no file has such a path.
    Ok(path.components().collect())
}

/// Convenience wrapper for input paths.
pub fn resolve_input_path(raw: &str) -> Result<PathBuf, JacsError> {
    resolve(raw, PathKind::Input)
}

/// Convenience wrapper for output paths.
pub fn resolve_output_path(raw: &str) -> Result<PathBuf, JacsError> {
    resolve(raw, PathKind::Output)
}

fn mcp_base_dir() -> Result<PathBuf, JacsError> {
    if let Ok(value) = std::env::var("JACS_MCP_BASE_DIR") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    std::env::current_dir().map_err(|e| {
        JacsError::ValidationError(format!(
            "MCP path policy could not read current directory: {}",
            e
        ))
    })
}

fn follow_symlinks_allowed() -> bool {
    matches!(
        std::env::var("JACS_MCP_FOLLOW_SYMLINKS").as_deref(),
        Ok("1") | Ok("true")
    )
}

fn overwrite_ok() -> bool {
    matches!(
        std::env::var("JACS_MCP_OVERWRITE_OK").as_deref(),
        Ok("1") | Ok("true")
    )
}

/// Refuse if `candidate` itself is a symlink. We deliberately do NOT walk
/// ancestors — system locations like `/var` are symlinks on macOS (`/private/var`)
/// and the canonicalisation step elsewhere already enforces the base-dir
/// confinement. The relevant attack surface here is "attacker plants
/// `link.png` symlinked to /etc/passwd in the working dir" — which this
/// catches.
fn reject_symlinks(candidate: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(candidate) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing to follow symlink at '{}'",
            candidate.display()
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn captured_policy(root: &Path) -> LocalFilePolicy {
        LocalFilePolicy {
            root: root.canonicalize().unwrap(),
            overwrite: false,
            allow_key_dir: false,
            excluded: vec![],
            trust_directory: root.join("trusted"),
        }
    }

    #[test]
    fn key_dir_none_uses_existing_resolver() {
        let root = TempDir::new().unwrap();
        assert_eq!(captured_policy(root.path()).key_dir(None).unwrap(), None);
    }

    #[test]
    fn key_dir_override_is_denied_without_captured_opt_in() {
        let root = TempDir::new().unwrap();
        assert!(
            captured_policy(root.path())
                .key_dir(Some("public"))
                .unwrap_err()
                .contains("disabled")
        );
    }

    #[test]
    fn key_dir_opt_in_still_requires_a_contained_relative_path() {
        let root = TempDir::new().unwrap();
        fs::create_dir(root.path().join("public")).unwrap();
        let mut policy = captured_policy(root.path());
        policy.allow_key_dir = true;
        assert_eq!(
            policy.key_dir(Some("public")).unwrap(),
            Some(policy.root.join("public"))
        );
        for path in ["/tmp/public", "../public"] {
            assert!(
                policy
                    .key_dir(Some(path))
                    .unwrap_err()
                    .contains("PATH_POLICY_BLOCKED")
            );
        }
    }

    #[test]
    fn protected_paths_compare_resolved_existing_ancestors() {
        let root = TempDir::new().unwrap();
        let protected = root.path().join("ProtectedKeys");
        fs::create_dir(&protected).unwrap();
        let mut policy = captured_policy(root.path());
        policy.excluded.push(protected.canonicalize().unwrap());
        assert!(
            policy
                .resolve("ProtectedKeys/new.pem", PathKind::Output)
                .is_err()
        );
        // On case-insensitive filesystems this alternate spelling addresses
        // the same protected directory, including an as-yet-absent leaf.
        if root.path().join("protectedkeys").exists() {
            assert!(
                policy
                    .resolve("protectedkeys/new.pem", PathKind::Output)
                    .is_err()
            );
        }
        assert!(
            policy
                .resolve("ProtectedKeys-extra.png", PathKind::Output)
                .is_ok()
        );
    }

    #[test]
    fn absent_protected_backup_and_document_names_reserve_case_equivalents() {
        let root = TempDir::new().unwrap();
        let mut policy = captured_policy(root.path());
        policy.excluded = vec![
            policy.root.join("jacs.config.json.bak"),
            policy.root.join("documents"),
        ];
        assert!(!policy.root.join("jacs.config.json.bak").exists());
        for spelling in [
            "jacs.config.json.bak",
            "JACS.CONFIG.JSON.BAK",
            "Jacs.Config.Json.Bak",
            "jac\u{17f}.config.json.bak",
        ] {
            assert!(
                policy.resolve(spelling, PathKind::Output).is_err(),
                "{spelling}"
            );
        }
        assert!(policy.check_backup("JACS.CONFIG.JSON").is_err());
        assert!(
            policy
                .resolve("DOCUMENTS/new.png", PathKind::Output)
                .is_err()
        );
        assert!(policy.resolve("ordinary.png", PathKind::Output).is_ok());
        assert!(!policy.root.join("JACS.CONFIG.JSON.BAK").exists());
    }

    #[test]
    #[cfg(unix)]
    fn captured_policy_rejects_symlinked_ancestors_and_hard_links() {
        let root = TempDir::new().unwrap();
        let policy = captured_policy(root.path());
        fs::create_dir(root.path().join("inside")).unwrap();
        std::os::unix::fs::symlink(root.path().join("inside"), root.path().join("alias")).unwrap();
        assert!(policy.resolve("alias/new.png", PathKind::Output).is_err());
        std::os::unix::fs::symlink(root.path().join("missing"), root.path().join("dangling"))
            .unwrap();
        assert!(policy.resolve("dangling", PathKind::Input).is_err());
        fs::write(root.path().join("original.md"), b"original").unwrap();
        fs::hard_link(
            root.path().join("original.md"),
            root.path().join("alias.md"),
        )
        .unwrap();
        assert!(policy.resolve("alias.md", PathKind::Input).is_err());
        assert!(policy.check_backup("alias.md").is_ok());
        std::os::unix::fs::symlink(
            root.path().join("original.md"),
            root.path().join("alias.md.bak"),
        )
        .unwrap();
        assert!(policy.check_backup("alias.md").is_err());
    }

    /// SAFETY: env var manipulation is process-global. Tests sharing the
    /// `mcp_path_policy_env` serial group run sequentially.
    fn with_base_dir<F: FnOnce()>(dir: &Path, f: F) {
        let prev = std::env::var("JACS_MCP_BASE_DIR").ok();
        // SAFETY: tests are gated by the serial guard above.
        unsafe {
            std::env::set_var("JACS_MCP_BASE_DIR", dir);
        }
        f();
        unsafe {
            match prev {
                Some(v) => std::env::set_var("JACS_MCP_BASE_DIR", v),
                None => std::env::remove_var("JACS_MCP_BASE_DIR"),
            }
        }
    }

    #[test]
    #[serial_test::serial(mcp_path_policy_env)]
    fn rejects_absolute_path() {
        let dir = TempDir::new().unwrap();
        with_base_dir(dir.path(), || {
            let err = resolve_input_path("/etc/passwd").unwrap_err();
            assert!(format!("{}", err).to_lowercase().contains("rejected"));
        });
    }

    #[test]
    #[serial_test::serial(mcp_path_policy_env)]
    fn rejects_traversal() {
        let dir = TempDir::new().unwrap();
        with_base_dir(dir.path(), || {
            let err = resolve_input_path("../etc/passwd").unwrap_err();
            assert!(format!("{}", err).to_lowercase().contains("rejected"));
        });
    }

    #[test]
    #[serial_test::serial(mcp_path_policy_env)]
    fn rejects_nul_byte() {
        let dir = TempDir::new().unwrap();
        with_base_dir(dir.path(), || {
            let err = resolve_input_path("foo\0bar").unwrap_err();
            assert!(format!("{}", err).to_lowercase().contains("rejected"));
        });
    }

    #[test]
    #[cfg(unix)]
    #[serial_test::serial(mcp_path_policy_env)]
    fn rejects_symlink_to_outside() {
        use std::os::unix::fs::symlink;

        let base = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let target = outside.path().join("attacker_target");
        fs::write(&target, b"sensitive").unwrap();
        let link = base.path().join("link.png");
        symlink(&target, &link).unwrap();

        with_base_dir(base.path(), || {
            let err = resolve_input_path("link.png").unwrap_err();
            assert!(format!("{}", err).to_lowercase().contains("symlink"));
        });
    }

    #[test]
    #[serial_test::serial(mcp_path_policy_env)]
    fn accepts_safe_relative_path() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("hello.md");
        fs::write(&path, b"hello").unwrap();
        with_base_dir(dir.path(), || {
            // SAFETY: serial-guarded env var manipulation.
            unsafe {
                std::env::remove_var("JACS_MCP_OVERWRITE_OK");
                std::env::remove_var("JACS_MCP_FOLLOW_SYMLINKS");
            }
            let got = resolve_input_path("hello.md").expect("safe path");
            assert!(got.ends_with("hello.md"));
        });
    }

    fn write(root: &Path, name: &str) {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"content").unwrap();
    }

    const RECORD: &str =
        "f3b0c442-98fc-4c14-9afb-f4c8996fb924:27ae41e4-649b-434c-a495-991b7852b855.json";

    fn agent_storage(root: &Path, data_directory: &str) -> AgentStorage {
        AgentStorage {
            config_path: root.join("jacs.config.json"),
            key_directory: root.join("jacs_keys"),
            data_directory: root.join(data_directory),
            private_key_path: root.join("jacs_keys/jacs.private.pem.enc"),
            public_key_path: root.join("jacs_keys/jacs.public.pem"),
        }
    }

    /// Runs `body` with `root` as the content folder and a trust store and a
    /// password file inside it.
    fn with_agent_folder<F: FnOnce()>(root: &Path, body: F) {
        let set = |name: &str, value: Option<PathBuf>| unsafe {
            // SAFETY: tests are gated by the serial guard.
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        };
        set("JACS_MCP_OVERWRITE_OK", None);
        set("JACS_MCP_FOLLOW_SYMLINKS", None);
        set("JACS_TRUST_STORE_DIR", Some(root.join("trusted")));
        set("JACS_PASSWORD_FILE", Some(root.join("secrets/password")));
        with_base_dir(root, body);
        set("JACS_TRUST_STORE_DIR", None);
        set("JACS_PASSWORD_FILE", None);
        set("JACS_MCP_FOLLOW_SYMLINKS", None);
    }

    #[test]
    #[serial_test::serial(mcp_path_policy_env)]
    fn agent_storage_is_refused_and_other_files_stay_usable() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let agent = agent_storage(root, "jacs_data");
        let stored = [
            format!("jacs_data/{RECORD}"),
            format!("jacs_data/agent/{RECORD}"),
            format!("documents/{RECORD}"),
        ];
        let protected = [
            "jacs.config.json",
            "jacs_keys/jacs.private.pem.enc",
            "jacs_keys/jacs.keyring.json",
            "jacs_data/public_keys/hash.pem",
            "jacs_data/jacs_documents.sqlite3",
            "jacs_data/jacs_documents.sqlite3-wal",
            "jacs_data/report.pdf",
            "jacs_data/jacs_documents.sqlite3-journal",
            "jacs_data/agent/notes.json",
            "trusted/agent.json",
            "secrets/password",
            &stored[0],
            &stored[1],
            &stored[2],
        ];
        let usable = [
            "report.txt",
            "documents/contract.pdf",
            "documents/10:30.txt",
            "jacs_keys-notes.md",
            "secrets/notes.md",
        ];
        for name in protected.iter().chain(&usable) {
            write(root, name);
        }
        with_agent_folder(root, || {
            for kind in [PathKind::Input, PathKind::Output] {
                unsafe { std::env::set_var("JACS_MCP_OVERWRITE_OK", "1") };
                for name in protected {
                    let error = resolve_for_agent(name, kind, &agent).unwrap_err();
                    assert!(error.to_string().contains("protected"), "{name}: {error}");
                }
                // Not written yet, or another spelling of a protected name.
                for name in [
                    "jacs.config.json.bak",
                    "jacs_keys/new.pem",
                    "JACS_KEYS/jacs.private.pem.enc",
                    "jacs_data/agent/new.json",
                ] {
                    assert!(resolve_for_agent(name, kind, &agent).is_err(), "{name}");
                }
                for name in usable {
                    assert_eq!(
                        resolve_for_agent(name, kind, &agent).unwrap(),
                        root.canonicalize().unwrap().join(name)
                    );
                }
            }
            // The containment rules are those of `resolve`.
            assert!(resolve_for_agent("../report.txt", PathKind::Input, &agent).is_err());
            // An agent without files of its own still leaves the trust store alone.
            let ephemeral = AgentStorage::default();
            assert!(resolve_for_agent("trusted/agent.json", PathKind::Input, &ephemeral).is_err());
            assert!(resolve_for_agent("report.txt", PathKind::Input, &ephemeral).is_ok());
            // Below the working directory, wherever the agent keeps its keys.
            let password = std::path::absolute("jacs_keys/.jacs_password").unwrap();
            assert!(ephemeral.protects(root.into(), &password).unwrap());
            unsafe { std::env::remove_var("JACS_MCP_OVERWRITE_OK") };
        });
    }

    /// Writing over `<file>` first writes its old content to `<file>.bak`.
    #[test]
    #[cfg(unix)]
    #[serial_test::serial(mcp_path_policy_env)]
    fn a_file_whose_backup_is_an_agent_file_is_not_written_over() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let mut agent = agent_storage(root, "jacs_data");
        agent.public_key_path = root.join("notes.md.bak");
        for name in ["notes.md", "notes.md.bak", "other.md"] {
            write(root, name);
        }
        std::os::unix::fs::symlink("notes.md", root.join("link.md")).unwrap();
        with_agent_folder(root, || {
            unsafe { std::env::set_var("JACS_MCP_OVERWRITE_OK", "1") };
            unsafe { std::env::set_var("JACS_MCP_FOLLOW_SYMLINKS", "1") };
            for name in ["notes.md", "link.md"] {
                assert!(resolve_for_agent(name, PathKind::Input, &agent).is_ok());
                for kind in [PathKind::InPlace, PathKind::Output] {
                    let error = resolve_for_agent(name, kind, &agent).unwrap_err();
                    assert!(error.to_string().contains("protected"), "{name}: {error}");
                }
            }
            for kind in [PathKind::InPlace, PathKind::Output] {
                assert!(resolve_for_agent("other.md", kind, &agent).is_ok());
            }
            // Nothing is written over, so there is no backup.
            std::fs::remove_file(root.join("notes.md")).unwrap();
            assert!(resolve_for_agent("notes.md", PathKind::Output, &agent).is_ok());
            unsafe { std::env::remove_var("JACS_MCP_FOLLOW_SYMLINKS") };
            unsafe { std::env::remove_var("JACS_MCP_OVERWRITE_OK") };
        });
    }

    #[test]
    #[cfg(unix)]
    #[serial_test::serial(mcp_path_policy_env)]
    fn links_to_agent_storage_are_refused() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let key = "jacs_keys/jacs.private.pem.enc";
        write(root, key);
        write(root, "report.txt");
        // The configured key can itself be a link to the real file.
        write(root, "vault/real.pem.enc");
        std::os::unix::fs::symlink(
            root.join("vault/real.pem.enc"),
            root.join("jacs_keys/jacs.public.pem"),
        )
        .unwrap();
        std::os::unix::fs::symlink(root.join(key), root.join("symlink.txt")).unwrap();
        fs::hard_link(root.join(key), root.join("hardlink.txt")).unwrap();
        let stored = format!("jacs_data/agent/{RECORD}");
        write(root, &stored);
        fs::hard_link(root.join(stored), root.join("record.txt")).unwrap();
        fs::hard_link(root.join("report.txt"), root.join("report-copy.txt")).unwrap();
        let agent = agent_storage(root, "jacs_data");
        with_agent_folder(root, || {
            unsafe { std::env::set_var("JACS_MCP_FOLLOW_SYMLINKS", "1") };
            for name in [
                "symlink.txt",
                "hardlink.txt",
                "record.txt",
                "vault/real.pem.enc",
            ] {
                let error = resolve_for_agent(name, PathKind::Input, &agent).unwrap_err();
                assert!(error.to_string().contains("protected"), "{name}: {error}");
            }
            assert!(resolve_for_agent("report-copy.txt", PathKind::Input, &agent).is_ok());
        });
    }

    #[test]
    #[serial_test::serial(mcp_path_policy_env)]
    fn project_folder_that_is_the_data_folder_stays_usable() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let agent = agent_storage(root, "");
        with_agent_folder(root, || {
            for name in ["report.txt", "agent/prompt.md", "documents/contract.pdf"] {
                assert!(
                    resolve_for_agent(name, PathKind::Input, &agent).is_ok(),
                    "{name}"
                );
            }
            for name in [
                &format!("agent/{RECORD}"),
                &format!("documents/{RECORD}"),
                "public_keys/hash.pem",
                "jacs_documents.sqlite3",
                "jacs_documents.sqlite3-wal",
                "jacs_keys/jacs.private.pem.enc",
                "jacs.config.json",
            ] {
                assert!(
                    resolve_for_agent(name, PathKind::Input, &agent).is_err(),
                    "{name}"
                );
            }
        });
    }

    #[test]
    #[cfg(unix)]
    #[serial_test::serial(mcp_path_policy_env)]
    fn a_file_to_sign_may_lie_anywhere_but_is_none_of_the_agents_own() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap().join("project");
        let outside = root.with_file_name("outside");
        let key = root.join("jacs_keys/jacs.private.pem.enc");
        for name in [
            "docs/report.txt",
            "jacs.config.json",
            "jacs_data/report.pdf",
        ] {
            write(&root, name);
        }
        write(&outside, "report.txt");
        fs::create_dir(root.join("jacs_keys")).unwrap();
        fs::write(&key, b"key").unwrap();
        std::os::unix::fs::symlink(&key, outside.join("symlink.txt")).unwrap();
        std::os::unix::fs::symlink(&root, outside.join("project")).unwrap();
        std::os::unix::fs::symlink(outside.join("report.txt"), root.join("link.txt")).unwrap();
        fs::hard_link(&key, outside.join("hardlink.txt")).unwrap();
        let agent = agent_storage(&root, "jacs_data");
        let full = |folder: &Path, name: &str| folder.join(name).display().to_string();

        // The content folder of the other tools makes no difference.
        with_agent_folder(&root.join("docs"), || {
            // Relative paths start at the folder of the configuration.
            for raw in [
                "docs/report.txt",
                "./docs/report.txt",
                "docs//report.txt/",
                "link.txt",
                &full(&root, "docs/report.txt"),
                &full(&outside, "report.txt"),
                &full(&outside, "project/docs/report.txt"),
            ] {
                assert_eq!(resolve_anywhere(raw, &agent).unwrap(), Path::new(raw));
            }
            for (raw, file) in [
                ("docs/../docs/report.txt", root.join("docs/report.txt")),
                ("../outside/report.txt", outside.join("report.txt")),
                ("docs/../link.txt", root.join("link.txt")),
            ] {
                assert_eq!(resolve_anywhere(raw, &agent).unwrap(), file);
            }
            for raw in [
                "jacs.config.json",
                "JACS.CONFIG.JSON",
                "docs/../jacs_keys/jacs.private.pem.enc",
                &full(&root, "jacs_keys/jacs.private.pem.enc"),
                &full(&outside, "project/jacs_keys/jacs.private.pem.enc"),
                &full(&outside, "symlink.txt"),
                &full(&outside, "hardlink.txt"),
            ] {
                // Another spelling only names the file on some disks.
                let error = resolve_anywhere(raw, &agent).unwrap_err().to_string();
                let expected = if root.join(raw).exists() {
                    "protected"
                } else {
                    "regular"
                };
                assert!(error.contains(expected), "{raw}: {error}");
            }
            for raw in ["", "missing.txt", "report.txt", "/dev/null", "a\0b"] {
                let error = resolve_anywhere(raw, &agent).unwrap_err().to_string();
                assert!(error.contains("regular file"), "{raw}: {error}");
            }
            // With its keys elsewhere, the agent starts relative paths at `/`.
            let agent = AgentStorage {
                key_directory: outside.join("keys"),
                ..agent.clone()
            };
            let raw = full(&root, "docs/report.txt");
            for (raw, name) in [(&raw[1..], &raw[1..]), ("docs/report.txt", &raw[..])] {
                assert_eq!(resolve_anywhere(raw, &agent).unwrap(), Path::new(name));
            }
            assert!(resolve_anywhere("jacs.config.json", &agent).is_err());
        });
    }

    #[test]
    #[cfg(unix)]
    #[serial_test::serial(mcp_path_policy_env)]
    fn a_folder_to_sign_holds_none_of_the_agents_own_files() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap().join("project");
        let outside = root.with_file_name("outside");
        let key = root.join("jacs_keys/jacs.private.pem.enc");
        for name in ["docs/report.txt", "docs/more/note.txt", "jacs.config.json"] {
            write(&root, name);
        }
        write(&root, "jacs_keys/jacs.private.pem.enc");
        write(&outside, "photos/a.png");
        for name in ["linked", "hard", "nested/deep"] {
            write(&outside, &format!("{name}/fine.txt"));
        }
        symlink(&key, outside.join("linked/z.txt")).unwrap();
        fs::hard_link(&key, outside.join("hard/z.txt")).unwrap();
        symlink(root.join("jacs_keys"), outside.join("nested/deep/z")).unwrap();
        symlink(outside.join("photos"), root.join("docs/photos")).unwrap();
        symlink(outside.join("missing"), root.join("docs/dangling")).unwrap();
        fs::create_dir(root.join("empty")).unwrap();
        let agent = agent_storage(&root, "jacs_data");
        let full = |folder: &Path, name: &str| folder.join(name).display().to_string();

        with_agent_folder(&root, || {
            for raw in [
                "docs",
                "docs/",
                "./docs/more",
                &full(&root, "docs"),
                &full(&root, "empty"),
                &full(&outside, "photos"),
            ] {
                assert_eq!(resolve_anywhere(raw, &agent).unwrap(), Path::new(raw));
            }
            for (raw, folder) in [
                ("docs/../docs", root.join("docs")),
                ("docs/more/..", root.join("docs")),
                ("../outside/photos", outside.join("photos")),
                // The agent would look for it in the working directory, too.
                ("empty", root.join("empty")),
            ] {
                assert_eq!(resolve_anywhere(raw, &agent).unwrap(), folder);
            }
            for (raw, file) in [
                ("jacs_keys", None),
                (".", Some("jacs.config.json")),
                ("docs/..", Some("jacs.config.json")),
                (&full(&root, ""), Some("jacs.config.json")),
                (&full(&outside, "linked"), Some("z.txt")),
                (&full(&outside, "hard"), Some("z.txt")),
                (
                    &full(&outside, "nested"),
                    Some("deep/z/jacs.private.pem.enc"),
                ),
            ] {
                let error = resolve_anywhere(raw, &agent).unwrap_err().to_string();
                assert!(error.contains(PROTECTED_STORAGE), "{raw}: {error}");
                let names_file = error.contains("the folder contains");
                assert_eq!(names_file, file.is_some(), "{raw}: {error}");
                // Several files of the project folder are protected.
                if let Some(file) = file.filter(|_| raw.contains("outside")) {
                    assert!(error.contains(&format!("'{file}'")), "{raw}: {error}");
                }
            }
            // An agent that starts relative paths at `/` gets the full path.
            let agent = AgentStorage {
                key_directory: outside.join("keys"),
                ..agent.clone()
            };
            assert_eq!(resolve_anywhere("docs", &agent).unwrap(), root.join("docs"));
            assert!(resolve_anywhere(".", &agent).is_err());
        });
    }

    /// Combined test: covers both the "refuse existing" and "allow with env"
    /// cases in a single test so the env-var transitions happen in a known
    /// order — avoids cross-test interference without requiring serial_test.
    #[test]
    #[serial_test::serial(mcp_path_policy_env)]
    fn output_overwrite_env_var_gates_existing_target() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("existing.png");
        fs::write(&path, b"existing").unwrap();

        with_base_dir(dir.path(), || {
            // SAFETY: env var manipulation in process scope.
            unsafe {
                std::env::remove_var("JACS_MCP_OVERWRITE_OK");
            }
            let err = resolve_output_path("existing.png").unwrap_err();
            assert!(format!("{}", err).to_lowercase().contains("already exists"));

            unsafe {
                std::env::set_var("JACS_MCP_OVERWRITE_OK", "1");
            }
            let got = resolve_output_path("existing.png").expect("overwrite ok");
            assert!(got.ends_with("existing.png"));

            unsafe {
                std::env::remove_var("JACS_MCP_OVERWRITE_OK");
            }
        });
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial(mcp_path_policy_env)]
    fn plat_h3_rejects_dangling_symlink_and_windows_drive_relative_path() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new().unwrap();
        let dangling = dir.path().join("dangling.txt");
        symlink(dir.path().join("does-not-exist-anywhere"), &dangling).unwrap();
        assert!(!dangling.exists(), "sanity: symlink must be dangling");

        with_base_dir(dir.path(), || {
            unsafe {
                std::env::remove_var("JACS_MCP_OVERWRITE_OK");
                std::env::remove_var("JACS_MCP_FOLLOW_SYMLINKS");
            }
            assert!(
                resolve_input_path("dangling.txt").is_err(),
                "dangling symlink must be rejected on input"
            );
            assert!(
                resolve_output_path("dangling.txt").is_err(),
                "dangling symlink must be rejected on output"
            );
            assert!(
                resolve_input_path("D:secret.pem").is_err(),
                "drive-relative Windows path must be rejected"
            );
            // Missing multi-level output path inside base_dir must still anchor to canon_base.
            let nested =
                resolve_output_path("nested/dir/out.png").expect("valid missing nested output");
            assert!(nested.starts_with(dir.path().canonicalize().unwrap()));
            assert!(nested.ends_with("nested/dir/out.png"));
        });
    }
}
