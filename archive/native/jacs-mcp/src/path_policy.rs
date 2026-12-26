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
//!    base dir. A server that runs in `/` has no default.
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
//! [`resolve_for_agent`] and [`resolve_file_to_sign`], except that they may read
//! the user's own files in the data directory. Both compare the files
//! themselves and not only their names, because one file can have several real paths.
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
use std::path::{Component, Path, PathBuf, Prefix};
#[cfg(feature = "mcp")]
use std::sync::Arc;
use std::sync::OnceLock;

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
    /// Like `InPlace`, without the backup.
    InPlaceNoBackup,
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
            // JACS reads every file in `agent` as a stored agent, and moves
            // quarantined payloads into `quarantine`. Only a data directory
            // that is the project folder may allow reading user files in
            // `agent/` (while writes to `agent/` remain unconditionally blocked).
            if !self.data_is_project()? {
                paths.push(self.data_directory.join("agent"));
            }
            paths.push(self.data_directory.join("quarantine"));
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

    /// True if the configuration lies in the data directory.
    fn data_is_project(&self) -> anyhow::Result<bool> {
        let Some(home) = self.config_path.parent() else {
            return Ok(false);
        };
        let [data, home] = [&self.data_directory, home]
            .map(|path: &Path| absolute_with_existing_parent(path.into()));
        Ok(Place::new(data?).contains(&Place::new(home?)))
    }

    /// Real paths of the folders where JACS stores agents and documents. The
    /// user may keep files there too: a file in the data directory is the one
    /// that a signed document can refer to without embedding it.
    fn record_folders(&self) -> anyhow::Result<Vec<PathBuf>> {
        let mut folders = absolute_paths(vec![self.data_directory.clone()])?;
        folders.extend(self.document_folders()?);
        Ok(folders)
    }

    /// Those outside the data directory.
    fn document_folders(&self) -> anyhow::Result<Vec<PathBuf>> {
        if self.config_path.as_os_str().is_empty() {
            return Ok(vec![]);
        }
        let roots = self.storage_roots();
        absolute_paths(roots.iter().map(|root| root.join("documents")).collect())
    }

    /// The parts of the data directory where JACS writes: a project can hold very
    /// many other files.
    fn data_stores(&self) -> anyhow::Result<Vec<PathBuf>> {
        let data = &self.data_directory;
        absolute_paths(if self.data_is_project()? {
            ["agent", "documents"].map(|name| data.join(name)).into()
        } else {
            vec![data.clone()]
        })
    }

    fn is_in_data_directory(&self, path: &Path) -> anyhow::Result<bool> {
        if self.data_directory.as_os_str().is_empty() {
            return Ok(false);
        }
        let data = absolute_with_existing_parent(self.data_directory.clone())?;
        let path = absolute_with_existing_parent(path.to_path_buf())?;
        Ok(Tree::new(vec![data], self.data_stores()?).contains(&Place::new(path)))
    }

    fn own_files(&self) -> anyhow::Result<OwnFiles> {
        let mut stores = self.data_stores()?;
        stores.extend(self.document_folders()?);
        Ok(OwnFiles::new(self.protected_paths()?).with_records(self.record_folders()?, stores))
    }

    /// Position of the first of `paths` that no file tool may touch.
    fn first_protected(&self, paths: &[PathBuf]) -> anyhow::Result<Option<usize>> {
        let own = self.own_files()?;
        for (position, path) in paths.iter().enumerate() {
            if own.contains(&absolute_with_existing_parent(path.clone())?) {
                return Ok(Some(position));
            }
        }
        Ok(None)
    }
}

/// The files of the agent that no file tool may touch.
///
/// A file can have more than one real path: a hard link, a folder that is mounted
/// twice, or `/System/Volumes/Data/<path>` on macOS. So this compares the files
/// themselves, and names for what does not exist yet.
#[derive(Debug)]
struct OwnFiles {
    /// Protected with everything below them.
    closed: Tree,
    /// These hold files of the user, too. Only the names that JACS gives to the
    /// agents and documents that it stores are protected there.
    records: Tree,
    /// Every file of both. There can be very many, so it is only filled for a
    /// path that may be another name of one.
    files: OnceLock<HashSet<Identity>>,
}

impl OwnFiles {
    /// Expects real paths, see [`absolute_with_existing_parent`].
    fn new(closed: Vec<PathBuf>) -> Self {
        Self {
            closed: Tree::new(closed.clone(), closed),
            records: Tree::new(vec![], vec![]),
            files: OnceLock::new(),
        }
    }

    /// `stores` are the parts of the `folders` where JACS writes.
    fn with_records(self, folders: Vec<PathBuf>, stores: Vec<PathBuf>) -> Self {
        Self {
            records: Tree::new(folders, stores),
            ..self
        }
    }

    /// Whether the real path `path` is one of the files, or would be one.
    fn contains(&self, path: &Path) -> bool {
        let place = Place::new(path.to_path_buf());
        self.closed.contains(&place)
            || (has_record_name(path) && self.records.contains(&place))
            || (self.may_have_another_name(path)
                && std::fs::metadata(path)
                    .ok()
                    .as_ref()
                    .and_then(identity)
                    .is_some_and(|file| self.files().contains(&file)))
    }

    /// The folders of a file tell where it lies, unless the file itself has a
    /// second link or is mounted alone, as in a container.
    fn may_have_another_name(&self, path: &Path) -> bool {
        let is_file = |found: &std::fs::Metadata| !found.is_dir();
        let Some(file) = std::fs::metadata(path).ok().filter(is_file) else {
            return false;
        };
        let inside = |mount: &PathBuf| {
            let mut folders = self.closed.searched.iter().chain(&self.records.searched);
            folders.any(|folder| mount != folder && mount.starts_with(folder))
        };
        has_several_links(&file)
            || (cfg!(target_os = "linux")
                && std::fs::read("/proc/self/mountinfo").map_or(true, |table| {
                    mount_points(&String::from_utf8_lossy(&table))
                        .any(|mount| mount == path || inside(&mount))
                }))
    }

    fn files(&self) -> &HashSet<Identity> {
        self.files.get_or_init(|| {
            let mut files = HashSet::new();
            let mut add = |tree: &Tree, is_own: fn(&Path) -> bool| {
                visit_files(&tree.searched, &mut |path| {
                    if is_own(path) {
                        let found = std::fs::symlink_metadata(path).ok();
                        files.extend(found.as_ref().and_then(identity));
                    }
                });
            };
            add(&self.closed, |_| true);
            add(&self.records, has_record_name);
            files
        })
    }
}

/// Files and folders with everything below them.
#[derive(Debug)]
struct Tree {
    places: Vec<Place>,
    /// The parts of them to search, and the folders found in there (lazily populated
    /// only when a path does not already match `places`).
    searched: Vec<PathBuf>,
    folders: OnceLock<HashSet<Identity>>,
}

impl Tree {
    fn new(paths: Vec<PathBuf>, searched: Vec<PathBuf>) -> Self {
        Self {
            places: paths.into_iter().map(Place::new).collect(),
            searched,
            folders: OnceLock::new(),
        }
    }

    fn contains(&self, place: &Place) -> bool {
        if self.places.iter().any(|tree| tree.contains(place)) {
            return true;
        }
        let folders = self
            .folders
            .get_or_init(|| visit_files(&self.searched, &mut |_| ()));
        place
            .existing
            .iter()
            .any(|(part, _)| folders.contains(part))
    }
}

/// A path that may not exist yet, and the file or folder itself.
#[derive(Debug)]
struct Place {
    path: PathBuf,
    /// Every part of the path that exists, the longest first, with the rest.
    existing: Vec<(Identity, PathBuf)>,
}

impl Place {
    fn new(path: PathBuf) -> Self {
        let existing = path
            .ancestors()
            .filter_map(|part| {
                let rest = path.strip_prefix(part).ok()?.to_path_buf();
                Some((identity(&std::fs::metadata(part).ok()?)?, rest))
            })
            .collect();
        Self { path, existing }
    }

    /// Whether `other` is this file or folder or lies in it, whatever the two
    /// are called.
    fn contains(&self, other: &Place) -> bool {
        reserved_path_contains(&self.path, &other.path)
            || self.existing.first().is_some_and(|(folder, rest)| {
                other.existing.iter().any(|(other, other_rest)| {
                    folder == other && reserved_path_contains(rest, other_rest)
                })
            })
    }
}

/// The device and the number of a file or folder, the same under all its names.
type Identity = (u64, u64);

#[cfg(unix)]
fn identity(found: &std::fs::Metadata) -> Option<Identity> {
    use std::os::unix::fs::MetadataExt;
    Some((found.dev(), found.ino()))
}

/// The standard library does not tell it for other systems, so only names count
/// there.
#[cfg(not(unix))]
fn identity(_: &std::fs::Metadata) -> Option<Identity> {
    None
}

#[cfg(unix)]
fn has_several_links(file: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    file.nlink() > 1
}

#[cfg(not(unix))]
fn has_several_links(_: &std::fs::Metadata) -> bool {
    false
}

/// Call `visit` for every file at and below `paths`, and return the folders. It
/// follows no links.
fn visit_files(paths: &[PathBuf], visit: &mut dyn FnMut(&Path)) -> HashSet<Identity> {
    let mut folders = HashSet::new();
    let mut pending: Vec<PathBuf> = Vec::new();
    for path in paths {
        match std::fs::symlink_metadata(path) {
            Ok(found) if found.is_dir() => pending.push(path.clone()),
            Ok(_) => visit(path),
            Err(_) => {}
        }
    }
    while let Some(folder) = pending.pop() {
        folders.extend(std::fs::metadata(&folder).ok().as_ref().and_then(identity));
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                pending.push(entry.path());
            } else {
                visit(&entry.path());
            }
        }
    }
    folders
}

/// The mount points in `/proc/self/mountinfo` of Linux.
fn mount_points(table: &str) -> impl Iterator<Item = PathBuf> + '_ {
    table.lines().filter_map(|line| {
        let mut name = line.split(' ').nth(4)?.to_string();
        for (code, character) in [
            ("\\040", " "),
            ("\\011", "\t"),
            ("\\012", "\n"),
            ("\\134", "\\"),
        ] {
            name = name.replace(code, character);
        }
        Some(name.into())
    })
}

/// [`resolve`] for the file tools of a loaded agent in the Node and Python
/// clients. Like [`LocalFilePolicy`], it also refuses the agent's own
/// configuration and keys, the agents and documents that it stores, and the
/// trust store, also as the backup of a file that is written over. Another
/// spelling, a link or another real path of such a file makes no difference.
///
/// The user's files in the data directory can be read. Writing there needs
/// `JACS_MCP_ALLOW_DATA_DIR=true`.
pub fn resolve_for_agent(
    raw: &str,
    kind: PathKind,
    agent: &AgentStorage,
) -> Result<PathBuf, JacsError> {
    let path = resolve(raw, kind)?;
    if kind != PathKind::Input {
        refuse_data_directory(raw, &path, agent)?;
    }
    let mut touched = vec![path.clone()];
    if kind == PathKind::InPlace || (kind == PathKind::Output && path.exists()) {
        let mut backup = path.clone().into_os_string();
        backup.push(".bak");
        touched.push(backup.into());
    }
    refuse_agent_files(&touched, agent)?;
    // Even when `data_is_project()` allows reading user files under `agent/`,
    // never allow writing or overwriting files inside `data_directory/agent/`
    // because JACS loads every file there as a stored agent.
    if kind != PathKind::Input && !agent.data_directory.as_os_str().is_empty() {
        let agent_dir =
            absolute_paths(vec![agent.data_directory.join("agent")]).map_err(policy_failure)?;
        let write_guard = OwnFiles::new(agent_dir);
        for candidate in &touched {
            let resolved =
                absolute_with_existing_parent(candidate.clone()).map_err(policy_failure)?;
            if write_guard.contains(&resolved) {
                return Err(protected_storage_error());
            }
        }
    }
    Ok(path)
}

/// Check the file or folder that a caller names for `jacs_sign_file`, and return
/// the name to give to the agent.
///
/// This tool also takes absolute paths, `..` and links. The system resolves
/// them, and what they lead to must be none of the agent's own files. It must lie
/// inside `JACS_MCP_SIGN_FILE_DIR`, which only counts for this tool, or else
/// inside the base directory. A folder stands for every file in it.
///
/// A relative path starts where the agent's storage does, or else at the base
/// directory or the folder for this tool. The result is then relative too, because
/// the signed document records it. With `base_first`, a relative path starts at
/// the base directory first, and the result is the full path.
pub fn resolve_file_to_sign(
    raw: &str,
    agent: &AgentStorage,
    base_first: bool,
) -> Result<PathBuf, JacsError> {
    const SETTING: &str = "JACS_MCP_SIGN_FILE_DIR";
    let base = || canonical_base("JACS_MCP_BASE_DIR", &mcp_base_dir()?);
    let (allowed, base) = match operator_folder(SETTING) {
        // The other tools may have no base directory then.
        Some(folder) => (canonical_base(SETTING, &folder)?, base().ok()),
        None => (base()?, None),
    };
    let is_absolute = Path::new(raw).is_absolute();
    let mut starts = agent.storage_roots();
    let home = starts[0];
    let position = if base_first { 0 } else { starts.len() };
    let folders = base.as_deref().into_iter().chain([allowed.as_path()]);
    starts.splice(position..position, folders);
    let mut candidates: Vec<(&Path, PathBuf)> = Vec::new();
    for start in starts {
        // Without the slash that may follow the name of a file.
        let named: PathBuf = start.join(raw).components().collect();
        let Ok(path) = named.canonicalize() else {
            continue;
        };
        // Only `/` means the whole disk, not `.` or an empty path.
        if raw.is_empty()
            || !path.starts_with(&allowed)
            || !(path.is_file() || path.is_dir())
            || !(is_absolute || path.parent().is_some())
        {
            continue;
        }
        candidates.push((start, path));
    }
    if !candidates.is_empty() {
        // When `/` precedes the project folder, do not let a top-level directory
        // at `/` shadow an existing regular file in a later root or trigger traversal of `/`.
        let selected_index = if !is_absolute
            && candidates.len() > 1
            && candidates[0].0.parent().is_none()
            && candidates[0].1.is_dir()
        {
            candidates
                .iter()
                .position(|(_, candidate)| candidate.is_file())
                .unwrap_or(0)
        } else {
            0
        };
        let (start, path) = candidates.swap_remove(selected_index);
        let count = check_files_to_sign(&path, &allowed, agent)?;
        // The agent looks in its storage first, but not for an empty folder,
        // and not for a folder if the storage starts at `/`.
        let is_stored = path.is_file() || (count > 0 && home.parent().is_some());
        if base_first || is_absolute || start != home || !is_stored {
            return Ok(path);
        }
        if is_plain_path(home, raw) {
            return Ok(raw.into());
        }
        return Ok(match path.strip_prefix(home) {
            Ok(relative) if !relative.as_os_str().is_empty() => relative.to_path_buf(),
            _ => path,
        });
    }
    // The same answer for a file outside, so that nobody learns what exists.
    Err(JacsError::ValidationError(format!(
        "MCP path policy rejected '{raw}': it is not an existing regular file or folder inside the \
         directory that jacs_sign_file may use. The operator of the server chooses it with \
         {SETTING}, or with JACS_MCP_BASE_DIR for all file tools; without them, it is the working \
         directory"
    )))
}

/// True if no part of `raw`, a path below `root`, is `..` or a link.
fn is_plain_path(root: &Path, raw: &str) -> bool {
    let mut path = root.to_path_buf();
    Path::new(raw).components().all(|part| {
        path.push(part);
        part != Component::ParentDir && reject_symlinks(&path).is_ok()
    })
}

/// Refuse the real path `path` if signing it would take in one of the agent's
/// own files or one outside `allowed`, and return the number of files. A folder
/// stands for every file below it, listed as the agent does it: links are
/// followed, and special files are left out.
fn check_files_to_sign(
    path: &Path,
    allowed: &Path,
    agent: &AgentStorage,
) -> Result<usize, JacsError> {
    refuse_agent_files(&[path.to_path_buf()], agent)?;
    if path.is_file() {
        return Ok(1);
    }
    let names = MultiStorage::_new("fs".into(), path.to_path_buf())
        .and_then(|storage| storage.list("", None))
        .map_err(|error| {
            // The error of the system names files that may lie anywhere.
            tracing::warn!(event = "mcp_folder_not_listed", %error, "Cannot list a folder to sign");
            JacsError::ValidationError(
                "MCP path policy rejected a folder that cannot be listed: something in it cannot \
                 be read, or a link in it leads back to a folder above it"
                    .into(),
            )
        })?;
    let files: Vec<PathBuf> = names.iter().map(|name| path.join(name)).collect();
    if let Some(position) = agent.first_protected(&files).map_err(policy_failure)? {
        return Err(JacsError::ValidationError(format!(
            "{PROTECTED_STORAGE}: the folder contains '{}'. Sign the other files and folders in it one by one",
            name_up_to_link(path, &names[position])
        )));
    }
    let is_outside = |file: &PathBuf| {
        file.canonicalize()
            .map_or(true, |real| !real.starts_with(allowed))
    };
    if let Some(position) = files.iter().position(is_outside) {
        return Err(JacsError::ValidationError(format!(
            "MCP path policy rejected a folder: a link in it, '{}', leads outside the directory \
             that the operator allows (JACS_MCP_SIGN_FILE_DIR or JACS_MCP_BASE_DIR). Sign the other \
             files and folders in it one by one",
            name_up_to_link(path, &names[position])
        )));
    }
    Ok(files.len())
}

/// `name`, a file below `folder`, or the link that it was reached through. What
/// lies behind a link may not be known to the caller.
fn name_up_to_link(folder: &Path, name: &str) -> String {
    let mut path = folder.to_path_buf();
    let mut shown = PathBuf::new();
    for part in Path::new(name).components() {
        path.push(part);
        shown.push(part);
        if path.is_symlink() {
            break;
        }
    }
    shown.display().to_string()
}

fn refuse_agent_files(paths: &[PathBuf], agent: &AgentStorage) -> Result<(), JacsError> {
    match agent.first_protected(paths) {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(protected_storage_error()),
        Err(e) => Err(policy_failure(e)),
    }
}

fn refuse_data_directory(raw: &str, path: &Path, agent: &AgentStorage) -> Result<(), JacsError> {
    if is_allowed("JACS_MCP_ALLOW_DATA_DIR") {
        return Ok(());
    }
    match agent.is_in_data_directory(path) {
        Ok(false) => Ok(()),
        Ok(true) => Err(JacsError::ValidationError(format!(
            "{PROTECTED_STORAGE}: '{raw}' lies in the agent's data directory. To allow this for the \
             files that JACS did not store there, the operator of the server sets \
             JACS_MCP_ALLOW_DATA_DIR=true"
        ))),
        Err(e) => Err(policy_failure(e)),
    }
}

/// Whether the operator has set the permission `name` in the environment.
fn is_allowed(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| {
        let value = value.trim();
        value.eq_ignore_ascii_case("true") || value == "1"
    })
}

fn policy_failure(error: anyhow::Error) -> JacsError {
    JacsError::ValidationError(format!("MCP path policy failed: {error}"))
}

/// [`resolve_key_dir_for_agent`] without an agent.
pub fn resolve_key_dir(raw: Option<&str>) -> Result<Option<PathBuf>, JacsError> {
    resolve_key_dir_for_agent(raw, &AgentStorage::default(), true)
}

/// Resolve the optional `key_dir` of a verify tool in the Node and Python clients:
/// a folder with the keys of other signers.
///
/// A caller may only choose one if the operator allows it. It lies inside the base
/// directory with `JACS_MCP_ALLOW_KEY_DIR=true` (or `1`), and inside another folder
/// if the variable names that folder. As in [`resolve_file_to_sign`], every
/// spelling counts, and so does what a link leads to. It is none of the folders
/// where `agent` keeps its own files.
///
/// A relative path starts at the working directory, or else at the base directory;
/// with `base_first` it is the other way round. This function reads the variables
/// on every call. The Rust server reads them once, when it starts, and only takes
/// relative paths, see [`LocalFilePolicy::key_dir`].
pub fn resolve_key_dir_for_agent(
    raw: Option<&str>,
    agent: &AgentStorage,
    base_first: bool,
) -> Result<Option<PathBuf>, JacsError> {
    const SETTING: &str = "JACS_MCP_ALLOW_KEY_DIR";
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(JacsError::ValidationError(
            "MCP path policy rejected key_dir: path must not be empty or contain NUL bytes".into(),
        ));
    }
    let base = || canonical_base("JACS_MCP_BASE_DIR", &mcp_base_dir()?);
    let allowed = match operator_folder(SETTING) {
        _ if is_allowed(SETTING) => base()?,
        Some(folder) if folder.is_absolute() => canonical_base(SETTING, &folder)?,
        _ => {
            return Err(JacsError::ValidationError(format!(
                "key_dir override is disabled; the operator must set {SETTING}=true in the \
                 environment of the server, or to a folder that key_dir may lie in"
            )));
        }
    };
    let current = std::env::current_dir().ok();
    let mut starts = vec![current, base().ok()];
    if base_first {
        starts.reverse();
    }
    let mut found: Vec<PathBuf> = Vec::new();
    let mut saw_dangling_symlink = false;
    for start in starts.into_iter().flatten().chain([allowed.clone()]) {
        let joined = start.join(raw);
        // Reject dangling symlinks rather than letting `absolute_with_existing_parent`
        // walk past the link to its parent directory.
        let mut has_dangling = false;
        let mut cursor = start.clone();
        if Path::new(raw).is_absolute() {
            if !joined.exists() && std::fs::symlink_metadata(&joined).is_ok() {
                has_dangling = true;
            }
        } else {
            for part in Path::new(raw).components() {
                cursor.push(part);
                if !cursor.exists() && std::fs::symlink_metadata(&cursor).is_ok() {
                    has_dangling = true;
                    break;
                }
            }
        }
        if has_dangling {
            saw_dangling_symlink = true;
            continue;
        }
        let Ok(path) = absolute_with_existing_parent(joined) else {
            continue;
        };
        let is_plain = |part| part != Component::ParentDir;
        if !path.starts_with(&allowed) || !path.components().all(is_plain) {
            continue;
        }
        // An ordinary file is never a valid key directory and must not shadow a
        // matching directory in a subsequent search root.
        if path.exists() && !path.is_dir() {
            continue;
        }
        found.push(path);
    }
    if found.is_empty() && saw_dangling_symlink {
        return Err(JacsError::ValidationError(format!(
            "MCP path policy rejected key_dir '{raw}': refusing to follow dangling symlink"
        )));
    }
    let path = found.iter().find(|path| path.is_dir()).or(found.first());
    let path = path.ok_or_else(|| {
        JacsError::ValidationError(format!(
            "MCP path policy rejected key_dir '{raw}': it does not lie inside the folder that the \
             operator of the server allows. {SETTING}=true allows the base directory \
             (JACS_MCP_BASE_DIR), and {SETTING} set to another folder allows that one"
        ))
    })?;
    refuse_agent_files(std::slice::from_ref(path), agent)?;
    refuse_data_directory(raw, path, agent)?;
    Ok(Some(path.clone()))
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
    let canon_base = canonical_base("JACS_MCP_BASE_DIR", base_dir)?;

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
    excluded: Arc<OwnFiles>,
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
        let excluded = Arc::new(OwnFiles::new(excluded));
        ensure!(
            !excluded.contains(&root),
            "MCP content root overlaps protected config/key/trust/document storage"
        );
        let policy = Self {
            root,
            overwrite: overwrite_ok(),
            allow_key_dir: is_allowed("JACS_MCP_ALLOW_KEY_DIR"),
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
        if self.excluded.contains(&canonical) {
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

/// JACS names the agents and documents that it stores `<id>:<version>`.
fn has_record_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str()?.split_once(':'))
        .is_some_and(|(id, _)| uuid::Uuid::parse_str(id).is_ok())
}

/// Reserve case-equivalent protected names even before the final component
/// exists. Existing-parent canonicalization alone cannot normalize the absent
/// `.bak` suffix or an as-yet-uncreated `documents` directory. Conservatively
/// applying this on case-sensitive hosts also avoids platform-dependent grants.
fn reserved_path_contains(reserved: &Path, candidate: &Path) -> bool {
    // Some letters have no lowercase of their own and still equal another one
    // on such a disk, for example the long s. Only their uppercase shows that.
    let fold = |part: Component| {
        let name = match part {
            Component::Prefix(prefix) => drive_name(prefix.kind()),
            // Windows also finds a file by its name with dots or spaces at the
            // end, or with the name of its content, `::$DATA`.
            Component::Normal(name) if cfg!(windows) => {
                let name = name.to_string_lossy();
                let name = name.split(':').next().unwrap_or_default();
                name.trim_end_matches(['.', ' ']).into()
            }
            _ => part.as_os_str().to_string_lossy().into_owned(),
        };
        name.to_lowercase().to_uppercase()
    };
    let mut parts = candidate.components();
    reserved.components().all(|reserved| {
        parts
            .next()
            .is_some_and(|candidate| fold(reserved) == fold(candidate))
    })
}

/// The drive that a Windows path starts with, for `\\?\C:` and for the network
/// name `\\<computer>\C$`, too.
fn drive_name(prefix: Prefix) -> String {
    match prefix {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => char::from(drive).into(),
        Prefix::UNC(computer, share) | Prefix::VerbatimUNC(computer, share) => {
            let share = share.to_string_lossy();
            match share.strip_suffix('$') {
                Some(drive) if drive.len() == 1 => drive.into(),
                _ => format!("{}\\{share}", computer.to_string_lossy()),
            }
        }
        Prefix::Verbatim(name) | Prefix::DeviceNS(name) => name.to_string_lossy().into_owned(),
    }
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
    let real = anchor.canonicalize()?;
    // An open file, `/dev/fd/<number>`, has no path of its own on macOS.
    let identity = |path: &Path| std::fs::metadata(path).ok().map(|found| identity(&found));
    anyhow::ensure!(
        identity(&real) == identity(anchor),
        "The system does not tell the real path"
    );
    let path = real.join(path.strip_prefix(anchor)?);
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

/// The folder that `name` names in the environment of the server.
fn operator_folder(name: &str) -> Option<PathBuf> {
    let value = std::env::var(name).ok()?;
    Some(value.trim())
        .filter(|folder| !folder.is_empty())
        .map(PathBuf::from)
}

/// Where the file tools work: in `JACS_MCP_BASE_DIR`, or in the working directory.
fn mcp_base_dir() -> Result<PathBuf, JacsError> {
    if let Some(chosen) = operator_folder("JACS_MCP_BASE_DIR") {
        return Ok(chosen);
    }
    let current = std::env::current_dir().map_err(|e| {
        JacsError::ValidationError(format!(
            "MCP path policy could not read current directory: {}",
            e
        ))
    })?;
    default_base_dir(current)
}

/// Some programs start their servers in `/`. That is no choice of the operator
/// to let callers use the whole disk.
fn default_base_dir(current: PathBuf) -> Result<PathBuf, JacsError> {
    if current.parent().is_some() {
        return Ok(current);
    }
    Err(JacsError::ValidationError(format!(
        "MCP path policy has no base directory, because the server runs in '{0}'. The operator of \
         the server must set JACS_MCP_BASE_DIR to the folder that the file tools may use, or to \
         '{0}' for the whole disk",
        current.display()
    )))
}

fn canonical_base(setting: &str, folder: &Path) -> Result<PathBuf, JacsError> {
    let canon = std::fs::canonicalize(folder).map_err(|e| {
        JacsError::ValidationError(format!(
            "MCP path policy base directory unreadable: {e}. {setting} must name an existing directory"
        ))
    })?;
    if !canon.is_dir() {
        return Err(JacsError::ValidationError(format!(
            "MCP path policy rejected {setting}: '{}' is not a directory",
            canon.display()
        )));
    }
    Ok(canon)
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
            excluded: Arc::new(OwnFiles::new(vec![])),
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
        policy.excluded = Arc::new(OwnFiles::new(vec![protected.canonicalize().unwrap()]));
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
        policy.excluded = Arc::new(OwnFiles::new(vec![
            policy.root.join("jacs.config.json.bak"),
            policy.root.join("documents"),
        ]));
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
    fn with_env<F: FnOnce()>(name: &str, value: &Path, f: F) {
        let prev = std::env::var_os(name);
        // SAFETY: tests are gated by the serial guard above.
        unsafe { std::env::set_var(name, value) };
        f();
        unsafe {
            match prev {
                Some(v) => std::env::set_var(name, v),
                None => std::env::remove_var(name),
            }
        }
    }

    fn with_base_dir<F: FnOnce()>(dir: &Path, f: F) {
        with_env("JACS_MCP_BASE_DIR", dir, f);
    }

    #[test]
    fn a_server_that_runs_in_the_root_needs_a_base_directory() {
        let dir = TempDir::new().unwrap();
        assert_eq!(default_base_dir(dir.path().into()).unwrap(), dir.path());
        let root = dir.path().ancestors().last().unwrap();
        let error = default_base_dir(root.into()).unwrap_err().to_string();
        assert!(error.contains("JACS_MCP_BASE_DIR"), "{error}");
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
            "jacs_data/jacs_documents.sqlite3-journal",
            "jacs_data/agent/notes.json",
            "jacs_data/quarantine/tool.sh",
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
        let in_data = ["jacs_data/report.pdf", "jacs_data/documents/contract.pdf"];
        for name in protected.iter().chain(&usable).chain(&in_data) {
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
            // The user's own files in the data directory are only read.
            for name in in_data {
                assert!(resolve_for_agent(name, PathKind::Input, &agent).is_ok());
                for kind in [
                    PathKind::Output,
                    PathKind::InPlace,
                    PathKind::InPlaceNoBackup,
                ] {
                    let error = resolve_for_agent(name, kind, &agent).unwrap_err();
                    let error = error.to_string();
                    assert!(error.contains("protected"), "{name}: {error}");
                    assert!(error.contains("JACS_MCP_ALLOW_DATA_DIR=true"), "{error}");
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
            assert!(ephemeral.first_protected(&[password]).unwrap().is_some());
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

    /// Other names for an existing path, which the system does not resolve to
    /// the usual one.
    #[cfg(target_os = "macos")]
    fn other_names(path: &Path) -> Vec<PathBuf> {
        ["/System/Volumes/Data", "/.nofollow", "/SYSTEM/volumes/data"]
            .iter()
            .map(|prefix| {
                let name = PathBuf::from(format!("{prefix}{}", path.display()));
                assert!(name.parent().unwrap().exists(), "{name:?}");
                name
            })
            .collect()
    }

    #[cfg(target_os = "macos")]
    fn file_number_name(path: &Path) -> PathBuf {
        use std::os::unix::fs::MetadataExt;
        let found = fs::metadata(path).unwrap();
        let name = PathBuf::from(format!("/.vol/{}/{}", found.dev(), found.ino()));
        assert!(name.exists(), "{name:?}");
        name
    }

    /// A second mount of a folder has the same files under other names, and no
    /// link tells so. Links stand for it here, because only root can mount.
    #[test]
    #[cfg(unix)]
    fn own_files_are_known_by_another_mount() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let stored = format!("jacs_data/documents/{RECORD}");
        for name in ["config.json", "jacs_keys/old/key.pem", "notes.md", &stored] {
            write(&root, name);
        }
        let data = root.join("jacs_data");
        let own = OwnFiles::new(vec![
            root.join("config.json"),
            root.join("config.json.bak"),
            root.join("jacs_keys"),
        ])
        .with_records(vec![data.clone()], vec![data]);

        let mounts = TempDir::new().unwrap();
        for (mount, target) in [
            ("project", ""),
            ("keys", "jacs_keys"),
            ("old", "jacs_keys/old"),
            ("documents", "jacs_data/documents"),
            ("user", "notes.md"),
        ] {
            symlink(root.join(target), mounts.path().join(mount)).unwrap();
        }
        for name in [
            "project/config.json",
            "project/config.json.bak",
            "project/CONFIG.json.bak",
            "project/jacs_keys/new.pem",
            "project/jacs_keys/new/key.pem",
            "keys",
            "keys/new.pem",
            "old/key.pem",
            "old/new.pem",
            &format!("documents/{RECORD}"),
            &format!("documents/new/{RECORD}"),
        ] {
            assert!(own.contains(&mounts.path().join(name)), "{name}");
        }
        for name in [
            "project",
            "project/notes.md",
            "project/config.json.bak2",
            "documents/user.pdf",
            "documents",
            "user",
            "new.pem",
            "config.json.bak",
        ] {
            assert!(!own.contains(&mounts.path().join(name)), "{name}");
        }
        // Files that are mounted alone.
        for (name, is_own) in [
            ("jacs_keys/old/key.pem", true),
            (&stored, true),
            ("notes.md", false),
        ] {
            let file = identity(&fs::metadata(root.join(name)).unwrap()).unwrap();
            assert_eq!(own.files().contains(&file), is_own, "{name}");
        }
        let table = "36 35 98:0 / / rw shared:1 - ext4 /dev/sda1 rw\n\
                     37 36 98:0 /k /work/my\\040key\\134040 ro - ext4 /dev/sda1 rw\n";
        let mounts: Vec<PathBuf> = mount_points(table).collect();
        assert_eq!(mounts, ["/", "/work/my key\\040"].map(PathBuf::from));
    }

    #[test]
    #[cfg(unix)]
    #[serial_test::serial(mcp_path_policy_env)]
    fn an_open_file_has_no_other_name() {
        use std::os::fd::AsRawFd;
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        write(&root, "jacs_keys/jacs.private.pem.enc");
        let agent = agent_storage(&root, "jacs_data");
        let key = fs::File::open(root.join("jacs_keys/jacs.private.pem.enc")).unwrap();
        let name = format!("/dev/fd/{}", key.as_raw_fd());
        assert!(Path::new(&name).is_file());
        with_agent_folder(&root, || {
            assert!(resolve_file_to_sign(&name, &agent, false).is_err());
        });
    }

    #[test]
    fn a_drive_has_the_same_name_in_every_windows_path() {
        use std::ffi::OsStr;
        let [pc, drive, share] = ["localhost", "C$", "files"].map(OsStr::new);
        for prefix in [
            Prefix::Disk(b'C'),
            Prefix::VerbatimDisk(b'C'),
            Prefix::UNC(pc, drive),
            Prefix::VerbatimUNC(pc, drive),
        ] {
            assert_eq!(drive_name(prefix), "C");
        }
        assert_ne!(drive_name(Prefix::UNC(pc, share)), "C");
    }

    #[test]
    #[cfg(target_os = "macos")]
    #[serial_test::serial(mcp_path_policy_env)]
    fn no_other_name_of_an_agent_file_is_accepted() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let agent = agent_storage(&root, "jacs_data");
        let stored = format!("documents/{RECORD}");
        let own = [
            "jacs.config.json",
            "jacs_keys/jacs.private.pem.enc",
            "jacs_data/public_keys/hash.pem",
            "jacs_data/jacs_documents.sqlite3",
            "trusted/agent.json",
            "secrets/password",
            &stored,
        ];
        for name in own.iter().chain(&["report.txt", "docs/note.txt"]) {
            write(&root, name);
        }
        with_agent_folder(&root, || {
            unsafe { std::env::set_var("JACS_MCP_BASE_DIR", "/") };
            unsafe { std::env::set_var("JACS_MCP_OVERWRITE_OK", "1") };
            let relative = |path: &Path| path.display().to_string()[1..].to_string();
            let missing = ["jacs.config.json.bak", "jacs_keys/new.pem"];
            for name in own.iter().chain(&missing) {
                for other in other_names(&root.join(name)) {
                    for kind in [PathKind::Input, PathKind::Output, PathKind::InPlace] {
                        let error = resolve_for_agent(&relative(&other), kind, &agent).unwrap_err();
                        assert!(
                            error.to_string().contains("protected"),
                            "{other:?}: {error}"
                        );
                    }
                    if other.exists() {
                        let error = resolve_file_to_sign(other.to_str().unwrap(), &agent, false)
                            .unwrap_err();
                        assert!(
                            error.to_string().contains("protected"),
                            "{other:?}: {error}"
                        );
                    }
                }
                if root.join(name).exists() {
                    let number = file_number_name(&root.join(name));
                    assert!(resolve_file_to_sign(number.to_str().unwrap(), &agent, false).is_err());
                    assert!(
                        resolve_for_agent(&relative(&number), PathKind::Input, &agent).is_err()
                    );
                }
            }
            for folder in ["", "jacs_keys", "trusted"] {
                for other in other_names(&root.join(folder)) {
                    let error =
                        resolve_file_to_sign(other.to_str().unwrap(), &agent, false).unwrap_err();
                    assert!(
                        error.to_string().contains("protected"),
                        "{other:?}: {error}"
                    );
                }
                let number = file_number_name(&root.join(folder));
                assert!(resolve_file_to_sign(number.to_str().unwrap(), &agent, false).is_err());
            }
            // The user's own files have those names too.
            for other in other_names(&root.join("report.txt")) {
                for kind in [PathKind::Input, PathKind::Output, PathKind::InPlace] {
                    resolve_for_agent(&relative(&other), kind, &agent).unwrap();
                }
                resolve_file_to_sign(other.to_str().unwrap(), &agent, false).unwrap();
            }
            for other in other_names(&root.join("docs")) {
                resolve_file_to_sign(other.to_str().unwrap(), &agent, false).unwrap();
            }
            // The configuration can use such a name as well.
            for other in other_names(&root) {
                let agent = agent_storage(&other, "jacs_data");
                for name in [
                    "jacs.config.json",
                    "jacs_keys/jacs.private.pem.enc",
                    &stored,
                ] {
                    let raw = root.join(name).display().to_string();
                    assert!(
                        resolve_file_to_sign(&raw, &agent, false).is_err(),
                        "{other:?}: {raw}"
                    );
                    assert!(resolve_for_agent(&raw[1..], PathKind::Output, &agent).is_err());
                }
            }
            unsafe { std::env::remove_var("JACS_MCP_OVERWRITE_OK") };
        });
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn captured_policy_rejects_other_names_of_protected_files() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for name in ["jacs.config.json", "jacs_data/user.txt", "report.md"] {
            write(&root, name);
        }
        let mut policy = captured_policy(Path::new("/"));
        policy.overwrite = true;
        policy.excluded = Arc::new(OwnFiles::new(vec![
            root.join("jacs.config.json"),
            root.join("report.md.bak"),
            root.join("jacs_data"),
        ]));
        for name in [
            "jacs.config.json",
            "jacs_data/user.txt",
            "jacs_data/new.png",
        ] {
            for other in other_names(&root.join(name)) {
                for kind in [PathKind::Input, PathKind::Output] {
                    let raw = other.display().to_string();
                    let error = policy.resolve(&raw[1..], kind).unwrap_err().to_string();
                    assert!(error.contains("protected"), "{raw}: {error}");
                }
            }
        }
        for other in other_names(&root.join("report.md")) {
            let raw = other.display().to_string();
            policy.resolve(&raw[1..], PathKind::Input).unwrap();
            assert!(policy.check_backup(&raw[1..]).is_err());
        }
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
    #[serial_test::serial(mcp_path_policy_env)]
    fn permission_for_the_data_directory_opens_only_the_users_files() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let agent = agent_storage(&root, "jacs_data");
        for name in [
            "jacs_data/report.md",
            "jacs_data/reports/a.md",
            "jacs_data/agent/notes.json",
            "jacs_data/public_keys/hash.pem",
            "jacs_data/quarantine/tool.sh",
            &format!("jacs_data/documents/{RECORD}"),
            &format!("jacs_data/documents/unverified/{RECORD}"),
        ] {
            write(&root, name);
        }
        let kinds = [
            PathKind::Input,
            PathKind::Output,
            PathKind::InPlace,
            PathKind::InPlaceNoBackup,
        ];
        for (base, usable, refused) in [
            (
                "jacs_data",
                vec!["report.md", "reports/a.md", "reports/new.png"],
                vec![
                    "agent/notes.json".to_string(),
                    "agent/new.json".into(),
                    "public_keys/hash.pem".into(),
                    "public_keys/new.pem".into(),
                    "quarantine/tool.sh".into(),
                    "jacs_documents.sqlite3-journal".into(),
                    format!("documents/{RECORD}"),
                    format!("documents/unverified/{RECORD}"),
                ],
            ),
            ("jacs_data/reports", vec!["a.md", "new.png"], vec![]),
            (
                "jacs_data/agent",
                vec![],
                vec!["notes.json".into(), "new.json".into()],
            ),
            ("jacs_data/public_keys", vec![], vec!["new.pem".into()]),
        ] {
            with_agent_folder(&root, || {
                with_base_dir(&root.join(base), || {
                    unsafe { std::env::set_var("JACS_MCP_OVERWRITE_OK", "1") };
                    // No base directory stands for the permission.
                    for name in &usable {
                        let error = resolve_for_agent(name, PathKind::InPlace, &agent).unwrap_err();
                        assert!(error.to_string().contains("JACS_MCP_ALLOW_DATA_DIR=true"));
                    }
                    unsafe { std::env::set_var("JACS_MCP_ALLOW_DATA_DIR", "true") };
                    for kind in kinds {
                        for name in &usable {
                            resolve_for_agent(name, kind, &agent).unwrap();
                        }
                        for name in &refused {
                            let error = resolve_for_agent(name, kind, &agent).unwrap_err();
                            assert!(error.to_string().contains("protected"), "{base}/{name}");
                        }
                    }
                    unsafe { std::env::remove_var("JACS_MCP_ALLOW_DATA_DIR") };
                    unsafe { std::env::remove_var("JACS_MCP_OVERWRITE_OK") };
                })
            });
        }
    }

    #[test]
    #[serial_test::serial(mcp_path_policy_env)]
    fn a_key_directory_is_none_of_the_agents_own_folders() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let agent = agent_storage(&root, "jacs_data");
        for name in [
            "peers/a.pem",
            "jacs_keys/a.pem",
            "jacs_data/peers/a.pem",
            "jacs_data/public_keys/a.pem",
            "trusted/a.json",
        ] {
            write(&root, name);
        }
        let resolve = |name| resolve_key_dir_for_agent(Some(name), &agent, true);
        with_agent_folder(&root, || {
            let error = resolve("peers").unwrap_err().to_string();
            assert!(error.contains("JACS_MCP_ALLOW_KEY_DIR=true"), "{error}");
            unsafe { std::env::set_var("JACS_MCP_ALLOW_KEY_DIR", "true") };
            assert_eq!(resolve("peers").unwrap(), Some(root.join("peers")));
            assert_eq!(resolve_key_dir_for_agent(None, &agent, true).unwrap(), None);
            for name in [
                "jacs_keys",
                "jacs_data",
                "jacs_data/peers",
                "jacs_data/public_keys",
                "trusted",
            ] {
                let error = resolve(name).unwrap_err().to_string();
                assert!(error.contains("protected"), "{name}: {error}");
            }
            // The user may keep keys beside them, in the data directory itself.
            with_env("JACS_MCP_ALLOW_DATA_DIR", Path::new("true"), || {
                for name in ["jacs_data", "jacs_data/peers"] {
                    assert_eq!(resolve(name).unwrap(), Some(root.join(name)));
                }
                let own = [
                    "jacs_data/agent",
                    "jacs_data/public_keys",
                    "jacs_keys",
                    "trusted",
                ];
                for name in own {
                    let error = resolve(name).unwrap_err().to_string();
                    assert!(error.contains("protected"), "{name}: {error}");
                }
            });
            unsafe { std::env::remove_var("JACS_MCP_ALLOW_KEY_DIR") };
        });
    }

    #[test]
    #[cfg(unix)]
    #[serial_test::serial(mcp_path_policy_env)]
    fn a_key_directory_can_be_named_in_every_way() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap().join("project");
        let outside = root.with_file_name("outside");
        write(&root, "peers/a.pem");
        write(&outside, "peers/b.pem");
        write(&root, "jacs_keys/own.pem");
        symlink("peers", root.join("link")).unwrap();
        symlink(outside.join("peers"), root.join("out")).unwrap();
        let agent = agent_storage(&root, "jacs_data");
        let resolve = |raw: &str| {
            let [python, node] = [true, false].map(|base_first| {
                resolve_key_dir_for_agent(Some(raw), &agent, base_first)
                    .map(Option::unwrap)
                    .map_err(|error| error.to_string())
            });
            assert_eq!(python, node, "{raw}");
            node
        };
        let [full, full_outside] =
            [&root, &outside].map(|folder| folder.join("peers").display().to_string());
        with_agent_folder(&root, || {
            let allow = |value: &Path, body: &dyn Fn()| {
                with_env("JACS_MCP_ALLOW_KEY_DIR", value, body);
            };
            allow(Path::new("true"), &|| {
                for raw in ["peers", "peers/", "./peers", "link", "peers/../link", &full] {
                    assert_eq!(resolve(raw), Ok(root.join("peers")), "{raw}");
                }
                assert_eq!(resolve("."), Ok(root.clone()));
                // Without keys, as before.
                assert_eq!(resolve("missing"), Ok(root.join("missing")));
                for raw in [
                    "out",
                    "../outside/peers",
                    "..",
                    "/",
                    "missing/../..",
                    &full_outside,
                ] {
                    let error = resolve(raw).unwrap_err();
                    assert!(error.contains("JACS_MCP_ALLOW_KEY_DIR"), "{raw}: {error}");
                }
            });
            allow(Path::new("/"), &|| {
                for raw in ["out", "../outside/peers", "out/../peers", &full_outside] {
                    assert_eq!(resolve(raw), Ok(outside.join("peers")), "{raw}");
                }
                assert_eq!(resolve("peers"), Ok(root.join("peers")));
                // The other tools stay in the base directory.
                assert!(super::resolve("../outside/peers/b.pem", PathKind::Input).is_err());
                assert!(resolve("jacs_keys").unwrap_err().contains("protected"));
            });
            allow(&outside, &|| {
                assert_eq!(resolve("peers"), Ok(outside.join("peers")));
                assert_eq!(resolve(&full_outside), Ok(outside.join("peers")));
                assert!(resolve(&full).is_err());
            });
            for value in ["", "false", "0", "peers", "yes"] {
                allow(Path::new(value), &|| {
                    assert!(resolve("peers").unwrap_err().contains("disabled"));
                });
            }
        });
    }

    /// Resolves a file to sign as the Node tool does, and as the Python tool.
    fn to_sign(raw: &str, agent: &AgentStorage) -> Result<(String, PathBuf), String> {
        let named = resolve_file_to_sign(raw, agent, false).map_err(|e| e.to_string());
        let full = resolve_file_to_sign(raw, agent, true).map_err(|e| e.to_string());
        assert_eq!(named.as_ref().err(), full.as_ref().err(), "{raw}");
        Ok((named?.display().to_string(), full?))
    }

    #[test]
    #[cfg(unix)]
    #[serial_test::serial(mcp_path_policy_env)]
    fn a_file_to_sign_really_lies_in_the_base_directory() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap().join("project");
        let outside = root.with_file_name("outside");
        for name in [
            "docs/report.txt",
            "report.txt",
            "jacs_data/user.txt",
            "jacs.config.json",
            "jacs_keys/jacs.private.pem.enc",
        ] {
            write(&root, name);
        }
        write(&outside, "private.txt");
        write(&outside, "docs/private.txt");
        symlink("docs/report.txt", root.join("link.txt")).unwrap();
        symlink("docs", root.join("linked")).unwrap();
        symlink(&root, root.join("base_link")).unwrap();
        symlink(&root, outside.join("project")).unwrap();
        symlink(outside.join("private.txt"), root.join("out.txt")).unwrap();
        symlink(&outside, root.join("out")).unwrap();
        symlink(outside.join("docs"), root.join("out_docs")).unwrap();
        symlink("jacs_keys", root.join("own")).unwrap();
        let agent = agent_storage(&root, "jacs_data");
        let full = |folder: &Path, name: &str| folder.join(name).display().to_string();
        let error = |raw: &str| to_sign(raw, &agent).expect_err(raw);

        with_agent_folder(&root, || {
            // The document records a relative name as it is given, unless it
            // needs a link or `..`.
            for (raw, name) in [
                ("docs/report.txt", "docs/report.txt"),
                ("./docs/report.txt", "./docs/report.txt"),
                ("docs//report.txt/", "docs//report.txt/"),
                ("jacs_data/user.txt", "jacs_data/user.txt"),
                ("docs/../report.txt", "report.txt"),
                ("../project/docs/report.txt", "docs/report.txt"),
                ("link.txt", "docs/report.txt"),
                ("linked/report.txt", "docs/report.txt"),
                ("linked/../report.txt", "report.txt"),
                ("base_link/docs/report.txt", "docs/report.txt"),
                ("out/project/docs/report.txt", "docs/report.txt"),
            ] {
                let path = root.join(name).components().collect::<PathBuf>();
                assert_eq!(
                    to_sign(raw, &agent),
                    Ok((name.into(), path.clone())),
                    "{raw}"
                );
                let absolute = full(&root, raw);
                let expected = Ok((path.display().to_string(), path));
                assert_eq!(to_sign(&absolute, &agent), expected, "{raw}");
            }
            // `..` after a link means the folder above its target.
            for raw in ["out_docs/../private.txt", "out_docs/../../project/x.txt"] {
                assert!(error(raw).contains("JACS_MCP_BASE_DIR"), "{raw}");
            }
            // One answer for all files outside, also for those that do not exist.
            for raw in [
                "",
                "missing.txt",
                "../outside/private.txt",
                "../outside/missing.txt",
                "out.txt",
                "out/private.txt",
                "/dev/null",
                "/etc/hosts",
                "a\0b",
                &full(&outside, "private.txt"),
                &full(&root, "out.txt"),
            ] {
                let error = error(raw);
                assert!(error.contains("not an existing regular file"), "{error}");
                assert!(error.contains("JACS_MCP_BASE_DIR"), "{error}");
            }
            for raw in [
                "jacs.config.json",
                "own/jacs.private.pem.enc",
                "docs/../jacs_keys/jacs.private.pem.enc",
                "base_link/jacs.config.json",
                &full(&outside, "project/jacs.config.json"),
            ] {
                assert!(error(raw).contains(PROTECTED_STORAGE), "{raw}");
            }
        });
        // Below the base directory if the agent's folder has no such file there.
        with_agent_folder(&root, || {
            with_base_dir(&root.join("docs"), || {
                let path = root.join("docs/report.txt");
                let expected = Ok((path.display().to_string(), path));
                assert_eq!(to_sign("report.txt", &agent), expected);
                assert!(error(&full(&root, "report.txt")).contains("JACS_MCP_BASE_DIR"));
            });
            with_base_dir(&root.join("missing"), || {
                let error = error("report.txt");
                assert!(error.contains("base directory unreadable"), "{error}");
                assert!(error.contains("JACS_MCP_BASE_DIR"), "{error}");
            });
            // The whole disk: any file, except for the agent's own.
            with_base_dir(Path::new("/"), || {
                for raw in [
                    "../outside/private.txt",
                    "out.txt",
                    &full(&outside, "private.txt"),
                ] {
                    let path = outside.join("private.txt");
                    let expected = Ok((path.display().to_string(), path));
                    assert_eq!(to_sign(raw, &agent), expected, "{raw}");
                }
                assert_eq!(
                    to_sign("docs/report.txt", &agent).unwrap().0,
                    "docs/report.txt"
                );
                assert!(error("jacs.config.json").contains(PROTECTED_STORAGE));
                assert!(error("").contains("not an existing"));
            });
        });
        // A folder for this tool alone, here with another one for the others.
        with_agent_folder(&root.join("docs"), || {
            let expected = |path: PathBuf| Ok((path.display().to_string(), path));
            with_env("JACS_MCP_SIGN_FILE_DIR", &outside, || {
                let private = outside.join("private.txt");
                for raw in ["private.txt", &full(&outside, "private.txt"), "../out.txt"] {
                    assert_eq!(to_sign(raw, &agent), expected(private.clone()), "{raw}");
                }
                for raw in ["docs/report.txt", &full(&root, "docs/report.txt")] {
                    assert!(error(raw).contains("JACS_MCP_SIGN_FILE_DIR"), "{raw}");
                }
                // The other tools stay in their base directory.
                assert!(resolve("../out.txt", PathKind::Input).is_err());
                assert!(resolve("report.txt", PathKind::Input).unwrap().exists());
            });
            with_env("JACS_MCP_SIGN_FILE_DIR", Path::new("/"), || {
                let report = root.join("docs/report.txt");
                let named = Ok(("report.txt".to_string(), report));
                assert_eq!(to_sign("report.txt", &agent), named);
                to_sign(&full(&outside, "docs"), &agent).unwrap();
                assert!(error("jacs.config.json").contains(PROTECTED_STORAGE));
                assert!(resolve("../report.txt", PathKind::Input).is_err());
            });
            with_env("JACS_MCP_SIGN_FILE_DIR", &root.join("missing"), || {
                assert!(error("report.txt").contains("JACS_MCP_SIGN_FILE_DIR"));
            });
        });
        // With its keys elsewhere, the agent starts relative paths at `/`.
        let agent = AgentStorage {
            key_directory: outside.join("keys"),
            ..agent.clone()
        };
        with_agent_folder(&root, || {
            let path = root.join("docs/report.txt");
            let from_root = path.display().to_string()[1..].to_string();
            for (raw, name) in [
                (&from_root, &from_root),
                (&"docs/report.txt".into(), &path.display().to_string()),
            ] {
                assert_eq!(to_sign(raw, &agent), Ok((name.clone(), path.clone())));
            }
        });
    }

    #[test]
    #[cfg(unix)]
    #[serial_test::serial(mcp_path_policy_env)]
    fn every_file_in_a_folder_to_sign_is_checked() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap().join("project");
        let outside = root.with_file_name("outside");
        let key = root.join("jacs_keys/jacs.private.pem.enc");
        for name in [
            "docs/report.txt",
            "docs/more/note.txt",
            "photos/a.png",
            "jacs.config.json",
            "jacs_keys/jacs.private.pem.enc",
            "jacs_data/reports/a.md",
            "jacs_data/agent/a.json",
            "linked/fine.txt",
            "hard/fine.txt",
            "nested/deep/fine.txt",
            "leaves/deep/fine.txt",
            "leaves_too/fine.txt",
        ] {
            write(&root, name);
        }
        write(&outside, "photos/b.png");
        symlink(&key, root.join("linked/z.txt")).unwrap();
        fs::hard_link(&key, root.join("hard/z.txt")).unwrap();
        symlink(root.join("jacs_keys"), root.join("nested/deep/z")).unwrap();
        symlink(outside.join("photos/b.png"), root.join("leaves/deep/z.png")).unwrap();
        symlink(outside.join("photos"), root.join("leaves_too/z")).unwrap();
        symlink(root.join("photos"), root.join("docs/photos")).unwrap();
        symlink(root.join("docs"), root.join("docs_link")).unwrap();
        symlink(outside.join("missing"), root.join("docs/dangling")).unwrap();
        fs::create_dir(root.join("empty")).unwrap();
        let agent = agent_storage(&root, "jacs_data");
        let full = |folder: &Path, name: &str| folder.join(name).display().to_string();
        let error = |raw: &str| to_sign(raw, &agent).expect_err(raw);

        with_agent_folder(&root, || {
            for (raw, name) in [
                ("docs", "docs"),
                ("docs/", "docs/"),
                ("./docs/more", "./docs/more"),
                ("docs/../docs", "docs"),
                ("docs/more/..", "docs"),
                ("docs_link", "docs"),
                ("jacs_data/reports", "jacs_data/reports"),
            ] {
                let path = root.join(name).components().collect::<PathBuf>();
                assert_eq!(
                    to_sign(raw, &agent),
                    Ok((name.into(), path.clone())),
                    "{raw}"
                );
                let expected = Ok((path.display().to_string(), path));
                assert_eq!(to_sign(&full(&root, raw), &agent), expected, "{raw}");
            }
            // The agent would look for it in the working directory, too.
            let empty = root.join("empty");
            let expected = Ok((empty.display().to_string(), empty));
            assert_eq!(to_sign("empty", &agent), expected);
            for (raw, file) in [
                ("jacs_keys", None),
                ("jacs_data/agent", None),
                (".", Some("")),
                ("docs/..", Some("")),
                (&full(&root, ""), Some("")),
                ("jacs_data", Some("'agent/a.json'")),
                ("linked", Some("'z.txt'")),
                ("hard", Some("'z.txt'")),
                // It does not tell what lies behind a link.
                ("nested", Some("'deep/z'")),
            ] {
                let error = error(raw);
                assert!(error.contains(PROTECTED_STORAGE), "{raw}: {error}");
                let names_file = error.contains("the folder contains");
                assert_eq!(names_file, file.is_some(), "{raw}: {error}");
                assert!(error.contains(file.unwrap_or_default()), "{raw}: {error}");
            }
            for (raw, file) in [("leaves", "'deep/z.png'"), ("leaves_too", "'z'")] {
                let error = error(raw);
                assert!(error.contains(file), "{raw}: {error}");
                assert!(error.contains("JACS_MCP_BASE_DIR"), "{raw}: {error}");
            }
            assert!(error(&full(&outside, "photos")).contains("JACS_MCP_BASE_DIR"));
            // With the folder above as the base directory, nothing leads outside.
            with_base_dir(root.parent().unwrap(), || {
                for raw in ["leaves", "leaves_too"] {
                    assert_eq!(to_sign(raw, &agent).unwrap().0, raw);
                }
                to_sign(&full(&outside, "photos"), &agent).unwrap();
            });
            // A link back to the folder cannot be followed to its end.
            fs::create_dir(root.join("loop")).unwrap();
            symlink(root.join("loop"), root.join("loop/z")).unwrap();
            let error = error("loop");
            assert!(error.contains("cannot be listed"), "{error}");
            assert!(!error.contains(root.to_str().unwrap()), "{error}");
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

    #[cfg(unix)]
    #[test]
    #[serial_test::serial(mcp_path_policy_env)]
    fn key_dir_rejects_empty_nul_dangling_symlink_and_regular_file() {
        use std::os::unix::fs::symlink;
        struct RestoreCwd(PathBuf);
        impl Drop for RestoreCwd {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let base = root.join("base");
        let work = root.join("work");
        write(&base, "keys/a.pem");
        write(&work, "keys"); // regular file in CWD must not mask valid dir in base
        write(&base, "not_a_dir.txt");
        symlink(root.join("nonexistent-target"), base.join("dangling_keys")).unwrap();
        let agent = agent_storage(&base, "jacs_data");

        let _restore = RestoreCwd(std::env::current_dir().unwrap());
        std::env::set_current_dir(&work).unwrap();
        with_agent_folder(&base, || {
            with_env("JACS_MCP_ALLOW_KEY_DIR", Path::new("true"), || {
                assert!(resolve_key_dir_for_agent(Some(""), &agent, true).is_err());
                assert!(resolve_key_dir_for_agent(Some("   "), &agent, true).is_err());
                assert!(resolve_key_dir_for_agent(Some("keys\0bad"), &agent, true).is_err());
                assert!(resolve_key_dir_for_agent(Some("dangling_keys"), &agent, true).is_err());
                assert!(resolve_key_dir_for_agent(Some("not_a_dir.txt"), &agent, true).is_err());
                // With base_first=false, CWD (`work`) is searched before `base`, so the
                // regular file `work/keys` must be skipped in favor of directory `base/keys`.
                assert_eq!(
                    resolve_key_dir_for_agent(Some("keys"), &agent, false).unwrap(),
                    Some(base.join("keys"))
                );
                assert_eq!(
                    resolve_key_dir_for_agent(Some("keys"), &agent, true).unwrap(),
                    Some(base.join("keys"))
                );
                // canonical_base rejects a regular file as JACS_MCP_ALLOW_KEY_DIR
                with_env(
                    "JACS_MCP_ALLOW_KEY_DIR",
                    &base.join("not_a_dir.txt"),
                    || {
                        assert!(resolve_key_dir_for_agent(Some("keys"), &agent, true).is_err());
                    },
                );
            });
        });
    }

    #[test]
    #[serial_test::serial(mcp_path_policy_env)]
    fn data_is_project_still_blocks_agent_writes_and_quarantine_under_allow_data_dir() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        write(&root, "agent/prompt.md");
        write(&root, "quarantine/suspect.bin");
        let agent = agent_storage(&root, "");
        with_agent_folder(&root, || {
            with_env("JACS_MCP_ALLOW_DATA_DIR", Path::new("true"), || {
                assert!(resolve_for_agent("agent/prompt.md", PathKind::Input, &agent).is_ok());
                assert!(
                    resolve_for_agent("agent/new_agent.json", PathKind::Output, &agent).is_err()
                );
                assert!(resolve_for_agent("agent/prompt.md", PathKind::InPlace, &agent).is_err());
                assert!(
                    resolve_for_agent("quarantine/suspect.bin", PathKind::Input, &agent).is_err()
                );
                assert!(resolve_for_agent("quarantine/new.bin", PathKind::Output, &agent).is_err());
            });
        });
    }
}
